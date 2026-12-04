## @package wpa_ctrl.transport
#
# Socket mechanics for the wpa_supplicant control interface.
#
# The interface is a UNIX *datagram* socket, not a stream: the client binds
# its own socket, connects to wpa_supplicant's, and every command and reply
# is one datagram. That is why the client needs a writable directory of its
# own - there is nowhere else for its address to live.
#
# This layer knows nothing about the commands themselves. It exists apart
# from the client so the same protocol handling can later be driven by an
# asyncio transport without touching the command surface.
#
# @file transport.py

import errno
import logging
import os
import select
import socket
import time
from typing import Optional

from .errors import WpaCtrlConnectionError, WpaCtrlTimeout

logger = logging.getLogger(__name__)

## Where wpa_supplicant keeps its per-interface sockets by default, per
#  CONFIG_CTRL_IFACE_DIR in wpa_cli.c
DEFAULT_CTRL_DIR = "/var/run/wpa_supplicant"
## The same for hostapd, per CONFIG_CTRL_IFACE_DIR in hostapd_cli.c and the
#  ctrl_interface line in the shipped hostapd.conf. The protocol either side
#  of the socket is identical - upstream serves both from one wpa_ctrl.c
HOSTAPD_CTRL_DIR = "/var/run/hostapd"
## Where this client puts its own socket, when it needs one on disk at all.
#  Only used where the abstract namespace is unavailable - see open()
DEFAULT_CLIENT_DIR = "/tmp"
## Prefix marking an abstract-namespace address, as wpa_ctrl.c spells it
ABSTRACT_PREFIX = "@abstract:"
## Long enough for a busy supplicant to answer a scan, short enough that a
#  caller blocked on a dead daemon notices
DEFAULT_TIMEOUT = 5.0
## One datagram. Scan results on a crowded band are the big ones;
#  wpa_supplicant itself caps replies well below this
RECV_BUFFER = 65536
## What a send gets when the daemon's socket has gone from under a connected
#  client: the daemon restarted and bound a new socket at the same path, which
#  this one is not connected to. Linux answers ENOTCONN or ECONNREFUSED;
#  ECONNRESET is the BSD spelling
PEER_GONE = (errno.ENOTCONN, errno.ECONNREFUSED, errno.ECONNRESET)


## Build the socket path for an interface
# @param ifname interface name, e.g. wlan0
# @param ctrl_dir directory wpa_supplicant was told to use
# @return the path to that interface's control socket
def interface_path(ifname: str, ctrl_dir: str = DEFAULT_CTRL_DIR) -> str:
    return os.path.join(ctrl_dir, ifname)


## A datagram connection to one wpa_supplicant control socket.
#
#  Not thread safe: one connection serves one caller. Use two connections
#  where commands and unsolicited events are both wanted - it is what the
#  interface documentation recommends, and it keeps a command's reply from
#  being interleaved with events.
class CtrlTransport:

    ## Connections opened so far, to give each an address of its own
    _opened = 0

    ## @param path control socket to talk to (an interface socket, or the
    #         global socket wpa_supplicant was started with via -g)
    #  @param client_dir writable directory for this client's own socket
    #  @param timeout default seconds to wait for a reply
    def __init__(self, path: str, client_dir: str = DEFAULT_CLIENT_DIR,
                 timeout: float = DEFAULT_TIMEOUT):
        self._path = path
        self._client_dir = client_dir
        self._timeout = timeout
        self._socket: Optional[socket.socket] = None
        self._client_path: Optional[str] = None

    @property
    def path(self) -> str:
        return self._path

    @property
    def connected(self) -> bool:
        return self._socket is not None

    ## Bind our own socket and connect it to wpa_supplicant's.
    #
    #  The client needs an address of its own because the daemon replies to
    #  it by name - a datagram socket, so every reply resolves the address
    #  afresh, and unlinking it after connecting silently loses every reply.
    #
    #  Linux's abstract namespace avoids the problem rather than managing
    #  it: the address lives outside the filesystem, needs no writable
    #  directory, and disappears with the socket even if the process is
    #  killed outright. A filesystem path is the fallback, and then the
    #  address is a real file that a SIGKILLed process leaves behind
    def open(self):
        if self._socket is not None:
            return

        # Unique per process and per connection: a process may hold several
        # (one for commands, one attached for events). And never used again:
        # the daemon answers an address, so a late reply to a connection that
        # was closed would reach a new one that took its address
        CtrlTransport._opened += 1
        name = f"wpa_ctrl_{os.getpid()}-{id(self)}-{CtrlTransport._opened}"
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        client_path = None
        try:
            try:
                sock.bind("\0" + name)
            except (OSError, AttributeError):
                # No abstract namespace here - macOS, other Unixes
                client_path = os.path.join(self._client_dir, name)
                self._unlink(client_path)   # a crashed predecessor's leftover
                sock.bind(client_path)
            sock.connect(_address(self._path))
        except OSError as ex:
            sock.close()
            self._unlink(client_path)
            raise WpaCtrlConnectionError(f"{self._path}: {ex}") from ex

        sock.settimeout(self._timeout)
        self._socket = sock
        self._client_path = client_path
        logger.debug(f"Opened {self._path} as {client_path or '@' + name}")

    ## Close the connection and remove our socket from the filesystem
    def close(self):
        if self._socket is not None:
            self._socket.close()
            self._socket = None
        self._unlink(self._client_path)
        self._client_path = None

    def __enter__(self) -> 'CtrlTransport':
        self.open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

    ## Send one command. No terminator: the datagram boundary is the frame.
    #
    #  A connection whose daemon has restarted can never be used again: it
    #  stays connected to the old socket, which nothing serves. So it is
    #  closed before raising, and the next open() connects to the new one.
    #  The command was not delivered, so whether to send it again is the
    #  caller's to decide
    # @param command the command text
    def send(self, command: str):
        sock = self._require_socket()
        try:
            sock.send(command.encode())
        except OSError as ex:
            if ex.errno in PEER_GONE:
                self.close()
            raise WpaCtrlConnectionError(f"send on {self._path}: {ex}") from ex

    ## Receive one datagram
    #  @param timeout seconds to wait, or the connection default
    #  @return the message, decoded
    def receive(self, timeout: Optional[float] = None) -> str:
        sock = self._require_socket()
        sock.settimeout(self._timeout if timeout is None else timeout)
        try:
            data = sock.recv(RECV_BUFFER)
        except socket.timeout as ex:
            raise WpaCtrlTimeout(f"no reply from {self._path}") from ex
        except OSError as ex:
            raise WpaCtrlConnectionError(f"recv on {self._path}: {ex}") from ex
        # errors=replace: SSIDs are arbitrary bytes and are not always UTF-8.
        # Losing a byte of an access point name must not lose the message
        return data.decode(errors="replace")

    ## The underlying socket's file descriptor, for handing to an event
    #  loop - asyncio's add_reader, a Qt notifier, a bare select.
    #
    #  Remove it from the loop before close(): the descriptor is closed with
    #  the socket, and a loop still watching it will either spin or raise
    # @return the descriptor
    def fileno(self) -> int:
        return self._require_socket().fileno()

    ## True if a datagram is already waiting, without consuming it
    # @param timeout seconds to wait for one to arrive
    def pending(self, timeout: float = 0.0) -> bool:
        sock = self._require_socket()
        try:
            readable, _, _ = select.select([sock], [], [], timeout)
        except OSError as ex:
            raise WpaCtrlConnectionError(f"select on {self._path}: {ex}") from ex
        return bool(readable)

    def _require_socket(self) -> socket.socket:
        if self._socket is None:
            raise WpaCtrlConnectionError(f"{self._path} is not open")
        return self._socket

    @staticmethod
    def _unlink(path: Optional[str]):
        if not path:
            return
        try:
            os.unlink(path)
        except OSError:
            # Never existed, or someone else cleaned up - either is fine
            pass


## The address to hand to bind/connect for a control socket path.
#  "@abstract:name" addresses the abstract namespace, the spelling
#  wpa_ctrl.c uses; anything else is a filesystem path
# @param path the control socket path
def _address(path: str) -> str:
    if path.startswith(ABSTRACT_PREFIX):
        return "\0" + path[len(ABSTRACT_PREFIX):]
    return path


## Seconds remaining until a deadline, never negative
def remaining(deadline: float) -> float:
    return max(0.0, deadline - time.monotonic())
