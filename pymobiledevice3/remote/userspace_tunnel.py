"""Userspace (root-free) tunnel backend for iOS 17+ RSD/RemotePairing tunnels.

The standard tunnel writes raw IPv6 packets to a kernel ``utun``, which needs admin/root.
This backend replaces the kernel interface with a pure-Python TCP/IP stack (PyTCP) so the
tunnel and all host-initiated RSD developer services run as a normal user.

The public entry point is :class:`UserspaceRsdTunnel` — a closeable handle (async context manager
or ``aopen()``/``aclose()``) that owns the whole tunnel and exposes a connected RSD. The pieces it
wires together:

* :class:`UserspaceTun` — a drop-in for ``pytun_pmd3.TunTapDevice`` (same
  ``mtu``/``addr``/``up``/``write``/``read``/``close`` surface) that bridges packets to a
  PyTCP L2 stack over a datagram socketpair plus a 14-byte Ethernet shim. (PyTCP's mature
  path is L2; its L3/TUN egress is buggy.)
* :class:`UserspaceDialPlane` — an ``asyncio.open_connection``-compatible dialer (injected into the
  RSD via ``open_connection=``, NOT monkeypatched onto the global) that relays connections to the
  device's tunnel address through a per-connection socketpair into a PyTCP socket. This covers the RSD HTTP/2 handshake and every ``ServiceConnection.create_using_tcp``
  while leaving the process-global ``asyncio.open_connection`` untouched for any other code sharing
  the process.
* :class:`UserspaceUdp` — a UDP socket on the stack for device-initiated inbound streams (the
  AV media behind ``display serve-web``): the device pushes RTP to the stack address rather
  than to an unreachable host kernel socket.

pmd-pytcp supports Python 3.9+ and is a regular pymobiledevice3 dependency, so this module
imports it at module level and ``cli_common`` establishes the userspace tunnel directly. Since
pmd-pytcp 0.1.0 the stack is pure asyncio — it runs entirely on this process's event loop (no
worker threads), its socket calls are awaited directly, and ``stack.start()``/``stack.stop()``
are coroutines — so this module contains no thread/executor bridging at all: every packet and
byte moves through plain ``await``.
"""

from __future__ import annotations

import asyncio
import atexit
import ipaddress
import logging
import socket
import struct
import weakref
from collections.abc import Awaitable
from contextlib import AsyncExitStack, suppress
from typing import Any, Callable, NamedTuple, Optional, Protocol, cast

from pmd_net_addr import Ip6Address, Ip6IfAddr, MacAddress
from pmd_pytcp import stack
from pmd_pytcp.lib.interface_layer import InterfaceLayer
from pmd_pytcp.lib.io_backend import register_interface_fd, unregister_interface_fd
from pmd_pytcp.socket import AF_INET6, SHUT_RDWR, SOCK_DGRAM, SOCK_STREAM
from pmd_pytcp.socket import socket as pytcp_socket
from pmd_pytcp.stack.link import LinkApi

import pymobiledevice3.remote.tunnel_service as tunnel_service
from pymobiledevice3.common import get_home_folder
from pymobiledevice3.exceptions import (
    ConnectionTerminatedError,
    DeviceNotFoundError,
    InvalidServiceError,
    PyMobileDevice3Exception,
    UserspaceTunnelUnavailableError,
)
from pymobiledevice3.lockdown import RECONNECT_RETRY_INTERVAL_SECONDS, LockdownClient, create_using_usbmux
from pymobiledevice3.osu.os_utils import get_os_utils
from pymobiledevice3.pair_records import (
    get_local_pairing_record,
    get_remote_pairing_record_filename,
    iter_remote_paired_identifiers,
)
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.utils import get_asyncio_loop

logger = logging.getLogger(__name__)

# pmd-pytcp logs every enabled channel (SOCKET, TCP, ...) per packet at DEBUG through the
# 'pmd_pytcp' logger; under pmd3's own debug verbosity that would flood the output with the
# stack's internal traffic. Cap it at WARNING so the stack stays quiet inside pmd3 (raise it
# manually for stack-level debugging). This is the logging-module equivalent of the silencing
# the old pytcp_compat layer did.
logging.getLogger("pmd_pytcp").setLevel(logging.WARNING)

_ETH_IPV6 = 0x86DD
_STACK_MAC = "02:00:00:00:00:01"
_PEER_MAC = "02:00:00:00:00:02"

#: Ceiling on the PyTCP interface MTU. The tunnel negotiates 16000; a large interface MTU
#: makes downloads fast (the device sends big segments to us). Host->device segments are
#: governed separately by PLPMTUD (seeded at :data:`BASE_MSS_SEED`, raised only through
#: device-ACKed sizes), so a large value is safe here.
INTERFACE_MTU = 16000

#: Receive-window ceiling (PyTCP 'tcp.rcv_wnd_max'; default 65535). A download is bounded by
#: window / RTT, so 64 KB throttles it; 4 MiB keeps a full bandwidth-delay-product in flight and
#: stays within PyTCP's negotiated window-scale-7 reach (~8 MiB). Measured on an iOS 17+ DSC
#: fetch: 64 KB window -> 8 MB/s, 4 MiB window -> 40 MB/s (kernel-tunnel parity).
MAX_RECV_WINDOW = 4 * 1024 * 1024

#: PLPMTUD cold-start seed (PyTCP 'tcp.base_mss'): host->device segments START at
#: ``1400 - 60 = 1340`` payload — the proven-safe size across devices (= the static
#: ``tcp.snd_mss_max`` = 1340 cap this replaced) — and only grow through packet sizes the
#: device has actually ACKed, as
#: RFC 4821/8899 probing (PyTCP 'tcp.mtu_probing') walks the ladder upward. A failed probe
#: costs one RACK-repaired segment and narrows the search; it never stalls the transfer. So the
#: worst case on any device/transport equals the old fixed-1340 behaviour, while paths that
#: forward bigger packets (measured: USB CoreDeviceProxy drops host->device IPv6 packets over
#: 8192 bytes total but passes everything below) converge to their real limit and upload several
#: times faster. No per-device packet size is hardcoded anywhere.
BASE_MSS_SEED = 1400

#: RFC 8899 PROBE_TIMER (PyTCP 'tcp.plpmtud.probe_timer_ms'; RFC default 30000). The backstop
#: loss-declaration for an MTU probe that dies without triggering loss recovery. The tunnel RTT
#: is a few ms, so 30 s would park the search for a whole transfer; in-band signals
#: (fast-retransmit/RACK/TLP recovery entry) normally beat this timer by orders of magnitude.
PROBE_TIMER_MS = 1500

#: RTO floor (PyTCP 'tcp.rto.min_ms'; RFC 6298 default 1000). The tunnel RTT is single-digit
#: milliseconds, so the RFC's 1 s floor makes every genuine stall — including a PLPMTUD
#: black-hole revert, which fires exactly once per over-large probe rung — cost ~200x the RTT.
#: 200 ms matches Linux's floor and keeps MSS-search convergence under a second while staying
#: ~40x above the observed RTT (no spurious-RTO risk; RACK/TLP handle tail losses first).
MIN_RTO_MS = 200

#: Delayed-ACK timer (PyTCP 'tcp.delayed_ack.delay_ms'; RFC default 100). The device Nagle-holds
#: the tail segment of every multi-segment response until our ACK arrives, so each DTX/RemoteXPC
#: round-trip stalls one full timer: measured `dvt ls /` latency is delay + ~7 ms link RTT,
#: linear across 1..100 ms (110 ms at the default, 8 ms at 1 ms). 1 ms effectively ACKs
#: immediately; bulk transfers are unaffected either way (streams are governed by the
#: ACK-every-other-segment rule, not the timer — measured 38-39 MB/s at 1/10/100 ms alike).
ACK_DELAY_MS = 1


def throughput_sysctls() -> dict[str, int]:
    """The ``stack.init(sysctls=...)`` entries that tune the tunnel for bulk transfer and latency.

    These ride pmd-pytcp's public sysctls: ``tcp.rcv_wnd_max`` raises the advertised receive
    window for fast downloads; ``tcp.delayed_ack.delay_ms`` drops the delayed-ACK timer so
    interactive request/response services are not stalled by it (:data:`ACK_DELAY_MS`);
    ``net.default.rx_cksum_validate`` turns off the software RX checksum pass (the tunnel is
    AEAD-authenticated, so the RFC 1071 checksum only re-verifies bytes that cannot have been
    corrupted) — measured ~+35% bulk-download throughput on an iOS 17+ DSC fetch.

    Host->device segment sizing is dynamic: RFC 4821/8899 PLPMTUD (``tcp.mtu_probing`` = 2)
    starts every connection at the proven-safe 1340-byte send MSS (``tcp.base_mss`` =
    :data:`BASE_MSS_SEED`) and raises it only through packet sizes the device has actually
    ACKed, so each device/transport converges to its own real forwarding limit with no
    hardcoded per-device size and a worst case equal to the old static 1340 cap.

    Every knob here is guaranteed by the pmd-pytcp version floor in pyproject.toml — no
    capability probing.
    """
    return {
        "tcp.rcv_wnd_max": MAX_RECV_WINDOW,
        "tcp.delayed_ack.delay_ms": ACK_DELAY_MS,
        "tcp.rto.min_ms": MIN_RTO_MS,
        "tcp.default.mtu_probing": 2,
        "tcp.default.base_mss": BASE_MSS_SEED,
        "tcp.plpmtud.default.probe_timer_ms": PROBE_TIMER_MS,
        # Software RX-checksum offload: every packet reaching the stack came through the
        # AEAD-authenticated tunnel and an in-memory socketpair, so the RFC 1071 checksum
        # verifies RAM. TX checksums stay on (the device kernel verifies them).
        "net.default.rx_cksum_validate": False,
    }


#: Datagram socketpair buffer, sized to hold a burst of a full send window of packets. Only the
#: outbound (stack -> device) direction rides the socketpair; inbound frames are handed to the
#: stack directly (:meth:`UserspaceTun.write`).
SOCKET_BUFFER_SIZE = 6 * 1024 * 1024

#: How long the device may stay silent after the host's last outbound packet before
#: :class:`UserspaceTun` nudges it with one ICMPv6 echo. After a burst, the device's
#: CoreDeviceProxy can hold packets it has already received until another host packet arrives.
#: Without a nudge, that is the TCP loss probe, which fires after twice the smoothed RTT. Each
#: wait is then measured as RTT, so the next probe comes later, until an upload stalls for good.
#: A healthy device answers within a few ms; the timer fires 1-2 periods after the last packet.
NUDGE_DELAY = 0.02

#: Read/relay chunk size for the dial-plane bridge.
_CHUNK = 65536

#: Send/receive buffer of both ends of a relay socketpair. macOS defaults them to 8 KiB
#: (net.local.stream.sendspace/recvspace), so each event-loop pass moved only 8 KiB from the stack to
#: the service: device->host streams capped at ~6-9 MB/s with the loop idle, the device's data piled
#: up in the stack until its receive window closed. Measured on a kdebug trace: 256 KiB, 1 MiB and
#: 4 MiB all reach ~80 MB/s, the same as the kernel tunnel.
RELAY_SOCKET_BUFFER_SIZE = 1024 * 1024

#: pmd3's per-OS tun loopback header (macOS: b"\x00\x00\x00\x1e" = AF_INET6).
LOOPBACK_HEADER = get_os_utils().loopback_header


class _AsyncPytcpSocket(Protocol):
    """The async surface pmd-pytcp stack sockets actually expose at runtime.

    pmd-pytcp's public ``socket`` class types ``connect``/``send``/``recv``/``sendto`` as
    synchronous placeholders (they raise ``NotImplementedError`` on the base and are overridden as
    coroutines on the concrete stack sockets), so the awaited calls in this module type-check
    against this protocol rather than the base class."""

    async def connect(self, address: tuple[str, int]) -> None: ...

    async def send(self, data: bytes) -> int: ...

    async def recv(self, bufsize: int = ...) -> bytes: ...

    async def sendto(self, data: bytes, address: tuple[str, int]) -> None: ...

    def bind(self, address: tuple[str, int]) -> None: ...

    def getsockname(self) -> tuple[str, int]: ...

    def shutdown(self, how: int) -> None: ...

    def close(self) -> None: ...

    @property
    def state(self) -> Any: ...


#: How long teardown waits for the stack to emit the FINs of closed relay connections.
_FIN_EMIT_TIMEOUT = 0.25
#: Once emitted, how long the FINs get to travel through the tunnel transport before it closes.
_FIN_EGRESS_GRACE = 0.02
#: Session states in which the stack has not yet sent our FIN.
_FIN_UNSENT_STATES = frozenset({"SYN_RCVD", "ESTABLISHED", "CLOSE_WAIT"})


def _fin_unsent(psock: _AsyncPytcpSocket) -> bool:
    return getattr(getattr(psock, "state", None), "name", None) in _FIN_UNSENT_STATES


def _mac_to_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


def _eth_header(dst_mac: str, src_mac: str) -> bytes:
    return _mac_to_bytes(dst_mac) + _mac_to_bytes(src_mac) + struct.pack("!H", _ETH_IPV6)


#: Hot-path constants: the (fixed) Ethernet header prepended to every inbound packet, and the
#: EtherType bytes checked on every outbound frame — precomputed so the per-packet paths do no
#: string parsing / struct packing.
_ETH_HDR_TO_STACK = _eth_header(_STACK_MAC, _PEER_MAC)
_ETH_IPV6_BYTES = struct.pack("!H", _ETH_IPV6)
_ETH_HDR_TO_PEER = _eth_header(_PEER_MAC, _STACK_MAC)


def _icmp6_echo_request(src: str, dst: str) -> bytes:
    """A complete IPv6 ICMPv6 echo request (RFC 4443 §4.1) from ``src`` to ``dst``."""
    src_bytes = ipaddress.IPv6Address(src).packed
    dst_bytes = ipaddress.IPv6Address(dst).packed
    body = struct.pack("!BBHHH", 128, 0, 0, 0x706D, 0) + b"pmd3"
    pseudo_header = src_bytes + dst_bytes + struct.pack("!IxxxB", len(body), 58)
    data = pseudo_header + body
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    body = body[:2] + struct.pack("!H", ~total & 0xFFFF) + body[4:]
    return struct.pack("!IHBB", 0x60000000, len(body), 58, 64) + src_bytes + dst_bytes + body


def _grow_relay_buffers(sock: Any) -> None:
    """Raise an AF_UNIX relay socket's buffers to :data:`RELAY_SOCKET_BUFFER_SIZE` (no-op for other families)."""
    if sock is None or sock.family != getattr(socket, "AF_UNIX", None):
        return
    for option in (socket.SO_SNDBUF, socket.SO_RCVBUF):
        with suppress(OSError):
            sock.setsockopt(socket.SOL_SOCKET, option, RELAY_SOCKET_BUFFER_SIZE)


def _packet_socketpair() -> tuple[socket.socket, socket.socket]:
    """A connected datagram socket pair preserving packet boundaries (one send == one recv).
    Unix uses an AF_UNIX SOCK_DGRAM socketpair; Windows (no such socketpair) uses a connected
    localhost UDP pair."""
    try:
        return socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    except (AttributeError, OSError):
        a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        a.connect(b.getsockname())
        b.connect(a.getsockname())
        return a, b


class UserspaceTun:
    """Tunnel interface backed by a PyTCP L2 stack — the userspace stand-in for
    ``pytun_pmd3.TunTapDevice`` (same ``mtu``/``addr`` attributes and ``write`` call; ``up`` and
    ``close`` are coroutines and reads go through ``async_read``, which
    :meth:`RemotePairingTunnel.start_tunnel` / ``tun_read_task`` handle).

    PyTCP's stack is a process-global singleton, so one tunnel per process is supported
    (the normal case)."""

    def __init__(self, interface_name: str = "utun-userspace") -> None:
        self.name = interface_name
        self._mtu = 1500
        self._addr: Optional[str] = None
        self._ifidx: Optional[int] = None
        self._closed = False
        self._link: Optional[LinkApi] = None
        # Device-silence watchdog (see NUDGE_DELAY): _last_tx is the loop time of the last
        # outbound batch; _rx_since_tx is set by every inbound packet, cleared by every batch.
        self._nudge_frame: Optional[bytes] = None
        self._nudge_timer: Optional[asyncio.TimerHandle] = None
        self._last_tx = 0.0
        self._rx_since_tx = False
        self._peer, self._pend = _packet_socketpair()
        for s in (self._peer, self._pend):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER_SIZE)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER_SIZE)
        # async_read runs on the event loop (loop.sock_recv), so this end may not block it.
        self._peer.setblocking(False)

    # --- TunTapDevice-compatible surface ---
    @property
    def mtu(self) -> int:
        return self._mtu

    @mtu.setter
    def mtu(self, value: int) -> None:
        self._mtu = int(value)

    @property
    def addr(self) -> Optional[str]:
        return self._addr

    @addr.setter
    def addr(self, address: str) -> None:
        self._addr = address

    async def up(self) -> None:
        self._mtu = min(self._mtu, INTERFACE_MTU)

        if not getattr(stack, "_pmd3_inited", False):
            # accept_dad off (point-to-point link, no DAD peer) + the throughput sysctls
            # (public PyTCP knobs; omitted automatically on a PyTCP too old to have them).
            sysctls = {"icmp6.default.accept_dad": 0, **throughput_sysctls()}
            stack.init(sysctls=sysctls)
            stack._pmd3_inited = True  # type: ignore[attr-defined]
        register_interface_fd(self._pend)
        self._ifidx = stack.add_interface(
            fd=self._pend.fileno(),
            layer=InterfaceLayer.L2,
            mac_address=MacAddress(_STACK_MAC),
            mtu=self._mtu,
            ip6_support=True,
            ip6_host=Ip6IfAddr(f"{self._addr}/64"),
            ip6_lla_autoconfig=True,
            ip6_gua_autoconfig=False,
            ip4_support=False,
        )
        self._link = stack.link.interface(self._ifidx)
        await stack.start()  # pyright: ignore[reportGeneralTypeIssues]  # pmd-pytcp types start() as sync; it is a coroutine at runtime
        # The interface address is installed by the stack's own tasks shortly AFTER start()
        # returns; until it lands, source-address selection finds no local host and a stack
        # connect fails with gaierror. Today the dial plane's relay hop happens to
        # add enough event-loop round trips to win that race, but nothing guarantees it — and
        # an embedder calling connect_tcp() right after aopen() has no such slack. The tun is
        # not "up" until its address is actually usable, so wait for it (yielding, not
        # sleeping: the install normally lands within a loop tick or two).
        target = Ip6Address(self._addr)
        deadline = asyncio.get_running_loop().time() + 5
        while not any(host.address == target for host in stack.local_ip6_hosts()):
            if asyncio.get_running_loop().time() > deadline:
                raise PyMobileDevice3Exception(
                    f"The userspace tunnel address {self._addr} was not assigned within 5 seconds."
                )
            await asyncio.sleep(0)
        logger.debug("userspace tunnel up: pytcp L2 iface=%s addr=%s/64 mtu=%s", self._ifidx, self._addr, self._mtu)

    def set_peer(self, device_addr: str) -> None:
        """Install a static neighbor for the device (point-to-point; skips ND)."""
        assert self._ifidx is not None
        stack.neighbor.interface(self._ifidx).add(ip=Ip6Address(device_addr), mac=MacAddress(_PEER_MAC))
        assert self._addr is not None
        self._nudge_frame = _ETH_HDR_TO_PEER + _icmp6_echo_request(self._addr, device_addr)

    def write(self, data: bytes) -> None:
        # inbound (device -> stack): strip pmd3 loopback header, add Ethernet, and hand the frame
        # straight to the stack, which runs on this event loop. Sending it through the socketpair
        # instead is bounded by its kernel buffer (net.core.rmem_max without root on Linux,
        # ~416 KiB), which a burst from the device overflows: the dropped packets then stall the
        # connection on retransmission timeouts.
        self._rx_since_tx = True
        if self._link is None:  # not up yet, or closed
            return
        ipv6 = data[len(LOOPBACK_HEADER) :] if data[: len(LOOPBACK_HEADER)] == LOOPBACK_HEADER else data
        self._link.receive_frame(_ETH_HDR_TO_STACK + ipv6)

    async def async_read(self) -> bytes:
        # outbound (stack -> device): await an Ethernet frame off the stack's socketpair and
        # return its raw IPv6 payload (no loopback header — tun_read_task checks the version
        # nibble). stop_tunnel() ends tun_read_task by cancelling it before close() releases the
        # socketpair: closing a socket under a pending sock_recv() would not wake it.
        while not self._closed:
            frame = await asyncio.get_running_loop().sock_recv(self._peer, 65535)
            if len(frame) < 14 or frame[12:14] != _ETH_IPV6_BYTES:
                continue
            return frame[14:]
        return b""

    async def async_read_batch(self) -> list[bytes]:
        """Await at least one outbound frame, then greedily drain every further frame already
        queued on the socketpair, returning their raw IPv6 payloads in arrival order.

        One event-loop wakeup services a whole egress burst — the userspace counterpart of the
        kernel tun's ``_tun_read_loop_via_reader`` batch-drain. Paying a loop reschedule per
        MSS-sized packet caps uploads at a few thousand packets/s, because the same loop also
        runs the pytcp stack. ``stop_tunnel()`` ends ``tun_read_task`` by cancelling it before
        ``close()`` releases the socketpair (closing a socket under a pending ``sock_recv()`` would
        not wake it)."""
        frame = await asyncio.get_running_loop().sock_recv(self._peer, 65535)
        packets: list[bytes] = []
        nudge_only = True
        while True:
            if len(frame) > 14 and frame[12:14] == _ETH_IPV6_BYTES:
                packets.append(frame[14:])
                if nudge_only and frame != self._nudge_frame:
                    nudge_only = False
            try:
                frame = self._peer.recv(65535)
            except (BlockingIOError, InterruptedError):
                break
        if not nudge_only:
            loop = asyncio.get_running_loop()
            self._last_tx = loop.time()
            self._rx_since_tx = False
            if self._nudge_timer is None and self._nudge_frame is not None and not self._closed:
                self._nudge_timer = loop.call_at(self._last_tx + NUDGE_DELAY, self._on_nudge_timer)
        return packets

    def _on_nudge_timer(self) -> None:
        # Nudge once if the device has said nothing for NUDGE_DELAY after the host's last
        # outbound packet; while the host keeps sending, move the deadline along with it.
        self._nudge_timer = None
        if self._closed or self._nudge_frame is None or self._rx_since_tx:
            return
        deadline = self._last_tx + NUDGE_DELAY
        loop = asyncio.get_running_loop()
        if loop.time() < deadline:
            self._nudge_timer = loop.call_at(deadline, self._on_nudge_timer)
            return
        # Queue it on the stack's end so it leaves through tun_read_task like any outbound
        # packet. The nudge's own batch does not re-arm the timer, so an unanswered nudge
        # is sent once.
        with suppress(OSError):
            self._pend.send(self._nudge_frame)

    async def connect_tcp(self, addr: str, port: int) -> _AsyncPytcpSocket:
        """Open a PyTCP TCP socket connected to (addr, port) over this stack."""
        s = cast(_AsyncPytcpSocket, pytcp_socket(AF_INET6, SOCK_STREAM))
        await s.connect((addr, port))
        return s

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._link = None
        if self._nudge_timer is not None:
            self._nudge_timer.cancel()
            self._nudge_timer = None
        # Stop the stack first (clean teardown against live fds: loop readers/writers are
        # removed, worker tasks cancelled and awaited), then release the socketpair. No
        # thread-wakeup gymnastics remain — the pure-asyncio stack has nothing parked off-loop.
        try:
            await stack.stop()  # pyright: ignore[reportGeneralTypeIssues]  # pmd-pytcp types stop() as sync; it is a coroutine at runtime
        except Exception:
            logger.debug("error stopping pytcp stack", exc_info=True)
        finally:
            # Clear the init marker even when stop() raised: a later open->close->open cycle
            # must re-run stack.init() rather than reuse a half-stopped stack.
            stack._pmd3_inited = False  # type: ignore[attr-defined]
        unregister_interface_fd(self._pend)
        for s in (self._peer, self._pend):
            with suppress(Exception):
                s.close()


class UserspaceDialPlane:
    """Provides an ``asyncio.open_connection``-compatible :meth:`dial` that bridges device-bound
    connections to PyTCP sockets.

    Each dial is a ``socket.socketpair()``: the caller gets one end, a relay task pumps the other
    against a PyTCP socket. There is no listener, so no other process can ever reach the device's
    services through the relay, and nothing depends on how the platform completes a connect
    (iSH's AF_UNIX connect blocks until accept, which deadlocked a same-loop listener, #2068).
    The caller still gets a real socket, as ``ServiceConnection`` requires.

    Pass :meth:`dial` to ``RemoteServiceDiscoveryService(open_connection=...)`` so ONLY connections
    made through that RSD are relayed. This deliberately does NOT monkeypatch the process-global
    ``asyncio.open_connection``: a library consumer who establishes a userspace tunnel keeps the
    stdlib function untouched, so unrelated connections elsewhere in their process are unaffected.

    Use as an async context manager so the relays are torn down on exit."""

    def __init__(self, tun: UserspaceTun, device_addr: str) -> None:
        self._tun = tun
        self._device_addr = str(device_addr)
        self._relay_tasks: set[asyncio.Task[None]] = set()  # in-flight relays, cancelled on exit
        self._closing = False  # teardown began; no new relay may start
        self._closed_socks: set[_AsyncPytcpSocket] = set()  # closed, FIN not yet acknowledged

    async def __aenter__(self) -> UserspaceDialPlane:
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._closing = True
        # A relay parked on device traffic never finishes on its own (issue #1756), so cancel
        # them all. Cancelling here (instead of leaving orphan tasks for the loop's shutdown to
        # cancel) also guarantees each handler's psock cleanup runs while the stack is still
        # up, and that no relay task outlives the dial plane. Nothing can join _relay_tasks
        # after the first snapshot (_closing was set before any await in this method, and dial()
        # checks it in the await-free step that spawns a relay), but repeat the cancel a few
        # times anyway: on Python <= 3.11 a cancellation racing an inner future's completion can
        # be swallowed (the old wait_for behavior), and a survivor here would park __aexit__
        # forever.
        for _ in range(3):
            if not self._relay_tasks:
                break
            for task in list(self._relay_tasks):
                task.cancel()
            await asyncio.gather(*list(self._relay_tasks), return_exceptions=True)
        # close() only queues the FIN. The caller stops the stack right after this returns, so
        # without this wait the FIN of every connection closed just before teardown (a CLI
        # command's last service connection) never left, and the device kept the connection:
        # notification_proxy went on holding a notification state for a client long gone.
        # The device's ACK cannot be awaited: nothing is received any more at this point.
        if self._closed_socks:
            deadline = asyncio.get_running_loop().time() + _FIN_EMIT_TIMEOUT
            while any(_fin_unsent(psock) for psock in self._closed_socks):
                if asyncio.get_running_loop().time() > deadline:
                    break
                await asyncio.sleep(0.001)
            await asyncio.sleep(_FIN_EGRESS_GRACE)
        self._closed_socks.clear()

    async def _relay_handler(self, port: int, creader: asyncio.StreamReader, cwriter: asyncio.StreamWriter) -> None:
        try:
            psock = await self._tun.connect_tcp(self._device_addr, port)
        except Exception:
            logger.debug("relay connect_tcp(%s:%s) failed", self._device_addr, port, exc_info=True)
            cwriter.close()
            return
        except BaseException:
            # Cancellation (dial-plane teardown) while connecting: the accepted transport must
            # still be closed, or it stays attached to the relay server and __aexit__ hangs in
            # Server.wait_closed() (which waits for all attached connections since 3.12.1).
            cwriter.close()
            raise

        # Both pump directions are plain awaits on the same event loop the stack runs on: a
        # cancelled handler cancels the pumps at their await points, so nothing can stay
        # parked past teardown (the failure mode that used to require the rx-pump thread,
        # its 1 s poll and the daemon teardown thread — #1756).

        async def client_to_device() -> None:
            try:
                while True:
                    data = await creader.read(_CHUNK)
                    if not data:
                        break
                    await psock.send(data)
            except Exception:
                pass
            finally:
                # The client is gone — nothing in pymobiledevice3 half-closes its side
                # (every ServiceConnection teardown is a full close), so no device byte can
                # ever be delivered again. Fully close the pytcp socket: the FIN still goes
                # out (services that treat EOF as "finish and close" behave exactly as with
                # the previous SHUT_WR half-close), but the session is now ORPHANED, so a
                # device that neither answers nor FINs is reaped by pmd-pytcp's FIN_WAIT_2
                # orphan timer instead of pinning the session — and this handler — forever.
                # A mere half-close kept the socket open (a reader existed: device_to_client)
                # and the reaper is deliberately orphan-only, so abandoned relays accumulated
                # for the tunnel's lifetime (measured: 24 of 30 abandoned service connections
                # parked at psock.recv() until teardown). pmd-pytcp >= 0.3.4 wakes the pending
                # recv() on the session's death, letting the whole handler finish promptly.
                with suppress(Exception):
                    psock.close()

        async def device_to_client() -> None:
            try:
                while True:
                    data = await psock.recv(_CHUNK)
                    if not data:
                        break
                    cwriter.write(data)
                    await cwriter.drain()
            except Exception:
                pass
            finally:
                # Mirror of the half-close above: the device's EOF must reach the client, or
                # client_to_device keeps waiting on a client that has no reason to close.
                with suppress(Exception):
                    if cwriter.can_write_eof():
                        cwriter.write_eof()

        try:
            await asyncio.gather(client_to_device(), device_to_client())
        finally:
            with suppress(Exception):
                cwriter.close()
            # Socket teardown is sync and loop-safe now (no FSM lock to wedge on — the whole
            # stack runs on this loop).
            with suppress(Exception):
                psock.shutdown(SHUT_RDWR)
            with suppress(Exception):
                psock.close()
            self._closed_socks = {sock for sock in self._closed_socks if _fin_unsent(sock)}
            self._closed_socks.add(psock)

    async def dial(self, host: Optional[str] = None, port: Optional[int] = None, **kwargs: Any):
        """``asyncio.open_connection``-compatible dialer passed to the RSD via ``open_connection=``.

        Connections to the device's tunnel address are relayed through the userspace stack;
        everything else falls through to the stdlib ``asyncio.open_connection`` unchanged."""
        if host is not None and str(host) == self._device_addr:
            assert port is not None
            if self._closing:
                raise ConnectionError("userspace dial plane is closed")
            client, relay = socket.socketpair()
            _grow_relay_buffers(client)
            _grow_relay_buffers(relay)
            writer: Optional[asyncio.StreamWriter] = None
            try:
                reader, writer = await asyncio.open_connection(sock=client, **kwargs)
                creader, cwriter = await asyncio.open_connection(sock=relay)
            except BaseException:
                if writer is not None:
                    writer.close()
                client.close()
                relay.close()
                raise
            if self._closing:
                # Teardown began while the streams were being set up.
                writer.close()
                cwriter.close()
                raise ConnectionError("userspace dial plane is closed")
            task = asyncio.create_task(self._relay_handler(port, creader, cwriter), name=f"userspace-relay-{port}")
            self._relay_tasks.add(task)
            task.add_done_callback(self._relay_tasks.discard)
            # A relay cancelled before its first step never runs its own cleanup.
            task.add_done_callback(lambda _: cwriter.close())
            return reader, writer
        return await asyncio.open_connection(host, port, **kwargs)


# --- high-level in-process establishment (the no-root RSD path) --------------------------

#: The userspace tunnel active in this process, or None. PyTCP's stack is a process-global
#: singleton, so at most one exists; :class:`UserspaceRsdTunnel` sets this on open and clears
#: it on close. Device-initiated stream code (``screen_stream``) reads it through
#: :func:`userspace_stack_addr` / :data:`USERSPACE_ACTIVE` without holding a handle.
_active_tunnel: Optional[UserspaceRsdTunnel] = None

#: True while a userspace tunnel is active in this process. Mirrors ``_active_tunnel is not None``
#: (kept as a plain flag so callers can read it as an attribute).
USERSPACE_ACTIVE = False


def userspace_stack_addr() -> Optional[str]:
    """The host-side stack address on the active userspace tunnel (what a device should stream
    to), or None when no userspace tunnel is active."""
    if _active_tunnel is not None and _active_tunnel.tun is not None:
        return _active_tunnel.tun.addr
    return None


class UserspaceUdp:
    """An async UDP socket on the userspace pytcp stack.

    Device-initiated AV streams (serve-web/serve-vnc RTP) push UDP to a host endpoint. Over the
    userspace tunnel that endpoint must live on the pytcp stack — a host kernel socket is
    unreachable from the device. This binds a pytcp UDP socket on the stack address and presents
    the recv/sendto surface ``screen_stream`` needs. The pure-asyncio stack queues datagrams on
    the socket itself and ``recv`` is awaited directly — no reader thread, no relay queue.
    """

    def __init__(self) -> None:
        addr = userspace_stack_addr()
        if addr is None:
            raise PyMobileDevice3Exception("The userspace tunnel is not active.")
        self._sock = cast(_AsyncPytcpSocket, pytcp_socket(AF_INET6, SOCK_DGRAM))
        self._sock.bind((addr, 0))
        bound = self._sock.getsockname()
        self._local_ip, self._port = bound[0], bound[1]

    @property
    def local_ip(self) -> str:
        return self._local_ip

    @property
    def port(self) -> int:
        return self._port

    async def recv(self, bufsize: int = 65535) -> bytes:
        return await self._sock.recv(bufsize)

    async def sendto(self, data: bytes, ip: str, port: int) -> None:
        await self._sock.sendto(data, (ip, port))

    def close(self) -> None:
        with suppress(Exception):
            self._sock.close()


class TunnelProvider(NamedTuple):
    """What a :class:`UserspaceRsdTunnel` builds its tunnel from. The tunnel owns both and closes them on
    teardown."""

    #: Opens the tunnel: a connected ``CoreDeviceTunnelProxy`` or ``RemotePairingTunnelService``.
    service: tunnel_service.StartTcpTunnel
    #: The lockdown connection ``service`` rides on, kept open as long as the tunnel; ``None`` when the
    #: service owns its own transport (RemotePairing).
    lockdown: Optional[LockdownClient] = None


#: Builds the :class:`TunnelProvider` of a :class:`UserspaceRsdTunnel` (see its ``provider_factory``).
TunnelProviderFactory = Callable[[], Awaitable[TunnelProvider]]


async def _create_no_root_tunnel_provider(
    serial: Optional[str], autopair: bool, remotepairing_fallback: bool = True
) -> TunnelProvider:
    """Pick a tunnel provider that needs no root, mirroring ``remote start-tunnel``'s family:

    * iOS 17.4+ over USB: :class:`~pymobiledevice3.remote.tunnel_service.CoreDeviceTunnelProxy`
      (the ``com.apple.internal.devicecompute.CoreDeviceProxy`` lockdown service — no remoted).
    * iOS 17.0-17.3 / Wi-Fi: RemotePairing over bonjour
      (:func:`~pymobiledevice3.remote.tunnel_service.get_remote_pairing_tunnel_services`).

    The RSD/USB path (``get_core_device_tunnel_services``) is intentionally NOT attempted: it
    suspends remoted via :func:`stop_remoted`, which needs root on macOS — defeating the no-root
    purpose. Returns a :class:`TunnelProvider`; its lockdown is kept alive for the CoreDeviceProxy
    provider and is ``None`` for the RemotePairing one.

    ``remotepairing_fallback`` controls the pre-17.4 path: when ``True`` (default) a device with no
    CoreDeviceProxy service falls back to RemotePairing over bonjour; when ``False`` it raises
    :class:`UserspaceTunnelUnavailableError` immediately (used when the caller prefers to route such
    devices elsewhere, e.g. a kernel tunnel). Either way, a device that cannot be served no-root
    raises :class:`UserspaceTunnelUnavailableError`.
    """
    lockdown = await create_using_usbmux(serial=serial, autopair=autopair)
    try:
        return TunnelProvider(await tunnel_service.CoreDeviceTunnelProxy.create(lockdown), lockdown)
    except InvalidServiceError:
        # iOS < 17.4 has no CoreDeviceProxy lockdown service.
        await lockdown.close()
        if not remotepairing_fallback:
            raise UserspaceTunnelUnavailableError(
                "No-root userspace tunnel unavailable: the device has no CoreDeviceProxy service "
                "(needs iOS 17.4+) and the RemotePairing fallback was disabled."
            ) from None
        logger.info("CoreDeviceProxy unavailable (iOS < 17.4); falling back to RemotePairing over bonjour")
    except BaseException:
        await lockdown.close()
        raise

    # Ask for the device we just handshook with over USB, not for whoever answers first. The
    # handshake names it even when the caller did not (``serial`` is None for a single attached
    # device), and without a name every paired device on the network is contacted: ``services[0]``
    # could then be a different phone than the command targeted, while the rest are built and never
    # closed. Naming it also lets the browse stop at the first match instead of running to the
    # bonjour timeout.
    services = await tunnel_service.get_remote_pairing_tunnel_services(
        udid=serial or lockdown.udid, first_address_only=True
    )
    if not services:
        raise UserspaceTunnelUnavailableError(
            "No-root userspace tunnel unavailable: the device exposes no CoreDeviceProxy lockdown "
            "service (needs iOS 17.4+) and no RemotePairing service was found over bonjour. Enable "
            "Wi-Fi for the device and host on the same network, or run a privileged kernel tunnel via "
            "`pymobiledevice3 remote tunneld`."
        )
    return TunnelProvider(services[0])


#: Bonjour window for an explicit RemotePairing lookup. The browse stops at the named device's first answer,
#: so the window is only sat out when the device is away.
REMOTEPAIRING_BONJOUR_TIMEOUT = 5.0

#: The port RemotePairing usually listens on, for a device reached at a given address instead of over bonjour.
REMOTEPAIRING_DEFAULT_PORT = 49152
#: Connect timeout for such a device. Unlike an address bonjour just announced, it may be asleep or behind a
#: network that drops the connection attempt rather than refusing it.
REMOTEPAIRING_CONNECT_TIMEOUT = 5.0


def _resolve_remotepairing_record(serial: Optional[str], browse: bool = True) -> str:
    """The RemotePairing record ``--remotepairing`` targets, checked before anything is sent.

    ``serial`` is the identifier the record is stored under (``remote_<id>.plist``): the pairing
    identifier for a device paired over the network with ``remote pair``, the UDID for one paired
    over USB. It may be left out when there is a single record. The record needs the device's altIRK only to
    ``browse`` bonjour for it.
    """
    record_identifiers = sorted(set(iter_remote_paired_identifiers()))
    if not record_identifiers:
        raise UserspaceTunnelUnavailableError(
            "--remotepairing found no RemotePairing record; pair the device first with `pymobiledevice3 remote pair`."
        )
    if serial is None and len(record_identifiers) == 1:
        serial = record_identifiers[0]
    if serial not in record_identifiers:
        known = ", ".join(record_identifiers)
        reason = (
            "several RemotePairing records exist, so --remotepairing needs --udid to name one"
            if serial is None
            else f"no RemotePairing record is stored under {serial} (remote_<id>.plist)"
        )
        raise UserspaceTunnelUnavailableError(f"{reason}. Known record identifiers: {known}.")
    record = get_local_pairing_record(get_remote_pairing_record_filename(serial), get_home_folder())
    if record is None or (browse and tunnel_service.PEER_ALT_IRK_KEY not in record):
        # Without the altIRK the device's bonjour answers cannot be matched to the record.
        raise UserspaceTunnelUnavailableError(
            f"The RemotePairing record of {serial} predates altIRK recording, so --remotepairing cannot find the "
            "device over bonjour; delete the record and pair again (promptless over USB: "
            "`pymobiledevice3 lockdown remotepairing --pair`)."
        )
    return serial


async def _connect_remotepairing_record(
    record: str, address: Optional[tuple[str, int]] = None
) -> Optional[tunnel_service.RemotePairingTunnelService]:
    """Connect to the device of RemotePairing record ``record`` over the network, or ``None`` if it did not
    answer. Only that device is contacted, at one address: the given ``(host, port)``, within
    :data:`REMOTEPAIRING_CONNECT_TIMEOUT`, or the first one bonjour finds within
    :data:`REMOTEPAIRING_BONJOUR_TIMEOUT`."""
    if address is not None:
        try:
            return await tunnel_service.create_core_device_tunnel_service_using_remotepairing(
                record, address[0], address[1], connect_timeout=REMOTEPAIRING_CONNECT_TIMEOUT
            )
        except (ConnectionTerminatedError, asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
            return None
    services = await tunnel_service.get_remote_pairing_tunnel_services(
        bonjour_timeout=REMOTEPAIRING_BONJOUR_TIMEOUT, udid=record, first_address_only=True
    )
    return services[0] if services else None


async def _create_remotepairing_tunnel_provider(
    serial: Optional[str], address: Optional[tuple[str, int]] = None
) -> TunnelProvider:
    """Connect to the paired device ``serial`` names (see :func:`_resolve_remotepairing_record`), found
    advertising RemotePairing over bonjour.

    Only for an explicit request (``--remotepairing``): a usbmux miss never browses the network. A device
    that does not answer raises :class:`DeviceNotFoundError`, which ``--reconnect`` waits out; a missing or
    unusable record raises :class:`UserspaceTunnelUnavailableError` at once.
    """
    record = _resolve_remotepairing_record(serial, browse=address is None)
    service = await _connect_remotepairing_record(record, address)
    if service is None:
        where = f"at {address[0]}:{address[1]}" if address is not None else "(bonjour)"
        raise DeviceNotFoundError(
            record,
            f"{record} did not answer over RemotePairing {where}. Check that the device is awake and reachable.",
        )
    return TunnelProvider(service)


async def wait_for_remotepairing_device(serial: Optional[str], address: Optional[tuple[str, int]] = None) -> str:
    """Wait until the device ``serial`` names (see :func:`_resolve_remotepairing_record`) answers over
    RemotePairing and return its record identifier: the ``--reconnect`` wait for ``--remotepairing``, where
    usbmux never sees the device. A ``serial`` that names no usable record raises at once instead of waiting."""
    record = _resolve_remotepairing_record(serial, browse=address is None)
    while True:
        service = await _connect_remotepairing_record(record, address)
        if service is not None:
            await service.close()
            return record
        logger.debug("%s has not answered over RemotePairing yet; trying again", record)
        if address is not None:
            # A browse waits out its window, but a refused or unreachable address fails quickly
            await asyncio.sleep(RECONNECT_RETRY_INTERVAL_SECONDS)


class UserspaceRsdTunnel:
    """A no-root, in-process iOS 17+ RSD tunnel and its connected RSD, as one closeable handle.

    Replaces the kernel ``utun`` (which needs root/admin) with a pure-Python PyTCP stack, so the
    tunnel and every host-initiated developer service run as a normal user. Use it either way:

    Async context manager (closes automatically)::

        async with UserspaceRsdTunnel(serial=udid) as rsd:
            ...  # rsd is a connected RemoteServiceDiscoveryService

    Open / close handle::

        tunnel = UserspaceRsdTunnel(serial=udid)
        rsd = await tunnel.aopen()
        try:
            ...
        finally:
            await tunnel.aclose()

    ``serial`` selects the target device (``None`` => first USB device); ``autopair`` sets up the
    pairing on the fly if the device is not yet paired. Device selection (e.g. the CLI ``--udid`` /
    ``PYMOBILEDEVICE3_UDID`` resolution) and the usbmux socket location (incl. a remote usbmuxd)
    are resolved by the caller / usbmux layer, not here.

    Constraints:

    * **One tunnel per process.** PyTCP's stack is a process-global singleton; :meth:`aopen`
      raises if a userspace tunnel is already active. Not re-entrant or thread-safe.
    * **The device address is in-process only**, reachable only from this process's userspace
      stack — never by an external tool. The RSD reports this via
      :attr:`RemoteServiceDiscoveryService.is_in_process_tunnel`; don't hand its address to lldb.

    Host-initiated developer services all work. Device-initiated inbound UDP (the AV media streams
    behind ``display serve-web``) also works: the receiver is bound on the PyTCP stack via
    :class:`UserspaceUdp` and the stack address is advertised to the device, so its RTP terminates
    on the userspace stack instead of an unreachable host kernel socket.

    The tunnel provider is selected like ``remote start-tunnel`` but restricted to the root-free
    paths (see :func:`_create_no_root_tunnel_provider`): CoreDeviceTunnelProxy over lockdown on
    iOS 17.4+, falling back to RemotePairing over bonjour on iOS 17.0-17.3 / Wi-Fi.

    ``provider_factory`` replaces that selection: an async callable returning a
    :class:`TunnelProvider`, for a device the caller reaches itself (e.g. a
    :class:`~pymobiledevice3.remote.tunnel_service.RemotePairingTunnelService` connected to a known
    address over a VPN, where bonjour does not reach). The tunnel closes the provider's service and
    lockdown on teardown. With ``provider_factory`` set, ``autopair`` and ``remotepairing_fallback``
    are ignored and ``serial`` no longer selects the device: the factory alone decides which device
    the tunnel reaches.

    ``remotepairing=True`` skips usbmux and reaches a network-paired device through RemotePairing, found
    over bonjour (see :func:`_create_remotepairing_tunnel_provider`) — the route for a device with no USB
    connection, such as an Apple TV. ``serial`` then names the RemotePairing record. ``remotepairing_address``
    connects to the device at that ``(host, port)`` instead of browsing for it, and implies ``remotepairing``.
    """

    def __init__(
        self,
        serial: Optional[str] = None,
        autopair: bool = True,
        remotepairing_fallback: bool = True,
        provider_factory: Optional[TunnelProviderFactory] = None,
        remotepairing: bool = False,
        remotepairing_address: Optional[tuple[str, int]] = None,
    ) -> None:
        self.provider_factory = provider_factory
        self.serial = serial
        self.autopair = autopair
        self.remotepairing_fallback = remotepairing_fallback
        self.remotepairing = remotepairing or remotepairing_address is not None
        self.remotepairing_address = remotepairing_address
        self.rsd: Optional[RemoteServiceDiscoveryService] = None
        self.tun: Optional[UserspaceTun] = None
        self._exit_stack: Optional[AsyncExitStack] = None
        self._transport_watcher: Optional[asyncio.Task[None]] = None

    async def aopen(self) -> RemoteServiceDiscoveryService:
        """Establish the tunnel and return the connected RSD. Idempotent on this handle; raises
        :class:`PyMobileDevice3Exception` if another userspace tunnel is already active."""
        global _active_tunnel, USERSPACE_ACTIVE
        if self.rsd is not None:
            return self.rsd
        async with _lifecycle_lock():
            return await self._aopen_locked()

    async def _aopen_locked(self) -> RemoteServiceDiscoveryService:
        global _active_tunnel, USERSPACE_ACTIVE
        if _active_tunnel is not None:
            raise PyMobileDevice3Exception(
                "A userspace tunnel is already active in this process; only one userspace tunnel per "
                "process is supported."
            )
        # pmd-pytcp presence was proven at import time (this module imports it at module level;
        # cli_common imports us inside a try/except that falls back to the kernel tunnel when that
        # fails). Select the userspace tun via the factory flag — no class is monkeypatched;
        # RemotePairingTunnel.start_tunnel() consults create_tun_device().
        tunnel_service.USE_USERSPACE_TUNNEL = True
        # Every resource is registered on one AsyncExitStack so aclose() unwinds them in LIFO
        # order; a failure mid-setup unwinds whatever was already acquired.
        stack = AsyncExitStack()
        try:
            if self.provider_factory is not None:
                provider = await self.provider_factory()
            elif self.remotepairing:
                provider = await _create_remotepairing_tunnel_provider(self.serial, self.remotepairing_address)
            else:
                provider = await _create_no_root_tunnel_provider(
                    self.serial, self.autopair, self.remotepairing_fallback
                )
            stack.push_async_callback(provider.service.close)
            if provider.lockdown is not None:
                stack.push_async_callback(provider.lockdown.close)
            tunnel_result = await stack.enter_async_context(provider.service.start_tcp_tunnel())
            # In the userspace path create_tun_device() always builds a UserspaceTun (the factory
            # flag is set above), so the loosely-typed client.tun is narrowed here.
            self.tun = cast(UserspaceTun, tunnel_result.client.tun)
            self.tun.set_peer(tunnel_result.address)
            dial_plane = await stack.enter_async_context(UserspaceDialPlane(self.tun, tunnel_result.address))
            # Inject the relay dialer into THIS rsd only (no global asyncio.open_connection patch),
            # so a library consumer's other connections in the same process stay on the stdlib default.
            rsd = RemoteServiceDiscoveryService(
                (tunnel_result.address, tunnel_result.port),
                open_connection=dial_plane.dial,
                auxiliary_metadata=tunnel_result.auxiliary_metadata,
            )
            stack.push_async_callback(rsd.close)
            await rsd.connect()
        except BaseException:
            await stack.aclose()
            tunnel_service.USE_USERSPACE_TUNNEL = False
            self.tun = None
            raise

        self._exit_stack = stack
        self.rsd = rsd
        _active_tunnel = self
        USERSPACE_ACTIVE = True
        self._transport_watcher = asyncio.create_task(
            self._watch_transport_closed(tunnel_result.client),
            name=f"userspace-tunnel-transport-watcher-{tunnel_result.address}",
        )
        logger.debug("userspace RSD established (no root): %s rsd_port=%s", tunnel_result.address, tunnel_result.port)
        return rsd

    async def _watch_transport_closed(self, client: tunnel_service.RemotePairingTunnel) -> None:
        """Tear the tunnel down when its outer transport dies (e.g. the USB cable is pulled:
        usbmuxd closes the CoreDeviceProxy connection and the transport read task just ends).

        Without this nothing wakes the pytcp sessions or the relay handlers — every in-flight
        service read parks forever. Keep-alive cannot cover it: a relay's peer is this very
        process, so loopback probes are always answered no matter what happened to the device.
        Closing the dial plane cancels the relay handlers, which surfaces EOF/connection errors
        to all blocked callers.

        Cancellation of this task is an orderly shutdown, never a disconnect: aclose() cancels
        it, and so does asyncio.run() tearing down the loop when an embedder returns with the
        tunnel still open. wait_closed() suppresses the read task's CancelledError, which would
        also swallow ours, so it runs in its own task and a cancellation of this one is caught
        here instead of being mistaken for a dead transport."""
        closed = asyncio.create_task(client.wait_closed())
        try:
            await asyncio.wait({closed})
        except asyncio.CancelledError:
            closed.cancel()
            if self._exit_stack is not None:
                # Loop shutdown with the tunnel still open: release it quietly, as aclose() would.
                with suppress(Exception):
                    await self.aclose()
            raise
        if not closed.cancelled() and closed.exception() is not None:
            logger.debug("transport wait_closed() failed", exc_info=closed.exception())
        if self._exit_stack is None:
            return  # normal aclose() already ran
        logger.warning("userspace tunnel transport closed (device disconnected?); tearing down")
        try:
            await self.aclose()
        except Exception:
            # This task is fire-and-forget and it runs exactly when unwinding is most likely
            # to raise (the transport just died under the RSD); an unhandled exception here
            # would only surface as "Task exception was never retrieved" at GC.
            logger.warning("userspace tunnel teardown after transport death failed", exc_info=True)

    async def aclose(self) -> None:
        """Tear down the tunnel and its RSD, releasing every resource in LIFO order and restoring
        the kernel-tunnel factory default. Idempotent.

        After this returns, no background thread remains blocked (closing the tun wakes the parked
        reader), so the process can exit normally.

        Serialized with the transport watcher's teardown: an explicit aclose() during the
        watcher's unwind (device just disconnected) waits for that unwind instead of
        returning while resources are still being released — so aclose() returning means the
        process-global pytcp stack is really stopped and a new tunnel may be opened."""
        global _active_tunnel, USERSPACE_ACTIVE
        async with _lifecycle_lock():
            if self._exit_stack is None:
                return
            stack, self._exit_stack = self._exit_stack, None
            watcher, self._transport_watcher = self._transport_watcher, None
            if watcher is not None and watcher is not asyncio.current_task():
                # The watcher is parked in wait_closed() (it cannot be mid-aclose: that path
                # holds this lock) — safe to cancel.
                watcher.cancel()
            self.rsd = None
            self.tun = None
            if _active_tunnel is self:
                _active_tunnel = None
                USERSPACE_ACTIVE = False
                tunnel_service.USE_USERSPACE_TUNNEL = False
            await stack.aclose()

    #: ``open``/``close`` are aliases for :meth:`aopen`/:meth:`aclose` (still awaitable).
    open = aopen
    close = aclose

    async def __aenter__(self) -> RemoteServiceDiscoveryService:
        return await self.aopen()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.aclose()


_lifecycle_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = weakref.WeakKeyDictionary()


def _lifecycle_lock() -> asyncio.Lock:
    """The lock serializing every open/close transition of the process-global pytcp stack.

    aopen() checks the singleton guard and publishes _active_tunnel on opposite sides of the
    whole establishment, so without serialization two concurrent aopen() calls both pass the
    guard and drive the one stack at once (measured live: both handshakes die with
    IncompleteReadError and pmd-pytcp is left asserting "ARP Cache.start() called while a
    worker is still running"). It also serializes a new aopen() against a previous handle's
    still-unwinding teardown. One lock per event loop, created inside the loop (Python 3.9's
    primitives bind their loop at construction time)."""
    loop = asyncio.get_running_loop()
    lock = _lifecycle_locks.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _lifecycle_locks[loop] = lock
    return lock


#: Holds the CLI's tunnel for the process lifetime (closed at interpreter exit — the CLI has no
#: earlier teardown hook). Embedders hold their own UserspaceRsdTunnel.
_cli_tunnel: Optional[UserspaceRsdTunnel] = None


async def establish_userspace_rsd(
    serial: Optional[str] = None,
    autopair: bool = True,
    remotepairing_fallback: bool = True,
    remotepairing: bool = False,
    remotepairing_address: Optional[tuple[str, int]] = None,
) -> RemoteServiceDiscoveryService:
    """CLI convenience: establish a userspace tunnel, keep it alive, and return its connected RSD.

    Embedders should use :class:`UserspaceRsdTunnel` directly — it is a closeable handle / async
    context manager. This wrapper exists for the CLI, which has no teardown hook: it stashes the
    tunnel for the process lifetime and closes it at interpreter exit (a few ms).

    ``remotepairing_fallback=False`` makes a pre-17.4 device (no CoreDeviceProxy) raise
    :class:`UserspaceTunnelUnavailableError` instead of attempting RemotePairing, so the caller can
    route such devices elsewhere (the CLI uses this to fall back to ``tunneld``). ``remotepairing=True``
    reaches the device through RemotePairing over the network instead of USB, at ``remotepairing_address`` if
    given (see :class:`UserspaceRsdTunnel`).
    """
    global _cli_tunnel
    # In-process retry (the CLI re-runs main() with the userspace env var set after an
    # InvalidServiceError): reuse the live tunnel — PyTCP's stack is a process-global
    # singleton, so a second establishment can only fail.
    if (
        _cli_tunnel is not None
        and _cli_tunnel.rsd is not None
        and (serial is None or serial in (_cli_tunnel.serial, _cli_tunnel.rsd.udid))
    ):
        return _cli_tunnel.rsd
    tunnel = UserspaceRsdTunnel(
        serial=serial,
        autopair=autopair,
        remotepairing_fallback=remotepairing_fallback,
        remotepairing=remotepairing,
        remotepairing_address=remotepairing_address,
    )
    try:
        rsd = await tunnel.aopen()
    except PyMobileDevice3Exception:
        # Lost an establishment race (aopen serializes on the lifecycle lock, so by now the
        # winner has published): share its tunnel when it serves the requested device.
        # Binary parse errors are deliberately not caught: a malformed reply means this attempt
        # talked to the device and failed, not that another tunnel was already active.
        winner = _cli_tunnel or _active_tunnel
        if (
            winner is not None
            and winner.rsd is not None
            and (serial is None or serial in (winner.serial, winner.rsd.udid))
        ):
            return winner.rsd
        raise
    _cli_tunnel = tunnel
    atexit.register(_close_cli_tunnel_at_exit)
    return rsd


def _close_cli_tunnel_at_exit() -> None:
    """Close the CLI's process-lifetime tunnel at interpreter exit (bounded; measured ~3 ms on
    a healthy tunnel — the device gets a clean FIN instead of an abandoned session).

    This replaced a hard ``os._exit`` whose reasons no longer exist: the pure-asyncio stack
    has no threads that could park exit, and the CLI's persistent loop is abandoned rather
    than closed, so there is no pending-task GC noise to mute either. Registration is
    idempotent in effect: aclose() is."""
    if _cli_tunnel is None or _cli_tunnel.rsd is None:
        return
    try:
        loop = get_asyncio_loop()
        if loop.is_running():
            return  # exiting from inside the loop; nothing safe to run here
        loop.run_until_complete(asyncio.wait_for(_cli_tunnel.aclose(), timeout=3))
    except KeyboardInterrupt:
        # Ctrl-C again while the process is already exiting (the first one ended the command):
        # the user wants out now, so abandon the teardown instead of a traceback.
        logger.debug("closing the CLI tunnel at exit was interrupted")
    except Exception:
        logger.debug("closing the CLI tunnel at exit failed", exc_info=True)
