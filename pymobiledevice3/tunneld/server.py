import asyncio
import dataclasses
import importlib.resources
import json
import logging
import os
import signal
import sys
import time
import traceback
import urllib.parse
import warnings
from collections.abc import Awaitable
from contextlib import asynccontextmanager, suppress
from ssl import SSLEOFError
from typing import Any, Callable, Optional, Union

import requests

from pymobiledevice3.bonjour import browse_remoted
from pymobiledevice3.tunneld import ws_bridge

with warnings.catch_warnings():
    # Ignore: "Core Pydantic V1 functionality isn't compatible with Python 3.14 or greater."
    warnings.simplefilter("ignore", category=UserWarning)
    import fastapi

import uvicorn
from bytestruct import BinaryParseError, TruncatedDataError
from fastapi import FastAPI
from packaging.version import Version

import pymobiledevice3.resources
from pymobiledevice3 import usbmux
from pymobiledevice3.exceptions import (
    ConnectionFailedError,
    ConnectionFailedToUsbmuxdError,
    ConnectionTerminatedError,
    DeviceNotFoundError,
    FatalPairingError,
    GetProhibitedError,
    IncorrectModeError,
    InvalidServiceError,
    LockdownError,
    MuxException,
    NotPairedError,
    PairingError,
    PasswordRequiredError,
    QuicProtocolNotSupportedError,
    StreamClosedError,
)
from pymobiledevice3.lockdown import LockdownClient, create_using_usbmux, get_mobdev2_lockdowns
from pymobiledevice3.osu.os_utils import get_os_utils
from pymobiledevice3.remote.common import TunnelProtocol
from pymobiledevice3.remote.module_imports import start_tunnel
from pymobiledevice3.remote.remote_service_discovery import RSD_PORT, RemoteServiceDiscoveryService
from pymobiledevice3.remote.remotexpc import remoted_handshake_uuid
from pymobiledevice3.remote.tunnel_service import (
    CoreDeviceTunnelProxy,
    RemotePairingProtocol,
    RemotePairingTunnelService,
    TunnelResult,
    create_core_device_tunnel_service_using_rsd,
    get_remote_pairing_tunnel_services,
)
from pymobiledevice3.remote.utils import get_rsds, stop_remoted
from pymobiledevice3.tunneld.api import TUNNELD_DEFAULT_ADDRESS, is_loopback
from pymobiledevice3.tunneld.device_probe import DeviceProbe
from pymobiledevice3.utils import asyncio_print_traceback
from pymobiledevice3.utils import current_task_name as _current_task_name

logger = logging.getLogger(__name__)

REMOTEPAIRING_INTERVAL = 5
MOBDEV2_INTERVAL = 5

# USB monitor will periodically forget what interfaces it has seen
# and force a full rescan.  The value is number of iterations of the
# inner loop (which sleeps one second each) before blowing away the
# `previous_ips` cache (the host-address fallback).
USB_MONITOR_RESCAN_INTERVAL = 30
# First wait before retrying a USB device's RSD address whose tunnel attempt failed; it doubles up to
# USB_MONITOR_RESCAN_INTERVAL seconds.
USB_RSD_RETRY_INTERVAL = 2.0

USBMUX_INTERVAL = 2
OSUTILS = get_os_utils()

# Timeout for opening the TCP connection over the tunnel from the /connect websocket endpoint
CONNECT_TCP_TIMEOUT = 10

# Maximum concurrent /connect bridges
CONNECT_MAX_BRIDGES = 200

# Read chunk size used when proxying tunnel traffic over the /connect websocket endpoint
CONNECT_CHUNK_SIZE = 65536

# Application-specific websocket close codes (4000-4999) used by the /connect endpoint
WS_CLOSE_NO_TUNNEL = 4404
WS_CLOSE_CONNECT_FAILED = 4502

# Standard websocket close codes used by the /connect endpoint
WS_CLOSE_UNSUPPORTED_DATA = 1003
WS_CLOSE_TRY_AGAIN_LATER = 1013

# Total time the first tunneld of a federation gives an upstream to answer; each further hop gets
# proportionally less, so a tunneld gives up on a dead upstream before its own caller gives up on it.
# Half of it is for connecting, so a powered-off host is given up on sooner than a slow one. Must stay
# below the client's own LIST_TUNNELS_TIMEOUT.
_UPSTREAM_FETCH_TIMEOUT = 4.0

# Every federated listing request carries the number of upstream hops it may still traverse.
# Without it, tunnelds that register each other (A -> B -> A) recurse until the fetch timeouts
# unwind: the nesting spawns a growing tree of in-flight requests against the bounded
# to_thread executor, and the innermost fetches lose the race against their parents' timeouts,
# so a cycle drops the very listings it was meant to merge.
UPSTREAM_HOPS_HEADER = "x-tunneld-hops-remaining"
UPSTREAM_MAX_HOPS = 4

# How long a resolved "which upstream serves this UDID" answer is reused. A device session opens
# many service connections; re-listing every upstream for each one would add a round trip apiece.
_UPSTREAM_OWNER_TTL = 5.0

# Consecutive failures after which requests stop waiting for an upstream (one may be a lost packet),
# and how often it is then checked in the background until it answers again.
_UPSTREAM_MAX_FAILURES = 2
_UPSTREAM_PROBE_INTERVAL = 5.0

# The status page: a static file, which reads everything it shows from the HTTP API
STATUS_PATH = "/status"
STATUS_HTML = (importlib.resources.files(pymobiledevice3.resources) / "tunneld" / "status.html").read_bytes()
LOGO_PNG = (importlib.resources.files(pymobiledevice3.resources) / "webinspector" / "logo.png").read_bytes()


def normalize_upstream_url(url: str) -> str:
    """Canonicalize an upstream tunneld address to ``http://HOST:PORT``.

    Accepts ``HOST``, ``HOST:PORT`` and ``http://HOST[:PORT]`` (IPv6 in brackets), filling in
    tunneld's default port. Federation reads the address twice — ``requests`` fetches the listing
    from the URL, while the ``/connect`` relay dials the parsed host and port — so both are given
    one canonical form to agree on, and anything neither could act on is rejected here instead of
    failing silently later.

    :raises ValueError: if the address cannot be used as an upstream.
    """
    candidate = url.strip()
    if "//" not in candidate:
        # a bare 'lab-1:49151' parses as scheme 'lab-1', so spell the scheme out
        candidate = f"http://{candidate}"
    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme != "http":
        raise ValueError(
            f"unsupported upstream scheme {parsed.scheme!r} in {url!r}: the /connect relay speaks "
            f"plaintext HTTP, so only http:// upstreams are supported"
        )
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError(f"upstream {url!r} must be a bare host[:port], carrying no path or query")
    try:
        port = parsed.port or TUNNELD_DEFAULT_ADDRESS[1]
    except ValueError as e:
        raise ValueError(f"upstream {url!r} has an invalid port") from e
    if not parsed.hostname:
        raise ValueError(f"upstream {url!r} names no host")
    # urlparse strips the brackets IPv6 literals need in a URL
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    return f"http://{host}:{port}"


def _tunnel_entry_key(entry: dict[str, Any]) -> tuple[Any, Any, Any]:
    """Identity of a listing entry, for de-duplicating tunnels reported through several paths."""
    return entry.get("tunnel-address"), entry.get("tunnel-port"), entry.get("interface")


async def _fetch_upstream(url: str, hops_remaining: int, refresh: bool = False) -> dict[str, Any]:
    """Fetch a tunneld listing from an upstream URL, spending one of the ``hops_remaining`` this
    instance was given. Raises on any error, for the caller to skip the upstream."""
    # clamped, as the budget comes from a request header
    hops_remaining = min(hops_remaining, UPSTREAM_MAX_HOPS)
    timeout = _UPSTREAM_FETCH_TIMEOUT * hops_remaining / UPSTREAM_MAX_HOPS

    def fetch() -> dict[str, Any]:
        resp = requests.get(
            url,
            params={"refresh": "true"} if refresh else None,
            timeout=(timeout / 2, timeout),
            headers={UPSTREAM_HOPS_HEADER: str(hops_remaining - 1)},
        )
        resp.raise_for_status()
        return resp.json()

    # requests' timeout does not cover the name lookup, which takes 5s for a powered-off .local host
    return await asyncio.wait_for(asyncio.to_thread(fetch), timeout)


def _sent_by_foreign_page(scope: Any) -> bool:
    """Whether a browser sent this request on behalf of a web page tunneld did not serve.

    Browsers let any page open a websocket to, or fire a GET at, any address they can reach.
    Requests without browser headers always pass: tunneld is reached by whatever name or address
    routes to it, so the Host alone proves nothing.
    """
    headers: dict[bytes, str] = {name: value.decode("latin-1").lower() for name, value in scope["headers"]}
    if headers.get(b"sec-fetch-site") in ("cross-site", "same-site"):
        return True
    origin = headers.get(b"origin")
    if origin is None:
        return False
    host = headers.get(b"host", "")
    try:
        if urllib.parse.urlsplit(origin).netloc != host:
            return True
        hostname = urllib.parse.urlsplit(f"//{host}").hostname or ""
    except ValueError:
        return True
    # DNS rebinding: a page whose own name was pointed at this machine's loopback matches its Host
    server = scope.get("server")
    return server is not None and is_loopback(server[0]) and not is_loopback(hostname)


class _ForeignPageCheck:
    """ASGI middleware refusing HTTP requests and websocket handshakes sent by foreign web pages."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        # The status page holds no data of its own, so another site may link to it
        is_status_page = scope["type"] == "http" and scope["path"] == STATUS_PATH
        if scope["type"] in ("http", "websocket") and not is_status_page and _sent_by_foreign_page(scope):
            logger.warning(f"refusing {scope['path']} request sent by a foreign web page")
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            else:
                await fastapi.Response(status_code=403)(scope, receive, send)
            return
        await self.app(scope, receive, send)


async def _close_quietly(websocket: fastapi.WebSocket, code: int = 1000, reason: Optional[str] = None) -> None:
    """Close the websocket, tolerating a client that already disconnected.

    Closing after the client dropped raises WebSocketDisconnect (starlette re-raises it
    from OSError); RuntimeError covers a close that was already sent.
    """
    with suppress(RuntimeError, fastapi.WebSocketDisconnect):
        await websocket.close(code=code, reason=reason)


async def _relay_websocket(
    websocket: fastapi.WebSocket,
    send: Callable[[bytes], Awaitable[None]],
    receive: Callable[[], Awaitable[Optional[bytes]]],
    name: str,
) -> None:
    """Copy binary messages between ``websocket`` and a peer until either side ends.

    ``receive`` answers ``None`` once the peer has nothing more to send. Both forwarders are gone
    when this returns, also when it is cancelled (e.g. server shutdown), so none is orphaned.
    """

    async def from_websocket() -> None:
        while True:
            message = await websocket.receive()
            if message["type"] == "websocket.disconnect":
                raise fastapi.WebSocketDisconnect(int(message.get("code") or 1000), message.get("reason"))
            data = message.get("bytes")
            if data is None:
                # a text frame on what is strictly a binary bridge
                await _close_quietly(
                    websocket, code=WS_CLOSE_UNSUPPORTED_DATA, reason="only binary websocket messages are supported"
                )
                return
            await send(data)

    async def to_websocket() -> None:
        while True:
            data = await receive()
            if data is None:
                break
            await websocket.send_bytes(data)

    forwarders = [
        asyncio.create_task(from_websocket(), name=f"{name}-from-websocket"),
        asyncio.create_task(to_websocket(), name=f"{name}-to-websocket"),
    ]
    try:
        await asyncio.wait(forwarders, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for forwarder in forwarders:
            forwarder.cancel()
        results = await asyncio.gather(*forwarders, return_exceptions=True)
        for forwarder, result in zip(forwarders, results):
            # disconnections from either side are expected; log anything else at debug
            if isinstance(result, Exception) and not isinstance(result, (fastapi.WebSocketDisconnect, OSError)):
                logger.debug(f"unexpected error in {forwarder.get_name()}", exc_info=result)


@dataclasses.dataclass
class TunnelTask:
    task: asyncio.Task[None]
    udid: Optional[str] = None
    tunnel: Optional[TunnelResult] = None
    probe: Optional[DeviceProbe] = None


class TunneldCore:
    def __init__(
        self,
        protocol: TunnelProtocol = TunnelProtocol.DEFAULT,
        wifi_monitor: bool = True,
        usb_monitor: bool = True,
        usbmux_monitor: bool = True,
        usbmux_address: Optional[str] = None,
        mobdev2_monitor: bool = True,
        upstreams: Optional[list[str]] = None,
    ) -> None:
        self.protocol = protocol
        self.tasks: list[asyncio.Task[None]] = []
        self.tunnel_tasks: dict[str, TunnelTask] = {}
        self.usb_monitor = usb_monitor
        self.wifi_monitor = wifi_monitor
        self.usbmux_monitor = usbmux_monitor
        self.usbmux_address = usbmux_address
        self.mobdev2_monitor = mobdev2_monitor
        # Upstream tunneld URLs, seeded from --upstream and registered at runtime via
        # POST /upstream. Each `GET /` request merges these tunnelds' listings into the local
        # one, and a `/connect` for a device none of our own tunnels serve is relayed to the
        # upstream that owns it - so one reachable tunneld fronts devices attached to hosts the
        # client has no route to.
        self.upstream_urls: set[str] = {normalize_upstream_url(url) for url in (upstreams or [])}
        # Set whenever a tunnel task ends, so the usbmux monitor re-evaluates the devices it already
        # knows of: one skipped while it had another tunnel or attempt (e.g. over Wi-Fi) produces no
        # new attach event once that is gone (#2052). Created by the monitor, on its own loop.
        self._usbmux_rescan: Optional[asyncio.Event] = None
        # UDIDs whose tunnels were ended through cancel() or clear(). The usbmux monitor leaves them
        # alone until usbmuxd next reports that device attaching or detaching, so a rescan signaled
        # by an unrelated tunnel ending doesn't bring them back.
        self._usbmux_cancelled_udids: set[str] = set()

    def start(self) -> None:
        """Register all tasks"""
        self.tasks = []
        if self.usb_monitor:
            self.tasks.append(asyncio.create_task(self.monitor_usb_task(), name="monitor-usb-task"))
        if self.wifi_monitor:
            self.tasks.append(asyncio.create_task(self.monitor_wifi_task(), name="monitor-wifi-task"))
        if self.usbmux_monitor:
            self.tasks.append(asyncio.create_task(self.monitor_usbmux_task(), name="monitor-usbmux-task"))
        if self.mobdev2_monitor:
            self.tasks.append(asyncio.create_task(self.monitor_mobdev2_task(), name="monitor-mobdev2-task"))

    def get_tunnel(self, udid: str, address: Optional[str] = None) -> Optional[TunnelResult]:
        """The tunnel this instance holds for ``udid``, or ``None``.

        ``address`` selects a specific tunnel: a device can have more than one (another tunneld
        federated through this one may hold its own tunnel to the same device), and pairing one
        tunnel's address with another's port yields an endpoint that does not exist.
        """
        for task in self.tunnel_tasks.values():
            # Linux implementations of `usbmuxd` may report an incorrect value of UDID, dismissing the `-` character.
            # For such cases, we also check for a UDID without it.
            # See: <https://github.com/doronz88/pymobiledevice3/issues/1388#issuecomment-2782249770>
            task_udid = task.udid or ""
            if ((task_udid == udid) or (task_udid.replace("-", "") == udid)) and (task.tunnel is not None):
                if address is not None and task.tunnel.address != address:
                    continue
                return task.tunnel

        return None

    def tunnel_exists_for_udid(self, udid: str) -> bool:
        return self.get_tunnel(udid) is not None

    @asyncio_print_traceback
    async def monitor_usb_task(self) -> None:
        try:
            # The OS reports each USB device's RSD address once its link is up (IORegistry on macOS),
            # so watch those. Without that (e.g. Linux, or macOS releases that don't flag the RSD
            # interface), watch the host's IPv6 addresses and browse bonjour. Each way keeps its own
            # "previous", so switching between them never makes one's addresses look removed.
            previous_addresses: set[str] = set()
            previous_ips: set[str] = set()
            iteration = 0
            # Per RSD address: when it may be tried again, and how long the wait after that grows to.
            # Right after boot a device accepts the connection before RSD answers (remoted retries every
            # second), but one that never gets a tunnel must not have remoted suspended every few seconds.
            retry: dict[str, tuple[float, float]] = {}
            loop = asyncio.get_running_loop()
            while True:
                iteration += 1
                rsd_addresses = OSUTILS.usb_rsd_addresses()
                if rsd_addresses is None:
                    current = set(OSUTILS.get_ipv6_ips())
                    added = current - previous_ips
                    removed = previous_ips - current
                    # periodically forget what we have seen so that we reattempt
                    # tunnels even if the interface didn't disappear / reappear
                    if iteration >= USB_MONITOR_RESCAN_INTERVAL:
                        previous_ips = set()
                        iteration = 0
                    else:
                        previous_ips = current
                else:
                    # failed attempts are retried below instead of by a periodic rescan
                    current = set(rsd_addresses.values())
                    added = current - previous_addresses
                    removed = previous_addresses - current
                    previous_addresses = current

                for ip in removed:
                    retry.pop(ip, None)
                    if ip in self.tunnel_tasks:
                        self.tunnel_tasks[ip].task.cancel()
                        with suppress(asyncio.CancelledError):
                            await self.tunnel_tasks[ip].task

                addresses: list[str] = []
                if rsd_addresses is None:
                    if added:
                        # skip already established tunnels: utunN on macOS, tunN on Linux
                        addresses = [
                            address.full_ip
                            for answer in await browse_remoted(skip_interfaces=("utun", "tun"))
                            for address in answer.addresses
                        ]
                else:
                    now = loop.time()
                    for udid, address in rsd_addresses.items():
                        if self.tunnel_exists_for_udid(udid):
                            # (possibly under another key, e.g. through usbmux)
                            retry.pop(address, None)
                            continue
                        retry_at, delay = retry.get(address, (0.0, USB_RSD_RETRY_INTERVAL))
                        if address in self.tunnel_tasks or now < retry_at:
                            continue
                        retry[address] = (now + delay, min(delay * 2, USB_MONITOR_RESCAN_INTERVAL))
                        addresses.append(address)
                for address in addresses:
                    if address in self.tunnel_tasks:
                        # Skip already established tunnels
                        continue
                    self.tunnel_tasks[address] = TunnelTask(
                        task=asyncio.create_task(
                            self.handle_new_potential_usb_cdc_ncm_interface_task(address),
                            name=f"handle-new-potential-usb-cdc-ncm-interface-task-{address}",
                        )
                    )

                # wait before re-iterating
                await asyncio.sleep(1)
        except asyncio.CancelledError:
            pass

    @asyncio_print_traceback
    async def monitor_wifi_task(self) -> None:
        try:
            while True:
                remote_pairing_tunnel_services = []
                claimed_services: set[RemotePairingTunnelService] = set()
                try:
                    # Devices that already have a tunnel are not even connected to.
                    remote_pairing_tunnel_services = await get_remote_pairing_tunnel_services(
                        excluded_identifiers={
                            task.udid for task in self.tunnel_tasks.values() if task.udid and task.tunnel is not None
                        }
                    )
                    for service in remote_pairing_tunnel_services:
                        hostname = service.hostname
                        if hostname is None:
                            # a discovered RemotePairing service always carries the hostname it was
                            # browsed at; skip defensively rather than crash the monitor loop.
                            continue
                        if hostname in self.tunnel_tasks:
                            # skip tunnel if already exists for this ip
                            continue
                        if self.tunnel_exists_for_udid(service.remote_identifier):
                            # skip tunnel if already exists for this udid
                            continue
                        self.tunnel_tasks[hostname] = TunnelTask(
                            task=asyncio.create_task(
                                self.start_tunnel_task(hostname, service),
                                name=f"start-tunnel-task-wifi-{hostname}",
                            ),
                            udid=service.remote_identifier,
                        )
                        claimed_services.add(service)
                except asyncio.exceptions.IncompleteReadError:
                    logger.debug("Got IncompleteReadError from monitor-wifi-task")
                except asyncio.CancelledError:
                    # Raise and cancel gracefully
                    raise
                except Exception:
                    logger.error(f"Got exception from {_current_task_name()}")
                finally:
                    for service in remote_pairing_tunnel_services:
                        if service in claimed_services:
                            continue
                        with suppress(Exception):
                            await service.close()
                await asyncio.sleep(REMOTEPAIRING_INTERVAL)
        except asyncio.CancelledError:
            # Cancel gracefully
            pass

    @asyncio_print_traceback
    async def monitor_usbmux_task(self) -> None:
        rescan = self._usbmux_rescan = asyncio.Event()
        loop = asyncio.get_running_loop()
        last_scan: Optional[float] = None
        while True:
            mux = None
            # The read on the listen socket is not cancel-safe (a cancelled read can drop part of a
            # packet), so a single task performs it and is waited on alongside the rescan signal;
            # it is cancelled only when the connection is discarded.
            receive: Optional[asyncio.Task[None]] = None
            rescan_wait: Optional[asyncio.Task[bool]] = None
            # (devid, serial) of the devices usbmuxd had reported as of the previous read, to tell
            # which devices a read reported attaching or detaching
            reported: set[tuple[int, str]] = set()
            try:
                mux = await usbmux.create_mux(usbmux_address=self.usbmux_address)
                await mux.listen()

                while True:
                    if receive is None:
                        receive = asyncio.create_task(mux.receive_device_state_update(), name="monitor-usbmux-receive")
                    if rescan_wait is None:
                        rescan_wait = asyncio.create_task(rescan.wait(), name="monitor-usbmux-rescan")
                    await asyncio.wait({receive, rescan_wait}, return_when=asyncio.FIRST_COMPLETED)
                    if rescan_wait.done():
                        rescan_wait = None
                        rescan.clear()
                        # a rescan runs at least USBMUX_INTERVAL after the previous evaluation, so a
                        # device whose tunnel attempts keep failing is retried at that pace
                        if last_scan is not None:
                            delay = last_scan + USBMUX_INTERVAL - loop.time()
                            if delay > 0:
                                await asyncio.sleep(delay)
                    if receive.done():
                        received, receive = receive, None
                        # raises what the read raised (e.g. the connection was lost)
                        received.result()
                        current = {(mux_device.devid, mux_device.serial) for mux_device in mux.devices}
                        # a device reported attaching or detaching may get a tunnel again
                        self._usbmux_cancelled_udids -= {serial for _devid, serial in current ^ reported}
                        reported = current

                    mux_devices: list[usbmux.MuxDevice] = list(mux.devices)
                    for mux_device in mux_devices:
                        task_identifier = f"usbmux-{mux_device.serial}-{mux_device.connection_type}"
                        if mux_device.serial in self._usbmux_cancelled_udids:
                            # Skip if its tunnel was cancelled through the API
                            continue
                        if self.tunnel_exists_for_udid(mux_device.serial):
                            # Skip if already established a tunnel for this udid
                            continue
                        if task_identifier in self.tunnel_tasks:
                            # Skip if already trying to establish a tunnel for this device
                            continue
                        service = None
                        try:
                            async with await create_using_usbmux(
                                mux_device.serial, usbmux_address=self.usbmux_address
                            ) as lockdown:
                                service = await CoreDeviceTunnelProxy.create(lockdown)
                        except PasswordRequiredError:
                            # usbmuxd reports nothing when the device is unlocked, so look again
                            rescan.set()
                            continue
                        except (
                            MuxException,
                            InvalidServiceError,
                            GetProhibitedError,
                            BinaryParseError,
                            ConnectionTerminatedError,
                            DeviceNotFoundError,
                            LockdownError,
                            IncorrectModeError,
                            SSLEOFError,
                            # a device that is not trusted (yet) must not end the monitor
                            PairingError,
                            NotPairedError,
                            FatalPairingError,
                        ):
                            if service is not None:
                                await service.close()
                            continue
                        self.tunnel_tasks[task_identifier] = TunnelTask(
                            udid=mux_device.serial,
                            task=asyncio.create_task(
                                self.start_tunnel_task(task_identifier, service, protocol=TunnelProtocol.TCP),
                                name=f"start-tunnel-task-{task_identifier}",
                            ),
                        )
                    last_scan = loop.time()
            except (ConnectionFailedToUsbmuxdError, OSError):
                # This is exception is expected to occur repeatedly on linux running usbmuxd
                # as long as there isn't any physical iDevice connected.
                # NOTE: ConnectionFailedToUsbmuxdError subclasses MuxException, so this more
                # specific handler must stay above the MuxException handler below.
                logger.debug("failed to connect to usbmux. waiting for it to restart")
                await asyncio.sleep(USBMUX_INTERVAL)
            except (BlockingIOError, BinaryParseError, MuxException) as e:
                # Connection lost - will reconnect on next iteration.
                # MuxException("usbmuxd closed the connection.") is raised when usbmuxd drops the
                # listen socket on device replug/reboot (notably on Linux); reconnect instead
                # of letting the monitor task die (see issue #1742).
                logger.debug(f"usbmux connection error: {e}, reconnecting...")
                await asyncio.sleep(USBMUX_INTERVAL)
            except asyncio.CancelledError:
                break
            finally:
                pending = {task for task in (receive, rescan_wait) if task is not None}
                for task in pending:
                    task.cancel()
                if pending:
                    await asyncio.wait(pending)
                    for task in pending:
                        if not task.cancelled():
                            # the connection is discarded either way; don't leave it unretrieved
                            task.exception()
                if mux is not None:
                    await mux.close()

    @asyncio_print_traceback
    async def monitor_mobdev2_task(self) -> None:
        try:
            while True:
                async for ip, lockdown in get_mobdev2_lockdowns(only_paired=True):
                    udid = lockdown.udid
                    # a paired lockdown always exposes UniqueDeviceID
                    assert udid is not None
                    task_identifier = f"mobdev2-{udid}-{ip}"
                    tunnel_service = None
                    try:
                        # Skip a device that already has a tunnel, or one being established
                        if not self.tunnel_exists_for_udid(udid) and task_identifier not in self.tunnel_tasks:
                            try:
                                tunnel_service = await CoreDeviceTunnelProxy.create(lockdown)
                            except InvalidServiceError:
                                logger.warning(f"[{task_identifier}] failed to start CoreDeviceTunnelProxy - skipping")
                    finally:
                        if tunnel_service is None:
                            await lockdown.close()
                    if tunnel_service is None:
                        continue
                    self.tunnel_tasks[task_identifier] = TunnelTask(
                        task=asyncio.create_task(
                            self.start_mobdev2_tunnel_task(task_identifier, lockdown, tunnel_service),
                            name=f"start-tunnel-task-{task_identifier}",
                        ),
                        udid=udid,
                    )
                await asyncio.sleep(MOBDEV2_INTERVAL)
        except asyncio.CancelledError:
            pass

    async def start_mobdev2_tunnel_task(
        self, task_identifier: str, lockdown: LockdownClient, tunnel_service: CoreDeviceTunnelProxy
    ) -> None:
        # The lockdown client answers the device's heartbeat, without which the device drops the tunnel
        # within seconds, so it stays open for as long as the tunnel does.
        async with lockdown:
            await self.start_tunnel_task(task_identifier, tunnel_service)

    @asyncio_print_traceback
    async def start_tunnel_task(
        self,
        task_identifier: str,
        protocol_handler: Union[RemotePairingProtocol, CoreDeviceTunnelProxy],
        queue: Optional[asyncio.Queue[Optional[TunnelResult]]] = None,
        protocol: Optional[TunnelProtocol] = None,
    ) -> None:
        if protocol is None:
            protocol = self.protocol
        if isinstance(protocol_handler, CoreDeviceTunnelProxy):
            protocol = TunnelProtocol.TCP
        # the entry registered for this task; once cancel() or clear() removed it, the identifier
        # may be registered again for a new task, whose entry this one must not touch
        entry = self.tunnel_tasks.get(task_identifier)
        tun = None
        bailed_out = False
        try:
            if self.tunnel_exists_for_udid(protocol_handler.remote_identifier):
                # cancel current tunnel creation
                raise asyncio.CancelledError()

            async with start_tunnel(protocol_handler, protocol=protocol) as tun:
                if entry is not None and not self.tunnel_exists_for_udid(protocol_handler.remote_identifier):
                    entry.tunnel = tun
                    entry.udid = protocol_handler.remote_identifier
                    if queue is not None:
                        queue.put_nowait(tun)
                        # avoid sending another message if succeeded
                        queue = None
                    logger.info(f"[{_current_task_name()}] Created tunnel --rsd {tun.address} {tun.port}")
                    probe = entry.probe = DeviceProbe(tun.address, tun.port)
                    try:
                        await tun.client.wait_closed()
                    finally:
                        # first, so that no request starts another check
                        entry.probe = None
                        await probe.close()
                else:
                    bailed_out = True
                    logger.debug(
                        f"[{_current_task_name()}] Not establishing tunnel since there is already an "
                        f"active one for same udid"
                    )
        except asyncio.CancelledError:
            pass
        except QuicProtocolNotSupportedError as e:
            logger.warning(f"[{_current_task_name()}] {e.__class__.__name__}: {e}")
        except (
            asyncio.exceptions.IncompleteReadError,
            TimeoutError,
            OSError,
            ConnectionResetError,
            ConnectionTerminatedError,
            TruncatedDataError,
            InvalidServiceError,
        ) as e:
            if tun is None:
                logger.debug(f"Got {e.__class__.__name__} from {_current_task_name()}")
            else:
                logger.debug(f"Got {e.__class__.__name__} from tunnel --rsd {tun.address} {tun.port}")
        except Exception:
            logger.exception(f"Got exception from {_current_task_name()}")
        finally:
            if queue is not None:
                # notify something went wrong
                queue.put_nowait(None)

            # Each teardown step runs whatever the previous one did: a stale entry keeps the device
            # listed and stops the monitors from ever tunnelling it again.
            try:
                try:
                    if tun is not None and not bailed_out:
                        logger.info(f"Disconnected from tunnel --rsd {tun.address} {tun.port}")
                        await tun.client.stop_tunnel()
                finally:
                    with suppress(OSError):
                        await protocol_handler.close()
            finally:
                if entry is not None and self.tunnel_tasks.get(task_identifier) is entry:
                    # unless cancel() or clear() removed it just now (and maybe registered a new one)
                    self.tunnel_tasks.pop(task_identifier)

                if self._usbmux_rescan is not None:
                    # only now that this entry is unregistered: another connection to the same device
                    # may take over (#2052)
                    self._usbmux_rescan.set()

    @asyncio_print_traceback
    async def handle_new_potential_usb_cdc_ncm_interface_task(self, ip: str) -> None:
        # the entry registered for this task; once cancel() or clear() removed it, the address may be
        # registered again for a new task, whose entry this one must not touch
        entry = self.tunnel_tasks.get(ip)
        rsd = None
        try:
            # establish an untrusted RSD handshake, as remoted: the NCM link is its too (see
            # remoted_handshake_uuid)
            rsd = RemoteServiceDiscoveryService(
                (ip, RSD_PORT), handshake_uuid=await asyncio.to_thread(remoted_handshake_uuid)
            )

            with stop_remoted():
                first_time = True
                retry = False
                while retry or first_time:
                    retry = False
                    try:
                        await rsd.connect()
                    except StreamClosedError:
                        # Could be on first try because of remoted race
                        if first_time:
                            retry = True
                    except (ConnectionRefusedError, TimeoutError, OSError, ConnectionTerminatedError) as e:
                        raise asyncio.CancelledError() from e
                    finally:
                        first_time = False

            if (self.protocol == TunnelProtocol.QUIC) and (Version(rsd.product_version) < Version("17.0.0")):
                await rsd.close()
                rsd = None
                raise asyncio.CancelledError()

            try:
                core_device_tunnel = await create_core_device_tunnel_service_using_rsd(rsd)
            except InvalidServiceError as e:
                logger.warning(
                    f"[{_current_task_name()}] Skipping {rsd.product_type} ({rsd.product_version}): "
                    f"{e.__class__.__name__}: {e}"
                )
                raise asyncio.CancelledError() from e

            await asyncio.create_task(
                self.start_tunnel_task(ip, core_device_tunnel),
                name=f"start-tunnel-task-usb-{ip}",
            )
        except asyncio.CancelledError:
            pass
        except PairingError:
            logger.exception(f"Failed to pair with {ip}")
        except RuntimeError:
            logger.debug(f"Got RuntimeError from: {_current_task_name()}")
        except Exception:
            logger.exception(f"Error raised from: {_current_task_name()}: {traceback.format_exc()}")
        finally:
            if rsd is not None:
                with suppress(OSError):
                    await rsd.close()

            if entry is not None and self.tunnel_tasks.get(ip) is entry:
                # unless cancel() or clear() removed it just now (and maybe registered a new one)
                self.tunnel_tasks.pop(ip)

    async def close(self) -> None:
        """close all tasks"""
        for task in self.tasks + [tunnel_task.task for tunnel_task in self.tunnel_tasks.values()]:
            task.cancel()
            # a task that already ended with an error must not keep the rest from being stopped
            with suppress(asyncio.CancelledError, Exception):
                await task

    def get_tunnels_ips(self) -> dict[str, list[str]]:
        """Retrieve the available tunnel tasks and format them as {UDID: [IP]}"""
        tunnels_ips: dict[str, list[str]] = {}
        for ip, active_tunnel in self.tunnel_tasks.items():
            if (active_tunnel.udid is None) or (active_tunnel.tunnel is None):
                continue
            if active_tunnel.udid not in tunnels_ips:
                tunnels_ips[active_tunnel.udid] = [ip]
            else:
                tunnels_ips[active_tunnel.udid].append(ip)
        return tunnels_ips

    def cancel(self, udid: str) -> None:
        """Cancel active tunnels"""
        for tunnel_ip in self.get_tunnels_ips().get(udid, []):
            self._usbmux_cancelled_udids.add(udid)
            self.tunnel_tasks.pop(tunnel_ip).task.cancel()
            logger.info(f"Canceling tunnel {tunnel_ip}")

    def clear(self) -> None:
        """Clear active tunnels"""
        for tunnel in self.tunnel_tasks.values():
            logger.info(f"Removing tunnel {tunnel}")
            if tunnel.udid is not None:
                self._usbmux_cancelled_udids.add(tunnel.udid)
            tunnel.task.cancel()
        self.tunnel_tasks = {}


class TunneldRunner:
    """TunneldRunner orchestrate between the webserver and TunneldCore"""

    @classmethod
    def create(
        cls,
        host: str,
        port: int,
        protocol: TunnelProtocol = TunnelProtocol.QUIC,
        usb_monitor: bool = True,
        wifi_monitor: bool = True,
        usbmux_monitor: bool = True,
        usbmux_address: Optional[str] = None,
        mobdev2_monitor: bool = True,
        upstreams: Optional[list[str]] = None,
    ) -> None:
        cls(
            host,
            port,
            protocol=protocol,
            usb_monitor=usb_monitor,
            wifi_monitor=wifi_monitor,
            usbmux_monitor=usbmux_monitor,
            usbmux_address=usbmux_address,
            mobdev2_monitor=mobdev2_monitor,
            upstreams=upstreams,
        )._run_app()

    def __init__(
        self,
        host: str,
        port: int,
        protocol: TunnelProtocol = TunnelProtocol.QUIC,
        usb_monitor: bool = True,
        wifi_monitor: bool = True,
        usbmux_monitor: bool = True,
        usbmux_address: Optional[str] = None,
        mobdev2_monitor: bool = True,
        upstreams: Optional[list[str]] = None,
    ):
        @asynccontextmanager
        async def lifespan(app: FastAPI):
            self._tunneld_core.start()
            yield
            logger.info("Closing tunneld tasks...")
            for probe in self._upstream_probes.values():
                probe.cancel()
            await asyncio.gather(*self._upstream_probes.values(), return_exceptions=True)
            await self._tunneld_core.close()

        self.host = host
        self.port = port
        self.protocol = protocol
        self._connect_bridge_count = 0
        # udid -> (expiry, upstream url), see _find_upstream_owner
        self._upstream_owners: dict[str, tuple[float, str]] = {}
        # Both keyed by (upstream url, hop budget), as a smaller budget also means a shorter deadline
        self._upstream_failures: dict[tuple[str, int], int] = {}
        self._upstream_probes: dict[tuple[str, int], asyncio.Task[None]] = {}
        self._app = FastAPI(lifespan=lifespan)
        self._app.add_middleware(_ForeignPageCheck)
        self._tunneld_core = TunneldCore(
            protocol=protocol,
            wifi_monitor=wifi_monitor,
            usb_monitor=usb_monitor,
            usbmux_monitor=usbmux_monitor,
            usbmux_address=usbmux_address,
            mobdev2_monitor=mobdev2_monitor,
            upstreams=upstreams,
        )

        @self._app.get("/")
        async def list_tunnels(
            hops_remaining: int = fastapi.Header(default=UPSTREAM_MAX_HOPS, alias=UPSTREAM_HOPS_HEADER),
            refresh: bool = False,
        ) -> dict[str, list[dict[str, Any]]]:
            """Retrieve the available tunnels and format them as {UUID: TUNNEL_ADDRESS}.
            Listings from any registered upstream tunnelds (see POST /upstream) are
            fetched in parallel and merged into the response, up to ``hops_remaining``
            levels of federation (see UPSTREAM_HOPS_HEADER).

            Never waits for a device: ``device-info`` is what its last check found. Devices are only
            checked upon ``refresh``, in the background, for a later request to report."""
            tunnels: dict[str, list[dict[str, Any]]] = {}
            for ip, active_tunnel in self._tunneld_core.tunnel_tasks.items():
                if (active_tunnel.udid is None) or (active_tunnel.tunnel is None):
                    continue
                if active_tunnel.udid not in tunnels:
                    tunnels[active_tunnel.udid] = []
                probe = active_tunnel.probe
                if refresh and probe is not None:
                    probe.request_refresh()
                tunnels[active_tunnel.udid].append({
                    "tunnel-address": active_tunnel.tunnel.address,
                    "tunnel-port": active_tunnel.tunnel.port,
                    "interface": ip,
                    "auxiliary-metadata": active_tunnel.tunnel.auxiliary_metadata,
                    "device-info": None if probe is None else probe.as_dict(),
                    # served by this instance: its /connect reaches the device directly
                    "origin": None,
                })

            now = time.monotonic()
            self._upstream_owners = {key: owner for key, owner in self._upstream_owners.items() if owner[0] > now}
            for url, listing in await self._query_upstreams(hops_remaining, refresh):
                for udid, entries in listing.items():
                    merged = tunnels.setdefault(udid, [])
                    # a cycle (or two upstreams federating a third) reports the same tunnel
                    # through more than one path; list every tunnel once
                    known = {_tunnel_entry_key(entry) for entry in merged}
                    for entry in entries:
                        key = _tunnel_entry_key(entry)
                        if key in known:
                            continue
                        known.add(key)
                        # tag with the hop that reported it, overwriting what that upstream
                        # said about its own origin: this URL is the one a client can act on,
                        # and it is the next hop this instance's /connect would relay to
                        merged.append({**entry, "origin": url})
                        # the client's next request is likely a /connect to one of these
                        owner_key = f"{udid}@{entry.get('tunnel-address')}"
                        self._upstream_owners[owner_key] = (time.monotonic() + _UPSTREAM_OWNER_TTL, url)
            return tunnels

        @self._app.get("/upstream")
        async def list_upstreams() -> list[str]:
            return sorted(self._tunneld_core.upstream_urls)

        @self._app.get("/upstream/status")
        async def list_upstream_statuses() -> list[dict[str, Any]]:
            """Whether each upstream answered the latest listings requested from this instance."""
            return [
                {"url": url, "answering": (url, UPSTREAM_MAX_HOPS) not in self._upstream_probes}
                for url in sorted(self._tunneld_core.upstream_urls)
            ]

        @self._app.get(STATUS_PATH)
        async def status_page() -> fastapi.Response:
            return fastapi.Response(content=STATUS_HTML, media_type="text/html")

        @self._app.get("/logo.png")
        async def serve_logo() -> fastapi.Response:
            return fastapi.Response(content=LOGO_PNG, media_type="image/png")

        @self._app.post("/upstream")
        async def add_upstream(url: str = fastapi.Body(embed=True)) -> fastapi.Response:
            try:
                url = normalize_upstream_url(url)
            except ValueError as e:
                return fastapi.Response(status_code=400, content=json.dumps({"error": str(e)}))
            self._tunneld_core.upstream_urls.add(url)
            data: dict[str, Any] = {
                "operation": "add_upstream",
                "url": url,
                "data": True,
                "message": f"upstream {url} added",
            }
            return generate_http_response(data)

        @self._app.delete("/upstream")
        async def remove_upstream(url: str = fastapi.Body(embed=True)) -> fastapi.Response:
            # normalized on the way in, so the caller may spell it either way
            with suppress(ValueError):
                self._tunneld_core.upstream_urls.discard(normalize_upstream_url(url))
            self._tunneld_core.upstream_urls.discard(url)
            data: dict[str, Any] = {
                "operation": "remove_upstream",
                "url": url,
                "data": True,
                "message": f"upstream {url} removed",
            }
            return generate_http_response(data)

        @self._app.get("/shutdown")
        async def shutdown() -> fastapi.Response:
            """Shutdown Tunneld"""
            os.kill(os.getpid(), signal.SIGINT)
            data: dict[str, Any] = {"operation": "shutdown", "data": True, "message": "Server shutting down..."}
            return generate_http_response(data)

        @self._app.get("/clear_tunnels")
        async def clear_tunnels() -> fastapi.Response:
            self._tunneld_core.clear()
            data: dict[str, Any] = {"operation": "clear_tunnels", "data": True, "message": "Cleared tunnels..."}
            return generate_http_response(data)

        @self._app.get("/cancel")
        async def cancel_tunnel(udid: str) -> fastapi.Response:
            self._tunneld_core.cancel(udid=udid)
            data: dict[str, Any] = {
                "operation": "cancel",
                "udid": udid,
                "data": True,
                "message": f"tunnel {udid} Canceled ...",
            }
            return generate_http_response(data)

        @self._app.get("/hello")
        async def hello() -> fastapi.Response:
            data = {"message": "Hello, I'm alive"}
            return generate_http_response(data)

        def generate_http_response(
            data: dict[str, Any], status_code: int = 200, media_type: str = "application/json"
        ) -> fastapi.Response:
            return fastapi.Response(status_code=status_code, media_type=media_type, content=json.dumps(data))

        @self._app.get("/start-tunnel")
        async def start_tunnel(
            udid: str, ip: Optional[str] = None, connection_type: Optional[str] = None
        ) -> fastapi.Response:
            udid_tunnels = [
                t.tunnel for t in self._tunneld_core.tunnel_tasks.values() if t.udid == udid and t.tunnel is not None
            ]
            if len(udid_tunnels) > 0:
                data: dict[str, Any] = {
                    "interface": udid_tunnels[0].interface,
                    "port": udid_tunnels[0].port,
                    "address": udid_tunnels[0].address,
                    "auxiliary-metadata": udid_tunnels[0].auxiliary_metadata,
                }
                return generate_http_response(data)

            queue: asyncio.Queue[Optional[TunnelResult]] = asyncio.Queue()
            created_task = False

            try:
                if not created_task and connection_type in ("usbmux", None):
                    task_identifier = f"usbmux-{udid}"
                    try:
                        async with await create_using_usbmux(
                            udid, usbmux_address=self._tunneld_core.usbmux_address
                        ) as lockdown:
                            service = await CoreDeviceTunnelProxy.create(lockdown)
                        task = asyncio.create_task(
                            self._tunneld_core.start_tunnel_task(
                                task_identifier, service, protocol=TunnelProtocol.TCP, queue=queue
                            ),
                            name=f"start-tunnel-task-{task_identifier}",
                        )
                        self._tunneld_core.tunnel_tasks[task_identifier] = TunnelTask(task=task, udid=udid)
                        created_task = True
                    except (ConnectionFailedError, DeviceNotFoundError, InvalidServiceError, MuxException):
                        # e.g. the device is not attached over USB: try the other connection types
                        pass
                if connection_type in ("usb", None):
                    for rsd in await get_rsds(udid=udid):
                        rsd_ip = rsd.service.address[0]
                        if ip is not None and rsd_ip != ip:
                            await rsd.close()
                            continue
                        task = asyncio.create_task(
                            self._tunneld_core.start_tunnel_task(
                                rsd_ip, await create_core_device_tunnel_service_using_rsd(rsd), queue=queue
                            ),
                            name=f"start-tunnel-usb-{rsd_ip}",
                        )
                        self._tunneld_core.tunnel_tasks[rsd_ip] = TunnelTask(task=task, udid=rsd.udid)
                        created_task = True
                if not created_task and connection_type in ("wifi", None):
                    for remotepairing in await get_remote_pairing_tunnel_services(udid=udid):
                        remotepairing_ip = remotepairing.hostname
                        # a discovered service always carries the hostname it was browsed at
                        assert remotepairing_ip is not None
                        if ip is not None and remotepairing_ip != ip:
                            await remotepairing.close()
                            continue
                        task = asyncio.create_task(
                            self._tunneld_core.start_tunnel_task(remotepairing_ip, remotepairing, queue=queue),
                            name=f"start-tunnel-wifi-{remotepairing_ip}",
                        )
                        self._tunneld_core.tunnel_tasks[remotepairing_ip] = TunnelTask(
                            task=task, udid=remotepairing.remote_identifier
                        )
                        created_task = True
            except Exception as e:
                return fastapi.Response(
                    status_code=501,
                    content=json.dumps({
                        "error": {
                            "exception": e.__class__.__name__,
                            "traceback": traceback.format_exc(),
                        }
                    }),
                )

            if not created_task:
                return fastapi.Response(status_code=501, content=json.dumps({"error": "task not created"}))

            tunnel: Optional[TunnelResult] = await queue.get()
            if tunnel is not None:
                data: dict[str, Any] = {
                    "interface": tunnel.interface,
                    "port": tunnel.port,
                    "address": tunnel.address,
                    "auxiliary-metadata": tunnel.auxiliary_metadata,
                }
                return generate_http_response(data)
            else:
                return fastapi.Response(
                    status_code=404, content=json.dumps({"error": "something went wrong during tunnel creation"})
                )

        @self._app.websocket("/connect")
        async def connect(
            websocket: fastapi.WebSocket,
            udid: str,
            port: Optional[int] = fastapi.Query(default=None, ge=1, le=65535),
            address: Optional[str] = fastapi.Query(default=None),
            hops_remaining: int = fastapi.Header(default=UPSTREAM_MAX_HOPS, alias=UPSTREAM_HOPS_HEADER),
        ) -> None:
            """Bridge a websocket client into the tunnel interface of a given device.

            Binary websocket messages are forwarded as-is into a TCP connection opened over the
            device's tunnel — to the requested ``port``, defaulting to the RSD port — and vice
            versa, allowing clients without direct access to the tunnel interface (e.g. a
            different docker network stack, or a different host altogether) to reach the tunnel
            services through the tunneld HTTP API.
            """
            await websocket.accept()
            if self._connect_bridge_count >= CONNECT_MAX_BRIDGES:
                await _close_quietly(
                    websocket, code=WS_CLOSE_TRY_AGAIN_LATER, reason="too many concurrent /connect bridges"
                )
                return
            self._connect_bridge_count += 1
            try:
                await self._bridge_websocket(websocket, udid, port, hops_remaining, address)
            finally:
                self._connect_bridge_count -= 1

    async def _bridge_websocket(
        self,
        websocket: fastapi.WebSocket,
        udid: str,
        port: Optional[int],
        hops_remaining: int = UPSTREAM_MAX_HOPS,
        address: Optional[str] = None,
    ) -> None:
        tunnel = self._tunneld_core.get_tunnel(udid, address)
        if tunnel is None:
            # Not a tunnel of ours — the device may belong to a registered upstream, whose tunnel
            # interface is no more reachable from the client than it is from here, so relay rather
            # than redirect. This is also the path when we DO hold a tunnel for this device but the
            # caller asked for a different one of its tunnels.
            if await self._bridge_to_upstream(websocket, udid, port, hops_remaining, address):
                return
            await _close_quietly(websocket, code=WS_CLOSE_NO_TUNNEL, reason=f"no tunnel exists for udid: {udid}")
            return
        if port is None:
            port = tunnel.port
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(tunnel.address, port), timeout=CONNECT_TCP_TIMEOUT
            )
        except (OSError, asyncio.TimeoutError) as e:
            await _close_quietly(
                websocket,
                code=WS_CLOSE_CONNECT_FAILED,
                reason=f"failed to connect to [{tunnel.address}]:{port}: {str(e) or 'timed out'}",
            )
            return

        async def send(data: bytes) -> None:
            writer.write(data)
            await writer.drain()

        async def receive() -> Optional[bytes]:
            return await reader.read(CONNECT_CHUNK_SIZE) or None

        try:
            await _relay_websocket(websocket, send, receive, f"connect-{udid}-{port}")
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
            await _close_quietly(websocket)

    async def _query_upstreams(self, hops_remaining: int, refresh: bool = False) -> list[tuple[str, dict[str, Any]]]:
        """The listing of every registered upstream that answers, skipping those known to be down."""
        hops_remaining = min(hops_remaining, UPSTREAM_MAX_HOPS)
        if hops_remaining <= 0:
            return []
        urls = [
            url
            for url in sorted(self._tunneld_core.upstream_urls)
            if (url, hops_remaining) not in self._upstream_probes
        ]
        results = await asyncio.gather(
            *(_fetch_upstream(url, hops_remaining, refresh) for url in urls), return_exceptions=True
        )
        listings: list[tuple[str, dict[str, Any]]] = []
        for url, result in zip(urls, results):
            key = (url, hops_remaining)
            if not isinstance(result, BaseException):
                self._upstream_failures.pop(key, None)
                listings.append((url, result or {}))
                continue
            logger.debug(f"upstream tunneld {url} unreachable: {result!r}")
            self._upstream_failures[key] = self._upstream_failures.get(key, 0) + 1
            if self._upstream_failures[key] >= _UPSTREAM_MAX_FAILURES and key not in self._upstream_probes:
                logger.warning(f"upstream tunneld {url} is not answering, leaving it out until it does: {result!r}")
                self._upstream_probes[key] = asyncio.create_task(
                    self._probe_upstream(url, hops_remaining), name=f"probe-upstream-{url}"
                )
        return listings

    async def _probe_upstream(self, url: str, hops_remaining: int) -> None:
        """Wait until an upstream answers again, or is unregistered."""
        try:
            while url in self._tunneld_core.upstream_urls:
                await asyncio.sleep(_UPSTREAM_PROBE_INTERVAL)
                with suppress(Exception):
                    await _fetch_upstream(url, hops_remaining)
                    logger.info(f"upstream tunneld {url} answers again")
                    return
        finally:
            self._upstream_failures.pop((url, hops_remaining), None)
            del self._upstream_probes[(url, hops_remaining)]

    async def _find_upstream_owner(
        self, udid: str, hops_remaining: int, address: Optional[str] = None
    ) -> Optional[str]:
        """URL of the registered upstream serving ``udid`` (and, when given, that exact tunnel
        ``address``), or ``None``.

        Resolved from the upstreams' own listings — the same fetch `GET /` performs — and cached
        briefly, because a single device session opens many service connections."""
        if hops_remaining <= 0:
            return None
        now = time.monotonic()
        cache_key = f"{udid}@{address}" if address is not None else udid
        cached = self._upstream_owners.get(cache_key)
        if cached is not None and cached[0] > now:
            return cached[1]
        listings = await self._query_upstreams(hops_remaining)
        # Linux usbmuxd may report a UDID without its dashes (see TunneldCore.get_tunnel)
        wanted = udid.replace("-", "")
        for url, listing in listings:
            for served, entries in listing.items():
                if served.replace("-", "") != wanted:
                    continue
                if address is not None and not any(entry.get("tunnel-address") == address for entry in entries):
                    continue
                self._upstream_owners[cache_key] = (now + _UPSTREAM_OWNER_TTL, url)
                return url
        return None

    async def _bridge_to_upstream(
        self,
        websocket: fastapi.WebSocket,
        udid: str,
        port: Optional[int],
        hops_remaining: int,
        address: Optional[str] = None,
    ) -> bool:
        """Relay this ``/connect`` to the upstream tunneld that owns ``udid``.

        Returns ``False`` when no upstream serves the device, leaving the websocket untouched for
        the caller to close."""
        url = await self._find_upstream_owner(udid, hops_remaining, address)
        if url is None:
            return False
        parsed = urllib.parse.urlparse(url)
        if parsed.hostname is None:
            logger.debug(f"upstream tunneld {url} has no host to connect to")
            return False
        try:
            upstream = await asyncio.wait_for(
                ws_bridge.connect(
                    parsed.hostname,
                    parsed.port or 80,
                    udid,
                    port,
                    address=address,
                    extra_headers=[(UPSTREAM_HOPS_HEADER.encode(), str(hops_remaining - 1).encode())],
                ),
                timeout=CONNECT_TCP_TIMEOUT,
            )
        except (ConnectionError, OSError, asyncio.TimeoutError) as e:
            await _close_quietly(
                websocket,
                code=WS_CLOSE_CONNECT_FAILED,
                reason=f"failed to reach upstream {url}: {str(e) or 'timed out'}",
            )
            return True

        try:
            await _relay_websocket(websocket, upstream.send_bytes, upstream.recv_bytes, f"upstream-{udid}-{port}")
        finally:
            upstream.close()
            # pass the upstream's own close code through, so a client debugging a federated
            # topology sees 4404/4502 from the tunneld that actually refused
            await _close_quietly(websocket, code=upstream.close_code or 1000, reason=upstream.close_reason)
        return True

    def _run_app(self) -> None:
        # uvicorn's "asyncio" loop factory always builds a ProactorEventLoop on win32, bypassing the
        # selector policy pymobiledevice3 sets there (#1217, #1811); on the proactor loop the Wi-Fi
        # monitor's bonjour browse gets no answers (#2051). "none" leaves the loop to that policy.
        loop = "none" if sys.platform == "win32" else "asyncio"
        # per-message deflate would burn CPU compressing the mostly-encrypted tunnel
        # traffic bridged over /connect
        uvicorn.run(self._app, host=self.host, port=self.port, loop=loop, ws="wsproto", ws_per_message_deflate=False)
