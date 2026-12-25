"""
What tunneld learns about a device by connecting to it through its tunnel, once somebody asks.

The RSD handshake proves the tunnel carries traffic, and brings the device's model, its version and
the services it offers, all in one connection.
"""

import asyncio
import enum
import logging
import time
from contextlib import suppress
from typing import Any, Optional

from pymobiledevice3.exceptions import InvalidServiceError, MessageNotSupportedError
from pymobiledevice3.remote.ddi_services import DDI_SERVICES
from pymobiledevice3.remote.remote_service import mounted_ddi_build
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService

logger = logging.getLogger(__name__)

# Bounds the whole handshake, as connecting to a tunnel whose device is gone may hang
HANDSHAKE_TIMEOUT = 15.0
DEVELOPER_MODE_TIMEOUT = 5.0

# How long a check that failed is not repeated for; it doubles up to the maximum
RETRY_INTERVAL = 2.0
MAX_RETRY_INTERVAL = 30.0

# How long an answer is good for
REFRESH_INTERVAL = 60.0
REFRESH_TIMEOUT = 10.0


class DeviceStatus(str, enum.Enum):
    UNCHECKED = "unchecked"
    CHECKING = "checking"
    RESPONDING = "responding"
    NOT_RESPONDING = "not-responding"


class DeviceProbe:
    """
    Checks that a device answers through its tunnel, and keeps what it answered.

    A device keeps a single RSD connection per host (see ``remotexpc.default_handshake_uuid``), so
    one opened here replaces that of a command using the tunnel. Hence nothing connects to the
    device until `request_refresh`, which only somebody looking at the outcome calls, and the
    connection is closed once it was read.

    It only observes: a device that does not answer never affects its tunnel.
    """

    def __init__(self, address: str, port: int) -> None:
        self._address = address
        self._port = port
        self._task: Optional[asyncio.Task[None]] = None
        # The last RSD that was read. Closed, but it still knows the ports of the device's services
        self._rsd: Optional[RemoteServiceDiscoveryService] = None
        self._status = DeviceStatus.UNCHECKED
        self._checked_at: Optional[float] = None
        self._failures = 0
        self._next_check = 0.0
        self._display_name: Optional[str] = None
        self._developer_mode: Optional[bool] = None
        self._ddi_mounted: Optional[bool] = None

    def request_refresh(self) -> None:
        """Check the device in the background, unless a check is running or the last one is recent."""
        if self._task is not None and not self._task.done():
            return
        if time.monotonic() < self._next_check:
            return
        if self._status is DeviceStatus.UNCHECKED:
            self._status = DeviceStatus.CHECKING
        self._task = asyncio.create_task(self._check(), name=f"device-probe-{self._address}")

    async def close(self) -> None:
        if self._task is None:
            return
        self._task.cancel()
        with suppress(asyncio.CancelledError):
            await self._task

    def as_dict(self) -> dict[str, Any]:
        """The ``device-info`` of a listing entry. Unknown values are ``None``."""
        peer_info: dict[str, Any] = (self._rsd.peer_info if self._rsd is not None else None) or {}
        properties: dict[str, Any] = peer_info.get("Properties", {})
        return {
            "status": self._status.value,
            # An age rather than a time, as it is read on hosts whose clocks differ
            "checked-seconds-ago": None if self._checked_at is None else int(time.monotonic() - self._checked_at),
            "udid": properties.get("UniqueDeviceID"),
            "display-name": self._display_name,
            "product-type": properties.get("ProductType"),
            "product-version": properties.get("OSVersion"),
            "build-version": properties.get("BuildVersion"),
            "developer-mode": self._developer_mode,
            "ddi-mounted": self._ddi_mounted,
        }

    async def _check(self) -> None:
        # An image mounter that fails once may just be busy, which is no reason for an RSD connection
        if self._rsd is not None and self._failures < 2:
            answered = await self._refresh(self._rsd)
        else:
            answered = await self._handshake()
        if answered:
            self._failures = 0
            delay = REFRESH_INTERVAL
        else:
            delay = min(RETRY_INTERVAL * 2**self._failures, MAX_RETRY_INTERVAL)
            self._failures += 1
        self._next_check = time.monotonic() + delay

    async def _handshake(self) -> bool:
        """Connect to the device once and record the outcome. Returns whether it answered."""
        rsd = RemoteServiceDiscoveryService((self._address, self._port))
        developer_mode: Optional[bool] = None
        error: Optional[Exception] = None
        try:
            await asyncio.wait_for(rsd.connect(), HANDSHAKE_TIMEOUT)
            if rsd.lockdown is not None:
                # not part of the handshake
                developer_mode = await asyncio.wait_for(rsd.get_developer_mode_status(), DEVELOPER_MODE_TIMEOUT)
        except Exception as e:
            error = e
        finally:
            with suppress(Exception):
                await rsd.close()

        self._checked_at = time.monotonic()
        if error is not None:
            logger.debug(f"checking the device at [{self._address}]:{self._port} failed: {error!r}")
        if rsd.peer_info is None:
            # A single failure may only mean that a command connected at the same time, replacing ours
            if self._failures:
                self._status = DeviceStatus.NOT_RESPONDING
            return False
        # The device answered, even if reading the rest of it failed
        self._status = DeviceStatus.RESPONDING
        self._rsd = rsd
        self._display_name = rsd.lockdown.display_name if rsd.lockdown is not None else None
        self._developer_mode = developer_mode
        # offered only while a DDI is mounted
        self._ddi_mounted = any(name in DDI_SERVICES for name in rsd.peer_info.get("Services", {}))
        return True

    async def _refresh(self, rsd: RemoteServiceDiscoveryService) -> bool:
        """
        Read again the one thing that changes while a tunnel is up: whether a DDI is mounted.

        Asks the image mounter, on the port the handshake gave, so as not to open an RSD connection.
        Returns whether it answered.
        """
        try:
            self._ddi_mounted = await asyncio.wait_for(mounted_ddi_build(rsd), REFRESH_TIMEOUT) is not None
        except InvalidServiceError:
            # Without an image mounter the services of the handshake are all there is to go by
            return True
        except MessageNotSupportedError:
            # It answered, but not with the list of images
            self._ddi_mounted = None
        except Exception as e:
            logger.debug(f"image mounter at [{self._address}] does not answer: {e!r}")
            return False
        self._checked_at = time.monotonic()
        return True
