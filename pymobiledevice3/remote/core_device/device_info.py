import logging
import math
from collections.abc import AsyncIterator
from typing import Any, Optional

from pymobiledevice3.remote.core_device.core_device_service import CoreDeviceService
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.remote.xpc_message import XpcInt64Type, XpcUInt64Type

logger = logging.getLogger(__name__)

MONITOR_MOTION_FEATURE = "com.apple.coredevice.feature.monitormotion"


def angle_measurement(degrees: float) -> dict[str, Any]:
    """An angle the way the device decodes one: a Swift ``Measurement<UnitAngle>`` in degrees."""
    return {
        "value": float(degrees),
        "unit": {"symbol": "°", "converter": {"coefficient": math.pi / 180, "constant": 0.0}},
    }


def duration(seconds: float) -> list[Any]:
    """A time span the way the device decodes one: a Swift ``Duration``, which is a 128-bit count
    of attoseconds sent as its high (signed) and low (unsigned) 64-bit halves."""
    attoseconds = round(seconds * 10**18)
    return [XpcInt64Type(attoseconds >> 64), XpcUInt64Type(attoseconds & (2**64 - 1))]


def select_display(display_info: dict[str, Any], display_id: Optional[int] = None) -> dict[str, Any]:
    """Pick one display out of a :meth:`DeviceInfoService.get_display_info` reply.

    :param display_info: The ``get_display_info`` / ``display_info_updates`` reply.
    :param display_id: The ``displayId`` to pick. ``None`` picks the built-in display that is
                       currently in use: a foldable lights only one of its panels at a time,
                       and flags it ``active`` (or, failing that, reports its
                       ``backlightState`` as other than ``off``). Falls back to the primary
                       display, with a warning when the reply tells nothing about several
                       built-in displays.
    :return: The display's entry. A synthetic ``{"displayId": display_id}`` when the reply
             doesn't list ``display_id``, or ``{"displayId": 1}`` when it lists no display.
    """
    displays: list[dict[str, Any]] = display_info.get("displays", [])
    if display_id is not None:
        for display in displays:
            if display.get("displayId") == display_id:
                return display
        return {"displayId": display_id}
    built_in = [display for display in displays if not display.get("external")]
    for display in built_in:
        if display.get("active"):
            return display
    # A reply can carry the panels' backlight without the ``active`` flag.
    for display in built_in:
        if display.get("backlightState", "off") != "off":
            return display
    if len(built_in) > 1 and not any("active" in d or "backlightState" in d for d in built_in):
        _warn_no_display_in_use()
    for display in displays:
        if display.get("primary"):
            return display
    return {"displayId": 1}


_warned_no_display_in_use = False


def _warn_no_display_in_use() -> None:
    """Say, once, that the device doesn't tell which of its built-in displays is in use.

    The DeveloperDiskImage's ``dtdeviceinfod`` produces the reply, and the one in the 27A5228h
    DDI reports neither ``active`` nor ``backlightState``; the one in 27B52 does.
    """
    global _warned_no_display_in_use
    if _warned_no_display_in_use:
        return
    _warned_no_display_in_use = True
    logger.warning(
        "The device has several built-in displays and its DeveloperDiskImage doesn't report which one is in use; "
        "using the primary display. Pick one with --display-id, or mount a newer DeveloperDiskImage (e.g. "
        "`pymobiledevice3 cryptex uninstall com.apple.MobileAsset.DDI` and then `pymobiledevice3 cryptex "
        "auto-install --restore-dir /Library/Developer/DeveloperDiskImages/iOS_DDI/Restore` with a current Xcode)."
    )


_ORIENTATION_DEGREES = {"rot0": 0, "rot90": 90, "rot180": 180, "rot270": -90}


def display_rotation(display: dict[str, Any]) -> int:
    """Degrees (clockwise, one of 0/90/180/-90) to turn a display's captured frames to show them upright.

    The screen stream captures a display in its native orientation. A display whose UI is
    turned relative to that (a foldable's inner panel held sideways reports ``rot90``) arrives
    sideways, and turns upright by ``currentOrientation``.
    """
    return _ORIENTATION_DEGREES.get(display.get("currentOrientation", "rot0"), 0)


class DeviceInfoService(CoreDeviceService):
    """
    Query device information
    """

    SERVICE_NAME = "com.apple.coredevice.deviceinfo"

    def __init__(self, rsd: RemoteServiceDiscoveryService):
        super().__init__(rsd, self.SERVICE_NAME)

    async def get_device_info(self) -> dict[str, Any]:
        """
        Get device information
        """
        return await self.invoke("com.apple.coredevice.feature.getdeviceinfo", {})

    async def get_display_info(self) -> dict[str, Any]:
        """
        Get display information
        """
        return await self.invoke("com.apple.coredevice.feature.getdisplayinfo", {})

    async def display_info_updates(self) -> AsyncIterator[dict[str, Any]]:
        """
        Stream the device's display information: one :meth:`get_display_info`-shaped snapshot
        every time a display changes (e.g. a foldable switching between its panels)
        """
        async for element in self.stream_invoke("com.apple.coredevice.feature.displayinfoupdates", {}):
            yield element

    async def standby_state_updates(self) -> AsyncIterator[dict[str, Any]]:
        """
        Stream whether StandBy and the lock screen are showing: the current
        ``{"standByVisible", "lockScreenVisible"}`` first, then one more every time either changes
        """
        async for element in self.stream_invoke("com.apple.coredevice.feature.streamstandbystate", {}):
            yield element

    async def get_auth_listing_identifiers(self) -> dict[str, Any]:
        """
        Get the hardware identifiers a device is listed by for signing (ECID, chip and board IDs,
        serial number, Secure Element and eUICC identifiers)
        """
        return await self.invoke("com.apple.coredevice.feature.getauthlistingidentifiers", {})

    async def get_motion_capabilities(self) -> dict[str, bool]:
        """
        Get which motion streams the device offers: ``hingeAngle`` (:meth:`hinge_angle_updates`),
        ``spatialOrientation`` (:meth:`spatial_orientation_updates`) and ``deviceMotionState``
        (:meth:`device_motion_state_updates`)
        """
        return await self.invoke(MONITOR_MOTION_FEATURE, {})

    async def device_motion_state_updates(self) -> AsyncIterator[dict[str, Any]]:
        """
        Stream CoreMotion's device motion state: ``{"timestamp", "properties"}`` snapshots, the
        properties being unnamed by the device (``propertyA``, ``propertyB``, ...)
        """
        async for element in self.stream_invoke(
            MONITOR_MOTION_FEATURE, {}, action_identifier="com.apple.coredevice.action.streamdevicemotionstate"
        ):
            yield element

    async def hinge_angle_updates(
        self, change_threshold: float = 1.0, update_interval: float = 0.1
    ) -> AsyncIterator[dict[str, Any]]:
        """
        Stream a foldable's hinge angle: ``angle``, ``mechanicalAngle``, ``minAngle``, ``maxAngle``
        and ``velocity`` as ``{"value", "unit"}`` measurements, with their validity flags

        :param change_threshold: Report only a change of at least this many degrees.
        :param update_interval: Seconds between the samples the device takes.
        """
        async for element in self.stream_invoke(
            MONITOR_MOTION_FEATURE,
            {"changeThreshold": angle_measurement(change_threshold), "updateInterval": duration(update_interval)},
            action_identifier="com.apple.coredevice.action.streamhingeangle",
        ):
            yield element

    async def spatial_orientation_updates(
        self, change_threshold: float = 1.0, update_interval: float = 0.1
    ) -> AsyncIterator[dict[str, Any]]:
        """
        Stream how the device is held in space: ``pitch``, ``roll`` and ``yaw`` as
        ``{"value", "unit"}`` measurements, and the same attitude as a ``quaternion``

        :param change_threshold: Report only a change of at least this many degrees.
        :param update_interval: Seconds between the samples the device takes.
        """
        async for element in self.stream_invoke(
            MONITOR_MOTION_FEATURE,
            {"changeThreshold": angle_measurement(change_threshold), "updateInterval": duration(update_interval)},
            action_identifier="com.apple.coredevice.action.streamspatialorientation",
        ):
            yield element

    async def query_mobilegestalt(self, keys: list[str]) -> dict[str, Any]:
        """
        Query MobileGestalt.

        Can only be performed to specific devices
        """
        return await self.invoke("com.apple.coredevice.feature.querymobilegestalt", {"keys": keys})

    async def get_lockstate(self) -> dict[str, Any]:
        """
        Get lockstate
        """
        return await self.invoke("com.apple.coredevice.feature.getlockstate", {})
