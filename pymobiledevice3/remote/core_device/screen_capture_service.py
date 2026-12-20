import dataclasses
import uuid
from collections.abc import AsyncIterable
from typing import Any, Optional

from pymobiledevice3.remote.core_device.core_device_service import CoreDeviceService
from pymobiledevice3.remote.core_device.device_info import DeviceInfoService, select_display
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService

SCREEN_RECORDING_FEATURE = "com.apple.coredevice.feature.screenrecording"


@dataclasses.dataclass
class ScreenRecording:
    """A finished screen recording: an MP4 file the device hands over once."""

    codec: str
    duration: float
    file_size: int
    generator: AsyncIterable[bytes]


class ScreenCaptureService(CoreDeviceService):
    """
    Capture screenshots and screen recordings from the device
    """

    SERVICE_NAME = "com.apple.coredevice.screencaptureservice"

    def __init__(self, rsd: RemoteServiceDiscoveryService):
        super().__init__(rsd, self.SERVICE_NAME)

    async def active_display_unique_id(self) -> Optional[str]:
        """Return the ``uniqueId`` of the built-in display in use, to pass to :meth:`capture_screenshot`.

        On a foldable that is the panel currently lit (see :func:`select_display`): its primary
        display is the cover panel, which is off, and captures black, while the device is
        unfolded. ``None`` when the display in use is the primary one, or carries no ``uniqueId``.
        """
        async with DeviceInfoService(self.rsd) as info:
            display = select_display(await info.get_display_info())
        if display.get("primary"):
            return None
        return display.get("uniqueId")

    async def capture_screenshot(
        self, display_unique_id: Optional[str] = None, requested_format: str = "png"
    ) -> dict[str, Any]:
        """
        Capture a screenshot from the device.

        :param display_unique_id: Optional identifier of the display to capture. When ``None``,
                                  the primary display is captured.
        :param requested_format: Image format (currently only ``"png"`` is supported by the device).
        :return: dict containing ``image`` (raw image bytes), ``displayUniqueID`` and ``imageFormat``.
        """
        return await self.invoke(
            "com.apple.coredevice.feature.capturescreenshot",
            {
                "displayUniqueID": display_unique_id,
                "requestedFormat": requested_format,
            },
            action_identifier="com.apple.coredevice.action.capturescreenshot",
        )

    async def start_screen_recording(
        self,
        display_unique_id: Optional[str] = None,
        codec: str = "hevc",
        mask_policy: str = "ignored",
        wake_display: bool = True,
    ) -> uuid.UUID:
        """
        Start recording the screen into a video file on the device (needs the Xcode 27.3 DDI or newer).

        The device encodes the video itself, so unlike the mirroring stream it loses no frames to
        the network. End it with :meth:`stop_screen_recording` or :meth:`cancel_screen_recording`;
        the device keeps one recording at a time, and cancels one left running only after two hours.

        :param display_unique_id: Display to record. Only the primary display (``None``) is supported.
        :param codec: ``"hevc"`` or ``"h264"``.
        :param mask_policy: ``"ignored"``, ``"black"`` or ``"premultipliedAlpha"``. The device records
                            the full framebuffer whichever is given.
        :param wake_display: Wake the display first, so a sleeping device does not record black.
        :return: Identifier of the recording, to stop or cancel it with.
        :raises DeviceFeatureNotSupportedError: The mounted DDI predates screen recording.
        """
        response = await self.invoke(
            SCREEN_RECORDING_FEATURE,
            {
                "displayUniqueID": display_unique_id,
                "codec": codec,
                "maskPolicy": mask_policy,
                "wakeDisplay": wake_display,
            },
            action_identifier="com.apple.coredevice.action.startscreenrecording",
        )
        return response["recordingID"]

    async def stop_screen_recording(self, recording_id: uuid.UUID) -> ScreenRecording:
        """
        Finish a recording and receive its video.

        :param recording_id: Identifier :meth:`start_screen_recording` returned.
        :return: The recording. Its ``generator`` yields the MP4 file and must be read before any
                 other request on this service.
        """
        response = await self.invoke(
            SCREEN_RECORDING_FEATURE,
            {"recordingID": recording_id},
            action_identifier="com.apple.coredevice.action.stopscreenrecording",
        )
        file_size = response["fileTransfer"]["expectedLength"]
        return ScreenRecording(
            codec=response["codec"],
            duration=response["duration"],
            file_size=file_size,
            generator=self.service.iter_file_chunks(file_size),
        )

    async def cancel_screen_recording(self, recording_id: uuid.UUID) -> None:
        """
        Discard a recording without receiving its video.

        :param recording_id: Identifier :meth:`start_screen_recording` returned.
        """
        await self.invoke(
            SCREEN_RECORDING_FEATURE,
            {"recordingID": recording_id},
            action_identifier="com.apple.coredevice.action.cancelscreenrecording",
        )
