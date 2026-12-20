import uuid
from unittest.mock import AsyncMock, Mock

import pytest

from pymobiledevice3.remote.core_device.screen_capture_service import SCREEN_RECORDING_FEATURE, ScreenCaptureService

RECORDING_ID = uuid.UUID("93ee7d69-8906-41fe-b383-ceb10dffd1d2")


@pytest.mark.asyncio
async def test_start_screen_recording_returns_recording_id():
    service = object.__new__(ScreenCaptureService)
    service.invoke = AsyncMock(return_value={"recordingID": RECORDING_ID})

    assert await service.start_screen_recording(codec="h264") == RECORDING_ID
    service.invoke.assert_awaited_once_with(
        SCREEN_RECORDING_FEATURE,
        {"displayUniqueID": None, "codec": "h264", "maskPolicy": "ignored", "wakeDisplay": True},
        action_identifier="com.apple.coredevice.action.startscreenrecording",
    )


@pytest.mark.asyncio
async def test_stop_screen_recording_hands_over_the_file():
    async def chunks(size):
        assert size == 4
        yield b"da"
        yield b"ta"

    service = object.__new__(ScreenCaptureService)
    service._service = Mock(iter_file_chunks=chunks)
    service.invoke = AsyncMock(return_value={"codec": "hevc", "duration": 3.9, "fileTransfer": {"expectedLength": 4}})

    recording = await service.stop_screen_recording(RECORDING_ID)

    service.invoke.assert_awaited_once_with(
        SCREEN_RECORDING_FEATURE,
        {"recordingID": RECORDING_ID},
        action_identifier="com.apple.coredevice.action.stopscreenrecording",
    )
    assert (recording.codec, recording.duration, recording.file_size) == ("hevc", 3.9, 4)
    assert b"".join([chunk async for chunk in recording.generator]) == b"data"
