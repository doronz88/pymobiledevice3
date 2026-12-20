import uuid
from collections.abc import AsyncIterator
from typing import Callable, ClassVar, Optional

import pytest

from pymobiledevice3.remote.core_device import screen_stream
from pymobiledevice3.remote.core_device.screen_capture_service import ScreenRecording
from pymobiledevice3.remote.core_device.screen_stream import ScreenStreamServer
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService

MP4_CHUNKS = [b"ftyp", b"moov", b"mdat"]


class FakeScreenCaptureService:
    """The device side: one recording at a time, handed over once."""

    calls: ClassVar[list[str]] = []
    running: ClassVar[Optional[uuid.UUID]] = None
    fail_transfer: ClassVar[bool] = False

    def __init__(self, _rsd: RemoteServiceDiscoveryService) -> None:
        pass

    async def __aenter__(self) -> "FakeScreenCaptureService":
        return self

    async def __aexit__(self, *_: object) -> None:
        pass

    async def start_screen_recording(self) -> uuid.UUID:
        cls = FakeScreenCaptureService
        assert cls.running is None
        cls.calls.append("start")
        cls.running = uuid.uuid4()
        return cls.running

    async def stop_screen_recording(self, recording_id: uuid.UUID) -> ScreenRecording:
        cls = FakeScreenCaptureService
        assert recording_id == cls.running
        cls.calls.append("stop")
        cls.running = None

        async def chunks() -> AsyncIterator[bytes]:
            for chunk in MP4_CHUNKS:
                yield chunk
            if cls.fail_transfer:
                raise ConnectionError("device went away")

        return ScreenRecording(codec="hevc", duration=1.0, file_size=len(b"".join(MP4_CHUNKS)), generator=chunks())

    async def cancel_screen_recording(self, recording_id: uuid.UUID) -> None:
        cls = FakeScreenCaptureService
        assert recording_id == cls.running
        cls.calls.append("cancel")
        cls.running = None


class FakeWriter:
    def __init__(self) -> None:
        self.data = b""

    def write(self, data: bytes) -> None:
        self.data += data

    async def drain(self) -> None:
        pass


@pytest.fixture
def make_server(monkeypatch: pytest.MonkeyPatch) -> Callable[[], ScreenStreamServer]:
    FakeScreenCaptureService.calls = []
    FakeScreenCaptureService.running = None
    FakeScreenCaptureService.fail_transfer = False
    monkeypatch.setattr(screen_stream, "ScreenCaptureService", FakeScreenCaptureService)

    # Built by the test itself, inside its event loop (see test_screen_stream_clipboard.py).
    def _make() -> ScreenStreamServer:
        return ScreenStreamServer(RemoteServiceDiscoveryService(("127.0.0.1", 0)))

    return _make


@pytest.mark.asyncio
async def test_stop_answers_with_the_mp4_the_device_hands_over(make_server: Callable[[], ScreenStreamServer]) -> None:
    server = make_server()
    await server._record_start()
    assert server._recording_id is not None
    writer = FakeWriter()
    await server._record_stop(writer)  # type: ignore[arg-type]
    head, _, body = writer.data.partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200 OK\r\n")
    assert b"Content-Type: video/mp4" in head
    assert b"Content-Length: 12" in head
    assert body == b"ftypmoovmdat"
    assert server._recording_id is None


@pytest.mark.asyncio
async def test_second_start_keeps_the_running_recording(make_server: Callable[[], ScreenStreamServer]) -> None:
    server = make_server()
    await server._record_start()
    first = server._recording_id
    await server._record_start()
    assert server._recording_id == first
    assert FakeScreenCaptureService.calls == ["start"]


@pytest.mark.asyncio
async def test_stop_without_a_recording_is_refused(make_server: Callable[[], ScreenStreamServer]) -> None:
    writer = FakeWriter()
    await make_server()._record_stop(writer)  # type: ignore[arg-type]
    assert writer.data.startswith(b"HTTP/1.1 409 Conflict\r\n")
    assert FakeScreenCaptureService.calls == []


@pytest.mark.asyncio
async def test_failed_transfer_leaves_a_short_body_and_no_recording(
    make_server: Callable[[], ScreenStreamServer],
) -> None:
    FakeScreenCaptureService.fail_transfer = True
    server = make_server()
    await server._record_start()
    writer = FakeWriter()
    await server._record_stop(writer)  # type: ignore[arg-type]
    assert writer.data.count(b"HTTP/1.1") == 1
    assert server._recording_id is None


@pytest.mark.asyncio
async def test_cancel_discards_a_recording_left_running(make_server: Callable[[], ScreenStreamServer]) -> None:
    server = make_server()
    await server._record_cancel()
    assert FakeScreenCaptureService.calls == []
    await server._record_start()
    await server._record_cancel()
    assert FakeScreenCaptureService.calls == ["start", "cancel"]
    assert server._recording_id is None
