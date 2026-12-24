import asyncio
import struct
from unittest.mock import AsyncMock, Mock, patch

from pymobiledevice3.remote.core_device.vnc_server import VncStreamServer
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService

DELTA = (1,)
KEYFRAME = (32, 33, 34, 19)  # VPS, SPS, PPS, IDR


def _server() -> tuple[VncStreamServer, Mock, Mock]:
    server = VncStreamServer(RemoteServiceDiscoveryService(("127.0.0.1", 0)))
    server._clients.add(Mock())
    # Synthetic NALs exercise packet handling, not bitstream parsing.
    server._rps_tracker = Mock(check_slice=Mock(return_value=set()))
    decoder = Mock()
    server._transcoder = decoder
    transport = Mock(sendto=AsyncMock())
    server._active_transport = transport
    server._rtcp_dest = ("127.0.0.1", 1234)
    server._local_ssrc, server._remote_ssrc = 1, 2
    return server, transport, decoder


async def _receive(server: VncStreamServer, transport: Mock, *nal_types: int) -> None:
    """Feed single-NAL RTP packets, each marking the end of one access unit."""
    packets = [struct.pack(">BBHII", 0x80, 0xE0, i, i, 2) + bytes([nt << 1, 1, 0x80]) for i, nt in enumerate(nal_types)]
    transport.recv = AsyncMock(side_effect=[*packets, OSError()])
    await server._udp_recv_and_pipe(transport)


async def _refresh(server: VncStreamServer, now: float) -> None:
    server._fire_decoder_refresh(now, reason="test")
    await asyncio.gather(*server._pli_tasks)


async def test_an_unanswered_keyframe_request_is_sent_again() -> None:
    server, transport, decoder = _server()

    await _refresh(server, 100.0)
    await _refresh(server, 100.5)  # the requested IDR may still be on its way
    assert transport.sendto.await_count == 1

    await _refresh(server, 101.0)
    assert transport.sendto.await_count == 2
    await _receive(server, transport, *DELTA)
    decoder.feed.assert_not_called()  # still waiting for the IDR

    replacement = Mock()
    with patch.object(server, "_new_transcoder", return_value=replacement):
        await _receive(server, transport, *KEYFRAME)
    assert not server._refresh_pending
    decoder.close.assert_called_once()
    replacement.feed.assert_called_once()


async def _recover(server: VncStreamServer, seconds: range) -> None:
    """Run the recovery check once a second, with frames arriving all along."""
    for now in seconds:
        server._au_byte_window.append((now, 1))
        await server._recover_keyframe(now)
        await asyncio.gather(*server._pli_tasks)


async def test_an_encoder_ignoring_keyframe_requests_is_restarted() -> None:
    server, transport, _ = _server()
    with patch.object(server, "_switch_video", AsyncMock()) as restart:
        await _refresh(server, 100.0)
        await _recover(server, range(101, 103))
        assert transport.sendto.await_count == 3
        restart.assert_not_awaited()

        await _recover(server, range(103, 104))
        restart.assert_awaited_once()

        # Still no keyframe: spaced out, and not forever.
        await _recover(server, range(104, 118))
        restart.assert_awaited_once()
        await _recover(server, range(118, 300))
        assert restart.await_count == 3


async def test_an_idle_screen_is_not_restarted() -> None:
    server, _, _ = _server()
    with patch.object(server, "_switch_video", AsyncMock()) as restart:
        await _refresh(server, 100.0)
        for now in range(101, 200):
            assert not await server._recover_keyframe(now)
        restart.assert_not_awaited()


async def test_a_failed_restart_is_tried_again() -> None:
    server, _, _ = _server()
    server._active_transport = None
    with patch.object(server, "_switch_video", AsyncMock(side_effect=OSError())) as restart:
        assert await server._recover_keyframe(100.0)
        assert not await server._recover_keyframe(101.0)
        assert await server._recover_keyframe(115.0)
        assert restart.await_count == 2


async def test_a_restarted_stream_decodes_from_its_first_keyframe() -> None:
    server, transport, _ = _server()
    server._transcoder = None
    server._consecutive_restarts = 1
    await _refresh(server, 100.0)

    decoder = Mock()
    with patch.object(server, "_new_transcoder", return_value=decoder):
        await _receive(server, transport, *KEYFRAME, *DELTA)
    assert decoder.feed.call_count == 2
    assert server._consecutive_restarts == 0
