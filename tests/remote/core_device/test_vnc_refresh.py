import asyncio
import struct
from unittest.mock import AsyncMock, Mock, patch

from pymobiledevice3.remote.core_device.vnc_server import VncStreamServer
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService


async def test_lost_refresh_retries_on_deltas_until_keyframe() -> None:
    server = VncStreamServer(RemoteServiceDiscoveryService(("127.0.0.1", 0)))
    server._clients.add(Mock())
    # Synthetic NALs exercise packet handling, not bitstream parsing.
    server._rps_tracker = Mock(check_slice=Mock(return_value=set()))
    decoder = Mock()
    server._transcoder = decoder
    transport = Mock()
    transport.sendto = AsyncMock()
    server._active_transport = transport
    server._rtcp_dest = ("127.0.0.1", 1234)
    server._local_ssrc, server._remote_ssrc = 1, 2
    loop = asyncio.get_running_loop()

    async def receive(*nal_types: int) -> None:
        # Single-NAL RTP packets, each marking the end of one access unit.
        packets = [
            struct.pack(">BBHII", 0x80, 0xE0, i, i, 2) + bytes([nt << 1, 1, 0x80]) for i, nt in enumerate(nal_types)
        ]
        transport.recv = AsyncMock(side_effect=[*packets, OSError()])
        await server._udp_recv_and_pipe(transport)
        await asyncio.gather(*server._pli_tasks)

    server._fire_decoder_refresh(loop.time(), reason="client-connect")
    await asyncio.gather(*server._pli_tasks)
    await receive(1)
    assert transport.sendto.await_count == 1

    # Lose the first PLI or its response. Deltas keep arriving after the deadline.
    server._last_refresh_t -= 1.5
    await receive(1, 1)
    assert transport.sendto.await_count == 2
    assert server._refresh_pending
    decoder.feed.assert_not_called()

    # The second request has a longer grace period. A clean IDR ends the wait.
    server._last_refresh_t -= 1.5
    replacement = Mock()
    with patch.object(server, "_new_transcoder", return_value=replacement):
        await receive(1, 32, 33, 34, 19)  # delta, VPS, SPS, PPS, IDR
    assert transport.sendto.await_count == 2
    assert not server._refresh_pending
    decoder.close.assert_called_once()
    replacement.feed.assert_called_once_with(b"\x00\x00\x00\x01\x26\x01\x80")
