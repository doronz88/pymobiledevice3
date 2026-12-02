import asyncio
from typing import cast

import pytest
from typer.testing import CliRunner

from pymobiledevice3 import __main__
from pymobiledevice3.remote.core_device import hid_service
from pymobiledevice3.remote.core_device.hid_service import (
    DIGITIZER_EDGE_BOTTOM,
    DIGITIZER_EDGE_NONE,
    DIGITIZER_EVENT_END,
    DIGITIZER_EVENT_POSITION,
    DIGITIZER_EVENT_START,
    build_digitizer_event,
)
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.remote.remotexpc import RemoteXPCConnection
from pymobiledevice3.remote.xpc_message import XpcUInt64Type


def test_digitizer_event_envelope_and_types():
    event = build_digitizer_event(0.25, 0.75, DIGITIZER_EVENT_START)
    assert event["messageType"] == "IndigoDigitizerEvent"
    assert event["featureIdentifier"] == "com.apple.coredevice.feature.remote.hid.digitizer"
    payload = event["payload"]
    assert payload["pointOne"] == {"x": 0.25, "y": 0.75}
    assert all(isinstance(v, float) for v in payload["pointOne"].values())
    assert "pointTwo" not in payload
    for key, value in (("eventType", DIGITIZER_EVENT_START), ("edge", DIGITIZER_EDGE_NONE), ("target", 0)):
        assert payload[key] == value
        assert isinstance(payload[key], XpcUInt64Type)


def test_digitizer_event_second_finger_and_edge():
    event = build_digitizer_event(0, 1, DIGITIZER_EVENT_POSITION, second=(1, 0), edge=DIGITIZER_EDGE_BOTTOM)
    payload = event["payload"]
    assert payload["pointOne"] == {"x": 0.0, "y": 1.0}
    assert payload["pointTwo"] == {"x": 1.0, "y": 0.0}
    assert payload["edge"] == DIGITIZER_EDGE_BOTTOM


@pytest.mark.parametrize("point", [(-0.01, 0.5), (0.5, 1.01), (2, 3)])
def test_digitizer_event_rejects_coordinates_outside_the_screen(point):
    x, y = point
    with pytest.raises(ValueError):
        build_digitizer_event(x, y, DIGITIZER_EVENT_START)
    with pytest.raises(ValueError):
        build_digitizer_event(0.5, 0.5, DIGITIZER_EVENT_START, second=point)


def _recording_service(monkeypatch):
    sent = []

    async def send_digitizer(x, y, event_type, *, second=None, edge=DIGITIZER_EDGE_NONE, target=0):
        sent.append((event_type, x, y, second, edge))

    async def sleep(delay):
        pass

    monkeypatch.setattr(hid_service.asyncio, "sleep", sleep)
    service = hid_service.IndigoHIDService(RemoteServiceDiscoveryService(("127.0.0.1", 0)))
    monkeypatch.setattr(service, "send_digitizer", send_digitizer)
    return service, sent


@pytest.mark.asyncio
async def test_tap_is_start_then_end_at_one_point(monkeypatch):
    service, sent = _recording_service(monkeypatch)
    await service.tap(0.3, 0.7)
    assert sent == [
        (DIGITIZER_EVENT_START, 0.3, 0.7, None, DIGITIZER_EDGE_NONE),
        (DIGITIZER_EVENT_END, 0.3, 0.7, None, DIGITIZER_EDGE_NONE),
    ]


@pytest.mark.asyncio
async def test_drag_moves_both_fingers_and_keeps_the_edge(monkeypatch):
    service, sent = _recording_service(monkeypatch)
    await service.drag(0.5, 0.4, 0.5, 0.2, steps=2, duration=0, edge=DIGITIZER_EDGE_BOTTOM, second=(0.5, 0.6, 0.5, 0.8))
    assert [event for event, *_ in sent] == [
        DIGITIZER_EVENT_START,
        DIGITIZER_EVENT_POSITION,
        DIGITIZER_EVENT_POSITION,
        DIGITIZER_EVENT_END,
    ]
    assert [(x, round(y, 6), (round(o[0], 6), round(o[1], 6))) for _, x, y, o, _ in sent] == [
        (0.5, 0.4, (0.5, 0.6)),
        (0.5, 0.3, (0.5, 0.7)),
        (0.5, 0.2, (0.5, 0.8)),
        (0.5, 0.2, (0.5, 0.8)),
    ]
    assert {edge for *_, edge in sent} == {DIGITIZER_EDGE_BOTTOM}


@pytest.mark.asyncio
async def test_drag_off_the_screen_sends_nothing(monkeypatch):
    service, sent = _recording_service(monkeypatch)
    with pytest.raises(ValueError):
        await service.drag(0.5, 0.5, 0.5, 1.2, steps=4, duration=0)
    assert sent == []


@pytest.mark.asyncio
async def test_close_waits_for_dtuhidd_before_closing(monkeypatch):
    events = []

    class Connection:
        async def close(self):
            events.append("close")

    async def sleep(delay):
        events.append(delay)

    monkeypatch.setattr(hid_service.asyncio, "sleep", sleep)
    service = hid_service.IndigoHIDService(RemoteServiceDiscoveryService(("127.0.0.1", 0)))
    service._service = cast(RemoteXPCConnection, Connection())
    await service.close()
    assert events == [0.1, "close"]


@pytest.mark.asyncio
async def test_close_without_a_connection_does_not_wait(monkeypatch):
    async def sleep(delay):
        raise AssertionError("waited")

    monkeypatch.setattr(hid_service.asyncio, "sleep", sleep)
    await hid_service.IndigoHIDService(RemoteServiceDiscoveryService(("127.0.0.1", 0))).close()


@pytest.mark.asyncio
async def test_close_cancelled_during_the_wait_still_closes(monkeypatch):
    closed = []

    class Connection:
        async def close(self):
            closed.append(True)

    async def sleep(delay):
        raise asyncio.CancelledError

    monkeypatch.setattr(hid_service.asyncio, "sleep", sleep)
    service = hid_service.IndigoHIDService(RemoteServiceDiscoveryService(("127.0.0.1", 0)))
    service._service = cast(RemoteXPCConnection, Connection())
    with pytest.raises(asyncio.CancelledError):
        await service.close()
    assert closed == [True]


@pytest.mark.parametrize(
    "argv",
    [
        ["tap", "200", "400"],
        ["drag", "0.5", "0.5", "0.5", "1.5"],
        ["drag", "0.5", "0.5", "0.5", "0.6", "--steps", "0"],
        ["drag", "0.5", "0.5", "0.5", "0.6", "--second", "0.5", "0.5", "0.5", "2"],
    ],
)
def test_hid_touch_commands_reject_out_of_range_values_as_usage_errors(argv):
    # Pixel coordinates are an easy mistake: universal-hid-service takes 0..65535
    result = CliRunner().invoke(__main__.app, ["developer", "core-device", "hid", *argv])
    assert result.exit_code == 2
    assert "Invalid value" in result.output
