from typing import Any, cast

import pytest

from pymobiledevice3.remote.core_device.device_info import DeviceInfoService, angle_measurement, duration
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.remote.remotexpc import RemoteXPCConnection
from pymobiledevice3.remote.xpc_message import XpcInt64Type, XpcUInt64Type

DEVICE_INFO = "com.apple.coredevice.deviceinfo"
STATUS = "CoreDevice.XPCMessageKey.sideChannelStatus"


class _Lock:
    async def __aenter__(self) -> None:
        pass

    async def __aexit__(self, *_: Any) -> None:
        pass


class StreamingConnection:
    """Records the request and answers it with one batch of *elements*, then the end of the stream."""

    def __init__(self, elements: list[Any]) -> None:
        self.sent: list[dict[str, Any]] = []
        self._responses = [{STATUS: {"pushing": {"elements": elements}}}, {STATUS: {"finishStreaming": {}}}]
        self._request_lock = _Lock()

    async def send_request(self, request: dict[str, Any], wanting_reply: bool = False) -> None:
        self.sent.append(request)

    async def receive_response(self) -> dict[str, Any]:
        return self._responses.pop(0)


def make_service(elements: list[Any]) -> tuple[DeviceInfoService, StreamingConnection]:
    rsd = RemoteServiceDiscoveryService(("127.0.0.1", 0))
    features = ["com.apple.coredevice.feature.monitormotion", "com.apple.coredevice.feature.streamstandbystate"]
    rsd.peer_info = {
        "Properties": {"OSVersion": "27.3"},
        "Services": {DEVICE_INFO: {"Port": "1024", "Properties": {"Features": features}}},
    }
    rsd.udid = "udid"
    service = DeviceInfoService(rsd)
    connection = StreamingConnection(elements)
    service._service = cast(RemoteXPCConnection, connection)
    return service, connection


def test_duration_is_split_into_the_halves_of_a_128_bit_attosecond_count() -> None:
    assert duration(0.5) == [XpcInt64Type(0), XpcUInt64Type(5 * 10**17)]
    # 100 s is 10**20 attoseconds, which no longer fits the low 64 bits.
    high, low = duration(100)
    assert isinstance(high, XpcInt64Type)
    assert isinstance(low, XpcUInt64Type)
    assert (int(high) << 64) + int(low) == 10**20


def test_angle_measurement_is_in_degrees() -> None:
    measurement = angle_measurement(2)
    assert measurement["value"] == 2.0
    assert isinstance(measurement["value"], float)
    assert measurement["unit"]["symbol"] == "°"
    assert measurement["unit"]["converter"]["coefficient"] == pytest.approx(0.017453292519943295)


@pytest.mark.asyncio
async def test_standby_state_is_a_plain_stream_of_its_feature() -> None:
    service, connection = make_service([{"standByVisible": False, "lockScreenVisible": True}])

    updates = [update async for update in service.standby_state_updates()]

    assert updates == [{"standByVisible": False, "lockScreenVisible": True}]
    assert connection.sent[0]["CoreDevice.featureIdentifier"] == "com.apple.coredevice.feature.streamstandbystate"
    assert "CoreDevice.actionIdentifier" not in connection.sent[0]


@pytest.mark.asyncio
async def test_motion_streams_are_actions_of_the_one_motion_feature() -> None:
    """The motion feature answers its capabilities by default; each stream is asked for by action,
    the angle streams with a threshold and an interval in the types the device decodes."""
    service, connection = make_service([{"timestamp": 1.0}])

    assert [update async for update in service.hinge_angle_updates(2, 0.5)] == [{"timestamp": 1.0}]

    request = connection.sent[0]
    assert request["CoreDevice.featureIdentifier"] == "com.apple.coredevice.feature.monitormotion"
    assert request["CoreDevice.actionIdentifier"] == "com.apple.coredevice.action.streamhingeangle"
    assert request["CoreDevice.input"]["actualInput"] == {
        "changeThreshold": angle_measurement(2),
        "updateInterval": duration(0.5),
    }

    for method, action in (
        ("spatial_orientation_updates", "streamspatialorientation"),
        ("device_motion_state_updates", "streamdevicemotionstate"),
    ):
        service, connection = make_service([])
        assert [update async for update in getattr(service, method)()] == []
        assert connection.sent[0]["CoreDevice.actionIdentifier"] == f"com.apple.coredevice.action.{action}"
