from typing import Any, Callable, ClassVar, Optional

import pytest

from pymobiledevice3.remote.core_device import screen_stream
from pymobiledevice3.remote.core_device.screen_stream import ScreenStreamServer
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService


class FakeDevice:
    """The device side: one condition at a time, which only the connection that set it can stop."""

    active: ClassVar[Optional[str]] = None
    owner: ClassVar[Optional["FakeDvtProvider"]] = None
    connections: ClassVar[list["FakeDvtProvider"]] = []
    fail_set: ClassVar[bool] = False


class FakeDvtProvider:
    def __init__(self, _rsd: RemoteServiceDiscoveryService) -> None:
        self.closed = False

    async def __aenter__(self) -> "FakeDvtProvider":
        FakeDevice.connections.append(self)
        return self

    async def __aexit__(self, *_: object) -> None:
        self.closed = True
        if FakeDevice.owner is self:
            FakeDevice.active = FakeDevice.owner = None


class FakeConditionInducer:
    def __init__(self, dvt: FakeDvtProvider) -> None:
        self.dvt = dvt

    async def __aenter__(self) -> "FakeConditionInducer":
        return self

    async def __aexit__(self, *_: object) -> None:
        pass

    async def list(self) -> list[dict[str, Any]]:
        return [
            {
                "identifier": "ThermalCondition",
                "name": "Thermal State",
                "isActive": FakeDevice.active is not None,
                "activeProfile": FakeDevice.active or "",
                "isDestructive": False,
                "profiles": [
                    {"identifier": "ThermalFair", "name": "Fair", "description": "slightly elevated", "extra": 1},
                    {"identifier": "ThermalSerious", "name": "Serious", "description": "high"},
                ],
            }
        ]

    async def set(self, profile: str) -> None:
        if FakeDevice.fail_set:
            raise ConnectionError("device went away")
        assert FakeDevice.active is None, "A condition is already active."
        FakeDevice.active, FakeDevice.owner = profile, self.dvt

    async def clear(self) -> None:
        if FakeDevice.owner is self.dvt:
            FakeDevice.active = FakeDevice.owner = None


@pytest.fixture
def make_server(monkeypatch: pytest.MonkeyPatch) -> Callable[[], ScreenStreamServer]:
    FakeDevice.active = FakeDevice.owner = None
    FakeDevice.connections = []
    FakeDevice.fail_set = False
    monkeypatch.setattr(screen_stream, "DvtProvider", FakeDvtProvider)
    monkeypatch.setattr(screen_stream, "ConditionInducer", FakeConditionInducer)

    # Built by the test itself, inside its event loop (see test_screen_stream_clipboard.py).
    def _make() -> ScreenStreamServer:
        return ScreenStreamServer(RemoteServiceDiscoveryService(("127.0.0.1", 0)))

    return _make


@pytest.mark.asyncio
async def test_listing_reports_groups_and_no_active_condition(make_server: Callable[[], ScreenStreamServer]) -> None:
    assert await make_server()._conditions() == {
        "active": None,
        "groups": [
            {
                "name": "Thermal State",
                "profiles": [
                    {"identifier": "ThermalFair", "name": "Fair", "description": "slightly elevated"},
                    {"identifier": "ThermalSerious", "name": "Serious", "description": "high"},
                ],
            }
        ],
    }
    # Only looked: the connection is not kept.
    assert [connection.closed for connection in FakeDevice.connections] == [True]


@pytest.mark.asyncio
async def test_switching_stops_the_old_condition_on_the_kept_connection(
    make_server: Callable[[], ScreenStreamServer],
) -> None:
    server = make_server()
    await server._condition_set("ThermalFair")
    assert (await server._conditions())["active"] == "ThermalFair"
    await server._condition_set("ThermalSerious")
    assert (await server._conditions())["active"] == "ThermalSerious"
    await server._condition_set(None)
    assert (await server._conditions())["active"] is None
    assert [connection.closed for connection in FakeDevice.connections] == [False]


@pytest.mark.asyncio
async def test_choosing_none_with_nothing_set_does_not_connect(make_server: Callable[[], ScreenStreamServer]) -> None:
    await make_server()._condition_set(None)
    assert FakeDevice.connections == []


@pytest.mark.asyncio
async def test_failure_drops_the_connection_and_the_next_request_reconnects(
    make_server: Callable[[], ScreenStreamServer],
) -> None:
    server = make_server()
    FakeDevice.fail_set = True
    with pytest.raises(ConnectionError):
        await server._condition_set("ThermalFair")
    assert [connection.closed for connection in FakeDevice.connections] == [True]
    FakeDevice.fail_set = False
    await server._condition_set("ThermalFair")
    assert FakeDevice.active == "ThermalFair"
    assert [connection.closed for connection in FakeDevice.connections] == [True, False]


@pytest.mark.asyncio
async def test_shutdown_stops_the_condition_and_closes_the_connection(
    make_server: Callable[[], ScreenStreamServer],
) -> None:
    server = make_server()
    await server._stop_condition()
    await server._condition_set("ThermalFair")
    await server._stop_condition()
    assert FakeDevice.active is None
    assert [connection.closed for connection in FakeDevice.connections] == [True]
