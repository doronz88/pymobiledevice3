from typing import ClassVar, Optional

import pytest

from pymobiledevice3.remote.core_device import screen_stream
from pymobiledevice3.remote.core_device.screen_stream import ScreenStreamServer, temperature_level
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.services.diagnostics import BatteryInfo


class FakeDiagnosticsService:
    info: ClassVar[Optional[BatteryInfo]] = None

    def __init__(self, _rsd: RemoteServiceDiscoveryService) -> None:
        pass

    async def __aenter__(self) -> "FakeDiagnosticsService":
        return self

    async def __aexit__(self, *_: object) -> None:
        pass

    async def get_battery_info(self) -> Optional[BatteryInfo]:
        return FakeDiagnosticsService.info


@pytest.mark.parametrize(
    ("celsius", "level"),
    [(20.0, "normal"), (34.99, "normal"), (35.0, "warm"), (39.9, "warm"), (40.0, "hot"), (45.0, "critical")],
)
def test_temperature_level(celsius: float, level: str) -> None:
    assert temperature_level(celsius) == level


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("info", "expected"),
    [
        (BatteryInfo(temperature=35.19), {"celsius": 35.19, "level": "warm"}),
        (BatteryInfo(), {"celsius": None, "level": None}),
        (None, {"celsius": None, "level": None}),
    ],
)
async def test_temperature_reading(
    monkeypatch: pytest.MonkeyPatch, info: Optional[BatteryInfo], expected: dict[str, object]
) -> None:
    FakeDiagnosticsService.info = info
    monkeypatch.setattr(screen_stream, "DiagnosticsService", FakeDiagnosticsService)
    server = ScreenStreamServer(RemoteServiceDiscoveryService(("127.0.0.1", 0)))
    assert await server._temperature() == expected
