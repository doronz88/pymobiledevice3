import asyncio
import contextlib
from collections.abc import AsyncGenerator, Callable
from typing import Any, Optional
from unittest.mock import AsyncMock, Mock

import pytest

from pymobiledevice3.exceptions import (
    ConnectionTerminatedError,
    InvalidServiceError,
    MessageNotSupportedError,
    PasswordRequiredError,
)
from pymobiledevice3.tunneld import device_probe
from pymobiledevice3.tunneld import server as tunneld_server
from pymobiledevice3.tunneld.device_probe import DeviceProbe

UDID = "00008120-000000000000000A"
PROPERTIES = {
    "UniqueDeviceID": UDID,
    "ProductType": "iPhone15,3",
    "OSVersion": "18.6",
    "BuildVersion": "22G86",
}
DDI_SERVICE = "com.apple.coredevice.appservice"


class FakeDevice:
    """Stands in for `RemoteServiceDiscoveryService`: what a device answers, and what it was asked."""

    def __init__(self) -> None:
        self.services = [DDI_SERVICE, "com.apple.instruments.dtservicehub"]
        self.has_lockdown = True
        self.developer_mode: Any = True
        # raised by the handshakes to come, one each; ``None`` for one that succeeds
        self.failures: list[Optional[Exception]] = []
        # raised by connect() once the device already answered the handshake
        self.lockdown_failure: Optional[Exception] = None
        self.handshakes = 0
        self.open_connections = 0

    def __call__(self, address: tuple[str, int]) -> Any:
        rsd = Mock(peer_info=None, lockdown=None)

        async def connect() -> None:
            self.handshakes += 1
            failure = self.failures.pop(0) if self.failures else None
            if failure is not None:
                raise failure
            self.open_connections += 1
            rsd.peer_info = {"Properties": PROPERTIES, "Services": {name: {} for name in self.services}}
            if self.lockdown_failure is not None:
                raise self.lockdown_failure
            if self.has_lockdown:
                rsd.lockdown = Mock(display_name="iPhone 14 Pro Max")

        async def close() -> None:
            if rsd.peer_info is not None:
                self.open_connections -= 1

        rsd.connect = connect
        rsd.close = close
        rsd.get_developer_mode_status = AsyncMock(**{
            "side_effect" if isinstance(self.developer_mode, Exception) else "return_value": self.developer_mode
        })
        return rsd


@pytest.fixture
def device(monkeypatch: pytest.MonkeyPatch) -> FakeDevice:
    device = FakeDevice()
    monkeypatch.setattr(device_probe, "RemoteServiceDiscoveryService", device)
    monkeypatch.setattr(device_probe, "RETRY_INTERVAL", 0.01)
    monkeypatch.setattr(device_probe, "REFRESH_INTERVAL", 0.0)
    return device


async def _until(condition: Callable[[], bool], timeout: float = 5) -> None:
    async def poll() -> None:
        while not condition():
            await asyncio.sleep(0.01)

    await asyncio.wait_for(poll(), timeout)


async def _settle(probe: DeviceProbe) -> dict[str, Any]:
    """Wait for the check that is running, and return what the probe then reports."""
    assert probe._task is not None
    await asyncio.wait_for(probe._task, 5)
    return probe.as_dict()


@contextlib.asynccontextmanager
async def _started() -> AsyncGenerator[DeviceProbe, None]:
    probe = DeviceProbe("fd00::1", 1)
    probe.request_refresh()
    try:
        yield probe
    finally:
        await probe.close()


async def test_nothing_is_known_before_the_device_answered(device: FakeDevice) -> None:
    async with _started() as probe:
        info = probe.as_dict()
        assert info["status"] == "checking"
        assert {value for key, value in info.items() if key != "status"} == {None}


async def test_handshake_describes_the_device(device: FakeDevice) -> None:
    async with _started() as probe:
        info = await _settle(probe)
    assert info == {
        "status": "responding",
        "checked-seconds-ago": 0,
        "udid": UDID,
        "display-name": "iPhone 14 Pro Max",
        "product-type": "iPhone15,3",
        "product-version": "18.6",
        "build-version": "22G86",
        "developer-mode": True,
        "ddi-mounted": True,
    }


async def test_rsd_connection_is_not_held_open(device: FakeDevice) -> None:
    """A device keeps one per host: holding it would have every command and the probe replace each other's."""
    async with _started() as probe:
        await _settle(probe)
        assert device.open_connections == 0


async def test_dtservicehub_alone_does_not_mean_a_mounted_ddi(device: FakeDevice) -> None:
    """From iOS 17 it is part of the OS, unlike the services of the DDI."""
    device.services = ["com.apple.instruments.dtservicehub"]
    async with _started() as probe:
        assert (await _settle(probe))["ddi-mounted"] is False


async def test_device_without_lockdown_still_answers(device: FakeDevice) -> None:
    """e.g. a virtual Mac"""
    device.has_lockdown = False
    async with _started() as probe:
        info = await _settle(probe)
    assert info["status"] == "responding"
    assert info["product-version"] == "18.6"
    assert info["developer-mode"] is None


@pytest.mark.parametrize("fails_in", ["connect", "developer-mode"])
async def test_lockdown_failure_leaves_what_the_handshake_said(device: FakeDevice, fails_in: str) -> None:
    error = PasswordRequiredError("locked")
    if fails_in == "connect":
        device.lockdown_failure = error
    else:
        device.developer_mode = error
    async with _started() as probe:
        info = await _settle(probe)
    assert info["status"] == "responding"
    assert info["product-type"] == "iPhone15,3"
    assert info["developer-mode"] is None
    assert device.handshakes == 1
    assert device.open_connections == 0


async def test_device_is_left_alone_until_asked_about(device: FakeDevice) -> None:
    probe = DeviceProbe("fd00::1", 1)
    await asyncio.sleep(0.05)
    assert probe.as_dict()["status"] == "unchecked"
    assert device.handshakes == 0
    await probe.close()


async def test_silent_device_is_reported_and_tried_again_when_asked(device: FakeDevice) -> None:
    device.failures = [OSError("unreachable")] * 2
    async with _started() as probe:
        # a command connecting at the same time fails a single one
        assert (await _settle(probe))["status"] == "checking"
        # not by itself
        await asyncio.sleep(0.05)
        assert device.handshakes == 1
        probe.request_refresh()
        info = await _settle(probe)
        assert info["status"] == "not-responding"
        assert info["product-type"] is None
        await asyncio.sleep(0.05)
        probe.request_refresh()
        assert (await _settle(probe))["status"] == "responding"
    assert device.handshakes == 3


async def test_silent_device_is_tried_less_and_less(device: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    now = 100.0
    monkeypatch.setattr(device_probe, "time", Mock(monotonic=lambda: now))
    monkeypatch.setattr(device_probe, "RETRY_INTERVAL", 2.0)
    device.failures = [OSError("unreachable")] * 1000
    async with _started() as probe:
        await _settle(probe)
        for delay in (2, 4, 8, 16, 30, 30):
            handshakes = device.handshakes
            now += delay - 1
            probe.request_refresh()
            await _settle(probe)
            assert device.handshakes == handshakes
            now += 1
            probe.request_refresh()
            await _settle(probe)
            assert device.handshakes == handshakes + 1


async def test_handshake_that_hangs_is_given_up_on(device: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(device_probe, "HANDSHAKE_TIMEOUT", 0.01)
    rsd = Mock(peer_info=None, lockdown=None, connect=asyncio.Event().wait, close=AsyncMock())
    monkeypatch.setattr(device_probe, "RemoteServiceDiscoveryService", Mock(return_value=rsd))
    async with _started() as probe:
        await _settle(probe)
        await asyncio.sleep(0.05)
        probe.request_refresh()
        assert (await _settle(probe))["status"] == "not-responding"


def _ddi_build(monkeypatch: pytest.MonkeyPatch, answer: Any) -> AsyncMock:
    query = AsyncMock(**{"side_effect" if isinstance(answer, Exception) else "return_value": answer})
    monkeypatch.setattr(device_probe, "mounted_ddi_build", query)
    return query


@pytest.mark.parametrize("build,mounted", [("27C47", True), ("", True), (None, False)])
async def test_refresh_reads_the_ddi_without_another_handshake(
    device: FakeDevice, monkeypatch: pytest.MonkeyPatch, build: Optional[str], mounted: bool
) -> None:
    """Another RSD connection would replace the one of a command using the tunnel."""
    device.services = [] if mounted else [DDI_SERVICE]
    _ddi_build(monkeypatch, build)
    async with _started() as probe:
        assert (await _settle(probe))["ddi-mounted"] is not mounted
        probe.request_refresh()
        assert (await _settle(probe))["ddi-mounted"] is mounted
    assert device.handshakes == 1


async def test_refresh_leaves_a_recent_answer_alone(device: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(device_probe, "REFRESH_INTERVAL", 60.0)
    query = _ddi_build(monkeypatch, None)
    async with _started() as probe:
        await _settle(probe)
        probe.request_refresh()
        await _settle(probe)
    query.assert_not_awaited()


async def test_refresh_does_not_take_an_error_for_an_unmounted_ddi(
    device: FakeDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ddi_build(monkeypatch, MessageNotSupportedError("CopyDevices", {"Error": "DeviceLocked"}))
    async with _started() as probe:
        await _settle(probe)
        probe.request_refresh()
        info = await _settle(probe)
    assert info["status"] == "responding"
    assert info["ddi-mounted"] is None


async def test_refresh_without_an_image_mounter_keeps_the_handshake(
    device: FakeDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ddi_build(monkeypatch, InvalidServiceError("no such service", UDID, "18.6"))
    async with _started() as probe:
        await _settle(probe)
        probe.request_refresh()
        assert (await _settle(probe))["ddi-mounted"] is True
    assert device.handshakes == 1


async def test_only_repeated_refresh_failures_cost_another_handshake(
    device: FakeDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An image mounter that is busy, e.g. mounting, must not have a command's RSD connection replaced."""
    _ddi_build(monkeypatch, ConnectionTerminatedError())
    async with _started() as probe:
        await _settle(probe)
        device.failures = [OSError("unreachable")]
        for _ in range(2):
            await asyncio.sleep(0.05)
            probe.request_refresh()
            assert (await _settle(probe))["status"] == "responding"
            assert device.handshakes == 1
        await asyncio.sleep(0.05)
        probe.request_refresh()
        info = await _settle(probe)
    assert device.handshakes == 2
    assert info["status"] == "not-responding"
    # what it said while it did answer is still worth showing
    assert info["product-type"] == "iPhone15,3"


async def test_check_does_not_affect_the_tunnel(device: FakeDevice, monkeypatch: pytest.MonkeyPatch) -> None:
    device.failures = [OSError("unreachable")] * 2
    core = tunneld_server.TunneldCore()
    ends = asyncio.Event()

    @contextlib.asynccontextmanager
    async def fake_start_tunnel(protocol_handler: Any, protocol: Any = None) -> AsyncGenerator[Any, None]:
        yield Mock(client=Mock(wait_closed=ends.wait, stop_tunnel=AsyncMock()), address="fd00::1", port=1)

    monkeypatch.setattr(tunneld_server, "start_tunnel", fake_start_tunnel)
    task = asyncio.create_task(
        core.start_tunnel_task("usbmux-DEVICE-USB", Mock(remote_identifier="DEVICE", close=AsyncMock()))
    )
    entry = core.tunnel_tasks["usbmux-DEVICE-USB"] = tunneld_server.TunnelTask(task=task, udid="DEVICE")

    await _until(lambda: entry.probe is not None)
    probe = entry.probe
    assert probe is not None
    assert device.handshakes == 0
    probe.request_refresh()
    await _settle(probe)
    await asyncio.sleep(0.05)
    probe.request_refresh()
    assert (await _settle(probe))["status"] == "not-responding"
    assert core.tunnel_exists_for_udid("DEVICE")

    # a check that is running ends with the tunnel
    hang = Mock(peer_info=None, lockdown=None, connect=asyncio.Event().wait, close=AsyncMock())
    monkeypatch.setattr(device_probe, "RemoteServiceDiscoveryService", Mock(return_value=hang))
    await asyncio.sleep(0.05)
    probe.request_refresh()
    ends.set()
    await asyncio.wait_for(task, 5)
    assert probe._task is not None and probe._task.cancelled()
    assert entry.probe is None
