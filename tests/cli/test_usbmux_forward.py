from typing import Any, Optional

import pytest

from pymobiledevice3.cli import usbmux as usbmux_cli
from pymobiledevice3.exceptions import NoDeviceConnectedError
from pymobiledevice3.usbmux import MuxDevice

pytestmark = [pytest.mark.cli]


def _attach(monkeypatch: pytest.MonkeyPatch, devices: list[MuxDevice]) -> None:
    async def list_devices(usbmux_address: Optional[str] = None) -> list[MuxDevice]:
        return devices

    monkeypatch.setattr(usbmux_cli.usbmux, "list_devices", list_devices)


async def test_explicit_serial_is_used_without_listing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(usbmux_cli.usbmux, "list_devices", None)
    assert await usbmux_cli._resolve_forward_serial("udid-a", None) == "udid-a"


async def test_single_device_listed_over_usb_and_wifi_needs_no_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    _attach(monkeypatch, [MuxDevice(1, "udid-a", "Network"), MuxDevice(2, "udid-a", "USB")])
    monkeypatch.setattr(usbmux_cli, "prompt_device_list", None)
    assert await usbmux_cli._resolve_forward_serial(None, None) == "udid-a"


async def test_several_devices_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    _attach(monkeypatch, [MuxDevice(1, "udid-a", "USB"), MuxDevice(2, "udid-b", "USB")])
    offered: list[Any] = []

    def prompt(choices: list[Any]) -> Any:
        offered.extend(choices)
        return choices[1]

    monkeypatch.setattr(usbmux_cli, "prompt_device_list", prompt)
    assert await usbmux_cli._resolve_forward_serial(None, None) == "udid-b"
    assert offered == ["udid-a", "udid-b"]


async def test_no_device_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _attach(monkeypatch, [])
    with pytest.raises(NoDeviceConnectedError):
        await usbmux_cli._resolve_forward_serial(None, None)
