import asyncio
import logging
import tempfile
from typing import Annotated, Any, Optional, Union

import typer
from typer_injector import InjectingTyper

from pymobiledevice3 import usbmux
from pymobiledevice3.cli.cli_common import (
    UDID_ENV_VAR,
    USBMUX_ENV_VARS,
    USBMUX_OPTION_HELP,
    async_command,
    number_range,
    print_json,
    prompt_device_list,
)
from pymobiledevice3.exceptions import NoDeviceConnectedError
from pymobiledevice3.lockdown import create_using_usbmux
from pymobiledevice3.tcp_forwarder import UsbmuxTcpForwarder

logger = logging.getLogger(__name__)


cli = InjectingTyper(
    name="usbmux",
    help="Inspect usbmuxd-connected devices and forward TCP ports to them.",
    no_args_is_help=True,
)


async def _resolve_forward_serial(serial: Optional[str], usbmux_address: Optional[str]) -> str:
    """Pick the one device a forwarder serves, asking when several are attached."""
    if serial is not None:
        return serial
    # a device attached over both USB and Wi-Fi is listed twice
    serials = list(dict.fromkeys(device.serial for device in await usbmux.list_devices(usbmux_address=usbmux_address)))
    if not serials:
        raise NoDeviceConnectedError()
    return serials[0] if len(serials) == 1 else prompt_device_list(serials)


@cli.command("forward")
@async_command
async def usbmux_forward(
    src_port: Annotated[
        int,
        typer.Argument(**number_range(ge=1, le=0xFFFF), help="Local TCP port to listen on."),
    ],
    dst_port: Annotated[
        int,
        typer.Argument(**number_range(ge=1, le=0xFFFF), help="TCP port on the device to connect each connection to."),
    ],
    *,
    usbmux_address: Annotated[
        Optional[str],
        typer.Option(
            "--usbmux",
            envvar=USBMUX_ENV_VARS,
            help=USBMUX_OPTION_HELP,
        ),
    ] = None,
    serial: Annotated[
        Optional[str],
        typer.Option(
            "--serial",
            "--udid",
            envvar=UDID_ENV_VAR,
            help="Device serial/UDID to forward traffic to. Asks when omitted and several devices are attached.",
        ),
    ] = None,
    host: Annotated[
        str,
        typer.Option(help="Address to bind the local port to."),
    ] = "127.0.0.1",
    daemonize: Annotated[
        bool,
        typer.Option("--daemonize", "-d", help="Run the forwarder in the background."),
    ] = False,
) -> None:
    """Forward a local TCP port to a port on the device via usbmuxd (like `iproxy`); runs until Ctrl+C."""
    # Resolved once: left unset, the forwarder would pick a device again for every connection
    serial = await _resolve_forward_serial(serial, usbmux_address)
    logger.info("Forwarding %s:%d -> %s port %d", host, src_port, serial, dst_port)
    forwarder = UsbmuxTcpForwarder(serial, dst_port, src_port, usbmux_address=usbmux_address)

    if daemonize:
        try:
            from daemonize import Daemonize
        except ImportError as e:
            raise NotImplementedError("daemonizing is only supported on unix platforms") from e

        with tempfile.NamedTemporaryFile("wt") as pid_file:
            daemon = Daemonize(
                app=f"forwarder {src_port}->{dst_port}",
                pid=pid_file.name,
                action=lambda: asyncio.run(forwarder.start(address=host)),
            )
            daemon.start()
    else:
        await forwarder.start(address=host)


@cli.command("list")
@async_command
async def usbmux_list(
    usbmux_address: Annotated[
        Optional[str],
        typer.Option(
            "--usbmux",
            envvar=USBMUX_ENV_VARS,
            help=USBMUX_OPTION_HELP,
        ),
    ] = None,
    usb: Annotated[
        bool,
        typer.Option(
            "--usb",
            "-u",
            help="Show only USB devices.",
        ),
    ] = False,
    network: Annotated[
        bool,
        typer.Option(
            "--network",
            "-n",
            help="Show only network (Wi-Fi) devices.",
        ),
    ] = False,
    simple: Annotated[
        bool,
        typer.Option(
            "--simple",
            help="List only UDIDs without connecting to lockdownd.",
        ),
    ] = False,
) -> None:
    """List devices known to usbmuxd (USB and Wi-Fi)."""
    connected_devices: list[Union[str, dict[str, Any]]] = []
    for device in await usbmux.list_devices(usbmux_address=usbmux_address):
        udid = device.serial

        if usb and not device.is_usb:
            continue

        if network and not device.is_network:
            continue

        if simple:
            connected_devices.append(udid)
            continue

        lockdown = await create_using_usbmux(
            udid, autopair=False, connection_type=device.connection_type, usbmux_address=usbmux_address
        )
        connected_devices.append(lockdown.short_info)

    print_json(connected_devices)
