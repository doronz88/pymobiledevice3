import asyncio
import logging
import posixpath
import sys
import time
from contextlib import AsyncExitStack, nullcontext
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import IO, Annotated, Any, Optional, cast

import typer
from typer_injector import InjectingTyper

from pymobiledevice3.cli.cli_common import (
    RSDServiceProviderDep,
    async_command,
    number_range,
    print_json,
    print_json_line,
)
from pymobiledevice3.exceptions import MuxException
from pymobiledevice3.lockdown import create_using_usbmux
from pymobiledevice3.lockdown_service_provider import LockdownServiceProvider
from pymobiledevice3.remote.core_device.app_service import AppServiceService
from pymobiledevice3.remote.core_device.configuration_service import ConfigurationService
from pymobiledevice3.remote.core_device.device_info import DeviceInfoService
from pymobiledevice3.remote.core_device.diagnostics_service import DiagnosticsServiceService
from pymobiledevice3.remote.core_device.display_service import DisplayService
from pymobiledevice3.remote.core_device.file_service import Domain, DomainName, FileServiceService
from pymobiledevice3.remote.core_device.hid_service import (
    ASCII_TO_HID,
    DIGITIZER_EDGE_BOTTOM,
    DIGITIZER_EDGE_LEFT,
    DIGITIZER_EDGE_NONE,
    DIGITIZER_EDGE_RIGHT,
    DIGITIZER_EDGE_TOP,
    DIGITIZER_SURFACE_TOUCHSCREEN_GESTURE,
    DIGITIZER_TARGET_MAIN_SCREEN,
    HID_BUTTON_STATE_CANCELED,
    HID_BUTTON_STATE_DOWN,
    HID_BUTTON_STATE_UP,
    KEY_BACKSPACE,
    KEY_DOWN,
    KEY_ENTER,
    KEY_ESC,
    KEY_LEFT,
    KEY_LEFT_SHIFT,
    KEY_RIGHT,
    KEY_TAB,
    KEY_UP,
    TOUCHSCREEN_CONTACT_COUNT_MAXIMUM,
    TOUCHSCREEN_STATE_CONTACT,
    TOUCHSCREEN_STATE_RELEASE,
    IndigoHIDService,
    UniversalHIDServiceService,
    touch_session,
)
from pymobiledevice3.remote.core_device.icon_service import IconService
from pymobiledevice3.remote.core_device.location_service import LocationService
from pymobiledevice3.remote.core_device.open_stdio_socket import OpenStdioSocketService
from pymobiledevice3.remote.core_device.orientation_service import OrientationService
from pymobiledevice3.remote.core_device.pasteboard_service import (
    GENERAL_PASTEBOARD,
    PasteboardService,
    snapshot_text,
    text_item,
)
from pymobiledevice3.remote.core_device.screen_capture_service import ScreenCaptureService
from pymobiledevice3.remote.core_device.screen_stream import (
    ScreenStreamServer,
    capture_audio_rtp_to_file,
    capture_rtp_to_file,
)
from pymobiledevice3.remote.core_device.vnc_server import VncStreamServer
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.services.crash_reports import CrashReportsManager
from pymobiledevice3.usbmux import select_device
from pymobiledevice3.utils import try_decode

PASSWORD_HELP = (
    "Require this password from every viewer. Without one, anyone who can reach the port can "
    "watch and control the device, so only bind beyond loopback with a password set."
)

logger = logging.getLogger(__name__)


cli = InjectingTyper(
    name="core-device",
    help=(
        "Use the CoreDevice services Xcode uses (files, apps, processes, screen, input, diagnostics).\n\n"
        "Needs iOS 17+ and the Developer Disk Image mounted (`pymobiledevice3 mounter auto-mount`). "
        "The required tunnel is set up automatically."
    ),
    no_args_is_help=True,
)

DomainArgument = Annotated[
    DomainName,
    typer.Argument(
        help="File domain: an app's data container, an app group container (both need --identifier), "
        "the temporary directory or the system crash logs."
    ),
]
PathArgument = Annotated[str, typer.Argument(help="Path relative to the domain's root.")]
IdentifierOption = Annotated[str, typer.Option(help="App or app group identifier, for the container domains")]


@cli.command("list-directory")
@async_command
async def core_device_list_directory(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    path: PathArgument,
    identifier: IdentifierOption = "",
) -> None:
    """List the contents of a directory in a file domain, as JSON."""
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        print_json(await file_service.retrieve_directory_list(path))


async def core_device_read_file_task(
    service_provider: RemoteServiceDiscoveryService,
    domain: DomainName,
    path: str,
    identifier: str,
    output: Optional[IO[bytes]],
) -> None:
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        buf = await file_service.retrieve_file(path)
        if output is not None:
            output.write(buf)
        else:
            print(try_decode(buf))


@cli.command("read-file")
@async_command
async def core_device_read_file(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    path: PathArgument,
    *,
    identifier: IdentifierOption = "",
    output: Annotated[
        Optional[Path],
        typer.Option("--output", "-o", help="Local file to write the contents to (default: print to stdout)."),
    ] = None,
) -> None:
    """Read a file from a file domain to stdout or --output."""
    with output.open("wb") if output is not None else nullcontext() as output_file:
        await core_device_read_file_task(service_provider, domain, path, identifier, output_file)


@cli.command("propose-empty-file")
@async_command
async def core_device_propose_empty_file(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    path: PathArgument,
    identifier: IdentifierOption = "",
    file_permissions: Annotated[
        int, typer.Option(help="Permission bits of the new file, as a decimal number (default 420 = 0o644).")
    ] = 0o644,
    uid: Annotated[int, typer.Option(help="Owner user ID (501 = mobile).")] = 501,
    gid: Annotated[int, typer.Option(help="Owner group ID (501 = mobile).")] = 501,
    creation_time: Annotated[
        Optional[int], typer.Option(help="Creation time, in seconds since the epoch (default: now).")
    ] = None,
    last_modification_time: Annotated[
        Optional[int], typer.Option(help="Last modification time, in seconds since the epoch (default: now).")
    ] = None,
) -> None:
    """Create an empty file in a file domain with custom permissions, owner and timestamps."""
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        await file_service.propose_empty_file(
            path,
            file_permissions,
            uid,
            gid,
            creation_time if creation_time is not None else int(time.time()),
            last_modification_time if last_modification_time is not None else int(time.time()),
        )


@cli.command("create-directory")
@async_command
async def core_device_create_directory(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    path: PathArgument,
    identifier: IdentifierOption = "",
) -> None:
    """Create a directory at the given domain/path."""
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        await file_service.create_directory(path)


@cli.command("remove-directory")
@async_command
async def core_device_remove_directory(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    path: PathArgument,
    identifier: IdentifierOption = "",
) -> None:
    """Remove an empty directory at the given domain/path."""
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        await file_service.remove_directory(path)


@cli.command("remove-file")
@async_command
async def core_device_remove_file(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    path: PathArgument,
    identifier: IdentifierOption = "",
) -> None:
    """Remove a file or symbolic link at the given domain/path."""
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        await file_service.remove_file(path)


@cli.command("rename")
@async_command
async def core_device_rename(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    old_path: Annotated[str, typer.Argument(help="Current path, relative to the domain's root.")],
    new_path: Annotated[str, typer.Argument(help="New path, relative to the domain's root.")],
    identifier: IdentifierOption = "",
) -> None:
    """Rename or move an item within a domain."""
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        await file_service.rename(old_path, new_path)


@cli.command("create-symlink")
@async_command
async def core_device_create_symlink(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    path: PathArgument,
    target: Annotated[str, typer.Argument(help="What the link points to; stored as given")],
    identifier: IdentifierOption = "",
) -> None:
    """Create a symbolic link at the given domain/path."""
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        await file_service.create_symbolic_link(path, target)


# FileService reports timestamps as seconds since the Cocoa epoch.
_COCOA_EPOCH = datetime(2001, 1, 1, tzinfo=timezone.utc)
_ATTRIBUTE_TIMESTAMPS = ("creationTime", "modificationTime", "accessTime")


def _attributes_with_datetimes(attributes: dict[str, Any]) -> dict[str, Any]:
    """Turn the Cocoa-epoch timestamps of `FileServiceService.get_attributes` into UTC datetimes."""
    converted = dict(attributes)
    for key in _ATTRIBUTE_TIMESTAMPS:
        value = converted.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            converted[key] = _COCOA_EPOCH + timedelta(seconds=value)
    return converted


@cli.command("stat")
@async_command
async def core_device_stat(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    path: PathArgument,
    identifier: IdentifierOption = "",
    follow_symlinks: Annotated[bool, typer.Option(help="Report on a link's target rather than the link")] = True,
) -> None:
    """Show the attributes of an item at the given domain/path."""
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        print_json(_attributes_with_datetimes(await file_service.get_attributes(path, follow_symlinks)))


@cli.command("write-file")
@async_command
async def core_device_write_file(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    path: PathArgument,
    local_file: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="Local file to upload.")],
    identifier: IdentifierOption = "",
) -> None:
    """Create or replace a file at the given domain/path with a local file's contents."""
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        await file_service.set_file_contents(path, local_file.read_bytes())


@cli.command("watch")
@async_command
async def core_device_watch(
    service_provider: RSDServiceProviderDep,
    domain: DomainArgument,
    paths: Annotated[
        Optional[list[str]], typer.Argument(help="Paths to watch, relative to the domain's root (default: all of it)")
    ] = None,
    identifier: IdentifierOption = "",
) -> None:
    """Print file changes under a domain as they happen, one JSON record per change, until Ctrl+C (iOS 27+)."""
    async with FileServiceService(service_provider, Domain.from_name(domain), identifier) as file_service:
        async for event in file_service.monitor(paths):
            print_json_line({"event": event.event_type, "path": event.relative_path})


@cli.command("launch-application")
@async_command
async def core_device_launch_application(
    service_provider: RSDServiceProviderDep,
    bundle_identifier: Annotated[str, typer.Argument(help="Bundle identifier of the app to launch.")],
    argument: Annotated[Optional[list[str]], typer.Argument(help="Arguments to pass to the app")] = None,
    kill_existing: Annotated[
        bool,
        typer.Option(help="Kill an already-running instance of the app before launching."),
    ] = True,
    suspended: Annotated[
        bool, typer.Option(help="Start the process suspended, waiting for a debugger to attach.")
    ] = False,
    env: Annotated[
        Optional[list[str]],
        typer.Option(
            help="Environment variable to pass to process given as key=value (can be specified multiple times)"
        ),
    ] = None,
    console: Annotated[
        bool,
        typer.Option(help="Attach to the app's stdout and stderr and print them until it exits"),
    ] = False,
) -> None:
    """Launch an installed app and print the launch result as JSON (or its console, with --console)."""
    environment = dict(var.split("=", 1) for var in env or ())
    async with AsyncExitStack() as stack:
        app_service = await stack.enter_async_context(AppServiceService(service_provider))
        stdio = await stack.enter_async_context(OpenStdioSocketService(service_provider)) if console else None
        result = await app_service.launch_application(
            bundle_identifier,
            list(argument or ()),
            kill_existing,
            suspended,
            environment,
            stdio_identifier=stdio.identifier if stdio is not None else None,
        )
        if stdio is None:
            print_json(result)
            return
        while chunk := await stdio.read():
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()


@cli.command("list-processes")
@async_command
async def core_device_list_processes(service_provider: RSDServiceProviderDep) -> None:
    """List running processes as JSON."""
    async with AppServiceService(service_provider) as app_service:
        print_json(await app_service.list_processes())


@cli.command("uninstall")
@async_command
async def core_device_uninstall_app(
    service_provider: RSDServiceProviderDep,
    bundle_identifier: Annotated[str, typer.Argument(help="Bundle identifier of the app to uninstall.")],
) -> None:
    """Uninstall an app by bundle identifier."""
    async with AppServiceService(service_provider) as app_service:
        await app_service.uninstall_app(bundle_identifier)


@cli.command("send-signal-to-process")
@async_command
async def core_device_send_signal_to_process(
    service_provider: RSDServiceProviderDep,
    pid: Annotated[int, typer.Argument(help="Process ID (see `list-processes`).")],
    signal: Annotated[int, typer.Argument(help="Signal number to send (e.g. 9 for SIGKILL, 15 for SIGTERM).")],
) -> None:
    """Send a signal (e.g. to terminate) to a process by PID and print the reply as JSON."""
    async with AppServiceService(service_provider) as app_service:
        print_json(await app_service.send_signal_to_process(pid, signal))


@cli.command("get-device-info")
@async_command
async def core_device_get_device_info(service_provider: RSDServiceProviderDep) -> None:
    """Print CoreDevice device information as JSON."""
    async with DeviceInfoService(service_provider) as app_service:
        print_json(await app_service.get_device_info())


@cli.command("get-display-info")
@async_command
async def core_device_get_display_info(service_provider: RSDServiceProviderDep) -> None:
    """Print the device's displays and their modes as JSON."""
    async with DeviceInfoService(service_provider) as app_service:
        print_json(await app_service.get_display_info())


@cli.command("monitor-display-info")
@async_command
async def core_device_monitor_display_info(service_provider: RSDServiceProviderDep) -> None:
    """Print the device's display information as one NDJSON line every time a display changes."""
    async with DeviceInfoService(service_provider) as service:
        async for update in service.display_info_updates():
            print_json_line(update)


@cli.command("monitor-standby-state")
@async_command
async def core_device_monitor_standby_state(service_provider: RSDServiceProviderDep) -> None:
    """Print whether StandBy and the lock screen are showing, as one NDJSON line now and on every change."""
    async with DeviceInfoService(service_provider) as service:
        async for update in service.standby_state_updates():
            print_json_line(update)


@cli.command("get-auth-listing-identifiers")
@async_command
async def core_device_get_auth_listing_identifiers(service_provider: RSDServiceProviderDep) -> None:
    """Print the device's hardware identifiers (ECID, chip and board IDs, serial number, ...) as JSON."""
    async with DeviceInfoService(service_provider) as service:
        print_json(await service.get_auth_listing_identifiers())


@cli.command("get-motion-capabilities")
@async_command
async def core_device_get_motion_capabilities(service_provider: RSDServiceProviderDep) -> None:
    """Print which motion streams (hinge angle, spatial orientation, motion state) the device offers."""
    async with DeviceInfoService(service_provider) as service:
        print_json(await service.get_motion_capabilities())


@cli.command("monitor-motion-state")
@async_command
async def core_device_monitor_motion_state(service_provider: RSDServiceProviderDep) -> None:
    """Print the device's motion state as one NDJSON line now and on every change."""
    async with DeviceInfoService(service_provider) as service:
        async for update in service.device_motion_state_updates():
            print_json_line(update)


MotionThresholdOption = Annotated[
    float, typer.Option("--threshold", **number_range(ge=0), help="Report only a change of at least this many degrees.")
]
MotionIntervalOption = Annotated[
    float, typer.Option("--interval", **number_range(ge=0), help="Seconds between the samples the device takes.")
]


@cli.command("monitor-hinge-angle")
@async_command
async def core_device_monitor_hinge_angle(
    service_provider: RSDServiceProviderDep,
    threshold: MotionThresholdOption = 1.0,
    interval: MotionIntervalOption = 0.1,
) -> None:
    """Print a foldable's hinge angle as one NDJSON line every time it changes."""
    async with DeviceInfoService(service_provider) as service:
        async for update in service.hinge_angle_updates(threshold, interval):
            print_json_line(update)


@cli.command("monitor-spatial-orientation")
@async_command
async def core_device_monitor_spatial_orientation(
    service_provider: RSDServiceProviderDep,
    threshold: MotionThresholdOption = 1.0,
    interval: MotionIntervalOption = 0.1,
) -> None:
    """Print how the device is held (pitch, roll, yaw, quaternion) as one NDJSON line every time it changes."""
    async with DeviceInfoService(service_provider) as service:
        async for update in service.spatial_orientation_updates(threshold, interval):
            print_json_line(update)


@cli.command("query-mobilegestalt")
@async_command
async def core_device_query_mobilegestalt(
    service_provider: RSDServiceProviderDep,
    key: Annotated[list[str], typer.Argument(help="One or more MobileGestalt keys (e.g. ProductType).")],
) -> None:
    """Query MobileGestalt (the device's hardware/software property store) for the given keys."""
    async with DeviceInfoService(service_provider) as app_service:
        print_json(await app_service.query_mobilegestalt(key))


@cli.command("get-lockstate")
@async_command
async def core_device_get_lockstate(service_provider: RSDServiceProviderDep) -> None:
    """Print the device's lock state as JSON."""
    async with DeviceInfoService(service_provider) as app_service:
        print_json(await app_service.get_lockstate())


@cli.command("paste")
@async_command
async def core_device_paste(
    service_provider: RSDServiceProviderDep,
    raw: Annotated[bool, typer.Option("--raw", help="Print the full snapshot JSON instead of UTF-8 text.")] = False,
    pasteboard: Annotated[str, typer.Option(help="Named pasteboard to read from.")] = GENERAL_PASTEBOARD,
) -> None:
    """Paste device pasteboard contents to stdout (text by default, --raw for the full snapshot)."""
    async with PasteboardService(service_provider) as pb:
        snapshot = await pb.get(pasteboard)
    if raw:
        print_json(snapshot)
        return
    text = snapshot_text(snapshot)
    if text is None:
        return
    sys.stdout.write(text)


@cli.command("copy")
@async_command
async def core_device_copy(
    service_provider: RSDServiceProviderDep,
    text: Annotated[Optional[str], typer.Argument(help="Text to copy. If omitted, read UTF-8 from stdin.")] = None,
    pasteboard: Annotated[str, typer.Option(help="Named pasteboard to write to.")] = GENERAL_PASTEBOARD,
) -> None:
    """Copy text onto the device pasteboard (UTF-8). Reads from stdin if no argument is given."""
    if text is None:
        text = sys.stdin.read()
    assert text is not None  # sys.stdin is typed TextIO | Any, which un-narrows text to Optional[str]
    async with PasteboardService(service_provider) as pb:
        await pb.set([text_item(text)], pasteboard)


class RotationDirection(str, Enum):
    LEFT = "left"
    RIGHT = "right"


class UserInterfaceStyle(str, Enum):
    DARK = "dark"
    LIGHT = "light"


@cli.command("rotate")
@async_command
async def core_device_rotate(
    service_provider: RSDServiceProviderDep,
    direction: Annotated[
        RotationDirection,
        typer.Argument(help="Rotate 90 degrees: 'left' = CCW, 'right' = CW."),
    ] = RotationDirection.LEFT,
) -> None:
    """Rotate the device 90 degrees. Four consecutive 'left' calls cycle a full turn."""
    async with OrientationService(service_provider) as svc:
        print_json(await svc.rotate(direction.value))


@cli.command("user-interface-style")
@async_command
async def core_device_user_interface_style(
    service_provider: RSDServiceProviderDep,
    style: Annotated[
        Optional[UserInterfaceStyle], typer.Argument(help="Style to switch to; omit to print the current one.")
    ] = None,
) -> None:
    """Print the user-interface style (dark/light mode); pass dark/light to change it."""
    async with ConfigurationService(service_provider) as config:
        if style is None:
            print_json(await config.get_user_interface_style())
        else:
            await config.set_user_interface_style(style.value)


@cli.command("list-apps")
@async_command
async def core_device_list_apps(service_provider: RSDServiceProviderDep) -> None:
    """List installed applications as JSON."""
    async with AppServiceService(service_provider) as app_service:
        print_json(await app_service.list_apps())


@cli.command("fetch-app-icon")
@async_command
async def core_device_fetch_app_icon(
    service_provider: RSDServiceProviderDep,
    bundle_identifier: Annotated[str, typer.Argument(help="Bundle identifier of the app.")],
    output: Annotated[Path, typer.Argument(help="Local PNG file to write.")],
    width: Annotated[float, typer.Option("--width", help="Requested width, in points.")] = 60.0,
    height: Annotated[float, typer.Option("--height", help="Requested height, in points.")] = 60.0,
    scale: Annotated[float, typer.Option("--scale", help="Scale factor (pixels = points x scale).")] = 2.0,
    no_placeholder: Annotated[
        bool, typer.Option("--no-placeholder", help="Fail instead of returning a generic icon for apps without one.")
    ] = False,
) -> None:
    """Save an application's icon as a PNG file (com.apple.coredevice.iconservice)."""
    async with IconService(service_provider) as icon_service:
        icon = await icon_service.fetch_icon(
            bundle_identifier=bundle_identifier,
            width=width,
            height=height,
            scale=scale,
            allow_placeholder=not no_placeholder,
        )
    output.write_bytes(icon.png_data)
    logger.info(
        f"Icon saved to: {output} ({icon.pixel_size[0]:.0f}x{icon.pixel_size[1]:.0f}px"
        f"{', placeholder' if icon.is_placeholder else ''})"
    )


@cli.command("stream-processes")
@async_command
async def core_device_stream_processes(service_provider: RSDServiceProviderDep) -> None:
    """Fetch the running process list through the streaming API and print it as JSON."""
    async with AppServiceService(service_provider) as app_service:
        print_json([process async for process in app_service.stream_processes()])


@cli.command("sysdiagnose")
@async_command
async def core_device_sysdiagnose(
    service_provider: RSDServiceProviderDep,
    output: Annotated[
        Path,
        typer.Argument(
            dir_okay=True,
            file_okay=True,
            exists=True,
            help="Existing directory to save the archive into, or a file path to write it to.",
        ),
    ],
) -> None:
    """
    Generate a sysdiagnose archive on the device and download it (can take several minutes).

    The archive is downloaded over usbmux when usbmuxd lists the device (much faster), and through the
    RSD tunnel otherwise.
    """
    async with DiagnosticsServiceService(service_provider) as service:
        response = await service.capture_sysdiagnose(False)
        logger.info(f"Operation response: {response}")
        if output.is_dir():
            output /= response.preferred_filename
        logger.info(f"Downloading sysdiagnose to: {output}")

        async with AsyncExitStack() as stack:
            # get the file over lockdownd which is WAYYY faster, when the device is reachable that way
            download_provider: LockdownServiceProvider = service_provider
            if await _listed_by_usbmux(service_provider.udid):
                download_provider = await stack.enter_async_context(await create_using_usbmux(service_provider.udid))
            crash_reports_manager = await stack.enter_async_context(CrashReportsManager(download_provider))
            await crash_reports_manager.afc.pull(
                posixpath.join(f"/DiagnosticLogs/sysdiagnose/{response.preferred_filename}"), str(output)
            )


async def _listed_by_usbmux(udid: Optional[str]) -> bool:
    if udid is None:
        return False
    try:
        return await select_device(udid) is not None
    except MuxException:
        return False


screen_capture_cli = InjectingTyper(
    name="screen-capture",
    help="Capture content from the device's screen (com.apple.coredevice.screencaptureservice).",
    no_args_is_help=True,
)
cli.add_typer(screen_capture_cli)


@screen_capture_cli.command("screenshot")
@async_command
async def core_device_screen_capture_screenshot(
    service_provider: RSDServiceProviderDep,
    output: Annotated[Path, typer.Argument(help="Local PNG file to write.")],
    display_unique_id: Annotated[
        Optional[str],
        typer.Option(
            "--display-unique-id",
            help="uniqueId of the display to capture (see `get-display-info`). Default: the built-in display "
            "in use -- on a foldable, the lit panel.",
        ),
    ] = None,
) -> None:
    """Capture a PNG screenshot of the device's screen."""
    async with ScreenCaptureService(service_provider) as service:
        if display_unique_id is None:
            display_unique_id = await service.active_display_unique_id()
        response = await service.capture_screenshot(display_unique_id=display_unique_id)
    output.write_bytes(response["image"])
    logger.info(f"Screenshot saved to: {output}")


class VideoCodec(str, Enum):
    HEVC = "hevc"
    H264 = "h264"


@screen_capture_cli.command("record")
@async_command
async def core_device_screen_capture_record(
    service_provider: RSDServiceProviderDep,
    output: Annotated[Path, typer.Argument(help="Local MP4 file to write.")],
    duration: Annotated[
        Optional[float], typer.Option("--duration", help="Seconds to record. Default: until Ctrl+C.")
    ] = None,
    codec: Annotated[VideoCodec, typer.Option("--codec", help="Video codec to encode with.")] = VideoCodec.HEVC,
) -> None:
    """Record the device's screen into an MP4 file, until Ctrl+C or for --duration seconds.

    The device encodes the video itself and hands the file over at the end. Needs the
    DeveloperDiskImage of Xcode 27.3 or newer (``mounter auto-mount``).
    """
    async with ScreenCaptureService(service_provider) as service:
        recording_id = await service.start_screen_recording(codec=codec.value)
        logger.info("Recording the screen; press Ctrl+C to stop.")
        try:
            await asyncio.sleep(duration) if duration is not None else await asyncio.Event().wait()
        except asyncio.CancelledError:
            # Ctrl+C ends the recording, not the command: the video is still fetched.
            uncancel = getattr(asyncio.current_task(), "uncancel", None)  # Python 3.11+
            if uncancel is not None:
                uncancel()
        recording = await service.stop_screen_recording(recording_id)
        with output.open("wb") as f:
            async for chunk in recording.generator:
                f.write(chunk)
    logger.info(f"Screen recording ({recording.duration:.1f}s, {recording.codec}) saved to: {output}")


# ---------------------------------------------------------------------------
# HID (Indigo) — com.apple.coredevice.hid.indigo
# ---------------------------------------------------------------------------
hid_cli = InjectingTyper(
    name="hid",
    help="Send HID button and touch events (com.apple.coredevice.hid.indigo).",
    no_args_is_help=True,
)
cli.add_typer(hid_cli)


def _parse_int_auto(value: str) -> int:
    """Parse an int that may be decimal, ``0xHEX``, ``0o755``, ``0b1010``, etc."""
    return int(value, 0)


TOUCH_SERVICE_ID_HELP = (
    "Touchscreen _ServiceID (default: the touchscreen of the display in use, e.g. a foldable's lit panel)"
)


async def _touch_service_id(service: UniversalHIDServiceService, value: Optional[str]) -> int:
    """``--touch-service-id`` if given, else the touchscreen of the display in use."""
    if value is not None:
        return _parse_int_auto(value)
    return await service.active_touchscreen_service_id()


class ButtonState(str, Enum):
    """CLI names for a button event; ``PRESS`` expands to down+up, the rest map via ``to_hid_state()``."""

    PRESS = "press"
    DOWN = "down"
    UP = "up"
    CANCELED = "canceled"

    def to_hid_state(self) -> int:
        return _BUTTON_STATE_CHOICES[self]


_BUTTON_STATE_CHOICES = {
    ButtonState.DOWN: HID_BUTTON_STATE_DOWN,
    ButtonState.UP: HID_BUTTON_STATE_UP,
    ButtonState.CANCELED: HID_BUTTON_STATE_CANCELED,
}


# Named iOS hardware buttons → (usage_page, usage_code, hold_seconds).
# Most physical iOS buttons live on the Consumer page (0x0C). ``hold_seconds``
# is how long to keep DOWN before sending UP for the ``press`` shortcut. A 0 s
# hold (back-to-back send_button calls ~70 µs apart) reads to backboardd as
# bounce noise, so every button is held at least 0.05 s. Lock must stay a tap:
# SpringBoard's LockButton long-press fires ~0.4 s in and opens Siri instead of
# sleeping the device. Siri is the one button that is a hold by design.
class ButtonName(str, Enum):
    """Named iOS hardware buttons; ``_NAMED_BUTTONS`` maps each to (usage_page, usage_code, hold_seconds)."""

    HOME = "home"
    LOCK = "lock"
    VOLUME_UP = "volume-up"
    VOLUME_DOWN = "volume-down"
    MUTE = "mute"
    SIRI = "siri"

    def usage(self) -> tuple[int, int, float]:
        return _NAMED_BUTTONS[self]


_NAMED_BUTTONS: dict[ButtonName, tuple[int, int, float]] = {
    ButtonName.HOME: (0x0C, 0x40, 0.05),  # Consumer / Menu
    ButtonName.LOCK: (0x0C, 0x30, 0.05),  # Consumer / Power, a tap (a ~0.4 s hold opens Siri)
    ButtonName.VOLUME_UP: (0x0C, 0xE9, 0.05),  # Consumer / Volume Increment
    ButtonName.VOLUME_DOWN: (0x0C, 0xEA, 0.05),  # Consumer / Volume Decrement
    ButtonName.MUTE: (0x0C, 0xE2, 0.05),  # Consumer / Mute
    ButtonName.SIRI: (0x0C, 0xCF, 1.0),  # Consumer / Voice Command, held to start listening
}


async def _send_button_press(
    service: IndigoHIDService, usage_page: int, usage_code: int, state: ButtonState, hold: float = 0.05
) -> None:
    """Dispatch a single button state (down/up/canceled), or down+up for ``press``."""
    if state is ButtonState.PRESS:
        await service.send_button(usage_page, usage_code, HID_BUTTON_STATE_DOWN)
        await asyncio.sleep(hold)
        await service.send_button(usage_page, usage_code, HID_BUTTON_STATE_UP)
    else:
        await service.send_button(usage_page, usage_code, state.to_hid_state())


@hid_cli.command("button")
@async_command
async def core_device_hid_button(
    service_provider: RSDServiceProviderDep,
    name: Annotated[
        ButtonName,
        typer.Argument(help="Named hardware button (home, lock, volume-up, ...)"),
    ],
    state: Annotated[
        ButtonState,
        typer.Argument(help="press = send down+up; otherwise send a single state event"),
    ] = ButtonState.PRESS,
) -> None:
    """Press a named iOS hardware button (home / lock / volume-up / etc.)."""
    usage_page, usage_code, hold = name.usage()
    async with IndigoHIDService(service_provider) as service:
        await _send_button_press(service, usage_page, usage_code, state, hold)


@hid_cli.command("raw-button")
@async_command
async def core_device_hid_raw_button(
    service_provider: RSDServiceProviderDep,
    usage_page: Annotated[str, typer.Argument(help="HID usage page (decimal or 0xHEX), e.g. 0x0C for Consumer")],
    usage_code: Annotated[str, typer.Argument(help="HID usage code (decimal or 0xHEX)")],
    state: Annotated[
        ButtonState,
        typer.Argument(help="press = send down+up; otherwise send a single state event"),
    ] = ButtonState.PRESS,
) -> None:
    """Send a HID button event by raw usage page/code (for buttons not in the named list)."""
    async with IndigoHIDService(service_provider) as service:
        await _send_button_press(service, _parse_int_auto(usage_page), _parse_int_auto(usage_code), state)


class DigitizerEdge(str, Enum):
    NONE = "none"
    TOP = "top"
    LEFT = "left"
    BOTTOM = "bottom"
    RIGHT = "right"


_DIGITIZER_EDGES = {
    DigitizerEdge.NONE: DIGITIZER_EDGE_NONE,
    DigitizerEdge.TOP: DIGITIZER_EDGE_TOP,
    DigitizerEdge.LEFT: DIGITIZER_EDGE_LEFT,
    DigitizerEdge.BOTTOM: DIGITIZER_EDGE_BOTTOM,
    DigitizerEdge.RIGHT: DIGITIZER_EDGE_RIGHT,
}

TARGET_HELP = "Display to touch: 0 for the main screen, or a display ID from get-display-info"


@hid_cli.command("tap")
@async_command
async def core_device_hid_tap(
    service_provider: RSDServiceProviderDep,
    x: Annotated[
        float, typer.Argument(**number_range(ge=0, le=1), help="X (0..1, 0=left, 1=right, native orientation)")
    ],
    y: Annotated[
        float, typer.Argument(**number_range(ge=0, le=1), help="Y (0..1, 0=top, 1=bottom, native orientation)")
    ],
    hold: Annotated[float, typer.Option("--hold", help="Seconds the finger stays down")] = 0.05,
    target: Annotated[int, typer.Option("--target", help=TARGET_HELP)] = DIGITIZER_TARGET_MAIN_SCREEN,
) -> None:
    """Tap at (X, Y). Unlike universal-hid-service, needs no media stream.

    X/Y are 0..1 across the panel in its native orientation, not the screen as
    held; on a rotated device see ``currentOrientation`` in ``get-display-info``.
    """
    async with IndigoHIDService(service_provider) as service:
        await service.tap(x, y, hold, target)


@hid_cli.command("drag")
@async_command
async def core_device_hid_drag(
    service_provider: RSDServiceProviderDep,
    x1: Annotated[float, typer.Argument(**number_range(ge=0, le=1), help="Start X (0..1, native orientation)")],
    y1: Annotated[float, typer.Argument(**number_range(ge=0, le=1), help="Start Y (0..1, native orientation)")],
    x2: Annotated[float, typer.Argument(**number_range(ge=0, le=1), help="End X (0..1, native orientation)")],
    y2: Annotated[float, typer.Argument(**number_range(ge=0, le=1), help="End Y (0..1, native orientation)")],
    steps: Annotated[int, typer.Option("--steps", **number_range(ge=1), help="Interpolated moves")] = 20,
    duration: Annotated[float, typer.Option("--duration", help="Drag time, seconds")] = 0.3,
    edge: Annotated[
        DigitizerEdge, typer.Option("--edge", help="Start from a screen edge, e.g. bottom to go home")
    ] = DigitizerEdge.NONE,
    second: Annotated[
        Optional[tuple[float, float, float, float]],
        typer.Option("--second", **number_range(ge=0, le=1), help="X1 Y1 X2 Y2 of a second finger, e.g. for a pinch"),
    ] = None,
    target: Annotated[int, typer.Option("--target", help=TARGET_HELP)] = DIGITIZER_TARGET_MAIN_SCREEN,
) -> None:
    """Drag from (X1, Y1) to (X2, Y2). Unlike universal-hid-service, needs no media stream.

    X/Y are 0..1 across the panel in its native orientation, not the screen as
    held; on a rotated device see ``currentOrientation`` in ``get-display-info``.
    """
    async with IndigoHIDService(service_provider) as service:
        await service.drag(x1, y1, x2, y2, steps, duration, _DIGITIZER_EDGES[edge], second, target)


# ---------------------------------------------------------------------------
# Universal HID Service — com.apple.coredevice.hid.universalhidservice
# ---------------------------------------------------------------------------
universal_hid_service_cli = InjectingTyper(
    name="universal-hid-service",
    help="Send touch, gesture and keyboard input to the device (com.apple.coredevice.hid.universalhidservice).",
    no_args_is_help=True,
)
cli.add_typer(universal_hid_service_cli)


@universal_hid_service_cli.command("list-connected")
@async_command
async def core_device_universal_hid_service_list(service_provider: RSDServiceProviderDep) -> None:
    """List currently connected virtual HID services."""
    async with UniversalHIDServiceService(service_provider) as service:
        print_json(await service.list_connected_services())


@universal_hid_service_cli.command("send-report")
@async_command
async def core_device_universal_hid_service_send_report(
    service_provider: RSDServiceProviderDep,
    service_id: Annotated[str, typer.Argument(help="Target _ServiceID (from list-connected; decimal or 0xHEX)")],
    report_hex: Annotated[str, typer.Argument(help="Raw HID report bytes as hex (first byte is the report ID)")],
) -> None:
    """Send a raw HID report to a connected HID surface.

    Use ``list-connected`` to discover ServiceIDs. Touch goes via 257
    (mainTouchscreen, true digitizer) or 1281 (touchscreenGesture, trackpad-like
    pointer). Report bytes are surface-specific — capture devicectl traffic with
    misc/remotexpc_sniffer.py to learn the layout.
    """
    async with UniversalHIDServiceService(service_provider) as service:
        await service.send_report(_parse_int_auto(service_id), bytes.fromhex(report_hex))


# ---------------------------------------------------------------------------
# Touch gestures (tap / drag / swipe / session) — composed atop send_report
# ---------------------------------------------------------------------------
# These commands auto-open a media stream via :func:`touch_session` so
# backboardd treats our connection as builtIn+authenticated and dispatches
# the reports to UIKit. See the module-level comment in hid_service.py.
#
# COORDINATE SYSTEM
# -----------------
# X/Y are 16-bit (0..65535) normalised across the device's display, so
# (0, 0) is top-left and (65535, 65535) is bottom-right *regardless of
# the device's pixel resolution*. To convert from a pixel target on a
# specific device, look up the screen size and scale linearly::
#
#     px_w, px_h = (828, 1792)            # e.g. iPhone 11; query with
#                                         # `developer core-device get-display-info`
#                                         # → displays[0].currentMode.size
#     hid_x = round(px_x * 65535 / px_w)
#     hid_y = round(px_y * 65535 / px_h)
#
# Both axes follow the panel in its native orientation, not the screen as
# held: with `currentOrientation` rot270 (landscapeLeft), screen point
# (sx, sy) of 0..1 is sent as (1 - sy, sx).
#
# Useful anchors regardless of resolution:
#
#     center                (32768, 32768)
#     top-center            (32768,  5000)
#     bottom-center         (32768, 60000)
#     home-indicator area   (32768, 62000+)


async def _do_swipe(
    svc: UniversalHIDServiceService,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    steps: int,
    duration: float,
    *,
    sid: int,
) -> None:
    """Pure pointer-motion stream on the gesture surface — no touch contact."""
    frame_interval = duration / max(steps, 1)
    for i in range(steps + 1):
        t = i / steps if steps else 1.0
        x = round(x1 + (x2 - x1) * t)
        y = round(y1 + (y2 - y1) * t)
        await svc.send_digitizer(x, y, service_id=sid)
        if i < steps:
            await asyncio.sleep(frame_interval)


async def _do_tap(svc: UniversalHIDServiceService, x: int, y: int, *, tsid: int) -> None:
    """One CONTACT + one RELEASE at the same position."""
    await svc.send_touchscreen(TOUCHSCREEN_STATE_CONTACT, x, y, service_id=tsid)
    await asyncio.sleep(0.05)
    await svc.send_touchscreen(TOUCHSCREEN_STATE_RELEASE, x, y, service_id=tsid)


async def _do_drag(
    svc: UniversalHIDServiceService,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    steps: int,
    duration: float,
    *,
    tsid: int,
) -> None:
    """Stream of CONTACT reports advancing X/Y, then one closing RELEASE."""
    frame_interval = duration / max(steps, 1)
    for i in range(steps):
        t = i / steps
        x = round(x1 + (x2 - x1) * t)
        y = round(y1 + (y2 - y1) * t)
        await svc.send_touchscreen(TOUCHSCREEN_STATE_CONTACT, x, y, service_id=tsid)
        await asyncio.sleep(frame_interval)
    await svc.send_touchscreen(TOUCHSCREEN_STATE_CONTACT, x2, y2, service_id=tsid)
    await svc.send_touchscreen(TOUCHSCREEN_STATE_RELEASE, x2, y2, service_id=tsid)


@universal_hid_service_cli.command("tap")
@async_command
async def core_device_universal_hid_service_tap(
    service_provider: RSDServiceProviderDep,
    x: Annotated[int, typer.Argument(help="X (0..65535, 0=left, 65535=right, native orientation)")],
    y: Annotated[int, typer.Argument(help="Y (0..65535, 0=top, 65535=bottom, native orientation)")],
    touch_service_id: Annotated[
        Optional[str],
        typer.Option("--touch-service-id", help=TOUCH_SERVICE_ID_HELP),
    ] = None,
) -> None:
    """Tap at (X, Y) — one mainTouchscreen CONTACT + RELEASE pair.

    X/Y are 0..65535 normalised across the panel in its native orientation,
    not the screen as held — see the coordinate-system comment at the top of
    this section, or ``developer core-device get-display-info`` for pixel
    dimensions and the current rotation (``currentOrientation``).
    Auto-opens a media stream so the touch reaches UIKit.
    """
    async with touch_session(service_provider) as service:
        await _do_tap(service, x, y, tsid=await _touch_service_id(service, touch_service_id))


@universal_hid_service_cli.command("drag")
@async_command
async def core_device_universal_hid_service_drag(
    service_provider: RSDServiceProviderDep,
    x1: Annotated[int, typer.Argument(help="Start X (0..65535, native orientation)")],
    y1: Annotated[int, typer.Argument(help="Start Y (0..65535, native orientation)")],
    x2: Annotated[int, typer.Argument(help="End X (0..65535, native orientation)")],
    y2: Annotated[int, typer.Argument(help="End Y (0..65535, native orientation)")],
    steps: Annotated[int, typer.Option("--steps", help="Interpolated frames")] = 30,
    duration: Annotated[float, typer.Option("--duration", help="Drag time, seconds")] = 0.6,
    touch_service_id: Annotated[
        Optional[str],
        typer.Option("--touch-service-id", help=TOUCH_SERVICE_ID_HELP),
    ] = None,
) -> None:
    """Drag from (X1, Y1) to (X2, Y2) — streaming CONTACT reports, then RELEASE.

    X/Y are 0..65535 normalised across the panel in its native orientation,
    not the screen as held. Use ``developer core-device get-display-info`` to
    look up the device's pixel dimensions and current rotation
    (``currentOrientation``).
    """
    async with touch_session(service_provider) as service:
        await _do_drag(
            service, x1, y1, x2, y2, steps, duration, tsid=await _touch_service_id(service, touch_service_id)
        )


def _group_coordinates(values: list[int], size: int) -> list[tuple[int, ...]]:
    if len(values) % size:
        raise typer.BadParameter(f"expected groups of {size} coordinates, got {len(values)} values")
    groups = [tuple(values[i : i + size]) for i in range(0, len(values), size)]
    if not 1 <= len(groups) <= TOUCHSCREEN_CONTACT_COUNT_MAXIMUM:
        raise typer.BadParameter(f"expected 1..{TOUCHSCREEN_CONTACT_COUNT_MAXIMUM} fingers, got {len(groups)}")
    return groups


@universal_hid_service_cli.command("multi-tap")
@async_command
async def core_device_universal_hid_service_multi_tap(
    service_provider: RSDServiceProviderDep,
    coordinates: Annotated[list[int], typer.Argument(help="X Y per finger (1..5 fingers, 0..65535 each)")],
    hold: Annotated[float, typer.Option("--hold", help="Seconds the fingers stay down")] = 0.05,
    touch_service_id: Annotated[
        Optional[str],
        typer.Option("--touch-service-id", help=TOUCH_SERVICE_ID_HELP),
    ] = None,
) -> None:
    """Tap with several fingers at once — e.g. ``multi-tap -- 25000 32768 40000 32768`` is a two-finger tap."""
    positions = cast(list[tuple[int, int]], _group_coordinates(coordinates, 2))
    async with touch_session(service_provider) as service:
        await service.multi_tap(positions, service_id=await _touch_service_id(service, touch_service_id), hold=hold)


@universal_hid_service_cli.command("multi-drag")
@async_command
async def core_device_universal_hid_service_multi_drag(
    service_provider: RSDServiceProviderDep,
    coordinates: Annotated[
        list[int], typer.Argument(help="X1 Y1 X2 Y2 (start, end) per finger (1..5 fingers, 0..65535 each)")
    ],
    steps: Annotated[int, typer.Option("--steps", help="Interpolated frames")] = 30,
    duration: Annotated[float, typer.Option("--duration", help="Drag time, seconds")] = 0.6,
    touch_service_id: Annotated[
        Optional[str],
        typer.Option("--touch-service-id", help=TOUCH_SERVICE_ID_HELP),
    ] = None,
) -> None:
    """Drag several fingers together, each from its (X1, Y1) to its (X2, Y2).

    Fingers moving apart zoom in, towards each other pinch, in parallel make a
    multi-finger swipe. E.g. zoom in around the center::

        multi-drag -- 28000 32768 12000 32768  37536 32768 53536 32768
    """
    paths = cast(list[tuple[int, int, int, int]], _group_coordinates(coordinates, 4))
    async with touch_session(service_provider) as service:
        tsid = await _touch_service_id(service, touch_service_id)
        await service.multi_drag(paths, steps=steps, duration=duration, service_id=tsid)


@universal_hid_service_cli.command("swipe")
@async_command
async def core_device_universal_hid_service_swipe(
    service_provider: RSDServiceProviderDep,
    x1: Annotated[int, typer.Argument(help="Start X of the pointer path (gesture-surface units, Int32)")],
    y1: Annotated[int, typer.Argument(help="Start Y of the pointer path (gesture-surface units, Int32)")],
    x2: Annotated[int, typer.Argument(help="End X of the pointer path (gesture-surface units, Int32)")],
    y2: Annotated[int, typer.Argument(help="End Y of the pointer path (gesture-surface units, Int32)")],
    steps: Annotated[int, typer.Option("--steps", help="Interpolated frames")] = 30,
    duration: Annotated[float, typer.Option("--duration", help="Swipe time, seconds")] = 0.3,
    service_id: Annotated[
        str,
        typer.Option("--service-id", help="Gesture surface _ServiceID; default 1281 = touchscreenGesture"),
    ] = str(DIGITIZER_SURFACE_TOUCHSCREEN_GESTURE),
) -> None:
    """Pure pointer-motion gesture — moves the cursor without a contact event."""
    async with touch_session(service_provider) as service:
        await _do_swipe(service, x1, y1, x2, y2, steps, duration, sid=_parse_int_auto(service_id))


@universal_hid_service_cli.command("session")
@async_command
async def core_device_universal_hid_service_session(
    service_provider: RSDServiceProviderDep,
    script: Annotated[
        Optional[Path],
        typer.Option("--script", help="Read gesture lines from this file (default: stdin)"),
    ] = None,
    gesture_service_id: Annotated[
        str,
        typer.Option("--gesture-service-id", help="Gesture surface _ServiceID (for `move`/`swipe`)"),
    ] = str(DIGITIZER_SURFACE_TOUCHSCREEN_GESTURE),
    touch_service_id: Annotated[
        Optional[str],
        typer.Option("--touch-service-id", help=TOUCH_SERVICE_ID_HELP + " (for `tap`/`drag`)"),
    ] = None,
) -> None:
    """Run a sequence of gestures inside ONE auth-gated media stream.

    Avoids stream-churn timeouts when firing many tap/drag calls back-to-back —
    the stream is opened once for the whole batch.

    Recognised commands (whitespace-separated; ``#`` and blank lines ignored)::

        tap   X Y                              # CONTACT + RELEASE
        drag  X1 Y1 X2 Y2 [STEPS [DURATION]]   # continuous contact with motion
        swipe X1 Y1 X2 Y2 [STEPS [DURATION]]   # pure pointer motion (no contact)
        move  X Y                              # one gesture-surface sample
        sleep SECONDS

    Example::

        printf 'tap 30000 40000\\nsleep 0.3\\ndrag 30000 8000 30000 60000\\n' | \\
            pymobiledevice3 developer core-device universal-hid-service session
    """
    gsid = _parse_int_auto(gesture_service_id)
    lines = (script.read_text() if script else sys.stdin.read()).splitlines()
    async with touch_session(service_provider) as service:
        tsid = await _touch_service_id(service, touch_service_id)
        for lineno, raw in enumerate(lines, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            op, args = parts[0], parts[1:]
            try:
                if op == "tap" and len(args) == 2:
                    await _do_tap(service, int(args[0]), int(args[1]), tsid=tsid)
                elif op == "move" and len(args) == 2:
                    await service.send_digitizer(int(args[0]), int(args[1]), service_id=gsid)
                elif op == "swipe" and 4 <= len(args) <= 6:
                    s = int(args[4]) if len(args) >= 5 else 30
                    d = float(args[5]) if len(args) >= 6 else 0.3
                    await _do_swipe(service, int(args[0]), int(args[1]), int(args[2]), int(args[3]), s, d, sid=gsid)
                elif op == "drag" and 4 <= len(args) <= 6:
                    s = int(args[4]) if len(args) >= 5 else 30
                    d = float(args[5]) if len(args) >= 6 else 0.6
                    await _do_drag(service, int(args[0]), int(args[1]), int(args[2]), int(args[3]), s, d, tsid=tsid)
                elif op == "sleep" and len(args) == 1:
                    await asyncio.sleep(float(args[0]))
                else:
                    raise ValueError(f"unrecognised command or wrong arg count: {line!r}")
            except Exception as e:
                raise typer.BadParameter(f"line {lineno}: {e}") from e


# ---------------------------------------------------------------------------
# Keyboard typing — virtual HID keyboard registered atop universalhidservice
# ---------------------------------------------------------------------------
@universal_hid_service_cli.command("type")
@async_command
async def core_device_universal_hid_service_type(
    service_provider: RSDServiceProviderDep,
    text: Annotated[
        str, typer.Argument(help="Text to type (printable ASCII; a newline presses Return and a tab presses Tab)")
    ],
    char_delay: Annotated[
        float,
        typer.Option("--char-delay", help="Seconds between key down and key up"),
    ] = 0.04,
    inter_delay: Annotated[
        float,
        typer.Option("--inter-delay", help="Seconds between characters"),
    ] = 0.02,
) -> None:
    """Type ``TEXT`` on the device via a host-registered virtual keyboard.

    Auto-opens a media stream (the dtuhidd auth gate) and registers a
    virtual keyboard surface, then emits one ``down``/``up`` HID Keyboard
    report pair per character. Capital letters and shifted symbols
    synthesise the matching Left-Shift bit in the bitmap.
    """
    async with touch_session(service_provider) as service:
        kb_service_id = await service.create_keyboard_service()
        for ch in text:
            mapping = ASCII_TO_HID.get(ch)
            if mapping is None:
                raise typer.BadParameter(f"unsupported character: {ch!r}")
            usage, needs_shift = mapping
            if needs_shift:
                # iOS can ignore Shift when it first arrives with the character key.
                # Establish the modifier in an earlier report before pressing the key.
                await service.send_keyboard(kb_service_id, (KEY_LEFT_SHIFT,))
                await asyncio.sleep(char_delay)
            usages = (KEY_LEFT_SHIFT, usage) if needs_shift else (usage,)
            await service.send_keyboard(kb_service_id, usages)
            await asyncio.sleep(char_delay)
            await service.send_keyboard(kb_service_id, ())
            await asyncio.sleep(inter_delay)


class KeyName(str, Enum):
    """Named keys for ``key``; ``_NAMED_KEYS`` maps each to its HID Keyboard usage."""

    BACKSPACE = "backspace"
    ENTER = "enter"
    ESCAPE = "escape"
    TAB = "tab"
    LEFT = "left"
    RIGHT = "right"
    UP = "up"
    DOWN = "down"

    def usage(self) -> int:
        return _NAMED_KEYS[self]


_NAMED_KEYS: dict[KeyName, int] = {
    KeyName.BACKSPACE: KEY_BACKSPACE,
    KeyName.ENTER: KEY_ENTER,
    KeyName.ESCAPE: KEY_ESC,
    KeyName.TAB: KEY_TAB,
    KeyName.LEFT: KEY_LEFT,
    KeyName.RIGHT: KEY_RIGHT,
    KeyName.UP: KEY_UP,
    KeyName.DOWN: KEY_DOWN,
}


@universal_hid_service_cli.command("key")
@async_command
async def core_device_universal_hid_service_key(
    service_provider: RSDServiceProviderDep,
    name: Annotated[KeyName, typer.Argument(help="Named key (backspace, enter, left, ...)")],
    count: Annotated[int, typer.Option("--count", **number_range(ge=1), help="How many times to press it")] = 1,
    char_delay: Annotated[
        float,
        typer.Option("--char-delay", help="Seconds between key down and key up"),
    ] = 0.04,
    inter_delay: Annotated[
        float,
        typer.Option("--inter-delay", help="Seconds between presses"),
    ] = 0.02,
) -> None:
    """Press a named key ``COUNT`` times on the device via the same virtual keyboard as ``type``."""
    async with touch_session(service_provider) as service:
        kb_service_id = await service.create_keyboard_service()
        for _ in range(count):
            await service.send_keyboard(kb_service_id, (name.usage(),))
            await asyncio.sleep(char_delay)
            await service.send_keyboard(kb_service_id, ())
            await asyncio.sleep(inter_delay)


# ---------------------------------------------------------------------------
# Display service — com.apple.coredevice.displayservice
# ---------------------------------------------------------------------------
DISPLAY_ID_HELP = (
    "displayId to stream (see `get-display-info`). Default: the built-in display in use -- "
    "on a foldable, the lit panel."
)

display_cli = InjectingTyper(
    name="display",
    help="Stream and mirror the device's screen and audio (com.apple.coredevice.displayservice).",
    no_args_is_help=True,
)
cli.add_typer(display_cli)


@display_cli.command("get-media-support-info")
@async_command
async def core_device_display_get_media_support_info(service_provider: RSDServiceProviderDep) -> None:
    """Return the device's supported media-stream features and AVC framework version."""
    async with DisplayService(service_provider) as service:
        print_json(await service.get_media_support_info())


@display_cli.command("get-media-stream-server-status")
@async_command
async def core_device_display_get_media_stream_server_status(service_provider: RSDServiceProviderDep) -> None:
    """Return the media-stream server's running state and active sessions."""
    async with DisplayService(service_provider) as service:
        print_json(await service.get_media_stream_server_status())


@display_cli.command("start-video-stream")
@async_command
async def core_device_display_start_video_stream(
    service_provider: RSDServiceProviderDep,
    output: Annotated[Path, typer.Argument(help="Write received RTP packet bytes to this file")],
    display_id: Annotated[Optional[int], typer.Option("--display-id", help=DISPLAY_ID_HELP)] = None,
    duration: Annotated[float, typer.Option("--duration", help="Seconds to capture")] = 5.0,
    receiver_port: Annotated[
        int, typer.Option("--port", help="Local UDP port to receive the stream on (0 = any free port).")
    ] = 0,
) -> None:
    """Capture raw RTP/HEVC packets from a display into a file (iOS 27+).

    Each packet is written as ``[4-byte BE length][packet bytes]``. Use
    ``misc/rtp_dump.py`` to depacketize into an Annex-B ``.h265`` bitstream.
    """
    await capture_rtp_to_file(
        service_provider,
        output,
        display_id=display_id,
        duration=duration,
        receiver_port=receiver_port,
    )


@display_cli.command("start-audio-stream")
@async_command
async def core_device_display_start_audio_stream(
    service_provider: RSDServiceProviderDep,
    output: Annotated[Path, typer.Argument(help="Write received RTP packet bytes to this file")],
    duration: Annotated[float, typer.Option("--duration", help="Seconds to capture")] = 10.0,
    receiver_port: Annotated[
        int, typer.Option("--port", help="Local UDP port to receive the stream on (0 = any free port).")
    ] = 0,
) -> None:
    """Capture raw RTP audio packets from the device's system-audio output.

    Each packet is written as ``[4-byte BE length][packet bytes]``. The
    device advertises ``RxPayloadType=101`` and ``AudioStreamMode=8`` —
    inspect the captured payloads to identify the codec before building
    browser playback.
    """
    await capture_audio_rtp_to_file(
        service_provider,
        output,
        duration=duration,
        receiver_port=receiver_port,
    )


@display_cli.command("serve-web")
@async_command
async def core_device_display_serve_web(
    service_provider: RSDServiceProviderDep,
    display_id: Annotated[Optional[int], typer.Option("--display-id", help=DISPLAY_ID_HELP)] = None,
    bind: Annotated[
        str,
        typer.Option(
            "--bind",
            help=(
                "Host to bind the webserver on. Loopback by default; ``--bind 0.0.0.0`` "
                "makes the viewer reachable from the LAN (set ``--password`` too)."
            ),
        ),
    ] = "127.0.0.1",
    http_port: Annotated[int, typer.Option("--http-port", help="Port for the webserver")] = 8080,
    password: Annotated[Optional[str], typer.Option("--password", help=PASSWORD_HELP)] = None,
    no_audio: Annotated[
        bool,
        typer.Option(
            "--no-audio",
            help="Don't auto-enable sound in the viewer (user can still click Enable Sound).",
        ),
    ] = False,
    ltrp: Annotated[
        bool,
        typer.Option(
            "--ltrp",
            help=(
                "Opt into LTRP (long-term reference pictures). LEAVE OFF for "
                "browser viewing. LTRP lowers the encoder's QP under motion "
                "(sharper bitstream — ffmpeg decodes it cleanly), BUT the "
                "browsers' real-time VideoToolbox/WebCodecs decoder mishandles "
                "the long-term references and renders a mosaic of displaced "
                "blocks during rapid motion. Verified on-device: identical hard "
                "swipes are clean with LTRP off and tear with it on, while the "
                "same captured bitstream is clean in ffmpeg either way — i.e. "
                "the tear is a live-decode artifact, not in the stream. The "
                "encoder QP win (≈19 vs ≈23-31) is not worth the mosaic."
            ),
        ),
    ] = False,
    rtcp_fb: Annotated[
        bool,
        typer.Option(
            "--rtcp-fb",
            help=(
                "Negotiate `allowRTCPFB=True` in the mediaBlob. No observable "
                "effect in streamConfig but may influence internal encoder "
                "behaviour."
            ),
        ),
    ] = False,
    https: Annotated[
        bool,
        typer.Option(
            "--https",
            help=(
                "Serve over HTTPS using an ephemeral self-signed certificate. "
                "Required for WebCodecs when accessing the viewer from a non-"
                "loopback origin: the browser's secure-context policy refuses "
                "WebCodecs over plain http:// from any LAN IP. The browser will "
                "warn on first visit -- accept the cert and the viewer works "
                "normally afterwards."
            ),
        ),
    ] = False,
    rctl: Annotated[
        bool,
        typer.Option(
            "--rctl/--no-rctl",
            help=(
                "Run the AVConference RCTL receiver-feedback loop (RTCP APP + "
                "per-frame receipts), reversed byte-exact from Xcode's mirror -- "
                "the closed-loop rate control Xcode uses. OFF by default: it "
                "does NOT prevent the motion resolution-collapse (that's a "
                "device encoder decision at the ~6 Mbps cap), and a wrong OWRD "
                "or non-per-frame receipt makes the device throttle framerate. "
                "Kept as the correct closed-loop base for further research."
            ),
        ),
    ] = False,
    motion_idr: Annotated[
        bool,
        typer.Option(
            "--motion-idr/--no-motion-idr",
            help=(
                "Force a keyframe ~1x/second WHILE the screen is moving (ON by "
                "default). Under rapid motion the device drops capture resolution "
                "into a top-left corner of the frame ('screen shrinks while "
                "swiping'); these keyframes snap it back to full resolution fast, "
                "and the viewer stretches the shrunk region to fill the canvas so "
                "the brief window is hidden. Trade-off: the keyframe pressure can "
                "stall the ~6 Mbps-capped encoder under sustained motion. "
                "--no-motion-idr drops it for a stall-free but slower-recovering "
                "stream (relies on the viewer stretch + settle keyframe alone). "
                "NOTE: combining --motion-idr with --rctl throttles fps hard -- "
                "the default keeps RCTL off so the IDR stays fast."
            ),
        ),
    ] = True,
    compensate: Annotated[
        bool,
        typer.Option(
            "--compensate/--no-compensate",
            help=(
                "Viewer-side resolution-collapse compensation (ON by default). "
                "When the device shrinks the captured screen into the top-left "
                "corner + gray padding under motion, the browser detects that "
                "content rectangle per frame and stretches it back to fill the "
                "canvas, turning the hard corner-shrink into a softer momentary "
                "resolution dip. --no-compensate shows the raw device output "
                "(useful for seeing the collapse / research)."
            ),
        ),
    ] = True,
) -> None:
    """Serve the device's screen via HTTP — view in any modern browser (iOS 27+), until Ctrl+C.

    Pipeline (no external executables):

        device → asyncio UDP receive → RFC 7798 RTP/HEVC depacketize
               → HTTP chunked stream → browser WebCodecs decoder → canvas

    Open ``http://<bind>:<http_port>/`` in Safari or Chrome (macOS Chrome needs
    HEVC support — recent versions enable it by default if the OS supports it).
    Pass ``--https`` when connecting from another LAN host (browsers gate
    WebCodecs on a secure context; only loopback origins bypass that).

    Stops with a device-disconnected error when the device goes away; run it as
    ``pymobiledevice3 --reconnect ...`` to have it wait for the device and start again.
    """
    server = ScreenStreamServer(
        service_provider,
        bind=bind,
        http_port=http_port,
        display_id=display_id,
        password=password,
        audio_default_on=not no_audio,
        allow_rtcp_fb=rtcp_fb,
        ltrp_enabled=ltrp,
        https=https,
        rctl_enabled=rctl,
        motion_idr=motion_idr,
        compensate=compensate,
    )
    await server.serve()


@display_cli.command("serve-vnc")
@async_command
async def core_device_display_serve_vnc(
    service_provider: RSDServiceProviderDep,
    display_id: Annotated[Optional[int], typer.Option("--display-id", help=DISPLAY_ID_HELP)] = None,
    bind: Annotated[
        str,
        typer.Option(
            "--bind",
            help=(
                "Host to bind the VNC listener on. Loopback by default; ``--bind 0.0.0.0`` "
                "lets the LAN connect (set ``--password`` too)."
            ),
        ),
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="TCP port for the VNC listener")] = 5901,
    password: Annotated[Optional[str], typer.Option("--password", help=PASSWORD_HELP)] = None,
    audio: Annotated[
        bool,
        typer.Option(
            "--audio",
            help="Play device audio out the host Mac's speakers (off by default).",
        ),
    ] = False,
    decoder: Annotated[
        str,
        typer.Option(
            "--decoder",
            help=(
                "HEVC decoder: 'auto' (VideoToolbox on macOS, libav elsewhere), "
                "'vt' (force VideoToolbox -- macOS only), or 'av' (force libav / PyAV). "
                "Forcing 'av' on macOS comes with audio choppiness from GIL contention."
            ),
        ),
    ] = "auto",
    ltrp: Annotated[
        bool,
        typer.Option(
            "--ltrp",
            help="Opt back into LTRP (off by default; see serve-web for context).",
        ),
    ] = False,
    share_clipboard: Annotated[
        bool,
        typer.Option(
            "--share-clipboard",
            help=(
                "Share the clipboard with VNC clients: text copied on the device reaches the client's "
                "clipboard and vice versa. UTF-8 with clients that support the Extended Clipboard "
                "pseudo-encoding (e.g. TigerVNC, noVNC), Latin-1 otherwise."
            ),
        ),
    ] = False,
    rtcp_fb: Annotated[
        bool,
        typer.Option(
            "--rtcp-fb",
            help="Negotiate allowRTCPFB=True in the mediaBlob (experimental).",
        ),
    ] = False,
) -> None:
    """Serve the device's screen as a VNC (RFB 3.8) server (iOS 27+), until Ctrl+C.

    Connect from any VNC client. macOS Finder: ``Cmd+K`` -> enter
    ``vnc://<bind>:<port>`` (default ``vnc://127.0.0.1:5901``; port
    5900 is owned by macOS's own Screen Sharing daemon). No browser
    involved -- the OS's native screen-sharing renders the framebuffer
    directly.

    Pipeline: device HEVC -> VideoToolbox (macOS) or libav (cross-platform)
    decode (BGRA output) -> RFB Raw framebuffer updates. No JPEG
    round-trip; the bytes that came out of the decoder go straight onto
    the wire. Mouse clicks in the screen-sharing window translate to HID
    touch events on the device.

    Audio: pass ``--audio`` to decode the device's AAC-ELD audio
    stream and play it through the host Mac's speakers (RFB has no
    audio of its own, so the playback is host-local).
    """
    server = VncStreamServer(
        service_provider,
        bind=bind,
        port=port,
        display_id=display_id,
        password=password,
        audio=audio,
        decoder=decoder,
        allow_rtcp_fb=rtcp_fb,
        ltrp_enabled=ltrp,
        share_clipboard=share_clipboard,
    )
    await server.serve()


# ---------------------------------------------------------------------------
# Location service — com.apple.coredevice.locationservice
# ---------------------------------------------------------------------------
location_cli = InjectingTyper(
    name="location",
    help="Simulate the device's location (com.apple.coredevice.locationservice).",
    no_args_is_help=True,
)
cli.add_typer(location_cli)


@location_cli.command("available-scenarios")
@async_command
async def core_device_location_available_scenarios(service_provider: RSDServiceProviderDep) -> None:
    """List the device's built-in simulation scenarios."""
    async with LocationService(service_provider) as service:
        print_json(await service.available_location_scenarios())
