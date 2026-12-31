import asyncio
import atexit
import datetime
import inspect
import io
import json
import logging
import os
import platform
import shutil
import sys
import uuid
from collections.abc import Coroutine, Sequence
from contextlib import suppress
from enum import Enum
from functools import wraps
from pathlib import Path
from textwrap import dedent
from typing import Annotated, Any, Callable, Optional, TypeVar, cast

import ansilogs
import questionary
import typer
from pygments import formatters, highlight, lexers
from typer_injector import Depends
from typing_extensions import ParamSpec

from pymobiledevice3 import usbmux as usbmuxd
from pymobiledevice3.exceptions import (
    AccessDeniedError,
    DeviceNotFoundError,
    NoDeviceConnectedError,
    TunneldConnectionError,
    UserspaceTunnelUnavailableError,
)
from pymobiledevice3.lockdown import (
    RECONNECT_RETRY_INTERVAL_SECONDS,
    LockdownClient,
    TcpLockdownClient,
    create_using_mobdev2,
    create_using_usbmux,
    get_mobdev2_lockdowns,
)
from pymobiledevice3.lockdown_service_provider import LockdownServiceProvider
from pymobiledevice3.osu.os_utils import get_os_utils
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.remote.remotexpc import rsd_handshake_uuid
from pymobiledevice3.tunneld.api import (
    TUNNELD_DEFAULT_ADDRESS,
    TunneldAddress,
    get_tunneld_device_by_udid,
    get_tunneld_devices,
)
from pymobiledevice3.utils import ask_prompt, cancel_on_sigint, get_asyncio_loop, hexdump

UDID_ENV_VAR = "PYMOBILEDEVICE3_UDID"
# With `--reconnect`: accept the first available device on reconnect, even when its UDID differs
# from the device the command originally targeted.
RECONNECT_ANY_ENV_VAR = "PYMOBILEDEVICE3_RECONNECT_ANY"
TUNNEL_ENV_VAR = "PYMOBILEDEVICE3_TUNNEL"
USERSPACE_ENV_VAR = "PYMOBILEDEVICE3_USERSPACE"
# macOS only: piggyback Apple's remoted tunnel via remotepairingd (no root, no Xcode).
NATIVE_ENV_VAR = "PYMOBILEDEVICE3_NATIVE"
# Build the no-root userspace tunnel over RemotePairing (found over bonjour) instead of USB.
REMOTEPAIRING_ENV_VAR = "PYMOBILEDEVICE3_REMOTEPAIRING"
REMOTEPAIRING_HOST_ENV_VAR = "PYMOBILEDEVICE3_REMOTEPAIRING_HOST"
# Overrides which transport the automatic fallback prefers — both the required-RSD default and the
# `__main__` retry. One of "native" (built-in default on macOS), "userspace" (built-in default
# elsewhere), or "tunneld".
DEFAULT_FALLBACK_ENV_VAR = "PYMOBILEDEVICE3_DEFAULT_FALLBACK"
_VALID_DEFAULT_FALLBACKS = ("native", "userspace", "tunneld")
# Internal one-shot marker set by the `__main__` retry: make a lockdown-or-RSD command establish the
# default RSD chain (like a required-RSD command) instead of returning None. Not user-facing.
FORCE_TUNNEL_ENV_VAR = "PYMOBILEDEVICE3_FORCE_TUNNEL"
USBMUX_ENV_VAR = "PYMOBILEDEVICE3_USBMUX"
USBMUXD_SOCKET_ADDRESS_ENV_VAR = "USBMUXD_SOCKET_ADDRESS"
USBMUX_ENV_VARS = [USBMUX_ENV_VAR, USBMUXD_SOCKET_ADDRESS_ENV_VAR]
USBMUX_OPTION_HELP = (
    "Address of the usbmuxd daemon (unix socket path or HOST:PORT). Defaults to the platform usbmuxd if omitted."
)
DEVICE_OPTIONS_PANEL_TITLE = "Device Options"
OSUTILS = get_os_utils()

# Global options
COLORED_OUTPUT: bool = True
P = ParamSpec("P")
R = TypeVar("R")


class OutputFormat(str, Enum):
    TEXT = "text"
    JSON = "json"


OutputFormatOption = Annotated[
    OutputFormat,
    typer.Option(
        "--format",
        help="Output format. 'json' emits one JSON object per line (NDJSON) on stdout.",
        case_sensitive=False,
    ),
]


def default_json_encoder(obj: Any) -> Any:
    """Encode the non-JSON-native types found in device responses.

    ``bytes`` become a single-key ``{"$hex": "..."}`` object so consumers can detect
    and decode binary values unambiguously (``bytes.fromhex``); datetimes are ISO 8601.
    This is the machine-readable output contract — see docs/guides/machine-readable-output.md.
    """
    if isinstance(obj, bytes):
        return {"$hex": obj.hex()}
    if isinstance(obj, datetime.datetime):
        return obj.isoformat()
    if isinstance(obj, uuid.UUID):
        return str(obj)
    raise TypeError()


def print_json_line(obj: Any) -> None:
    """Emit one compact NDJSON record on stdout — the streaming counterpart of :func:`print_json`."""
    print(json.dumps(obj, default=default_json_encoder, ensure_ascii=False), flush=True)


def print_json(buf: Any, colored: Optional[bool] = None, default: Callable[[Any], Any] = default_json_encoder) -> str:
    if colored is None:
        colored = user_requested_colored_output()
    formatted_json = json.dumps(buf, sort_keys=True, indent=4, default=default, ensure_ascii=False)
    if colored and isatty():
        # pygments terminates its output with a newline of its own.
        colorful_json = cast(
            str,
            highlight(
                formatted_json,
                cast(Any, lexers).JsonLexer(),
                cast(Any, formatters).Terminal256Formatter(style="stata-dark"),
            ),
        ).rstrip("\n")
        print(colorful_json)
        return colorful_json
    else:
        print(formatted_json)
        return formatted_json


def print_hex(data: bytes, colored: bool = True) -> None:
    hex_dump = hexdump(data)
    if colored:
        print(
            highlight(
                hex_dump, cast(Any, lexers).HexdumpLexer(), cast(Any, formatters).Terminal256Formatter(style="native")
            )
        )
    else:
        print(hex_dump, end="\n\n")


def set_verbosity(level: int) -> None:
    ansilogs.set_level(logging.INFO - (level * 10))
    # DTX message traffic is very chatty -- require -vv to see it
    logging.getLogger("pymobiledevice3.dtx").setLevel(logging.DEBUG if level >= 2 else logging.INFO)


def set_color_flag(value: bool) -> None:
    global COLORED_OUTPUT
    COLORED_OUTPUT = value
    if not value:
        for handler in logging.getLogger().handlers:
            if isinstance(handler, ansilogs.StderrHandler):
                handler.setFormatter(ansilogs.ColoredFormatter(colors=False))


def isatty() -> bool:
    """Whether stdout is a terminal, tolerating replacements that have no file descriptor at all.

    A test runner's capture buffer and some embedders raise from ``fileno()`` rather than returning
    one, which used to take the whole command down on the way to deciding about colour.
    """
    try:
        return os.isatty(sys.stdout.fileno())
    except (AttributeError, ValueError, OSError, io.UnsupportedOperation):
        return False


def user_requested_colored_output() -> bool:
    # NO_COLOR (https://no-color.org): any non-empty value disables colors, as it does for the logs.
    return COLORED_OUTPUT and not os.environ.get("NO_COLOR") and isatty()


def sudo_required(func: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> None:
        if not OSUTILS.is_admin:
            raise AccessDeniedError()
        else:
            func(*args, **kwargs)

    return wrapper


def prompt_selection(choices: list[Any], message: str, idx: bool = False, hint: Optional[str] = None) -> Any:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        # Scripts, CI, and agents cannot answer an interactive prompt — fail fast with the
        # candidates instead of garbling the output stream (or hanging) with escape sequences.
        typer.secho(f"{message}: interactive selection requires a terminal. Candidates:", err=True, fg="red")
        for choice in choices:
            typer.echo(f"  {choice}", err=True)
        if hint is not None:
            typer.echo(hint, err=True)
        raise typer.Exit(code=1)
    question = questionary.select(
        message, choices=[questionary.Choice(title=str(choice), value=i) for i, choice in enumerate(choices)]
    )
    try:
        selection = cast(int, ask_prompt(question))
    except KeyboardInterrupt:
        typer.echo(typer.style("No selection was made", fg="red"))
        raise typer.Exit(code=1) from None
    return selection if idx else choices[selection]


def prompt_device_list(device_list: list[Any]) -> Any:
    return prompt_selection(
        device_list,
        "Choose device",
        hint=f"Pass --udid or set {UDID_ENV_VAR} to choose a device non-interactively.",
    )


def is_invoked_for_completion() -> bool:
    """Returns True if the command is invoked for autocompletion."""
    return any(env.startswith("_") and env.endswith("_COMPLETE") for env in os.environ)


# UDID of the device the running command actually resolved to (explicit --udid, auto-pick, or
# interactive prompt). The global --reconnect machinery in __main__ reads it to wait for and
# re-target that same device — the selection would otherwise be lost when it came from a prompt.
_resolved_udid: Optional[str] = None


def resolved_udid() -> Optional[str]:
    """The UDID the current command's device dependency resolved to, if any."""
    return _resolved_udid


# The --tunnel value the running command reached its device through, when it names a device
# (an empty one picks interactively). `--reconnect` waits for that device in tunneld's listing:
# over Wi-Fi it never appears on usbmux.
_resolved_tunnel: Optional[str] = None
_resolved_remotepairing_address: Optional[tuple[str, int]] = None


def resolved_tunnel() -> Optional[str]:
    """The ``--tunnel`` value naming the device the current command runs against, if any."""
    return _resolved_tunnel


def resolved_remotepairing_address() -> Optional[tuple[str, int]]:
    """The (host, port) of --remotepairing-host, once the command's dependency resolved it."""
    return _resolved_remotepairing_address


def _record_resolved(provider: LockdownServiceProvider) -> LockdownServiceProvider:
    """Remember which device a service-provider dependency picked (see ``resolved_udid``)."""
    global _resolved_udid
    if provider.udid is not None:
        _resolved_udid = provider.udid
    return provider


def _close_lockdown_at_exit(lockdown: LockdownClient) -> None:
    """Close a network ``lockdown``, and with it its heartbeat: a command has no teardown hook to do it from."""
    if cli_loop.is_closed() or cli_loop.is_running():
        return  # nothing safe to run here
    try:
        cli_loop.run_until_complete(asyncio.wait_for(lockdown.close(), timeout=3))
    except KeyboardInterrupt:
        logging.getLogger(__name__).debug("closing %s at exit was interrupted", lockdown.identifier)
    except Exception:
        logging.getLogger(__name__).debug("closing %s at exit failed", lockdown.identifier, exc_info=True)


cli_loop = get_asyncio_loop()


def async_command(func: Callable[P, Coroutine[Any, Any, R]]) -> Callable[P, R]:
    @wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        task = cli_loop.create_task(func(*args, **kwargs))
        try:
            with cancel_on_sigint(task):
                return cli_loop.run_until_complete(task)
        except asyncio.CancelledError:
            raise typer.Exit(code=130) from None
        except KeyboardInterrupt:
            # A second Ctrl-C (cancel_on_sigint already cancelled the task on the first) while the
            # command was still cleaning up. Ensure graceful coroutine finalization; otherwise
            # Python may report "coroutine ignored GeneratorExit" during GC shutdown. The task may
            # hold that KeyboardInterrupt as its result, and another Ctrl-C may land during this
            # grace period: neither is worth a traceback.
            task.cancel()
            with suppress(asyncio.CancelledError, asyncio.TimeoutError, Exception, KeyboardInterrupt):
                cli_loop.run_until_complete(asyncio.wait_for(task, timeout=0.25))
            raise typer.Exit(code=130) from None

    return wrapper


def require_webdav_mount_tool(mount: bool) -> None:
    """Fail early if ``--mount`` was requested but no WebDAV mount tool is available on this host."""
    from pymobiledevice3.services.webdav_mount import webdav_mount_supported

    if mount and not webdav_mount_supported():
        typer.secho(
            "--mount is unavailable: no supported WebDAV mount tool found "
            "(mount_webdav on macOS, net on Windows, gio on Linux)",
            fg="red",
            err=True,
        )
        raise typer.Exit(2)


async def run_afc_webdav_cli(
    afc: Any, *, path: str, mount: bool, host: str, bind_port: int, readonly: bool, label: str
) -> None:
    """Serve an open AFC service over WebDAV from a CLI command, and block until interrupted.

    The WebDAV dependencies require Python >= 3.10; on older interpreters a clear error is emitted.
    """
    require_webdav_mount_tool(mount)
    try:
        from pymobiledevice3.services.webdav import run_afc_webdav
    except ImportError as e:
        typer.secho("WebDAV support requires Python >= 3.10", fg="red", err=True)
        raise typer.Exit(1) from e
    await run_afc_webdav(afc, path=path, mount=mount, host=host, port=bind_port, readonly=readonly, label=label)


# Typer 0.34 renamed the bounds of a numeric parameter from min/max to ge/le and deprecated the old names.
# Typer 0.34 needs Python 3.11, so Python 3.9 and 3.10 only get a Typer that knows the old ones.
_RANGE_NAMES = ("ge", "le") if "ge" in inspect.signature(typer.Option).parameters else ("min", "max")


def number_range(ge: Optional[float] = None, le: Optional[float] = None) -> dict[str, Any]:
    """The bounds of a numeric ``typer.Option`` or ``typer.Argument``, under the names the installed Typer has.

    ``typer.Option("--count", **number_range(ge=1), help=...)``
    """
    return {name: value for name, value in zip(_RANGE_NAMES, (ge, le)) if value is not None}


PULL_DESTINATION_HELP = "Local destination path, or - to write a single file to stdout."


async def pull_afc_file(afc: Any, remote_file: str, local_file: Path, ignore_errors: bool = False) -> None:
    """Pull from an open AFC service to ``local_file``; ``-`` writes a single file to stdout, byte for byte."""
    if str(local_file) != "-":
        await afc.pull(remote_file, str(local_file), ignore_errors=ignore_errors)
        return
    sys.stdout.buffer.write(await afc.get_file_contents(remote_file))
    sys.stdout.buffer.flush()


# Shared options for the `webdav` subcommands across the AFC-backed CLI groups.
WebDavPathArgument = Annotated[str, typer.Argument(help="AFC path to serve as the volume root (default: /)")]
WebDavMountOption = Annotated[
    bool, typer.Option("--mount", help="mount the served path locally and reveal it in your file manager")
]
WebDavHostOption = Annotated[str, typer.Option("--host", help="local interface to bind")]
WebDavBindPortOption = Annotated[int, typer.Option("--bind-port", help="local TCP port (0 picks a free port)")]
WebDavReadonlyOption = Annotated[bool, typer.Option("--readonly", help="expose the path read-only")]


def _validate_shell_host_tools(tools: Optional[list[str]]) -> list[str]:
    for tool in tools or []:
        if shutil.which(tool) is None:
            raise typer.BadParameter(f"{tool}: no such host tool")
    return tools or []


ShellHostToolsOption = Annotated[
    Optional[list[str]],
    typer.Option(
        "--tool",
        callback=_validate_shell_host_tools,
        help="also offer this host tool as a command inside the shell, e.g. --tool jq (repeatable)",
    ),
]


async def get_mobdev2_devices(udid: Optional[str] = None) -> list[TcpLockdownClient]:
    """The mobdev2 devices on the network, or just ``udid`` when one was named.

    Asking for a specific device stops at it: there is only ever one answer worth waiting for, so
    the browse ends as soon as it arrives instead of sitting out the rest of the window. Listing
    every device still takes the full window, since any of them may still be announcing.
    """
    lockdowns = get_mobdev2_lockdowns(udid=udid)
    if udid is None:
        return [lockdown async for _, lockdown in lockdowns]
    try:
        async for _, lockdown in lockdowns:
            return [lockdown]
    finally:
        await lockdowns.aclose()
    return []


def _split_host_port(address: str, default_port: int) -> tuple[str, int]:
    """Split ``HOST[:PORT]``."""
    if address.count(":") > 1 and not address.startswith("["):
        # bare IPv6 host without a port
        return address, default_port
    host, _, port = address.rpartition(":")
    if not host or not port.isdigit():
        host, port = address, str(default_port)
    return host.strip("[]"), int(port)


def _parse_tunnel_spec(tunnel: str) -> tuple[str, TunneldAddress, Optional[bool]]:
    """Split a --tunnel value into (udid, tunneld address, bridge).

    ``UDID`` and ``UDID:PORT`` address a local tunneld (a numeric suffix is a TCP port on the
    default host), with ``bridge=None`` (automatic). ``UDID@HOST[:PORT]`` (IPv6 in brackets)
    addresses a remote tunneld, forcing (``bridge=True``) every device connection through its
    ``WS /connect`` endpoint — required whenever the tunnel interface tunneld created is
    unreachable from this process, including a tunneld reached through an SSH port-forward (where
    HOST looks local but the tunnel interface isn't)."""
    spec = tunnel.strip()
    at_index = spec.find("@")
    colon_index = spec.find(":")
    # the remote form's @ always precedes any : (the optional port); a later @ (e.g. inside a
    # removed ':UDS_PATH' spec) falls through to the clear error below
    if at_index != -1 and (colon_index == -1 or at_index < colon_index):
        udid, address = spec[:at_index], spec[at_index + 1 :]
        return udid, _split_host_port(address, TUNNELD_DEFAULT_ADDRESS[1]), True
    udid, sep, address = spec.partition(":")
    if not sep:
        return udid, TUNNELD_DEFAULT_ADDRESS, None
    if not address.isdigit():
        raise typer.BadParameter(
            f"invalid --tunnel port: {address!r} (unix-socket tunneld support was removed; "
            f"use UDID[:PORT] or UDID@HOST[:PORT])"
        )
    return udid, (TUNNELD_DEFAULT_ADDRESS[0], int(address)), None


async def _tunneld(udid: Optional[str] = None) -> Optional[RemoteServiceDiscoveryService]:
    if udid is None:
        return

    udid, tunneld_address, bridge = _parse_tunnel_spec(udid)
    if udid != "":
        # tunneld keys a Wi-Fi tunnel by the identifier of its RemotePairing record, while the RSD
        # reports the device UDID: take a key tunneld lists as is, else match each tunnel's RSD below.
        by_key = await get_tunneld_device_by_udid(udid, tunneld_address, bridge=bridge)
        if by_key is not None:
            return by_key
    rsds = await get_tunneld_devices(tunneld_address, bridge=bridge)
    if len(rsds) == 0:
        raise NoDeviceConnectedError()

    if udid != "":
        service_provider = next((rsd for rsd in rsds if rsd.udid == udid), None)
        if service_provider is None:
            where = (
                tunneld_address if isinstance(tunneld_address, str) else f"{tunneld_address[0]}:{tunneld_address[1]}"
            )
            raise DeviceNotFoundError(
                udid, f"Device not found: tunneld ({where}) serves no tunnel for udid {udid}"
            ) from None
    else:
        service_provider = rsds[0] if len(rsds) == 1 else prompt_device_list(rsds)

    for rsd in rsds:
        if rsd == service_provider:
            continue
        await rsd.close()

    return service_provider


async def wait_for_tunneld_device(tunnel: str) -> None:
    """Wait until tunneld serves the device a ``--tunnel`` value names (the ``--reconnect`` wait).

    :param tunnel: a ``--tunnel`` value naming a device (see `resolved_tunnel`).
    """
    while True:
        # No tunnel for it yet, or tunneld itself not up: both may change.
        with suppress(NoDeviceConnectedError, DeviceNotFoundError, TunneldConnectionError):
            rsd = await _tunneld(tunnel)
            if rsd is not None:
                await rsd.close()
                return
        await asyncio.sleep(RECONNECT_RETRY_INTERVAL_SECONDS)


def _cli_udid() -> Optional[str]:
    """The target device UDID for the in-process userspace tunnel. make_rsd_dependency can't
    declare a --udid option (it would collide with the device dependencies that already define
    it), and the Click context isn't reliably available during dependency resolution across
    typer versions — so read --udid from argv, falling back to the env var the option uses.
    (Mirrors the existing sys.argv inspection in __main__.)"""
    for i, arg in enumerate(sys.argv):
        if arg == "--udid" and i + 1 < len(sys.argv):
            return sys.argv[i + 1]
        if arg.startswith("--udid="):
            return arg.split("=", 1)[1]
    return os.getenv(UDID_ENV_VAR)


def _resolve_target_serial(serial: Optional[str]) -> Optional[str]:
    """Resolve the device the default (required) RSD tunnel should target.

    When the user passed an explicit UDID (--udid / env) use it. Otherwise, if more than one USB
    device is attached, prompt for one — mirroring the interactive selection the composing
    service-provider dependencies do — so the default tunnel does not silently pick the first
    device. Returns the chosen serial, or ``None`` when a single/zero device leaves the choice to
    the usbmux layer.

    usbmux exposes neither the device name nor the iOS version, so the chooser connects to each
    device via lockdown to show ID/VERSION/TYPE, then closes those connections — only the chosen
    serial is kept. These connections use ``autopair=False``: this is a display-only listing, so
    browsing must not pair every attached device. Only the chosen device is paired later, when the
    tunnel is established (``establish_userspace_rsd`` / ``tunneld`` use ``autopair=True``); the cost
    is that the ``PAIRED`` field reads ``False`` for all here (it is simply unchecked).
    """
    if serial is not None:
        return serial
    devices = cli_loop.run_until_complete(usbmuxd.select_devices_by_connection_type(connection_type="USB"))
    if len(devices) <= 1:
        return None
    lockdownds = [
        cli_loop.run_until_complete(create_using_usbmux(serial=device.serial, autopair=False)) for device in devices
    ]
    try:
        return prompt_device_list(lockdownds).identifier
    finally:
        for lockdown in lockdownds:
            cli_loop.run_until_complete(lockdown.close())


def default_transport_preference() -> str:
    """Preferred transport for the automatic fallback (required-RSD default and the ``__main__`` retry).

    Returns one of ``"native"``, ``"userspace"`` or ``"tunneld"``. The built-in default is
    ``"userspace"`` everywhere: it brings up a tunnel of its own, so nothing else on the host
    competes for it. The native tunnel rides the host ``remoted``'s tunnel, where the device keeps a
    single RSD connection: each one we open evicts ``remoted``'s and is evicted in turn when
    ``remoted`` redials (#1994), so it is opt-in. Set via ``PYMOBILEDEVICE3_DEFAULT_FALLBACK`` to
    override; an unrecognized value is ignored (falls back to the built-in default).
    """
    value = os.getenv(DEFAULT_FALLBACK_ENV_VAR)
    if value:
        normalized = value.strip().lower()
        if normalized in _VALID_DEFAULT_FALLBACKS:
            return normalized
        logging.getLogger(__name__).warning(
            "ignoring invalid %s=%r (expected one of: %s)",
            DEFAULT_FALLBACK_ENV_VAR,
            value,
            ", ".join(_VALID_DEFAULT_FALLBACKS),
        )
    return "userspace"


def make_rsd_dependency(*, allow_none: bool) -> Callable[..., Optional[RemoteServiceDiscoveryService]]:
    """Build the Typer dependency that resolves an RSD from --rsd/--tunnel/--userspace.

    ``allow_none`` decides what happens when the user passes none of those options:

    * ``allow_none=True`` — return ``None`` so the composing dependency
      (:func:`any_service_provider_dependency`, :func:`no_autopair_service_provider_dependency`)
      can fall back to a plain usbmux lockdown. Used by commands that work over either a
      lockdown or an RSD tunnel; on iOS 17+ the lockdown attempt raises InvalidServiceError /
      RSDRequiredError and ``__main__`` re-runs the command forcing a tunnel.
    * ``allow_none=False`` — the command requires an RSD (no lockdown equivalent, e.g.
      ``core-device`` / ``remote rsd-info``), so a default tunnel is established here rather than
      returning ``None``: the no-root userspace tunnel by default; a pre-17.4 device (iOS 17.0-17.3)
      raises :class:`~pymobiledevice3.exceptions.UserspaceTunnelUnavailableError` during
      establishment (RemotePairing fallback disabled), which is caught here and routed to the native
      tunnel (macOS) or tunneld (with the resolved UDID). ``PYMOBILEDEVICE3_DEFAULT_FALLBACK``
      selects the preferred transport (see :func:`default_transport_preference`).
    """

    def rsd_dependency(
        ctx: typer.Context,
        rsd: Annotated[
            Optional[tuple[str, int]],
            typer.Option(
                metavar="HOST PORT",
                help=dedent("""\
                    Hostname and port of a RemoteServiceDiscovery (from any of the `start-tunnel` subcommands).
                    Mutually exclusive with --tunnel.
                """),
                rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
            ),
        ] = None,
        tunnel: Annotated[
            Optional[str],
            typer.Option(
                envvar=TUNNEL_ENV_VAR,
                help=dedent("""\
                    Use a device discovered via tunneld. Provide a UDID (optionally with :PORT) or leave empty to
                    pick interactively. UDID@HOST[:PORT] reaches a remote tunneld, bridging device connections
                    through its WS /connect endpoint (use it whenever the tunnel interface is unreachable from
                    this process, e.g. tunneld in docker, on another host, or behind an SSH port-forward).
                    Mutually exclusive with --rsd.
                """),
                rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
            ),
        ] = None,
        userspace: Annotated[
            bool,
            typer.Option(
                "--userspace",
                envvar=USERSPACE_ENV_VAR,
                help=dedent("""\
                    Establish the iOS 17+ tunnel in-process with a pure-Python userspace network stack, so NO
                    root/admin is required. Downloads (device->host, e.g. fetch-symbols) run at roughly the
                    kernel tunnel's throughput; host->device transfers (DDI mounts, file pushes) are slower, as
                    their send segments are kept small for reliable delivery through the pure-Python path. This
                    is already the default transport; pass it to force it over an environment override.
                """),
                rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
            ),
        ] = False,
        remotepairing: Annotated[
            bool,
            typer.Option(
                "--remotepairing",
                envvar=REMOTEPAIRING_ENV_VAR,
                help=dedent("""\
                    Build the no-root userspace tunnel over RemotePairing instead of USB, for a device paired
                    over the network with `remote pair` (e.g. an Apple TV, on Wi-Fi or Ethernet). Found over
                    bonjour; --udid names the identifier the RemotePairing record is stored under
                    (remote_<id>.plist), required when there are several. Implies --userspace; mutually
                    exclusive with --rsd/--tunnel/--native.
                """),
                rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
            ),
        ] = False,
        remotepairing_host: Annotated[
            Optional[str],
            typer.Option(
                metavar="HOST[:PORT]",
                envvar=REMOTEPAIRING_HOST_ENV_VAR,
                help=dedent("""\
                    Like --remotepairing, but connect to the device at this address instead of browsing bonjour
                    for it, e.g. over a VPN. PORT defaults to 49152.
                """),
                rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
            ),
        ] = None,
        native: Annotated[
            bool,
            typer.Option(
                "--native",
                envvar=NATIVE_ENV_VAR,
                help=dedent("""\
                    macOS only: reach the iOS 17+ tunnel by piggybacking Apple's own `remoted` tunnel via the
                    `remotepairingd` service. NO root, no entitlement, no Xcode. Rides Apple's kernel-routable
                    tunnel, so throughput matches the kernel tunnel, but the device keeps a single RSD connection
                    on it: `remoted` and this process evict each other's, which can reset connections and leave
                    Xcode/devicectl without the device until `remoted` reconnects. Mutually exclusive with
                    --rsd/--tunnel/--userspace.
                """),
                rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
            ),
        ] = False,
    ) -> Optional[RemoteServiceDiscoveryService]:
        if is_invoked_for_completion():
            # prevent lockdown connection establishment when in autocomplete mode
            return None

        if rsd is not None and tunnel is not None:
            ctx.fail("Illegal usage: --rsd is mutually exclusive with --tunnel.")
        explicit_tunnel_sources = sum([rsd is not None, tunnel is not None, userspace, native])
        if explicit_tunnel_sources > 1:
            ctx.fail("Illegal usage: --rsd, --tunnel, --userspace and --native are mutually exclusive.")
        remotepairing = remotepairing or remotepairing_host is not None
        if remotepairing and (rsd is not None or tunnel is not None or native):
            ctx.fail("Illegal usage: --remotepairing is mutually exclusive with --rsd, --tunnel and --native.")

        if remotepairing:
            # Explicit RemotePairing: no usbmux lookup (a device that is only on the network has none), so the
            # target comes straight from --udid / the env var: the identifier of its RemotePairing record.
            from pymobiledevice3.remote import userspace_tunnel

            global _resolved_remotepairing_address
            if remotepairing_host is not None:
                _resolved_remotepairing_address = _split_host_port(
                    remotepairing_host, userspace_tunnel.REMOTEPAIRING_DEFAULT_PORT
                )
            return cli_loop.run_until_complete(
                userspace_tunnel.establish_userspace_rsd(
                    serial=_cli_udid(), remotepairing=True, remotepairing_address=_resolved_remotepairing_address
                )
            )

        if native:
            serial = _resolve_target_serial(_cli_udid())
            from pymobiledevice3.remote import native_tunnel

            return cli_loop.run_until_complete(native_tunnel.establish_native_rsd(serial=serial))

        # Explicit tunnel sources take precedence.
        if rsd is not None:
            handshake_uuid = rsd_handshake_uuid(rsd[0])
            rsd_service = RemoteServiceDiscoveryService(rsd, handshake_uuid=handshake_uuid)
            cli_loop.run_until_complete(rsd_service.connect())
            return rsd_service
        if tunnel is not None:
            global _resolved_tunnel
            _resolved_tunnel = tunnel if _parse_tunnel_spec(tunnel)[0] else None
            return cli_loop.run_until_complete(_tunneld(tunnel))

        # Opt-in userspace tunnel (--userspace / PYMOBILEDEVICE3_USERSPACE): establish the
        # tunnel in-process with the pure-Python PyTCP stack — no root. Downloads run near the
        # kernel tunnel's rate; host->device transfers are slower (see the flag's help). PyTCP
        # (pmd-pytcp) is a regular dependency on Python 3.9+, so any failure here is a real
        # establishment error and is surfaced rather than masked by a tunneld fallback.
        if userspace:
            # Resolve (and, with multiple devices, prompt for) the target, like the other device
            # dependencies — otherwise --userspace would silently pick the first device.
            serial = _resolve_target_serial(_cli_udid())
            # Imported lazily: userspace_tunnel pulls in the pure-Python PyTCP network stack
            # (pmd-pytcp), whose import is expensive — keep it off the hot path of every CLI
            # command that never establishes a userspace tunnel.
            from pymobiledevice3.remote import userspace_tunnel

            return cli_loop.run_until_complete(userspace_tunnel.establish_userspace_rsd(serial=serial))

        # Default for a required RSD. The preferred transport is configurable via
        # PYMOBILEDEVICE3_DEFAULT_FALLBACK (default: the no-root in-process userspace tunnel). A
        # pre-17.4 device (no CoreDeviceProxy — iOS 17.0-17.3) can't use the userspace path; on macOS
        # it is served no-root by the native tunnel (piggybacking remoted), elsewhere by tunneld.
        # Establish the default RSD chain when the command requires an RSD (allow_none=False) or the
        # `__main__` retry marked this run to force one (FORCE_TUNNEL_ENV_VAR) after a lockdown-only
        # attempt hit InvalidServiceError/RSDRequiredError.
        if not allow_none or os.getenv(FORCE_TUNNEL_ENV_VAR):
            # Resolve (and, with multiple devices, prompt for) the target so every attempt acts on
            # the same user-chosen device.
            serial = _resolve_target_serial(_cli_udid())
            preference = default_transport_preference()

            if preference == "tunneld":
                return cli_loop.run_until_complete(_tunneld(serial or ""))

            tried_native = False
            if preference == "native" and platform.system() == "Darwin":
                from pymobiledevice3.remote import native_tunnel

                tried_native = True
                try:
                    return cli_loop.run_until_complete(native_tunnel.establish_native_rsd(serial=serial))
                except Exception as e:
                    # Any native-path failure (unavailable, or an unexpected ctypes/libxpc error)
                    # degrades to the userspace path rather than aborting the command.
                    logging.getLogger(__name__).debug("native tunnel unavailable, falling back: %r", e)

            # Imported lazily: the PyTCP stack import is expensive and must stay off the hot path of
            # commands that never establish a userspace tunnel.
            from pymobiledevice3.remote import userspace_tunnel

            try:
                return cli_loop.run_until_complete(
                    userspace_tunnel.establish_userspace_rsd(serial=serial, remotepairing_fallback=False)
                )
            except UserspaceTunnelUnavailableError:
                # The userspace path can't serve this device (iOS 17.0-17.3 has no CoreDeviceProxy).
                # On macOS, piggyback remoted's own tunnel (no root) unless we already tried it above;
                # elsewhere remoted does not exist, so go straight to the privileged tunneld.
                if platform.system() == "Darwin" and not tried_native:
                    from pymobiledevice3.remote import native_tunnel

                    try:
                        return cli_loop.run_until_complete(native_tunnel.establish_native_rsd(serial=serial))
                    except Exception as e:
                        # Native path not viable either (or an unexpected error); fall through to tunneld.
                        logging.getLogger(__name__).debug("native tunnel unavailable, falling back: %r", e)
                # Propagate the resolved UDID so tunneld targets the same device (empty => auto/prompt).
                return cli_loop.run_until_complete(_tunneld(serial or ""))

    return rsd_dependency


def _prompt_device(lockdowns: Sequence[LockdownClient]) -> LockdownClient:
    """Let the user pick one of ``lockdowns``, and close the others."""
    chosen: Optional[LockdownClient] = None
    try:
        chosen = cast(LockdownClient, prompt_device_list(list(lockdowns)))
        return chosen
    finally:
        for lockdown in lockdowns:
            if lockdown is not chosen:
                cli_loop.run_until_complete(lockdown.close())


def any_service_provider_dependency(
    rsd_service_provider: Annotated[
        Optional[RemoteServiceDiscoveryService],
        Depends(make_rsd_dependency(allow_none=True)),
    ] = None,
    mobdev2: Annotated[
        bool,
        typer.Option(
            help="Discover devices over bonjour/mobdev2 instead of usbmux.",
            rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
        ),
    ] = False,
    mobdev2_host: Annotated[
        Optional[str],
        typer.Option(
            metavar="HOSTNAME",
            help="Connect over mobdev2 to the device at this hostname or IP address, without browsing for it.",
            rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
        ),
    ] = None,
    usbmux: Annotated[
        Optional[str],
        typer.Option(
            envvar=USBMUX_ENV_VARS,
            help=USBMUX_OPTION_HELP,
            rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
        ),
    ] = None,
    udid: Annotated[
        Optional[str],
        typer.Option(
            envvar=UDID_ENV_VAR,
            help="Target device UDID (defaults to the first USB device).",
            rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
        ),
    ] = None,
) -> LockdownServiceProvider:
    if is_invoked_for_completion():
        # prevent lockdown connection establishment when in autocomplete mode
        return  # type: ignore[return-value]

    if mobdev2_host is not None and (mobdev2 or rsd_service_provider is not None):
        raise typer.BadParameter(
            "--mobdev2-host is mutually exclusive with --mobdev2, --rsd, --tunnel, --userspace and --native."
        )

    if rsd_service_provider is not None:
        return _record_resolved(rsd_service_provider)

    if mobdev2_host is not None:
        device = cli_loop.run_until_complete(create_using_mobdev2(mobdev2_host, udid=udid))
        atexit.register(_close_lockdown_at_exit, device)
        return _record_resolved(device)

    if mobdev2:
        devices = cli_loop.run_until_complete(get_mobdev2_devices(udid=udid))
        if not devices:
            raise NoDeviceConnectedError()

        device = devices[0] if len(devices) == 1 else _prompt_device(devices)
        atexit.register(_close_lockdown_at_exit, device)
        return _record_resolved(device)

    return _usbmux_service_provider(udid, usbmux)


def _usbmux_service_provider(
    udid: Optional[str], usbmux: Optional[str], autopair: bool = True
) -> LockdownServiceProvider:
    """Connect to ``udid``, the only USB device, or the USB device the user picks."""
    if udid is not None:
        return _record_resolved(
            cli_loop.run_until_complete(create_using_usbmux(serial=udid, autopair=autopair, usbmux_address=usbmux))
        )

    devices = cli_loop.run_until_complete(
        usbmuxd.select_devices_by_connection_type(connection_type="USB", usbmux_address=usbmux)
    )
    if len(devices) <= 1:
        return _record_resolved(
            cli_loop.run_until_complete(create_using_usbmux(autopair=autopair, usbmux_address=usbmux))
        )

    lockdownds = [
        cli_loop.run_until_complete(create_using_usbmux(serial=device.serial, autopair=autopair, usbmux_address=usbmux))
        for device in devices
    ]
    return _record_resolved(_prompt_device(lockdownds))


def no_autopair_service_provider_dependency(
    rsd_service_provider: Annotated[
        Optional[RemoteServiceDiscoveryService],
        Depends(make_rsd_dependency(allow_none=True)),
    ] = None,
    usbmux: Annotated[
        Optional[str],
        typer.Option(
            envvar=USBMUX_ENV_VARS,
            help=USBMUX_OPTION_HELP,
            rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
        ),
    ] = None,
    udid: Annotated[
        Optional[str],
        typer.Option(
            envvar=UDID_ENV_VAR,
            help="Target device UDID (defaults to the first USB device).",
            rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
        ),
    ] = None,
) -> LockdownServiceProvider:
    if is_invoked_for_completion():
        # prevent lockdown connection establishment when in autocomplete mode
        return  # type: ignore[return-value]

    if rsd_service_provider is not None:
        return _record_resolved(rsd_service_provider)

    return _usbmux_service_provider(udid, usbmux, autopair=False)


def _narrow_to_lockdown_client(ctx: typer.Context, service_provider: LockdownServiceProvider) -> LockdownClient:
    if is_invoked_for_completion():
        # the underlying dependency returned no real provider in autocomplete mode
        return service_provider  # type: ignore[return-value]
    if not isinstance(service_provider, LockdownClient):
        ctx.fail("This command requires a direct lockdown connection (remove --rsd/--tunnel).")
    return service_provider


def lockdown_client_dependency(
    ctx: typer.Context,
    service_provider: Annotated[LockdownServiceProvider, Depends(any_service_provider_dependency)],
) -> LockdownClient:
    """Variant of ``any_service_provider_dependency`` for commands only implemented over a direct
    lockdownd connection (pairing, recovery, ...); rejects RSD-backed providers with a usage error."""
    return _narrow_to_lockdown_client(ctx, service_provider)


def no_autopair_lockdown_client_dependency(
    ctx: typer.Context,
    service_provider: Annotated[LockdownServiceProvider, Depends(no_autopair_service_provider_dependency)],
) -> LockdownClient:
    """Like ``lockdown_client_dependency``, but without triggering autopair on connect."""
    return _narrow_to_lockdown_client(ctx, service_provider)


def rsd_service_provider_dependency(
    rsd_service_provider: Annotated[
        RemoteServiceDiscoveryService,
        Depends(make_rsd_dependency(allow_none=False)),
    ],
    udid: Annotated[
        Optional[str],
        typer.Option(
            envvar=UDID_ENV_VAR,
            help="Target device UDID; with --remotepairing, the identifier its RemotePairing record is stored under.",
            rich_help_panel=DEVICE_OPTIONS_PANEL_TITLE,
        ),
    ] = None,
) -> RemoteServiceDiscoveryService:
    """The RSD of a command that needs nothing else. The tunnel dependency reads --udid itself
    (`_cli_udid`); declaring it here lets these commands accept it, as the lockdown ones do."""
    return rsd_service_provider


RSDServiceProviderDep = Annotated[
    RemoteServiceDiscoveryService,
    Depends(rsd_service_provider_dependency),
]

ServiceProviderDep = Annotated[
    LockdownServiceProvider,
    Depends(any_service_provider_dependency),
]

LockdownClientDep = Annotated[
    LockdownClient,
    Depends(lockdown_client_dependency),
]

NoAutoPairLockdownClientDep = Annotated[
    LockdownClient,
    Depends(no_autopair_lockdown_client_dependency),
]


def based_int(value: str) -> int:
    """``typer.Option(parser=...)`` hook accepting ints in any python-literal base (10, 0x, 0o, 0b)."""
    return int(value, 0)
