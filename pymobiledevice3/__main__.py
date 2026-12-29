import asyncio
import difflib
import enum
import functools
import importlib
import inspect
import logging
import os
import re
import shutil
import sys
import textwrap
import warnings
from typing import Annotated, Any, Callable, Optional, Union, cast

import ansilogs
import typer
import typer_injector
from packaging.version import Version
from rich.console import Console
from rich.traceback import Traceback
from typer.core import TyperCommand, TyperGroup
from typer_injector import InjectingTyper

try:
    import shellingham
except ImportError:  # pragma: no cover
    shellingham = None

# Must precede the other first-party imports (isort keeps it first) so their dependency
# chains are lazy on Python 3.15+; see the module docstring.
import pymobiledevice3._lazy_imports  # noqa: F401
from pymobiledevice3.cli import cli_common
from pymobiledevice3.cli.cli_common import (
    FORCE_TUNNEL_ENV_VAR,
    NATIVE_ENV_VAR,
    RECONNECT_ANY_ENV_VAR,
    REMOTEPAIRING_ENV_VAR,
    TUNNEL_ENV_VAR,
    UDID_ENV_VAR,
    USERSPACE_ENV_VAR,
    _cli_udid,
    default_transport_preference,
    isatty,
    resolved_udid,
    set_color_flag,
    set_verbosity,
)
from pymobiledevice3.exceptions import (
    ConnectionFailedError,
    ConnectionFailedToUsbmuxdError,
    ConnectionTerminatedError,
    DeveloperDiskImageServiceError,
    DeviceNotFoundError,
    InvalidServiceError,
    NoDeviceConnectedError,
    PyMobileDevice3Exception,
    RSDRequiredError,
)
from pymobiledevice3.lockdown import retry_create_using_usbmux

# Messages name the commands to run in `backticks`: make them stand out from the sentence
ansilogs.install(logging.INFO, highlight_code=True)

logging.getLogger("quic").setLevel(logging.CRITICAL + 1)
logging.getLogger("asyncio").setLevel(logging.CRITICAL + 1)
logging.getLogger("parso").setLevel(logging.CRITICAL + 1)
logging.getLogger("blib2to3").setLevel(logging.CRITICAL + 1)
logging.getLogger("urllib3").setLevel(logging.CRITICAL + 1)

logger = logging.getLogger(__name__)

# For issue https://github.com/doronz88/pymobiledevice3/issues/1217, details: https://bugs.python.org/issue37373
if sys.platform == "win32":
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", category=DeprecationWarning)
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

INVALID_SERVICE_MESSAGE = """Failed to start service. Possible reasons are:
- If you were trying to access a developer service (developer subcommand):
    - If your device iOS version >= 16.0:
        - Make sure you first enabled "Developer Mode" via:
          > pymobiledevice3 amfi enable-developer-mode

    - Make sure the DeveloperDiskImage/PersonalizedImage is mounted (always needed on iOS < 17
      and for `developer core-device`; `developer dvt` on iOS 17+ needs only Developer Mode) via:
      > pymobiledevice3 mounter auto-mount

    - If your device iOS version >= 17.0:
        - An RSD tunnel is established automatically; no flag is needed.
        - On Linux/Windows with iOS 17.0-17.3, a privileged tunneld must be running:
          > sudo pymobiledevice3 remote tunneld
          https://doronz88.github.io/pymobiledevice3/guides/ios17-tunnels/

- Apple removed this service, or your iOS version does not support it.

- A bug. Please file a bug report:
  https://github.com/doronz88/pymobiledevice3/issues/new?assignees=&labels=&projects=&template=bug_report.md&title=
"""

CONTEXT_SETTINGS: dict[str, Any] = {"help_option_names": ["-h", "--help"], "max_content_width": 400}

# Mapping of index options to import file names
CLI_GROUPS = {
    "activation": "activation",
    "afc": "afc",
    "amfi": "amfi",
    "apps": "apps",
    "backup2": "backup",
    "btlogger": "btlogger",
    "bonjour": "bonjour",
    "companion": "companion_proxy",
    "crash": "crash",
    "cryptex": "cryptex",
    "developer": "developer",
    "diagnostics": "diagnostics",
    "doctor": "doctor",
    "lockdown": "lockdown",
    "mobilesync": "mobilesync",
    "mounter": "mounter",
    "notification": "notification",
    "pcap": "pcap",
    "power-assertion": "power_assertion",
    "processes": "processes",
    "profile": "profile",
    "provision": "provision",
    "remote": "remote",
    "restore": "restore",
    "springboard": "springboard",
    "syslog": "syslog",
    "usbmux": "usbmux",
    "webinspector": "webinspector",
    "idam": "idam",
    "version": "version",
}

# Set if used the `--reconnect` option
RECONNECT = False
_ORIGINAL_SHELLINGHAM_DETECT: Optional[Callable[[], tuple[str, str]]] = None


class ExitCode(enum.IntEnum):
    """Process exit codes returned by `main()`."""

    SUCCESS = 0
    ERROR = 1
    ABORTED = 130  # SIGINT convention: 128 + signal number


def _detect_shell_for_completion() -> tuple[str, str]:
    assert _ORIGINAL_SHELLINGHAM_DETECT is not None  # set by _patch_xonsh_completion_detection before use
    shell, executable = _ORIGINAL_SHELLINGHAM_DETECT()
    if shell == "xonsh":
        return ("fish" if shutil.which("fish") else "bash"), executable
    return shell, executable


def _patch_xonsh_completion_detection() -> None:
    """Let Typer install fish completions for xonsh when available, otherwise bash."""
    global _ORIGINAL_SHELLINGHAM_DETECT

    if shellingham is None:
        return

    detect_shell = cast(Any, shellingham).detect_shell
    _ORIGINAL_SHELLINGHAM_DETECT = getattr(detect_shell, "_pymobiledevice3_original", detect_shell)
    if getattr(detect_shell, "_pymobiledevice3_xonsh_patched", False):
        return

    # Stash the original detector on the replacement function so re-invocations are idempotent.
    _detect_shell_for_completion._pymobiledevice3_original = _ORIGINAL_SHELLINGHAM_DETECT  # pyright: ignore[reportFunctionMemberAccess]
    _detect_shell_for_completion._pymobiledevice3_xonsh_patched = True  # pyright: ignore[reportFunctionMemberAccess]
    shellingham.detect_shell = _detect_shell_for_completion


_patch_xonsh_completion_detection()


def _write_plain_help(command: Any, ctx: Any) -> None:
    """Print what the rich help tells, in its order, with neither panels nor padding."""
    ctx.terminal_width = ctx.max_content_width  # wide enough for most options to take one line
    formatter = ctx.make_formatter()
    command.format_usage(ctx, formatter)
    command.format_help_text(ctx, formatter)

    sections: dict[str, list[tuple[str, str]]] = {"Arguments": [], "Options": []}
    for param in command.get_params(ctx):
        record = param.get_help_record(ctx)
        if record is not None:  # a hidden option has none
            panel = getattr(param, "rich_help_panel", None)  # which --help itself may lack
            default_panel = "Arguments" if param.param_type_name == "argument" else "Options"
            sections.setdefault(panel or default_panel, []).append(record)
    if isinstance(command, TyperGroup):
        for name in command.list_commands(ctx):
            subcommand = command.get_command(ctx, name)
            if subcommand is not None and not subcommand.hidden:
                # The whole first paragraph: Typer's plain help stops at the first period, even that of "e.g."
                summary = inspect.cleandoc(subcommand.short_help or subcommand.help or "").split("\n\n")[0]
                sections.setdefault("Commands", []).append((name, " ".join(summary.split())))
    for title, records in sections.items():
        if records:
            with formatter.section(title):
                formatter.write_dl(records)

    command.format_epilog(ctx, formatter)
    typer.echo(formatter.getvalue().rstrip("\n"))


def _plain_unless_terminal(rich_format_help: Callable[[Any, Any, Any], None]) -> Callable[[Any, Any, Any], None]:
    @functools.wraps(rich_format_help)
    def format_help(self: Any, ctx: Any, formatter: Any) -> None:
        if isatty() or os.environ.get("FORCE_COLOR"):
            rich_format_help(self, ctx, formatter)
        else:
            # Printed instead of given to the formatter, as the rich help is: Typer shows nothing of what the
            # formatter got when the help is for lack of arguments
            _write_plain_help(self, ctx)

    return format_help


# Off a terminal the rich help is mostly borders and padding, which cost scripts and AI agents that read it.
# Every command is one of these two classes, so no command has to name a class of ours.
for _command_class in (TyperCommand, TyperGroup):
    _command_class.format_help = _plain_unless_terminal(_command_class.format_help)  # pyright: ignore[reportAttributeAccessIssue]


class Pmd3TyperGroup(TyperGroup):
    # Typer vendors click privately (typer._click) and exposes no public alias for the runtime
    # Command/Context classes, so click-typed parameters are annotated `Any` to stay on public API.
    def list_commands(self, ctx: Any) -> list[str]:
        # Order is preserved by dict insertion; adjust if you want alphabetical
        return list(CLI_GROUPS.keys())

    def get_command(self, ctx: Any, cmd_name: str):
        if cmd_name not in CLI_GROUPS:
            self.handle_invalid_command(ctx, cmd_name)
        return self.import_and_get_command(ctx, cmd_name)

    def handle_invalid_command(self, ctx: Any, name: str) -> None:
        suggested_commands = self.search_commands(name)
        suggestion = self.format_suggestions(suggested_commands)
        # ctx.fail raises a ClickException underneath, which Typer displays nicely
        ctx.fail(f"No such command {name!r}{suggestion}")

    @staticmethod
    def format_suggestions(suggestions: list[str]) -> str:
        if not suggestions:
            return ""
        cmds = textwrap.indent("\n".join(suggestions), " " * 4)
        return f"\nDid you mean:\n{cmds}"

    @staticmethod
    def import_and_get_command(ctx: Any, name: str):
        module_name = f"pymobiledevice3.cli.{CLI_GROUPS[name]}"
        mod = importlib.import_module(module_name)
        # submodules expose a Typer Group named "cli"
        cli: typer.Typer = mod.cli
        command = typer.main.get_command(cli)
        # A collapsed single-command module keeps its inner command's click name
        # (e.g. btlogger's "capture"), but help and suggestions render that name
        # while dispatch goes by the CLI_GROUPS key — so align it.
        command.name = name
        return command

    @staticmethod
    def highlight_keyword(text: str, keyword: str) -> str:
        return re.sub(f"({keyword})", typer.style("\\1", bold=True), text, flags=re.IGNORECASE)

    @staticmethod
    def collect_commands(command: Any) -> Union[str, list[str]]:
        if isinstance(command, TyperGroup):  # group
            cmds: list[str] = []
            for v in command.commands.values():
                child = Pmd3TyperGroup.collect_commands(v)
                if isinstance(child, list):
                    cmds.extend([f"{command.name} {c}" for c in child])
                else:
                    cmds.append(f"{command.name} {child}")
            return cmds
        return command.name or ""

    @staticmethod
    def search_commands(pattern: str) -> list[str]:
        all_commands = Pmd3TyperGroup.load_all_commands()
        matched = sorted(filter(lambda cmd: re.search(pattern, cmd), all_commands))
        if not matched:
            matched = difflib.get_close_matches(pattern, all_commands, n=20, cutoff=0.4)
        if isatty():
            matched = [Pmd3TyperGroup.highlight_keyword(cmd, pattern) for cmd in matched]
        return matched

    @staticmethod
    def load_all_commands() -> list[str]:
        all_commands: list[str] = []
        for key in CLI_GROUPS:
            module_name = f"pymobiledevice3.cli.{CLI_GROUPS[key]}"
            mod = importlib.import_module(module_name)
            if isinstance(mod.cli, typer.Typer):
                # Resolve like import_and_get_command does: a single-command module
                # with no callback collapses into one command invoked by the group key.
                cmd = Pmd3TyperGroup.collect_commands(typer.main.get_command(mod.cli))
                if not isinstance(cmd, list):
                    cmd = key
            else:
                cmd = Pmd3TyperGroup.collect_commands(mod.cli.commands[key])
            if isinstance(cmd, list):
                all_commands.extend(cmd)
            else:
                all_commands.append(cmd)
        return all_commands


app = InjectingTyper(
    cls=Pmd3TyperGroup,
    context_settings=CONTEXT_SETTINGS,
    no_args_is_help=True,
    # add_completion=False,
    rich_markup_mode="markdown",
    help=(
        "Swiss-army CLI for pairing, inspecting, backing up, and automating iOS devices.\n\n"
        "Docs and examples: https://github.com/doronz88/pymobiledevice3"
    ),
)


@app.callback()
def _root(
    reconnect: Annotated[
        bool,
        typer.Option(
            "--reconnect",
            help=(
                "Automatically reconnect if the device disconnects mid-command "
                f"(set {RECONNECT_ANY_ENV_VAR} to accept any device, not just the original one)."
            ),
            show_default=False,
        ),
    ] = False,
    verbosity: Annotated[
        int,
        typer.Option(
            "--verbose",
            "-v",
            count=True,
            help="Increase logging verbosity (repeat for more detail).",
        ),
    ] = 0,
    color: Annotated[
        bool,
        typer.Option(help="Colorize output; disable with --no-color for plain logs."),
    ] = True,
) -> None:
    """
    Top-level options for pymobiledevice3.
    """
    global RECONNECT
    RECONNECT = reconnect
    set_verbosity(verbosity)
    set_color_flag(color)


def product_version_needs_tunnel(product_version: str) -> bool:
    """True when the device's iOS version (>= 17.0) means a developer command needs an RSD tunnel."""
    return Version(product_version) >= Version("17.0")


def _report(error: PyMobileDevice3Exception) -> None:
    """Tell the user what failed: the exception's message, and its traceback when running with ``-v``."""
    logger.error(str(error) or type(error).__name__)
    if logger.isEnabledFor(logging.DEBUG):
        if sys.stderr.isatty():
            # rich shows each frame's source in context; the CLI machinery's own frames add nothing
            traceback = Traceback.from_exception(
                type(error), error, error.__traceback__, suppress=[typer, typer_injector, asyncio]
            )
            Console(stderr=True, no_color=not cli_common.COLORED_OUTPUT).print(traceback)
        else:
            # redirected (e.g. to a file attached to an issue): a plain traceback reads and greps better
            logger.debug("Traceback:", exc_info=error)
    elif not error.worth_reporting:  # (that message already says to rerun with -v)
        logger.info("Run again with -v for the full traceback (include it when reporting an issue)")


#: Values Typer reads as true for a boolean option's environment variable (click's BoolParamType).
_TRUE_ENV_VALUES = frozenset({"1", "true", "t", "yes", "y", "on"})


def _remotepairing_requested() -> bool:
    """Whether the command runs with --remotepairing: on argv, or through its env var read the way Typer reads
    it for the option, so ``PYMOBILEDEVICE3_REMOTEPAIRING=0`` means off; or with --remotepairing-host, whose
    address the command's dependency resolved from either."""
    return (
        "--remotepairing" in sys.argv
        or os.getenv(REMOTEPAIRING_ENV_VAR, "").strip().lower() in _TRUE_ENV_VALUES
        or cli_common.resolved_remotepairing_address() is not None
    )


def invoke_cli_with_error_handling() -> tuple[ExitCode, bool]:
    """
    Invoke the command line interface once. Returns (exit_code, reconnectable) - reconnectable is
    True when the failure was that the device disconnected, which keeps the `--reconnect` retry
    loop alive. A successful command never reaches this function's own return statements: it
    exits earlier, via the SystemExit that Typer's own `app(...)` call raises.
    """
    reconnectable = False
    try:
        # Typer apps are callable; this executes the CLI with current sys.argv
        app(args=["--help"] if len(sys.argv) == 1 else None)
    except (NoDeviceConnectedError, ConnectionTerminatedError, ConnectionFailedError, DeviceNotFoundError) as e:
        _report(e)
        # The device may be back by the next attempt (after a disconnect it may still be re-enumerating
        # while other devices are attached); usbmuxd itself being down is another matter.
        reconnectable = not isinstance(e, ConnectionFailedToUsbmuxdError)
    except DeveloperDiskImageServiceError as e:
        # Raised over a live RSD connection with the cause already worked out: no tunnel to retry
        # over, and nothing INVALID_SERVICE_MESSAGE's checklist could add.
        _report(e)
    except (InvalidServiceError, RSDRequiredError) as e:
        reason = ""
        # Both exceptions carry the device's product version (no extra device round-trip needed).
        product_version = e.product_version
        if isinstance(e, RSDRequiredError):
            reason = "RSD is required for this command"
        elif (
            (e.identifier is not None)
            and ("developer" in sys.argv)
            and ("--tunnel" not in sys.argv)
            and ("--userspace" not in sys.argv)
            and ("--native" not in sys.argv)
            and not _remotepairing_requested()
            and product_version_needs_tunnel(product_version)
        ):
            reason = "it is a developer command on an iOS 17+ device"
        # Retry once, establishing the default RSD chain in-process (see make_rsd_dependency): the
        # preferred transport is chosen by default_transport_preference() (userspace;
        # PYMOBILEDEVICE3_DEFAULT_FALLBACK overrides) and falls back through the other
        # no-root path and tunneld as needed. FORCE_TUNNEL_ENV_VAR both requests this and guards
        # against looping; an explicit transport env means the user already chose one, so don't retry.
        if (
            reason
            and not os.getenv(USERSPACE_ENV_VAR)
            and not os.getenv(TUNNEL_ENV_VAR)
            and not os.getenv(NATIVE_ENV_VAR)
            and not _remotepairing_requested()
            and not os.getenv(FORCE_TUNNEL_ENV_VAR)
        ):
            preferred = {
                "native": "the native tunnel",
                "userspace": "a no-root userspace tunnel",
                "tunneld": "tunneld",
            }[default_transport_preference()]
            # The expected path on iOS 17+, not a problem: say what happens without alarming anyone.
            logger.info(
                f"Trying again over {preferred} since {reason} "
                "(override with PYMOBILEDEVICE3_DEFAULT_FALLBACK, or --tunnel/--userspace/--native)"
            )
            os.environ[FORCE_TUNNEL_ENV_VAR] = "1"
            # Target the same device the tunnel would otherwise resolve by default.
            if e.identifier and not os.getenv(UDID_ENV_VAR):
                os.environ[UDID_ENV_VAR] = e.identifier
            # main() only returns (rather than raising the SystemExit(0) a successful retry ends
            # in) when the retried attempt also failed - propagate its actual exit code (e.g.
            # ExitCode.ABORTED on Ctrl-C) instead of flattening it to a generic error.
            exit_code = main()
            return exit_code, False
        logger.error(INVALID_SERVICE_MESSAGE)
    except PyMobileDevice3Exception as e:
        _report(e)
    else:
        # No exception: in practice unreachable, since a real Typer app() raises SystemExit(0) on
        # success before ever returning here
        return ExitCode.SUCCESS, False
    return ExitCode.ERROR, reconnectable


def _retarget_reconnect_udid(udid: str) -> None:
    """Point the `--reconnect` re-invocation at ``udid``: an explicit ``--udid`` on argv wins over
    the env var, so rewrite both."""
    for i, arg in enumerate(sys.argv):
        if arg == "--udid" and i + 1 < len(sys.argv):
            sys.argv[i + 1] = udid
        elif arg.startswith("--udid="):
            sys.argv[i] = f"--udid={udid}"
    os.environ[UDID_ENV_VAR] = udid


def tolerate_unencodable_output() -> None:
    """Escape, instead of crash on, characters the console encoding cannot represent.

    Device-supplied text (syslog lines, process names, bundle names, ...) can carry any code point,
    while a Windows console frequently hands Python a cp1252 stdout. With the default
    `errors="strict"` a single emoji in a syslog line raises UnicodeEncodeError from inside print()
    (issue #1942). `backslashreplace` keeps the character recoverable (`\\U0001f600`) rather than
    dropping it, and matches what Python already does for stderr."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")


def main() -> ExitCode:
    """Returns the process exit code. A successful command exits earlier via the SystemExit that
    Typer's own `app(...)` call raises, from within `invoke_cli_with_error_handling()`; this loop
    only ever runs again (or returns ExitCode.ABORTED) once that call has already logged an
    error."""
    tolerate_unencodable_output()
    while True:
        exit_code, reconnectable = invoke_cli_with_error_handling()
        # Not a reconnectable failure, or not invoked with `--reconnect`: stop here.
        if not reconnectable or not RECONNECT:
            return exit_code
        try:
            logger.info("Waiting for the device to be available again")
            if _remotepairing_requested():
                # A --remotepairing device may never appear on usbmux (an Apple TV): wait for it over bonjour,
                # and leave the target as given (the device UDID names no RemotePairing record).
                from pymobiledevice3.remote import userspace_tunnel

                asyncio.run(
                    userspace_tunnel.wait_for_remotepairing_device(
                        _cli_udid(), cli_common.resolved_remotepairing_address()
                    )
                )
                logger.info("Device connected")
                continue
            tunnel = cli_common.resolved_tunnel()
            if tunnel is not None:
                # A --tunnel device is back once tunneld serves it again, which over Wi-Fi is the
                # only place it shows up.
                asyncio.run(cli_common.wait_for_tunneld_device(tunnel))
                logger.info("Device connected")
                continue
            # Wait for the device the command targeted, not just any device. The target is the
            # explicit --udid / env value, or whichever device the command's dependency resolved
            # to (auto-pick or interactive prompt). RECONNECT_ANY_ENV_VAR opts out: accept the
            # first available device even when its UDID differs from the original target.
            serial = _cli_udid() or resolved_udid()
            accept_any = bool(os.getenv(RECONNECT_ANY_ENV_VAR))
            if accept_any and serial is not None:
                logger.warning(
                    f"{RECONNECT_ANY_ENV_VAR} is set: accepting the first available device, "
                    f"even if its UDID differs from {serial}"
                )
            lockdown = asyncio.run(retry_create_using_usbmux(serial=None if accept_any else serial))
            if accept_any and lockdown.udid:
                if serial is not None and lockdown.udid != serial:
                    logger.warning(f"Reconnected to a different device: {lockdown.udid} (was {serial})")
                serial = lockdown.udid
                # Retarget the re-invocation at the device that actually connected.
                _retarget_reconnect_udid(serial)
            elif serial is not None and not os.getenv(UDID_ENV_VAR):
                # Stamp the target so the re-invocation resolves the same device instead of
                # prompting again (or silently auto-picking another attached device).
                os.environ[UDID_ENV_VAR] = serial
            logger.info("Device connected")
            asyncio.run(lockdown.close())
        except KeyboardInterrupt:
            print("Aborted.")
            return ExitCode.ABORTED


if __name__ == "__main__":
    sys.exit(main())
