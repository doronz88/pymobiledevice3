import asyncio
import contextlib
import dataclasses
import logging
import os
import posixpath
import shlex
import time
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from enum import Enum, IntEnum
from pathlib import Path
from typing import Annotated, Any, NamedTuple, Optional, cast

import typer
from pygments import formatters, highlight, lexers
from typer_injector import InjectingTyper

from pymobiledevice3.cli.cli_common import (
    OSUTILS,
    OutputFormat,
    OutputFormatOption,
    ServiceProviderDep,
    async_command,
    print_json,
    print_json_line,
    user_requested_colored_output,
)
from pymobiledevice3.cli.developer.dvt import core_profile_session, simulate_location, sysmon
from pymobiledevice3.exceptions import DvtDirListError, UnrecognizedSelectorError
from pymobiledevice3.services.dvt.instruments.activity_trace_tap import (
    ActivityTraceTap,
    decode_message_arguments,
    decode_message_format,
)
from pymobiledevice3.services.dvt.instruments.allocations import (
    MALLOC_EVENTS_MASK,
    REFERENCE_COUNT_EVENTS_MASK,
    VM_EVENTS_MASK,
    ZOMBIE_EVENTS_MASK,
    AllocationEventType,
    Allocations,
    AllocationStatistics,
)
from pymobiledevice3.services.dvt.instruments.application_listing import ApplicationListing
from pymobiledevice3.services.dvt.instruments.condition_inducer import ConditionInducer
from pymobiledevice3.services.dvt.instruments.device_info import DeviceInfo
from pymobiledevice3.services.dvt.instruments.dvt_provider import DvtProvider
from pymobiledevice3.services.dvt.instruments.dyld_metrics import DyldMetrics
from pymobiledevice3.services.dvt.instruments.energy_monitor import EnergyMonitor
from pymobiledevice3.services.dvt.instruments.graphics import Graphics
from pymobiledevice3.services.dvt.instruments.leaks import Leaks
from pymobiledevice3.services.dvt.instruments.network_monitor import (
    ConnectionDetectionEvent,
    NetworkMonitor,
    SocketAddress,
)
from pymobiledevice3.services.dvt.instruments.network_statistics import NetworkStatistics
from pymobiledevice3.services.dvt.instruments.notifications import Notifications
from pymobiledevice3.services.dvt.instruments.process_control import ProcessControl
from pymobiledevice3.services.dvt.instruments.screenshot import Screenshot
from pymobiledevice3.services.dvt.instruments.vm_tracking import VMSnapshot, VMTracking
from pymobiledevice3.services.dvt.testmanaged.xcuitest import (
    TestConfig,
    XCTestCaseResult,
    XCUITestListener,
    XCUITestService,
)
from pymobiledevice3.utils import run_in_loop, start_ipython_shell

logger = logging.getLogger(__name__)

SHELL_USAGE = """
# DVT shell (DtxServiceProvider-backed)
# Connection is available as:
# - dvt  : DvtProvider
# - dtx  : DTXConnection
#
# Open a service channel:
channel = await dtx.open_channel("com.apple.instruments.server.services.deviceinfo")
#
# Invoke a selector:
procs = await channel.invoke("runningProcesses")
#
# Open process control and kill a PID:
pc = await dtx.open_channel("com.apple.instruments.server.services.processcontrol")
await pc.invoke("killPid:", 1234, expects_reply=False)
"""


class MatchedProcessByPid(NamedTuple):
    name: str
    pid: int


cli = InjectingTyper(
    name="dvt",
    help=(
        "Drive the Instruments (DVT) services: process control, metrics, traces and more.\n\n"
        "On iOS < 17 these need the DeveloperDiskImage mounted (`pymobiledevice3 mounter auto-mount`); "
        "on iOS 17+ the required tunnel is set up automatically."
    ),
    no_args_is_help=True,
)

cli.add_typer(sysmon.cli)
cli.add_typer(core_profile_session.cli)
cli.add_typer(simulate_location.cli)

condition_cli = InjectingTyper(
    name="condition",
    help="Simulate device conditions (e.g. slow network, thermal state) via DVT.",
    no_args_is_help=True,
)
cli.add_typer(condition_cli)


@condition_cli.command("list")
@async_command
async def condition_list(service_provider: ServiceProviderDep) -> None:
    """List the available condition groups and their profile identifiers as JSON."""
    async with DvtProvider(service_provider) as dvt, ConditionInducer(dvt) as condition_inducer:
        print_json(await condition_inducer.list())


@condition_cli.command("clear")
@async_command
async def condition_clear(service_provider: ServiceProviderDep) -> None:
    """Disable the currently active induced condition, returning the device to normal."""
    async with DvtProvider(service_provider) as dvt, ConditionInducer(dvt) as condition_inducer:
        await condition_inducer.clear()


@condition_cli.command("set")
@async_command
async def condition_set(
    service_provider: ServiceProviderDep,
    profile_identifier: Annotated[
        str, typer.Argument(help="Profile identifier to activate (see `developer dvt condition list`).")
    ],
) -> None:
    """
    Activate a condition profile, then wait until interrupted (Ctrl+C).

    Replaces any previously active condition. Use `developer dvt condition clear` to disable it.
    """
    async with DvtProvider(service_provider) as dvt, ConditionInducer(dvt) as condition_inducer:
        await condition_inducer.set(profile_identifier)
        await OSUTILS.wait_return()


@cli.command("proclist")
@async_command
async def proclist(service_provider: ServiceProviderDep) -> None:
    """List running processes (with PIDs, bundle ids and start times) as JSON."""
    async with DvtProvider(service_provider) as dvt, DeviceInfo(dvt) as device_info:
        processes = await device_info.proclist()
        for process in processes:
            if "startDate" in process:
                process["startDate"] = str(process["startDate"])

        print_json(processes)


@cli.command("is-running-pid")
@async_command
async def is_running_pid(
    service_provider: ServiceProviderDep,
    pid: Annotated[int, typer.Argument(help="Process ID on the device (see `developer dvt proclist`).")],
) -> None:
    """Print whether a PID is currently running (true/false)."""
    async with DvtProvider(service_provider) as dvt, DeviceInfo(dvt) as device_info:
        print_json(await device_info.is_running_pid(pid))


@cli.command("memlimitoff")
@async_command
async def memlimitoff(
    service_provider: ServiceProviderDep,
    pid: Annotated[int, typer.Argument(help="Process ID on the device (see `developer dvt proclist`).")],
) -> None:
    """Lift the memory (jetsam) limit of a running process; fails if the device declines."""
    async with DvtProvider(service_provider) as dvt, ProcessControl(dvt) as process_control:
        await process_control.disable_memory_limit_for_pid(pid)


@cli.command("applist")
@async_command
async def applist(service_provider: ServiceProviderDep) -> None:
    """List installed applications as JSON."""
    async with DvtProvider(service_provider) as dvt, ApplicationListing(dvt) as application_listing:
        apps = await application_listing.applist()
        print_json(apps)


class Signals(IntEnum):
    """Platform-independent version of `signal.Signals`, allowing names to be used on Windows."""

    HUP = 1
    INT = 2
    QUIT = 3
    ILL = 4
    TRAP = 5
    ABRT = 6
    EMT = 7
    FPE = 8
    KILL = 9
    BUS = 10
    SEGV = 11
    SYS = 12
    PIPE = 13
    ALRM = 14
    TERM = 15
    URG = 16
    STOP = 17
    TSTP = 18
    CONT = 19
    CHLD = 20
    TTIN = 21
    TTOU = 22
    IO = 23
    XCPU = 24
    XFSZ = 25
    VTALRM = 26
    PROF = 27
    WINCH = 28
    INFO = 29
    USR1 = 30
    USR2 = 31


@cli.command("signal")
@async_command
async def send_signal(
    ctx: typer.Context,
    service_provider: ServiceProviderDep,
    pid: Annotated[int, typer.Argument(help="Process ID on the device (see `developer dvt proclist`).")],
    sig: Annotated[
        Optional[int],
        typer.Argument(help="Signal number to send (e.g. 15 for SIGTERM). Mutually exclusive with --signal-name."),
    ] = None,
    signal_name: Annotated[
        Optional[str],
        typer.Option("--signal-name", "-s", help="Signal name to send instead of SIG (e.g. TERM or SIGTERM)."),
    ] = None,
) -> None:
    """Send a signal to a process (give either a numeric SIG or --signal-name)."""
    if sig is not None and signal_name is not None:
        ctx.fail("Cannot give SIG and SIGNAL-NAME together")

    if signal_name is not None:
        normalized_signal_name = signal_name.upper().removeprefix("SIG")
        try:
            sig = Signals[normalized_signal_name]
        except KeyError:
            raise typer.BadParameter(f"{signal_name!r} is not a valid signal") from None
    elif sig is not None:
        try:
            sig = Signals(sig)
        except ValueError:
            raise typer.BadParameter(f"{sig} is not a valid signal") from None
    else:
        ctx.fail("Missing argument|option 'SIG|SIGNAL-NAME'.")

    async with DvtProvider(service_provider) as dvt, ProcessControl(dvt) as process_control:
        await process_control.signal(pid, sig.value)


@cli.command("kill")
@async_command
async def kill(
    service_provider: ServiceProviderDep,
    pid: Annotated[int, typer.Argument(help="Process ID on the device (see `developer dvt proclist`).")],
) -> None:
    """Kill a process by PID (sends SIGKILL)."""
    async with DvtProvider(service_provider) as dvt, ProcessControl(dvt) as process_control:
        await process_control.kill(pid)


@cli.command()
@async_command
async def process_id_for_bundle_id(
    service_provider: ServiceProviderDep,
    app_bundle_identifier: Annotated[
        str, typer.Argument(help="Bundle identifier of the app (e.g. com.apple.Preferences).")
    ],
) -> None:
    """Print the PID of a running app by bundle identifier (prints 0 if it is not running)."""
    async with DvtProvider(service_provider) as dvt, ProcessControl(dvt) as process_control:
        print(await process_control.process_identifier_for_bundle_identifier(app_bundle_identifier))


async def get_matching_processes(
    device_info: DeviceInfo,
    name: Optional[str] = None,
    bundle_identifier: Optional[str] = None,
) -> list[MatchedProcessByPid]:
    result: list[MatchedProcessByPid] = []
    for process in await device_info.proclist():
        current_name = process["name"]
        current_bundle_identifier = process.get("bundleIdentifier", "")
        pid = process["pid"]
        if (bundle_identifier is not None and bundle_identifier in current_bundle_identifier) or (
            name is not None and name in current_name
        ):
            result.append(MatchedProcessByPid(name=current_name, pid=pid))
    return result


@cli.command("pkill")
@async_command
async def pkill(
    service_provider: ServiceProviderDep,
    expressions: Annotated[
        list[str],
        typer.Argument(help="One or more process-name (or bundle id) expressions to match."),
    ],
    bundle: Annotated[
        bool,
        typer.Option(help="Treat given expressions as bundle-identifiers instead of process names"),
    ] = False,
) -> None:
    """Kill (SIGKILL) every process whose name (or bundle id, with --bundle) contains an expression."""
    async with (
        DvtProvider(service_provider) as dvt_provider,
        DeviceInfo(dvt_provider) as device_info,
        ProcessControl(dvt_provider) as process_control,
    ):
        for expression in expressions:
            matching_name = expression if not bundle else None
            matching_bundle_identifier = expression if bundle else None
            matching_processes = await get_matching_processes(
                device_info, name=matching_name, bundle_identifier=matching_bundle_identifier
            )

            for process in matching_processes:
                logger.info(f"Killing {process.name}({process.pid})")
                await process_control.kill(process.pid)


@cli.command("launch")
@async_command
async def launch(
    service_provider: ServiceProviderDep,
    arguments: Annotated[
        str,
        typer.Argument(
            help="Bundle identifier followed by optional launch arguments, as one quoted string "
            "(e.g. 'com.apple.mobilesafari -arg value')."
        ),
    ],
    kill_existing: Annotated[
        bool,
        typer.Option(help="Kill an already-running instance of the app before launching."),
    ] = True,
    suspended: Annotated[
        bool,
        typer.Option(help="Start the process suspended, waiting for a debugger to attach."),
    ] = False,
    env: Annotated[
        Optional[list[str]],
        typer.Option(
            help="Environment variable to pass to process given as key=value (can be specified multiple times)"
        ),
    ] = None,
    stream: Annotated[
        bool, typer.Option(help="Keep running and print the app's stdout/stderr until interrupted (Ctrl+C).")
    ] = False,
) -> None:
    """Launch an installed app by bundle identifier and print its PID."""
    async with DvtProvider(service_provider) as dvt, ProcessControl(dvt) as process_control:
        parsed_arguments = shlex.split(arguments)
        pid = await process_control.launch(
            bundle_id=parsed_arguments[0],
            arguments=parsed_arguments[1:],
            kill_existing=kill_existing,
            start_suspended=suspended,
            environment=dict(var.split("=", 1) for var in env or ()),
        )
        print(f"Process launched with pid {pid}")
        if stream:
            async for output_received in process_control:
                logging.getLogger(f"PID:{output_received.pid}").info(output_received.message.strip())


@cli.command("shell")
def dvt_shell(service_provider: ServiceProviderDep) -> None:
    """Open an IPython shell connected to the DVT service (for pymobiledevice3 R&D)."""
    dvt = DvtProvider(service_provider)
    run_in_loop(dvt.connect())
    try:
        start_ipython_shell(
            header=highlight(
                SHELL_USAGE,
                cast(Any, lexers).PythonLexer(),
                formatters.Terminal256Formatter(style="native"),
            ),
            user_ns={"dvt": dvt, "dtx": dvt.dtx},
        )
    finally:
        run_in_loop(dvt.close())


async def show_dirlist(device_info: DeviceInfo, dirname: str, recursive: bool = False) -> bool:
    """Returns False when ``dirname`` itself could not be listed; entries below it are only logged."""
    try:
        filenames = await device_info.ls(dirname)
    except DvtDirListError:
        logging.error(f"Failed to list directory: {dirname}")
        return False

    for filename in filenames:
        child = posixpath.join(dirname, filename)
        print(child)
        if recursive:
            await show_dirlist(device_info, child, recursive=recursive)
    return True


@cli.command("ls")
@async_command
async def ls(
    service_provider: ServiceProviderDep,
    path: Annotated[str, typer.Argument(help="Absolute path of the device directory to list.")],
    recursive: Annotated[
        bool,
        typer.Option("--recursive", "-r", help="Also list every subdirectory."),
    ] = False,
) -> None:
    """List a directory on the device's filesystem by absolute path."""
    async with DvtProvider(service_provider) as dvt, DeviceInfo(dvt) as device_info:
        if not await show_dirlist(device_info, path, recursive=recursive):
            raise typer.Exit(1)


@cli.command("device-information")
@async_command
async def device_information(service_provider: ServiceProviderDep) -> None:
    """Print hardware, network, kernel and system information as JSON."""
    async with DvtProvider(service_provider) as dvt, DeviceInfo(dvt) as device_info:
        info: dict[str, Any] = {
            "hardware": await device_info.hardware_information(),
            "network": await device_info.network_information(),
            "kernel-name": await device_info.mach_kernel_name(),
            "kpep-database": await device_info.kpep_database(),
        }
        with contextlib.suppress(UnrecognizedSelectorError):
            info["system"] = await device_info.system_information()
        print_json(info)


def _address_json(address: SocketAddress) -> Optional[str]:
    return None if address.address is None else str(address.address)


@cli.command("netstat")
@async_command
async def netstat(service_provider: ServiceProviderDep, output_format: OutputFormatOption = OutputFormat.TEXT) -> None:
    """Stream new network connections as they are detected, until interrupted (Ctrl+C).

    In JSON output, "pid" is -2 unless the connection belongs to a debuggable app; use `pcap` for other processes.
    """
    async with DvtProvider(service_provider) as dvt, NetworkMonitor(dvt) as monitor:
        async for event in monitor:
            if isinstance(event, ConnectionDetectionEvent):
                if output_format is OutputFormat.JSON:
                    print_json_line({
                        "event": "connection_detected",
                        "local": {"address": _address_json(event.local_address), "port": event.local_address.port},
                        "remote": {
                            "address": _address_json(event.remote_address),
                            "port": event.remote_address.port,
                        },
                        "pid": event.pid,
                        "interface_index": event.interface_index,
                    })
                else:
                    print(
                        f"Connection detected: {event.local_address.address}:{event.local_address.port} -> "
                        f"{event.remote_address.address}:{event.remote_address.port}",
                        flush=True,
                    )


@cli.command("screenshot")
@async_command
async def dvt_screenshot(
    service_provider: ServiceProviderDep,
    out: Annotated[Path, typer.Argument(help="Local file to write the PNG screenshot to.")],
) -> None:
    """Take a screenshot of the device's main screen and save it as PNG.

    On a foldable the main screen is the cover panel, which captures black while the device is
    unfolded: use `developer core-device screen-capture screenshot` there.
    """
    async with DvtProvider(service_provider) as dvt, Screenshot(dvt) as screenshot:
        out.write_bytes(await screenshot.get_screenshot())


@cli.command("vm-regions")
@async_command
async def dvt_vm_regions(
    service_provider: ServiceProviderDep,
    pid: Annotated[int, typer.Argument(help="Process ID on the device (see `developer dvt proclist`).")],
) -> None:
    """List the virtual memory regions of a debuggable (development-signed) app's process."""
    async with DvtProvider(service_provider) as dvt, VMTracking(dvt) as vm_tracking:
        snapshot = await vm_tracking.snapshot(pid)
    print_json([dataclasses.asdict(region) for region in snapshot.regions])


@cli.command("memgraph")
@async_command
async def dvt_memgraph(
    service_provider: ServiceProviderDep,
    pid: Annotated[int, typer.Argument(help="Process ID on the device (see `developer dvt proclist`).")],
    out: Annotated[Path, typer.Argument(help="Local .memgraph file to write.")],
    leaked_only: Annotated[
        bool, typer.Option("--leaked-only", help="Keep only the leaked allocations in the graph.")
    ] = False,
) -> None:
    """
    Save the memory graph of a running debuggable (development-signed) app's process.

    Prints the leak count and addresses as JSON. The .memgraph file can be inspected on macOS
    with leaks(1), heap(1) or vmmap(1). With --leaked-only, no file is written when nothing leaked.
    """
    async with DvtProvider(service_provider) as dvt, Leaks(dvt) as leaks:
        graph = await leaks.memory_graph(pid, leaked_only=leaked_only)
    if graph.data is None:
        logger.warning(f"No leaks were found, so there is no graph to write to {out}")
    else:
        out.write_bytes(graph.data)
    print_json({"leaked_count": graph.leaked_count, "leaked_addresses": graph.leaked_addresses})


@cli.command("dyld-metrics")
@async_command
async def dvt_dyld_metrics(
    service_provider: ServiceProviderDep,
    pid: Annotated[int, typer.Argument(help="Process ID on the device (see `developer dvt proclist`).")],
    at_main: Annotated[
        bool, typer.Option("--at-main", help="Wait for the process to reach main before capturing.")
    ] = False,
) -> None:
    """Print the dynamic loader's launch metrics of a debuggable (development-signed) app's process."""
    async with DvtProvider(service_provider) as dvt, DyldMetrics(dvt) as dyld_metrics:
        print_json(await dyld_metrics.capture(pid, at_main=at_main))


class AllocationKind(str, Enum):
    HEAP = "heap"
    REFERENCE_COUNTS = "reference-counts"
    VM = "vm"
    ZOMBIES = "zombies"


ALLOCATION_KIND_MASKS = {
    AllocationKind.HEAP: MALLOC_EVENTS_MASK,
    AllocationKind.REFERENCE_COUNTS: REFERENCE_COUNT_EVENTS_MASK,
    AllocationKind.VM: VM_EVENTS_MASK,
    AllocationKind.ZOMBIES: ZOMBIE_EVENTS_MASK,
}
#: How often, in seconds, the loaded images are looked up again for an address that matches none.
ALLOCATION_IMAGES_REFRESH_INTERVAL = 2


class AllocationBacktraceFormatter:
    """Format the frames of a recorded process as ``image+offset``."""

    def __init__(self, vm_tracking: VMTracking, pid: int) -> None:
        self._vm_tracking = vm_tracking
        self._pid = pid
        self._snapshot: Optional[VMSnapshot] = None
        self._refreshed_at = float("-inf")

    async def format(self, backtrace: tuple[int, ...]) -> list[str]:
        if any(self._locate(address) is None for address in backtrace):
            await self._refresh()
        return [self._locate(address) or hex(address) for address in backtrace]

    def _locate(self, address: int) -> Optional[str]:
        image = self._snapshot.image_for_address(address) if self._snapshot is not None else None
        return None if image is None else f"{posixpath.basename(image[0])}+{image[1]:#x}"

    async def _refresh(self) -> None:
        # Images are loaded while the process runs, but not every address belongs to one.
        if time.monotonic() - self._refreshed_at < ALLOCATION_IMAGES_REFRESH_INTERVAL:
            return
        self._snapshot = await self._vm_tracking.snapshot(self._pid)
        self._refreshed_at = time.monotonic()


@cli.command("allocations")
@async_command
async def dvt_allocations(
    service_provider: ServiceProviderDep,
    bundle_id: Annotated[str, typer.Argument(help="Bundle identifier of the development-signed app to launch.")],
    duration: Annotated[
        Optional[float], typer.Option(help="Seconds to record for. Records until interrupted by default.")
    ] = None,
    kinds: Annotated[
        Optional[list[AllocationKind]],
        typer.Option("--kind", help="Kind of events to record; can be repeated. Heap events by default."),
    ] = None,
    events: Annotated[
        bool,
        typer.Option(
            "--events",
            help="Print every event with its backtrace as a JSON line, instead of the summary. "
            "Frames are printed as image+offset.",
        ),
    ] = False,
) -> None:
    """
    Launch a debuggable (development-signed) app and record its memory allocations.

    Kills an already-running instance of the app first. Records until --duration elapses or you press Ctrl+C, then prints a summary of the allocations by category.
    """
    events_mask = 0
    for kind in kinds or [AllocationKind.HEAP]:
        events_mask |= ALLOCATION_KIND_MASKS[kind]
    statistics = AllocationStatistics()

    async def record(allocations: Allocations, formatter: AllocationBacktraceFormatter) -> None:
        async for event in allocations:
            if not events:
                statistics.add(event)
                continue
            try:
                event_type = AllocationEventType(event.type).name
            except ValueError:
                event_type = str(event.type)
            print_json_line({
                **dataclasses.asdict(event),
                "type": event_type,
                "backtrace": await formatter.format(event.backtrace),
            })

    async with (
        DvtProvider(service_provider) as dvt,
        ProcessControl(dvt) as process_control,
        Allocations(dvt) as allocations,
        VMTracking(dvt) as vm_tracking,
    ):
        environment = await allocations.launch_environment(events_mask=events_mask)
        pid = await process_control.launch(bundle_id, environment=environment, kill_existing=True)
        await allocations.attach(pid, events_mask)
        try:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(record(allocations, AllocationBacktraceFormatter(vm_tracking, pid)), duration)
        finally:
            if not events:
                print_json([dataclasses.asdict(category) for category in statistics.categories()])


@cli.command("xcuitest")
@async_command
async def xcuitest(
    service_provider: ServiceProviderDep,
    bundle_id: Annotated[
        str,
        typer.Argument(
            help="Bundle identifier of the XCTest runner (e.g. com.apple.test.WebDriverAgentRunner.xctrunner)"
        ),
    ],
    target_bundle_id: Annotated[
        Optional[str],
        typer.Option(
            help="Bundle identifier of the target app (if different from runner, e.g. for testing app extensions)"
        ),
    ] = None,
    output_log: Annotated[
        Optional[Path],
        typer.Option(help="File to write the test log to (default: the regular logger output)."),
    ] = None,
    timeout: Annotated[
        Optional[float],
        typer.Option(help="Maximum execution time, in seconds (default: no limit)."),
    ] = None,
    env: Annotated[
        Optional[list[str]],
        typer.Option(
            help="Environment variable to pass to process given as key=value (can be specified multiple times)"
        ),
    ] = None,
) -> None:
    """
    Launch an installed XCTest runner app and run its UI tests (e.g. WebDriverAgent).

    \b
    Usage example:
    \b    pymobiledevice3 developer dvt xcuitest com.facebook.WebDriverAgentRunner.xctrunner
    """
    env_dict = dict(var.split("=", 1) for var in env or ())
    listener: Optional[XCUITestListener] = None

    if output_log is not None:
        output_stream = output_log.open("w")

        def _write(line: str) -> None:
            output_stream.write(line if line.endswith("\n") else line + "\n")
            output_stream.flush()

        class _LogFileListener(XCUITestListener):
            async def log_message(self, message: str) -> None:
                _write(message)

            async def log_debug_message(self, message: str) -> None:
                _write(message)

            async def did_begin_executing_test_plan(self) -> None:
                _write("[plan] begin")

            async def did_finish_executing_test_plan(self) -> None:
                _write("[plan] finish")

            async def test_suite_did_start(self, suite: str, started_at: str) -> None:
                _write(f"[suite] start  {suite}  at={started_at}")

            async def test_suite_did_finish(
                self,
                suite: str,
                finished_at: str,
                run_count: int,
                failures: int,
                unexpected: int,
                test_duration: float,
                total_duration: float,
                skipped: int,
                expected_failures: int,
                uncaught_exceptions: int,
            ) -> None:
                _write(
                    f"[suite] finish {suite}  at={finished_at}"
                    f"  run={run_count} fail={failures} une={unexpected} dur={test_duration:.3f}s total={total_duration:.3f}s skip={skipped} exp_fail={expected_failures} unc={uncaught_exceptions}"
                )

            async def test_case_did_start(self, test_class: str, method: str) -> None:
                _write(f"[case]  start  {test_class}/{method}")

            async def test_case_did_finish(self, result: XCTestCaseResult) -> None:
                _write(
                    f"[case]  finish {result.test_class}/{result.method}"
                    f"  status={result.status} dur={result.duration:.3f}s"
                )

            async def test_case_did_fail(
                self, test_class: str, method: str, message: str, file: str, line: int
            ) -> None:
                _write(f"[case]  FAIL   {test_class}/{method}  {message}  ({file}:{line})")

        listener = _LogFileListener()

    cfg = await TestConfig.create_for(service_provider, bundle_id, target_bundle_id)
    cfg.runner_app_env = env_dict or None
    svc = XCUITestService(service_provider)
    await svc.run(
        cfg,
        timeout=timeout,
        listener=listener,
    )


@cli.command("trace-codes")
@async_command
async def dvt_trace_codes(service_provider: ServiceProviderDep) -> None:
    """Print the device's KDebug trace code to name table as JSON."""
    async with DvtProvider(service_provider) as dvt, DeviceInfo(dvt) as device_info:
        print_json({hex(k): v for k, v in (await device_info.trace_codes()).items()})


@cli.command("name-for-uid")
@async_command
async def dvt_name_for_uid(
    service_provider: ServiceProviderDep, uid: Annotated[int, typer.Argument(help="Numeric user ID.")]
) -> None:
    """Print the user name of a numeric user ID on the device."""
    async with DvtProvider(service_provider) as dvt, DeviceInfo(dvt) as device_info:
        print(await device_info.name_for_uid(uid))


@cli.command("name-for-gid")
@async_command
async def dvt_name_for_gid(
    service_provider: ServiceProviderDep, gid: Annotated[int, typer.Argument(help="Numeric group ID.")]
) -> None:
    """Print the group name of a numeric group ID on the device."""
    async with DvtProvider(service_provider) as dvt, DeviceInfo(dvt) as device_info:
        print(await device_info.name_for_gid(gid))


@cli.command("oslog")
@async_command
async def dvt_oslog(
    service_provider: ServiceProviderDep,
    pid: Annotated[Optional[int], typer.Option(help="Only show messages from this process ID.")] = None,
    output_format: OutputFormatOption = OutputFormat.TEXT,
) -> None:
    """
    Stream the device's unified log (os_log) until interrupted (Ctrl+C).

    Includes more detail (subsystem, category, sender image) than `syslog live`, but is less stable.
    """
    async with DvtProvider(service_provider) as dvt, ActivityTraceTap(dvt) as tap:
        async for message in cast(AsyncIterator[Any], tap):
            message_pid = message.process
            # without message_type maybe signpost have event_type
            message_type = (
                message.message_type
                if hasattr(message, "message_type")
                else message.event_type
                if hasattr(message, "event_type")
                else "unknown"
            )
            sender_image_path = message.sender_image_path
            image_name = os.path.basename(sender_image_path)
            subsystem = message.subsystem
            category = message.category
            timestamp = message.device_time or datetime.now()

            if pid is not None and message_pid != pid:
                continue

            formatted_message = (
                decode_message_format(message.message, getattr(message, "format_string", None))
                if message.message
                else message.name
            )

            if output_format is OutputFormat.JSON:
                print_json_line({
                    "timestamp": timestamp,
                    "pid": message_pid,
                    "message_type": message_type,
                    "subsystem": subsystem,
                    "category": category,
                    "image_name": image_name,
                    "message": formatted_message,
                    "format_string": getattr(message, "format_string", None),
                    "arguments": decode_message_arguments(message.message),
                })
                continue

            if user_requested_colored_output():
                timestamp = typer.style(str(timestamp), bold=True)
                message_pid = typer.style(str(message_pid), "magenta")
                subsystem = typer.style(subsystem, "green")
                category = typer.style(category, "green")
                image_name = typer.style(image_name, "yellow")
                message_type = typer.style(message_type, "cyan")

            print(
                f"[{timestamp}][{subsystem}][{category}][{message_pid}][{image_name}] "
                f"<{message_type}>: {formatted_message}"
            )


@cli.command("energy")
@async_command
async def dvt_energy(
    service_provider: ServiceProviderDep,
    pid_list: Annotated[list[str], typer.Argument(help="One or more process IDs to monitor.")],
) -> None:
    """Stream energy-usage telemetry for the given PIDs as JSON lines, until interrupted (Ctrl+C)."""

    if len(pid_list) == 0:
        logger.error("pid_list must not be empty")
        return

    pid_int_list = [int(pid) for pid in pid_list]

    async with (
        DvtProvider(service_provider) as dvt,
        EnergyMonitor(dvt, pid_int_list) as energy_monitor,
    ):
        async for telemetry in energy_monitor:
            print_json_line(telemetry)


@cli.command("network-statistics")
@async_command
async def dvt_network_statistics(
    service_provider: ServiceProviderDep,
    pid_list: Annotated[list[int], typer.Argument(help="One or more process IDs to monitor.")],
    interval: Annotated[
        int, typer.Option("--interval", "-i", help="Interval in milliseconds between samples")
    ] = NetworkStatistics.DEFAULT_INTERVAL_MS,
) -> None:
    """Stream network traffic for the given PIDs as JSON lines (one per PID per sample), until Ctrl+C."""
    async with (
        DvtProvider(service_provider) as dvt,
        NetworkStatistics(dvt, pid_list, interval_ms=interval) as network_statistics,
    ):
        async for sample in network_statistics:
            for record in sample.values():
                print_json_line(record)


@cli.command("notifications")
@async_command
async def dvt_notifications(service_provider: ServiceProviderDep) -> None:
    """Stream memory and app-state notifications as JSON lines, until interrupted (Ctrl+C)."""
    async with DvtProvider(service_provider) as dvt, Notifications(dvt) as notifications:
        async for notification in notifications:
            print_json_line(notification)


@cli.command("graphics")
@async_command
async def dvt_graphics(service_provider: ServiceProviderDep) -> None:
    """Stream GPU graphics performance samples as JSON lines, until interrupted (Ctrl+C)."""
    async with DvtProvider(service_provider) as dvt, Graphics(dvt) as graphics:
        async for stats in graphics:
            print_json_line(stats)


@cli.command("fps")
@async_command
async def dvt_fps(service_provider: ServiceProviderDep) -> None:
    """Stream the display frame rate (Core Animation FPS), one JSON line per second, until Ctrl+C."""
    async with DvtProvider(service_provider) as dvt, Graphics(dvt) as graphics:
        async for fps in graphics.fps():
            print_json_line({"fps": fps, "timestamp": datetime.now(timezone.utc).isoformat()})


@cli.command("har")
@async_command
async def dvt_har(service_provider: ServiceProviderDep) -> None:
    """
    Enable HTTP archive (HAR) logging on the device until interrupted (Ctrl+C).

    \b
    For more information, please read:
    \b    https://github.com/doronz88/harlogger?tab=readme-ov-file#enable-http-instrumentation-method
    """
    async with DvtProvider(service_provider) as dvt:
        print("> Press Ctrl-C to abort")
        async with ActivityTraceTap(dvt, enable_http_archive_logging=True) as tap:
            while True:
                await tap.channel.receive_message()
