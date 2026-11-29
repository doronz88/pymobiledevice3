import asyncio
import logging
import posixpath
import re
import time
from collections.abc import AsyncGenerator, Iterable
from json import JSONDecodeError
from pathlib import Path
from types import TracebackType
from typing import Annotated, Callable, ClassVar, Optional, Union

from apple_symbols import KernelSymbols
from pycrashreport.crash_report import (
    CrashReportBase,
    StackshotReportBase,
    get_crash_report_from_buf,
    render_processes,
)
from rich.console import Console

from pymobiledevice3.exceptions import (
    AfcDeleteError,
    AfcException,
    AfcFileNotFoundError,
    NotificationTimeoutError,
    ProtocolError,
    SysdiagnoseTimeoutError,
)
from pymobiledevice3.interactive_shell import Arg, local_path_completer, shell_command
from pymobiledevice3.lockdown import LockdownClient
from pymobiledevice3.lockdown_service_provider import LockdownServiceProvider
from pymobiledevice3.services.afc import AfcError, AfcService, AfcShell, RemotePath
from pymobiledevice3.services.lockdown_service import LockdownService
from pymobiledevice3.services.notification_proxy import NotificationProxyService
from pymobiledevice3.services.os_trace import OsTraceService
from pymobiledevice3.utils import get_asyncio_loop

SYSDIAGNOSE_PROCESS_NAMES = ("sysdiagnose", "sysdiagnosed")
SYSDIAGNOSE_DIR = "DiagnosticLogs/sysdiagnose"
SYSDIAGNOSE_IN_PROGRESS_MAX_TTL_SECS = 600

# on iOS17, we need to wait for a moment before trying to fetch the sysdiagnose archive
IOS17_SYSDIAGNOSE_DELAY = 3


def load_kernel_symbols(kernelcache: Optional[Path], kernel_signatures: Optional[Path]) -> Optional[KernelSymbols]:
    """
    Load what names the kernel frames of a panic or a stackshot report.

    :param kernelcache: Kernelcache of the firmware the device ran, as found in its IPSW.
    :param kernel_signatures: Directory of `ipsw` kernel symbolication signatures, for a kernelcache
        which holds no symbols. Requires the `ipsw` tool.
    :raises ValueError: for signatures given without a kernelcache, or symbols which cannot be read.
    """
    if kernel_signatures is not None and kernelcache is None:
        raise ValueError("--kernel-signatures requires --kernelcache")
    if kernelcache is None:
        return None
    try:
        return KernelSymbols.load(kernelcache, kernel_signatures)
    except OSError as e:
        raise ValueError(f"Reading the kernel symbols of {kernelcache} failed: {e}") from e


def print_crash_report(
    report: CrashReportBase,
    kernel_symbols: Optional[KernelSymbols] = None,
    processes: Iterable[str] = (),
    all_processes: bool = False,
    running: bool = False,
    symbol_server: Optional[str] = None,
) -> None:
    """
    Print a crash report the way the `pycrashreport` command does.

    Panic, stackshot and spindump reports hold processes, and a userland crash the threads of one.

    :param kernel_symbols: Names the kernel frames of a panic or a stackshot report.
    :param processes: Name or pid of the processes of the report to print the call stacks of.
    :param all_processes: Print the call stacks of every process of the report, or of every thread of a crash.
    :param running: Print the threads of a panic, a stackshot or a spindump report which were on a CPU.
    :param symbol_server: URL of a symbolicator server to name frames with, before the symbols of this
        host. Defaults to the one of `PYCRASHREPORT_SERVER`.
    :raises ValueError: for processes asked of a report which holds none, or not the ones asked for.
    :raises SymbolServerError: for a symbol server which cannot be reached.
    """
    if symbol_server is not None:
        report.symbol_server = symbol_server
    if kernel_symbols is not None and isinstance(report, StackshotReportBase):
        report.kernel_symbols = kernel_symbols
    selected = render_processes(report, processes, all_processes, running)
    # printed as a renderable, so colors follow the terminal: none when the output is piped
    console = Console(highlight=False)
    console.print(report, soft_wrap=True)
    if selected is not None:
        console.print(selected, soft_wrap=True)


class CrashReportsManager:
    """
    Manage crash reports stored on a device.

    Wraps the ``com.apple.crashreportcopymobile`` AFC service (for listing, reading, pulling and
    erasing reports) and the ``com.apple.crashreportmover`` service (for flushing pending reports).
    Must be used as an async context manager (``async with``); the synchronous context manager
    protocol is intentionally disabled.
    """

    COPY_MOBILE_NAME = "com.apple.crashreportcopymobile"
    RSD_COPY_MOBILE_NAME = "com.apple.crashreportcopymobile.shim.remote"

    CRASH_MOVER_NAME = "com.apple.crashreportmover"
    RSD_CRASH_MOVER_NAME = "com.apple.crashreportmover.shim.remote"

    APPSTORED_PATH = "/com.apple.appstored"
    IN_PROGRESS_SYSDIAGNOSE_EXTENSIONS: ClassVar = [".tmp", ".tar.gz"]

    def __init__(self, lockdown: LockdownServiceProvider) -> None:
        self.logger = logging.getLogger(__name__)
        self.lockdown = lockdown

        if isinstance(lockdown, LockdownClient):
            self.copy_mobile_service_name = self.COPY_MOBILE_NAME
            self.crash_mover_service_name = self.CRASH_MOVER_NAME
        else:
            self.copy_mobile_service_name = self.RSD_COPY_MOBILE_NAME
            self.crash_mover_service_name = self.RSD_CRASH_MOVER_NAME

        self.afc = AfcService(lockdown, service_name=self.copy_mobile_service_name)

    def __enter__(self):
        raise RuntimeError("Use async context manager: `async with ...`")

    async def __aenter__(self):
        return self

    def __exit__(
        self,
        exc_type: Optional[type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ):
        raise RuntimeError("Use async context manager: `async with ...`")

    async def __aexit__(
        self,
        exc_type: Optional[type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ):
        await self.aclose()

    async def aclose(self) -> None:
        """Close the underlying AFC connection."""
        await self.afc.aclose()

    async def clear(self, path: str = "/", match: Optional[str] = None) -> None:
        """
        Delete crash reports under a path.

        Without ``match``, lists the immediate children of ``path`` and removes each recursively.
        With ``match``, removes exactly the files `pull` would copy for the same regex (see
        `AfcService.rm`), without copying them; directories are kept.

        Some items cannot be deleted, and these are tolerated:
        - a ``com.apple.appstored`` entry, which the device may recreate right after it is deleted;
        - the files of a sysdiagnose that is still running or was interrupted, which the device does not
          let anyone delete (logged as a warning).
        An item the device removes while it is being cleared counts as deleted.

        :param path: Path under the crash reports directory to clear. Defaults to '/'.
        :param match: Optional regex over entry basenames, applied as `pull` applies it.
        :raises AfcDeleteError: If any other item could not be deleted; ``failures`` says why for each.
        """
        failures: dict[str, int] = {}
        if match is not None:
            failures.update(await self._rm(path, match=re.compile(match)))
        else:
            for filename in await self.ls(path, depth=1):
                failures.update(await self._rm(filename))

        # special case of file that sometimes created automatically right after delete,
        # and then we can't delete the folder because it's not empty
        failures.pop(self.APPSTORED_PATH, None)
        # a directory that keeps an undeletable entry cannot go either; report only the entries themselves
        failures = {
            failed: status
            for failed, status in failures.items()
            if not any(other.startswith(failed.rstrip("/") + "/") for other in failures)
        }
        sysdiagnose_dir = f"/{SYSDIAGNOSE_DIR}/"
        protected = sorted({
            failed[len(sysdiagnose_dir) :].split("/", 1)[0]
            for failed, status in failures.items()
            if failed.startswith(sysdiagnose_dir) and status == AfcError.PERM_DENIED
        })
        others = {
            failed: status
            for failed, status in failures.items()
            if not (failed.startswith(sysdiagnose_dir) and status == AfcError.PERM_DENIED)
        }
        if protected:
            self.logger.warning(
                f"The device does not allow deleting the files of a sysdiagnose that is still running or was "
                f"interrupted; kept under /{SYSDIAGNOSE_DIR}: {', '.join(protected)}"
            )
        if others:
            raise AfcDeleteError(
                f"Could not clear the crash reports under {path!r}: "
                + ", ".join(f"{failed} ({getattr(status, 'name', status)})" for failed, status in others.items()),
                others,
            )

    async def _rm(self, filename: str, match: Optional[re.Pattern[str]] = None) -> dict[str, int]:
        """What ``filename`` (or the files under it matching ``match``) kept that could not be deleted, and why."""
        try:
            await self.afc.rm(filename, match=match)
        except AfcDeleteError as e:
            return e.failures
        except AfcException as e:
            if e.status != AfcError.OBJECT_NOT_FOUND:
                raise
            # listed, then removed by the device before we got to it
        return {}

    async def ls(self, path: str = "/", depth: int = 1) -> list[str]:
        """
        List file and folder in the crash report's directory.
        :param path: Path to list, relative to the crash report's directory.
        :param depth: Listing depth, -1 to list infinite.
        :return: List of files listed.
        """
        result: list[str] = []
        async for item in self.afc.dirlist(path, depth):
            result.append(item)
        return result[1:]  # skip the root path '/'

    async def parse(self, path: str = "/") -> CrashReportBase:
        """
        Parse a crash report file and return the parsed crash report object.

        :param path: Path to a crash report file.
        :return: Parsed crash report object.
        """
        contents = await self.afc.get_file_contents(path)
        return get_crash_report_from_buf(contents.decode(), filename=path)

    async def parse_latest(
        self,
        path: str = "/",
        match: Optional[list[str]] = None,
        match_insensitive: Optional[list[str]] = None,
        count: int = 1,
    ) -> list[CrashReportBase]:
        """
        Parse latest top-level crash report(s) under a path, optionally filtered by basename regex patterns.

        Scans the top level of the given path, filters regular files by basename,
        and returns matches sorted by last modification time (newest first).

        :param path: Path whose top-level entries should be considered. Defaults to '/'
        :param match: Case-sensitive regex patterns over report basename.
        :param match_insensitive: Case-insensitive regex patterns over report basename.
        :param count: Maximum number of latest matching reports to parse.
        :return: Parsed crash report objects ordered from newest to oldest.
                 Result length is between 1 and count.
        :raises ValueError: If count < 1 or if no reports match the filters.

        All provided patterns must match.
        """

        def get_match_arguments_description():
            return ", ".join(
                f"{name}={value!r}"
                for name, value in (("match", match_patterns), ("match_insensitive", match_insensitive_patterns))
                if value
            )

        if count < 1:
            raise ValueError("count must be >= 1")

        match_patterns = match or []
        match_insensitive_patterns = match_insensitive or []

        patterns = [re.compile(pattern) for pattern in match_patterns]
        patterns.extend(re.compile(pattern, re.IGNORECASE) for pattern in match_insensitive_patterns)

        matching_entries_by_mtime = sorted(
            [
                (stat["st_mtime"].timestamp(), entry)
                async for entry in self.afc.dirlist(path, depth=1)
                if entry != path
                and (stat := await self.afc.stat(entry)).get("st_ifmt") == "S_IFREG"
                and (not patterns or all(pattern.search(posixpath.basename(entry)) for pattern in patterns))
            ],
            reverse=True,
        )

        if len(matching_entries_by_mtime) == 0:
            match_arguments_description = get_match_arguments_description()
            raise ValueError(
                f"No reports found ({match_arguments_description})"
                if match_arguments_description
                else "No reports found"
            )

        return [await self.parse(report_path) for _, report_path in matching_entries_by_mtime[:count]]

    async def pull(
        self, out: str, entry: str = "/", erase: bool = False, match: Optional[str] = None, progress_bar: bool = True
    ) -> None:
        """
        Pull crash reports from the device.
        :param out: Directory to pull crash reports to.
        :param entry: File or Folder to pull.
        :param erase: Whether to erase the original file from the CrashReports directory.
        :param match: Regex to match against file and directory names to pull.
        :param progress_bar: Whether to show a progress bar when pulling large files.
        """

        async def _callback(src: str, dst: str) -> None:
            self.logger.info(f"{src} --> {dst}")
            if erase:
                await self.afc.rm_single(src, force=True)

        match_pattern = None if match is None else re.compile(match)
        await self.afc.pull(
            entry, out, match_pattern, callback=_callback, progress_bar=progress_bar, ignore_errors=True
        )

    async def flush(self) -> None:
        """
        Flush pending crash products into the CrashReports directory.

        Connects to the ``com.apple.crashreportmover`` service, which moves any pending reports into
        the CrashReports directory and acknowledges with a ``ping`` once done.
        """
        ack = b"ping\x00"
        async with await self.lockdown.start_lockdown_service(self.crash_mover_service_name) as service:
            response = await service.recvall(len(ack))
        if response != ack:
            raise ProtocolError(f"The crash report mover sent an unexpected acknowledgement: {response!r}")

    async def watch(
        self, name: Optional[str] = None, raw: bool = False
    ) -> AsyncGenerator[Union[str, CrashReportBase], None]:
        """
        Continuously monitor the syslog and yield each newly created crash report.

        Watches the device syslog for ``osanalyticshelper`` "Saved type" messages, reads the
        referenced ``.ips`` or ``.panic`` file (retrying until it becomes readable) and yields it.

        :param name: If provided, only reports whose parsed process name equals this value are
            yielded; otherwise every new report is yielded.
        :param raw: When ``True``, yield the raw report text; when ``False``, yield the parsed
            crash report object.
        :returns: Async generator yielding either raw report strings or parsed crash report objects.
        """
        async for syslog_entry in OsTraceService(lockdown=self.lockdown).syslog():
            if (
                (posixpath.basename(syslog_entry.filename) != "osanalyticshelper")
                or (posixpath.basename(syslog_entry.image_name) != "OSAnalytics")
                or not syslog_entry.message.startswith("Saved type ")
            ):
                # skip non-ips creation syslog lines
                continue

            filename = posixpath.basename(syslog_entry.message.split()[-1])
            self.logger.debug(f"crash report: {filename}")

            if posixpath.splitext(filename)[-1] not in (".ips", ".panic"):
                continue

            while True:
                try:
                    contents = await self.afc.get_file_contents(filename)
                    crash_report_raw = contents.decode()
                    crash_report = get_crash_report_from_buf(crash_report_raw, filename=filename)
                    break
                except (AfcFileNotFoundError, JSONDecodeError):
                    # Sometimes we have to wait for the file to be readable
                    pass

            if name is None or crash_report.name == name:
                if raw:
                    yield crash_report_raw
                else:
                    yield crash_report

    async def get_new_sysdiagnose(
        self,
        out: str,
        erase: bool = True,
        *,
        timeout: Optional[float] = None,
        callback: Optional[Callable[[float], None]] = None,
    ) -> None:
        """
        Monitor the creation of a newly created sysdiagnose archive and pull it
        :param out: filename
        :param erase: remove after pulling
        :keyword timeout: Maximum time in seconds to wait for the completion of sysdiagnose archive
            If None (default), waits indefinitely
        :keyword callback: optional callback function (form: func(float)) that accepts the elapsed time so far
        """
        start_time = time.monotonic()
        end_time = None
        if timeout is not None:
            end_time = start_time + timeout
        sysdiagnose_filename = await self._get_new_sysdiagnose_filename(end_time)

        if callback is not None:
            callback(time.monotonic() - start_time)

        self.logger.info("sysdiagnose tarball creation has been started")
        await self._wait_for_sysdiagnose_to_finish(end_time)

        if callback is not None:
            callback(time.monotonic() - start_time)

        await self.pull(out, entry=sysdiagnose_filename, erase=erase)

        if callback is not None:
            callback(time.monotonic() - start_time)

    async def _wait_for_sysdiagnose_to_finish(self, end_time: Optional[float] = None) -> None:
        timeout = None if end_time is None else max(end_time - time.monotonic(), 0)
        async with NotificationProxyService(self.lockdown, timeout=timeout) as service:
            stop_notification = "com.apple.sysdiagnose.sysdiagnoseStopped"
            await service.notify_register_dispatch(stop_notification)
            try:
                async for event in service.receive_notification():
                    if event["Name"] != stop_notification:
                        continue
                    self.logger.debug(f"Received {event}")
                    await asyncio.sleep(IOS17_SYSDIAGNOSE_DELAY)
                    break
            except NotificationTimeoutError as e:
                raise SysdiagnoseTimeoutError("Timed out waiting for the sysdiagnose to complete.") from e

    async def _get_new_sysdiagnose_filename(self, end_time: Optional[float] = None) -> str:
        sysdiagnose_filename = None
        excluded_temp_files: list[str] = []

        while sysdiagnose_filename is None:
            try:
                for filename in await self.afc.listdir(SYSDIAGNOSE_DIR):
                    # search for an IN_PROGRESS archive
                    if filename not in excluded_temp_files and "IN_PROGRESS_" in filename:
                        for ext in self.IN_PROGRESS_SYSDIAGNOSE_EXTENSIONS:
                            if filename.endswith(ext):
                                delta = (
                                    await self.lockdown.get_date()
                                    - (await self.afc.stat(posixpath.join(SYSDIAGNOSE_DIR, filename)))["st_mtime"]
                                )
                                # Ignores IN_PROGRESS sysdiagnose files older than the defined time to live
                                if delta.total_seconds() < SYSDIAGNOSE_IN_PROGRESS_MAX_TTL_SECS:
                                    self.logger.debug(f"Detected in progress sysdiagnose {filename}")
                                    sysdiagnose_filename = filename.rsplit(ext)[0]
                                    sysdiagnose_filename = sysdiagnose_filename.replace("IN_PROGRESS_", "")
                                    sysdiagnose_filename = f"{sysdiagnose_filename}.tar.gz"
                                    return posixpath.join(SYSDIAGNOSE_DIR, sysdiagnose_filename)
                                else:
                                    self.logger.warning(f"Old sysdiagnose temp file ignored {filename}")
                                    excluded_temp_files.append(filename)
            except AfcException:
                pass

            if self._check_timeout(end_time):
                raise SysdiagnoseTimeoutError(
                    "Timed out waiting for the device to start writing the sysdiagnose archive."
                )
            await asyncio.sleep(0.1)

        # unreachable in practice (the loop only exits via return/raise); satisfies the declared return type
        return sysdiagnose_filename

    def _check_timeout(self, end_time: Optional[float] = None) -> bool:
        return end_time is not None and time.monotonic() > end_time


class CrashReportsShell(AfcShell):
    """AFC shell over the crash reports directory, with commands to parse and clear reports."""

    @classmethod
    def create(
        cls,
        service_provider: LockdownServiceProvider,
        service_name: Optional[str] = None,
        service: Optional[LockdownService] = None,
        auto_cd: Optional[str] = "/",
    ) -> None:
        """
        Create and launch a crash reports shell session, blocking until the user leaves it.

        The shell always browses the crash reports directory through its own
        :class:`CrashReportsManager`, so only ``service_provider`` is used.
        """
        get_asyncio_loop().run_until_complete(cls(CrashReportsManager(service_provider)).interact())

    def __init__(self, manager: CrashReportsManager, host_tools: Iterable[str] = ()):
        super().__init__(manager.afc, host_tools=host_tools)
        self._manager = manager

    @shell_command
    async def _do_parse(
        self,
        filename: RemotePath,
        *,
        kernelcache: Annotated[Optional[str], Arg(completer=local_path_completer)] = None,
        kernel_signatures: Annotated[Optional[str], Arg(completer=local_path_completer)] = None,
        process: Annotated[Optional[list[str]], Arg("-p")] = None,
        all: Annotated[bool, Arg()] = False,  # noqa: A002
        running: Annotated[bool, Arg("-r")] = False,
        symbol_server: Optional[str] = None,
    ) -> None:
        """
        Parse and print a crash report by filename.

        :param filename: Path to the crash report file
        :param kernelcache: Local kernelcache of the firmware the device ran, to name the kernel images of a panic or a stackshot
        :param kernel_signatures: Local directory of `ipsw` kernel signatures, to name the kernel functions of a panic or a stackshot
        :param process: Name or pid of a process of a panic, a stackshot or a spindump to print the stacks of (repeatable)
        :param all: Print the stacks of every process of a panic, a stackshot or a spindump, or of every thread of a crash
        :param running: Print the threads of a panic, a stackshot or a spindump which were on a CPU
        :param symbol_server: URL of a symbolicator server to name frames with, instead of the one of PYCRASHREPORT_SERVER
        """
        kernel_symbols = self._load_kernel_symbols(kernelcache, kernel_signatures)
        print_crash_report(
            await self._manager.parse(self.relative_path(filename)),
            kernel_symbols,
            process or [],
            all,
            running,
            symbol_server,
        )

    @shell_command
    async def _do_parse_latest(
        self,
        path: RemotePath = "/",
        *,
        match: Annotated[Optional[list[str]], Arg("-m")] = None,
        match_insensitive: Annotated[Optional[list[str]], Arg("-mi")] = None,
        count: Annotated[int, Arg("-n")] = 1,
        kernelcache: Annotated[Optional[str], Arg(completer=local_path_completer)] = None,
        kernel_signatures: Annotated[Optional[str], Arg(completer=local_path_completer)] = None,
        process: Annotated[Optional[list[str]], Arg("-p")] = None,
        all: Annotated[bool, Arg()] = False,  # noqa: A002
        running: Annotated[bool, Arg("-r")] = False,
        symbol_server: Optional[str] = None,
    ) -> None:
        """
        Parse latest top-level crash report(s) under a path, ordered by newest first

        :param path: Directory to look for reports in
        :param match: Only reports whose name contains this text (repeatable)
        :param match_insensitive: Same as --match, ignoring case (repeatable)
        :param count: How many reports to parse
        :param kernelcache: Local kernelcache of the firmware the device ran, to name the kernel images of a panic or a stackshot
        :param kernel_signatures: Local directory of `ipsw` kernel signatures, to name the kernel functions of a panic or a stackshot
        :param process: Name or pid of a process of a panic, a stackshot or a spindump to print the stacks of (repeatable)
        :param all: Print the stacks of every process of a panic, a stackshot or a spindump, or of every thread of a crash
        :param running: Print the threads of a panic, a stackshot or a spindump which were on a CPU
        :param symbol_server: URL of a symbolicator server to name frames with, instead of the one of PYCRASHREPORT_SERVER
        """
        kernel_symbols = self._load_kernel_symbols(kernelcache, kernel_signatures)
        latest_reports = await self._manager.parse_latest(
            path=self.relative_path(path),
            match=match or [],
            match_insensitive=match_insensitive or [],
            count=count,
        )
        for report in latest_reports:
            print_crash_report(report, kernel_symbols, process or [], all, running, symbol_server)

    @staticmethod
    def _load_kernel_symbols(kernelcache: Optional[str], kernel_signatures: Optional[str]) -> Optional[KernelSymbols]:
        return load_kernel_symbols(
            Path(kernelcache).expanduser() if kernelcache is not None else None,
            Path(kernel_signatures).expanduser() if kernel_signatures is not None else None,
        )

    @shell_command
    async def _do_clear(self, path: RemotePath = "/") -> None:
        """
        Clear crash reports from the device under a path.

        :param path: Directory to clear
        """
        await self._manager.clear(self.relative_path(path))
