import asyncio
import dataclasses
import fnmatch
import json
import logging
import os
import posixpath
import re
import time
from collections.abc import AsyncGenerator
from contextlib import nullcontext
from enum import Enum
from pathlib import Path
from typing import Annotated, Optional, TextIO
from uuid import UUID

import typer
from apple_symbols import UserlandSymbolSource
from ipsw_parser.sandbox import Violation, find_release_of_kernel, parse_violation
from packaging.version import Version
from pycrashreport.crash_report import SERVER_ENVVAR
from symbolicator_server.exceptions import SymbolicatorException
from typer_injector import InjectingTyper
from typing_extensions import assert_never

from pymobiledevice3.cli.cli_common import (
    ServiceProviderDep,
    async_command,
    number_range,
    user_requested_colored_output,
)
from pymobiledevice3.cli.developer.dvt.core_profile_session import load_live_symbols
from pymobiledevice3.exceptions import RSDRequiredError
from pymobiledevice3.lockdown import LockdownClient
from pymobiledevice3.lockdown_service_provider import LockdownServiceProvider
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.services.dvt.instruments.core_profile_session_tap import CoreProfileSessionTap
from pymobiledevice3.services.dvt.instruments.dvt_provider import DvtProvider
from pymobiledevice3.services.os_trace import (
    OS_TRACE_RELAY_MESSAGE_FILTER_ACTIVITY,
    OS_TRACE_RELAY_MESSAGE_FILTER_LOG,
    OS_TRACE_RELAY_STREAM_FLAGS_DEFAULT,
    OsActivityStreamFlag,
    OsTraceService,
    SyslogEntry,
    SyslogLabel,
    SyslogLogLevel,
)
from pymobiledevice3.services.syslog import SyslogService

logger = logging.getLogger(__name__)

cli = InjectingTyper(
    name="syslog",
    help="Stream the device's live system log, or collect it into a .logarchive.",
    no_args_is_help=True,
)


class SyslogFormat(str, Enum):
    TEXT = "text"
    JSON = "json"


Symbol = tuple[str, int]  # a function and an offset in it

# What timeout(1) exits with, so that running out of time is told apart from an error
TIMEOUT_EXIT_CODE = 124


def logging_function(symbols: UserlandSymbolSource, syslog_entry: SyslogEntry) -> Optional[Symbol]:
    """Name the function an entry was logged from."""
    image = symbols.image_by_uuid(str(syslog_entry.image_uuid))
    if image is None or not syslog_entry.image_offset:
        return None
    # The offset is where the call which logged returns to. Like a frame of a call stack, it is looked up one
    # byte back, in the call itself: the next instruction may be of another function.
    symbol = symbols.symbolicate(image, image.vmaddr + syslog_entry.image_offset - 1)
    return None if symbol is None else (symbol[0], symbol[1] + 1)


def _level_name(syslog_entry: SyslogEntry) -> str:
    """The level of a message; of an activity entry, which has none, what it is."""
    return syslog_entry.type.name if syslog_entry.is_activity else syslog_entry.level.name


def format_json_line(syslog_entry: SyslogEntry, symbol: Optional[Symbol] = None) -> str:
    label: Optional[dict[str, str]] = None
    if syslog_entry.label is not None:
        label = {"subsystem": syslog_entry.label.subsystem, "category": syslog_entry.label.category}
    return json.dumps(
        {
            "pid": syslog_entry.pid,
            "procid": syslog_entry.procid,
            "thread_id": syslog_entry.thread_id,
            "timestamp": syslog_entry.timestamp.isoformat(),
            "level": _level_name(syslog_entry),
            "image_name": syslog_entry.image_name,
            "image_offset": syslog_entry.image_offset,
            "image_uuid": str(syslog_entry.image_uuid) if syslog_entry.image_uuid else None,
            "process_image_uuid": str(syslog_entry.process_image_uuid) if syslog_entry.process_image_uuid else None,
            "filename": syslog_entry.filename,
            "mach_timestamp": syslog_entry.mach_timestamp,
            "message": syslog_entry.message,
            "label": label,
            "type": syslog_entry.type.name,
            "activity_id": syslog_entry.activity_id,
            "parent_activity_id": syslog_entry.parent_activity_id,
            **({} if symbol is None else {"symbol": symbol[0], "symbol_offset": symbol[1]}),
        },
        ensure_ascii=False,
    )


@cli.command("live-old")
@async_command
async def syslog_live_old(service_provider: ServiceProviderDep) -> None:
    """Stream raw syslog lines from the legacy syslog_relay service; runs until Ctrl+C."""
    async with SyslogService(service_provider=service_provider) as service:
        async for line in service.watch():
            print(line)


def _format_line_fields(
    syslog_entry: SyslogEntry,
    *,
    include_label: bool,
    image_offset: bool,
    symbol: Optional[Symbol] = None,
    activities: bool = False,
) -> list[tuple[str, Optional[str]]]:
    """Split the rendered line into ``(text, color)`` fields; the separators between them have no color."""
    log_level_colors = {
        SyslogLogLevel.NOTICE.name: "white",
        SyslogLogLevel.INFO.name: "white",
        SyslogLogLevel.DEBUG.name: "green",
        SyslogLogLevel.ERROR.name: "red",
        SyslogLogLevel.FAULT.name: "red",
        SyslogLogLevel.USER_ACTION.name: "white",
    }

    level = _level_name(syslog_entry)
    log_level_color = log_level_colors.get(level, "white")  # a level unknown to us (newer iOS)
    image_name = posixpath.basename(syslog_entry.image_name)
    process_name = posixpath.basename(syslog_entry.filename)
    image_offset_str = f"+0x{syslog_entry.image_offset:x}" if image_offset and image_name else ""
    if symbol is not None:
        # as lldb writes an address: image`function+offset
        image_offset_str = f"`{symbol[0]}+0x{symbol[1]:x}"

    fields: list[tuple[str, Optional[str]]] = [
        (str(syslog_entry.timestamp), "green"),
        (" ", None),
        (process_name, "magenta"),
        ("{", None),
        (image_name, "magenta"),
        (image_offset_str, "blue"),
        ("}[", None),
        (str(syslog_entry.pid), "cyan"),
        ("] <", None),
        (level, log_level_color),
        (">: ", None),
        (syslog_entry.message, log_level_color),
    ]

    if include_label:
        label = ""
        if syslog_entry.label is not None:
            label = f"[{syslog_entry.label.subsystem}][{syslog_entry.label.category}]"
        fields += [(" ", None), (label, "cyan")]

    if activities and syslog_entry.activity_id:
        # Of an activity entry, the activity it is about; of a message, the one it was logged in
        activity = f"[activity 0x{syslog_entry.activity_id:x}"
        if syslog_entry.parent_activity_id:
            activity += f" parent 0x{syslog_entry.parent_activity_id:x}"
        fields += [(" ", None), (activity + "]", "cyan")]

    return fields


def _style_text(text: str, fg: Optional[str]) -> str:
    return typer.style(text, fg) if fg is not None and text else text


def _style_fields(fields: list[tuple[str, Optional[str]]], highlights: list[tuple[int, int]]) -> str:
    """Color each field, making the ``highlights`` (``(start, end)`` in the plain line, sorted) bold and underlined."""
    chunks: list[str] = []
    offset = 0
    for text, fg in fields:
        # Everything in the field before ``pos`` has been emitted.
        pos = 0
        for span_start, span_end in highlights:
            start, end = max(span_start - offset, pos), min(span_end - offset, len(text))
            if start < end:
                chunks.append(_style_text(text[pos:start], fg))
                chunks.append(typer.style(text[start:end], fg, bold=True, underline=True))
                pos = end
        chunks.append(_style_text(text[pos:], fg))
        offset += len(text)
    return "".join(chunks)


def format_line(
    syslog_entry: SyslogEntry,
    *,
    include_label: bool,
    image_offset: bool,
    color: bool,
    symbol: Optional[Symbol] = None,
    activities: bool = False,
) -> str:
    fields = _format_line_fields(
        syslog_entry, include_label=include_label, image_offset=image_offset, symbol=symbol, activities=activities
    )
    if color:
        return _style_fields(fields, highlights=[])
    return "".join(text for text, _ in fields)


def _should_skip_line(line: str, invert_match: list[str], invert_match_insensitive: list[str]) -> bool:
    for m in invert_match:
        if m in line:
            return True

    line_lower = line.lower()
    return any(m.lower() in line_lower for m in invert_match_insensitive)


def _matches_any_glob(value: str, patterns: list[str]) -> bool:
    lowered = value.lower()
    return any(fnmatch.fnmatchcase(lowered, pattern.lower()) for pattern in patterns)


def _should_keep_label(label: Optional[SyslogLabel], subsystem: list[str], category: list[str]) -> bool:
    """Keep an entry based on its os_log subsystem/category label.

    ``subsystem``/``category`` are case-insensitive glob patterns. Within a single option
    the patterns are OR-ed (match any); the two options are AND-ed (subsystem AND category
    must each match when both are given). An entry with no label is dropped as soon as any
    label filter is active, since it has no subsystem/category to match against.
    """
    if not subsystem and not category:
        return True
    if label is None:
        return False
    subsystem_ok = not subsystem or _matches_any_glob(label.subsystem, subsystem)
    category_ok = not category or _matches_any_glob(label.category, category)
    return subsystem_ok and category_ok


def _should_keep_line(
    line: str, match: list[str], match_insensitive: list[str], match_regex: list[re.Pattern[str]]
) -> bool:
    for m in match:
        if m not in line:
            return False

    line_lower = line.lower()
    if not all(m.lower() in line_lower for m in match_insensitive):
        return False

    if not match_regex:
        return True

    return any(regex.search(line) for regex in match_regex)


def _highlight_spans(
    line: str, match: list[str], match_insensitive: list[str], match_regex: list[re.Pattern[str]]
) -> list[tuple[int, int]]:
    """``(start, end)`` of every hit of the match filters in the plain ``line``, sorted by start."""
    hits = [hit for m in match for hit in re.finditer(re.escape(m), line)]
    hits += [hit for m in match_insensitive for hit in re.finditer(re.escape(m), line, re.IGNORECASE)]
    hits += [hit for regex in match_regex for hit in regex.finditer(line)]
    return sorted(hit.span() for hit in hits if hit.end() > hit.start())


def _emit_line(line: str, out: Optional[TextIO]) -> None:
    print(line, flush=True)
    if out:
        print(line, file=out, flush=True)


async def _entries_until_timeout(
    entries: AsyncGenerator[SyslogEntry, None], timeout: float
) -> AsyncGenerator[SyslogEntry, None]:
    """Yield ``entries`` until ``timeout`` seconds have passed, also when none arrives."""
    deadline = time.monotonic() + timeout
    try:
        while (remaining := deadline - time.monotonic()) > 0:
            next_entry = asyncio.ensure_future(entries.__anext__())
            try:
                # Not wait_for(): before Python 3.12 it loses a Ctrl-C which comes together with an entry
                await asyncio.wait({next_entry}, timeout=remaining)
            finally:
                if not next_entry.done():
                    next_entry.cancel()
                    await asyncio.wait({next_entry})
            if next_entry.cancelled():
                return
            try:
                entry = next_entry.result()
            except StopAsyncIteration:
                return
            yield entry
    finally:
        await entries.aclose()


async def syslog_live(
    service_provider: LockdownServiceProvider,
    out: Optional[TextIO],
    pid: int,
    process_name: Optional[str],
    match: list[str],
    invert_match: list[str],
    match_insensitive: list[str],
    invert_match_insensitive: list[str],
    include_label: bool,
    regex: list[str],
    insensitive_regex: list[str],
    subsystem: list[str],
    category: list[str],
    no_debug: bool = False,
    no_info: bool = False,
    image_offset: bool = False,
    start_after: Optional[str] = None,
    output_format: SyslogFormat = SyslogFormat.TEXT,
    symbolicate: bool = False,
    symbols: Optional[Path] = None,
    symbol_server: Optional[str] = None,
    activities: bool = False,
    count: Optional[int] = None,
    timeout: Optional[float] = None,
) -> None:
    match_regex = [re.compile(r, re.DOTALL) for r in regex]
    match_regex += [re.compile(r, re.IGNORECASE | re.DOTALL) for r in insensitive_regex]
    started = start_after is None

    if start_after is not None and output_format is SyslogFormat.TEXT:
        print(f'Waiting for "{start_after}" ...', flush=True)

    should_color_output = output_format is SyslogFormat.TEXT and user_requested_colored_output()
    stream_flags = OS_TRACE_RELAY_STREAM_FLAGS_DEFAULT
    if no_debug and no_info:
        # DEBUG is the one level flag the relay reads, and the info messages come with it (see
        # OsActivityStreamFlag): the device can hold a level back only when neither is wanted
        stream_flags &= ~OsActivityStreamFlag.DEBUG

    symbol_source = load_live_symbols(service_provider, symbols, symbol_server) if symbolicate else None
    # an entry which cannot be named still tells where it was logged from
    image_offset = image_offset or symbolicate
    read_images: set[Optional[UUID]] = set()

    message_filter = OS_TRACE_RELAY_MESSAGE_FILTER_LOG
    if activities:
        message_filter |= OS_TRACE_RELAY_MESSAGE_FILTER_ACTIVITY

    printed = 0
    service = OsTraceService(lockdown=service_provider)
    entries = service.syslog(pid=pid, message_filter=message_filter, stream_flags=stream_flags)
    if timeout is not None:
        entries = _entries_until_timeout(entries, timeout)
    async for syslog_entry in entries:
        if process_name and posixpath.basename(syslog_entry.filename) != process_name:
            continue

        if pid != -1 and syslog_entry.pid != pid:
            continue

        # An activity entry has no level: what is in its place says what happened to the activity
        if no_debug and not syslog_entry.is_activity and syslog_entry.level == SyslogLogLevel.DEBUG:
            continue

        if no_info and not syslog_entry.is_activity and syslog_entry.level == SyslogLogLevel.INFO:
            continue

        if not _should_keep_label(syslog_entry.label, subsystem, category):
            continue

        symbol = None
        if symbol_source is not None:
            try:
                if syslog_entry.image_uuid in read_images:
                    symbol = logging_function(symbol_source, syslog_entry)
                else:
                    # The first lookup in an image reads its symbols, or asks the server for them: off the
                    # event loop, which the stream (and a userspace tunnel under it) runs on
                    symbol = await asyncio.to_thread(logging_function, symbol_source, syslog_entry)
                    read_images.add(syslog_entry.image_uuid)
            except SymbolicatorException as e:
                logger.error(f"Asking the symbol server {symbol_server} failed: {e}")
                raise typer.Exit(1) from e

        # Filters always run against the plain rendered line, so a given set of flags
        # selects the same entries regardless of output format.
        line = format_line(
            syslog_entry,
            include_label=include_label,
            image_offset=image_offset,
            color=False,
            symbol=symbol,
            activities=activities,
        )

        if not started:
            assert start_after is not None  # started is initialized True when start_after is None
            if start_after not in line:
                continue
            started = True

        if _should_skip_line(line, invert_match, invert_match_insensitive):
            continue

        if not _should_keep_line(line, match, match_insensitive, match_regex):
            continue

        if output_format is SyslogFormat.JSON:
            _emit_line(format_json_line(syslog_entry, symbol), out)

        elif output_format is SyslogFormat.TEXT:
            if should_color_output:
                # Highlights are found on the plain line, where the offsets line up with the fields.
                styled_line = _style_fields(
                    _format_line_fields(
                        syslog_entry,
                        include_label=include_label,
                        image_offset=image_offset,
                        symbol=symbol,
                        activities=activities,
                    ),
                    _highlight_spans(line, match, match_insensitive, match_regex),
                )
            else:
                styled_line = line

            _emit_line(styled_line, out)

        else:
            assert_never(output_format)

        printed += 1
        if printed == count:
            break

    await entries.aclose()
    await service.close()
    if timeout is not None and printed < (count or 1):
        raise typer.Exit(TIMEOUT_EXIT_CODE)


@cli.command("live")
@async_command
async def cli_syslog_live(
    service_provider: ServiceProviderDep,
    out: Annotated[
        Optional[Path],
        typer.Option(
            "--out",
            "-o",
            help="Save every log entry to this file. NOTE: stdout is not suppressed — entries are "
            "printed to both stdout and the file (tee-like). Redirect stdout with '>/dev/null' to keep "
            "only the file.",
        ),
    ] = None,
    pid: Annotated[
        int,
        typer.Option(help="Only entries from this PID. -1 for all."),
    ] = -1,
    process_name: Annotated[
        Optional[str],
        typer.Option(
            "--process-name",
            "-pn",
            help="Only entries from the process with this name.",
        ),
    ] = None,
    match: Annotated[
        Optional[list[str]],
        typer.Option(
            "--match",
            "-m",
            help="Keep only lines containing this text (repeatable; all must match).",
        ),
    ] = None,
    invert_match: Annotated[
        Optional[list[str]],
        typer.Option(
            "--invert-match",
            "-v",
            help="Drop lines containing this text (repeatable; any match drops the line).",
        ),
    ] = None,
    match_insensitive: Annotated[
        Optional[list[str]],
        typer.Option(
            "--match-insensitive",
            "-mi",
            help="Keep only lines containing this text, ignoring case (repeatable; all must match).",
        ),
    ] = None,
    invert_match_insensitive: Annotated[
        Optional[list[str]],
        typer.Option(
            "--invert-match-insensitive",
            "-vi",
            help="Drop lines containing this text, ignoring case (repeatable; any match drops the line).",
        ),
    ] = None,
    include_label: Annotated[
        bool,
        typer.Option(
            "--label",
            help="Include the subsystem/category label in the rendered line "
            "(JSON output always emits the label field).",
        ),
    ] = False,
    regex: Annotated[
        Optional[list[str]],
        typer.Option(
            "--regex",
            "-e",
            help="Keep only lines matching this regex (repeatable; any one may match).",
        ),
    ] = None,
    insensitive_regex: Annotated[
        Optional[list[str]],
        typer.Option(
            "--insensitive-regex",
            "-ei",
            help="Keep only lines matching this regex, ignoring case (repeatable; any one may match).",
        ),
    ] = None,
    subsystem: Annotated[
        Optional[list[str]],
        typer.Option(
            "--subsystem",
            "-s",
            help="Keep only entries whose os_log subsystem matches this case-insensitive glob "
            "(e.g. 'com.apple.WebKit*'). Repeatable; an entry is kept if it matches any "
            "(disjunction). Entries with no subsystem/category label are dropped when set.",
        ),
    ] = None,
    category: Annotated[
        Optional[list[str]],
        typer.Option(
            "--category",
            "-c",
            help="Keep only entries whose os_log category matches this case-insensitive glob "
            "(e.g. 'Network'). Repeatable; an entry is kept if it matches any (disjunction). "
            "Combined with --subsystem as a conjunction (both must match).",
        ),
    ] = None,
    image_offset: Annotated[
        bool,
        typer.Option(
            "--image-offset",
            "-io",
            help="Include image offset in log line (text mode only; JSON always emits image_offset).",
        ),
    ] = False,
    no_debug: Annotated[
        bool,
        typer.Option(
            "--no-debug",
            help="Suppress DEBUG entries.",
        ),
    ] = False,
    no_info: Annotated[
        bool,
        typer.Option(
            "--no-info",
            help="Suppress INFO entries.",
        ),
    ] = False,
    start_after: Annotated[
        Optional[str],
        typer.Option(
            "--start-after",
            help="Start printing only after this string is seen.",
        ),
    ] = None,
    output_format: Annotated[
        SyslogFormat,
        typer.Option(
            "--format",
            help="Output format. 'json' emits one JSON object per line (NDJSON). Filters match against "
            "the rendered text line in both formats.",
            case_sensitive=False,
        ),
    ] = SyslogFormat.TEXT,
    activities: Annotated[
        bool,
        typer.Option(
            "--activities",
            help="Also stream the activities (os_activity) the log messages are logged in: each creation, "
            "transition and user action is printed with what it is in place of a level and the name of the "
            "activity as its message. Every entry then ends with the id of its activity ([activity 0x...]), "
            "so the lines of one activity can be matched.",
        ),
    ] = False,
    symbolicate: Annotated[
        bool,
        typer.Option(
            "--symbolicate",
            help="Name the function each entry was logged from, after its image (image`function+0x10; JSON gets "
            "`symbol` and `symbol_offset`), with the Xcode device support of the device, which `developer "
            "fetch-symbols download` creates. An entry which cannot be named is printed as with --image-offset.",
        ),
    ] = False,
    symbols: Annotated[
        Optional[Path],
        typer.Option(
            exists=True,
            file_okay=False,
            help="Directory of symbols to symbolicate with (as created by `developer fetch-symbols download`), "
            "instead of the Xcode device support of the device. Implies --symbolicate.",
        ),
    ] = None,
    symbol_server: Annotated[
        Optional[str],
        typer.Option(
            envvar=SERVER_ENVVAR,
            help="URL of a symbolicator server (https://github.com/netanelc305/symbolicator-server), e.g. "
            "http://localhost:3993, for --symbolicate to use when this host has no symbols of the device.",
        ),
    ] = None,
    count: Annotated[
        Optional[int],
        typer.Option(
            "--count",
            "-n",
            **number_range(ge=1),
            help="Stop after printing this many entries, e.g. 1 to wait for the first match. Omit for no limit.",
        ),
    ] = None,
    timeout: Annotated[
        Optional[float],
        typer.Option(
            "--timeout",
            "-t",
            **number_range(ge=0),
            help="Stop after this many seconds, even if no entry arrives. Exits with 124 if fewer than --count "
            "entries (without --count: none) were printed by then. Omit for no limit.",
        ),
    ] = None,
) -> None:
    """Stream the device's live system log with filtering and coloring, until --count, --timeout or Ctrl+C.

    With --reconnect, both limits start over after each reconnection, and the wait for the device to come back
    has no limit.
    """

    with out.open("wt", encoding="utf-8") if out else nullcontext() as out_file:
        await syslog_live(
            service_provider,
            out_file,
            pid,
            process_name,
            match or [],
            invert_match or [],
            match_insensitive or [],
            invert_match_insensitive or [],
            include_label,
            regex or [],
            insensitive_regex or [],
            subsystem or [],
            category or [],
            no_debug,
            no_info,
            image_offset,
            start_after,
            output_format,
            symbolicate or symbols is not None,
            symbols,
            symbol_server,
            activities,
            count,
            timeout,
        )


# Where the kernel logs the operations a sandbox denies
SANDBOX_SUBSYSTEM = "com.apple.sandbox.reporting"
SANDBOX_CATEGORY = "violation"


def _violation_fields(
    syslog_entry: SyslogEntry, violation: Violation, name: Optional[str]
) -> list[tuple[str, Optional[str]]]:
    """Split a violation into ``(text, color)`` fields, as ``_format_line_fields`` does a line."""
    fields: list[tuple[str, Optional[str]]] = [(str(syslog_entry.timestamp), "green"), (" ", None)]
    if violation.duplicates:
        plural = "s" if violation.duplicates > 1 else ""
        fields.append((f"{violation.duplicates} duplicate report{plural} for ", None))
    fields += [
        (violation.policy, "yellow"),
        (": ", None),
        (violation.process, "magenta"),
        ("(", None),
        (str(violation.pid), "cyan"),
        (") ", None),
        (violation.decision, "red"),
        (" ", None),
        (violation.operation, "blue"),
    ]
    if violation.argument is not None:
        fields.append((f" {violation.argument}", None))
    if name is not None:
        fields += [(" (", None), (name, "cyan"), (")", None)]
    return fields


async def _kernel_version(service_provider: LockdownServiceProvider) -> str:
    """Return the version of the kernel the device runs, as a stackshot of it tells."""
    async with DvtProvider(service_provider) as dvt, CoreProfileSessionTap(dvt, {}) as tap:
        return (await tap.get_stackshot())["osversion"]


async def syslog_sandbox(
    service_provider: LockdownServiceProvider,
    output_format: SyslogFormat,
    pid: int = -1,
    process_name: Optional[str] = None,
) -> None:
    color = output_format is SyslogFormat.TEXT and user_requested_colored_output()
    kernel_version = await _kernel_version(service_provider)
    tables = find_release_of_kernel(kernel_version)
    if not tables.known:
        logger.warning(
            f"iOS {tables.ios} is newer than the sandbox tables of ipsw_parser (up to iOS "
            f"{tables.release.last_ios}): a name may be wrong"
        )

    async for syslog_entry in OsTraceService(lockdown=service_provider).syslog():
        label = syslog_entry.label
        if label is None or (label.subsystem, label.category) != (SANDBOX_SUBSYSTEM, SANDBOX_CATEGORY):
            continue
        violation = parse_violation(syslog_entry.message)
        if violation is None:
            continue
        # The entry is the kernel's: the process is the one the violation names
        if (pid != -1 and violation.pid != pid) or (process_name and violation.process != process_name):
            continue
        if output_format is SyslogFormat.JSON:
            record: dict[str, object] = {
                "timestamp": syslog_entry.timestamp.isoformat(),
                **dataclasses.asdict(violation),
                "argument_name": violation.argument_name(tables.release),
            }
            _emit_line(json.dumps(record, ensure_ascii=False), None)
        elif output_format is SyslogFormat.TEXT:
            fields = _violation_fields(syslog_entry, violation, violation.argument_name(tables.release))
            _emit_line(_style_fields(fields, []) if color else "".join(text for text, _ in fields), None)
        else:
            assert_never(output_format)


@cli.command("sandbox")
@async_command
async def cli_syslog_sandbox(
    service_provider: ServiceProviderDep,
    pid: Annotated[
        int,
        typer.Option(help="Only the violations of the process with this PID. -1 for all."),
    ] = -1,
    process_name: Annotated[
        Optional[str],
        typer.Option(
            "--process-name",
            "-pn",
            help="Only the violations of the process with this name, as the kernel logs it.",
        ),
    ] = None,
    output_format: Annotated[
        SyslogFormat,
        typer.Option(
            "--format",
            help="Output format. 'json' emits one JSON object per line (NDJSON).",
            case_sensitive=False,
        ),
    ] = SyslogFormat.TEXT,
) -> None:
    """
    Stream the operations a sandbox denies, naming the system calls, Mach traps and MIG routines the kernel logs
    as numbers; runs until Ctrl+C.

    The names are those of the release of the kernel the device runs, which a stackshot tells: it needs
    Developer Mode.
    """
    if Version(service_provider.product_version) >= Version("17.0") and not isinstance(
        service_provider, RemoteServiceDiscoveryService
    ):
        assert isinstance(service_provider, LockdownClient)  # non-RSD providers are lockdown clients
        raise RSDRequiredError(service_provider.identifier, service_provider.product_version)
    await syslog_sandbox(service_provider, output_format, pid, process_name)


@cli.command("collect")
@async_command
async def syslog_collect(
    service_provider: ServiceProviderDep,
    out: Annotated[
        Path,
        typer.Argument(
            exists=False,
            dir_okay=True,
            file_okay=False,
            help="Directory to extract the archive into (created if missing), e.g. system_logs.logarchive.",
        ),
    ],
    size_limit: Annotated[
        Optional[int],
        typer.Option(
            "--size-limit",
            help="Maximum size of the archive, in bytes.",
        ),
    ] = None,
    age_limit: Annotated[
        Optional[int],
        typer.Option(
            "--age-limit",
            help="Only include entries up to this many days old.",
        ),
    ] = None,
    start_time: Annotated[
        Optional[int],
        typer.Option(
            "--start-time",
            help="Only include entries from this time on, as a unix timestamp.",
        ),
    ] = None,
) -> None:
    """Collect the system logs into a .logarchive for later viewing with `log show` or Console.

    OUT is the .logarchive directory itself; give it a .logarchive suffix so
    those tools recognize it.
    """
    if not os.path.exists(out):
        os.makedirs(out)

    if out.suffix != ".logarchive":
        logger.warning(
            "given out path doesn't end with a .logarchive - consider renaming to be able to view "
            "the file with the likes of the Console.app and the `log show` utilities"
        )

    await OsTraceService(lockdown=service_provider).collect(
        str(out), size_limit=size_limit, age_limit=age_limit, start_time=start_time
    )
