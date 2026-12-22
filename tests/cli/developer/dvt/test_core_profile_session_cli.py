import asyncio
import inspect
import io
import json
import logging
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
import typer
from apple_symbols import DeviceSupportSymbols, SymbolImage
from pykdebugparser.trace_codes import (
    MACH_TRAP_GROUPS,
    SYSCALL_GROUPS,
    default_trace_codes,
    event_eventids,
    group_events,
    group_mach_traps,
    parsed_events,
    syscall_eventids,
    syscall_names,
)
from typer.testing import CliRunner

from pymobiledevice3 import __main__
from pymobiledevice3.cli.developer.dvt import core_profile_session
from pymobiledevice3.lockdown_service_provider import LockdownServiceProvider


@pytest.mark.parametrize("command", ["parse_live_profile_session", "callstacks_live_profile_session"])
def test_live_commands_stream_endlessly_by_default(command: str) -> None:
    # The count is passed to itertools.islice, which rejects -1 as "no limit".
    count = inspect.signature(getattr(core_profile_session, command)).parameters["count"]
    assert count.default is None


LOCKDOWN = cast(LockdownServiceProvider, object())


def test_live_trace_codes_fall_back_to_pykdebugparser() -> None:
    codes = core_profile_session.live_trace_codes({0x29000044: "DEVICE_NAME", 0x40C0014: "BSC_open"})
    # The device's names win; the events its table does not name get pykdebugparser's.
    assert codes[0x29000044] == "DEVICE_NAME"
    assert codes[0x40C0014] == "BSC_open"
    assert codes[0x2E030004] == "DISPATCH_MACH_MSG_hdr_move"


def test_parse_live_rejects_an_unknown_syscall_before_connecting(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_device(_service_provider: object) -> None:
        raise AssertionError("connected to the device")

    monkeypatch.setattr(core_profile_session, "DvtProvider", no_device)
    monkeypatch.delenv("PYMOBILEDEVICE3_UDID", raising=False)

    result = CliRunner().invoke(
        __main__.app, ["developer", "dvt", "core-profile-session", "parse-live", "-s", "open", "--syscall", "nosuch"]
    )

    assert result.exit_code == 2
    assert "unknown syscalls: nosuch" in result.output
    assert "core-profile-session events" in result.output


def test_syscall_names_are_what_parse_live_accepts() -> None:
    names = syscall_names()
    assert {"open", "openat", "read"} <= set(names)
    assert "open_nocancel" not in names  # covered by `open`
    assert not [name for name in names if "#" in name]
    assert syscall_eventids(names)


def _run_parse_live(monkeypatch: pytest.MonkeyPatch, **options: Any) -> tuple[Any, Any]:
    """Run parse-live against fakes; return the device filters it requested and its parser."""
    requested: dict[str, Any] = {}
    parsers: list[Any] = []

    class FakeDvtProvider:
        def __init__(self, _service_provider: object) -> None:
            pass

        async def __aenter__(self) -> "FakeDvtProvider":
            return self

        async def __aexit__(self, *exc_info: object) -> None:
            return None

    class FakeCoreProfileSessionTap(FakeDvtProvider):
        def __init__(self, dvt: object, time_config: object, filters: object, sample_callstacks: bool) -> None:
            requested["filters"] = filters

        @staticmethod
        async def get_time_config(dvt: object) -> dict[str, object]:
            return {"numer": 1, "denom": 1, "mach_absolute_time": 0, "usecs_since_epoch": 0, "timezone": None}

        def get_kdbuf_stream(self, chunk_queue: object, **kwargs: object) -> object:
            requested["stream"] = kwargs
            return SimpleNamespace(events=5, lost_events=1, skipped_events=2)

        async def pump_kdbuf_chunks(self, chunk_queue: object) -> None:
            await asyncio.Event().wait()

    class FakeParser:
        def __init__(self) -> None:
            parsers.append(self)

        def formatted_traces(self, stream: object) -> list[str]:
            return []

        def dict_traces(self, stream: object) -> list[dict[str, object]]:
            return [{"event": "BSC_open", "fields": {"fd": 3}, "text": "open(), fd: 3"}]

    monkeypatch.setattr(core_profile_session, "DvtProvider", FakeDvtProvider)
    monkeypatch.setattr(core_profile_session, "CoreProfileSessionTap", FakeCoreProfileSessionTap)
    monkeypatch.setattr(core_profile_session, "PyKdebugParser", FakeParser)

    core_profile_session.parse_live_profile_session(
        service_provider=LOCKDOWN,
        **{
            "class_filters": [],
            "subclass_filters": [],
            "syscalls": [],
            "events": [],
            "match": [],
            "invert_match": [],
            "match_insensitive": [],
            "invert_match_insensitive": [],
            "regex": [],
            "insensitive_regex": [],
            **options,
        },
    )
    (parser,) = parsers
    _run_parse_live.requested = requested  # type: ignore[attr-defined]
    return requested["filters"], parser


def test_parse_live_syscall_filters_on_the_host(monkeypatch: pytest.MonkeyPatch) -> None:
    filters, parser = _run_parse_live(monkeypatch, syscalls=["open"])

    # The device can only filter subclasses: it sends every syscall, with the VFS lookups that hold the paths.
    assert filters == core_profile_session.parse_filters([core_profile_session.BSC_SUBCLASS], [])
    assert parser.filter_subclass == []
    assert parser.filter_eventid == syscall_eventids(["open"])


def test_syscall_groups_are_known_syscalls() -> None:
    names = set(syscall_names())
    for group, members in SYSCALL_GROUPS.items():
        assert set(members) <= names, group


def test_parse_live_fs_and_dyld(monkeypatch: pytest.MonkeyPatch) -> None:
    filters, parser = _run_parse_live(monkeypatch, fs=True, dyld=True)

    assert filters == {
        core_profile_session.BSC_SUBCLASS << 16,
        *core_profile_session.VFS_AND_TRACES_SET,
        (core_profile_session.DBG_DYLD << 24) | 0x00FF0000,  # dyld is filtered on the device
        core_profile_session.TRACE_CLASS_FILTER,  # with the strings its events refer to
    }
    assert parser.filter_class == [core_profile_session.DBG_DYLD]
    assert parser.filter_subclass == []
    assert parser.filter_eventid == syscall_eventids(SYSCALL_GROUPS["fs"])


def test_parse_live_event(monkeypatch: pytest.MonkeyPatch) -> None:
    filters, parser = _run_parse_live(monkeypatch, events=["DBG_DYLD_TIMING_DLOPEN"])

    # Only the event's subclass is requested from the device, with the strings dyld events refer to.
    assert filters == {0x1F080000, core_profile_session.TRACE_CLASS_FILTER}
    assert parser.filter_class == []
    assert parser.filter_eventid == {0x1F080000}


def test_event_eventids() -> None:
    assert event_eventids(["BSC_open", "VFS_LOOKUP"]) == {0x40C0014, 0x3010090}
    # A name that several codes share gives all of them.
    assert len(event_eventids(["CPUPM_FORCED_IDLE"])) > 1
    with pytest.raises(ValueError, match="unknown events: nosuch"):
        event_eventids(["BSC_open", "nosuch"])


def test_mach_trap_groups_are_known_events() -> None:
    for group, members in MACH_TRAP_GROUPS.items():
        assert group in SYSCALL_GROUPS, group
        assert all(name.startswith("MSC_") for name in members), group
        event_eventids(list(members))


def test_parse_live_groups_add_up(monkeypatch: pytest.MonkeyPatch) -> None:
    filters, parser = _run_parse_live(monkeypatch, fs=True, io=True, mach=True)

    syscalls = [*SYSCALL_GROUPS["fs"], *SYSCALL_GROUPS["io"]]
    traps = event_eventids(list(group_mach_traps("mach")))
    assert parser.filter_eventid == syscall_eventids(syscalls) | traps
    # Syscalls come in their subclass, Mach traps in theirs.
    assert filters == {
        core_profile_session.BSC_SUBCLASS << 16,
        *core_profile_session.VFS_AND_TRACES_SET,
        0x010C0000,
        core_profile_session.TRACE_CLASS_FILTER,
    }


def test_parse_live_user_space_groups(monkeypatch: pytest.MonkeyPatch) -> None:
    filters, parser = _run_parse_live(monkeypatch, xpc=True, dispatch=True, runloop=True)

    names = [name for group in ("xpc", "dispatch", "runloop") for name in group_events(group)]
    # The events have no decoder: asking for them by id is what prints them (as their name and raw arguments).
    assert parser.filter_eventid == event_eventids(names)
    # Only their subclasses are requested from the device.
    assert filters == {
        0x29000000,  # libxpc
        0x2BDC0000,  # libdispatch
        0x2E020000,
        0x2E030000,
        0x14130000,  # CoreFoundation run loop
        0x21110000,
        0x21120000,
        core_profile_session.TRACE_CLASS_FILTER,
    }


def _events(*args: str) -> list[str]:
    result = CliRunner().invoke(__main__.app, ["developer", "dvt", "core-profile-session", "events", *args])
    assert result.exit_code == 0, result.output
    return result.output.split()


@pytest.mark.parametrize(("group", "prefix"), [("xpc", "XPC_"), ("dispatch", "DISPATCH_"), ("runloop", "CFRL_")])
def test_events_lists_a_user_space_group(group: str, prefix: str) -> None:
    names = _events(f"--{group}")

    assert names
    assert all(name.startswith(prefix) for name in names)
    assert names == list(group_events(group))


def test_events_lists_what_a_syscall_group_prints() -> None:
    names = _events("--mem")

    # Its syscalls, with their _nocancel variants, and its Mach traps: exactly what --mem filters.
    assert "BSC_mmap" in names
    assert "MSC_mach_vm_allocate_trap" in names
    eventids = syscall_eventids(SYSCALL_GROUPS["mem"])
    eventids |= event_eventids(list(group_mach_traps("mem")))
    assert event_eventids(names) == eventids


def test_events_lists_the_dyld_events_dyld_prints() -> None:
    names = _events("--dyld")

    assert "DBG_DYLD_TIMING_DLSYM" in names
    assert "DYLD_uuid_map_a" in names  # image loads
    # A class filter prints only the events pykdebugparser decodes; the others are dropped, so they are not listed.
    assert "DYLD_NSAddImage" not in names


def test_events_lists_what_a_syscall_selects() -> None:
    # Opening with a data protection class is the same call.
    assert _events("-s", "open") == ["BSC_open", "BSC_open_dprotected_np", "BSC_open_nocancel"]


def test_events_shows_that_a_class_filter_drops_undecoded_events() -> None:
    # parse-live -cf 0x29 prints nothing: XPC events have no decoder. --xpc selects them by id instead.
    assert _events("-cf", "0x29") == []
    assert _events("--xpc")


def test_events_finds_names_by_text() -> None:
    assert _events("dlsym") == ["DBG_DYLD_TIMING_DLSYM"]
    assert _events("--xpc", "send_message") == [
        "XPC_connection_send_message",
        "XPC_connection_send_message_with_reply",
        "XPC_connection_send_message_with_reply_sync",
    ]


@pytest.mark.parametrize(
    ("args", "options"),
    [
        (["--bsc"], {"bsc": True}),
        (["--fs", "--io"], {"fs": True, "io": True}),
        (["--mach", "-s", "open"], {"mach": True, "syscalls": ["open"]}),
        (["--dyld", "--xpc"], {"dyld": True, "xpc": True}),
        (["-e", "DBG_DYLD_TIMING_DLSYM", "--runloop"], {"events": ["DBG_DYLD_TIMING_DLSYM"], "runloop": True}),
        (["-sf", "0x0301"], {"subclass_filters": [0x0301]}),
    ],
)
def test_events_lists_what_parse_live_prints(monkeypatch: pytest.MonkeyPatch, args: list[str], options: Any) -> None:
    _filters, parser = _run_parse_live(monkeypatch, **options)

    # What parse-live's parser prints: the events it asks for by id, and the decoded events of its classes and
    # subclasses.
    parsed = parsed_events()
    printed = sorted({
        name
        for eventid, name in default_trace_codes().items()
        if eventid in parser.filter_eventid
        or ((eventid >> 24 in parser.filter_class or eventid >> 16 in parser.filter_subclass) and name in parsed)
    })
    assert _events(*args) == printed


def test_parse_live_restores_line_buffered_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    # On a terminal stdout is line-buffered; parse-live writes in batches meanwhile and restores it.
    stdout = io.TextIOWrapper(io.BytesIO(), line_buffering=True)
    monkeypatch.setattr(sys, "stdout", stdout)
    _run_parse_live(monkeypatch, io=True)
    assert stdout.line_buffering


def test_mach_group_is_the_parsed_mach_traps() -> None:
    traps = group_mach_traps("mach")
    assert {"MSC_mach_msg2_trap", "MSC_task_for_pid"} <= set(traps)
    assert all(name.startswith("MSC_") for name in traps)
    assert set(group_mach_traps("mem")) <= set(traps)


def test_parse_live_json(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _run_parse_live(monkeypatch, json_output=True)

    # Only the traces, one JSON object per line: no status or column header lines.
    assert [json.loads(line) for line in capsys.readouterr().out.splitlines()] == [
        {"event": "BSC_open", "fields": {"fd": 3}, "text": "open(), fd: 3"}
    ]


def test_parse_live_text_status_goes_to_the_log(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger=core_profile_session.__name__):
        _run_parse_live(monkeypatch, show_tid=False)

    # Text mode is human output: stdout holds the column header and the traces, never status lines.
    assert capsys.readouterr().out.splitlines() == ["{:^32}|{:^33}|   Event".format("Time", "Process")]
    assert "Receiving time information" in caplog.messages


def test_parse_live_max_lag_and_summary(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _run_parse_live(monkeypatch, bsc=True, max_lag=0.5)
    assert _run_parse_live.requested["stream"]["max_lag"] == 0.5  # type: ignore[attr-defined]
    # Whether the trace kept up, the same summary line as pykdebugparser's parse-live.
    assert capsys.readouterr().err.splitlines()[-1] == (
        "Read 5 events, the kernel dropped events 1 times, 2 events were skipped to catch up"
    )

    _run_parse_live(monkeypatch, bsc=True, max_lag=0.5, skip_behind=False)
    assert _run_parse_live.requested["stream"]["max_lag"] == 0.5  # type: ignore[attr-defined]
    assert _run_parse_live.requested["stream"]["skip_behind"] is False  # type: ignore[attr-defined]


def test_live_worker_returns_and_raises() -> None:
    results: list[int] = []

    async def run() -> None:
        await core_profile_session._LiveWorker(lambda stopping: results.append(1)).run()
        with pytest.raises(ZeroDivisionError):
            await core_profile_session._LiveWorker(lambda stopping: 1 / 0).run()  # type: ignore[func-returns-value]

    # Not asyncio.run(): on Python 3.9 it leaves the thread without an event loop, which later tests expect.
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(run())
    finally:
        loop.close()
    assert results == [1]


def test_a_stuck_live_thread_does_not_block_the_exit() -> None:
    # The command is abandoned while its thread still waits for a chunk that never comes.
    code = (
        "import asyncio, queue\n"
        "from pymobiledevice3.cli.developer.dvt.core_profile_session import _LiveWorker\n"
        "async def main():\n"
        "    asyncio.ensure_future(_LiveWorker(lambda stopping: queue.Queue().get()).run())\n"
        "    await asyncio.sleep(0.1)\n"
        "asyncio.run(main())\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True, timeout=30)


def test_an_interrupted_live_thread_stops_writing_before_the_exit() -> None:
    # Ctrl-C while the thread writes: a daemon thread still writing to stdout at shutdown aborts the interpreter
    # ("could not acquire lock for <stdout> at interpreter shutdown").
    code = (
        "import asyncio, queue, sys\n"
        "from pymobiledevice3.cli.developer.dvt.core_profile_session import _LiveWorker\n"
        "def write(stopping):\n"
        "    while not stopping.is_set():\n"
        "        sys.stdout.write('x' * 200 + '\\n')\n"
        "async def command():\n"
        "    worker = _LiveWorker(write)\n"
        "    try:\n"
        "        await worker.run()\n"
        "    finally:\n"
        "        worker.stop(queue.Queue())\n"
        "async def main():\n"
        "    task = asyncio.ensure_future(command())\n"
        "    await asyncio.sleep(0.2)\n"
        "    task.cancel()\n"
        "    await asyncio.gather(task, return_exceptions=True)\n"
        "asyncio.run(main())\n"
    )
    for _ in range(3):
        result = subprocess.run(
            [sys.executable, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30
        )
        assert result.returncode == 0, result.stderr.decode()


def test_parse_live_match_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    _, parser = _run_parse_live(monkeypatch, bsc=True)
    assert not parser.line_filter

    _, parser = _run_parse_live(
        monkeypatch, bsc=True, match=["open"], invert_match_insensitive=["SPRINGBOARD"], insensitive_regex=["fd: [0-9]"]
    )
    line = '2026-10-20 09:52:19.519233 ls(87809)  open("/tmp", O_RDONLY), fd: 3'
    assert parser.line_filter.keep(line)
    assert not parser.line_filter.keep(line.replace("ls(", "SpringBoard("))
    assert parser.line_filter.spans(line) == [(38, 42), (62, 67)]


def test_parse_live_bad_regex() -> None:
    with pytest.raises(typer.BadParameter):
        core_profile_session._validate_regexes(["("])


@pytest.mark.parametrize("symbolicate", [True, False])
def test_callstacks_live_names_frames_by_the_stackshot(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], symbolicate: bool
) -> None:
    from pykdebugparser.callstacks_parser import Callstack, Frame

    stackshot = {
        "shared_cache_dyld_load_info": {"imageLoadAddress": 0, "imageUUID": "u", "imageSlidBaseAddress": 0x180000000},
        "task_snapshots": {
            42: {"dyld_load_info": [{"imageLoadAddress": 0x100000000, "imageUUID": "app", "imagePath": "/a/App"}]}
        },
    }

    class FakeContext:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        async def __aenter__(self) -> "FakeContext":
            return self

        async def __aexit__(self, *exc_info: object) -> None:
            return None

    class FakeCoreProfileSessionTap(FakeContext):
        @staticmethod
        async def get_time_config(dvt: object) -> dict[str, object]:
            return {"numer": 1, "denom": 1, "mach_absolute_time": 0, "usecs_since_epoch": 0, "timezone": None}

        async def get_stackshot(self) -> Any:
            assert symbolicate
            return stackshot

        def get_kdbuf_stream(self, chunk_queue: object) -> object:
            return object()

        async def pump_kdbuf_chunks(self, chunk_queue: object) -> None:
            await asyncio.Event().wait()

    class FakeParser:
        color = False

        def __init__(self) -> None:
            self.threads_pids = {7: 42}
            self.pids_names = {42: "App"}

        def callstacks(self, stream: object) -> list[Any]:
            # Sampled twice
            return [Callstack(1, 7, [Frame(0x180000010, None, None), Frame(0x100000020, None, None)])] * 2

        def _format_callstack(self, callstack: Any) -> str:
            assert not callstack.frames
            return "12:00 App(42)   "

        def formatted_callstacks(self, stream: object) -> list[str]:
            return ["12:00 App(42)\n0x0000000180000010"]

    monkeypatch.setattr(core_profile_session, "DvtProvider", FakeContext)
    monkeypatch.setattr(core_profile_session, "CoreProfileSessionTap", FakeCoreProfileSessionTap)
    monkeypatch.setattr(core_profile_session, "PyKdebugParser", FakeParser)
    monkeypatch.setattr(core_profile_session, "load_live_symbols", lambda *_: None)
    monkeypatch.setattr(core_profile_session, "user_requested_colored_output", lambda: False)

    core_profile_session.callstacks_live_profile_session(
        service_provider=LOCKDOWN, symbolicate=symbolicate, unique=symbolicate
    )

    expected = (
        "12:00 App(42)\n      0  dyld_shared_cache  0x10\n      1  App                0x20\n\n"
        if symbolicate
        else "12:00 App(42)\n0x0000000180000010\n"
    )
    assert capsys.readouterr().out == expected


@pytest.mark.parametrize("host_has_shared_cache", [True, False])
def test_live_callstack_symbols_ask_the_server_only_without_host_symbols(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path: Path, host_has_shared_cache: bool
) -> None:
    provider = cast(LockdownServiceProvider, SimpleNamespace(product_type="iPhone15,2", product_build_version="20A362"))
    # only the images of the shared cache have an address
    host = DeviceSupportSymbols(tmp_path, [SymbolImage("/a", "uuid", 0x1000 if host_has_shared_cache else 0, 0x1000)])
    server = SimpleNamespace(images=[])
    caplog.set_level(logging.INFO)
    asked: list[tuple[object, ...]] = []

    def userland_symbols(*args: object) -> object:
        asked.append(args)
        return server

    monkeypatch.setattr(core_profile_session, "_load_host_stackshot_symbols", lambda *_, **__: host)
    monkeypatch.setattr(core_profile_session.symbol_server_client, "connect", lambda url: url)
    monkeypatch.setattr(core_profile_session.symbol_server_client, "userland_symbols", userland_symbols)

    assert core_profile_session.load_live_symbols(provider, None, None) is host
    assert caplog.messages == [f"Symbolicating with the symbols at {tmp_path}"]
    caplog.clear()
    loaded = core_profile_session.load_live_symbols(provider, None, "http://server")
    if host_has_shared_cache:
        assert loaded is host
        assert not asked
        assert caplog.messages == [f"Symbolicating with the symbols at {tmp_path}"]
    else:
        assert cast(Any, loaded).sources == [host, server]
        assert asked == [("http://server", "iPhone15,2", "20A362")]
        assert caplog.messages == [
            f"Symbolicating with the symbols at {tmp_path}, then the symbol server http://server"
        ]


def test_fold_callstack() -> None:
    from pymobiledevice3.services.dvt.instruments.stackshot import StackshotFrame

    frames = [
        StackshotFrame(0x30, image="libfoo.dylib", image_offset=0x30, symbol="foo;bar", symbol_offset=8),
        StackshotFrame(0x20, image="App", image_offset=0x20),
        StackshotFrame(0x10),
    ]
    # Outermost first, and without the offset in the function
    assert core_profile_session.fold_callstack("App", frames) == "App;0x10;App+0x20;foo:bar (libfoo.dylib)"
