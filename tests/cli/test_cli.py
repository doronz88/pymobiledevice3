import asyncio
import io
import logging
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from typing import Any, Optional

import pytest
import typer
from typer.core import TyperGroup
from typer.testing import CliRunner

from pymobiledevice3 import __main__
from pymobiledevice3.cli import cli_common
from pymobiledevice3.exceptions import (
    DeviceNotFoundError,
    NoDeviceConnectedError,
    RSDRequiredError,
    TunneldConnectionError,
)

pytestmark = [pytest.mark.cli]
ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def test_cli_main_interface():
    # No-argument behavior is covered by test_cli_from_python_m_without_args, which
    # exercises the real entry point; invoking the Typer app directly without
    # arguments behaves inconsistently across click versions
    runner = CliRunner()
    result = runner.invoke(__main__.app, ["--help"])
    assert result.exit_code == 0


def test_cli_from_python_m_without_args():
    result = subprocess.run(
        [sys.executable, "-m", "pymobiledevice3"],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0
    assert "Usage:" in result.stdout
    assert "NoArgsIsHelpError" not in result.stderr


def test_mutually_exclusive_rsd_tunnel_renders_usage_error():
    # Regression: raising real click's UsageError under typer's vendored click (typer >= 0.20)
    # escaped the CLI as a raw traceback instead of a usage error; ctx.fail() must be used instead
    runner = CliRunner()
    result = runner.invoke(
        __main__.app,
        ["developer", "dvt", "ls", "/", "--rsd", "1.2.3.4", "1234", "--tunnel", "x"],
    )

    assert result.exit_code == 2
    assert "mutually exclusive with --tunnel" in ANSI_ESCAPE.sub("", result.output)
    assert "Traceback" not in result.output


def test_remotepairing_conflicts_with_an_explicit_tunnel():
    result = CliRunner().invoke(__main__.app, ["developer", "dvt", "ls", "/", "--remotepairing", "--tunnel", "x"])

    assert result.exit_code == 2
    assert "--remotepairing is mutually exclusive" in ANSI_ESCAPE.sub("", result.output)


def test_remotepairing_builds_the_userspace_tunnel_for_the_named_record(monkeypatch):
    # No usbmux lookup either: a device that is only on the network has none.
    from pymobiledevice3.remote import userspace_tunnel

    calls = []

    async def establish_userspace_rsd(**kwargs):
        calls.append(kwargs)
        return "rsd"

    def no_usbmux(serial):
        raise AssertionError("--remotepairing must not resolve the target through usbmux")

    monkeypatch.setattr(userspace_tunnel, "establish_userspace_rsd", establish_userspace_rsd)
    monkeypatch.setattr(cli_common, "_resolve_target_serial", no_usbmux)
    monkeypatch.setattr(sys, "argv", ["pymobiledevice3", "--udid", "PAIRING-ID"])
    rsd_dependency = cli_common.make_rsd_dependency(allow_none=True)

    rsd = rsd_dependency(ctx=None, rsd=None, tunnel=None, userspace=False, remotepairing=True, native=False)

    assert rsd == "rsd"
    assert calls == [{"serial": "PAIRING-ID", "remotepairing": True, "remotepairing_address": None}]


@pytest.mark.parametrize(
    ("host", "address"),
    [
        ("phone.example", ("phone.example", 49152)),
        ("192.0.2.1:6000", ("192.0.2.1", 6000)),
        ("2001:db8::1", ("2001:db8::1", 49152)),
        ("[2001:db8::1]:6000", ("2001:db8::1", 6000)),
    ],
)
def test_remotepairing_host_connects_to_that_address(monkeypatch, host, address):
    from pymobiledevice3.remote import userspace_tunnel

    calls = []

    async def establish_userspace_rsd(**kwargs):
        calls.append(kwargs)
        return "rsd"

    monkeypatch.setattr(userspace_tunnel, "establish_userspace_rsd", establish_userspace_rsd)
    monkeypatch.setattr(cli_common, "_resolved_remotepairing_address", None)
    monkeypatch.setattr(sys, "argv", ["pymobiledevice3"])
    monkeypatch.delenv(cli_common.UDID_ENV_VAR, raising=False)
    rsd_dependency = cli_common.make_rsd_dependency(allow_none=True)

    rsd_dependency(
        ctx=None, rsd=None, tunnel=None, userspace=False, remotepairing=False, remotepairing_host=host, native=False
    )

    assert calls == [{"serial": None, "remotepairing": True, "remotepairing_address": address}]
    assert cli_common.resolved_remotepairing_address() == address


def test_cli_from_python_m_with_invalid_option():
    result = subprocess.run(
        [sys.executable, "-m", "pymobiledevice3", "--definitely-invalid"],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 2
    assert "No such option: --definitely-invalid" in ANSI_ESCAPE.sub("", result.stderr)
    assert "Traceback" not in result.stderr


def test_cli_from_python_m_exits_zero_on_success():
    """A genuinely successful command exits 0 via Typer's own SystemExit(0) on completion - not
    anything invoke_cli_with_error_handling()/main() decide. `version` needs no device."""
    result = subprocess.run(
        [sys.executable, "-m", "pymobiledevice3", "version"],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0
    assert "Traceback" not in result.stderr


def test_cli_from_python_m_exits_nonzero_on_typer_failure():
    """A Typer usage error (the package path doesn't exist) is rejected before device resolution
    is even attempted, and exits 2 - untouched by the invoke_cli_with_error_handling() fix below."""
    result = subprocess.run(
        [sys.executable, "-m", "pymobiledevice3", "apps", "install", "/no/such/package.ipa"],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 2
    assert "does not exist" in ANSI_ESCAPE.sub("", result.stderr)


def test_cli_from_python_m_exits_nonzero_on_logical_failure(tmp_path):
    """Regression: Commands which failed because of internal CLI processing
    exited 0, hiding the failure from scripts and CI. We test here that the CLI indicates a nonzero exit code on failure"""
    package = tmp_path / "dummy.ipa"
    package.touch()

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pymobiledevice3",
            "apps",
            "install",
            str(package),
            "--developer",
            "--udid",
            "no-such-udid-123",
        ],
        capture_output=True,
        text=True,
    )

    assert result.returncode == 1
    # The specific handled exception depends on the environment (e.g. no usbmuxd daemon at all on
    # a bare CI runner raises "Failed to connect to usbmuxd socket" instead of "Device not
    # found") - what matters here is a clean, logged failure, not which one fired.
    assert "Traceback" not in result.stderr


def test_install_completion_uses_fish_for_xonsh_when_available(monkeypatch, tmp_path):
    monkeypatch.setattr(__main__, "_ORIGINAL_SHELLINGHAM_DETECT", lambda: ("xonsh", "/bin/xonsh"))
    monkeypatch.setattr(__main__.shutil, "which", lambda command: "/usr/bin/fish" if command == "fish" else None)

    result = CliRunner().invoke(
        __main__.app,
        ["--install-completion"],
        env={"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
        prog_name="pymobiledevice3",
    )

    assert result.exit_code == 0, result.output
    assert "fish completion installed" in result.output

    completion_path = tmp_path / ".config" / "fish" / "completions" / "pymobiledevice3.fish"
    assert completion_path.is_file()
    assert "_PYMOBILEDEVICE3_COMPLETE=complete_fish" in completion_path.read_text()


def test_install_completion_falls_back_to_bash_for_xonsh(monkeypatch, tmp_path):
    monkeypatch.setattr(__main__, "_ORIGINAL_SHELLINGHAM_DETECT", lambda: ("xonsh", "/bin/xonsh"))
    monkeypatch.setattr(__main__.shutil, "which", lambda command: None)

    result = CliRunner().invoke(
        __main__.app,
        ["--install-completion"],
        env={"HOME": str(tmp_path), "USERPROFILE": str(tmp_path)},
        prog_name="pymobiledevice3",
    )

    assert result.exit_code == 0, result.output
    assert "bash completion installed" in result.output

    completion_path = tmp_path / ".bash_completions" / "pymobiledevice3.sh"
    assert completion_path.is_file()
    assert "_PYMOBILEDEVICE3_COMPLETE=complete_bash" in completion_path.read_text()
    assert f"source '{completion_path}'" in (tmp_path / ".bashrc").read_text()


@pytest.mark.parametrize(
    "keyword,suggestions",
    [
        ("kill", ["developer dvt kill", "developer dvt pkill"]),
        ("sysdi", ["crash sysdiagnose"]),
        (
            "shell",
            [
                "afc shell",
                "crash shell",
                "developer accessibility shell",
                "developer dvt shell",
                "developer shell",
                "restore shell",
                "springboard shell",
                "webinspector js-shell",
                "webinspector shell",
            ],
        ),
        (
            "shall",
            [
                "afc shell",
                "crash pull",
                "crash shell",
                "apps install",
                "crash ls",
                "afc pull",
                "restore shell",
                "apps uninstall",
                "profile install",
                "developer shell",
            ],
        ),
    ],
)
def test_cli_suggestions(keyword, suggestions):
    output = subprocess.run(
        [sys.executable, "-m", "pymobiledevice3", keyword],
        capture_output=True,
        text=True,
    )
    for suggestion in suggestions:
        assert suggestion in output.stderr


def test_suggestion_index_matches_runtime_command_tree():
    """Every "Did you mean" suggestion must be invocable exactly as printed.

    Single-command groups without a callback (btlogger, pcap, power-assertion,
    version) are collapsed by Typer at runtime, so they must be indexed under
    their group name alone — not as phantom paths like "btlogger capture".
    """
    root = typer.main.get_command(__main__.app)
    suggestions = __main__.Pmd3TyperGroup.load_all_commands()

    for collapsed in ("btlogger", "pcap", "power-assertion", "version"):
        assert collapsed in suggestions

    for suggestion in suggestions:
        tokens = suggestion.split(" ")
        assert tokens[0] in __main__.CLI_GROUPS, f"{suggestion!r} does not start with a top-level command"
        command = root
        for token in tokens:
            assert isinstance(command, TyperGroup), f"{suggestion!r}: {token!r} is not reachable at runtime"
            command = command.get_command(None, token)  # pyright: ignore[reportArgumentType]
            assert command is not None, f"{suggestion!r}: {token!r} is not reachable at runtime"


@pytest.mark.parametrize("group", __main__.CLI_GROUPS.keys())
def test_top_level_command_is_named_after_its_dispatch_key(group):
    """The rich help panel shows each resolved command's click name, so it must
    match the CLI_GROUPS key it is dispatched by. A collapsed single-command
    module would otherwise be listed under its inner command name (e.g.
    "capture"), which `pymobiledevice3 capture` cannot actually invoke."""
    root = typer.main.get_command(__main__.app)
    assert isinstance(root, TyperGroup)
    command = root.get_command(None, group)  # pyright: ignore[reportArgumentType]
    assert command is not None
    assert command.name == group


@pytest.mark.parametrize("group", __main__.CLI_GROUPS.keys())
def test_cli_groups(group):
    runner = CliRunner()
    group_help_result = runner.invoke(__main__.app, [group, "--help"])
    assert group_help_result.exit_code == 0


@pytest.mark.parametrize("group", __main__.CLI_GROUPS.keys())
def test_cli_from_python_m_flag(group):
    subprocess.run([sys.executable, "-m", "pymobiledevice3", group, "--help"], check=True)


def _patch_isolated_asyncio_run(monkeypatch):
    """``main()`` uses ``asyncio.run``, whose cleanup unsets the main-thread event loop and breaks
    later sync tests on Python 3.9 (``asyncio.Lock()`` there binds ``get_event_loop()`` at creation).
    Run coroutines on a private loop instead, leaving global loop state untouched."""
    import asyncio

    def isolated_run(coro):
        loop = asyncio.new_event_loop()
        try:
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    monkeypatch.setattr(asyncio, "run", isolated_run)


def test_reconnect_waits_for_the_target_device(monkeypatch):
    """`--reconnect` must wait for the device the command targeted (--udid), not just any device."""
    _patch_isolated_asyncio_run(monkeypatch)
    captured: dict[str, str] = {}

    async def fake_retry_create_using_usbmux(*args, **kwargs):
        captured.update(kwargs)

        class _FakeLockdown:
            async def close(self) -> None:
                pass

        return _FakeLockdown()

    invocations = iter([(__main__.ExitCode.ERROR, True), (__main__.ExitCode.SUCCESS, False)])
    monkeypatch.setattr(__main__, "invoke_cli_with_error_handling", lambda: next(invocations))
    monkeypatch.setattr(__main__, "RECONNECT", True)
    monkeypatch.setattr(__main__, "retry_create_using_usbmux", fake_retry_create_using_usbmux)
    monkeypatch.setattr(sys, "argv", ["pymobiledevice3", "--reconnect", "afc", "webdav", "--udid", "TARGET-UDID"])

    __main__.main()

    assert captured.get("serial") == "TARGET-UDID"


def test_reconnect_with_remotepairing_waits_over_bonjour(monkeypatch):
    """A --remotepairing device may never appear on usbmux: `--reconnect` waits for it over bonjour, and the
    re-run keeps targeting its RemotePairing record rather than a stamped device UDID."""
    from pymobiledevice3.remote import userspace_tunnel

    _patch_isolated_asyncio_run(monkeypatch)
    waited: list[tuple[Optional[str], Optional[tuple[str, int]]]] = []

    async def wait_for_remotepairing_device(serial, address):
        waited.append((serial, address))
        return serial

    async def no_usbmux(*args, **kwargs):
        raise AssertionError("--reconnect with --remotepairing must not wait on usbmux")

    invocations = iter([(__main__.ExitCode.ERROR, True), (__main__.ExitCode.SUCCESS, False)])
    monkeypatch.setattr(__main__, "invoke_cli_with_error_handling", lambda: next(invocations))
    monkeypatch.setattr(__main__, "RECONNECT", True)
    monkeypatch.setattr(__main__, "retry_create_using_usbmux", no_usbmux)
    monkeypatch.setattr(userspace_tunnel, "wait_for_remotepairing_device", wait_for_remotepairing_device)
    monkeypatch.delenv(cli_common.UDID_ENV_VAR, raising=False)
    monkeypatch.setattr(
        sys, "argv", ["pymobiledevice3", "--reconnect", "remote", "rsd-info", "--remotepairing", "--udid", "REC"]
    )

    __main__.main()

    assert waited == [("REC", None)]
    assert cli_common.UDID_ENV_VAR not in os.environ


def test_reconnect_with_remotepairing_host_waits_at_that_address(monkeypatch):
    from pymobiledevice3.remote import userspace_tunnel

    _patch_isolated_asyncio_run(monkeypatch)
    waited = []

    async def wait_for_remotepairing_device(serial, address):
        waited.append((serial, address))
        return serial

    invocations = iter([(__main__.ExitCode.ERROR, True), (__main__.ExitCode.SUCCESS, False)])
    monkeypatch.setattr(__main__, "invoke_cli_with_error_handling", lambda: next(invocations))
    monkeypatch.setattr(__main__, "RECONNECT", True)
    monkeypatch.setattr(userspace_tunnel, "wait_for_remotepairing_device", wait_for_remotepairing_device)
    monkeypatch.setattr(cli_common, "_resolved_remotepairing_address", ("192.0.2.1", 49152))
    monkeypatch.delenv(cli_common.UDID_ENV_VAR, raising=False)
    monkeypatch.setattr(
        sys, "argv", ["pymobiledevice3", "--reconnect", "remote", "rsd-info", "--remotepairing-host", "192.0.2.1"]
    )

    __main__.main()

    assert waited == [(None, ("192.0.2.1", 49152))]


@pytest.mark.parametrize(
    ("argv", "env", "address", "expected"),
    [
        ([], "0", None, False),
        ([], "false", None, False),
        ([], "1", None, True),
        (["--remotepairing"], None, None, True),
        ([], None, ("h", 49152), True),
        ([], None, None, False),
    ],
)
def test_remotepairing_env_var_is_read_like_the_option(monkeypatch, argv, env, address, expected):
    # PYMOBILEDEVICE3_REMOTEPAIRING=0 leaves --remotepairing off, so it must not skip the automatic tunnel retry either.
    monkeypatch.setattr(sys, "argv", ["pymobiledevice3", *argv])
    monkeypatch.setattr(cli_common, "_resolved_remotepairing_address", address)
    if env is None:
        monkeypatch.delenv(cli_common.REMOTEPAIRING_ENV_VAR, raising=False)
    else:
        monkeypatch.setenv(cli_common.REMOTEPAIRING_ENV_VAR, env)

    assert __main__._remotepairing_requested() is expected


def test_reconnect_any_accepts_first_available_device(monkeypatch, caplog):
    """With RECONNECT_ANY_ENV_VAR set, `--reconnect` must accept the first available device (no
    serial filter), warn about the UDID mismatch, and retarget the re-invocation at it."""
    import logging
    import os

    from pymobiledevice3.cli import cli_common

    _patch_isolated_asyncio_run(monkeypatch)
    captured: dict[str, str] = {}

    async def fake_retry_create_using_usbmux(*args, **kwargs):
        captured.update(kwargs)

        class _FakeLockdown:
            udid = "OTHER-UDID"

            async def close(self) -> None:
                pass

        return _FakeLockdown()

    invocations = iter([(__main__.ExitCode.ERROR, True), (__main__.ExitCode.SUCCESS, False)])
    monkeypatch.setattr(__main__, "invoke_cli_with_error_handling", lambda: next(invocations))
    monkeypatch.setattr(__main__, "RECONNECT", True)
    monkeypatch.setattr(__main__, "retry_create_using_usbmux", fake_retry_create_using_usbmux)
    argv = ["pymobiledevice3", "--reconnect", "afc", "webdav", "--udid", "TARGET-UDID"]
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(os, "environ", dict(os.environ))  # isolate env mutations done by main()
    os.environ[cli_common.RECONNECT_ANY_ENV_VAR] = "1"

    with caplog.at_level(logging.WARNING, logger=__main__.logger.name):
        __main__.main()

    # No serial filter: any device is accepted.
    assert captured.get("serial") is None
    # The re-invocation is retargeted at the device that actually connected (argv --udid wins over
    # the env var, so both must be rewritten).
    assert argv[argv.index("--udid") + 1] == "OTHER-UDID"
    assert os.environ[cli_common.UDID_ENV_VAR] == "OTHER-UDID"
    # The mismatch is warned about.
    assert any("OTHER-UDID" in record.message and "TARGET-UDID" in record.message for record in caplog.records)


def test_device_not_found_is_a_reconnectable_failure(monkeypatch):
    """A device-not-found failure must keep the `--reconnect` retry loop alive: after a disconnect,
    the target device may still be enumerating while other devices are attached."""
    from pymobiledevice3.exceptions import DeviceNotFoundError

    def raise_not_found(*args, **kwargs):
        raise DeviceNotFoundError("TARGET-UDID")

    monkeypatch.setattr(__main__, "app", raise_not_found)
    assert __main__.invoke_cli_with_error_handling() == (__main__.ExitCode.ERROR, True)


def test_non_reconnectable_error_fails_the_process(monkeypatch):
    """A handled exception that isn't itself reconnectable (falls through to the bottom of
    invoke_cli_with_error_handling()) must also fail the process, not just log a one-liner."""
    from pymobiledevice3.exceptions import NotPairedError

    def raise_not_paired(*args, **kwargs):
        raise NotPairedError()

    monkeypatch.setattr(__main__, "app", raise_not_paired)
    monkeypatch.setattr(__main__, "RECONNECT", False)

    assert __main__.main() == __main__.ExitCode.ERROR


def test_rsd_retry_is_announced_as_info_not_a_warning(monkeypatch, caplog, no_transport_env):
    """Retrying over a tunnel is the normal path for developer commands on iOS 17+, so it must not
    read as a problem."""
    calls = []

    def needs_rsd_once(*args, **kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise RSDRequiredError("TARGET-UDID", "27.2")

    monkeypatch.setattr(__main__, "app", needs_rsd_once)
    monkeypatch.setattr(__main__, "RECONNECT", False)
    monkeypatch.delenv(cli_common.UDID_ENV_VAR, raising=False)
    monkeypatch.setenv(cli_common.FORCE_TUNNEL_ENV_VAR, "")

    with caplog.at_level(logging.INFO, logger=__main__.logger.name):
        assert __main__.main() == __main__.ExitCode.SUCCESS

    assert len(calls) == 2
    retry = [record for record in caplog.records if record.message.startswith("Trying again over")]
    assert [record.levelno for record in retry] == [logging.INFO]


def test_app_returning_without_raising_is_a_success(monkeypatch):
    """A command that returns without raising (a real Typer app instead exits earlier via its
    own SystemExit(0)) must still resolve to ExitCode.SUCCESS."""
    monkeypatch.setattr(__main__, "app", lambda *args, **kwargs: None)
    monkeypatch.setattr(__main__, "RECONNECT", False)

    assert __main__.main() == __main__.ExitCode.SUCCESS


def test_tunneld_device_not_found_names_the_tunneld_instance(monkeypatch):
    """The tunneld lookup must say which tunneld was queried, on top of the `udid` member."""
    import asyncio

    from pymobiledevice3.cli import cli_common
    from pymobiledevice3.exceptions import DeviceNotFoundError

    class _FakeRsd:
        udid = "OTHER-UDID"

        async def close(self):
            pass

    async def fake_get_tunneld_devices(address, bridge=None):
        return [_FakeRsd()]

    async def no_tunnel_under_that_key(udid, address, bridge=None):
        return None

    monkeypatch.setattr(cli_common, "get_tunneld_devices", fake_get_tunneld_devices)
    monkeypatch.setattr(cli_common, "get_tunneld_device_by_udid", no_tunnel_under_that_key)

    # A private loop, not asyncio.run: its cleanup unsets the main-thread event loop and breaks
    # later sync tests on Python 3.9 (see _patch_isolated_asyncio_run above).
    loop = asyncio.new_event_loop()
    try:
        with pytest.raises(DeviceNotFoundError) as exc_info:
            loop.run_until_complete(cli_common._tunneld("TARGET-UDID:1234"))
    finally:
        loop.close()

    assert exc_info.value.udid == "TARGET-UDID"
    assert str(exc_info.value) == ("Device not found: tunneld (127.0.0.1:1234) serves no tunnel for udid TARGET-UDID")


def test_tunneld_finds_a_wifi_tunnel_by_its_pairing_identifier(monkeypatch):
    """tunneld keys a Wi-Fi tunnel by the pairing identifier, while its RSD reports the device UDID."""
    import asyncio

    asked = []

    async def get_tunneld_device_by_udid(udid, address, bridge=None):
        asked.append(udid)
        return "rsd-under-key" if udid == "PAIRING-ID" else None

    async def every_tunnel(address, bridge=None):
        raise AssertionError("a tunnel found by its key needs no listing")

    monkeypatch.setattr(cli_common, "get_tunneld_device_by_udid", get_tunneld_device_by_udid)
    monkeypatch.setattr(cli_common, "get_tunneld_devices", every_tunnel)

    loop = asyncio.new_event_loop()
    try:
        assert loop.run_until_complete(cli_common._tunneld("PAIRING-ID")) == "rsd-under-key"
    finally:
        loop.close()
    assert asked == ["PAIRING-ID"]


def test_native_tunnel_device_not_found_is_reconnectable(monkeypatch):
    """The native tunnel's "no such device" error is both a DeviceNotFoundError and a native-path
    failure; it must be handled as the former (reconnectable, keeps its explanatory message)."""
    from pymobiledevice3.remote.native_tunnel import _RemotePairingDeviceNotFoundError

    def raise_not_found(*args, **kwargs):
        raise _RemotePairingDeviceNotFoundError(
            "X", "Device not found: remotepairingd reported no device matching udid X"
        )

    monkeypatch.setattr(__main__, "app", raise_not_found)
    assert __main__.invoke_cli_with_error_handling() == (__main__.ExitCode.ERROR, True)


def test_reconnect_reuses_interactively_selected_device(monkeypatch):
    """When the device was chosen at the interactive prompt (no --udid on argv/env), `--reconnect`
    must wait for and re-target that same device, not whichever device appears first."""
    import os

    from pymobiledevice3.cli import cli_common

    _patch_isolated_asyncio_run(monkeypatch)

    captured: dict[str, str] = {}

    async def fake_retry_create_using_usbmux(*args, **kwargs):
        captured.update(kwargs)

        class _FakeLockdown:
            async def close(self) -> None:
                pass

        return _FakeLockdown()

    invocations = iter([(__main__.ExitCode.ERROR, True), (__main__.ExitCode.SUCCESS, False)])
    monkeypatch.setattr(__main__, "invoke_cli_with_error_handling", lambda: next(invocations))
    monkeypatch.setattr(__main__, "RECONNECT", True)
    monkeypatch.setattr(__main__, "retry_create_using_usbmux", fake_retry_create_using_usbmux)
    monkeypatch.setattr(sys, "argv", ["pymobiledevice3", "--reconnect", "afc", "webdav"])
    monkeypatch.setattr(os, "environ", dict(os.environ))  # isolate env mutations done by main()
    os.environ.pop(cli_common.UDID_ENV_VAR, None)
    monkeypatch.setattr(cli_common, "_resolved_udid", "PROMPTED-UDID")  # as recorded on dependency resolution

    __main__.main()

    assert captured.get("serial") == "PROMPTED-UDID"
    # Stamped so the re-invocation resolves the same device instead of prompting/auto-picking.
    assert os.environ[cli_common.UDID_ENV_VAR] == "PROMPTED-UDID"


def test_reconnect_waits_for_a_tunnel_device_in_tunneld_not_on_usbmux(monkeypatch):
    """Over Wi-Fi a --tunnel device never appears on usbmux: waiting for it there would never end."""
    waited_for = []

    async def fake_wait_for_tunneld_device(tunnel: str) -> None:
        waited_for.append(tunnel)

    async def usbmux_must_not_be_asked(*args, **kwargs):
        raise AssertionError("waited on usbmux for a --tunnel device")

    invocations = iter([(__main__.ExitCode.ERROR, True), (__main__.ExitCode.SUCCESS, False)])
    monkeypatch.setattr(__main__, "invoke_cli_with_error_handling", lambda: next(invocations))
    monkeypatch.setattr(__main__, "RECONNECT", True)
    monkeypatch.setattr(__main__, "retry_create_using_usbmux", usbmux_must_not_be_asked)
    monkeypatch.setattr(cli_common, "wait_for_tunneld_device", fake_wait_for_tunneld_device)
    monkeypatch.setattr(cli_common, "_resolved_tunnel", "TARGET-UDID:1234")  # as recorded on dependency resolution
    monkeypatch.delenv(cli_common.REMOTEPAIRING_ENV_VAR, raising=False)
    monkeypatch.setattr(sys, "argv", ["pymobiledevice3", "--reconnect", "developer", "dvt", "ls", "/"])

    assert __main__.main() == __main__.ExitCode.SUCCESS

    assert waited_for == ["TARGET-UDID:1234"]


async def test_the_tunneld_wait_polls_until_the_device_is_served(monkeypatch):
    class _FakeRsd:
        closed = False

        async def close(self) -> None:
            self.closed = True

    rsd = _FakeRsd()
    answers = iter([NoDeviceConnectedError(), DeviceNotFoundError("TARGET-UDID"), TunneldConnectionError(), rsd])

    async def fake_tunneld(tunnel):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(cli_common, "_tunneld", fake_tunneld)
    monkeypatch.setattr(cli_common, "RECONNECT_RETRY_INTERVAL_SECONDS", 0)

    await asyncio.wait_for(cli_common.wait_for_tunneld_device("TARGET-UDID"), 5.0)

    # Served again, and the connection the check made is released.
    assert rsd.closed
    assert next(answers, None) is None


def test_service_provider_dependency_records_resolved_udid(monkeypatch):
    """Dependency resolution must record which device it picked, for `--reconnect` to reuse."""
    from pymobiledevice3.cli import cli_common

    class _FakeProvider:
        udid = "RESOLVED-UDID"

    async def fake_create_using_usbmux(*args, **kwargs):
        return _FakeProvider()

    monkeypatch.setattr(cli_common, "create_using_usbmux", fake_create_using_usbmux)
    monkeypatch.setattr(cli_common, "_resolved_udid", None)

    provider = cli_common.any_service_provider_dependency(
        rsd_service_provider=None, mobdev2=False, usbmux=None, udid="RESOLVED-UDID"
    )

    assert provider is not None
    assert cli_common.resolved_udid() == "RESOLVED-UDID"


@pytest.mark.parametrize(
    "command,option",
    [
        ("lockdown wifi-connections", "--state"),
        ("lockdown assistive-touch", "--state"),
        ("lockdown get", "--domain"),
        ("lockdown get", "--key"),
        ("lockdown set", "--domain"),
        ("lockdown set", "--key"),
        ("lockdown unpair", "--host-id"),
        ("lockdown device-name", "--new-name"),
        ("diagnostics mg", "--keys"),
        ("power-assertion", "--details"),
        ("crash pull", "--remote-file"),
        ("crash ls", "--remote-file"),
        ("crash watch", "--name"),
        ("developer dvt simulate-location play", "--timing-randomness-range"),
        ("webinspector js-shell", "--url"),
        ("profile cloud-configuration", "--config"),
        ("profile set-wifi-power", "--state"),
    ],
)
def test_optional_argument_is_positional(command, option):
    """Regression: the Typer migration turned optional click arguments into options (e.g. `--state`)."""
    runner = CliRunner()
    # Wide enough that rich does not truncate a long option name like `--timing-randomness-range`
    result = runner.invoke(__main__.app, [*command.split(), "--help"], env={"COLUMNS": "200"})

    assert result.exit_code == 0
    # Rich interleaves ANSI codes inside option names and wraps text in panel borders
    output = " ".join(ANSI_ESCAPE.sub("", result.output).replace("│", " ").split())
    assert "Arguments" in output
    assert option not in output


def _all_commands(command: Any, path: tuple[str, ...]) -> Iterator[tuple[tuple[str, ...], Any]]:
    yield path, command
    for name, subcommand in getattr(command, "commands", {}).items():
        yield from _all_commands(subcommand, (*path, name))


@pytest.mark.parametrize("group", __main__.CLI_GROUPS.keys())
def test_help_off_a_terminal_is_plain_and_names_every_option(monkeypatch, group):
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    root = typer.main.get_command(__main__.app)
    assert isinstance(root, TyperGroup)
    for path, command in _all_commands(root.get_command(None, group), (group,)):  # pyright: ignore[reportArgumentType]
        result = CliRunner().invoke(__main__.app, [*path, "--help"])

        assert result.exit_code == 0
        assert "│" not in result.output
        words = set(re.split(r"[\s,]+", result.output))
        for param in command.params:
            if param.param_type_name == "option" and not param.hidden:
                assert words.issuperset([*param.opts, *param.secondary_opts]), path


def test_help_off_a_terminal_keeps_whole_summaries_and_sections(monkeypatch):
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    result = CliRunner().invoke(__main__.app, ["--help"])
    assert 'companion        List paired "companion" devices (e.g. an Apple Watch).\n' in result.output

    sections = re.findall(r"^(\S.*):$", CliRunner().invoke(__main__.app, ["apps", "pull", "--help"]).output, re.M)
    assert sections == ["Arguments", "Options", "Device Options"]


def test_help_for_lack_of_arguments_off_a_terminal_is_on_stdout(monkeypatch):
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    result = CliRunner().invoke(__main__.app, ["syslog"])
    assert result.stdout.startswith("Usage: ")


@pytest.mark.parametrize("on_terminal", [True, False])
def test_help_is_rich_on_a_terminal_or_when_forced(monkeypatch, on_terminal):
    monkeypatch.setattr(__main__, "isatty", lambda: on_terminal)
    if on_terminal:
        monkeypatch.delenv("FORCE_COLOR", raising=False)
    else:
        monkeypatch.setenv("FORCE_COLOR", "1")
    assert "│" in CliRunner().invoke(__main__.app, ["syslog", "live", "--help"]).output


class _FakeLockdown:
    udid = "FAKE-UDID"

    def __init__(self):
        self.calls = []

    async def get_value(self, domain=None, key=None):
        self.calls.append(("get_value", domain, key))
        return 87

    async def set_value(self, value, domain=None, key=None):
        self.calls.append(("set_value", value, domain, key))
        return {}


@pytest.fixture
def no_transport_env(monkeypatch):
    """Keep a tunnel or userspace setting from the developer's shell from routing these tests to a real device."""
    from pymobiledevice3.cli import cli_common

    for var in (
        cli_common.TUNNEL_ENV_VAR,
        cli_common.USERSPACE_ENV_VAR,
        cli_common.NATIVE_ENV_VAR,
        cli_common.FORCE_TUNNEL_ENV_VAR,
    ):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def fake_lockdown(monkeypatch, no_transport_env):
    """Resolve the device dependency of a command run with `--udid FAKE-UDID` to a fake."""
    from pymobiledevice3.cli import cli_common

    provider = _FakeLockdown()

    async def fake_create_using_usbmux(*args, **kwargs):
        return provider

    monkeypatch.setattr(cli_common, "create_using_usbmux", fake_create_using_usbmux)
    monkeypatch.setattr(cli_common, "_resolved_udid", None)
    return provider


def test_lockdown_get_takes_domain_and_key_positionally(fake_lockdown):
    result = CliRunner().invoke(
        __main__.app,
        ["lockdown", "get", "com.apple.mobile.battery", "BatteryCurrentCapacity", "--udid", "FAKE-UDID"],
    )

    assert result.exit_code == 0, result.output
    assert fake_lockdown.calls == [("get_value", "com.apple.mobile.battery", "BatteryCurrentCapacity")]
    assert result.stdout.strip() == "87"


def test_lockdown_set_keeps_the_click_argument_order(fake_lockdown):
    result = CliRunner().invoke(
        __main__.app,
        ["lockdown", "set", "True", "com.apple.mobile.wireless_lockdown", "EnableWifiDebugging", "--udid", "FAKE-UDID"],
    )

    assert result.exit_code == 0, result.output
    assert fake_lockdown.calls == [("set_value", True, "com.apple.mobile.wireless_lockdown", "EnableWifiDebugging")]


@pytest.mark.parametrize(
    "keys,expected",
    [([], None), (["ProductType", "BuildVersion"], ["ProductType", "BuildVersion"])],
)
def test_diagnostics_mg_takes_keys_positionally(monkeypatch, fake_lockdown, keys, expected):
    from pymobiledevice3.cli import diagnostics

    queried = []

    class _FakeDiagnosticsService:
        def __init__(self, lockdown):
            pass

        async def mobilegestalt(self, keys=None):
            queried.append(keys)
            return {}

    monkeypatch.setattr(diagnostics, "DiagnosticsService", _FakeDiagnosticsService)

    result = CliRunner().invoke(__main__.app, ["diagnostics", "mg", *keys, "--udid", "FAKE-UDID"])

    assert result.exit_code == 0, result.output
    assert queried == [expected]


def test_mounter_query_nonce_does_not_require_an_image_type(monkeypatch, fake_lockdown):
    from pymobiledevice3.cli import mounter

    queried = []
    closed = []

    class _FakeMobileImageMounterService:
        def __init__(self, lockdown):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc_info):
            closed.append(True)

        async def query_nonce(self, personalized_image_type=None):
            queried.append(personalized_image_type)
            return b"\x01\x02"

    monkeypatch.setattr(mounter, "MobileImageMounterService", _FakeMobileImageMounterService)

    result = CliRunner().invoke(__main__.app, ["mounter", "query-nonce", "--udid", "FAKE-UDID"])

    assert result.exit_code == 0, result.output
    assert queried == [None]
    assert closed == [True]


def test_core_device_read_file_prints_to_stdout_without_output(monkeypatch, no_transport_env):
    from pymobiledevice3.cli import cli_common
    from pymobiledevice3.cli.developer import core_device

    class _FakeRsd:
        udid = "FAKE-UDID"

        def __init__(self, address, handshake_uuid=None):
            pass

        async def connect(self):
            pass

    class _FakeFileServiceService:
        def __init__(self, rsd, domain, identifier=""):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def retrieve_file(self, path):
            return b"file contents"

    monkeypatch.setattr(cli_common, "RemoteServiceDiscoveryService", _FakeRsd)
    monkeypatch.setattr(core_device, "FileServiceService", _FakeFileServiceService)

    result = CliRunner().invoke(
        __main__.app,
        ["developer", "core-device", "read-file", "temporary", "hello.txt", "--rsd", "127.0.0.1", "1"],
    )

    assert result.exit_code == 0, result.output
    assert result.stdout.strip() == "file contents"


def test_main_escapes_characters_the_console_encoding_cannot_represent(monkeypatch):
    # Windows consoles frequently expose a cp1252 stdout; device-supplied text (syslog lines,
    # process names) can carry code points outside it. Strict encoding turned that into a
    # UnicodeEncodeError deep inside print() (issue #1942).
    stdout_bytes = io.BytesIO()
    stderr_bytes = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(stdout_bytes, encoding="cp1252", errors="strict"))
    monkeypatch.setattr(sys, "stderr", io.TextIOWrapper(stderr_bytes, encoding="cp1252", errors="strict"))

    __main__.tolerate_unencodable_output()

    print("syslog \U0001f600 line")
    print("stderr ✅ line", file=sys.stderr)
    sys.stdout.flush()
    sys.stderr.flush()

    # Windows text streams write \r\n; the line ending is not what this test is about.
    assert stdout_bytes.getvalue().replace(b"\r\n", b"\n") == b"syslog \\U0001f600 line\n"
    assert stderr_bytes.getvalue().replace(b"\r\n", b"\n") == b"stderr \\u2705 line\n"


@pytest.mark.parametrize(
    "command",
    [["afc", "shell"], ["crash", "shell"], ["apps", "afc", "com.example.app"]],
    ids=["afc-shell", "crash-shell", "apps-afc"],
)
def test_shell_tool_option_rejects_a_missing_host_tool_before_connecting(command: list[str]) -> None:
    result = CliRunner().invoke(__main__.app, [*command, "--tool", "pymobiledevice3-no-such-tool"])
    assert result.exit_code == 2, result.output
    assert "pymobiledevice3-no-such-tool: no such host tool" in ANSI_ESCAPE.sub("", result.output)
    assert "Traceback" not in result.output


def test_number_range_limits_a_parameter() -> None:
    result = CliRunner().invoke(__main__.app, ["usbmux", "forward", "0", "1"])
    assert result.exit_code == 2
    assert "Invalid value for" in result.output  # worded differently before and after Typer 0.34
    assert cli_common.number_range(ge=0) == {cli_common._RANGE_NAMES[0]: 0}
