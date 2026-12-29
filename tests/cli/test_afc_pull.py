from pathlib import Path
from typing import Any, cast

import pytest

from pymobiledevice3.cli import afc as afc_cli
from pymobiledevice3.cli import apps as apps_cli
from pymobiledevice3.exceptions import AfcException, AfcFileNotFoundError
from pymobiledevice3.lockdown_service_provider import LockdownServiceProvider
from pymobiledevice3.services.afc import AfcError, AfcService

pytestmark = [pytest.mark.cli]

LOCKDOWN = cast(LockdownServiceProvider, object())
CONTENTS = bytes(range(256)) + b"\r\n\x00\n"  # what a text stream would change


class _FakeAfc(AfcService):
    """A device with one file and one directory."""

    def __init__(self, lockdown: object) -> None:
        pass

    async def __aenter__(self) -> Any:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        return None

    async def stat(self, filename: str) -> dict[str, Any]:
        if filename == "Documents":
            return {"st_ifmt": "S_IFDIR", "st_size": 64}
        if filename == "Documents/file.bin":
            return {"st_ifmt": "S_IFREG", "st_size": len(CONTENTS)}
        raise AfcFileNotFoundError(f"No such file: {filename}", AfcError.OBJECT_NOT_FOUND, filename)

    async def fopen(self, filename: str, mode: str = "r") -> int:
        return 1

    async def fread(self, handle: int, sz: int) -> bytes:
        return CONTENTS[:sz]

    async def fclose(self, handle: int) -> bytes:
        return b""


@pytest.fixture(params=["afc", "apps"])
def pull(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    monkeypatch.chdir(tmp_path)
    if request.param == "afc":
        monkeypatch.setattr(afc_cli, "AfcService", _FakeAfc)
        return lambda remote_file: afc_cli.afc_pull(LOCKDOWN, remote_file, Path("-"))

    class _FakeHouseArrest:
        @staticmethod
        async def create(lockdown: object, bundle_id: str, documents_only: bool) -> _FakeAfc:
            return _FakeAfc(lockdown)

    monkeypatch.setattr(apps_cli, "HouseArrestService", _FakeHouseArrest)
    return lambda remote_file: apps_cli.pull(LOCKDOWN, "com.example.app", remote_file, Path("-"))


def test_pull_to_dash_writes_the_file_to_stdout_as_is(
    pull: Any, capsysbinary: pytest.CaptureFixture[bytes], tmp_path: Path
) -> None:
    pull("Documents/file.bin")

    assert capsysbinary.readouterr().out == CONTENTS
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("remote_file", "error"),
    [("Documents", "Not a regular file: Documents"), ("missing", "No such file: missing")],
)
def test_pull_to_dash_of_anything_but_a_file_fails(
    pull: Any, capsysbinary: pytest.CaptureFixture[bytes], remote_file: str, error: str
) -> None:
    with pytest.raises(AfcException, match=error):
        pull(remote_file)

    assert capsysbinary.readouterr().out == b""
