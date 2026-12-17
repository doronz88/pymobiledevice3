import asyncio
import ctypes
import plistlib
import socket
import sqlite3
import struct
import time
from collections.abc import Iterable, Iterator
from contextlib import asynccontextmanager, closing
from datetime import datetime, timezone
from pathlib import Path
from ssl import SSLEOFError
from unittest.mock import AsyncMock, Mock, call

import pytest
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap

from pymobiledevice3.exceptions import (
    AfcFileNotFoundError,
    BackupFilterPasswordRequiredError,
    ConnectionFailedError,
    ConnectionTerminatedError,
    InvalidBackupError,
    InvalidBackupPasswordError,
    NotEnoughDiskSpaceError,
    PyMobileDevice3Exception,
)
from pymobiledevice3.lockdown import LockdownClient
from pymobiledevice3.service_connection import ServiceConnection
from pymobiledevice3.services.device_link import (
    PURGE_DISK_SPACE_ERROR,
    PURGE_DISK_SPACE_ERROR_STRING,
    PURGE_REQUEST_OVERSHOOT,
    DeviceLink,
)
from pymobiledevice3.services.mobilebackup2 import (
    BACKUP_OBSERVED_NOTIFICATIONS,
    BACKUP_SELECTIONS,
    NP_LOCAL_AUTH_DISMISSED,
    NP_LOCAL_AUTH_PRESENTED,
    NP_SYNC_CANCEL_REQUEST,
    RESTORE_APPLICATIONS_PATH,
    BackupFile,
    Mobilebackup2Service,
)

PASSWORD = "1234"


def ignore_connection_errors(f):
    """
    The device may become unresponsive for a short while after changing the password settings and reject
    incoming connections at different stages
    """

    async def _wrapper(*args, **kwargs):
        while True:
            try:
                await f(*args, **kwargs)
                break
            except (
                SSLEOFError,
                ConnectionTerminatedError,
                OSError,
                ConnectionFailedError,
            ):
                time.sleep(1)

    return _wrapper


@ignore_connection_errors
async def change_password(lockdown: LockdownClient, old: str = "", new: str = "") -> None:
    async with Mobilebackup2Service(lockdown) as service:
        await service.change_password(old=old, new=new)


@ignore_connection_errors
async def backup(lockdown: LockdownClient, backup_directory: Path) -> None:
    async with Mobilebackup2Service(lockdown) as service:
        await service.backup(full=True, backup_directory=backup_directory)


@pytest.mark.filterwarnings("ignore::UserWarning")
@pytest.mark.asyncio
async def test_backup(lockdown: LockdownClient, tmp_path: Path) -> None:
    await backup(lockdown, tmp_path)


@pytest.mark.filterwarnings("ignore::UserWarning")
@pytest.mark.asyncio
async def test_encrypted_backup(lockdown: LockdownClient, tmp_path: Path) -> None:
    await change_password(lockdown, new=PASSWORD)
    try:
        await backup(lockdown, tmp_path)
    finally:
        await change_password(lockdown, old=PASSWORD)

    async with Mobilebackup2Service(lockdown) as service:
        assert "encrypted=1" in await service.info(backup_directory=tmp_path, password=PASSWORD)
    async with Mobilebackup2Service(lockdown) as service:
        assert "HomeDomain" in await service.list(backup_directory=tmp_path, password=PASSWORD)
    async with Mobilebackup2Service(lockdown) as service:
        with pytest.raises(InvalidBackupPasswordError):
            await service.info(backup_directory=tmp_path, password=PASSWORD + "x")


def _write_backup_metadata(device_directory: Path, encrypted: bool) -> None:
    device_directory.mkdir(parents=True)
    manifest = {"IsEncrypted": encrypted, "ManifestKey": b"wrapped", "BackupKeyBag": b"keybag"}
    (device_directory / "Manifest.plist").write_bytes(plistlib.dumps(manifest))
    (device_directory / "Manifest.db").write_bytes(b"ciphertext")
    (device_directory / "Info.plist").write_bytes(b"info")
    (device_directory / "Status.plist").write_bytes(b"status")
    (device_directory / "ab").mkdir()


@pytest.mark.parametrize("encrypted,password", [(False, PASSWORD), (True, ""), (False, "")])
def test_manifest_readable_backup_is_the_backup_itself_without_decryption(
    tmp_path: Path, encrypted: bool, password: str
) -> None:
    _write_backup_metadata(tmp_path / "udid", encrypted)

    with Mobilebackup2Service._manifest_readable_backup(tmp_path, "udid", password) as readable:
        assert readable == tmp_path


def test_manifest_readable_backup_decrypts_manifest_into_temporary_copy(monkeypatch, tmp_path: Path) -> None:
    device_directory = tmp_path / "udid"
    _write_backup_metadata(device_directory, encrypted=True)

    def decrypt(source: Path, password: str, destination: Path) -> bytes:
        assert (source, password) == (device_directory, PASSWORD)
        destination.write_bytes(b"plaintext")
        return b"key"

    monkeypatch.setattr(Mobilebackup2Service, "_decrypt_backup_manifest_db", staticmethod(decrypt))

    with Mobilebackup2Service._manifest_readable_backup(tmp_path, "udid", PASSWORD) as readable:
        assert readable != tmp_path
        assert sorted(path.name for path in (readable / "udid").iterdir()) == [
            "Info.plist",
            "Manifest.db",
            "Manifest.plist",
            "Status.plist",
        ]
        assert (readable / "udid" / "Manifest.db").read_bytes() == b"plaintext"
        assert plistlib.loads((readable / "udid" / "Manifest.plist").read_bytes()) == {
            "IsEncrypted": False,
            "BackupKeyBag": b"keybag",
        }
        assert (readable / "udid" / "Info.plist").read_bytes() == b"info"

    assert not readable.exists()
    assert (device_directory / "Manifest.db").read_bytes() == b"ciphertext"
    assert plistlib.loads((device_directory / "Manifest.plist").read_bytes())["IsEncrypted"] is True


def test_manifest_readable_backup_rejects_wrong_password(monkeypatch, tmp_path: Path) -> None:
    _write_backup_metadata(tmp_path / "udid", encrypted=True)
    monkeypatch.setattr(
        Mobilebackup2Service, "_decrypt_backup_manifest_db", staticmethod(Mock(side_effect=InvalidUnwrap()))
    )

    with (
        pytest.raises(InvalidBackupPasswordError),
        Mobilebackup2Service._manifest_readable_backup(tmp_path, "udid", PASSWORD),
    ):
        pass


def test_resolve_backup_selection_sms() -> None:
    rules = Mobilebackup2Service.resolve_backup_selection(["sms"])

    assert len(rules) == 1
    assert rules[0].matches_device_name("HomeDomain/Library/SMS/sms.db")
    assert rules[0].matches_device_name("HomeDomain-Library/SMS/sms.db")
    assert rules[0].matches_device_name("/.b/6/Library/SMS/sms.db")


def test_backup_selection_presets_include_contacts_call_history_and_bookmarks() -> None:
    assert {"contacts", "call_history", "bookmarks", "messages"} <= set(BACKUP_SELECTIONS)


def test_messages_selection_includes_database_and_attachment_tree() -> None:
    callback = Mobilebackup2Service.selection_filter_callback(
        Mobilebackup2Service.resolve_backup_selection(["messages"])
    )

    assert callback(BackupFile(device_name="/.ba/mobile/Library/SMS/sms.db"))
    assert callback(BackupFile(device_name="/.ba/mobile/Library/SMS/Attachments/12/02/attachment.mov"))
    assert callback(BackupFile(domain="HomeDomain", relative_path="Library/SMS/sms.db"))
    assert callback(
        BackupFile(
            domain="MediaDomain",
            relative_path="Library/SMS/Attachments/12/02/attachment.mov",
        )
    )
    assert callback(BackupFile(domain="MediaDomain", relative_path="Library/SMS/StickerCache/sticker.heic"))
    assert not callback(BackupFile(domain="HomeDomain", relative_path="Library/Notes/notes.sqlite"))


def test_regex_filter_callback_matches_upload_and_manifest_forms() -> None:
    callback = Mobilebackup2Service.regex_filter_callback([r"\.(plist|db|db-wal|sqlitedb)$"])

    assert callback(BackupFile(device_name="HomeDomain-Library/Preferences/com.apple.PeoplePicker.plist"))
    assert callback(BackupFile(device_name="HomeDomain-Library/SMS/sms.db"))
    assert callback(BackupFile(domain="HomeDomain", relative_path="Library/Safari/Bookmarks.db-wal"))
    assert callback(BackupFile(domain="HomeDomain", relative_path="Library/AddressBook/AddressBook.sqlitedb"))
    assert not callback(BackupFile(domain="HomeDomain", relative_path="Library/Notes/NotesV7.store"))


def test_combine_filter_callbacks_matches_when_any_callback_matches() -> None:
    preset_callback = Mobilebackup2Service.selection_filter_callback(
        Mobilebackup2Service.resolve_backup_selection(["sms"])
    )
    regex_callback = Mobilebackup2Service.regex_filter_callback([r"\.plist$"])
    callback = Mobilebackup2Service.combine_filter_callbacks(preset_callback, regex_callback)

    assert callback is not None
    assert callback(BackupFile(device_name="HomeDomain-Library/SMS/sms.db"))
    assert callback(BackupFile(device_name="HomeDomain-Library/Preferences/com.apple.Preferences.plist"))
    assert not callback(BackupFile(device_name="HomeDomain-Library/Notes/NotesV7.store"))


def test_selection_filter_callback_matches_upload_and_manifest_forms() -> None:
    callback = Mobilebackup2Service.selection_filter_callback(Mobilebackup2Service.resolve_backup_selection(["sms"]))

    assert callback(BackupFile(device_name="/.b/6/Library/SMS/sms.db"))
    assert callback(BackupFile(domain="HomeDomain", relative_path="Library/SMS/sms.db"))
    assert not callback(BackupFile(domain="HomeDomain", relative_path="Library/Notes/notes.sqlite"))


def test_should_preserve_backup_file_keeps_metadata() -> None:
    assert Mobilebackup2Service.should_preserve_backup_file("Manifest.db", "ignored", None)


def test_should_do_full_backup_when_incremental_metadata_is_missing(tmp_path: Path) -> None:
    assert Mobilebackup2Service._should_do_full_backup(False, tmp_path) is True


def test_should_do_incremental_backup_when_metadata_exists(tmp_path: Path) -> None:
    for filename in ("Manifest.plist", "Manifest.db", "Status.plist"):
        (tmp_path / filename).write_text("data")

    assert Mobilebackup2Service._should_do_full_backup(False, tmp_path) is False


def test_should_do_full_backup_when_incremental_metadata_is_empty(tmp_path: Path) -> None:
    (tmp_path / "Manifest.plist").write_text("")
    (tmp_path / "Manifest.db").write_text("data")
    (tmp_path / "Status.plist").write_text("data")

    assert Mobilebackup2Service._should_do_full_backup(False, tmp_path) is True


def test_should_do_full_backup_only_when_explicit_if_manifest_exists(tmp_path: Path) -> None:
    for filename in ("Manifest.plist", "Manifest.db", "Status.plist"):
        (tmp_path / filename).write_text("data")

    assert Mobilebackup2Service._should_do_full_backup(True, tmp_path) is True
    assert Mobilebackup2Service._should_do_full_backup(False, tmp_path) is False
    assert Mobilebackup2Service._should_do_full_backup(False, tmp_path, patch_manifest=True) is True


@pytest.mark.asyncio
async def test_patch_encrypted_manifest_requires_password(tmp_path: Path) -> None:
    lockdown = Mock(udid="device")
    service = Mobilebackup2Service(lockdown)
    service.get_will_encrypt = AsyncMock(return_value=True)

    with pytest.raises(BackupFilterPasswordRequiredError):
        await service.backup(
            backup_directory=tmp_path,
            filter_callback=lambda _file: True,
            patch_manifest=True,
        )


@pytest.mark.asyncio
async def test_observe_backup_notifications_registers_passcode_and_backup_notifications() -> None:
    notification_proxy = Mock()
    notification_proxy.notify_register_dispatch = AsyncMock()

    service = object.__new__(Mobilebackup2Service)
    await service._observe_backup_notifications(notification_proxy)

    notification_proxy.notify_register_dispatch.assert_has_awaits([
        call(notification) for notification in BACKUP_OBSERVED_NOTIFICATIONS
    ])


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [True, False])
async def test_set_cloud_backup_sends_enable_cloud_backup(tmp_path: Path, enabled: bool) -> None:
    service = AsyncMock()
    service.recv_plist = AsyncMock(return_value=["DLMessageProcessMessage", {"ErrorCode": 0}])
    device_link = DeviceLink(service, tmp_path)

    @asynccontextmanager
    async def fake_device_link(_backup_directory: Path):
        yield device_link

    backup = object.__new__(Mobilebackup2Service)
    backup.lockdown = Mock(udid="UDID")
    backup.device_link = fake_device_link  # pyright: ignore[reportAttributeAccessIssue]
    await backup.set_cloud_backup(enabled)

    service.send_plist.assert_awaited_once_with([
        "DLMessageProcessMessage",
        {"MessageName": "EnableCloudBackup", "TargetIdentifier": "UDID", "CloudBackupState": enabled},
    ])


@pytest.mark.asyncio
@pytest.mark.parametrize("stale_request_exists", [True, False])
async def test_request_app_reinstall_removes_stale_request_when_skipping_apps(stale_request_exists: bool) -> None:
    """The device never deletes the request, so a skipped-apps restore must not inherit an earlier one."""
    afc = AsyncMock()
    afc.exists = AsyncMock(return_value=stale_request_exists)

    await Mobilebackup2Service._request_app_reinstall(afc, None)

    afc.exists.assert_awaited_once_with(RESTORE_APPLICATIONS_PATH)
    if stale_request_exists:
        afc.rm_single.assert_awaited_once_with(RESTORE_APPLICATIONS_PATH)
    else:
        afc.rm_single.assert_not_awaited()
    afc.set_file_contents.assert_not_awaited()


@pytest.mark.asyncio
async def test_request_app_reinstall_writes_backup_applications() -> None:
    afc = AsyncMock()
    applications = {"com.example.app": {"iTunesMetadata": b"metadata"}}

    await Mobilebackup2Service._request_app_reinstall(afc, applications)

    afc.makedirs.assert_awaited_once_with("/iTunesRestore")
    afc.set_file_contents.assert_awaited_once_with(RESTORE_APPLICATIONS_PATH, plistlib.dumps(applications))
    afc.rm_single.assert_not_awaited()


def test_log_backup_notification_surfaces_passcode_prompt_to_operator() -> None:
    service = object.__new__(Mobilebackup2Service)
    service.logger = Mock()

    service._log_backup_notification({"Name": NP_LOCAL_AUTH_PRESENTED})
    service._log_backup_notification({"Name": NP_LOCAL_AUTH_DISMISSED})
    service._log_backup_notification({"Name": NP_SYNC_CANCEL_REQUEST})

    service.logger.warning.assert_any_call("Please enter the device passcode to continue the backup")
    service.logger.info.assert_called_once_with("Device passcode prompt dismissed")
    service.logger.warning.assert_any_call("User has cancelled the backup process on the device")


def test_unback_with_pyiosbackup_replaces_existing_output(monkeypatch, tmp_path: Path) -> None:
    device_directory = tmp_path / "device"
    output_directory = tmp_path / "device.unback"
    device_directory.mkdir()
    output_directory.mkdir()
    (output_directory / "stale").write_text("old")
    observed = {}

    class FakeBackup:
        def unback(self, path):
            observed["path"] = Path(path)
            (Path(path) / "fresh").write_text("new")

    class FakeBackupFactory:
        @staticmethod
        def from_path(path, password=""):
            observed["backup_path"] = path
            observed["password"] = password
            return FakeBackup()

    monkeypatch.setattr("pymobiledevice3.services.mobilebackup2.Backup", FakeBackupFactory)

    result = Mobilebackup2Service.unback_with_pyiosbackup(device_directory, password=PASSWORD)

    assert result == output_directory
    assert observed == {
        "backup_path": device_directory,
        "password": PASSWORD,
        "path": output_directory,
    }
    assert not (output_directory / "stale").exists()
    assert (output_directory / "fresh").read_text() == "new"


def test_prune_backup_directory_keeps_only_selected_files(tmp_path: Path) -> None:
    device_directory = tmp_path / "device"
    device_directory.mkdir()
    manifest_db = device_directory / "Manifest.db"

    with closing(sqlite3.connect(manifest_db)) as connection:
        connection.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT)")
        connection.executemany(
            "INSERT INTO Files (fileID, domain, relativePath) VALUES (?, ?, ?)",
            [
                ("keep-sms", "HomeDomain", "Library/SMS/sms.db"),
                ("drop-notes", "HomeDomain", "Library/Notes/notes.sqlite"),
            ],
        )
        connection.commit()

    (device_directory / "Info.plist").write_text("")
    (device_directory / "Manifest.plist").write_text("")
    (device_directory / "Status.plist").write_text("")
    (device_directory / "keep-sms").write_text("sms")
    (device_directory / "drop-notes").write_text("notes")

    Mobilebackup2Service.prune_backup_directory(
        device_directory,
        Mobilebackup2Service.selection_filter_callback(Mobilebackup2Service.resolve_backup_selection(["sms"])),
    )

    with closing(sqlite3.connect(manifest_db)) as connection:
        rows = connection.execute("SELECT fileID, domain, relativePath FROM Files").fetchall()

    assert rows == [("keep-sms", "HomeDomain", "Library/SMS/sms.db")]
    assert (device_directory / "keep-sms").exists()
    assert not (device_directory / "drop-notes").exists()
    assert (device_directory / "Manifest.db").exists()


def test_prune_backup_directory_keeps_hashed_backup_file_layout(tmp_path: Path) -> None:
    device_directory = tmp_path / "device"
    device_directory.mkdir()
    manifest_db = device_directory / "Manifest.db"
    keep_file_id = "3d0d7e5fb2ce288813306e4d4636395e047a3d28"
    drop_file_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    with closing(sqlite3.connect(manifest_db)) as connection:
        connection.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT)")
        connection.executemany(
            "INSERT INTO Files (fileID, domain, relativePath) VALUES (?, ?, ?)",
            [
                (keep_file_id, "HomeDomain", "Library/SMS/sms.db"),
                (drop_file_id, "HomeDomain", "Library/Notes/notes.sqlite"),
            ],
        )
        connection.commit()

    (device_directory / "Info.plist").write_text("")
    (device_directory / "Manifest.plist").write_text("")
    (device_directory / "Status.plist").write_text("")
    keep_path = device_directory / keep_file_id[:2] / keep_file_id
    keep_path.parent.mkdir()
    keep_path.write_text("sms")
    drop_path = device_directory / drop_file_id[:2] / drop_file_id
    drop_path.parent.mkdir()
    drop_path.write_text("notes")

    Mobilebackup2Service.prune_backup_directory(
        device_directory,
        Mobilebackup2Service.selection_filter_callback(Mobilebackup2Service.resolve_backup_selection(["sms"])),
    )

    assert keep_path.exists()
    assert not drop_path.exists()


@pytest.mark.asyncio
async def test_device_link_purge_disk_space_answers_instead_of_aborting(tmp_path: Path) -> None:
    """A purge request is answered like Apple's host does, not turned into a fatal error."""
    service = AsyncMock()
    device_link = DeviceLink(service, tmp_path)

    await device_link.purge_disk_space(["DLMessagePurgeDiskSpace", 42 * 1024, 1])

    service.send_plist.assert_awaited_once_with([
        "DLMessageStatusResponse",
        ctypes.c_uint64(PURGE_DISK_SPACE_ERROR).value,
        PURGE_DISK_SPACE_ERROR_STRING,
        0,
    ])


@pytest.mark.asyncio
async def test_device_link_dl_loop_survives_purge_disk_space(tmp_path: Path) -> None:
    """The device gets to report its own outcome after a purge request."""
    service = AsyncMock()
    service.recv_plist = AsyncMock(
        side_effect=[
            ["DLMessagePurgeDiskSpace", 42 * 1024, 1],
            ["DLMessageProcessMessage", {"ErrorCode": 0, "Content": "done"}],
        ]
    )
    device_link = DeviceLink(service, tmp_path)

    assert await device_link.dl_loop() == "done"


@pytest.mark.asyncio
async def test_device_link_purge_disk_space_derives_requirement(tmp_path: Path) -> None:
    """CACHE_DELETE_AMOUNT is turned back into the free space the device actually demands.

    Real figures from an iPhone18,4 on iOS 26.6.1: reporting 1,000,000 bytes drew a request for
    2,335,105,975, and the device's own log put the threshold at 54,404,599 + 128 MiB.
    """
    service = AsyncMock()
    device_link = DeviceLink(service, tmp_path)
    device_link._reported_free_space = 1_000_000

    await device_link.purge_disk_space(["DLMessagePurgeDiskSpace", 2_335_105_975, 4])

    assert device_link._required_free_space == 54_404_599 + 0x8000000


@pytest.mark.asyncio
async def test_device_link_purge_disk_space_ignores_implausible_amount(tmp_path: Path) -> None:
    """An amount below the 2 GiB overshoot means the model no longer holds, so derive nothing."""
    service = AsyncMock()
    device_link = DeviceLink(service, tmp_path)
    device_link._reported_free_space = 1_000_000

    await device_link.purge_disk_space(["DLMessagePurgeDiskSpace", PURGE_REQUEST_OVERSHOOT - 1, 4])

    assert device_link._required_free_space is None


@pytest.mark.asyncio
async def test_device_link_purge_disk_space_without_preceding_free_space_query(tmp_path: Path) -> None:
    """Nothing to derive from until the host has answered DLMessageGetFreeDiskSpace."""
    service = AsyncMock()
    device_link = DeviceLink(service, tmp_path)

    await device_link.purge_disk_space(["DLMessagePurgeDiskSpace", 2_335_105_975, 4])

    assert device_link._required_free_space is None


@pytest.mark.asyncio
async def test_device_link_dl_loop_reports_insufficient_disk_space(tmp_path: Path) -> None:
    """MBErrorDomain/105 names the byte figures instead of dumping the raw response."""
    service = AsyncMock()
    service.recv_plist = AsyncMock(
        side_effect=[
            ["DLMessagePurgeDiskSpace", 2_335_105_975, 4],
            [
                "DLMessageProcessMessage",
                {
                    "ErrorCode": 105,
                    "ErrorDescription": "Insufficient free disk space on drive to back up (MBErrorDomain/105)",
                },
            ],
        ]
    )
    device_link = DeviceLink(service, tmp_path)
    device_link._reported_free_space = 1_000_000

    with pytest.raises(NotEnoughDiskSpaceError) as excinfo:
        await device_link.dl_loop()

    required = 54_404_599 + 0x8000000
    assert f"needs more than {required} bytes free" in str(excinfo.value)
    assert f"host reported {1_000_000}" in str(excinfo.value)
    assert f"({required + 1 - 1_000_000} more needed)" in str(excinfo.value)
    assert "counts every hardlink and clone at full size" in str(excinfo.value)


@pytest.mark.asyncio
async def test_device_link_dl_loop_insufficient_disk_space_without_derivation(tmp_path: Path) -> None:
    """A 105 with nothing to derive from still raises, using the device's own wording."""
    service = AsyncMock()
    response = {"ErrorCode": 105, "ErrorDescription": "Insufficient free disk space on drive to back up"}
    service.recv_plist = AsyncMock(side_effect=[["DLMessageProcessMessage", response]])
    device_link = DeviceLink(service, tmp_path)

    with pytest.raises(NotEnoughDiskSpaceError) as excinfo:
        await device_link.dl_loop()

    assert str(response) in str(excinfo.value)
    assert "counts every hardlink and clone at full size" in str(excinfo.value)


@pytest.mark.asyncio
async def test_device_link_dl_loop_reports_invalid_backup(tmp_path: Path) -> None:
    """MBErrorDomain/205 says what is wrong with the backup directory instead of asking for a report."""
    service = AsyncMock()
    service.recv_plist = AsyncMock(
        side_effect=[
            [
                "DLMessageProcessMessage",
                {
                    "ErrorCode": 205,
                    "ErrorDescription": "Manifest references files not in backup (MBErrorDomain/205)",
                    "MessageName": "Response",
                },
            ]
        ]
    )
    device_link = DeviceLink(service, tmp_path)

    with pytest.raises(InvalidBackupError) as excinfo:
        await device_link.dl_loop()

    message = str(excinfo.value)
    assert message.startswith(
        f"Device rejected the backup under {tmp_path.resolve()}: "
        "Manifest references files not in backup (MBErrorDomain/205). "
    )
    assert "`--full`" in message
    assert "Please report it" not in message


@pytest.mark.asyncio
async def test_device_link_dl_loop_unknown_error_asks_to_be_reported(tmp_path: Path) -> None:
    """An error code with no dedicated handling stays loud: the raw response plus a report request."""
    service = AsyncMock()
    response = {"ErrorCode": 999, "ErrorDescription": "Something new (MBErrorDomain/999)"}
    service.recv_plist = AsyncMock(side_effect=[["DLMessageProcessMessage", response]])
    device_link = DeviceLink(service, tmp_path)

    with pytest.raises(PyMobileDevice3Exception) as excinfo:
        await device_link.dl_loop()

    assert type(excinfo.value) is PyMobileDevice3Exception
    assert str(response) in str(excinfo.value)
    assert "Please report it" in str(excinfo.value)


@pytest.mark.asyncio
async def test_device_link_move_items_skips_missing_filtered_source(tmp_path: Path) -> None:
    service = AsyncMock()
    device_link = DeviceLink(service, tmp_path, preserve_file=lambda _file_name, _device_name: False)

    await device_link.move_items(["DLMessageMoveItems", {"missing/source": "54/hash"}])

    service.send_plist.assert_awaited_once()


@pytest.mark.asyncio
async def test_device_link_move_items_notifies_post_receive(tmp_path: Path) -> None:
    service = AsyncMock()
    observed = []
    device_link = DeviceLink(
        service, tmp_path, post_file_receive=lambda file_name, device_name: observed.append((file_name, device_name))
    )
    source = tmp_path / "Snapshot" / "Manifest.db"
    source.parent.mkdir(parents=True)
    source.write_text("manifest")

    await device_link.move_items(["DLMessageMoveItems", {"Snapshot/Manifest.db": "Manifest.db"}])

    assert observed == [("Manifest.db", "Snapshot/Manifest.db")]


@pytest.mark.asyncio
async def test_device_link_upload_files_creates_empty_placeholder_for_filtered_file(tmp_path: Path) -> None:
    service = AsyncMock()
    payloads = [
        struct.pack(">I", len("HomeDomain-Library/Notes/notes.sqlite")),
        b"HomeDomain-Library/Notes/notes.sqlite",
        struct.pack(">I", len("ab/cdef")),
        b"ab/cdef",
        struct.pack(">I", 5),
        struct.pack(">B", 0xC),
        b"data",
        struct.pack(">I", 1),
        struct.pack(">B", 0),
        struct.pack(">I", 0),
        b"",
    ]
    service.recvall = AsyncMock(side_effect=payloads)
    device_link = DeviceLink(service, tmp_path, preserve_file=lambda _file_name, _device_name: False)

    await device_link.upload_files(["DLMessageUploadFiles"])

    placeholder = tmp_path / "ab" / "cdef"
    assert placeholder.exists()
    assert placeholder.read_bytes() == b""

    device_link.cleanup_discarded_files()

    assert not placeholder.exists()


@pytest.mark.asyncio
async def test_device_link_tracks_filtered_placeholder_across_move(tmp_path: Path) -> None:
    service = AsyncMock()
    device_link = DeviceLink(service, tmp_path, preserve_file=lambda _file_name, _device_name: False)
    source = Path("device/Snapshot/aa/hash")
    destination = Path("device/aa/hash")
    source_path = tmp_path / source
    source_path.parent.mkdir(parents=True)
    source_path.touch()
    device_link._discarded_files.add(source)

    await device_link.move_items(["DLMessageMoveItems", {str(source): str(destination)}])
    device_link.cleanup_discarded_files()

    assert not (tmp_path / source).exists()
    assert not (tmp_path / destination).exists()


def test_device_link_tracks_filtered_placeholders_when_directory_is_copied_or_removed(tmp_path: Path) -> None:
    device_link = DeviceLink(AsyncMock(), tmp_path)
    source = Path("device/Snapshot")
    discarded_file = source / "aa" / "hash"
    copied_file = Path("device/Copy") / "aa" / "hash"
    device_link._discarded_files.add(discarded_file)

    device_link._copy_discarded_files(source, Path("device/Copy"), is_dir=True)
    device_link._forget_discarded_files(source, is_dir=True)

    assert device_link._discarded_files == {copied_file}


class _ScanCountingSet(set[Path]):
    """A path set that counts full iterations, to prove per-file bookkeeping is O(1)."""

    def __init__(self, iterable: Iterable[Path] = ()) -> None:
        super().__init__(iterable)
        self.scans = 0

    def __iter__(self) -> Iterator[Path]:
        self.scans += 1
        return super().__iter__()


def _device_link_with_large_discarded_set(tmp_path: Path, on_disk: Path) -> tuple[DeviceLink, _ScanCountingSet]:
    device_link = DeviceLink(AsyncMock(), tmp_path, preserve_file=lambda _file_name, _device_name: False)
    discarded = _ScanCountingSet(Path("tmp") / f"{index:04x}" for index in range(1000))
    device_link._discarded_files = discarded
    path = tmp_path / on_disk
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    discarded.scans = 0
    return device_link, discarded


@pytest.mark.asyncio
async def test_device_link_move_items_does_not_scan_discarded_set_for_file_moves(tmp_path: Path) -> None:
    device_link, discarded = _device_link_with_large_discarded_set(tmp_path, Path("tmp/0000"))
    preserved = tmp_path / "tmp" / "preserved"
    preserved.touch()

    await device_link.move_items(["DLMessageMoveItems", {"tmp/0000": "aa/hash", "tmp/preserved": "bb/hash"}])

    assert discarded.scans == 0
    assert Path("aa/hash") in discarded
    assert Path("tmp/0000") not in discarded


@pytest.mark.asyncio
async def test_device_link_remove_items_does_not_scan_discarded_set_for_files(tmp_path: Path) -> None:
    device_link, discarded = _device_link_with_large_discarded_set(tmp_path, Path("tmp/0000"))

    await device_link.remove_items(["DLMessageRemoveItems", ["tmp/0000", "tmp/not-tracked"]])

    assert discarded.scans == 0
    assert Path("tmp/0000") not in discarded


@pytest.mark.asyncio
async def test_device_link_copy_item_does_not_scan_discarded_set_for_files(tmp_path: Path) -> None:
    device_link, discarded = _device_link_with_large_discarded_set(tmp_path, Path("tmp/0000"))

    await device_link.copy_item(["DLMessageCopyItem", "tmp/0000", "copy/0000"])

    assert discarded.scans == 0
    assert Path("copy/0000") in discarded
    assert Path("tmp/0000") in discarded


@pytest.mark.asyncio
async def test_device_link_move_items_retargets_placeholders_below_moved_directory(tmp_path: Path) -> None:
    device_link = DeviceLink(AsyncMock(), tmp_path, preserve_file=lambda _file_name, _device_name: False)
    placeholder = tmp_path / "device/Snapshot/aa/hash"
    placeholder.parent.mkdir(parents=True)
    placeholder.touch()
    device_link._discarded_files.add(Path("device/Snapshot/aa/hash"))

    await device_link.move_items(["DLMessageMoveItems", {"device/Snapshot/aa": "device/aa"}])

    assert device_link._discarded_files == {Path("device/aa/hash")}


@pytest.mark.asyncio
async def test_device_link_remove_items_forgets_placeholders_below_removed_directory(tmp_path: Path) -> None:
    device_link = DeviceLink(AsyncMock(), tmp_path, preserve_file=lambda _file_name, _device_name: False)
    placeholder = tmp_path / "device/Snapshot/aa/hash"
    placeholder.parent.mkdir(parents=True)
    placeholder.touch()
    device_link._discarded_files.add(Path("device/Snapshot/aa/hash"))

    await device_link.remove_items(["DLMessageRemoveItems", ["device/Snapshot"]])

    assert device_link._discarded_files == set()


@pytest.mark.asyncio
async def test_device_link_copy_item_duplicates_placeholders_below_copied_directory(tmp_path: Path) -> None:
    device_link = DeviceLink(AsyncMock(), tmp_path, preserve_file=lambda _file_name, _device_name: False)
    placeholder = tmp_path / "device/Snapshot/aa/hash"
    placeholder.parent.mkdir(parents=True)
    placeholder.touch()
    device_link._discarded_files.add(Path("device/Snapshot/aa/hash"))

    await device_link.copy_item(["DLMessageCopyItem", "device/Snapshot", "device/Copy"])

    assert device_link._discarded_files == {
        Path("device/Snapshot/aa/hash"),
        Path("device/Copy/aa/hash"),
    }


def test_device_link_does_not_remove_directory_tracked_as_discarded_file(tmp_path: Path) -> None:
    device_link = DeviceLink(AsyncMock(), tmp_path)
    directory = tmp_path / "kept"
    directory.mkdir()
    kept_file = directory / "data"
    kept_file.write_text("data")
    device_link._discarded_files.add(Path("kept"))

    with pytest.raises(OSError):
        device_link.cleanup_discarded_files()

    assert kept_file.read_text() == "data"


@pytest.mark.asyncio
async def test_device_link_download_files_reports_dropped_link(tmp_path: Path) -> None:
    """A device that drops the link mid-file ends the transfer with ConnectionTerminatedError.

    The raw send error used to land in download_files' handler for local file errors and came out
    as an AssertionError (no errno) or a KeyError (an errno with no device error code).
    """
    (tmp_path / "Manifest.db").write_bytes(b"\x00" * (8 * 1024 * 1024))
    host, device = socket.socketpair()
    device.setblocking(False)
    connection = await ServiceConnection.from_socket(host)

    async def drop_after_first_read() -> None:
        await asyncio.get_running_loop().sock_recv(device, 1024)
        device.close()

    try:
        dropper = asyncio.create_task(drop_after_first_read())
        with pytest.raises(ConnectionTerminatedError):
            await DeviceLink(connection, tmp_path).download_files(["DLMessageDownloadFiles", ["Manifest.db"]])
        await dropper
    finally:
        device.close()
        await connection.close()


@pytest.mark.asyncio
async def test_device_link_exit_keeps_the_error_that_ended_the_session(monkeypatch, tmp_path: Path) -> None:
    """The closing DLMessageDisconnect fails on a dead link; that must not replace the real error."""
    host, device = socket.socketpair()
    connection = await ServiceConnection.from_socket(host)
    service = Mobilebackup2Service(Mock(udid="device"))
    service._service = connection
    service.version_exchange = AsyncMock()
    monkeypatch.setattr(DeviceLink, "version_exchange", AsyncMock())

    try:
        with pytest.raises(ConnectionTerminatedError) as exc_info:
            async with service.device_link(tmp_path) as dl:
                device.close()
                await dl.dl_loop()
        # raised by the read in dl_loop, not by the send in disconnect()
        assert isinstance(exc_info.value.__cause__, asyncio.IncompleteReadError)
    finally:
        device.close()
        await connection.close()


@pytest.mark.asyncio
async def test_erase_device_returns_when_the_device_drops_the_link(monkeypatch, tmp_path: Path) -> None:
    """The device closes the link once it starts erasing; that is the erase going through, not an error."""
    host, device = socket.socketpair()
    device.setblocking(False)
    connection = await ServiceConnection.from_socket(host)
    service = Mobilebackup2Service(Mock(udid="device"))
    service._service = connection
    service.version_exchange = AsyncMock()
    monkeypatch.setattr(DeviceLink, "version_exchange", AsyncMock())
    requests = []

    async def drop_after_erase_request() -> None:
        loop = asyncio.get_running_loop()
        frame = b""
        while len(frame) < 4 or len(frame) < 4 + struct.unpack(">L", frame[:4])[0]:
            frame += await loop.sock_recv(device, 4096)
        requests.append(plistlib.loads(frame[4:]))
        device.close()

    try:
        dropper = asyncio.create_task(drop_after_erase_request())
        await service.erase_device(tmp_path)
        await dropper
    finally:
        device.close()
        await connection.close()

    assert requests == [["DLMessageProcessMessage", {"MessageName": "EraseDevice", "TargetIdentifier": "device"}]]


@pytest.mark.asyncio
async def test_erase_device_fails_when_the_link_drops_before_the_request(tmp_path: Path) -> None:
    """Only a drop after EraseDevice went out means the erase started; an earlier one is still an error."""
    host, device = socket.socketpair()
    connection = await ServiceConnection.from_socket(host)
    service = Mobilebackup2Service(Mock(udid="device"))
    service._service = connection

    try:
        device.close()
        with pytest.raises(ConnectionTerminatedError):
            await service.erase_device(tmp_path)
    finally:
        device.close()
        await connection.close()


def _fake_backup_lockdown() -> Mock:
    return Mock(
        udid="0123456789abcdef",
        all_values={
            "UniqueDeviceID": "0123456789abcdef",
            "SerialNumber": "SERIAL123",
            "ProductVersion": "18.0",
            "ProductType": "iPhone15,2",
            "DeviceName": "Test Device",
            "BuildVersion": "22A1",
        },
    )


def _patch_factory_info_services(monkeypatch) -> None:
    @asynccontextmanager
    async def fake_service(_lockdown):
        svc = AsyncMock()
        svc.browse = AsyncMock(return_value=[])
        yield svc

    monkeypatch.setattr("pymobiledevice3.services.mobilebackup2.InstallationProxyService", fake_service)
    monkeypatch.setattr("pymobiledevice3.services.mobilebackup2.SpringBoardServicesService", fake_service)


@pytest.mark.asyncio
async def test_init_mobile_backup_factory_info_sets_utc_last_backup_date(monkeypatch) -> None:
    """Info.plist includes a naive UTC Last Backup Date serialized as a UTC <date>."""
    lockdown = _fake_backup_lockdown()
    _patch_factory_info_services(monkeypatch)

    afc = AsyncMock()
    afc.get_file_contents = AsyncMock(side_effect=AfcFileNotFoundError("not found", None))
    expected = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    monkeypatch.setattr(
        "pymobiledevice3.services.mobilebackup2.datetime",
        Mock(now=Mock(return_value=expected)),
    )

    info = await Mobilebackup2Service(lockdown).init_mobile_backup_factory_info(afc)

    assert info["Last Backup Date"] == datetime(2026, 1, 2, 3, 4, 5)
    assert info["Last Backup Date"].tzinfo is None
    raw_xml = plistlib.dumps(info)
    assert b"<date>2026-01-02T03:04:05Z</date>" in raw_xml
    assert plistlib.loads(raw_xml)["Last Backup Date"] == datetime(2026, 1, 2, 3, 4, 5)


def _setup_backup_harness(monkeypatch, timestamps: list[datetime], dl_loop):
    observed_during_loop: list[dict[str, object]] = []
    time_iter = iter(timestamps)

    class _FakeDatetime:
        @staticmethod
        def now(tz=None):
            assert tz is timezone.utc
            return next(time_iter)

    @asynccontextmanager
    async def fake_device_link(self, backup_directory: Path, **_kwargs):
        dl = Mock()
        dl.send_process_message = AsyncMock()

        async def _run_loop(progress_callback):
            observed_during_loop.append(plistlib.loads((backup_directory / self._udid / "Info.plist").read_bytes()))
            return await dl_loop(progress_callback)

        dl.dl_loop = _run_loop
        dl.cleanup_discarded_files = Mock()
        yield dl

    @asynccontextmanager
    async def fake_notification_proxy(_lockdown):
        np = AsyncMock()

        async def _empty_events():
            if False:
                yield {}

        np.receive_notification = _empty_events
        yield np

    @asynccontextmanager
    async def fake_afc(_lockdown):
        afc = AsyncMock()
        afc.fopen = AsyncMock(return_value=1)
        afc.get_file_contents = AsyncMock(side_effect=AfcFileNotFoundError("not found", None))
        yield afc

    _patch_factory_info_services(monkeypatch)
    monkeypatch.setattr("pymobiledevice3.services.mobilebackup2.datetime", _FakeDatetime)
    monkeypatch.setattr("pymobiledevice3.services.mobilebackup2.NotificationProxyService", fake_notification_proxy)
    monkeypatch.setattr("pymobiledevice3.services.mobilebackup2.AfcService", fake_afc)
    monkeypatch.setattr(Mobilebackup2Service, "device_link", fake_device_link)
    return observed_during_loop


def _seed_incremental_backup(device_directory: Path, previous_date: datetime) -> None:
    device_directory.mkdir(parents=True)
    for filename in ("Manifest.plist", "Manifest.db", "Status.plist"):
        (device_directory / filename).write_text("data")
    (device_directory / "Info.plist").write_bytes(
        plistlib.dumps({"Unique Identifier": "0123456789ABCDEF", "Last Backup Date": previous_date})
    )


@pytest.mark.parametrize("full", [True, False])
@pytest.mark.asyncio
async def test_backup_updates_last_backup_date_on_completion(monkeypatch, tmp_path: Path, full: bool) -> None:
    """Full backups write Info.plist before dl_loop and refresh Last Backup Date on completion; incremental backups leave prior Info.plist untouched until completion."""
    t_prev = datetime(2026, 1, 1, 12, 0, 0)
    t_start = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    t_status = datetime(2026, 1, 2, 3, 4, 6, tzinfo=timezone.utc)
    t_finish = datetime(2026, 1, 2, 3, 24, 5, tzinfo=timezone.utc)
    lockdown = _fake_backup_lockdown()
    device_directory = tmp_path / lockdown.udid
    if not full:
        _seed_incremental_backup(device_directory, t_prev)
    observed = _setup_backup_harness(
        monkeypatch,
        [t_start, t_status, t_finish],
        AsyncMock(return_value=None),
    )

    await Mobilebackup2Service(lockdown).backup(full=full, backup_directory=tmp_path)

    assert len(observed) == 1
    expected_during_loop = t_start.replace(tzinfo=None) if full else t_prev
    assert observed[0]["Last Backup Date"] == expected_during_loop
    if not full:
        assert (device_directory / "Status.plist").read_text() == "data"
    final_info = plistlib.loads((device_directory / "Info.plist").read_bytes())
    assert final_info["Last Backup Date"] == t_finish.replace(tzinfo=None)
    assert final_info["Serial Number"] == "SERIAL123"


@pytest.mark.parametrize("full", [True, False])
@pytest.mark.asyncio
async def test_backup_does_not_advance_last_backup_date_when_backup_fails(
    monkeypatch, tmp_path: Path, full: bool
) -> None:
    """A failed backup must not overwrite an existing incremental Info.plist or advance Last Backup Date to completion."""
    t_prev = datetime(2026, 1, 1, 12, 0, 0)
    t_start = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    t_status = datetime(2026, 1, 2, 3, 4, 6, tzinfo=timezone.utc)
    lockdown = _fake_backup_lockdown()
    device_directory = tmp_path / lockdown.udid
    if not full:
        _seed_incremental_backup(device_directory, t_prev)
    _setup_backup_harness(
        monkeypatch,
        [t_start, t_status],
        AsyncMock(side_effect=ConnectionTerminatedError()),
    )

    with pytest.raises(ConnectionTerminatedError):
        await Mobilebackup2Service(lockdown).backup(full=full, backup_directory=tmp_path)

    if not full:
        assert (device_directory / "Status.plist").read_text() == "data"
    final_info = plistlib.loads((device_directory / "Info.plist").read_bytes())
    expected_date = t_start.replace(tzinfo=None) if full else t_prev
    assert final_info["Last Backup Date"] == expected_date


@pytest.mark.asyncio
async def test_backup_does_not_advance_last_backup_date_when_prune_fails(monkeypatch, tmp_path: Path) -> None:
    """A failure while pruning a filtered manifest must not advance Info.plist's Last Backup Date."""
    t_start = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    t_status = datetime(2026, 1, 2, 3, 4, 6, tzinfo=timezone.utc)
    lockdown = _fake_backup_lockdown()
    _setup_backup_harness(monkeypatch, [t_start, t_status], AsyncMock(return_value=None))
    monkeypatch.setattr(
        Mobilebackup2Service,
        "prune_backup_directory",
        Mock(side_effect=PyMobileDevice3Exception("prune failed")),
    )

    monkeypatch.setattr(Mobilebackup2Service, "get_will_encrypt", AsyncMock(return_value=False))
    service = Mobilebackup2Service(lockdown)
    with pytest.raises(PyMobileDevice3Exception, match="prune failed"):
        await service.backup(
            full=True,
            backup_directory=tmp_path,
            filter_callback=lambda _file: True,
            patch_manifest=True,
        )

    final_info = plistlib.loads((tmp_path / lockdown.udid / "Info.plist").read_bytes())
    assert final_info["Last Backup Date"] == t_start.replace(tzinfo=None)
