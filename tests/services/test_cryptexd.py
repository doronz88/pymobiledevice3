import asyncio
import logging
import plistlib
import re
from pathlib import Path
from typing import Any, Optional, cast

import pytest

from pymobiledevice3.exceptions import (
    AlreadyMountedError,
    ConnectionTerminatedError,
    CryptexdError,
    DeveloperDiskImagePlatformError,
    DeviceFeatureNotSupportedError,
    DevicePathError,
)
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.services import cryptexd
from pymobiledevice3.services.cryptexd import (
    DDI_CRYPTEX_IDENTIFIER,
    CryptexdService,
    InstalledCryptex,
    NonceDomain,
    load_cryptex1_assets,
    unwrap_nonce,
)
from pymobiledevice3.services.mobile_image_mounter import DDI_REPOSITORY_REF, LATEST_DDI_BUILD_ID


class FakeConnection:
    """Records requests and replays a canned response; tracks its own open/close lifecycle."""

    def __init__(self, response: dict[str, Any], sent: list[dict[str, Any]]) -> None:
        self._response = response
        self._sent = sent
        self.connected = False
        self.closed = False

    async def connect(self) -> None:
        self.connected = True

    async def send_receive_request(self, request: dict[str, Any]) -> dict[str, Any]:
        assert self.connected and not self.closed, "request sent outside an open connection"
        self._sent.append(request)
        return self._response

    async def close(self) -> None:
        self.closed = True


class FakeRsd:
    udid = "00008030-000215140A9A802E"
    product_version = "27.2"

    def __init__(
        self, response: dict[str, Any], sent: list[dict[str, Any]], product_type: Optional[str] = "iPhone18,4"
    ) -> None:
        self.product_type = product_type
        self._response = response
        self._sent = sent
        self.connections: list[FakeConnection] = []

    def require_feature(self, service_name: str, feature: str) -> None:
        pass

    def start_remote_service(self, name: str) -> Any:
        assert name == CryptexdService.SERVICE_NAME
        connection = FakeConnection(self._response, self._sent)
        self.connections.append(connection)
        return connection


def _service(
    response: dict[str, Any], product_type: Optional[str] = "iPhone18,4"
) -> tuple[CryptexdService, list[dict[str, Any]]]:
    sent: list[dict[str, Any]] = []
    service = CryptexdService(cast(RemoteServiceDiscoveryService, FakeRsd(response, sent, product_type)))
    return service, sent


def test_service_name() -> None:
    assert CryptexdService.SERVICE_NAME == "com.apple.security.cryptexd.remote"


@pytest.mark.asyncio
async def test_invoke_wraps_routine_and_argv() -> None:
    service, sent = _service({"error": 0, "argv": {"ok": True}})

    result = await service.invoke("some-routine", {"a": 1})

    assert sent == [{"routine": "some-routine", "argv": {"a": 1}}]
    assert result == {"ok": True}


@pytest.mark.asyncio
async def test_invoke_raises_on_cferr() -> None:
    service, _ = _service({
        "cferr": {
            "cferr_code": 10,
            "cferr_domain": "com.apple.security.cryptex",
            "cferr_userinfo": {"NSLocalizedDescription": "nonce domain doesn't exist for index: 0"},
        }
    })

    with pytest.raises(CryptexdError, match="nonce domain doesn't exist"):
        await service.invoke("get-nonce", {})


@pytest.mark.asyncio
async def test_invoke_raises_on_nonzero_error() -> None:
    service, _ = _service({"error": 2})

    with pytest.raises(CryptexdError, match=r"ENOENT \(2\)"):
        await service.invoke("copy-installed", {})


@pytest.mark.asyncio
async def test_get_nonce_accepts_a_domain_handle() -> None:
    service, sent = _service({"error": 0, "argv": {"nonce": b"\x01"}})

    await service.get_nonce(nonce_domain_handle=7)

    assert sent[0]["argv"] == {"nonce-domain-handle": 7}
    assert "nonce-domain" not in sent[0]["argv"]


@pytest.mark.asyncio
async def test_nonce_selectors_are_mutually_exclusive() -> None:
    service, _ = _service({"error": 0, "argv": {"nonce": b""}})

    with pytest.raises(ValueError):
        await service.get_nonce(nonce_domain=2, nonce_domain_handle=7)
    with pytest.raises(ValueError):
        await service.roll_nonce(nonce_domain=2, nonce_domain_handle=7)


@pytest.mark.asyncio
async def test_roll_nonce_sends_roll_routine() -> None:
    service, sent = _service({"error": 0, "argv": {}})

    await service.roll_nonce()

    assert sent[0]["routine"] == "roll-nonce"
    assert int(sent[0]["argv"]["nonce-domain"]) == NonceDomain.PDI


@pytest.mark.asyncio
async def test_uninstall_sends_identifier_only_by_default() -> None:
    service, sent = _service({"error": 0, "argv": {}})

    await service.uninstall("com.apple.MobileAsset.DDI")

    assert sent[0]["routine"] == "uninstall"
    assert sent[0]["argv"] == {"remote-cryptex-identifier": "com.apple.MobileAsset.DDI"}


@pytest.mark.asyncio
async def test_uninstall_includes_version_when_given() -> None:
    service, sent = _service({"error": 0, "argv": {}})

    await service.uninstall("com.apple.MobileAsset.DDI", "27.1.5228.8")

    assert sent[0]["argv"]["remote-cryptex-version"] == "27.1.5228.8"


@pytest.mark.asyncio
async def test_uninstall_of_unknown_cryptex_raises_enoent() -> None:
    # Verified against the device: a bogus identifier passes validation and fails with ENOENT.
    service, _ = _service({"error": 2})

    with pytest.raises(CryptexdError, match=r"ENOENT \(2\)"):
        await service.uninstall("com.example.not-installed")


@pytest.mark.asyncio
async def test_read_personalization_identifiers_tolerates_missing_error_key() -> None:
    # read-personalization-id replies omit "error" entirely on success.
    chip = {"img4_chip_chip": 32816, "img4_chip_bord": 4}
    service, sent = _service({"argv": chip})

    assert await service.read_personalization_identifiers() == chip
    assert sent[0]["routine"] == "read-personalization-id"


@pytest.mark.asyncio
async def test_copy_installed_parses_entries() -> None:
    service, _ = _service({
        "error": 0,
        "argv": {
            "remote-cryptex-array": [
                {"remote-cryptex-identifier": "com.apple.MobileAsset.DDI", "remote-cryptex-version": "27.1.5228.8"}
            ]
        },
    })

    assert await service.copy_installed() == [
        InstalledCryptex(identifier="com.apple.MobileAsset.DDI", version="27.1.5228.8")
    ]


@pytest.mark.asyncio
async def test_copy_installed_handles_empty() -> None:
    service, _ = _service({"error": 0, "argv": {}})

    assert await service.copy_installed() == []


@pytest.mark.asyncio
async def test_get_nonce_sends_domain_and_returns_nonce() -> None:
    service, sent = _service({"error": 0, "argv": {"nonce": b"\x01\x02"}})

    assert await service.get_nonce() == b"\x01\x02"
    assert sent[0]["routine"] == "get-nonce"
    assert int(sent[0]["argv"]["nonce-domain"]) == NonceDomain.PDI


@pytest.mark.asyncio
async def test_each_invoke_uses_a_fresh_closed_connection() -> None:
    service, sent = _service({"error": 0, "argv": {}})
    rsd = cast(FakeRsd, service.rsd)

    await service.invoke("copy-installed", {})
    await service.invoke("copy-installed", {})

    assert len(sent) == 2
    assert len(rsd.connections) == 2
    assert all(connection.closed for connection in rsd.connections)


@pytest.mark.asyncio
async def test_connection_is_closed_even_when_the_routine_fails() -> None:
    service, _ = _service({"cferr": {"cferr_code": 10, "cferr_domain": "d", "cferr_userinfo": {}}})
    rsd = cast(FakeRsd, service.rsd)

    with pytest.raises(CryptexdError):
        await service.invoke("get-nonce", {})

    assert rsd.connections[0].closed


@pytest.mark.asyncio
async def test_cryptexd_from_device(service_provider) -> None:
    """Exercise the read-only routines against a connected device."""
    if not isinstance(service_provider, RemoteServiceDiscoveryService):
        pytest.skip("cryptexd requires an RSD tunnel")

    cryptexd = CryptexdService(service_provider)
    identifiers = await cryptexd.read_personalization_identifiers()
    # A second routine on the same instance must work, each on its own connection.
    installed = await cryptexd.copy_installed()

    assert "img4_chip_chip" in identifiers
    assert "img4_chip_ecid" in identifiers
    assert all(isinstance(cryptex, InstalledCryptex) for cryptex in installed)


class RecordingConnection:
    """Captures the install request plus every file transfer pushed on the same connection."""

    def __init__(self, response: dict[str, Any]) -> None:
        self._response = response
        self.request: dict[str, Any] = {}
        self.transfers: list[tuple[int, bytes]] = []
        self.closed = False

    async def connect(self) -> None: ...

    async def send_request(self, request: dict[str, Any], wanting_reply: bool = False) -> None:
        self.request = request

    async def send_file_transfer(self, transfer_id: int, data: bytes) -> None:
        self.transfers.append((transfer_id, data))

    async def receive_response(self) -> dict[str, Any]:
        return self._response

    async def close(self) -> None:
        self.closed = True


def _install_service(
    response: dict[str, Any], product_version: str = "27.2"
) -> tuple[CryptexdService, RecordingConnection]:
    connection = RecordingConnection(response)

    class Rsd:
        udid = "00008030-000215140A9A802E"

        def __init__(self) -> None:
            self.product_version = product_version

        def require_feature(self, service_name: str, feature: str) -> None:
            pass

        def start_remote_service(self, name: str) -> Any:
            return connection

    return CryptexdService(cast(RemoteServiceDiscoveryService, Rsd())), connection


@pytest.mark.asyncio
async def test_install_announces_transfers_and_pushes_them() -> None:
    service, connection = _install_service({"error": 0})

    await service.install(b"image-bytes", b"tc", b"im4m", b"info", b"vol", {})

    argv = connection.request["argv"]
    assert connection.request["routine"] == "install"
    # Each payload is announced by size and id, then pushed under the same id.
    assert argv["image"].transfer_size == len(b"image-bytes")
    assert [argv[k].transfer_id for k in ("image", "trustcache", "im4m", "info", "volumehash")] == [1, 2, 3, 4, 5]
    assert connection.transfers == [(1, b"image-bytes"), (2, b"tc"), (3, b"im4m"), (4, b"info"), (5, b"vol")]
    assert connection.closed


@pytest.mark.asyncio
async def test_install_sends_the_scalar_keys_the_daemon_requires() -> None:
    # Verified against the device: omitting any of these fails validation with EINVAL, and
    # image-type-index must be int64 while the rest are uint64.
    service, connection = _install_service({"error": 0})

    await service.install(b"i", b"t", b"m", b"info", b"vol", {"Cryptex1,SubType": 2})

    argv = connection.request["argv"]
    assert type(argv["image-type-index"]).__name__ == "XpcInt64Type"
    for key in ("persistence", "nonce-persistence", "auth", "client-version"):
        assert type(argv[key]).__name__ == "XpcUInt64Type"
    # Captured from Xcode: the cryptex is named by the info plist, not by argv keys.
    assert "remote-cryptex-identifier" not in argv
    assert "remote-cryptex-version" not in argv
    assert argv["cryptex1-properties"] == {"Cryptex1,SubType": 2}
    assert int(argv["client-version"]) == 3
    assert int(argv["image-type-index"]) == 10
    assert (int(argv["persistence"]), int(argv["nonce-persistence"])) == (2, 1)


@pytest.mark.asyncio
async def test_install_explains_a_connection_cryptexd_dropped() -> None:
    # Regression (#1991): cryptexd aborted mid-install and the CLI printed nothing but "Aborted."
    service, connection = _install_service({"error": 0})

    async def dropped() -> dict[str, Any]:
        raise ConnectionTerminatedError()

    connection.receive_response = dropped  # type: ignore[method-assign]

    with pytest.raises(CryptexdError, match="closed the connection"):
        await service.install(b"i", b"t", b"m", b"info", b"vol", {})
    assert connection.closed


@pytest.mark.asyncio
async def test_install_gives_up_on_a_reply_that_never_comes(monkeypatch: pytest.MonkeyPatch) -> None:
    # cryptexd on a virtual iPhone 27.0 logged "staging failed" and never replied, hanging the CLI.
    monkeypatch.setattr(cryptexd, "INSTALL_REPLY_TIMEOUT", 0.01)
    service, connection = _install_service({"error": 0})

    async def silent() -> dict[str, Any]:
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    connection.receive_response = silent  # type: ignore[method-assign]

    with pytest.raises(CryptexdError, match="did not reply"):
        await service.install(b"i", b"t", b"m", b"info", b"vol", {})
    assert connection.closed


@pytest.mark.asyncio
async def test_install_raises_on_a_cferr_reply() -> None:
    service, _ = _install_service({
        "cferr": {
            "cferr_code": 13,
            "cferr_domain": "com.apple.security.cryptex.posix",
            "cferr_userinfo": {"NSLocalizedDescription": "initialization failed [13: Permission denied]"},
        }
    })

    with pytest.raises(CryptexdError, match="Permission denied"):
        await service.install(b"i", b"t", b"m", b"info", b"vol", {})


@pytest.mark.asyncio
async def test_cryptex_nonce_selects_the_domain_by_handle() -> None:
    # Cryptex1,NonceDomain is a handle, not an index, and the two tables disagree: on an
    # iPhone 11 the DDI cryptex is handle 4 == index 10, while index 4 is a different domain.
    # Personalizing against the index-4 nonce yields a ticket the device rejects at import with
    # "Manifest no longer valid [70: Stale NFS file handle]".
    nonce = bytes(range(48))
    blob = b"\x00\x00" + nonce + b"\x00\x00" + (48).to_bytes(4, "little")
    service, sent = _service({"error": 0, "argv": {"nonce": blob}})

    assert await service.cryptex_nonce(4) == nonce
    assert int(sent[0]["argv"]["nonce-domain-handle"]) == 4
    assert "nonce-domain" not in sent[0]["argv"]


def _image_mounter_reports(monkeypatch: pytest.MonkeyPatch, mounted: bool) -> None:
    async def mounted_by_image_mounter(_: CryptexdService) -> bool:
        return mounted

    monkeypatch.setattr(CryptexdService, "_ddi_mounted_by_image_mounter", mounted_by_image_mounter)


_INSTALLED_DDI_REPLY = {
    "error": 0,
    "argv": {
        "remote-cryptex-array": [
            {"remote-cryptex-identifier": DDI_CRYPTEX_IDENTIFIER, "remote-cryptex-version": "27.1.5228.8"}
        ]
    },
}


@pytest.mark.asyncio
async def test_auto_install_ddi_refuses_when_already_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    # Guard before personalizing: the daemon would otherwise fail the install with EEXIST after
    # a pointless TSS round-trip.
    service, sent = _service(_INSTALLED_DDI_REPLY)
    _image_mounter_reports(monkeypatch, mounted=True)

    with pytest.raises(AlreadyMountedError, match=re.escape("27.1.5228.8")):
        await service.auto_install_ddi()

    assert [request["routine"] for request in sent] == ["copy-installed"]


@pytest.mark.asyncio
async def test_auto_install_ddi_replaces_an_installed_cryptex_that_is_not_mounted(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Regression: `mounter umount-personalized` unmounts a cryptex-installed DDI but leaves the
    # cryptex installed (observed on iPhone19,4 27.2.1). auto-mount then answered "already
    # mounted" and mounted nothing, leaving the device without its developer services.
    service, sent = _service(_INSTALLED_DDI_REPLY)
    _image_mounter_reports(monkeypatch, mounted=False)

    class ReachedPersonalization(Exception):
        pass

    def stop_at_personalization(restore_dir: Optional[Path] = None) -> Any:
        raise ReachedPersonalization

    monkeypatch.setattr(cryptexd, "load_cryptex1_assets", stop_at_personalization)
    monkeypatch.setattr(cryptexd, "fetch_cryptex_ddi", lambda platform: Path(platform))

    with caplog.at_level(logging.WARNING), pytest.raises(ReachedPersonalization):
        await service.auto_install_ddi()

    assert [request["routine"] for request in sent] == ["copy-installed", "read-personalization-id", "uninstall"]
    assert str(sent[2]["argv"]["remote-cryptex-identifier"]) == DDI_CRYPTEX_IDENTIFIER
    assert "not mounted" in caplog.text


class _ReachedImage(Exception):
    pass


def _reports(monkeypatch: pytest.MonkeyPatch, identifiers: dict[str, Any]) -> list[str]:
    """Make the device report `identifiers`; returns the platform of each download."""
    downloads: list[str] = []

    async def read_personalization_identifiers(_: CryptexdService) -> dict[str, Any]:
        return identifiers

    def fetch_cryptex_ddi(platform: str) -> Path:
        downloads.append(platform)
        return Path(platform)

    def load(restore_dir: Optional[Path] = None) -> Any:
        raise _ReachedImage(restore_dir)

    monkeypatch.setattr(CryptexdService, "read_personalization_identifiers", read_personalization_identifiers)
    monkeypatch.setattr(cryptexd, "fetch_cryptex_ddi", fetch_cryptex_ddi)
    monkeypatch.setattr(cryptexd, "load_cryptex1_assets", load)
    return downloads


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("identifiers", "platform"),
    [
        ({"img4_chip_clas": 0xF2}, "iOS"),
        ({"img4_chip_clas": 0xF3}, "watchOS"),
        ({"img4_chip_clas": 0xF4}, "tvOS"),
        ({"img4_chip_clas": 0xF5}, "xrOS"),
        ({}, "iOS"),
    ],
)
async def test_auto_install_ddi_downloads_the_image_of_the_device_platform(
    monkeypatch: pytest.MonkeyPatch, identifiers: dict[str, Any], platform: str
) -> None:
    # Regression (#2305): Apple signed the iOS image for an Apple TV, which then refused it with
    # "invalid asset: ginf"
    service, _ = _service({"error": 0, "argv": {"remote-cryptex-array": []}})
    _image_mounter_reports(monkeypatch, mounted=False)
    downloads = _reports(monkeypatch, identifiers)

    with pytest.raises(_ReachedImage, match=platform):
        await service.auto_install_ddi()

    assert downloads == [platform]


@pytest.mark.asyncio
async def test_auto_install_ddi_refuses_an_unknown_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    # Refused before the installed cryptex goes
    service, sent = _service(_INSTALLED_DDI_REPLY, "Toaster1,1")
    _image_mounter_reports(monkeypatch, mounted=False)
    downloads = _reports(monkeypatch, {"img4_chip_clas": 0xFF})

    with pytest.raises(DeveloperDiskImagePlatformError, match=r"Toaster1,1.*0xff"):
        await service.auto_install_ddi()

    assert downloads == []
    assert [request["routine"] for request in sent] == ["copy-installed"]


@pytest.mark.asyncio
async def test_auto_install_ddi_takes_any_given_image(monkeypatch: pytest.MonkeyPatch) -> None:
    service, _ = _service({"error": 0, "argv": {"remote-cryptex-array": []}})
    _image_mounter_reports(monkeypatch, mounted=False)
    downloads = _reports(monkeypatch, {"img4_chip_clas": 0xFF})

    with pytest.raises(_ReachedImage, match="given"):
        await service.auto_install_ddi(Path("given"))

    assert downloads == []


@pytest.mark.asyncio
async def test_uninstall_ddi_removes_the_watchos_cryptex() -> None:
    # An Apple Watch's DDI has an identifier of its own
    identifier = cryptexd.WATCHOS_DDI_CRYPTEX_IDENTIFIER
    entry = {"remote-cryptex-identifier": identifier, "remote-cryptex-version": "1.0"}
    service, sent = _service({"error": 0, "argv": {"remote-cryptex-array": [entry]}})

    assert await service.uninstall_ddi() == InstalledCryptex(identifier, "1.0")
    assert sent[1]["argv"] == {"remote-cryptex-identifier": identifier}


@pytest.mark.asyncio
async def test_auto_install_ddi_reports_a_mounted_image_on_an_apple_tv(monkeypatch: pytest.MonkeyPatch) -> None:
    service, _ = _service(_INSTALLED_DDI_REPLY, "AppleTV14,1")
    _image_mounter_reports(monkeypatch, mounted=True)

    with pytest.raises(AlreadyMountedError):
        await service.auto_install_ddi()


@pytest.mark.asyncio
async def test_uninstall_ddi_removes_the_installed_cryptex() -> None:
    service, sent = _service(_INSTALLED_DDI_REPLY)

    removed = await service.uninstall_ddi()

    assert removed is not None
    assert removed.identifier == DDI_CRYPTEX_IDENTIFIER
    assert [request["routine"] for request in sent] == ["copy-installed", "uninstall"]


@pytest.mark.asyncio
async def test_uninstall_ddi_does_nothing_without_one() -> None:
    service, sent = _service({"error": 0, "argv": {"remote-cryptex-array": []}})

    assert await service.uninstall_ddi() is None
    assert [request["routine"] for request in sent] == ["copy-installed"]


@pytest.mark.asyncio
async def test_auto_install_ddi_refuses_an_image_mounted_by_the_image_mounter(monkeypatch) -> None:
    # Regression: a PersonalizedDMG mounted through the image mounter is invisible to
    # copy-installed, so the install went ahead and failed after the TSS round-trip with
    # "mkdir custom mount path: /System/Developer [17: File exists]".
    service, sent = _service({"error": 0, "argv": {"remote-cryptex-array": []}})
    _image_mounter_reports(monkeypatch, mounted=True)

    with pytest.raises(AlreadyMountedError, match="image mounter"):
        await service.auto_install_ddi()

    assert [request["routine"] for request in sent] == ["copy-installed"]


def _write_cryptex_bundle(restore: Path, build_id: str, names: dict[str, str]) -> None:
    """Write a minimal Cryptex1 DDI bundle, laid out however `names` says."""
    manifest = {}
    for key, name in names.items():
        (restore / name).parent.mkdir(parents=True, exist_ok=True)
        (restore / name).write_bytes(key.encode())
        manifest[key] = {"Digest": b"", "Info": {"Path": name, "Personalize": True}}
    (restore / "BuildManifest.plist").write_bytes(
        plistlib.dumps({
            "ProductBuildVersion": build_id,
            "BuildIdentities": [
                {
                    "Info": {"Variant": "iOS Customer Developer Disk Image Cryptex"},
                    "Cryptex1,UseProductClass": True,
                    "Cryptex1,SubType": 2,
                    "Cryptex1,NonceDomain": 4,
                    "Cryptex1,Version": "39.999.999.0.0,0",
                    "Cryptex1,PreauthorizationVersion": "39.999.999.0.0,0",
                    "Manifest": manifest,
                }
            ],
        })
    )


#: Xcode's own layout embeds a build number; the DeveloperDiskImage repository normalizes the
#: names and rewrites the manifest to match. Both must load.
BUNDLE_LAYOUTS = {
    "xcode": {
        "Cryptex1,GenericDmg": "022-22107-072.dmg",
        "Cryptex1,GenericTrustCache": "Firmware/022-22107-072.dmg.trustcache",
        "Cryptex1,CryptexInfoPlist": "Firmware/022-22107-072.dmg.cryptex_info",
        "Cryptex1,GenericVolume": "Firmware/022-22107-072.dmg.root_hash",
    },
    "published": {
        "Cryptex1,GenericDmg": "Image.dmg",
        "Cryptex1,GenericTrustCache": "Image.dmg.trustcache",
        "Cryptex1,CryptexInfoPlist": "Image.dmg.cryptex_info",
        "Cryptex1,GenericVolume": "Image.dmg.root_hash",
    },
}


@pytest.mark.parametrize("layout", sorted(BUNDLE_LAYOUTS))
def test_assets_are_located_through_the_build_manifest(tmp_path: Path, layout: str) -> None:
    _write_cryptex_bundle(tmp_path, LATEST_DDI_BUILD_ID, BUNDLE_LAYOUTS[layout])

    assets = load_cryptex1_assets(tmp_path)

    assert assets.image == b"Cryptex1,GenericDmg"
    assert assets.trustcache == b"Cryptex1,GenericTrustCache"
    assert assets.info == b"Cryptex1,CryptexInfoPlist"
    assert assets.volumehash == b"Cryptex1,GenericVolume"
    assert assets.nonce_domain == 4


def test_a_mismatched_ddi_build_id_warns(tmp_path: Path, caplog) -> None:
    _write_cryptex_bundle(tmp_path, "27A0000a", BUNDLE_LAYOUTS["published"])

    with caplog.at_level(logging.WARNING):
        load_cryptex1_assets(tmp_path)

    assert "27A0000a" in caplog.text
    assert LATEST_DDI_BUILD_ID in caplog.text


def test_a_matching_ddi_build_id_is_quiet(tmp_path: Path, caplog) -> None:
    _write_cryptex_bundle(tmp_path, LATEST_DDI_BUILD_ID, BUNDLE_LAYOUTS["published"])

    with caplog.at_level(logging.WARNING):
        load_cryptex1_assets(tmp_path)

    assert not caplog.text


class FakeCryptexImage:
    """Duck-types developer_disk_image's CryptexImage, so the tests do not pin its version."""

    def __init__(self, build_manifest: bytes) -> None:
        self.build_manifest = build_manifest
        self.image = b"Cryptex1,GenericDmg"
        self.trustcache = b"Cryptex1,GenericTrustCache"
        self.cryptex_info = b"Cryptex1,CryptexInfoPlist"
        self.root_hash = b"Cryptex1,GenericVolume"


def _point_manifest_at(restore: Path, paths: dict[str, str]) -> None:
    """Rewrite the payload paths `restore`'s BuildManifest declares, without moving any file."""
    manifest_path = restore / "BuildManifest.plist"
    manifest = plistlib.loads(manifest_path.read_bytes())
    for key, path in paths.items():
        manifest["BuildIdentities"][0]["Manifest"][key]["Info"]["Path"] = path
    manifest_path.write_bytes(plistlib.dumps(manifest))


def _fake_repository(
    tmp_path: Path, monkeypatch, build_id: str = LATEST_DDI_BUILD_ID, paths: Optional[dict[str, str]] = None
) -> list[str]:
    """Point the cache at `tmp_path` and serve a canned download; returns the ref of each download.

    `paths` overrides payload paths in the served manifest, as a tampered repository could.
    """
    bundle = tmp_path / "source"
    bundle.mkdir()
    _write_cryptex_bundle(bundle, build_id, BUNDLE_LAYOUTS["published"])
    if paths:
        _point_manifest_at(bundle, paths)
    downloads: list[str] = []

    class FakeRepository:
        def __init__(self, ref: str) -> None:
            self.ref = ref

        @classmethod
        def create(cls, ref: str) -> "FakeRepository":
            return cls(ref)

        def get_cryptex_disk_image(self, platform: str) -> FakeCryptexImage:
            assert platform == "iOS"
            downloads.append(self.ref)
            return FakeCryptexImage((bundle / "BuildManifest.plist").read_bytes())

    monkeypatch.setattr(cryptexd, "DeveloperDiskImageRepository", FakeRepository)
    monkeypatch.setattr(cryptexd, "get_home_folder", lambda: tmp_path / "home")
    return downloads


def test_fetch_cryptex_ddi_downloads_into_a_readable_restore_directory(tmp_path: Path, monkeypatch) -> None:
    downloads = _fake_repository(tmp_path, monkeypatch)

    restore = cryptexd.fetch_cryptex_ddi()

    # From the build's own tag: the repository's main branch moves on to newer builds.
    assert downloads == [DDI_REPOSITORY_REF]
    # Payloads land where the downloaded manifest says they do, so this is a usable Restore dir.
    assets = load_cryptex1_assets(restore)
    assert assets.image == b"Cryptex1,GenericDmg"
    assert assets.info == b"Cryptex1,CryptexInfoPlist"
    assert assets.volumehash == b"Cryptex1,GenericVolume"


def test_fetch_cryptex_ddi_reuses_the_cache(tmp_path: Path, monkeypatch) -> None:
    downloads = _fake_repository(tmp_path, monkeypatch)

    first = cryptexd.fetch_cryptex_ddi()
    second = cryptexd.fetch_cryptex_ddi()

    assert first == second
    assert len(downloads) == 1, "a cached DDI of the expected build must not be downloaded again"


def test_fetch_cryptex_ddi_replaces_a_cache_of_the_wrong_build(tmp_path: Path, monkeypatch) -> None:
    # A cache left by an older pymobiledevice3 must not be served to a release expecting another
    # build; the mounter's fetch_personalized_ddi refreshes on the same condition.
    downloads = _fake_repository(tmp_path, monkeypatch, build_id="27A0000a")

    cryptexd.fetch_cryptex_ddi()
    cryptexd.fetch_cryptex_ddi()

    assert len(downloads) == 2


#: Payload paths a manifest must not be able to use to leave the cache or Restore directory;
#: ``{tmp}`` stands for the test's temporary directory, so a regression cannot write elsewhere.
ESCAPING_PATHS = {
    "parent": "../escaped",
    "nested parent": "Firmware/../../escaped",
    "absolute": "{tmp}/escaped",
}


@pytest.mark.parametrize("path", ESCAPING_PATHS.values(), ids=list(ESCAPING_PATHS))
def test_fetch_cryptex_ddi_refuses_manifest_paths_outside_the_cache(tmp_path: Path, monkeypatch, path: str) -> None:
    _fake_repository(tmp_path, monkeypatch, paths={"Cryptex1,GenericTrustCache": path.format(tmp=tmp_path)})
    cache = tmp_path / "home" / "Xcode_iOS_DDI_Cryptex"

    with pytest.raises(DevicePathError):
        cryptexd.fetch_cryptex_ddi()

    # Every destination is checked before the first write, so no payload lands anywhere ...
    assert not (tmp_path / "home" / "escaped").exists()
    assert not (tmp_path / "escaped").exists()
    assert not (cache / "Image.dmg").exists()
    # ... and without a manifest the next call downloads again instead of trusting a partial cache.
    assert not (cache / "BuildManifest.plist").exists()


def test_fetch_cryptex_ddi_accepts_payloads_in_subdirectories(tmp_path: Path, monkeypatch) -> None:
    _fake_repository(tmp_path, monkeypatch, paths={"Cryptex1,GenericTrustCache": "Firmware/./Image.dmg.trustcache"})

    restore = cryptexd.fetch_cryptex_ddi()

    assert (restore / "Firmware" / "Image.dmg.trustcache").read_bytes() == b"Cryptex1,GenericTrustCache"
    assert load_cryptex1_assets(restore).trustcache == b"Cryptex1,GenericTrustCache"


@pytest.mark.parametrize("path", ESCAPING_PATHS.values(), ids=list(ESCAPING_PATHS))
def test_assets_are_not_read_from_outside_the_restore_directory(tmp_path: Path, path: str) -> None:
    restore = tmp_path / "Restore"
    restore.mkdir()
    _write_cryptex_bundle(restore, LATEST_DDI_BUILD_ID, BUNDLE_LAYOUTS["published"])
    (tmp_path / "escaped").write_bytes(b"not a cryptex payload")
    _point_manifest_at(restore, {"Cryptex1,CryptexInfoPlist": path.format(tmp=tmp_path)})

    with pytest.raises(DevicePathError):
        load_cryptex1_assets(restore)


def _restricted_service(features: list[str]) -> CryptexdService:
    """A CryptexdService over a handshake advertising only *features* for cryptexd."""
    rsd = RemoteServiceDiscoveryService(("127.0.0.1", 0))
    rsd.peer_info = {
        "Properties": {"OSVersion": "26.0"},
        "Services": {CryptexdService.SERVICE_NAME: {"Port": "1024", "Properties": {"Features": features}}},
    }
    return CryptexdService(rsd)


@pytest.mark.asyncio
async def test_install_requires_the_advertised_cryptexinstall_capability() -> None:
    service = _restricted_service(["ReadIdentifiers"])

    with pytest.raises(DeviceFeatureNotSupportedError, match="CryptexInstall"):
        await service.install(b"i", b"t", b"m", b"info", b"vol", {})


@pytest.mark.asyncio
async def test_uninstall_requires_the_advertised_cryptexinstall_capability() -> None:
    service = _restricted_service(["ReadIdentifiers"])

    with pytest.raises(DeviceFeatureNotSupportedError, match="CryptexInstall"):
        await service.uninstall("com.apple.MobileAsset.DDI")


@pytest.mark.asyncio
async def test_read_personalization_identifiers_requires_the_readidentifiers_capability() -> None:
    service = _restricted_service(["CryptexInstall"])

    with pytest.raises(DeviceFeatureNotSupportedError, match="ReadIdentifiers"):
        await service.read_personalization_identifiers()


def test_unwrap_nonce_extracts_the_nonce_from_the_daemon_structure() -> None:
    # get-nonce returns 2-byte lead + nonce + LE uint32 length; verified against the mounter's
    # query_nonce and the cnch tag of Xcode's ticket.
    nonce = bytes(range(48))
    blob = b"\x00\x00" + nonce + b"\x00\x00" + (48).to_bytes(4, "little")
    assert unwrap_nonce(blob) == nonce


@pytest.mark.parametrize("product_version", ["17.0", "17.7", "18.6.2", "26.0.1", "26.3.1"])
def test_the_ddi_cryptex_needs_ios_26_4(product_version: str) -> None:
    # Regression (#1991): below iOS 26.4 cryptexd imports a Cryptex1 image but may not mount it at
    # /System/Developer ("deny(1) file-mount /System/Developer"), and its asset type table is laid
    # out differently: CryptexAssetType.GDMG named the image Cryptex1,GenericVolume there and
    # crashed cryptexd with "asset already present: Cryptex1,GenericVolume"
    with pytest.raises(DeviceFeatureNotSupportedError, match="DeveloperDiskImage cryptex"):
        cryptexd.require_ddi_cryptex_support(product_version, "udid")


@pytest.mark.parametrize("product_version", ["26.4", "26.7", "27.0", "27.2"])
def test_the_ddi_cryptex_installs_from_ios_26_4(product_version: str) -> None:
    cryptexd.require_ddi_cryptex_support(product_version, "udid")


@pytest.mark.asyncio
async def test_auto_install_ddi_refuses_an_unsupported_ios_before_contacting_anything() -> None:
    service, connection = _install_service({"error": 0}, "26.0.1")

    with pytest.raises(DeviceFeatureNotSupportedError):
        await service.auto_install_ddi()

    assert connection.request == {}


def test_the_ddi_tag_is_one_of_the_expected_build() -> None:
    assert DDI_REPOSITORY_REF.startswith(f"ddi-{LATEST_DDI_BUILD_ID}")
