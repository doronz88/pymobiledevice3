import asyncio
import plistlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional, cast

import pytest

from pymobiledevice3.exceptions import (
    AlreadyMountedError,
    DeveloperDiskImagePlatformError,
    NoSuchBuildIdentityError,
    NotMountedError,
    RSDRequiredError,
    UnsupportedCommandError,
)
from pymobiledevice3.lockdown import LockdownClient
from pymobiledevice3.lockdown_service_provider import LockdownServiceProvider
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.service_connection import ServiceConnection
from pymobiledevice3.services import cryptexd, mobile_image_mounter
from pymobiledevice3.services.cryptexd import DDI_CRYPTEX_IDENTIFIER, CryptexdService, InstalledCryptex
from pymobiledevice3.services.mobile_image_mounter import (
    DeveloperDiskImageMounter,
    MobileImageMounterService,
    PersonalizedDdi,
    PersonalizedImageMounter,
    request_personalization_manifest,
)


@pytest.mark.asyncio
async def test_is_image_mounted_agrees_with_copy_devices(lockdown: LockdownClient) -> None:
    # Regression: LookupImage may return an empty ImageSignature for a mounted Personalized image,
    # making is_image_mounted() miss it and a subsequent MountImage fail with "already mounted"
    async with MobileImageMounterService(lockdown=lockdown) as mounter:
        mounted_types = {device.get("DiskImageType") for device in await mounter.copy_devices()}
        for image_type in ("Developer", "Personalized"):
            assert await mounter.is_image_mounted(image_type) == (image_type in mounted_types)


class _LegacyConnection:
    """mobile_storage_proxy as seen on legacy iOS (observed on iOS 12.5.7): LookupImage works,
    but an unknown command such as CopyDevices is answered with UnknownCommand and the daemon
    then hangs up the connection."""

    def __init__(self) -> None:
        self.hung_up = False
        self.commands: list[str] = []

    async def send_recv_plist(self, data: dict[str, Any]) -> dict[str, Any]:
        if self.hung_up:
            raise ConnectionResetError("Connection lost")
        command = data["Command"]
        self.commands.append(command)
        if command == "LookupImage":
            return {"ImagePresent": False}
        self.hung_up = True
        return {"Error": "UnknownCommand"}

    async def close(self) -> None:
        pass


class _LegacyLockdown:
    def __init__(self) -> None:
        self.connections: list[_LegacyConnection] = []

    async def start_lockdown_service(self, name: str, include_escrow_bag: bool = False) -> ServiceConnection:
        connection = _LegacyConnection()
        self.connections.append(connection)
        return cast(ServiceConnection, connection)


@pytest.mark.asyncio
async def test_is_image_mounted_survives_copy_devices_hangup() -> None:
    # Regression: the CopyDevices fallback left the mounter on a connection the legacy daemon
    # had hung up on, so the next command (e.g. upload_image's ReceiveBytes) failed with
    # ConnectionResetError('Connection lost')
    lockdown = _LegacyLockdown()
    mounter = MobileImageMounterService(lockdown=cast(LockdownServiceProvider, lockdown))
    assert not await mounter.is_image_mounted("Developer")

    # the next command must not run on the hung-up connection
    with pytest.raises(NotMountedError):
        await mounter.lookup_image("Developer")

    # and further mounted-checks must not provoke the hangup again
    assert not await mounter.is_image_mounted("Developer")
    copy_devices_sent = [
        command for connection in lockdown.connections for command in connection.commands if command == "CopyDevices"
    ]
    assert len(copy_devices_sent) == 1


def _rsd(cryptexd_features: Optional[list[str]], os_version: str = "27.0") -> RemoteServiceDiscoveryService:
    """An RSD whose handshake offers cryptexd advertising *cryptexd_features*, or no cryptexd at all."""
    rsd = RemoteServiceDiscoveryService(("127.0.0.1", 0))
    services: dict[str, Any] = {}
    if cryptexd_features is not None:
        services[CryptexdService.SERVICE_NAME] = {"Port": "1024", "Properties": {"Features": cryptexd_features}}
    rsd.peer_info = {"Properties": {"OSVersion": os_version}, "Services": services}
    return rsd


@pytest.mark.parametrize(
    ("features", "expected"),
    [
        (["CryptexInstall", "ReadIdentifiers"], True),
        # no advertisement is not evidence of a missing capability; the device stays the authority
        ([], True),
        (["ReadIdentifiers"], False),
        (None, False),
    ],
)
def test_uses_cryptex_image_over_rsd(features: Optional[list[str]], expected: bool) -> None:
    assert mobile_image_mounter.uses_cryptex_image(_rsd(features)) is expected


def test_uses_cryptex_image_never_over_plain_lockdown() -> None:
    # cryptexd is only reachable over an RSD tunnel
    lockdown = cast(LockdownServiceProvider, SimpleNamespace(product_version="27.0"))
    assert not mobile_image_mounter.uses_cryptex_image(lockdown)


class _AutoMountCalls:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[str] = []
        #: what is on the device before auto_mount runs
        self.mounted = False
        self.cryptex_installed = False
        #: whether the PersonalizedDMG's build manifest lists the device
        self.personalized_dmg_fits = True
        #: the platform whose cryptex DDI the device takes, or None for an unknown one
        self.platform: Optional[str] = "iOS"
        manifest = plistlib.dumps({"BuildIdentities": [{"ApBoardID": "0x0E", "ApChipID": "0x8150"}]})
        build_manifest = cast(Path, SimpleNamespace(read_bytes=lambda: manifest))

        async def query_personalization_identifiers(mounter: Any, image_type: Optional[str] = None) -> dict[str, Any]:
            return {"BoardId": 0x0E if self.personalized_dmg_fits else 0x0F, "ChipID": 0x8150}

        async def raise_if_cannot_mount(mounter: Any) -> None:
            self.calls.append("precheck")

        async def is_image_mounted(mounter: Any, image_type: str) -> bool:
            return self.mounted

        async def umount(mounter: Any) -> None:
            self.calls.append("umount")
            self.mounted = False

        async def uninstall_ddi(cryptexd: Any) -> Optional[InstalledCryptex]:
            if not self.cryptex_installed:
                return None
            # Uninstalling the cryptex takes its image off /System/Developer too
            self.calls.append("uninstall-cryptex")
            self.cryptex_installed = self.mounted = False
            return InstalledCryptex(DDI_CRYPTEX_IDENTIFIER, "1")

        async def ddi_platform(cryptexd: Any) -> str:
            if self.platform is None:
                raise DeveloperDiskImagePlatformError
            return self.platform

        def fetch_cryptex_ddi(platform: str) -> Path:
            assert platform == self.platform
            self.calls.append("download-cryptex")
            return Path()

        def fetch_personalized_ddi(product_type: Optional[str]) -> tuple[Path, Path, Path]:
            self.calls.append("download-personalized")
            return Path(), build_manifest, Path()

        async def auto_install_ddi(cryptexd: Any, restore_dir: Any = None) -> InstalledCryptex:
            self.calls.append("cryptex")
            return InstalledCryptex(DDI_CRYPTEX_IDENTIFIER, "1")

        async def mount(mounter: Any, *args: Any, **kwargs: Any) -> None:
            self.calls.append("personalized")

        async def close(mounter: Any) -> None: ...

        async def connect(mounter: Any) -> None: ...

        # Faked too: `async with` connects, and the fake RSD offers no mounter service -- which
        # conftest turns into a skip rather than a failure, hiding every test through this path
        monkeypatch.setattr(PersonalizedImageMounter, "connect", connect)
        monkeypatch.setattr(PersonalizedImageMounter, "raise_if_cannot_mount", raise_if_cannot_mount)
        monkeypatch.setattr(PersonalizedImageMounter, "mount", mount)
        monkeypatch.setattr(PersonalizedImageMounter, "close", close)
        monkeypatch.setattr(PersonalizedImageMounter, "is_image_mounted", is_image_mounted)
        monkeypatch.setattr(PersonalizedImageMounter, "umount", umount)
        monkeypatch.setattr(
            PersonalizedImageMounter, "query_personalization_identifiers", query_personalization_identifiers
        )
        monkeypatch.setattr(CryptexdService, "auto_install_ddi", auto_install_ddi)
        monkeypatch.setattr(CryptexdService, "uninstall_ddi", uninstall_ddi)
        monkeypatch.setattr(CryptexdService, "ddi_platform", ddi_platform)
        monkeypatch.setattr(cryptexd, "fetch_cryptex_ddi", fetch_cryptex_ddi)
        monkeypatch.setattr(mobile_image_mounter, "fetch_personalized_ddi", fetch_personalized_ddi)


@pytest.mark.asyncio
async def test_auto_mount_installs_the_cryptex_ddi_over_rsd(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _AutoMountCalls(monkeypatch)

    await mobile_image_mounter.auto_mount(_rsd(["CryptexInstall"]))

    # the mounter still gates on already-mounted and developer mode before cryptexd installs
    assert recorder.calls == ["precheck", "cryptex"]


@pytest.mark.asyncio
async def test_auto_mount_falls_back_to_the_personalized_ddi(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _AutoMountCalls(monkeypatch)

    await mobile_image_mounter.auto_mount(_rsd(["ReadIdentifiers"]))

    assert recorder.calls == ["download-personalized", "personalized"]


UDID = "00008030-000215140A9A802E"


def _usb_lockdown(product_version: str) -> LockdownServiceProvider:
    """A plain-lockdown provider: only what auto_mount reads before choosing an image."""
    device = SimpleNamespace(product_version=product_version, product_type="iPhone18,4", udid=UDID)
    return cast(LockdownServiceProvider, device)


@pytest.mark.asyncio
@pytest.mark.parametrize("version", ["27.0", "27.2"])
async def test_auto_mount_requires_rsd_where_the_cryptex_is_the_ddi(
    monkeypatch: pytest.MonkeyPatch, version: str
) -> None:
    # From CRYPTEX_IMAGE_MIN_VERSION the cryptex is the DDI; over plain lockdown auto_mount asks for
    # RSD, which the CLI answers by retrying over a no-root tunnel.
    recorder = _AutoMountCalls(monkeypatch)

    with pytest.raises(RSDRequiredError) as exc_info:
        await mobile_image_mounter.auto_mount(_usb_lockdown(version))

    assert exc_info.value.product_version == version
    assert exc_info.value.identifier == UDID
    assert recorder.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("version", ["17.0", "17.3.1", "17.4", "26.0.1"])
async def test_auto_mount_keeps_the_personalized_ddi_over_usb_below_the_cutoff(
    monkeypatch: pytest.MonkeyPatch, version: str
) -> None:
    # Below iOS 27 the cryptex install is unverified -- iOS 26's cryptexd aborts on it (#1991) --
    # so plain USB keeps mounting the PersonalizedDMG rather than being told to get a tunnel
    recorder = _AutoMountCalls(monkeypatch)

    await mobile_image_mounter.auto_mount(_usb_lockdown(version))

    assert recorder.calls == ["download-personalized", "personalized"]


@pytest.mark.asyncio
@pytest.mark.parametrize("over_rsd", [False, True], ids=["usb", "rsd"])
async def test_auto_mount_can_force_the_personalized_dmg_from_the_cutoff(
    monkeypatch: pytest.MonkeyPatch, over_rsd: bool
) -> None:
    # A virtual iPhone 27.0 whose sandbox denies cryptexd staging still mounts the PersonalizedDMG
    recorder = _AutoMountCalls(monkeypatch)
    lockdown = _rsd(["CryptexInstall"], os_version="27.0") if over_rsd else _usb_lockdown("27.0")

    await mobile_image_mounter.auto_mount(lockdown, image=PersonalizedDdi.PERSONALIZED_DMG)

    assert recorder.calls == ["download-personalized", "personalized"]


@pytest.mark.asyncio
async def test_auto_mount_can_force_the_cryptex_below_the_cutoff(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _AutoMountCalls(monkeypatch)

    await mobile_image_mounter.auto_mount(_rsd(["CryptexInstall"], os_version="26.4"), image=PersonalizedDdi.CRYPTEX)

    assert recorder.calls == ["precheck", "cryptex"]


@pytest.mark.asyncio
async def test_auto_mount_forced_cryptex_requires_rsd(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _AutoMountCalls(monkeypatch)

    with pytest.raises(RSDRequiredError):
        await mobile_image_mounter.auto_mount(_usb_lockdown("26.4"), image=PersonalizedDdi.CRYPTEX)

    assert recorder.calls == []


@pytest.mark.asyncio
async def test_auto_mount_rejects_a_forced_image_below_ios_17() -> None:
    with pytest.raises(ValueError):
        await mobile_image_mounter.auto_mount(_usb_lockdown("16.7"), image=PersonalizedDdi.PERSONALIZED_DMG)


@pytest.mark.parametrize("version", ["17.0", "17.4", "26.0.1"])
def test_uses_cryptex_image_only_from_the_cutoff(version: str) -> None:
    # Regression (#1991): iOS 26's cryptexd aborts installing the DDI cryptex with
    # "asset already present: Cryptex1,GenericVolume", so an RSD tunnel alone must not pick it
    assert not mobile_image_mounter.uses_cryptex_image(_rsd(["CryptexInstall"], os_version=version))


@pytest.mark.asyncio
async def test_auto_mount_over_rsd_below_the_cutoff_mounts_the_personalized_ddi(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _AutoMountCalls(monkeypatch)

    await mobile_image_mounter.auto_mount(_rsd(["CryptexInstall"], os_version="26.0.1"))

    assert recorder.calls == ["download-personalized", "personalized"]


@pytest.mark.asyncio
async def test_auto_mount_replaces_a_cryptex_ddi(monkeypatch: pytest.MonkeyPatch) -> None:
    # Issue #2197: an Xcode 26 DDI was installed, and replacing it took picking between two removal
    # commands before mounting again. The image is downloaded first, so a failed download costs nothing.
    recorder = _AutoMountCalls(monkeypatch)
    recorder.mounted = recorder.cryptex_installed = True

    await mobile_image_mounter.auto_mount(_rsd(["CryptexInstall"]), replace=True)

    assert recorder.calls == ["download-cryptex", "uninstall-cryptex", "precheck", "cryptex"]


@pytest.mark.asyncio
async def test_auto_mount_keeps_a_ddi_it_cannot_replace(monkeypatch: pytest.MonkeyPatch) -> None:
    # Refused before the working DDI is removed, or the device would be left with none
    recorder = _AutoMountCalls(monkeypatch)
    recorder.mounted = recorder.cryptex_installed = True
    recorder.platform = None

    with pytest.raises(DeveloperDiskImagePlatformError):
        await mobile_image_mounter.auto_mount(_rsd(["CryptexInstall"]), replace=True)

    assert recorder.calls == []
    assert recorder.mounted


@pytest.mark.asyncio
async def test_auto_mount_replaces_the_ddi_of_an_apple_tv(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _AutoMountCalls(monkeypatch)
    recorder.mounted = recorder.cryptex_installed = True
    recorder.platform = "tvOS"

    await mobile_image_mounter.auto_mount(_rsd(["CryptexInstall"]), replace=True)

    assert recorder.calls == ["download-cryptex", "uninstall-cryptex", "precheck", "cryptex"]


@pytest.mark.asyncio
async def test_auto_mount_replaces_a_ddi_mounted_by_the_image_mounter(monkeypatch: pytest.MonkeyPatch) -> None:
    # A PersonalizedDMG is no cryptex: cryptexd has nothing to uninstall, the image mounter unmounts it
    recorder = _AutoMountCalls(monkeypatch)
    recorder.mounted = True

    await mobile_image_mounter.auto_mount(_rsd(["CryptexInstall"]), replace=True)

    assert recorder.calls == ["download-cryptex", "umount", "precheck", "cryptex"]


@pytest.mark.asyncio
async def test_auto_mount_replace_without_a_mounted_ddi_just_mounts(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _AutoMountCalls(monkeypatch)

    await mobile_image_mounter.auto_mount(_rsd(["CryptexInstall"]), replace=True)

    assert recorder.calls == ["download-cryptex", "precheck", "cryptex"]


@pytest.mark.asyncio
async def test_auto_mount_replaces_the_personalized_dmg_over_usb(monkeypatch: pytest.MonkeyPatch) -> None:
    # Below DDI_CRYPTEX_MIN_VERSION the DDI cannot be a cryptex, so no tunnel is needed to remove it
    recorder = _AutoMountCalls(monkeypatch)
    recorder.mounted = True

    await mobile_image_mounter.auto_mount(_usb_lockdown("26.0.1"), replace=True)

    assert recorder.calls == ["download-personalized", "umount", "personalized"]


@pytest.mark.asyncio
async def test_auto_mount_replace_keeps_the_mounted_ddi_when_the_new_one_does_not_fit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Observed on iPhone19,4 27.2.1: `--replace --image personalized-dmg` uninstalled the cryptex
    # and only then found the PersonalizedDMG does not list the device, leaving it with no DDI
    recorder = _AutoMountCalls(monkeypatch)
    recorder.mounted = recorder.cryptex_installed = True
    recorder.personalized_dmg_fits = False

    with pytest.raises(NoSuchBuildIdentityError):
        await mobile_image_mounter.auto_mount(
            _rsd(["CryptexInstall"]), image=PersonalizedDdi.PERSONALIZED_DMG, replace=True
        )

    assert recorder.calls == ["download-personalized"]
    assert recorder.mounted and recorder.cryptex_installed


@pytest.mark.asyncio
async def test_auto_mount_replace_requires_rsd_where_the_ddi_may_be_a_cryptex(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Only cryptexd can tell and remove a DDI cryptex. Unmounting its image over the image mounter
    # would leave the cryptex installed, so nothing is removed before the tunnel is there.
    recorder = _AutoMountCalls(monkeypatch)
    recorder.mounted = recorder.cryptex_installed = True

    with pytest.raises(RSDRequiredError):
        await mobile_image_mounter.auto_mount(_usb_lockdown("26.4"), replace=True)

    assert recorder.calls == ["download-personalized"]
    assert recorder.mounted


class _DeveloperMounterCalls:
    def __init__(self, monkeypatch: pytest.MonkeyPatch, mounted: bool) -> None:
        self.calls: list[str] = []

        async def connect(mounter: Any) -> None: ...

        async def close(mounter: Any) -> None: ...

        async def is_image_mounted(mounter: Any, image_type: str) -> bool:
            return mounted

        async def umount(mounter: Any) -> None:
            self.calls.append("umount")

        async def mount(mounter: Any, image: Path, signature: Path) -> None:
            self.calls.append("mount")

        def download(version: str, image_path: Path, signature: Path) -> None:
            self.calls.append("download")

        monkeypatch.setattr(DeveloperDiskImageMounter, "connect", connect)
        monkeypatch.setattr(DeveloperDiskImageMounter, "close", close)
        monkeypatch.setattr(DeveloperDiskImageMounter, "is_image_mounted", is_image_mounted)
        monkeypatch.setattr(DeveloperDiskImageMounter, "umount", umount)
        monkeypatch.setattr(DeveloperDiskImageMounter, "mount", mount)
        monkeypatch.setattr(mobile_image_mounter, "_download_developer_disk_image", download)


@pytest.mark.asyncio
async def test_auto_mount_developer_replaces_a_mounted_image(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    recorder = _DeveloperMounterCalls(monkeypatch, mounted=True)

    await mobile_image_mounter.auto_mount(_usb_lockdown("16.7"), xcode=str(tmp_path), replace=True)

    # downloaded before the mounted image goes
    assert recorder.calls == ["download", "umount", "mount"]


@pytest.mark.asyncio
async def test_auto_mount_developer_leaves_a_mounted_image_without_replace(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    recorder = _DeveloperMounterCalls(monkeypatch, mounted=True)

    with pytest.raises(AlreadyMountedError):
        await mobile_image_mounter.auto_mount(_usb_lockdown("16.7"), xcode=str(tmp_path))

    assert recorder.calls == []


class _SerialMounter:
    """The pre-iOS 14 image mounter as observed on iOS 13.3: mobile_storage_proxy serves one host
    connection at a time (a second one is not answered until the first closes), answers an unknown
    command such as CopyDevices with UnknownCommand and then hangs up."""

    has_developer_mode = False  # Developer Mode appeared in iOS 16

    def __init__(self) -> None:
        self.connections: list[_SerialMounterConnection] = []
        self.mounted = False

    async def start_lockdown_service(self, name: str, include_escrow_bag: bool = False) -> ServiceConnection:
        connection = _SerialMounterConnection(self)
        self.connections.append(connection)
        return cast(ServiceConnection, connection)

    @property
    def product_version(self) -> str:
        return "13.3"


class _SerialMounterConnection:
    def __init__(self, device: _SerialMounter) -> None:
        self.device = device
        self.closed = False
        self.hung_up = False

    async def _served(self) -> None:
        if any(other is not self and not other.closed for other in self.device.connections):
            await asyncio.Event().wait()  # never answered while another client holds the proxy
        if self.hung_up:
            raise ConnectionResetError("Connection lost")

    async def send_recv_plist(self, data: dict[str, Any]) -> dict[str, Any]:
        await self._served()
        command = data["Command"]
        if command == "LookupImage":
            if self.device.mounted:
                return {"ImagePresent": True, "ImageSignature": [b"signature"]}
            return {"ImagePresent": False}
        if command == "ReceiveBytes":
            return {"Status": "ReceiveBytesAck"}
        if command == "MountImage":
            self.device.mounted = True
            return {"Status": "Complete"}
        self.hung_up = True
        return {"Error": "UnknownCommand"}

    async def sendall(self, payload: bytes) -> None:
        await self._served()

    async def recv_plist(self) -> dict[str, Any]:
        await self._served()
        return {"Status": "Complete"}

    async def close(self) -> None:
        self.closed = True


def _xcode_with_image(root: Path, version: str) -> Path:
    image = mobile_image_mounter._developer_disk_image_path(root, version)
    image.parent.mkdir(parents=True)
    image.write_bytes(b"image")
    image.with_name(f"{image.name}.signature").write_bytes(b"signature")
    return root


@pytest.mark.asyncio
async def test_auto_mount_developer_releases_the_mounter(tmp_path: Path) -> None:
    """Regression: auto_mount_developer() left its mounter connection open, and a pre-iOS 14 device
    serves one at a time, so every later mounter command (doctor's, a lookup) hung."""
    device = _SerialMounter()
    lockdown = cast(LockdownServiceProvider, device)
    await asyncio.wait_for(
        mobile_image_mounter.auto_mount_developer(lockdown, xcode=str(_xcode_with_image(tmp_path, "13.3"))), 5
    )
    assert device.mounted
    assert all(connection.closed for connection in device.connections)
    async with MobileImageMounterService(lockdown=lockdown) as mounter:
        assert await asyncio.wait_for(mounter.is_image_mounted("Developer"), 5)


@pytest.mark.asyncio
async def test_auto_mount_developer_cannot_replace_before_ios_14(tmp_path: Path) -> None:
    # UnmountImage appeared in iOS 14: the mounted image stays, and the caller is told why
    device = _SerialMounter()
    device.mounted = True

    with pytest.raises(UnsupportedCommandError):
        await asyncio.wait_for(
            mobile_image_mounter.auto_mount_developer(
                cast(LockdownServiceProvider, device), xcode=str(_xcode_with_image(tmp_path, "13.3")), replace=True
            ),
            5,
        )

    assert device.mounted


@pytest.mark.asyncio
async def test_list_images_falls_back_to_lookup_without_copy_devices() -> None:
    device = _SerialMounter()
    lockdown = cast(LockdownServiceProvider, device)
    async with MobileImageMounterService(lockdown=lockdown) as mounter:
        assert await asyncio.wait_for(mounter.list_images(), 5) == []
    device.mounted = True
    async with MobileImageMounterService(lockdown=lockdown) as mounter:
        assert await asyncio.wait_for(mounter.list_images(), 5) == [
            {"DiskImageType": "Developer", "IsMounted": True, "ImageSignature": b"signature"}
        ]
    assert all(connection.closed for connection in device.connections)


@pytest.mark.asyncio
async def test_auto_mount_developer_downloads_into_the_home_cache_not_an_installed_xcode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An installed Xcode belongs to its installer (often root): a missing image is downloaded into
    the per-user cache instead of into the Xcode bundle."""
    downloads: list[Path] = []

    def download(version: str, image_path: Path, signature: Path) -> None:
        downloads.append(image_path)
        image_path.parent.mkdir(parents=True)
        image_path.write_bytes(b"image")
        signature.write_bytes(b"signature")

    monkeypatch.setattr(mobile_image_mounter, "get_home_folder", lambda: tmp_path)
    monkeypatch.setattr(mobile_image_mounter, "_download_developer_disk_image", download)
    device = _SerialMounter()
    # a version no Xcode ships, so /Applications/Xcode.app (when present) never has it
    await asyncio.wait_for(
        mobile_image_mounter.auto_mount_developer(cast(LockdownServiceProvider, device), version="99.9"), 5
    )
    assert downloads == [mobile_image_mounter._developer_disk_image_path(tmp_path / "Xcode.app", "99.9")]


@pytest.mark.parametrize(
    ("product_type", "platform"),
    [
        (None, "iOS"),
        ("iPad16,3", "iOS"),
        ("AppleTV14,1", "tvOS"),
        ("Watch7,5", "watchOS"),
        ("RealityDevice14,1", "xrOS"),
    ],
)
def test_fetch_personalized_ddi_downloads_the_pinned_build_tag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, product_type: Optional[str], platform: str
) -> None:
    """The repository's main branch moves on to newer builds, so a release reads its build's tag."""
    build_id = mobile_image_mounter.LATEST_DDI_BUILD_ID
    refs: list[str] = []

    class FakeRepository:
        @classmethod
        def create(cls, ref: str) -> "FakeRepository":
            refs.append(ref)
            return cls()

        def get_personalized_disk_image(self, requested: str) -> SimpleNamespace:
            assert requested == platform
            manifest = plistlib.dumps({"ProductBuildVersion": build_id})
            return SimpleNamespace(image=b"image", build_manifest=manifest, trustcache=b"trustcache")

    monkeypatch.setattr(mobile_image_mounter, "DeveloperDiskImageRepository", FakeRepository)
    monkeypatch.setattr(mobile_image_mounter, "get_home_folder", lambda: tmp_path)

    image, _, trustcache = mobile_image_mounter.fetch_personalized_ddi(product_type)
    mobile_image_mounter.fetch_personalized_ddi(product_type)

    assert refs == [mobile_image_mounter.DDI_REPOSITORY_REF], (
        "one download, from the tag; the second call reuses the cache"
    )
    assert (image.read_bytes(), trustcache.read_bytes()) == (b"image", b"trustcache")


def test_auto_mount_accepts_an_xcode_directory(tmp_path: Path) -> None:
    """Regression: --xcode was declared a file, so it rejected every Xcode.app (a directory)."""
    import typer.main

    from pymobiledevice3.cli import mounter as mounter_cli

    command = cast(Any, typer.main.get_command(mounter_cli.cli)).commands["auto-mount"]
    # Parsing converts the option the way an invocation would (a file-only type raises BadParameter).
    context = command.make_context("auto-mount", ["--xcode", str(tmp_path)])
    assert str(context.params["xcode"]) == str(tmp_path)


@pytest.mark.asyncio
async def test_personalization_reports_a_device_the_manifest_does_not_list() -> None:
    # The PersonalizedDMG manifest ends with the Cryptex1 identity, which has no board or chip ID.
    # A device newer than the image matches no identity and reached it, raising KeyError('ApBoardID')
    build_manifest = {
        "BuildIdentities": [
            {"ApBoardID": "0x04", "ApChipID": "0x8130", "Manifest": {}},
            {"Cryptex1,ChipID": "0xFF10", "Manifest": {}},
        ]
    }

    with pytest.raises(NoSuchBuildIdentityError, match="board 12, chip 33104"):
        await request_personalization_manifest(build_manifest, {"BoardId": 12, "ChipID": 0x8150}, 1, b"")
