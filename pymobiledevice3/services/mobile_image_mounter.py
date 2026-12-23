import contextlib
import enum
import hashlib
import logging
import plistlib
from pathlib import Path
from typing import Any, ClassVar, Optional, cast

from developer_disk_image.repo import DeveloperDiskImageRepository
from packaging.version import Version

from pymobiledevice3.common import get_home_folder
from pymobiledevice3.exceptions import (
    AlreadyMountedError,
    ConnectionTerminatedError,
    DeveloperDiskImageNotFoundError,
    DeveloperModeIsNotEnabledError,
    DeviceFeatureNotSupportedError,
    InternalError,
    InvalidServiceError,
    MessageNotSupportedError,
    MissingManifestError,
    NoSuchBuildIdentityError,
    NotMountedError,
    PyMobileDevice3Exception,
    RSDRequiredError,
    UnsupportedCommandError,
)
from pymobiledevice3.lockdown_service_provider import LockdownServiceProvider
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.restore.tss import TSSRequest
from pymobiledevice3.services.lockdown_service import LockdownService

logger = logging.getLogger(__name__)

#: Build id of the DDI this release expects. Both the personalized image and the Cryptex1 bundle
#: are downloaded from that build's tag in the DeveloperDiskImage repository (`DDI_REPOSITORY_REF`)
#: and checked against it. The tag must exist before this is bumped.
#: After bumping it, rerun ``misc/ddi_services.py`` (a test fails until then).
LATEST_DDI_BUILD_ID = "27C47"
#: The repository's ``main`` moves on to newer builds; its per-build tags never change, so a
#: release keeps downloading the build it was pinned to.
# ".1": the first tag of 27C47 lacks the DDIs of the other platforms. Drop it with the next build.
DDI_REPOSITORY_REF = f"ddi-{LATEST_DDI_BUILD_ID}.1"

#: Product type prefix -> Xcode's name for the platform whose PersonalizedDMG lists the device; iOS otherwise.
PERSONALIZED_DDI_PLATFORMS = {"AppleTV": "tvOS", "Watch": "watchOS", "RealityDevice": "xrOS"}


class MobileImageMounterService(LockdownService):
    """
    Client for the ``com.apple.mobile.mobile_image_mounter`` lockdown service.

    Provides the low-level operations for mounting and unmounting disk images (such as the
    Developer Disk Image) on a device: looking up mounted images, uploading image bytes, mounting
    and unmounting, and the personalization queries used for personalized images. Subclasses
    specialize the behavior for a specific image type via `IMAGE_TYPE`.

    Implemented device-side in ``/usr/libexec/mobile_storage_proxy``.
    """

    # implemented in /usr/libexec/mobile_storage_proxy
    SERVICE_NAME = "com.apple.mobile.mobile_image_mounter"
    RSD_SERVICE_NAME = "com.apple.mobile.mobile_image_mounter.shim.remote"
    IMAGE_TYPE: ClassVar[Optional[str]] = None

    def __init__(self, lockdown: LockdownServiceProvider):
        super().__init__(lockdown)
        self._copy_devices_unsupported = False

    async def _send_recv(self, request: dict[str, Any]) -> dict[str, Any]:
        return await self.service.send_recv_plist(request)

    async def raise_if_cannot_mount(self) -> None:
        """
        Verify that an image of this mounter's `IMAGE_TYPE` can be mounted.

        :raises AlreadyMountedError: If an image of this type is already mounted.
        :raises DeveloperModeIsNotEnabledError: On iOS 16 and later when Developer Mode is disabled.
        """
        assert self.IMAGE_TYPE is not None
        if await self.is_image_mounted(self.IMAGE_TYPE):
            raise AlreadyMountedError()
        if self.lockdown.has_developer_mode and not await self.lockdown.get_developer_mode_status():
            raise DeveloperModeIsNotEnabledError()

    async def copy_devices(self) -> list[dict[str, Any]]:
        """
        List the images currently mounted on the device.

        :returns: List of dictionaries, one per mounted image entry.
        :raises MessageNotSupportedError: If the device does not support the ``CopyDevices`` command.
        """
        response = await self._send_recv({"Command": "CopyDevices"})
        try:
            return response["EntryList"]
        except KeyError as e:
            raise MessageNotSupportedError("CopyDevices", response) from e

    async def list_images(self) -> list[dict[str, Any]]:
        """
        List the images currently mounted on the device, also on devices without ``CopyDevices``.

        Before iOS 14 the only image is the ``Developer`` one, so it is looked up instead and reported
        with the fields ``CopyDevices`` gives it (``DiskImageType``, ``IsMounted``, ``ImageSignature``).

        :returns: List of dictionaries, one per mounted image entry.
        """
        if not self._copy_devices_unsupported:
            try:
                return await self.copy_devices()
            except MessageNotSupportedError:
                # see is_image_mounted(): the legacy proxy hangs up after an unknown command
                self._copy_devices_unsupported = True
                await self.close()
        try:
            signature = await self.lookup_image("Developer")
        except NotMountedError:
            return []
        return [{"DiskImageType": "Developer", "IsMounted": True, "ImageSignature": signature}]

    async def lookup_image(self, image_type: str) -> bytes:
        """
        Look up the signature of a mounted image by its type.

        :param image_type: Image type to look up (e.g. ``Developer`` or ``Personalized``).
        :returns: The image signature. If the device returns a list of signatures, the first is
            returned.
        :raises NotMountedError: If no image of this type is present.
        """
        response = await self._send_recv({"Command": "LookupImage", "ImageType": image_type})

        if not response or not response.get("ImagePresent", True):
            raise NotMountedError()

        signature = response.get("ImageSignature", [])
        if isinstance(signature, list):
            if not signature:
                raise NotMountedError()
            return cast(bytes, signature[0])
        return signature

    async def is_image_mounted(self, image_type: str) -> bool:
        """
        Check whether an image of the given type is mounted.

        :param image_type: Image type to check (e.g. ``Developer`` or ``Personalized``).
        :returns: ``True`` if an image of this type is mounted, ``False`` otherwise.
        """
        try:
            await self.lookup_image(image_type)
        except NotMountedError:
            pass
        else:
            return True
        # LookupImage may return an empty ImageSignature for a Personalized image that IS mounted
        # (observed on iOS 27.0), in which case MountImage would fail with "already mounted".
        # CopyDevices does list such an image, so consult it as well.
        if self._copy_devices_unsupported:
            return False
        try:
            devices = await self.copy_devices()
        except MessageNotSupportedError:
            # Legacy mobile_storage_proxy (observed on iOS 12.5.7) hangs up the connection after
            # answering an unknown command, so drop it for the next command to reconnect, and
            # don't provoke the hangup again.
            self._copy_devices_unsupported = True
            await self.close()
            return False
        return any(device.get("DiskImageType") == image_type for device in devices)

    async def unmount_image(self, mount_path: str) -> None:
        """
        Unmount the image mounted at a given path (available since iOS 14.0).

        :param mount_path: Mount point of the image to unmount (e.g. ``/Developer``).
        :raises UnsupportedCommandError: If the device does not support the ``UnmountImage`` command.
        :raises NotMountedError: If no image is mounted at ``mount_path``.
        :raises InternalError: If the device reports an internal error.
        :raises PyMobileDevice3Exception: For any other error reported by the device.
        """
        request = {"Command": "UnmountImage", "MountPath": mount_path}
        response = await self._send_recv(request)

        error = response.get("Error")
        if error:
            if error == "UnknownCommand":
                raise UnsupportedCommandError()
            elif "There is no matching entry" in response.get("DetailedError", ""):
                raise NotMountedError(f"No image is mounted at {mount_path}.")
            elif error == "InternalError":
                raise InternalError(response)
            else:
                raise PyMobileDevice3Exception(f"The device failed to unmount the image at {mount_path}: {response}")

    async def mount_image(self, image_type: str, signature: bytes, extras: Optional[dict[str, Any]] = None) -> None:
        """
        Mount an image that has already been uploaded to the device.

        :param image_type: Image type to mount (e.g. ``Developer`` or ``Personalized``).
        :param signature: Image signature (or, for personalized images, the IM4M manifest).
        :param extras: Optional additional fields merged into the ``MountImage`` request, such as
            ``ImageTrustCache`` and ``ImageInfoPlist`` for personalized images.
        :raises AlreadyMountedError: If an image of this type is already mounted.
        :raises DeveloperModeIsNotEnabledError: If the device reports Developer Mode is disabled.
        :raises PyMobileDevice3Exception: If the mount does not complete successfully.
        """

        if await self.is_image_mounted(image_type):
            raise AlreadyMountedError()

        request: dict[str, Any] = {"Command": "MountImage", "ImageType": image_type, "ImageSignature": signature}

        if extras is not None:
            request.update(extras)
        response = await self._send_recv(request)

        if "Developer mode is not enabled" in response.get("DetailedError", ""):
            raise DeveloperModeIsNotEnabledError()

        status = response.get("Status")

        if status != "Complete":
            # backstop for when the pre-mount check above missed the mounted image
            if "is already mounted" in response.get("DetailedError", ""):
                raise AlreadyMountedError(
                    f"A {image_type} image is already mounted: {response.get('DetailedError', response)}"
                )
            raise PyMobileDevice3Exception(f"The device failed to mount the {image_type} image: {response}")

    async def upload_image(self, image_type: str, image: bytes, signature: bytes) -> None:
        """
        Upload image bytes to the device in preparation for mounting.

        Issues a ``ReceiveBytes`` command, streams the image bytes once the device acknowledges, and
        waits for completion.

        :param image_type: Image type being uploaded (e.g. ``Developer`` or ``Personalized``).
        :param image: Raw image bytes to upload.
        :param signature: Image signature (or, for personalized images, the IM4M manifest).
        :raises PyMobileDevice3Exception: If the device does not acknowledge or does not complete
            the transfer.
        """
        result = await self.service.send_recv_plist({
            "Command": "ReceiveBytes",
            "ImageType": image_type,
            "ImageSize": len(image),
            "ImageSignature": signature,
        })

        status = result.get("Status")

        if status != "ReceiveBytesAck":
            raise PyMobileDevice3Exception(f"The device refused to receive the {image_type} image: {result}")

        await self.service.sendall(image)
        result = await self.service.recv_plist()

        status = result.get("Status")

        if status != "Complete":
            raise PyMobileDevice3Exception(f"The device failed to receive the {image_type} image: {result}")

    async def query_developer_mode_status(self) -> bool:
        """
        Query whether Developer Mode is enabled on the device.

        :returns: ``True`` if Developer Mode is enabled, ``False`` otherwise.
        :raises MessageNotSupportedError: If the device does not support this command.
        """
        response = await self._send_recv({"Command": "QueryDeveloperModeStatus"})

        try:
            return response["DeveloperModeStatus"]
        except KeyError as e:
            raise MessageNotSupportedError("QueryDeveloperModeStatus", response) from e

    async def query_nonce(self, personalized_image_type: Optional[str] = None) -> bytes:
        """
        Query the personalization nonce used for image personalization.

        :param personalized_image_type: Optional image type to scope the nonce to, sent as
            ``PersonalizedImageType``.
        :returns: The personalization nonce bytes.
        :raises MessageNotSupportedError: If the device does not support this command.
        """
        request = {"Command": "QueryNonce"}
        if personalized_image_type is not None:
            request["PersonalizedImageType"] = personalized_image_type
        response = await self._send_recv(request)
        try:
            return response["PersonalizationNonce"]
        except KeyError as e:
            raise MessageNotSupportedError("QueryNonce", response) from e

    async def query_personalization_identifiers(self, image_type: Optional[str] = None) -> dict[str, Any]:
        """
        Query the device identifiers required to personalize an image (board ID, chip ID, etc.).

        :param image_type: Optional image type to scope the query to, sent as
            ``PersonalizedImageType``.
        :returns: Mapping of personalization identifiers reported by the device.
        :raises MessageNotSupportedError: If the device does not support this command.
        """
        request = {"Command": "QueryPersonalizationIdentifiers"}

        if image_type is not None:
            request["PersonalizedImageType"] = image_type

        response = await self._send_recv(request)

        try:
            return response["PersonalizationIdentifiers"]
        except KeyError as e:
            raise MessageNotSupportedError from e

    async def query_personalization_manifest(self, image_type: str, signature: bytes) -> bytes:
        """
        Fetch a personalization manifest already stored on the device for an image.

        :param image_type: Image type whose manifest is requested.
        :param signature: Signature/digest of the image being queried.
        :returns: The personalization manifest, returned by the device under ``ImageSignature`` but
            actually an IM4M.
        :raises MissingManifestError: If the device has no manifest for the image.
        """
        response = await self._send_recv({
            "Command": "QueryPersonalizationManifest",
            "PersonalizedImageType": image_type,
            "ImageType": image_type,
            "ImageSignature": signature,
        })
        try:
            # The response "ImageSignature" is actually an IM4M
            return response["ImageSignature"]
        except KeyError as e:
            raise MissingManifestError() from e

    async def roll_personalization_nonce(self) -> None:
        """
        Request the device to roll (regenerate) its personalization nonce.

        The device may close the connection while handling this command; a resulting
        `ConnectionTerminatedError` is swallowed and treated as success.
        """
        try:
            await self._send_recv({"Command": "RollPersonalizationNonce"})
        except ConnectionTerminatedError:
            return

    async def roll_cryptex_nonce(self) -> None:
        """
        Request the device to roll (regenerate) its cryptex nonce.

        The device may close the connection while handling this command; a resulting
        `ConnectionTerminatedError` is swallowed and treated as success.
        """
        try:
            await self._send_recv({"Command": "RollCryptexNonce"})
        except ConnectionTerminatedError:
            return


# iOS 17.0 replaced the shared DeveloperDiskImage with a per-device personalized one.
PERSONALIZED_IMAGE_MIN_VERSION = Version("17.0")

# From here the DDI is the Cryptex1 variant, installed over cryptexd: unlike the PersonalizedDMG it
# is not tied to the boards in the DDI's build manifest, so it also covers devices newer than the
# DDI (e.g. the iPhone 18 series, which ships with iOS 27). iOS only installs the DDI as a cryptex
# from 26.4 (see cryptexd.DDI_CRYPTEX_MIN_VERSION), but that is unverified on a device below 27,
# while the PersonalizedDMG lists every board those versions run on and keeps working.
CRYPTEX_IMAGE_MIN_VERSION = Version("27.0")


class PersonalizedDdi(str, enum.Enum):
    """Which iOS 17+ DeveloperDiskImage `auto_mount` installs, overriding its version-based choice."""

    #: The Cryptex1 DDI, installed over ``cryptexd``; needs an RSD tunnel.
    CRYPTEX = "cryptex"
    #: The ``PersonalizedDMG``, mounted over the image mounter. Works where the device cannot
    #: install the cryptex, e.g. a virtual iPhone 27.0 whose sandbox denies cryptexd staging.
    PERSONALIZED_DMG = "personalized-dmg"


class DeveloperDiskImageMounter(MobileImageMounterService):
    """Mounter for the classic (pre-iOS 17) ``Developer`` Disk Image."""

    # Base declares IMAGE_TYPE as an unset Optional[str] sentinel; concrete mounters
    # fix it to a required non-None value. Safe narrowing that the invariance rule over-flags.
    IMAGE_TYPE: ClassVar[str] = "Developer"  # pyright: ignore[reportIncompatibleVariableOverride]

    async def mount(self, image: Path, signature: Path) -> None:
        """
        Upload and mount a Developer Disk Image.

        :param image: Path to the ``.dmg`` image file.
        :param signature: Path to the image's signature file.
        :raises AlreadyMountedError: If a Developer image is already mounted.
        :raises DeveloperModeIsNotEnabledError: On iOS 16+ when Developer Mode is disabled.
        """
        await self.raise_if_cannot_mount()

        image_bytes = Path(image).read_bytes()
        signature_bytes = Path(signature).read_bytes()
        await self.upload_image(self.IMAGE_TYPE, image_bytes, signature_bytes)
        await self.mount_image(self.IMAGE_TYPE, signature_bytes)

    async def umount(self) -> None:
        """Unmount the Developer Disk Image (mounted at ``/Developer``)."""
        await self.unmount_image("/Developer")


class PersonalizedImageMounter(MobileImageMounterService):
    """Mounter for the ``Personalized`` Developer Disk Image used on iOS 17 and later."""

    IMAGE_TYPE: ClassVar[str] = "Personalized"  # pyright: ignore[reportIncompatibleVariableOverride]

    async def mount(
        self, image: Path, build_manifest: Path, trust_cache: Path, info_plist: Optional[dict[str, Any]] = None
    ) -> None:
        """
        Upload and mount a personalized Developer Disk Image.

        Attempts to reuse a personalization manifest already stored on the device; if none exists,
        reconnects and requests a fresh ticket from Apple's TSS server based on ``build_manifest``.

        :param image: Path to the ``.dmg`` image file.
        :param build_manifest: Path to the ``BuildManifest.plist`` used to request a TSS ticket.
        :param trust_cache: Path to the image's loadable trust cache.
        :param info_plist: Optional image info plist sent as ``ImageInfoPlist``.
        :raises AlreadyMountedError: If a Personalized image is already mounted.
        :raises DeveloperModeIsNotEnabledError: If Developer Mode is disabled.
        """
        await self.raise_if_cannot_mount()

        image_bytes = image.read_bytes()
        trust_cache_bytes = trust_cache.read_bytes()

        # try to fetch the personalization manifest if the device already has one
        # in case of failure, the service will close the socket, so we'll have to reestablish the connection
        # and query the manifest from Apple's ticket server instead
        try:
            manifest = await self.query_personalization_manifest(
                "DeveloperDiskImage", hashlib.sha384(image_bytes).digest()
            )
        except MissingManifestError:
            self._service = await self.lockdown.start_lockdown_service(self.service_name)
            manifest = await self.get_manifest_from_tss(plistlib.loads(build_manifest.read_bytes()))

        await self.upload_image(self.IMAGE_TYPE, image_bytes, manifest)

        extras: dict[str, Any] = {}
        if info_plist is not None:
            extras["ImageInfoPlist"] = info_plist
        extras["ImageTrustCache"] = trust_cache_bytes
        await self.mount_image(self.IMAGE_TYPE, manifest, extras=extras)

    async def umount(self) -> None:
        """Unmount the Personalized Developer Disk Image (mounted at ``/System/Developer``)."""
        await self.unmount_image("/System/Developer")

    async def get_manifest_from_tss(self, build_manifest: dict[str, Any]) -> bytes:
        """
        Request an IM4M personalization manifest from Apple's TSS server.

        :param build_manifest: Parsed ``BuildManifest.plist`` contents.
        :returns: The signed IM4M ticket (``ApImg4Ticket``) returned by the TSS server.
        :raises NoSuchBuildIdentityError: If no build identity matches the device's board and chip IDs.
        """
        return await request_personalization_manifest(
            build_manifest,
            await self.query_personalization_identifiers(),
            self.lockdown.ecid,
            await self.query_nonce("DeveloperDiskImage"),
            logger=self.logger,
        )


def select_build_identity(
    build_manifest: dict[str, Any], personalization_identifiers: dict[str, Any]
) -> dict[str, Any]:
    """
    Return the build identity in ``build_manifest`` that matches the device's board and chip IDs.

    :param build_manifest: Parsed ``BuildManifest.plist`` contents.
    :param personalization_identifiers: Device identifiers, as reported by
        `MobileImageMounterService.query_personalization_identifiers`.
    :raises NoSuchBuildIdentityError: If no build identity matches the device's board and chip IDs.
    """
    board_id = personalization_identifiers["BoardId"]
    chip_id = personalization_identifiers["ChipID"]
    for build_identity in build_manifest["BuildIdentities"]:
        # The Cryptex1 identity fits any device, so it has no board or chip ID to match
        if "ApBoardID" not in build_identity or "ApChipID" not in build_identity:
            continue
        if int(build_identity["ApBoardID"], 0) == board_id and int(build_identity["ApChipID"], 0) == chip_id:
            return build_identity
    raise NoSuchBuildIdentityError(
        f"The image's build manifest has no entry for this device (board {board_id}, chip {chip_id})."
    )


async def request_personalization_manifest(
    build_manifest: dict[str, Any],
    personalization_identifiers: dict[str, Any],
    ecid: int,
    ap_nonce: bytes,
    logger: logging.Logger = logger,
) -> bytes:
    """
    Request an IM4M personalization manifest from Apple's TSS server.

    Selects the build identity in ``build_manifest`` matching the device's board and chip IDs,
    builds a TSS request from the supplied personalization identifiers and nonce, and submits it.
    Kept independent of any one service so both the image mounter and ``cryptexd`` can personalize
    the same image.

    :param build_manifest: Parsed ``BuildManifest.plist`` contents.
    :param personalization_identifiers: Device identifiers, as reported by
        `MobileImageMounterService.query_personalization_identifiers`.
    :param ecid: The device's ECID.
    :param ap_nonce: The nonce to personalize against.
    :param logger: Logger for the per-entry decisions.
    :returns: The signed IM4M ticket (``ApImg4Ticket``) returned by the TSS server.
    :raises NoSuchBuildIdentityError: If no build identity matches the device's board and chip IDs.
    """
    request = TSSRequest()

    for key, value in personalization_identifiers.items():
        if key.startswith("Ap,"):
            request.update({key: value})

    board_id = personalization_identifiers["BoardId"]
    chip_id = personalization_identifiers["ChipID"]

    manifest = select_build_identity(build_manifest, personalization_identifiers)["Manifest"]

    parameters: dict[str, Any] = {
        "ApProductionMode": True,
        "ApSecurityDomain": 1,
        "ApSecurityMode": True,
        "ApSupportsImg4": True,
    }

    request.update({
        "@ApImg4Ticket": True,
        "@BBTicket": True,
        "ApBoardID": board_id,
        "ApChipID": chip_id,
        "ApECID": ecid,
        "ApNonce": ap_nonce,
        "ApProductionMode": True,
        "ApSecurityDomain": 1,
        "ApSecurityMode": True,
        "SepNonce": b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        "UID_MODE": False,
    })

    for key, manifest_entry in manifest.items():
        info_dict = manifest_entry.get("Info")
        if info_dict is None:
            continue

        if not manifest_entry.get("Trusted", False):
            logger.debug(f"skipping {key} as it is not trusted")
            continue

        # copy this entry
        tss_entry = dict(manifest_entry)

        # remove obsolete Info node
        tss_entry.pop("Info")

        # handle RestoreRequestRules
        if "RestoreRequestRules" in manifest["LoadableTrustCache"]["Info"]:
            rules = manifest["LoadableTrustCache"]["Info"]["RestoreRequestRules"]
            if rules:
                logger.debug(f"Applying restore request rules for entry {key}")
                tss_entry = request.apply_restore_request_rules(tss_entry, parameters, rules)

        # Make sure we have a Digest key for Trusted items even if empty
        if manifest_entry.get("Digest") is None:
            tss_entry["Digest"] = b""

        request.update({key: tss_entry})

    response = await request.send_receive()
    return response["ApImg4Ticket"]


async def auto_mount_developer(
    lockdown: LockdownServiceProvider,
    xcode: Optional[str] = None,
    version: Optional[str] = None,
    replace: bool = False,
) -> None:
    """
    Auto-detect, downloading if needed, and mount the classic Developer Disk Image.

    Resolves the image under the given Xcode installation for the device's iOS version; if it is not
    present locally, downloads the matching image from the bundled developer disk image repository
    before mounting.

    :param lockdown: Lockdown service provider for the target device.
    :param xcode: Path to the Xcode app bundle to source images from, and to download a missing one
        into. Defaults to ``/Applications/Xcode.app`` for an image it ships, and to a cache under the
        home folder for one it does not (an installed Xcode is not ours to write into).
    :param version: iOS version (``major.minor``) to select the image for. Defaults to the device's
        product version.
    :param replace: Unmount a Developer image that is already mounted, once the one to mount is
        available locally, instead of raising `AlreadyMountedError`.
    :raises AlreadyMountedError: If a Developer image is already mounted and `replace` is not set.
    :raises UnsupportedCommandError: If `replace` is set and the device cannot unmount an image
        (below iOS 14).
    :raises DeveloperDiskImageNotFoundError: If no matching image is available in the repository.
    """
    if version is None:
        product_version = Version(lockdown.product_version)
        version = f"{product_version.major}.{product_version.minor}"
    if xcode is not None:
        image_path = _developer_disk_image_path(Path(xcode), version)
    else:
        # avoid "default"-ing this option, because Windows and Linux won't have this path
        image_path = _developer_disk_image_path(Path("/Applications/Xcode.app"), version)
        if not image_path.exists():
            image_path = _developer_disk_image_path(get_home_folder() / "Xcode.app", version)
    signature = image_path.with_name(f"{image_path.name}.signature")

    async with DeveloperDiskImageMounter(lockdown=lockdown) as image_mounter:
        mounted = await image_mounter.is_image_mounted("Developer")
        if mounted and not replace:
            raise AlreadyMountedError()
        if not image_path.exists():
            _download_developer_disk_image(version, image_path, signature)
        if mounted:
            await image_mounter.umount()
            logger.info("Unmounted the mounted DeveloperDiskImage")
        await image_mounter.mount(image_path, signature)


def _developer_disk_image_path(xcode: Path, version: str) -> Path:
    return xcode / "Contents/Developer/Platforms/iPhoneOS.platform/DeviceSupport" / version / "DeveloperDiskImage.dmg"


def _download_developer_disk_image(version: str, image_path: Path, signature: Path) -> None:
    """Download the DeveloperDiskImage for ``version`` from our repository to ``image_path``."""
    developer_disk_image = DeveloperDiskImageRepository.create().get_developer_disk_image(version)
    if developer_disk_image is None:
        raise DeveloperDiskImageNotFoundError()
    image_path.parent.mkdir(exist_ok=True, parents=True)
    image_path.write_bytes(developer_disk_image.image)
    signature.write_bytes(developer_disk_image.signature)


def fetch_personalized_ddi(product_type: Optional[str] = None) -> tuple[Path, Path, Path]:
    """
    Return the cached Personalized DeveloperDiskImage, downloading it if needed.

    Caches the image, build manifest and trust cache under the home folder, re-downloading them from
    the DeveloperDiskImage repository (at `DDI_REPOSITORY_REF`) when missing or when the cached
    build id does not match `LATEST_DDI_BUILD_ID`.

    :param product_type: the device's product type, e.g. ``AppleTV14,1``, which decides the platform.
    :returns: paths to the image, its ``BuildManifest.plist`` and its trust cache.
    """
    platform = next(
        (p for prefix, p in PERSONALIZED_DDI_PLATFORMS.items() if (product_type or "").startswith(prefix)), "iOS"
    )
    local_path = get_home_folder() / f"Xcode_{platform}_DDI_Personalized"
    local_path.mkdir(parents=True, exist_ok=True)

    image = local_path / "Image.dmg"
    build_manifest = local_path / "BuildManifest.plist"
    trustcache = local_path / "Image.trustcache"

    if (
        not build_manifest.exists()
        or plistlib.loads(build_manifest.read_bytes()).get("ProductBuildVersion") != LATEST_DDI_BUILD_ID
    ):
        # download the Personalized image from our repository
        repo = DeveloperDiskImageRepository.create(ref=DDI_REPOSITORY_REF)
        personalized_image = repo.get_personalized_disk_image(platform)

        image.write_bytes(personalized_image.image)
        build_manifest.write_bytes(personalized_image.build_manifest)
        trustcache.write_bytes(personalized_image.trustcache)
        downloaded_ddi_build_id = plistlib.loads(personalized_image.build_manifest).get("ProductBuildVersion")
        if downloaded_ddi_build_id != LATEST_DDI_BUILD_ID:
            logger.warning(
                "Downloaded personalized image has unexpected ProductBuildVersion "
                f"{downloaded_ddi_build_id}. Please update pymobiledevice3!"
            )
    return image, build_manifest, trustcache


def uses_cryptex_image(lockdown: LockdownServiceProvider) -> bool:
    """Whether the Developer Disk Image can be installed as a cryptex over ``cryptexd``.

    Requires iOS `CRYPTEX_IMAGE_MIN_VERSION` or later, an RSD tunnel, since ``cryptexd`` is not
    reachable over plain lockdown, and a ``cryptexd`` that does not rule out ``CryptexInstall``.
    """
    # Imported here: cryptexd imports this module for `LATEST_DDI_BUILD_ID`
    from pymobiledevice3.services.cryptexd import FEATURE_CRYPTEX_INSTALL, CryptexdService

    if not isinstance(lockdown, RemoteServiceDiscoveryService):
        return False
    if Version(lockdown.product_version) < CRYPTEX_IMAGE_MIN_VERSION:
        return False
    try:
        lockdown.require_feature(CryptexdService.SERVICE_NAME, FEATURE_CRYPTEX_INSTALL)
    except (InvalidServiceError, DeviceFeatureNotSupportedError):
        return False
    return True


async def remove_personalized_ddi(lockdown: LockdownServiceProvider) -> None:
    """
    Remove the iOS 17+ Developer Disk Image, whichever way it was put on the device.

    A DDI installed as a cryptex is uninstalled over ``cryptexd``: the image mounter can unmount
    its image, but that leaves the cryptex installed. One the image mounter mounted is unmounted.
    Does nothing when there is none.

    :param lockdown: Lockdown service provider for the target device.
    :raises RSDRequiredError: without an RSD tunnel on an iOS that can hold the DDI as a cryptex
        (`DDI_CRYPTEX_MIN_VERSION` and later), since only ``cryptexd`` can tell and remove it.
    """
    # Imported here: cryptexd imports this module for `LATEST_DDI_BUILD_ID`
    from pymobiledevice3.services.cryptexd import DDI_CRYPTEX_MIN_VERSION, CryptexdService

    if Version(lockdown.product_version) >= DDI_CRYPTEX_MIN_VERSION:
        if not isinstance(lockdown, RemoteServiceDiscoveryService):
            raise RSDRequiredError(lockdown.udid, lockdown.product_version)
        # Without cryptexd there is none to have installed one
        with contextlib.suppress(InvalidServiceError):
            uninstalled = await CryptexdService(lockdown).uninstall_ddi()
            if uninstalled is not None:
                logger.info(f"Uninstalled the {uninstalled.identifier} {uninstalled.version} cryptex")
    async with PersonalizedImageMounter(lockdown=lockdown) as mounter:
        if await mounter.is_image_mounted(PersonalizedImageMounter.IMAGE_TYPE):
            await mounter.umount()
            logger.info("Unmounted the mounted DeveloperDiskImage")


async def auto_mount_personalized(
    lockdown: LockdownServiceProvider, image: Optional[PersonalizedDdi] = None, replace: bool = False
) -> None:
    """
    Download (if needed) and mount the Personalized Developer Disk Image.

    Prefers the device-agnostic Cryptex1 DDI installed over ``cryptexd``: unlike the
    ``PersonalizedDMG``, whose build manifest only lists the boards known when it was built, it can
    be personalized for devices newer than the DDI itself. From `CRYPTEX_IMAGE_MIN_VERSION` the
    cryptex is the only choice, so plain lockdown is refused with `RSDRequiredError` (which the CLI
    answers by retrying over a tunnel). Below it -- or where `uses_cryptex_image` otherwise rules
    the cryptex out -- mounts the ``PersonalizedDMG`` over the image mounter. `image` overrides
    that choice.

    :param lockdown: Lockdown service provider for the target device.
    :param image: forces this image instead of choosing one by iOS version.
    :param replace: remove a DDI that is already there (see `remove_personalized_ddi`), once the
        one to mount is available locally and known to fit the device, instead of raising
        `AlreadyMountedError`.
    :raises AlreadyMountedError: if a DDI is already there and `replace` is not set.
    :raises RSDRequiredError: when the cryptex is to be installed, or may have to be removed,
        without an RSD tunnel.
    :raises DeveloperDiskImagePlatformError: when the cryptex is to be installed on a device whose
        platform has no known DDI.
    """
    if image is None:
        if not isinstance(lockdown, RemoteServiceDiscoveryService) and (
            Version(lockdown.product_version) >= CRYPTEX_IMAGE_MIN_VERSION
        ):
            raise RSDRequiredError(lockdown.udid, lockdown.product_version)
        image = PersonalizedDdi.CRYPTEX if uses_cryptex_image(lockdown) else PersonalizedDdi.PERSONALIZED_DMG
    elif image == PersonalizedDdi.CRYPTEX and not isinstance(lockdown, RemoteServiceDiscoveryService):
        raise RSDRequiredError(lockdown.udid, lockdown.product_version)

    if image == PersonalizedDdi.CRYPTEX:
        from pymobiledevice3.services.cryptexd import CryptexdService, fetch_cryptex_ddi

        if replace:
            # Downloaded before the mounted image goes, so a failed download costs nothing
            fetch_cryptex_ddi(await CryptexdService(cast(RemoteServiceDiscoveryService, lockdown)).ddi_platform())
            await remove_personalized_ddi(lockdown)
        async with PersonalizedImageMounter(lockdown=lockdown) as mounter:
            await mounter.raise_if_cannot_mount()
        await CryptexdService(cast(RemoteServiceDiscoveryService, lockdown)).auto_install_ddi()
        return

    dmg, build_manifest, trustcache = fetch_personalized_ddi(lockdown.product_type)
    if replace:
        # Checked before the mounted image goes: an image that does not list this device would
        # otherwise fail to mount only after it, leaving the device with none
        async with PersonalizedImageMounter(lockdown=lockdown) as mounter:
            select_build_identity(
                plistlib.loads(build_manifest.read_bytes()), await mounter.query_personalization_identifiers()
            )
        await remove_personalized_ddi(lockdown)
    async with PersonalizedImageMounter(lockdown=lockdown) as mounter:
        await mounter.mount(dmg, build_manifest, trustcache)


def uses_personalized_image(lockdown: LockdownServiceProvider) -> bool:
    """Whether this device personalizes its developer disk image, rather than using a shared one.

    The single place this cutoff is decided. Anything that needs to know which image a device uses
    -- mounting it, or merely reporting whether one is mounted -- asks here, so the rule cannot be
    restated somewhere that then drifts away from what mounting actually does.
    """
    return Version(lockdown.product_version) >= PERSONALIZED_IMAGE_MIN_VERSION


def image_type_for_device(lockdown: LockdownServiceProvider) -> str:
    """The ``IMAGE_TYPE`` this device's developer disk image is mounted under."""
    return (
        PersonalizedImageMounter.IMAGE_TYPE
        if uses_personalized_image(lockdown)
        else DeveloperDiskImageMounter.IMAGE_TYPE
    )


async def auto_mount(
    lockdown: LockdownServiceProvider,
    xcode: Optional[str] = None,
    version: Optional[str] = None,
    image: Optional[PersonalizedDdi] = None,
    replace: bool = False,
) -> None:
    """
    Auto-mount the appropriate Developer Disk Image for the device's iOS version.

    Dispatches to `auto_mount_developer` for iOS versions below 17.0 and to
    `auto_mount_personalized` for iOS 17.0 and later, which installs the Cryptex1 DDI over an RSD
    tunnel from `CRYPTEX_IMAGE_MIN_VERSION` and mounts the ``PersonalizedDMG`` below it.

    :param lockdown: Lockdown service provider for the target device.
    :param xcode: Path to the Xcode app bundle, forwarded to `auto_mount_developer`.
    :param version: iOS version override, forwarded to `auto_mount_developer`.
    :param image: forces this iOS 17+ image, forwarded to `auto_mount_personalized`.
    :param replace: replace a Developer Disk Image that is already mounted instead of raising
        `AlreadyMountedError`. Whatever uses the mounted image's services is cut off.
    :raises ValueError: if `image` is given for a device below iOS 17.0.
    """
    if uses_personalized_image(lockdown):
        await auto_mount_personalized(lockdown, image=image, replace=replace)
    elif image is not None:
        raise ValueError(f"{image.value} is an iOS {PERSONALIZED_IMAGE_MIN_VERSION}+ image")
    else:
        await auto_mount_developer(lockdown, xcode=xcode, version=version, replace=replace)
