import asyncio
import dataclasses
import enum
import logging
import plistlib
from pathlib import Path
from typing import Any, Optional

from developer_disk_image.repo import DeveloperDiskImageRepository
from packaging.version import Version

from pymobiledevice3.common import get_home_folder
from pymobiledevice3.darwin_errno import describe_errno
from pymobiledevice3.exceptions import (
    AlreadyMountedError,
    ConnectionTerminatedError,
    CryptexdError,
    DeveloperDiskImagePlatformError,
    DeviceFeatureNotSupportedError,
)
from pymobiledevice3.remote.remote_service import RemoteService
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.remote.xpc_message import FileTransferType, XpcInt64Type, XpcUInt64Type
from pymobiledevice3.restore.tss import TSSRequest
from pymobiledevice3.safe_paths import resolve_device_path
from pymobiledevice3.services.mobile_image_mounter import (
    DDI_REPOSITORY_REF,
    LATEST_DDI_BUILD_ID,
    PersonalizedImageMounter,
)

logger = logging.getLogger(__name__)


class NonceDomain(enum.IntEnum):
    """
    ``nonce-domain``: an ``img4_nonce_domain_index`` (XNU ``EXTERNAL_HEADERS/img4/nonce.h``).

    cryptexd accepts 1-10 only; index 0 is Apple's internal test domain and fails with a ``cferr``,
    as does anything above 10. Xcode uses an index only for non-Cryptex1 images; Cryptex1 images
    go by `NonceDomainHandle`.

    Sources, to re-verify against a new build:

    - Values and meanings: ``OS_CLOSED_ENUM(img4_nonce_domain_index, ...)`` and the
      ``IMG4_NONCE_DOMAIN_*`` doc comments in XNU's ``EXTERNAL_HEADERS/img4/nonce.h``
      (xnu-12377.1.9).
    - Accepted range: ``_img4_get_nonce_domain_from_index`` in ``/usr/libexec/cryptexd`` and the
      ten ``_img4_nonce_domain_*`` binds of its table (``dyld_info -fixups``), read from
      iPhone18,4 27.0 (24A5370h).
    - Xcode's choices: ``cryptex_core_get_nonce_domain_index`` in macOS's
      ``CryptexKitHost.framework`` (761.1.1), which ``CoreDeviceService`` links.
    - Device check: ``cryptex nonce --nonce-domain N`` for 0-11 on a physical iPhone18,4 27.2
      (24B5084k) and on a virtual iPhone17,3 26.4 (23E246); on both, 0 and 11 do not exist, and
      9 and 10 return the same nonces as handles 3 and 4.
    """

    #: Trust cache personalizations.
    TRUST_CACHE = 1
    #: Personalized disk images. Xcode's choice for a ``pdmg`` image with persistence below 2.
    PDI = 2
    #: Cryptex personalizations (pre-Cryptex1). Xcode's choice for a ``cpxd`` image.
    CRYPTEX = 3
    #: Developer disk image personalizations. Xcode's choice for a ``pdmg`` image with persistence 2.
    DDI = 4
    #: Ephemeral cryptex personalizations.
    EPHEMERAL_CRYPTEX = 5
    #: Null stub for the Cryptex1 ``snuf`` value (software update freshness nonce).
    CRYPTEX1_SNUF_STUB = 6
    #: Cryptex1 boot objects.
    CRYPTEX1_BOOT = 7
    #: Cryptex1 asset brain objects.
    CRYPTEX1_ASSET = 8
    #: Cryptex1 generic supplemental objects.
    CRYPTEX1_GENERIC = 9
    #: Cryptex1 Simulator runtime objects. Also the domain the DDI cryptex is personalized against.
    CRYPTEX1_SIMULATOR = 10


class NonceDomainHandle(enum.IntEnum):
    """
    ``nonce-domain-handle``: the value of a build identity's ``Cryptex1,NonceDomain`` tag.

    Resolved by libimage4's ``img4_nonce_domain_get_from_handle``. This is what Xcode sends for
    any Cryptex1 image, taking the value from the manifest.

    Sources, to re-verify against a new build:

    - Values 1-4 and meanings: the ``IMG4_NONCE_DOMAIN_CRYPTEX1_*`` doc comments in XNU's
      ``EXTERNAL_HEADERS/img4/nonce.h`` (xnu-12377.1.9), each stating the ``Cryptex1,NonceDomain``
      value it corresponds to. The header also gives the snuf stub the value 0, but the table
      below has no entry there.
    - Populated handles, including 8 and 9: the table ``img4_nonce_domain_get_from_handle`` indexes
      in ``/usr/lib/libimage4.dylib``, whose entries point at the ``_img4_nonce_domain_*`` symbols,
      read from iPhone18,4 27.0 (24A5370h).
    - Xcode's use: ``cryptex_core_get_nonce_domain_handle`` and
      ``remote_service_create_nonce_handle_request`` in macOS's ``CryptexKitHost.framework``
      (761.1.1).
    - The DDI's handle: ``Cryptex1,NonceDomain`` of the "Developer Disk Image Cryptex" identity in
      Xcode's ``iOS_DDI/Restore/BuildManifest.plist`` (27A266a).
    - Device check: ``cryptex nonce --nonce-domain-handle N`` for 0-10 on a physical iPhone18,4
      27.2 (24B5084k) and on a virtual iPhone17,3 26.4 (23E246); on both, only 1-4, 8 and 9 exist.
    """

    #: Cryptex1 boot objects.
    CRYPTEX1_BOOT = 1
    #: Cryptex1 asset brain objects.
    CRYPTEX1_ASSET = 2
    #: Cryptex1 generic supplemental objects.
    CRYPTEX1_GENERIC = 3
    #: Cryptex1 Simulator runtime objects. The DDI cryptex identity declares this one.
    CRYPTEX1_SIMULATOR = 4
    #: Named ``cryptex1_generic_ephemeral`` in libimage4; undocumented.
    CRYPTEX1_GENERIC_EPHEMERAL = 8
    #: Named ``cryptex1_generic_erm`` in libimage4; undocumented.
    CRYPTEX1_GENERIC_ERM = 9


#: Identifier the mounted personalized DeveloperDiskImage is installed under.
DDI_CRYPTEX_IDENTIFIER = "com.apple.MobileAsset.DDI"
#: The same on an Apple Watch, whose DDI names itself differently.
WATCHOS_DDI_CRYPTEX_IDENTIFIER = "com.apple.dt.developer-cryptex"


class CryptexAssetType(enum.IntEnum):
    """
    ``image-type-index``: an asset type, by its index in the device's ``cryptex_asset_types`` table.

    The numbering is only valid from iOS 26.4 (see `DDI_CRYPTEX_MIN_VERSION`): that release split
    ``root`` into ``asset_root`` and ``content_root``, shifting every entry after it.

    Source, to re-verify against a new build: the ``cryptex_asset_types`` array in
    ``/usr/lib/libcryptex_core.dylib``, whose entries point at the ``_cryptex_asset_type_*``
    symbols, read from iPhone18,4 27.0 (24A5370h). The manifest keys noted below sit next to their
    tags in the same library's strings.
    """

    CPXD = 0
    LTRS = 1
    C411 = 2
    IM4M = 3
    ASSET_ROOT = 4
    CONTENT_ROOT = 5
    PDMG = 6
    ROOTHASH = 7
    #: ``Cryptex1,GenericTrustCache``.
    GTCD = 8
    #: ``Cryptex1,CryptexInfoPlist``.
    GINF = 9
    #: ``Cryptex1,GenericDmg``; the DDI cryptex's image.
    GDMG = 10
    #: ``Cryptex1,GenericVolume``.
    GTGV = 11
    CX1P = 12


#: ``client-version`` Xcode sends on install, captured from a ``devicectl`` install. It equals the
#: ``ServiceVersion`` cryptexd's launchd plist advertises for the remote service.
CLIENT_VERSION = 3

#: ``persistence`` and ``nonce-persistence`` Xcode sends when installing the DDI cryptex.
#:
#: Xcode's ``CryptexKitHost.framework`` (761.1.1) derives both from one install option in
#: ``OS_cryptex_attr.from(Cryptex.InstallOptions)``: set, it sends 0 and 0; clear, 2 and 1, which
#: is the DDI's case. The option is read from the first byte of ``InstallOptions``, where
#: ``ephemeral`` is the first field, so it is most likely that flag. The same framework's
#: ``CryptexNonceSpec.isEphemeral`` treats ``CryptexPersistence.untilReboot`` as ephemeral and
#: ``.untilSoftwareUpdate`` as not, which makes 0 "until reboot" and 2 / 1 "until software update".
#:
#: Checked on a virtual iPhone17,3 26.4 by installing the DDI and rebooting: a ``persistence`` of
#: 0 is gone after the reboot, 1 and 2 both survive it, and ``nonce-persistence`` 0 or 1 makes no
#: difference to that. Nothing here shows what ends a ``persistence`` of 2, or how 1 differs.
DDI_PERSISTENCE = 2
DDI_NONCE_PERSISTENCE = 1

#: Seconds `CryptexdService.install` waits for cryptexd's reply once every payload is pushed.
#:
#: cryptexd can fail an install without ever replying: on a virtual iPhone 27.0 (24A435) whose
#: kernel sandbox denies it ``F_SETPROTECTIONCLASS``, it logs "staging failed [1: Operation not
#: permitted]" and leaves the connection open and silent, so an unbounded wait hangs forever.
INSTALL_REPLY_TIMEOUT = 60

#: Earliest iOS that installs the DeveloperDiskImage as a cryptex; below it the DDI goes through the
#: image mounter's PersonalizedDMG, as `auto_mount` does there. Read from the firmware, two things
#: change between 26.3.1 and 26.4 and match 27.0 from 26.4 on (#1991):
#:
#: - The platform sandbox profile's rule for cryptex mounts. Below 26.4, cryptexd imports a Cryptex1
#:   image but the kernel denies it mounting one at ``/System/Developer``, the DDI's
#:   ``RequiredMountPath`` ("deny(1) file-mount /System/Developer" on 26.0.1).
#: - The asset type table, whose ``root`` entry iOS 26.4 split into ``asset_root`` and
#:   ``content_root``. Below it `CryptexAssetType.GDMG` names Cryptex1,GenericVolume (``gtgv``)
#:   instead, and cryptexd crashes on the volume hash that follows: "asset already present:
#:   Cryptex1,GenericVolume".
DDI_CRYPTEX_MIN_VERSION = Version("26.4")

#: `DeviceFeatureNotSupportedError.feature` when the iOS is below `DDI_CRYPTEX_MIN_VERSION`.
FEATURE_DDI_CRYPTEX = "DeveloperDiskImage cryptex install"


#: Capability tags cryptexd advertises in the RSD handshake (``peer_info`` ``Features``).
FEATURE_CRYPTEX_INSTALL = "CryptexInstall"
FEATURE_READ_IDENTIFIERS = "ReadIdentifiers"


#: Where Xcode unpacks ``CoreDevice/CandidateDDIs/iOS_DDI.dmg``, for hosts that have Xcode.
XCODE_DDI_RESTORE_DIR = Path("/Library/Developer/DeveloperDiskImages/iOS_DDI/Restore")

#: A device's product class (``img4_chip_clas``) -> Xcode's name for the platform of its DDI. Each DDI's
#: BuildManifest declares its own as ``Cryptex1,ProductClass``; a device refuses the DDI of another
#: class with "invalid asset: ginf", although Apple signs it (#2305).
DDI_PLATFORMS = {
    0xF2: "iOS",
    0xF3: "watchOS",
    0xF4: "tvOS",  # HomePod too
    0xF5: "xrOS",
}

#: The one build identity that describes a cryptex, out of ~141 in the DDI's BuildManifest.
CRYPTEX_VARIANT_SUFFIX = "Developer Disk Image Cryptex"

#: Manifest key declaring where a payload lives -> the `CryptexImage` field holding its bytes.
CRYPTEX1_PAYLOAD_KEYS = {
    "Cryptex1,GenericDmg": "image",
    "Cryptex1,GenericTrustCache": "trustcache",
    "Cryptex1,CryptexInfoPlist": "cryptex_info",
    "Cryptex1,GenericVolume": "root_hash",
}


def fetch_cryptex_ddi(platform: str = "iOS") -> Path:
    """
    Return a cached Cryptex1 DDI ``Restore`` directory, downloading it if needed.

    The cryptex assets are downloaded from the DeveloperDiskImage repository and cached under the
    home folder, exactly as `fetch_personalized_ddi` does for the image mounter, so installing a
    DDI over ``cryptexd`` needs no Xcode and works on any host. The cache is refreshed when it is
    missing or when its build id does not match `LATEST_DDI_BUILD_ID`.

    Each payload is written to the relative path the downloaded ``BuildManifest.plist`` declares
    for it, which makes the cache a `Restore` directory `load_cryptex1_assets` reads directly. A
    path that would leave the cache directory raises `DevicePathError` before anything is written.

    :param platform: Xcode's name for the device's platform, one of `DDI_PLATFORMS`' values.
    :returns: path to the cached ``Restore`` directory.
    """
    local_path = get_home_folder() / f"Xcode_{platform}_DDI_Cryptex"
    local_path.mkdir(parents=True, exist_ok=True)
    build_manifest = local_path / "BuildManifest.plist"

    if (
        not build_manifest.exists()
        or plistlib.loads(build_manifest.read_bytes()).get("ProductBuildVersion") != LATEST_DDI_BUILD_ID
    ):
        logger.info(f"Downloading the {platform} Cryptex1 DeveloperDiskImage")
        cryptex_image = DeveloperDiskImageRepository.create(ref=DDI_REPOSITORY_REF).get_cryptex_disk_image(platform)

        identity = _cryptex_build_identity(plistlib.loads(cryptex_image.build_manifest), build_manifest)
        # The manifest is downloaded data: check every destination before writing anything, and
        # write the manifest last so an interrupted download is not mistaken for a complete cache.
        payloads = {
            resolve_device_path(local_path, identity["Manifest"][key]["Info"]["Path"]): getattr(cryptex_image, field)
            for key, field in CRYPTEX1_PAYLOAD_KEYS.items()
        }
        for payload, data in payloads.items():
            payload.parent.mkdir(parents=True, exist_ok=True)
            payload.write_bytes(data)
        build_manifest.write_bytes(cryptex_image.build_manifest)

        downloaded_build_id = plistlib.loads(cryptex_image.build_manifest).get("ProductBuildVersion")
        if downloaded_build_id != LATEST_DDI_BUILD_ID:
            logger.warning(
                f"Downloaded cryptex image has unexpected ProductBuildVersion {downloaded_build_id}. "
                "Please update pymobiledevice3!"
            )
    return local_path


def _cryptex_build_identity(build_manifest: dict[str, Any], source: Path) -> dict[str, Any]:
    """Return the one build identity in `build_manifest` that describes a cryptex.

    :raises FileNotFoundError: if the manifest has no cryptex identity.
    """
    identity = next(
        (
            identity
            for identity in build_manifest["BuildIdentities"]
            if identity.get("Info", {}).get("Variant", "").endswith(CRYPTEX_VARIANT_SUFFIX)
        ),
        None,
    )
    if identity is None:
        raise FileNotFoundError(f"no {CRYPTEX_VARIANT_SUFFIX!r} build identity in {source}")
    return identity


def require_ddi_cryptex_support(product_version: str, identifier: Optional[str]) -> None:
    """Raise unless this iOS installs the DeveloperDiskImage as a cryptex (see `DDI_CRYPTEX_MIN_VERSION`).

    :param product_version: the device's iOS version.
    :param identifier: the device's UDID, for the error.
    :raises DeviceFeatureNotSupportedError: below `DDI_CRYPTEX_MIN_VERSION`.
    """
    if Version(product_version) < DDI_CRYPTEX_MIN_VERSION:
        raise DeviceFeatureNotSupportedError(
            CryptexdService.SERVICE_NAME, FEATURE_DDI_CRYPTEX, identifier, product_version
        )


def unwrap_nonce(blob: bytes) -> bytes:
    """Extract the nonce from cryptexd's nonce structure.

    ``get-nonce`` returns 56 bytes: a 2-byte lead, the nonce, then a little-endian uint32 length.
    The nonce inside is what TSS wants (verified: it matches both
    `MobileImageMounterService.query_nonce` and the ``cnch`` tag of Xcode's ticket byte-for-byte).
    """
    return blob[2 : 2 + int.from_bytes(blob[-4:], "little")]


@dataclasses.dataclass
class InstalledCryptex:
    """A cryptex currently installed on the device (e.g. the mounted DeveloperDiskImage)."""

    identifier: str
    version: str


@dataclasses.dataclass
class Cryptex1Assets:
    """The four payloads and the parameters needed to install a Cryptex1 image."""

    image: bytes
    trustcache: bytes
    info: bytes
    volumehash: bytes
    cryptex1_properties: dict[str, Any]
    build_identity: dict[str, Any]

    @property
    def nonce_domain(self) -> int:
        """Handle (not index) of the nonce domain this cryptex is personalized against."""
        return int(self.build_identity["Cryptex1,NonceDomain"])


def load_cryptex1_assets(restore_dir: Optional[Path] = None) -> Cryptex1Assets:
    """
    Load the Cryptex1 DDI payloads and parameters out of an unpacked DDI ``Restore`` directory.

    Unlike the mounter's ``PersonalizedDMG``, the ``Cryptex1,GenericDmg`` is not personalized —
    it is byte-identical across devices, and only the info plist, trust cache and volume hash are.

    Payload locations are read from the build manifest rather than assumed, so this works both on
    Xcode's own bundle and on a copy published by the DeveloperDiskImage repository, whose file
    names are normalized (its manifest is rewritten to match).

    :param restore_dir: an unpacked DDI ``Restore`` directory; defaults to the cached download from
        the DeveloperDiskImage repository, so no Xcode installation is required.
    :raises FileNotFoundError: if the bundle (or its cryptex build identity) is not present.
    """
    if restore_dir is None:
        restore_dir = fetch_cryptex_ddi()
    manifest_path = restore_dir / "BuildManifest.plist"
    if not manifest_path.exists():
        raise FileNotFoundError(f"no DDI BuildManifest at {manifest_path}; is Xcode installed?")
    build_manifest = plistlib.loads(manifest_path.read_bytes())

    build_id = build_manifest.get("ProductBuildVersion")
    if build_id != LATEST_DDI_BUILD_ID:
        logger.warning(
            f"DDI bundle at {restore_dir} has build id {build_id}, but this release expects "
            f"{LATEST_DDI_BUILD_ID}. Update Xcode, or pymobiledevice3, if the install is rejected."
        )

    build_identity = _cryptex_build_identity(build_manifest, manifest_path)
    manifest = build_identity["Manifest"]

    def read(key: str) -> bytes:
        return resolve_device_path(restore_dir, manifest[key]["Info"]["Path"]).read_bytes()

    # Mirrors the dict Xcode sends; the integers must be uint64 or the daemon rejects them.
    cryptex1_properties: dict[str, Any] = {
        "Cryptex1,UseProductClass": build_identity["Cryptex1,UseProductClass"],
        "MountedCryptex": False,
        "Cryptex1,SubType": XpcUInt64Type(build_identity["Cryptex1,SubType"]),
        "Cryptex1,NonceDomain": XpcUInt64Type(build_identity["Cryptex1,NonceDomain"]),
        "Cryptex1,Version": build_identity["Cryptex1,Version"],
        "Cryptex1,PreauthVersion": build_identity["Cryptex1,PreauthorizationVersion"],
    }
    return Cryptex1Assets(
        image=read("Cryptex1,GenericDmg"),
        trustcache=read("Cryptex1,GenericTrustCache"),
        info=read("Cryptex1,CryptexInfoPlist"),
        volumehash=read("Cryptex1,GenericVolume"),
        cryptex1_properties=cryptex1_properties,
        build_identity=build_identity,
    )


class CryptexdService(RemoteService):
    """
    Query ``cryptexd`` over RemoteXPC (``com.apple.security.cryptexd.remote``).

    The service takes ``{"routine": <name>, "argv": {...}}`` requests and answers with either
    ``{"error": 0, "argv": <result>}`` on success or ``{"cferr": {...}}`` on failure, where
    ``error`` is a device-side Darwin errno.

    All six routines the daemon dispatches are implemented: ``read-personalization-id``,
    ``copy-installed``, ``get-nonce``, ``roll-nonce``, ``uninstall`` and ``install``. The last one
    delivers its payloads as out-of-band XPC file transfers, so unlike the others it keeps one
    connection open across the request and the transfers.

    Each call opens and closes its own connection, so instances need no ``connect()`` and are
    freely reusable.

    Requires an iOS 17+ RSD tunnel.
    """

    SERVICE_NAME = "com.apple.security.cryptexd.remote"

    def __init__(self, rsd: RemoteServiceDiscoveryService):
        super().__init__(rsd, self.SERVICE_NAME)

    async def connect(self) -> None:
        """No-op: `invoke` manages its own connection."""

    async def close(self) -> None:
        """No-op: `invoke` closes the connection it opened."""

    async def invoke(self, routine: str, argv: dict[str, Any]) -> Any:
        """
        Send a single ``routine`` request on a fresh connection and return its ``argv`` payload.

        :param routine: routine name, e.g. ``read-personalization-id``.
        :param argv: named arguments for the routine.
        :raises CryptexdError: if the daemon answered with a ``cferr`` or a non-zero ``error``.
        """
        connection = self.rsd.start_remote_service(self.SERVICE_NAME)
        await connection.connect()
        try:
            response = await connection.send_receive_request({"routine": routine, "argv": argv})
        finally:
            await connection.close()
        return self._unwrap(routine, response)

    @staticmethod
    def _unwrap(routine: str, response: dict[str, Any]) -> Any:
        """Raise on a failed reply, otherwise return its ``argv`` payload."""
        cferr: Optional[dict[str, Any]] = response.get("cferr")
        if cferr is not None:
            user_info: dict[str, Any] = cferr.get("cferr_userinfo") or {}
            raise CryptexdError(
                f"{routine} failed: {user_info.get('NSLocalizedDescription', cferr)} "
                f"({cferr.get('cferr_domain')}: {cferr.get('cferr_code')})"
            )
        # Successful replies carry error=0; read-personalization-id omits the key entirely.
        error = response.get("error", 0)
        if error:
            raise CryptexdError(f"{routine} failed: {describe_errno(error)}")
        return response.get("argv")

    async def install(
        self,
        image: bytes,
        trustcache: bytes,
        im4m: bytes,
        info: bytes,
        volumehash: bytes,
        cryptex1_properties: dict[str, Any],
        image_type_index: int = CryptexAssetType.GDMG,
        persistence: int = DDI_PERSISTENCE,
        nonce_persistence: int = DDI_NONCE_PERSISTENCE,
        auth: int = 0,
    ) -> None:
        """
        Install a cryptex.

        The five payloads are announced in the request as XPC file transfers and then pushed on
        their own streams; the daemon only replies once it has consumed all of them.

        The request shape mirrors what Xcode sends, captured off the wire during a
        ``devicectl`` DDI install. Two details are easy to get wrong: the cryptex is identified
        solely by `info` (a ``CryptexInfoPlist``) — there is no identifier argument, and omitting
        it makes the daemon log every line as ``[anonymous]`` — and the integers inside
        `cryptex1_properties` must be **uint64**, since int64 is rejected with
        ``Cryptex1,NonceDomain [79: Inappropriate file type or format]``.

        The `im4m` must be a *Cryptex1* ticket bound to the current nonce of the identity's
        ``Cryptex1,NonceDomain`` — see `TSSRequest.add_cryptex1_tags`. A ticket personalized
        against any other nonce is rejected while importing the first asset, which the device
        reports as ``invalid asset: ginf`` and logs as
        ``Manifest no longer valid [70: Stale NFS file handle]``.

        :param image: the cryptex disk image, i.e. the build manifest's ``Cryptex1,GenericDmg``.
        :param trustcache: ``Cryptex1,GenericTrustCache``.
        :param im4m: the Cryptex1 personalization ticket.
        :param info: ``Cryptex1,CryptexInfoPlist``; names and versions the cryptex.
        :param volumehash: ``Cryptex1,GenericVolume`` root hash; without it the daemon reports
            "AuthAPFS will not be supported".
        :param cryptex1_properties: the ``Cryptex1,*`` parameters from the build identity.
        :param image_type_index: the image's `CryptexAssetType`.
        :param persistence: cryptex persistence mode.
        :param nonce_persistence: nonce persistence mode.
        :param auth: authentication mode.
        :raises CryptexdError: if the daemon rejected the request, the install failed, or the daemon
            closed the connection or sent no reply within `INSTALL_REPLY_TIMEOUT` seconds.
        :raises DeviceFeatureNotSupportedError: if the device does not advertise the
            ``CryptexInstall`` capability.
        """
        self.rsd.require_feature(self.SERVICE_NAME, FEATURE_CRYPTEX_INSTALL)
        transfers = [
            ("image", image),
            ("trustcache", trustcache),
            ("im4m", im4m),
            ("info", info),
            ("volumehash", volumehash),
        ]
        argv: dict[str, Any] = {
            "auth": XpcUInt64Type(auth),
            "client-version": XpcUInt64Type(CLIENT_VERSION),
            "cryptex1-properties": cryptex1_properties,
            "image-type-index": XpcInt64Type(image_type_index),
            "nonce-persistence": XpcUInt64Type(nonce_persistence),
            "persistence": XpcUInt64Type(persistence),
        }
        for transfer_id, (key, payload) in enumerate(transfers, start=1):
            argv[key] = FileTransferType(transfer_size=len(payload), transfer_id=transfer_id)

        connection = self.rsd.start_remote_service(self.SERVICE_NAME)
        await connection.connect()
        try:
            await connection.send_request({"routine": "install", "argv": argv}, wanting_reply=True)
            for transfer_id, (_, payload) in enumerate(transfers, start=1):
                await connection.send_file_transfer(transfer_id, payload)
            response = await asyncio.wait_for(connection.receive_response(), INSTALL_REPLY_TIMEOUT)
        except asyncio.TimeoutError as e:
            raise CryptexdError(
                f"install failed: cryptexd did not reply within {INSTALL_REPLY_TIMEOUT} seconds of receiving "
                "the payloads, so it most likely failed without replying; "
                "`pymobiledevice3 syslog live -m cryptexd` shows why"
            ) from e
        except ConnectionTerminatedError as e:
            raise CryptexdError(
                "install failed: cryptexd closed the connection without replying, so it most likely "
                "rejected or crashed on the request; `pymobiledevice3 syslog live -m cryptexd` shows why"
            ) from e
        finally:
            await connection.close()
        self._unwrap("install", response)

    @staticmethod
    def _nonce_selector(nonce_domain: Optional[int], nonce_domain_handle: Optional[int]) -> dict[str, Any]:
        """Build the argv selecting a nonce domain, by index or by handle.

        The daemon accepts either form and reports them separately ("nonce domain doesn't exist for
        index: ..." versus "... for handle: ...").
        """
        if nonce_domain is not None and nonce_domain_handle is not None:
            raise ValueError("pass either nonce_domain or nonce_domain_handle, not both")
        if nonce_domain_handle is not None:
            return {"nonce-domain-handle": XpcUInt64Type(nonce_domain_handle)}
        domain = NonceDomain.PDI if nonce_domain is None else nonce_domain
        return {"nonce-domain": XpcUInt64Type(domain)}

    async def cryptex_nonce(self, nonce_domain_handle: int) -> bytes:
        """Read a nonce domain's nonce, unwrapped from the daemon's nonce structure.

        .. note::
            The selector is a **handle**, which is what a build identity's ``Cryptex1,NonceDomain``
            holds — not an index. The two tables overlap but disagree: on an iPhone 11 the DDI
            cryptex nonce is handle 4, which is index 10, while index 4 is an unrelated domain.
            Personalizing against the index-4 nonce produces a ticket the device rejects at import
            with ``Manifest no longer valid [70: Stale NFS file handle]``.

        :param nonce_domain_handle: handle of the nonce domain, e.g. a ``Cryptex1,NonceDomain``.
        """
        return unwrap_nonce(await self.get_nonce(nonce_domain_handle=nonce_domain_handle))

    async def auto_install_ddi(self, restore_dir: Optional[Path] = None) -> InstalledCryptex:
        """
        Personalize and install the DeveloperDiskImage cryptex entirely through ``cryptexd``.

        This is the cryptex equivalent of the image mounter's ``auto-mount``: it assembles the
        payloads, reads the device's personalization identifiers and cryptex nonce, has Apple sign
        a Cryptex1 ticket for them, and installs the result — all over ``cryptexd``, without the
        image mounter.

        :param restore_dir: an unpacked DDI ``Restore`` directory; defaults to the cached download
            of the device's platform from the DeveloperDiskImage repository, so no Xcode installation
            is required.
        :returns: the installed cryptex, as reported back by `copy_installed`.
        :raises AlreadyMountedError: if a Personalized image is already mounted, be it the DDI
            cryptex or one the image mounter mounted. A DDI cryptex that is installed but no
            longer mounted is replaced instead.
        :raises CryptexdError: if the daemon rejected the image.
        :raises TSSError: if Apple refused to sign the personalization request.
        :raises DeviceFeatureNotSupportedError: below `DDI_CRYPTEX_MIN_VERSION`.
        :raises DeveloperDiskImagePlatformError: without `restore_dir`, if there is no DDI for the
            device's platform.
        """
        # Before asking Apple to sign anything the device cannot mount
        require_ddi_cryptex_support(self.rsd.product_version, self.rsd.udid)
        already_installed = await self._installed_ddi()
        mounted = await self._ddi_mounted_by_image_mounter()
        if already_installed is not None and mounted:
            raise AlreadyMountedError(
                f"The {already_installed.identifier} {already_installed.version} cryptex is already installed."
            )
        if mounted:
            raise AlreadyMountedError("A Personalized developer disk image is already mounted by the image mounter.")
        if restore_dir is None:
            # Before the installed cryptex goes, so a failed download costs nothing
            restore_dir = fetch_cryptex_ddi(await self.ddi_platform())
        if already_installed is not None:
            # The image mounter can unmount a cryptex's image (`mounter umount-personalized`) while
            # cryptexd keeps the cryptex installed: nothing is at /System/Developer, yet installing
            # over it fails with EEXIST. Observed on iPhone19,4 27.2.1.
            logger.warning(
                f"The {already_installed.identifier} {already_installed.version} cryptex is installed but its "
                "image is not mounted; uninstalling it to install it again"
            )
            await self.uninstall(already_installed.identifier)

        assets = load_cryptex1_assets(restore_dir)
        request = TSSRequest()
        request.add_cryptex1_tags(
            assets.build_identity,
            await self.read_personalization_identifiers(),
            await self.cryptex_nonce(assets.nonce_domain),
        )
        response = await request.send_receive()
        im4m = response.get("Cryptex1,Ticket") or response["ApImg4Ticket"]

        await self.install(
            assets.image,
            assets.trustcache,
            im4m,
            assets.info,
            assets.volumehash,
            assets.cryptex1_properties,
        )
        ddi = await self._installed_ddi()
        if ddi is None:
            raise CryptexdError("install reported success but no DeveloperDiskImage cryptex is installed")
        return ddi

    async def ddi_platform(self) -> str:
        """Return the platform whose DeveloperDiskImage this device takes, one of `DDI_PLATFORMS`' values.

        :raises DeveloperDiskImagePlatformError: if the device's product class is not a known one.
        """
        identifiers = await self.read_personalization_identifiers()
        if "img4_chip_clas" not in identifiers:
            # Not seen on any device so far; the iOS DDI is what every device got before
            return "iOS"
        product_class = int(identifiers["img4_chip_clas"])
        platform = DDI_PLATFORMS.get(product_class)
        if platform is None:
            raise DeveloperDiskImagePlatformError(
                f"No DeveloperDiskImage is known for {self.rsd.product_type} (product class {product_class:#x}). Install "
                "the one for its platform with `pymobiledevice3 cryptex auto-install --restore-dir`"
            )
        return platform

    async def _ddi_mounted_by_image_mounter(self) -> bool:
        """Whether the image mounter reports a Personalized image mounted at ``/System/Developer``.

        It reports the DDI cryptex while that is mounted, and also an image it mounted itself. The
        latter is not a cryptex, so `copy_installed` does not report it, yet it holds the mount
        path the DDI cryptex needs: installing over it fails with
        ``mkdir custom mount path: /System/Developer [17: File exists]``.
        """
        async with PersonalizedImageMounter(lockdown=self.rsd) as mounter:
            return await mounter.is_image_mounted(PersonalizedImageMounter.IMAGE_TYPE)

    async def uninstall_ddi(self) -> Optional[InstalledCryptex]:
        """
        Uninstall the DeveloperDiskImage cryptex, if one is installed.

        :returns: the cryptex that was uninstalled, or ``None`` if none was installed.
        :raises CryptexdError: if removal failed.
        """
        installed = await self._installed_ddi()
        if installed is not None:
            await self.uninstall(installed.identifier)
        return installed

    async def _installed_ddi(self) -> Optional[InstalledCryptex]:
        """Return the installed DeveloperDiskImage cryptex, or ``None`` if there is none."""
        installed = await self.copy_installed()
        identifiers = (DDI_CRYPTEX_IDENTIFIER, WATCHOS_DDI_CRYPTEX_IDENTIFIER)
        return next((cryptex for cryptex in installed if cryptex.identifier in identifiers), None)

    async def read_personalization_identifiers(self) -> dict[str, Any]:
        """
        Read the device's AppleImage4 chip instance, used to personalize a cryptex.

        The returned mapping uses the daemon's ``img4_chip_*`` key names, e.g. ``img4_chip_chip``
        (ChipID), ``img4_chip_bord`` (BoardID) and ``img4_chip_ecid`` (ECID).

        :raises DeviceFeatureNotSupportedError: if the device does not advertise the
            ``ReadIdentifiers`` capability.
        """
        self.rsd.require_feature(self.SERVICE_NAME, FEATURE_READ_IDENTIFIERS)
        return await self.invoke("read-personalization-id", {})

    async def copy_installed(self) -> list[InstalledCryptex]:
        """
        List the cryptexes currently installed on the device.

        On a device with a mounted personalized DeveloperDiskImage this reports
        ``com.apple.MobileAsset.DDI`` together with its version.
        """
        argv: dict[str, Any] = await self.invoke("copy-installed", {}) or {}
        entries: list[dict[str, Any]] = argv.get("remote-cryptex-array", [])
        return [
            InstalledCryptex(
                identifier=entry["remote-cryptex-identifier"],
                version=entry["remote-cryptex-version"],
            )
            for entry in entries
        ]

    async def get_nonce(self, nonce_domain: Optional[int] = None, nonce_domain_handle: Optional[int] = None) -> bytes:
        """
        Read the nonce for a nonce domain.

        The returned blob is the nonce structure, not the bare nonce: on current devices it is
        56 bytes carrying the 48-byte nonce at offset 2. `MobileImageMounterService.query_nonce`
        returns those 48 bytes alone.

        :param nonce_domain: index into the daemon's nonce-domain table; defaults to
                             `NonceDomain.PDI` when neither selector is given.
        :param nonce_domain_handle: handle of the nonce domain, as an alternative to `nonce_domain`.
        :raises ValueError: if both selectors are given.
        :raises CryptexdError: if the domain does not exist or has no nonce.
        """
        argv = await self.invoke("get-nonce", self._nonce_selector(nonce_domain, nonce_domain_handle))
        return argv["nonce"]

    async def roll_nonce(self, nonce_domain: Optional[int] = None, nonce_domain_handle: Optional[int] = None) -> None:
        """
        Roll (regenerate) the nonce for a nonce domain.

        This invalidates anything personalized against the previous nonce — notably a mounted
        personalized DeveloperDiskImage, which must be re-personalized and re-mounted afterwards.

        .. warning::
            Unverified: no argv shape found so far actually rolls the nonce. Placing the selector
            in ``argv`` (which is where ``get-nonce`` reads it, and where uint64 works) fails with
            ``key nonce-domain doesn't exist``; placing it at the top level of the request returns
            a reply with no error but leaves the nonce unchanged. The daemon reads it from
            somewhere else again — ``_sub_remote_service_demux`` fetches both selectors with
            ``xpc_dictionary_get_uint64``, so the type is right and only the location is wrong.

        :param nonce_domain: index into the daemon's nonce-domain table; defaults to
                             `NonceDomain.PDI` when neither selector is given.
        :param nonce_domain_handle: handle of the nonce domain, as an alternative to `nonce_domain`.
        :raises ValueError: if both selectors are given.
        :raises CryptexdError: if the domain does not exist or the roll failed.
        """
        await self.invoke("roll-nonce", self._nonce_selector(nonce_domain, nonce_domain_handle))

    async def uninstall(self, identifier: str, version: Optional[str] = None) -> None:
        """
        Uninstall an installed cryptex.

        :param identifier: cryptex identifier as reported by `copy_installed`, e.g.
                           ``com.apple.MobileAsset.DDI``.
        :param version: optional version to scope the removal to.
        :raises CryptexdError: if no such cryptex is installed (``errno 2``) or removal failed.
        :raises DeviceFeatureNotSupportedError: if the device does not advertise the
            ``CryptexInstall`` capability.
        """
        self.rsd.require_feature(self.SERVICE_NAME, FEATURE_CRYPTEX_INSTALL)
        argv: dict[str, Any] = {"remote-cryptex-identifier": identifier}
        if version is not None:
            argv["remote-cryptex-version"] = version
        await self.invoke("uninstall", argv)
