import asyncio
import binascii
import hashlib
import os
import plistlib
import struct
import tempfile
import time
import typing
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional
from zipfile import ZipFile, ZipInfo

import requests
from ipsw_parser.build_identity import BuildIdentity
from ipsw_parser.ipsw import IPSW

from pymobiledevice3.exceptions import (
    ConnectionFailedError,
    NoDeviceConnectedError,
    ProtocolError,
    PyMobileDevice3Exception,
    RestoreFailedError,
)
from pymobiledevice3.progress import BYTES_UNIT, ProgressBar
from pymobiledevice3.restore.asr import DEFAULT_ASR_SYNC_PORT, ASRClient
from pymobiledevice3.restore.base_restore import (
    RESTORE_VARIANT_ERASE_INSTALL,
    RESTORE_VARIANT_MACOS_RECOVERY_OS,
    RESTORE_VARIANT_UPGRADE_INSTALL,
    BaseRestore,
)
from pymobiledevice3.restore.consts import PROGRESS_BAR_OPERATIONS, lpol_file
from pymobiledevice3.restore.device import Device
from pymobiledevice3.restore.fdr import FDRClient, fdr_type, start_fdr_task
from pymobiledevice3.restore.ftab import Ftab
from pymobiledevice3.restore.mbn import mbn_mav25_stitch, mbn_stitch
from pymobiledevice3.restore.recovery import Behavior, Recovery
from pymobiledevice3.restore.restore_options import RestoreOptions, recovery_os_partition_size
from pymobiledevice3.restore.restored_client import RestoredClient
from pymobiledevice3.restore.tss import PREFETCHABLE_UPDATERS, TSSRequest, TSSResponse
from pymobiledevice3.service_connection import ServiceConnection
from pymobiledevice3.utils import asyncio_print_traceback, plist_access_path

GLOBAL_MANIFEST_DEFAULT_PREFIX = "apticket"

# Apple's host never streams FirmwareData in chunks larger than this, whatever restored asks for
# (MobileDevice `_handleFirmwareUpdaterRequest`).
FIRMWARE_DATA_MAX_CHUNK_SIZE = 0x40000
# Component data goes out as binary plists: XML base64-encodes each chunk, inflating it by ~40%
# on the wire, which caps component uploads well below the link rate. restored parses either.
FILE_DATA_FORMAT = plistlib.FMT_BINARY


def firmware_response_messages(fwdict: dict[str, Any], chunk_size: Optional[int]) -> list[dict[str, Any]]:
    """
    Split a FirmwareUpdaterData reply the way Apple's host does.

    Without a ``DataChunkSize`` in the request (or without a ``FirmwareData`` blob) the whole response goes
    in one ``FirmwareResponseData`` message. Otherwise the tickets go first with the blob's ``DataSize``, the
    blob follows in ``FirmwareResponseData`` chunks of at most ``chunk_size`` (capped at 256 KiB), and an
    empty chunk flagged ``DataDone`` terminates the stream.
    """
    firmware = fwdict.get("FirmwareData")
    if not chunk_size or chunk_size < 1 or not isinstance(firmware, bytes):
        return [{"FirmwareResponseData": fwdict}]
    chunk_size = min(chunk_size, FIRMWARE_DATA_MAX_CHUNK_SIZE)
    header = {key: value for key, value in fwdict.items() if key != "FirmwareData"}
    messages: list[dict[str, Any]] = [{"FirmwareResponseData": header, "DataSize": len(firmware)}]
    messages.extend(
        {"FirmwareResponseData": firmware[offset : offset + chunk_size]}
        for offset in range(0, len(firmware), chunk_size)
    )
    messages.append({"FirmwareResponseData": b"", "DataDone": True})
    return messages


def global_manifest_path(
    variant: str, device_class: str, prefix: str = GLOBAL_MANIFEST_DEFAULT_PREFIX, suffix: str = ""
) -> str:
    """Build the hardcoded IPSW path of a global (restore) manifest."""
    return f"Firmware/Manifests/restore/{variant}/{prefix}.{device_class}{suffix}.im4m"


known_errors = {
    0xFFFFFFFFFFFFFFFF: "verification error",
    6: "disk failure",
    14: "fail",
    27: "failed to mount filesystems",
    50: "failed to load SEP firmware",
    51: "failed to load SEP firmware",
    53: "failed to recover FDR data",
    1015: "X-Gold Baseband Update Failed. Defective Unit?",
}


@dataclass
class TrackedPrefetch:
    """A peripheral whose ticket request rides along in the AP TSS request (``--tss-batch``)."""

    updater_name: str
    ticket_name: str
    nonce: bytes
    # the request entries built for this chip, exactly as posted
    request: dict[str, Any]
    # how to find this chip's nonce in a legacy (host-built) restore-time request
    # (one of these is set, mirroring PrefetchVariant).
    devgen_nonce: Optional[str] = None
    devgen_nonce_path: Optional[list[Any]] = None


@dataclass
class PrefetchedTicket:
    """A prefetched peripheral TSS ticket.

    Served on the device-generated path only when restored's own request is entry-for-entry
    identical to ``request`` (nonces included); the legacy host-built path matches on the nonce.
    """

    nonce: bytes
    response: TSSResponse
    ticket_name: str
    request: dict[str, Any]
    devgen_nonce: Optional[str] = None
    devgen_nonce_path: Optional[list[Any]] = None


class Restore(BaseRestore):
    def __init__(
        self,
        ipsw: IPSW,
        device: Device,
        tss: Optional[dict[str, Any]] = None,
        behavior: Behavior = Behavior.Update,
        ignore_fdr: bool = False,
        enable_tss_batch: bool = False,
        variant: Optional[str] = None,
    ):
        super().__init__(ipsw, device, tss, behavior, variant)
        self.recovery = Recovery(ipsw, device, tss=tss, behavior=behavior, variant=variant)
        self.bbtss: Optional[TSSResponse] = None
        self._restored: Optional[RestoredClient] = None
        self._restore_finished = False

        # used when ignore_fdr=True, to store an active FDR connection just to make the device believe it can actually
        # perform an FDR communication, but without really establishing any
        self._fdr: Optional[ServiceConnection] = None
        self._ignore_fdr = ignore_fdr

        # queried in update(), while device is still in normal mode.
        self._preflight_info = None
        self._firmware_preflight_info = None

        # --tss-batch: build every prefetchable peripheral's ticket request from
        # PreflightInfo.DeviceInfo BEFORE entering recovery and let them ride along in the
        # AP TSS request (no extra round-trip). During the restore the reactive
        # FirmwareUpdaterData path serves a prefetched ticket only when restored's own request
        # is identical to what was signed; anything else falls through to a live request.
        self._enable_tss_batch = enable_tss_batch
        # Maps updater name (e.g. "SE", "Rose", "T200") -> PrefetchedTicket.
        self._prefetched_updater_tss: dict[str, PrefetchedTicket] = {}
        # Per-updater outcomes during the restore phase:
        #   "hit"           -> served from the prefetch (saved a TSS round-trip)
        #   "miss-nodrift"  -> not prefetched, live request as usual
        #   "miss-drift"    -> prefetched but the device asked with a different request; live request
        self._tss_prefetch_outcomes: list[tuple[str, str]] = []

        # prepare progress bar for OS component verify
        self._pb_verify_restore: Optional[ProgressBar] = None

        # cache for already downloaded url-assets
        self._url_assets_cache: dict[str, requests.Response] = {}

        self._tasks: list[asyncio.Task[Any]] = []

        self._handlers: dict[str, Callable[[dict[str, Any]], typing.Awaitable[Any]]] = {
            # data request messages are sent by restored whenever it requires
            # files sent to the server by the client. these data requests include
            # SystemImageData, RootTicket, KernelCache, NORData and BasebandData requests
            "DataRequestMsg": self.handle_data_request_msg,
            "AsyncDataRequestMsg": self.handle_async_data_request_msg,
            # restore logs are available if a previous restore failed
            "PreviousRestoreLogMsg": self.handle_previous_restore_log_msg,
            # progress notification messages sent by the restored inform the client
            # of it's current operation and sometimes percent of progress is complete
            "ProgressMsg": self.handle_progress_msg,
            # status messages usually indicate the current state of the restored
            # process or often to signal an error has been encountered
            "StatusMsg": self.handle_status_msg,
            # checkpoint notifications
            "CheckpointMsg": self.handle_checkpoint_msg,
            # baseband update message
            "BBUpdateStatusMsg": self.handle_bb_update_status_msg,
            # baseband updater output data request
            "BasebandUpdaterOutputData": self.handle_baseband_updater_output_data,
            # report backtrace from restored crash
            "RestoredCrash": self.handle_restored_crash,
            # report new async contexts
            "AsyncWait": self.handle_async_wait,
            # handle attestation
            "RestoreAttestation": self.handle_restore_attestation,
            # protocol upgrade negotiation (iOS 27+), see handle_restore_protocol_msg
            "RestoreProtocol": self.handle_restore_protocol_msg,
            # restored hands over a crash log it captured (Apple's host stores it on disk)
            "CrashLog": self.handle_crash_log_msg,
            # FDR provisioning data the device wants uploaded to Apple's data store
            "FDRSubmit": self.handle_fdr_submit_msg,
        }

        self._data_request_handlers: dict[str, Callable[[dict[str, Any]], typing.Awaitable[Any]]] = {
            # this request is sent when restored is ready to receive the filesystem
            "SystemImageData": self.send_filesystem,
            "BuildIdentityDict": self.send_buildidentity,
            "PersonalizedBootObjectV3": self.send_personalized_boot_object_v3,
            "SourceBootObjectV4": self.send_source_boot_object_v4,
            # Added in iOS 27 / macOS 27: same payload flow as V4
            "SourceBootObjectV5": self.send_source_boot_object_v4,
            "RecoveryOSLocalPolicy": self.send_restore_local_policy,
            # this request is sent when restored is ready to receive the filesystem
            "RecoveryOSASRImage": self.send_filesystem,
            # Send RecoveryOS RTD
            "RecoveryOSRootTicketData": self.send_recovery_os_root_ticket,
            # iOS RecoveryOS (served from the build identity named by Info.RecoveryVariant)
            "RecoveryOSFileAssetImage": self.send_recovery_os_file_asset_image,
            "RecoveryOSIBootFWFilesImages": self.send_recovery_os_iboot_fw_files_images,
            "RecoveryOSImage": self.send_recovery_os_image,
            "RecoveryOSVersionData": self.send_recovery_os_version_data,
            # send RootTicket (== APTicket from the TSS request)
            "RootTicket": self.send_root_ticket,
            "NORData": self.send_nor,
            "BasebandData": self.send_baseband_data,
            "FDRTrustData": self.send_fdr_trust_data,
            "FirmwareUpdaterData": self.send_firmware_updater_data,
            # answered empty (= Apple's host on a cache miss), see send_firmware_updater_preflight
            "FirmwareUpdaterPreflight": self.send_firmware_updater_preflight,
            # Added in iOS 27 / macOS 27: answered like a firmware updater preflight
            "DeviceRestoreInfoPreflight": self.send_firmware_updater_preflight,
            # Added on iOS 18.0 beta1
            "URLAsset": self.send_url_asset,
            "StreamedImageDecryptionKey": self.send_streamed_image_decryption_key,
        }

        self._data_request_components = {
            "KernelCache": self.send_component,
            "DeviceTree": self.send_component,
        }

    def handle_async_data_request_msg(self, message: dict[str, Any]) -> typing.Coroutine[Any, Any, None]:
        self._tasks.append(
            asyncio.create_task(
                self.handle_data_request_msg(message), name=f"AsyncDataRequestMsg-{message['DataType']}"
            )
        )
        return asyncio.sleep(0)

    async def send_filesystem(self, message: dict[str, Any]) -> None:
        self.logger.info("about to send filesystem...")

        asr_port = message.get("DataPort", DEFAULT_ASR_SYNC_PORT)
        self.logger.info(f"connecting to ASR on port {asr_port}")
        assert self._restored is not None
        asr = ASRClient(self._restored.udid)
        await asr.connect(asr_port)

        self.logger.info("connected to ASR")

        # this step sends requested chunks of data from various offsets to asr, so
        # it can validate the filesystem before installing it
        self.logger.info("validating the filesystem")

        with self.ipsw.open_path(self.build_identity.get_component_path("OS")) as filesystem:
            await asr.perform_validation(filesystem)
            self.logger.info("filesystem validated")

            # once the target filesystem has been validated, ASR then requests the
            # entire filesystem to be sent.
            self.logger.info("sending filesystem now...")
            await asr.send_payload(filesystem)

        await asr.close()

    async def get_build_identity_from_request(self, msg: dict[str, Any]) -> BuildIdentity:
        return await self.get_build_identity(msg["Arguments"].get("IsRecoveryOS", False))

    async def send_buildidentity(self, message: dict[str, Any]) -> None:
        self.logger.info("About to send BuildIdentity Dict...")
        service = await self._get_service_for_data_request(message)
        req: dict[str, Any] = {"BuildIdentityDict": dict(await self.get_build_identity_from_request(message))}
        arguments = message["Arguments"]
        variant = arguments.get("Variant", "Erase")
        req["Variant"] = variant
        self.logger.info("Sending BuildIdentityDict now...")
        await service.send_plist(req)

    def global_manifest_path(
        self,
        build_identity: Optional[BuildIdentity] = None,
        variant: Optional[str] = None,
        prefix: str = GLOBAL_MANIFEST_DEFAULT_PREFIX,
        suffix: str = "",
    ) -> str:
        """
        Resolve the IPSW path of the global manifest for ``build_identity``.

        There is no pointer to it in the build manifest: the path is
        ``Firmware/Manifests/restore/<variant>/<prefix>.<DeviceClass><suffix>.im4m``.
        restored may override ``prefix``/``suffix`` through the ``GlobalManifestPrefix`` and
        ``GlobalManifestSuffix`` request arguments (macOS 27+).
        """
        if build_identity is None:
            build_identity = self.build_identity
        build_info = typing.cast(Optional[dict[str, Any]], build_identity.get("Info"))
        if build_info is None:
            raise PyMobileDevice3Exception('The build identity has no "Info" element.')

        device_class = build_info.get("DeviceClass")
        if device_class is None:
            raise PyMobileDevice3Exception('The build identity has no "DeviceClass" element.')

        if variant is None:
            variant = build_info.get("MacOSVariant")
        if variant is None:
            raise PyMobileDevice3Exception('The build identity has no "MacOSVariant" element.')

        return global_manifest_path(variant, device_class, prefix, suffix)

    def extract_global_manifest(self) -> bytes:
        return self.ipsw.read(self.global_manifest_path())

    async def _read_requested_global_manifest(self, message: dict[str, Any]) -> Optional[bytes]:
        """
        Read the global manifest a ``SourceBootObjectV4``/``V5`` request asks for.

        Returns ``None`` when the manifest is absent from the IPSW and restored allows skipping it:
        either the identity does not advertise ``VariantSupportsGlobalSigning`` or the request carries
        ``GlobalManifestOptional``. Mirrors idevicerestore.
        """
        arguments = message["Arguments"]
        build_identity = await self.get_build_identity_from_request(message)
        path = self.global_manifest_path(
            build_identity,
            variant=arguments.get("Variant"),
            prefix=arguments.get("GlobalManifestPrefix") or GLOBAL_MANIFEST_DEFAULT_PREFIX,
            suffix=arguments.get("GlobalManifestSuffix") or "",
        )
        if path in self.ipsw.archive.namelist():
            return self.ipsw.read(path)
        info = build_identity["Info"]
        optional = not info.get("VariantSupportsGlobalSigning") or bool(arguments.get("GlobalManifestOptional"))
        if not optional:
            raise PyMobileDevice3Exception(f"The IPSW is missing the global manifest the device requested: {path}")
        self.logger.info(f"Skipping missing optional global manifest {path}")
        return None

    async def send_personalized_boot_object_v3(self, message: dict[str, Any]) -> None:
        self.logger.debug("send_personalized_boot_object_v3")
        service = await self._get_service_for_data_request(message)
        image_name = message["Arguments"]["ImageName"]
        component_name = image_name
        self.logger.info(f"About to send {component_name}...")

        if image_name == "__GlobalManifest__":
            data = self.extract_global_manifest()
        elif image_name == "__RestoreVersion__":
            data = self.ipsw.restore_version
        elif image_name == "__SystemVersion__":
            data = self.ipsw.system_version
        else:
            data = await self.get_personalized_data(component_name, tss=self.recovery.require_tss())

        self.logger.info(f"Sending {component_name} now...")
        chunk_size = 8192
        with ProgressBar(total=len(data), desc=component_name, unit=BYTES_UNIT) as bar:
            for i in range(0, len(data), chunk_size):
                chunk = data[i : i + chunk_size]
                await service.send_plist({"FileData": chunk}, fmt=FILE_DATA_FORMAT)
                bar.update(len(chunk))

        # Send FileDataDone
        await service.send_plist({"FileDataDone": True})

        self.logger.info(f"Done sending {component_name}")

    async def send_source_boot_object_v4(self, message: dict[str, Any]) -> None:
        self.logger.debug("send_source_boot_object_v4")
        service = await self._get_service_for_data_request(message)
        image_name = message["Arguments"]["ImageName"]
        component_name = image_name
        self.logger.info(f"About to send {component_name}...")

        data: Optional[bytes]
        if image_name == "__GlobalManifest__":
            data = await self._read_requested_global_manifest(message)
        elif image_name == "__RestoreVersion__":
            data = self.ipsw.restore_version
        elif image_name == "__SystemVersion__":
            data = self.ipsw.system_version
        else:
            build_identity = await self.get_build_identity_from_request(message)
            data = build_identity.get_component(component_name, tss=self.recovery.tss).data

        if data is None:
            # Missing optional component: restored still expects the end-of-data marker.
            await service.send_plist({"FileDataDone": True})
            self.logger.info(f"Done sending {component_name} (skipped)")
            return

        self.logger.info(f"Sending {component_name} now...")
        chunk_size = 8192
        with ProgressBar(total=len(data), desc=component_name, unit=BYTES_UNIT) as bar:
            for i in range(0, len(data), chunk_size):
                chunk = data[i : i + chunk_size]
                await service.send_plist({"FileData": chunk}, fmt=FILE_DATA_FORMAT)
                bar.update(len(chunk))
                if i == 0 and chunk.startswith(b"AEA1"):
                    self.logger.debug("First chunk in a AEA")
                    try:
                        message = await asyncio.wait_for(service.recv_plist(), timeout=3)
                        if message["MsgType"] != "URLAsset":
                            raise asyncio.exceptions.TimeoutError()
                        await self.send_url_asset(message)
                    except asyncio.exceptions.TimeoutError:
                        self.logger.debug("No URLAsset was requested. Assuming it is not necessary")

        # Send FileDataDone
        await service.send_plist({"FileDataDone": True})

        self.logger.info(f"Done sending {component_name}")

    async def get_recovery_os_local_policy_tss_response(
        self, args: dict[str, Any], build_identity: Optional[BuildIdentity] = None
    ):
        if build_identity is None:
            build_identity = self.build_identity

        # populate parameters
        parameters: dict[str, Any] = {
            "ApECID": await self.device.get_ecid(),
            "Ap,LocalBoot": True,
            "ApProductionMode": True,
            "ApSecurityMode": True,
            "ApSupportsImg4": True,
        }

        # BuildIdentity (ipsw_parser) exposes no such method; this macOS-only path would fail at runtime
        typing.cast(Any, build_identity).populate_tss_request_parameters(parameters)  # pyright: ignore[reportAttributeAccessIssue]

        # Add Ap,LocalPolicy
        lpol: dict[str, Any] = {
            "Digest": hashlib.sha384(lpol_file).digest(),
            "Trusted": True,
        }

        parameters["Ap,LocalPolicy"] = lpol

        parameters["Ap,NextStageIM4MHash"] = args["Ap,NextStageIM4MHash"]
        parameters["Ap,RecoveryOSPolicyNonceHash"] = args["Ap,RecoveryOSPolicyNonceHash"]

        vol_uuid = args["Ap,VolumeUUID"]
        vol_uuid = binascii.unhexlify(vol_uuid.replace("-", ""))
        parameters["Ap,VolumeUUID"] = vol_uuid

        # create basic request
        request = TSSRequest()

        # add common tags from manifest
        request.add_local_policy_tags(parameters)

        self.logger.info("Requesting SHSH blobs...")
        return await request.send_receive()

    async def get_build_identity(self, is_recovery_os: bool) -> BuildIdentity:
        if is_recovery_os:
            variant = RESTORE_VARIANT_MACOS_RECOVERY_OS
        elif self.build_identity.restore_behavior == Behavior.Erase.value:
            variant = RESTORE_VARIANT_ERASE_INSTALL
        else:
            variant = RESTORE_VARIANT_UPGRADE_INSTALL

        return self.ipsw.build_manifest.get_build_identity(await self.device.get_hardware_model(), variant=variant)

    async def send_restore_local_policy(self, message: dict[str, Any]) -> None:
        component = "Ap,LocalPolicy"
        service = await self._get_service_for_data_request(message)

        # The Update mode does not have a specific build identity for the recovery os.
        build_identity = await self.get_build_identity(self.build_identity.restore_behavior == Behavior.Erase.value)
        tss_localpolicy = await self.get_recovery_os_local_policy_tss_response(
            message["Arguments"], build_identity=build_identity
        )

        await service.send_plist({
            "Ap,LocalPolicy": await self.get_personalized_data(component, data=lpol_file, tss=tss_localpolicy)
        })

    async def send_recovery_os_root_ticket(self, message: dict[str, Any]) -> None:
        self.logger.info("About to send RecoveryOSRootTicket...")
        service = await self._get_service_for_data_request(message)

        if self.recovery.tss_recoveryos_root_ticket is None:
            raise PyMobileDevice3Exception(
                "Cannot send the RecoveryOSRootTicket: no recovery OS TSS ticket was obtained."
            )

        if await self.device.get_is_image4_supported():
            data = self.recovery.tss_recoveryos_root_ticket.ap_img4_ticket
        else:
            # TSSResponse has no ap_ticket property; this legacy img3 path would fail at runtime
            data = typing.cast(Any, self.recovery.require_tss()).ap_ticket  # pyright: ignore[reportAttributeAccessIssue]

        req: dict[str, Any] = {}
        if data:
            req["RootTicketData"] = data
        else:
            self.logger.warning("not sending RootTicketData (no data present)")

        self.logger.info("Sending RecoveryOSRootTicket now...")
        await service.send_plist(req)

    def _require_recovery_variant(self) -> BuildIdentity:
        if self.recovery_variant is None:
            raise PyMobileDevice3Exception("The BuildManifest has no RecoveryOS variant for this device.")
        return self.recovery_variant

    async def _get_recovery_os_personalized_data(self, component: str) -> bytes:
        tss = self.recovery.tss_recoveryos_root_ticket
        if tss is None:
            raise PyMobileDevice3Exception(f"Cannot personalize {component}: no recovery OS TSS ticket was obtained.")
        return await self.get_personalized_data(component, tss=tss, build_identity=self._require_recovery_variant())

    async def send_recovery_os_file_asset_image(self, message: dict[str, Any]) -> None:
        fw_override_key = message.get("Arguments", {}).get("FWOverrideKey")
        if not isinstance(fw_override_key, str):
            raise ProtocolError(f"RecoveryOSFileAssetImage request without a FWOverrideKey: {message}")

        assert self._restored is not None
        prefix = "RecoveryOS"
        if not fw_override_key.startswith(prefix):
            self.logger.error(f"FWOverrideKey {fw_override_key!r} has unexpected prefix")
            await self._restored.send({"RecoveryOSNoAssetFound": True})
            return

        # like idevicerestore, a missing asset is reported to restored instead of failing the restore
        component = fw_override_key[len(prefix) :]
        try:
            data = await self._get_recovery_os_personalized_data(component)
        except Exception:
            self.logger.exception(f"Unable to get personalized component {component}. Trying to continue anyway.")
            await self._restored.send({"RecoveryOSNoAssetFound": True})
            return

        self.logger.info(f"Sending {fw_override_key}")
        await self._restored.send({"AdditionalBootImages": data})

    async def send_recovery_os_iboot_fw_files_images(self, message: dict[str, Any]) -> None:
        build_id_manifest = self._require_recovery_variant()["Manifest"]

        firmware_files: dict[str, bytes] = {}
        for component, manifest_entry in build_id_manifest.items():
            if not isinstance(manifest_entry, dict):
                continue
            info = typing.cast(dict[str, Any], manifest_entry).get("Info", {})
            if info.get("IsLoadedByiBoot") is not True and info.get("IsLoadedByiBootStage1") is not True:
                continue
            if "Path" not in info:
                continue
            try:
                firmware_files[component] = await self._get_recovery_os_personalized_data(component)
            except Exception:
                self.logger.exception(f"Unable to get personalized component {component}, skipping it")

        assert self._restored is not None
        if not firmware_files:
            self.logger.info("No iBoot firmware files. Continuing.")
            await self._restored.send({"RecoveryOSNoAssetFound": True})
            return

        self.logger.info("Sending iBoot additional firmware files")
        await self._restored.send({"AdditionalBootImages": firmware_files})

    async def send_recovery_os_image(self, message: dict[str, Any]) -> None:
        component = "OS"
        path = self._require_recovery_variant().get_component_path(component)
        service = await self._get_service_for_data_request(message)

        self.logger.info(f"Sending RecoveryOS {component} now ({path})...")
        chunk_size = 8192
        with self.ipsw.open_path(path) as f:
            first = True
            while chunk := f.read(chunk_size):
                await service.send_plist({"FileData": chunk}, fmt=FILE_DATA_FORMAT)
                if first and chunk.startswith(b"AEA1"):
                    self.logger.debug("First chunk in a AEA")
                    try:
                        url_asset_request = await asyncio.wait_for(service.recv_plist(), timeout=3)
                        if "Arguments" in url_asset_request:
                            await self.send_url_asset(url_asset_request)
                        else:
                            self.logger.debug(f"Unexpected message received: {url_asset_request}")
                    except asyncio.exceptions.TimeoutError:
                        self.logger.debug("No URLAsset was requested. Assuming it is not necessary")
                first = False

        await service.send_plist({"FileDataDone": True})
        self.logger.info(f"Done sending RecoveryOS {component}")

    async def send_recovery_os_version_data(self, message: dict[str, Any]) -> None:
        recovery_variant = self._require_recovery_variant()
        info = recovery_variant["Info"]
        version_data = {key: info[key] for key in ("BuildNumber", "Variant", "BuildTrain") if key in info}
        # idevicerestore reads Info.ProductMarketingVersion, which real manifests carry at the
        # build identity's top level instead
        product_version = info.get("ProductMarketingVersion", recovery_variant.get("ProductMarketingVersion"))
        if product_version is not None:
            version_data["ProductVersion"] = product_version

        self.logger.info("Sending RecoveryOS version data")
        assert self._restored is not None
        await self._restored.send({"RecoveryOSVersionData": plistlib.dumps(version_data)})

    async def send_root_ticket(self, message: dict[str, Any]) -> None:
        self.logger.info("About to send RootTicket...")
        service = await self._get_service_for_data_request(message)

        if self.recovery.tss is None:
            raise PyMobileDevice3Exception("Cannot send the RootTicket: no TSS ticket was obtained.")

        self.logger.info("Sending RootTicket now...")
        await service.send_plist({"RootTicketData": self.recovery.tss.ap_img4_ticket})

    async def send_nor(self, message: dict[str, Any]):
        self.logger.info("About to send NORData...")
        service = await self._get_service_for_data_request(message)

        flash_version_1 = False
        llb_path = self.build_identity.get_component("LLB", tss=self.recovery.tss).path
        llb_filename_offset = llb_path.find("LLB")

        arguments = message.get("Arguments")
        if arguments:
            flash_version_1 = arguments.get("FlashVersion1", False)

        if llb_filename_offset == -1:
            raise PyMobileDevice3Exception(f"Cannot derive the firmware directory from the LLB path: {llb_path}")

        firmware_path = llb_path[: llb_filename_offset - 1]
        self.logger.info(f"Found firmware path: {firmware_path}")

        firmware_files: dict[str, Any] = {}
        try:
            firmware = self.ipsw.get_firmware(firmware_path)
            firmware_files = typing.cast(dict[str, Any], firmware.get_files())
        except (KeyError, FileNotFoundError):
            self.logger.info("Getting firmware manifest from build identity")
            build_id_manifest = self.build_identity["Manifest"]
            for component, manifest_entry in build_id_manifest.items():
                if isinstance(manifest_entry, dict):
                    is_fw = plist_access_path(manifest_entry, ("Info", "IsFirmwarePayload"), bool)
                    loaded_by_iboot = plist_access_path(manifest_entry, ("Info", "IsLoadedByiBoot"), bool)
                    is_secondary_fw = plist_access_path(manifest_entry, ("Info", "IsSecondaryFirmwarePayload"), bool)

                    if is_fw or (is_secondary_fw and loaded_by_iboot):
                        comp_path = plist_access_path(manifest_entry, ("Info", "Path"))
                        if comp_path:
                            firmware_files[component] = comp_path

        if not firmware_files:
            raise PyMobileDevice3Exception(
                "Cannot find the firmware files to send: neither the IPSW nor the build identity lists any."
            )

        component = "LLB"
        llb_data = await self.get_personalized_data(component, tss=self.recovery.require_tss(), path=llb_path)
        req = {"LlbImageData": llb_data}

        # dict (FlashVersion1) or list, depending on the device's flash version
        norimage: typing.Any = {} if flash_version_1 else []

        for component, comppath in firmware_files.items():
            if component in ("LLB", "RestoreSEP"):
                # skip LLB, it's already passed in LlbImageData
                # skip RestoreSEP, it's passed in RestoreSEPImageData
                continue

            nor_data = await self.get_personalized_data(component, tss=self.recovery.require_tss(), path=comppath)

            if flash_version_1:
                norimage[component] = nor_data
            else:
                # make sure iBoot is the first entry in the array
                if component.startswith("iBoot"):
                    norimage = [nor_data, *norimage]
                else:
                    norimage.append(nor_data)

        req["NorImageData"] = norimage

        for component in ("RestoreSEP", "SEP", "SepStage1"):
            if not self.build_identity.has_component(component):
                continue
            comp = self.build_identity.get_component(component, tss=self.recovery.tss)
            if comp.path:
                if component == "SepStage1":
                    component = "SEPPatch"
                req[f"{component}ImageData"] = await self.get_personalized_data(
                    comp.name, comp.data, tss=self.recovery.require_tss()
                )

        self.logger.info("Sending NORData now...")
        await service.send_plist(req)

    @staticmethod
    def get_bbfw_fn_for_element(elem: str, bb_chip_id: Optional[int] = None) -> Optional[str]:
        bbfw_fn_elem = {
            # ICE3 firmware files
            "RamPSI": "psi_ram.fls",
            "FlashPSI": "psi_flash.fls",
            # Trek firmware files
            "eDBL": "dbl.mbn",
            "RestoreDBL": "restoredbl.mbn",
            # Phoenix/Mav4 firmware files
            "DBL": "dbl.mbn",
            "ENANDPRG": "ENPRG.mbn",
            # Mav5 firmware files
            "RestoreSBL1": "restoresbl1.mbn",
            "SBL1": "sbl1.mbn",
            # ICE16 firmware files
            "RestorePSI": "restorepsi.bin",
            "PSI": "psi_ram.bin",
            # ICE19 firmware files
            "RestorePSI2": "restorepsi2.bin",
            "PSI2": "psi_ram2.bin",
            # Mav20 Firmware file
            "Misc": "multi_image.mbn",
        }

        bbfw_fn_elem_mav25 = {
            # Mav25 Firmware files
            "Misc": "multi_image.mbn",
            "RestoreSBL1": "restorexbl_sc.elf",
            "SBL1": "xbl_sc.elf",
            "TME": "signed_firmware_soc_view.elf",
        }

        return bbfw_fn_elem_mav25.get(elem) if bb_chip_id == 0x1F30E1 else bbfw_fn_elem.get(elem)

    def sign_bbfw(self, bbfw_orig: bytes, bbtss: TSSResponse, bb_chip_id: Optional[int] = None) -> bytes:
        # check for BBTicket in result
        bbticket = bbtss.bb_ticket
        bbfw_dict = bbtss.get("BasebandFirmware")
        if bbfw_dict is None:
            raise PyMobileDevice3Exception('The baseband TSS response has no "BasebandFirmware" entry.')
        signed_file: list[str] = []

        with tempfile.NamedTemporaryFile(delete=False) as tmp_zip_read:
            tmp_zip_read.write(bbfw_orig)
            tmp_zip_read_name = tmp_zip_read.name

        try:
            with ZipFile(tmp_zip_read_name, "r") as bbfw_zip, tempfile.NamedTemporaryFile() as tmp_zip_write:
                bbfw_patched = ZipFile(tmp_zip_write, "w")

                for key, blob in bbfw_dict.items():
                    if key.endswith("-Blob") and isinstance(blob, bytes):
                        key = key.split("-", 1)[0]
                        signfn = self.get_bbfw_fn_for_element(key, bb_chip_id)

                        if signfn is None:
                            raise PyMobileDevice3Exception(
                                f"Cannot find the baseband firmware file for the signed element '{key}'"
                            )

                        if signfn.endswith(".fls"):
                            raise NotImplementedError("is_fls")

                        buffer = bbfw_zip.read(signfn)

                        # 0x1F30E1: Mav25 - Qualcomm Snapdragon X80 5G Modem
                        stitch = mbn_mav25_stitch if bb_chip_id == 0x1F30E1 else mbn_stitch
                        data = stitch(buffer, blob)

                        if data is None:
                            raise PyMobileDevice3Exception(
                                f"Failed to stitch the signature into the baseband firmware file: {signfn}"
                            )

                        bbfw_patched.writestr(bbfw_zip.getinfo(signfn), data)

                        signed_file.append(signfn)

                # remove everything but required files
                for entry in bbfw_zip.filelist:
                    keep = False
                    filename = entry.filename

                    if filename in signed_file:
                        keep = True

                    # keep firmware payloads (.fls/.mbn/.elf/.bin) even when they were not stitched;
                    # everything else is dropped. Independent of the nonce (Mav25 fix, idevicerestore 460bf2e8).
                    if not keep:
                        ext = os.path.splitext(filename)[1]
                        keep |= ext in (".fls", ".mbn", ".elf", ".bin")

                    if keep and (filename not in signed_file):
                        self.logger.debug(f"sign_bbfw: keeping {filename} in bbfw")
                        bbfw_patched.writestr(bbfw_zip.getinfo(filename), bbfw_zip.read(filename))
                    elif not keep:
                        self.logger.debug(f"sign_bbfw: removing {filename} from bbfw")

                # add the BBTicket whenever TSS returned one, not only when a nonce was involved
                if bbticket is not None:
                    # add BBTicket as bbticket.der
                    zname = ZipInfo("bbticket.der")
                    zname.filename = "bbticket.der"
                    ZIP_EXT_ATTR_FILE = 0o100000
                    zname.external_attr = (0o644 | ZIP_EXT_ATTR_FILE) << 16
                    bbfw_patched.writestr(zname, bbticket)

                bbfw_patched.close()
                tmp_zip_write.seek(0)
                return tmp_zip_write.read()
        finally:
            if tmp_zip_read_name:
                os.remove(tmp_zip_read_name)

    @asyncio_print_traceback
    async def send_baseband_data(self, message: dict[str, Any]):
        self.logger.info(f"About to send BasebandData: {message}")
        service = await self._get_service_for_data_request(message)

        # NOTE: this function is called 2 or 3 times!

        # setup request data
        arguments = message["Arguments"]
        bb_chip_id = arguments.get("ChipID")
        bb_cert_id = arguments.get("CertID")
        bb_snum = arguments.get("ChipSerialNo")
        bb_nonce = arguments.get("Nonce")
        bbtss = self.bbtss

        # Re-POST only when we either lack a cache OR have a fresh nonce that wasn't
        # what the cache was signed against. When restored sends Nonce=None and we
        # already have a BBTicket (typically the one bundled in the AP-batch from
        # Recovery.get_tss_response, signed against firmware_preflight_info.Nonce),
        # the cached ticket is what the device wants — no need for a round-trip.
        if self.bbtss is None or (bb_nonce is not None and bb_nonce != getattr(self, "_bbtss_nonce", None)):
            # populate parameters
            parameters = {"ApECID": await self.device.get_ecid()}
            if bb_nonce:
                parameters["BbNonce"] = bb_nonce
            parameters["BbChipID"] = bb_chip_id
            parameters["BbGoldCertId"] = bb_cert_id
            parameters["BbSNUM"] = bb_snum

            self.populate_tss_request_from_manifest(parameters)

            # create baseband request
            request = TSSRequest()

            # add baseband parameters
            request.add_common_tags(parameters)
            request.add_baseband_tags(parameters)

            fdr_support = self.build_identity["Info"].get("FDRSupport", False)
            if fdr_support:
                request.update({"ApProductionMode": True, "ApSecurityMode": True})

            self.logger.info(f"Sending Baseband TSS request (bb_nonce={'set' if bb_nonce else 'None'})...")
            bbtss = await request.send_receive()

            if bb_nonce:
                # keep the response keyed against the bb_nonce we just signed for
                self.bbtss = bbtss
                self._bbtss_nonce = bb_nonce
        else:
            self.logger.info(
                "Reusing cached BBTicket (bb_nonce=None, AP-batch ticket still valid); saved 1 gs.apple.com POST"
            )

        # get baseband firmware file path from build identity
        bbfwpath = typing.cast(str, self.build_identity["Manifest"]["BasebandFirmware"]["Info"]["Path"])

        # extract baseband firmware to temp file
        bbfw = self.ipsw.read(bbfwpath)

        assert bbtss is not None
        buffer = self.sign_bbfw(bbfw, bbtss, bb_chip_id)

        self.logger.info("Sending BasebandData now...")
        await service.send_plist({"BasebandData": buffer})

    async def send_fdr_trust_data(self, message: dict[str, Any]) -> None:
        self.logger.info("About to send FDR Trust data...")
        service = await self._get_service_for_data_request(message)

        # FIXME: What should we send here?
        # Sending an empty dict makes it continue with FDR
        # and this is what iTunes seems to be doing too
        self.logger.info("Sending FDR Trust data now...")
        await service.send_plist({})

    async def send_image_data(
        self,
        message: dict[str, Any],
        image_list_k: Optional[str],
        image_type_k: Optional[str],
        image_data_k: Optional[str],
    ) -> None:
        self.logger.debug(f"send_image_data: {message}")
        arguments = message["Arguments"]
        want_image_list = arguments.get(image_list_k)
        image_name = arguments.get("ImageName")
        build_id_manifest = self.build_identity["Manifest"]

        if (
            (not want_image_list)
            and (image_name is not None)
            and (image_name not in build_id_manifest)
            and (image_name.startswith("Ap"))
        ):
            image_name = image_name.replace("Ap", "Ap,")
            if image_name not in build_id_manifest:
                raise PyMobileDevice3Exception(
                    f"The device requested an image the build identity does not have: {image_name}"
                )

        if image_type_k is None:
            image_type_k = arguments["ImageType"]

        if image_type_k is None:
            raise ProtocolError("The device requested image data without specifying an ImageType.")

        if want_image_list is None and image_name is None:
            self.logger.info(f"About to send {image_data_k}...")

        matched_images: list[str] = []
        data_dict: dict[str, Any] = {}

        for component, manifest_entry in build_id_manifest.items():
            if not isinstance(manifest_entry, dict):
                continue

            is_image_type = typing.cast(dict[str, Any], manifest_entry["Info"]).get(image_type_k)
            if is_image_type:
                if want_image_list:
                    self.logger.info(f"found {component} component")
                    matched_images.append(component)
                elif image_name is None or image_name == component:
                    if image_name is None:
                        self.logger.info(f"found {image_type_k} component '{component}'")
                    else:
                        self.logger.info(f"found component '{component}'")

                    data_dict[component] = await self.get_personalized_data(component, tss=self.recovery.require_tss())

        req = {}
        if want_image_list:
            req[image_list_k] = matched_images
            self.logger.info(f"Sending {image_type_k} image list")
        else:
            if image_name:
                if image_name in data_dict:
                    req[image_data_k] = data_dict[image_name]
                req["ImageName"] = image_name
                self.logger.info(f"Sending {image_type_k} for {image_name}...")
            else:
                req[image_data_k] = data_dict
                self.logger.info(f"Sending {image_type_k} now...")

        assert self._restored is not None
        await self._restored.send(typing.cast(dict[str, Any], req))

    async def send_bootability_bundle_data(self, message: dict[str, Any]) -> None:
        self.logger.debug(f"send_bootability_bundle_data: {message}")
        service = await self._get_service_for_data_request(message)
        await service.sendall(self.ipsw.bootability)
        await service.close()

    async def send_manifest(self) -> None:
        self.logger.debug("send_manifest")
        assert self._restored is not None
        await self._restored.send({"ReceiptManifest": self.build_identity.manifest})

    async def get_se_firmware_data(
        self, updater_name: str, info: dict[str, Any], arguments: dict[str, Any]
    ) -> dict[str, Any]:
        chip_id = info.get("SE,ChipID")
        if chip_id is None:
            chip_id = typing.cast(int, self.build_identity["Manifest"]["SE,ChipID"])

        if chip_id == 0x20211:
            comp_name = "SE,Firmware"
        elif chip_id in (0x73, 0x64, 0xC8, 0xD2, 0x2C, 0x36, 0x37):
            comp_name = "SE,UpdatePayload"
        else:
            self.logger.warning(f"Unknown SE,ChipID {chip_id} detected. Restore might fail.")

            if self.build_identity.has_component("SE,UpdatePayload"):
                comp_name = "SE,UpdatePayload"
            elif self.build_identity.has_component("SE,Firmware"):
                comp_name = "SE,Firmware"
            else:
                raise NotImplementedError("Neither 'SE,Firmware' nor 'SE,UpdatePayload' found in build identity.")

        component_data = self.build_identity.get_component(comp_name).data

        if "DeviceGeneratedTags" in arguments:
            response = await self.get_device_generated_firmware_data(updater_name, info, arguments)
        else:
            # Legacy non-DeviceGenerated path (pre-iOS 18). Prefetch cache lookup happens
            # only in get_device_generated_firmware_data — modern iOS never enters this branch.
            request = TSSRequest()
            parameters: dict[str, Any] = {}
            self.populate_tss_request_from_manifest(parameters)
            parameters.update(info)
            request.add_se_tags(parameters, None)
            self.logger.info("Sending SE TSS request...")
            response = await request.send_receive()
            if "SE,Ticket" not in response:
                raise PyMobileDevice3Exception("The TSS response has no 'SE,Ticket' for the Secure Element firmware.")

        response["FirmwareData"] = component_data

        return response

    async def get_yonkers_firmware_data(self, info: dict[str, Any]):
        # create Yonkers request
        request = TSSRequest()
        parameters: dict[str, Any] = {}

        # add manifest for current build_identity to parameters
        self.populate_tss_request_from_manifest(parameters)

        # add Yonkers,* tags from info dictionary to parameters
        parameters.update(info)

        # add required tags for Yonkers TSS request
        comp_name = request.add_yonkers_tags(parameters, None)

        if comp_name is None:
            raise PyMobileDevice3Exception(
                "Cannot find the Yonkers firmware component for this device in the build identity."
            )

        self.logger.debug(f"restore_get_yonkers_firmware_data: using {comp_name}")

        self.logger.info("Sending SE Yonkers request...")
        response = await request.send_receive()

        if "Yonkers,Ticket" in response:
            self.logger.info("Received SE ticket")
        else:
            raise PyMobileDevice3Exception("The TSS response has no 'Yonkers,Ticket' for the Secure Element firmware.")

        # now get actual component data
        component_data = self.build_identity.get_component(comp_name).data

        firmware_data = {
            "YonkersFirmware": component_data,
        }

        response["FirmwareData"] = firmware_data

        return response

    async def get_savage_firmware_data(self, info: dict[str, Any]):
        cached = self._lookup_prefetched_tss("Savage", info.get("Savage,Nonce"))
        if cached is not None:
            response = cached
            # We still need to know which Savage,B?-*-Patch component to read; mirror
            # the comp-name selection logic from add_savage_tags.
            parameters: dict[str, Any] = {}
            self.populate_tss_request_from_manifest(parameters)
            parameters.update(info)
            comp_name = TSSRequest().add_savage_tags(parameters, None)
        else:
            # create Savage request
            request = TSSRequest()
            parameters = {}

            # add manifest for current build_identity to parameters
            self.populate_tss_request_from_manifest(parameters)

            # add Savage,* tags from info dictionary to parameters
            parameters.update(info)

            # add required tags for Savage TSS request
            comp_name = request.add_savage_tags(parameters, None)
            self.logger.debug(f"restore_get_savage_firmware_data: using {comp_name}")

            self.logger.info("Sending SE Savage request...")
            response = await request.send_receive()

            if "Savage,Ticket" in response:
                self.logger.info("Received SE ticket")
            else:
                raise PyMobileDevice3Exception(
                    "The TSS response has no 'Savage,Ticket' for the Secure Element firmware."
                )

        # now get actual component data
        component_data = self.build_identity.get_component(comp_name).data
        component_data = struct.pack("<L", len(component_data)) + b"\x00" * 12

        response["FirmwareData"] = component_data

        return response

    async def get_rose_firmware_data(self, updater_name: str, info: dict[str, Any], arguments: dict[str, Any]):
        self.logger.info(f"get_rose_firmware_data: {info}")

        if "DeviceGeneratedTags" in arguments:
            response = await self.get_device_generated_firmware_data(updater_name, info, arguments)
            return response

        # Legacy non-DeviceGenerated path (pre-iOS 18); modern iOS never enters here.
        request = TSSRequest()
        parameters: dict[str, Any] = {}
        self.populate_tss_request_from_manifest(parameters)
        parameters["ApProductionMode"] = True
        if await self.device.get_is_image4_supported():
            parameters["ApSecurityMode"] = True
            parameters["ApSupportsImg4"] = True
        else:
            parameters["ApSupportsImg4"] = False
        parameters.update(info)
        request.add_rose_tags(parameters, None)
        self.logger.info("Sending Rose TSS request...")
        response = await request.send_receive()
        if response.get("Rap,Ticket") is None:
            self.logger.error('No "Rap,Ticket" in TSS response, this might not work')

        comp_name = "Rap,RTKitOS"
        component_data = self.build_identity.get_component(comp_name).data

        ftab = Ftab(component_data)

        comp_name = "Rap,RestoreRTKitOS"
        if self.build_identity.has_component(comp_name):
            rftab = Ftab(self.build_identity.get_component(comp_name).data)

            component_data = rftab.get_entry_data(b"rrko")
            if component_data is None:
                self.logger.error('Could not find "rrko" entry in ftab. This will probably break things')
            else:
                ftab.add_entry(b"rrko", component_data)

        response["FirmwareData"] = ftab.data

        return response

    async def get_veridian_firmware_data(self, updater_name: str, info: dict[str, Any], arguments: dict[str, Any]):
        self.logger.info(f"get_veridian_firmware_data: {info}")
        comp_name = "BMU,FirmwareMap"

        if "DeviceGeneratedTags" in arguments:
            response = await self.get_device_generated_firmware_data(updater_name, info, arguments)
        else:
            # Legacy non-DeviceGenerated path (pre-iOS 18); modern iOS never enters here.
            request = TSSRequest()
            parameters: dict[str, Any] = {}
            self.populate_tss_request_from_manifest(parameters)
            parameters.update(info)
            request.add_veridian_tags(parameters, None)
            self.logger.info("Sending Veridian TSS request...")
            response = await request.send_receive()
            if response.get("BMU,Ticket") is None:
                self.logger.warning('No "BMU,Ticket" in TSS response, this might not work')

        component_data = self.build_identity.get_component(comp_name).data
        fw_map = plistlib.loads(component_data)
        fw_map["fw_map_digest"] = self.build_identity["Manifest"][comp_name]["Digest"]

        bin_plist = plistlib.dumps(fw_map, fmt=plistlib.PlistFormat.FMT_BINARY)
        response["FirmwareData"] = bin_plist

        return response

    async def get_tcon_firmware_data(self, info: dict[str, Any]):
        self.logger.info(f"restore_get_tcon_firmware_data: {info}")
        comp_name = "Baobab,TCON"

        # create Baobab request
        request = TSSRequest()
        parameters: dict[str, Any] = {}

        # add manifest for current build_identity to parameters
        self.populate_tss_request_from_manifest(parameters)

        # add Baobab,* tags from info dictionary to parameters
        parameters.update(info)

        # add required tags for Baobab TSS request
        request.add_tcon_tags(parameters, None)

        self.logger.info("Sending Baobab TSS request...")
        response = await request.send_receive()

        ticket = response.get("Baobab,Ticket")
        if ticket is None:
            self.logger.warning('No "Baobab,Ticket" in TSS response, this might not work')

        response["FirmwareData"] = self.build_identity.get_component(comp_name).data

        return response

    async def get_device_generated_firmware_data(
        self, updater_name: str, info: dict[str, Any], arguments: dict[str, Any]
    ) -> dict[str, Any]:
        self.logger.info(f"get_device_generated_firmware_data ({updater_name}): {arguments}")

        response_ticket = arguments["DeviceGeneratedTags"]["ResponseTags"][0]

        # iOS 18+ tethered-preflight cache lookup: every per-component request flows
        # through this method; if we prefetched a ticket for this response_ticket and
        # the device's current nonce still matches what we used to fetch it, serve
        # from cache and skip the gs.apple.com round-trip entirely.
        cached = self._lookup_prefetched_tss_by_ticket(response_ticket, arguments)
        if cached is not None:
            return cached

        request = TSSRequest()
        parameters: dict[str, Any] = {}

        # add manifest for current build_identity to parameters
        self.populate_tss_request_from_manifest(parameters, arguments["DeviceGeneratedTags"]["BuildIdentityTags"])

        parameters["@BBTicket"] = True
        parameters["ApSecurityMode"] = True

        # by default, set it to True
        parameters["ApProductionMode"] = True

        for k, v in arguments["MessageArgInfo"].items():
            if k.endswith("ProductionMode"):
                # if ApProductionMode should be overridden
                parameters["ApProductionMode"] = bool(v)

        parameters.update(arguments["DeviceGeneratedRequest"])
        request.add_common_tags(info)
        request.update(parameters)

        for redacted_field in ("RequiresUIDMode",):
            request.remove_key(redacted_field)

        self.logger.info(f"Sending {updater_name} TSS request...")
        response = await request.send_receive()

        ticket = response.get(response_ticket)
        if ticket is None:
            self.logger.warning(f'No "{response_ticket}" in TSS response, this might not work')
            self.logger.debug(response)

        return response

    async def get_timer_firmware_data(self, info: dict[str, Any]):
        self.logger.info(f"get_timer_firmware_data: {info}")

        ftab = None

        # create Timer request
        request = TSSRequest()
        parameters: dict[str, Any] = {}

        # add manifest for current build_identity to parameters
        self.populate_tss_request_from_manifest(parameters)

        parameters["ApProductionMode"] = True
        if await self.device.get_is_image4_supported():
            parameters["ApSecurityMode"] = True
            parameters["ApSupportsImg4"] = True
        else:
            parameters["ApSupportsImg4"] = False

        # add Timer,* tags from info dictionary to parameters
        info_array = info["InfoArray"]
        info_dict = info_array[0]
        hwid = info_dict["HardwareID"]
        tag = info_dict["TagNumber"]
        parameters["TagNumber"] = tag
        ticket_name = info_dict["TicketName"]
        parameters["TicketName"] = ticket_name
        parameters[f"Timer,ChipID,{tag}"] = hwid["ChipID"]
        parameters[f"Timer,BoardID,{tag}"] = hwid["BoardID"]
        parameters[f"Timer,ECID,{tag}"] = hwid["ECID"]
        parameters[f"Timer,Nonce,{tag}"] = hwid["Nonce"]
        parameters[f"Timer,SecurityMode,{tag}"] = hwid["SecurityMode"]
        parameters[f"Timer,SecurityDomain,{tag}"] = hwid["SecurityDomain"]
        parameters[f"Timer,ProductionMode,{tag}"] = hwid["ProductionMode"]

        ap_info = info["APInfo"]
        parameters.update(ap_info)

        # add required tags for Timer TSS request
        request.add_timer_tags(parameters, None)

        self.logger.info(f"Sending {ticket_name} TSS request...")
        response = await request.send_receive()

        ticket = response.get(ticket_name)
        if ticket is None:
            self.logger.warning(f'No "{ticket_name}" in TSS response, this might not work')

        comp_name = f"Timer,RTKitOS,{tag}"
        if self.build_identity.has_component(comp_name):
            ftab = Ftab(self.build_identity.get_component(comp_name).data)
            if ftab.tag != b"rkos":
                self.logger.warning(f"Unexpected tag {ftab.tag}. continuing anyway.")
        else:
            self.logger.info(f'NOTE: Build identity does not have a "{comp_name}" component.')

        comp_name = f"Timer,RestoreRTKitOS,{tag}"
        if self.build_identity.has_component(comp_name):
            rftab = Ftab(self.build_identity.get_component(comp_name).data)

            component_data = rftab.get_entry_data(b"rrko")
            if component_data is None:
                self.logger.error('Could not find "rrko" entry in ftab. This will probably break things')
            else:
                if ftab is None:
                    raise PyMobileDevice3Exception(
                        f'The build identity has no "Timer,RTKitOS,{tag}" component for the USB-C retimer firmware.'
                    )
                ftab.add_entry(b"rrko", component_data)
        else:
            self.logger.info(f'NOTE: Build identity does not have a "{comp_name}" component.')

        if ftab is None:
            raise PyMobileDevice3Exception(
                f'The build identity has no "Timer,RTKitOS,{tag}" component for the USB-C retimer firmware.'
            )
        response["FirmwareData"] = ftab.data

        return response

    # ---------- Tethered preflight (iOS 18+) — batched-only ----------

    @staticmethod
    def _merge_device_info(parameters: dict[str, Any], info: dict[str, Any]) -> dict[str, Any]:
        """Merge a peripheral's PreflightInfo.DeviceInfo entry into params, without clobbering
        manifest-derived int fields with the device's raw-bytes representation.

        Apple's restored does NOT include peripheral ChipID/PatchEpoch fields in the
        DeviceGeneratedRequest at all — those come from the build manifest as ints (e.g.
        Savage,ChipID = 1 from "0x01"). Our PreflightInfo data has the same fields as raw
        bytes (b'\\x00\\x00\\x00\\x01'), and a blind .update() would replace the correct int
        with the wrong-typed bytes. TSS responds with "This device isn't eligible for the
        requested build" when it sees ChipID as bytes for Savage.

        Rule: a manifest-derived int wins over a DeviceInfo-derived bytes value for the same
        key. Everything else (nonces, UIDs, novel keys, ints from info) flows through.
        """
        merged = dict(parameters)
        for k, v in info.items():
            existing = merged.get(k)
            if isinstance(existing, int) and isinstance(v, (bytes, bytearray)):
                # manifest already has this as int; don't clobber with raw bytes
                continue
            merged[k] = v
        return merged

    @staticmethod
    def _dig(container: dict[str, Any], path: typing.Union[str, list[str]]) -> typing.Any:
        """Navigate a dict by a single key or a list-of-keys path; None if any hop misses."""
        cur: Optional[dict[str, Any]] = container
        for key in [path] if isinstance(path, str) else path:
            if not isinstance(cur, dict):
                return None
            cur = typing.cast(Optional[dict[str, Any]], cur.get(key))
        return typing.cast(typing.Any, cur)

    @classmethod
    def _resolve_nonce(cls, container: dict[Any, Any], nonce_key: Optional[str], nonce_path: Optional[list[Any]]):
        """Resolve a peripheral nonce from a container (PreflightInfo entry or
        DeviceGeneratedRequest). Pass either a single ``nonce_key``, or a ``nonce_path``
        (a list of paths whose bytes are concatenated into one composite nonce, e.g.
        Vinyl's Gold+Main pair). Returns bytes, or None if any component is missing.
        """
        if nonce_path is None:
            value = container.get(nonce_key)
            return None if value is None else bytes(value)
        # nonce_path is a list of paths; each path is a key or list-of-keys
        parts = [cls._dig(container, p) for p in nonce_path]
        if any(part is None for part in parts):
            return None
        return b"".join(bytes(part) for part in parts)

    def _lookup_prefetched_tss_by_ticket(
        self, response_ticket: str, arguments: dict[str, Any]
    ) -> Optional[TSSResponse]:
        """Prefetch lookup for the device-generated (iOS 18+) path.

        restored builds the TSS request itself and the host only forwards it, so the prefetched
        ticket is valid exactly when that request is entry-for-entry what we signed: same nonces,
        same digests, same flags. Compare the whole ``DeviceGeneratedRequest`` rather than the
        nonce alone; a chip that rolled its nonce, a firmware digest we resolved differently or
        a field restored added are all misses, never a stale ticket.
        """
        updater_name = next(
            (name for name, entry in self._prefetched_updater_tss.items() if entry.ticket_name == response_ticket),
            None,
        )
        if updater_name is None:
            return None  # this ticket type wasn't prefetched

        entry = self._prefetched_updater_tss[updater_name]
        # restored says so explicitly when a stashed ticket must not be used: after FDR sealing
        # (MessageForceRepersonalization) and on any loop but the first (Apple's host,
        # AMRestoreUpdaterPersonalize, skips its stash on either).
        loop_count = arguments.get("MessageArgUpdaterLoopCount", 0)
        if arguments.get("MessageForceRepersonalization") or loop_count:
            self.logger.info(
                f"TSS prefetch skipped for {updater_name}: the device asked for a fresh personalization "
                f"(loop {loop_count}, force={bool(arguments.get('MessageForceRepersonalization'))})"
            )
            self._tss_prefetch_outcomes.append((updater_name, "miss-drift"))
            return None
        devgen: dict[str, Any] = arguments.get("DeviceGeneratedRequest") or {}
        mismatches = self._request_mismatches(devgen, entry.request)
        if mismatches:
            self.logger.warning(
                f"TSS prefetch MISS on {updater_name}: the device's request differs in "
                f"{', '.join(mismatches)}; falling back to a live TSS request"
            )
            self._tss_prefetch_outcomes.append((updater_name, "miss-drift"))
            return None
        self.logger.info(f"TSS prefetch HIT for {updater_name}: serving the prefetched {response_ticket}")
        self._tss_prefetch_outcomes.append((updater_name, "hit"))
        return entry.response

    @classmethod
    def _request_mismatches(cls, device_request: dict[str, Any], our_request: dict[str, Any]) -> list[str]:
        """The keys of ``device_request`` whose value is absent or different in ``our_request``.

        Bytes and bytearrays compare by content; nested dictionaries are compared the same way.
        Extra entries in ``our_request`` do not count: TSS signed a superset of what the device
        asks for, which is exactly the point of prefetching.
        """
        return sorted(
            key for key, value in device_request.items() if not cls._tss_values_equal(value, our_request.get(key))
        )

    @classmethod
    def _tss_values_equal(cls, device_value: Any, our_value: Any) -> bool:
        if isinstance(device_value, (bytes, bytearray)) or isinstance(our_value, (bytes, bytearray)):
            return (
                isinstance(device_value, (bytes, bytearray))
                and isinstance(our_value, (bytes, bytearray))
                and bytes(device_value) == bytes(our_value)
            )
        if isinstance(device_value, dict):
            if not isinstance(our_value, dict):
                return False
            ours = typing.cast(dict[str, Any], our_value)
            theirs = typing.cast(dict[str, Any], device_value)
            return set(ours) == set(theirs) and all(cls._tss_values_equal(v, ours[k]) for k, v in theirs.items())
        return bool(device_value == our_value)

    def _lookup_prefetched_tss(self, updater_name: str, runtime_nonce: Optional[bytes]) -> Optional[TSSResponse]:
        """Return the prefetched TSS response if the runtime nonce matches what we prefetched with."""
        entry = self._prefetched_updater_tss.get(updater_name)
        if entry is None or runtime_nonce is None:
            self._tss_prefetch_outcomes.append((updater_name, "miss-nodrift"))
            return None
        try:
            if bytes(runtime_nonce) != entry.nonce:
                self.logger.warning(
                    f"TSS prefetch CACHE MISS (nonce drift) on {updater_name}: "
                    f"prefetch={entry.nonce.hex()} runtime={bytes(runtime_nonce).hex()}; "
                    "falling back to live gs.apple.com POST"
                )
                self._tss_prefetch_outcomes.append((updater_name, "miss-drift"))
                return None
        except (TypeError, ValueError):
            self._tss_prefetch_outcomes.append((updater_name, "miss-nodrift"))
            return None
        self.logger.info(
            f"TSS prefetch CACHE HIT for {updater_name}: serving cached ticket (saved 1 gs.apple.com round-trip)"
        )
        self._tss_prefetch_outcomes.append((updater_name, "hit"))
        return entry.response

    async def _prepare_tss_riders(self) -> list[TrackedPrefetch]:
        """Build the peripheral ticket requests of ``--tss-batch`` and hand them to ``Recovery`` as
        riders of the AP TSS request.

        One request signs the AP ticket and every prefetchable peripheral ticket at once (TSS
        answers all of them in one response; verified on iPhone18,4 / iOS 27.0 with every
        combination of these chips). Each chip's reactive ``add_*_tags`` helper is reused so the
        prefetched request stays identical to the reactive one, which is what the exact-match
        lookup during the restore relies on.

        :returns: the chips whose requests ride along (empty if there is nothing to prefetch).
        """
        # Common AP context — required by every peripheral signing request.
        parameters: dict[str, Any] = {"ApECID": await self.device.get_ecid()}
        parameters["ApProductionMode"] = True
        if await self.device.get_is_image4_supported():
            parameters["ApSecurityMode"] = True
            parameters["ApSupportsImg4"] = True
        else:
            parameters["ApSupportsImg4"] = False
        self.populate_tss_request_from_manifest(parameters)

        device_info = await self.device.get_preflight_device_info() or {}
        tracked: list[TrackedPrefetch] = []
        riders: dict[str, Any] = {}
        for updater in PREFETCHABLE_UPDATERS:
            top_info = device_info.get(updater.preflight_key)
            if not top_info:
                continue

            # A chip may expose more than one on-device shape (e.g. Savage is a flat
            # Savage,* entry on older SoCs but a nested YonkersDeviceInfo on newer ones).
            # Try each candidate variant and use the first whose nonce is present.
            resolved = None
            for cand in updater.variants:
                info = top_info.get(cand.preflight_subkey) if cand.preflight_subkey else top_info
                if not isinstance(info, dict):
                    continue
                info = typing.cast(dict[str, Any], info)
                # Nonce source can be decoupled from the tag-building info: e.g. Vinyl
                # builds tags from the top-level eUICC,* dict but its nonce is a composite
                # of the nested eUICC,Gold.Nonce + eUICC,Main.Nonce.
                nonce = self._resolve_nonce(info, cand.preflight_nonce, cand.nonce_path)
                if nonce is None:
                    continue
                resolved = (cand, info, nonce)
                break
            if resolved is None:
                continue
            cand, info, nonce = resolved

            # Build the chip's entries on a scratch request so only what the helper adds is kept
            # (the AP request supplies the common tags). Merge the PreflightInfo state WITHOUT
            # clobbering manifest-derived ints (see _merge_device_info re: Savage,ChipID).
            chip_params = self._merge_device_info(parameters, info)
            scratch = TSSRequest()
            common = set(scratch.tags())
            try:
                cand.add_tags(scratch, chip_params, None)
            except Exception as e:
                self.logger.warning(
                    f"TSS batch: failed to build the {updater.name} request: {type(e).__name__}: {e}; "
                    "leaving this chip to the reactive path"
                )
                continue
            request = {key: value for key, value in scratch.tags().items() if key not in common}
            for key, value in request.items():
                riders.setdefault(key, value)
            tracked.append(
                TrackedPrefetch(
                    updater_name=updater.name,
                    ticket_name=cand.ticket_name,
                    nonce=nonce,
                    request=request,
                    devgen_nonce=cand.devgen_nonce,
                    devgen_nonce_path=cand.devgen_nonce_path,
                )
            )

        if not tracked:
            self.logger.info("TSS batch: no peripherals to prefetch")
            return []

        self.logger.info(
            f"TSS batch: {len(tracked)} peripheral ticket(s) ({[t.ticket_name for t in tracked]}) "
            "ride along in the AP TSS request"
        )
        self.recovery.tss_riders = riders
        return tracked

    def _store_tss_riders(self, tracked: list[TrackedPrefetch]) -> None:
        """Keep the peripheral tickets the AP TSS response came back with."""
        if not self.recovery.tss_riders_applied:
            self.logger.info("TSS batch: the riders were not signed; every peripheral goes through the reactive path")
            return
        response = self.recovery.require_tss()
        for entry in tracked:
            ticket = response.get(entry.ticket_name)
            if ticket is None:
                self.logger.info(
                    f"TSS batch: TSS did not return {entry.ticket_name}; the reactive path will handle {entry.updater_name}"
                )
                continue
            self._prefetched_updater_tss[entry.updater_name] = PrefetchedTicket(
                nonce=entry.nonce,
                response=TSSResponse({entry.ticket_name: ticket, "@ServerVersion": response.get("@ServerVersion")}),
                ticket_name=entry.ticket_name,
                request=entry.request,
                devgen_nonce=entry.devgen_nonce,
                devgen_nonce_path=entry.devgen_nonce_path,
            )
            self.logger.info(f"TSS batch: got {entry.ticket_name} for {entry.updater_name}")

    # ---------------------------------------------------

    async def send_firmware_updater_data(self, message: dict[str, Any]):
        self.logger.debug(f"got FirmwareUpdaterData request: {message}")
        service = await self._get_service_for_data_request(message)
        arguments = message["Arguments"]
        s_type = arguments["MessageArgType"]
        updater_name = arguments["MessageArgUpdaterName"]
        device_generated_request = arguments.get("DeviceGeneratedRequest")

        if s_type not in ("FirmwareResponseData",):
            raise PyMobileDevice3Exception(
                f"The device requested firmware updater data of an unsupported type: {s_type}"
            )

        info = arguments["MessageArgInfo"]

        if device_generated_request is not None:
            fwdict = await self.get_device_generated_firmware_data(updater_name, info, arguments)

        elif updater_name == "SE":
            fwdict = await self.get_se_firmware_data(updater_name, info, arguments)

        elif updater_name == "Savage":
            info2 = info.get("YonkersDeviceInfo")
            if info2:
                fwdict = await self.get_yonkers_firmware_data(info2)
            else:
                fwdict = await self.get_savage_firmware_data(info)

        elif updater_name == "Rose":
            fwdict = await self.get_rose_firmware_data(updater_name, info, arguments)

        elif updater_name == "T200":
            fwdict = await self.get_veridian_firmware_data(updater_name, info, arguments)

        elif updater_name == "AppleTCON":
            fwdict = await self.get_tcon_firmware_data(info)

        elif updater_name == "AppleTypeCRetimer":
            fwdict = await self.get_timer_firmware_data(info)

        else:
            raise PyMobileDevice3Exception(f"The device requested firmware for an unsupported updater: {updater_name}")

        self.logger.info("Sending FirmwareResponse data now...")
        for reply in firmware_response_messages(fwdict, arguments.get("DataChunkSize")):
            await service.send_plist(reply)

    async def send_firmware_updater_preflight(self, message: dict[str, Any]) -> None:
        """
        restored asks (because we set ``PersonalizedDuringPreflight``) whether the host already holds
        personalized tickets for this updater, before it starts the updater's personalization loop.

        Apple's host (MobileDevice ``_handleFirmwareUpdaterPreflight``) answers from tickets it stashed in the
        restore bundle during an earlier ``FirmwareUpdaterData`` round of the same bundle; on a cache miss it
        sends an empty dictionary, which is what we always send. The device then goes through the regular
        ``FirmwareUpdaterData`` request, so nothing is lost.
        """
        self.logger.debug(f"send_firmware_updater_preflight: {message}")
        service = await self._get_service_for_data_request(message)
        await service.send_plist({})

    @asyncio_print_traceback
    async def send_url_asset(self, message: dict[str, Any]) -> None:
        self.logger.info(f"send_url_asset: {message}")
        service = await self._get_service_for_data_request(message)
        arguments = message["Arguments"]
        assert arguments["RequestMethod"] == "GET"
        url = arguments["RequestURL"]

        if url in self._url_assets_cache:
            self.logger.debug("Using cached URLAsset")
            response = self._url_assets_cache[url]
        else:
            loop = asyncio.get_event_loop()
            with ThreadPoolExecutor() as executor:
                response = await loop.run_in_executor(executor, requests.get, url)
            self._url_assets_cache[url] = response

        if response.status_code != 200:
            self.logger.error(
                f"Got status code {response.status_code} from URLAsset {url}:\n{response.headers}\n\n{response.text}"
            )
        await service.send_plist(
            {
                "ResponseBody": response.content,
                "ResponseBodyDone": True,
                "ResponseHeaders": dict(response.headers),
                "ResponseStatus": response.status_code,
            },
            fmt=plistlib.FMT_BINARY,
        )
        await service.close()

    async def send_streamed_image_decryption_key(self, message: dict[str, Any]) -> None:
        self.logger.info(f"send_streamed_image_decryption_key: {message}")
        service = await self._get_service_for_data_request(message)
        arguments = message["Arguments"]
        assert arguments["RequestMethod"] == "POST"

        response = requests.post(
            arguments["RequestURL"], headers=arguments["RequestAdditionalHeaders"], data=arguments["RequestBody"]
        )
        self.logger.info(f"response {response} {response.content}")
        await service.send_plist({
            "ResponseBody": response.content,
            "ResponseBodyDone": True,
            "ResponseHeaders": dict(response.headers),
            "ResponseStatus": response.status_code,
        })

    async def send_component(self, component: str, component_name: Optional[str] = None) -> None:
        if component_name is None:
            component_name = component

        self.logger.info(f"Sending now {component_name}...")
        assert self._restored is not None
        await self._restored.send({
            f"{component_name}File": await self.get_personalized_data(component, tss=self.recovery.require_tss())
        })

    async def handle_data_request_msg(self, message: dict[str, Any]):
        self.logger.debug(f"handle_data_request_msg: {message}")

        # checks and see what kind of data restored is requests and pass the request to its own handler
        data_type = message.get("DataType")

        if not isinstance(data_type, str):
            return

        if data_type in self._data_request_handlers:
            await self._data_request_handlers[data_type](message)
        elif data_type in self._data_request_components:
            await self._data_request_components[data_type](data_type)
        elif data_type == "SystemImageRootHash":
            await self.send_component("SystemVolume", data_type)
        elif data_type == "SystemImageCanonicalMetadata":
            await self.send_component("Ap,SystemVolumeCanonicalMetadata", data_type)
        elif data_type == "FUDData":
            await self.send_image_data(message, "FUDImageList", "IsFUDFirmware", "FUDImageData")
        elif data_type == "PersonalizedData":
            await self.send_image_data(message, "ImageList", None, "ImageData")
        elif data_type == "EANData":
            await self.send_image_data(message, "EANImageList", "IsEarlyAccessFirmware", "EANData")
        elif data_type in ("BootabilityBundle", "BootabilityBundleV2"):
            await self.send_bootability_bundle_data(message)
        elif data_type == "ReceiptManifest":
            await self.send_manifest()
        elif data_type == "BasebandUpdaterOutputData":
            await self.handle_baseband_updater_output_data(message)
        elif data_type == "HostSystemTime":
            await self.handle_host_system_time(message)
        else:
            # Apple's host fails the restore here ("Unrecognized data type"); restored will keep
            # waiting for a reply we cannot produce, so make the reason visible.
            self.logger.error(
                f"unknown data request {data_type!r}: restored asked for data this host does not serve "
                f"(Apple's host needs a restore-option override for it): {message}"
            )

    async def handle_previous_restore_log_msg(self, message: dict[str, Any]):
        restorelog = message["PreviousRestoreLog"]
        self.logger.debug(f"PreviousRestoreLog: {restorelog}")

    async def handle_progress_msg(self, message: dict[str, Any]) -> None:
        operation = message["Operation"]
        if operation in PROGRESS_BAR_OPERATIONS:
            message["Operation"] = PROGRESS_BAR_OPERATIONS[operation]

        if message["Operation"] == "VERIFY_RESTORE":
            progress = message["Progress"]

            if self._pb_verify_restore is None:
                self._pb_verify_restore = ProgressBar(total=100, desc="verify restore")

            self._pb_verify_restore.n = progress

            if progress == 100:
                self._pb_verify_restore.close()
                self._pb_verify_restore = None

            return

        self.logger.debug(f"progress-bar: {message}")

    async def handle_status_msg(self, message: dict[str, Any]):
        self.logger.info(f"status message: {message}")
        status = message["Status"]
        log = message.get("Log")

        if log:
            # this is the true device log that may inform us for anything that went wrong
            self.logger.debug(f"log:\n{log}\n")

        if status == 0:
            self._restore_finished = True
            assert self._restored is not None
            await self._restored.send({"MsgType": "ReceivedFinalStatusMsg"})
        else:
            # the device's own description (e.g. the downgrade check's refusal) says more than the code
            try:
                reason = message["Error"]["Content"]["UserInfo"]["Content"]["NSDescription"]["Content"].strip()
            except (KeyError, TypeError, AttributeError):
                reason = known_errors.get(status, "unknown error")
            try:
                # restored waits for this ack before it finishes its cleanup
                assert self._restored is not None
                await self._restored.send({"MsgType": "ReceivedFinalStatusMsg"})
            finally:
                raise RestoreFailedError(f"Restore failed with status {status}: {reason}", status)

    async def handle_checkpoint_msg(self, message: dict[str, Any]):
        self.logger.debug(f"checkpoint: {message}")

    async def handle_bb_update_status_msg(self, message: dict[str, Any]):
        self.logger.debug(f"bb_update_status_msg: {message}")
        if not message["Accepted"]:
            raise PyMobileDevice3Exception(f"The device rejected the baseband update: {message}")

    async def handle_baseband_updater_output_data(self, message: dict[str, Any]) -> None:
        self.logger.debug(f"restore_handle_baseband_updater_output_data: {message}")
        data_port = message["DataPort"]

        self.logger.info("Connecting to baseband updater data port")

        assert self._restored is not None
        while True:
            try:
                client = await ServiceConnection.create_using_usbmux(
                    self._restored.udid, data_port, connection_type="USB"
                )
                break
            except ConnectionFailedError:
                self.logger.debug("Retrying connection...")

        if not client:
            raise ConnectionFailedError(f"Failed to connect to the baseband updater data port {data_port}.")

        self.logger.info("Connected to BasebandUpdaterOutputData data port")

        filename = f"updater_output-{self._restored.udid}.cpio"
        self.logger.info(f"Writing updater output into: {filename}")

        with open(filename, "wb") as f:
            while True:
                buf = await client.recv_any()
                if not buf:
                    break
                f.write(buf)

        self.logger.debug("Closing connection of BasebandUpdaterOutputData data port")
        await client.close()

    async def handle_host_system_time(self, message: dict[str, Any]) -> None:
        assert self._restored is not None
        await self._restored.send({"SetHostTimeOnDevice": time.time()})

    async def handle_restored_crash(self, message: dict[str, Any]) -> None:
        backtrace = "\n".join(message["RestoredBacktrace"])
        self.logger.info(f"restored crashed. backtrace:\n{backtrace}")

    async def handle_async_wait(self, message: dict[str, Any]) -> None:
        self.logger.debug(message)

    async def handle_crash_log_msg(self, message: dict[str, Any]) -> None:
        """
        Store a crash log restored hands over (``Filename`` + ``Data``).

        Apple's host (MobileDevice ``_handleCrashLogMessage``) writes it under its log directory and copies
        it into ``/Library/Logs/DiagnosticReports``; we drop it into a fresh temporary directory.
        """
        filename = message.get("Filename")
        data = message.get("Data")
        if not isinstance(filename, str) or not isinstance(data, bytes):
            self.logger.warning(f"incomplete crash log message received: {message}")
            return
        path = Path(tempfile.mkdtemp(prefix="pymobiledevice3-restore-crash-")) / os.path.basename(filename)
        path.write_bytes(data)
        self.logger.warning(f"restored reported a crash log, saved to {path}")

    async def handle_fdr_submit_msg(self, message: dict[str, Any]) -> None:
        """
        restored asks the host to upload provisioning data to Apple's FDR data store.

        Apple's host (MobileDevice ``_handleFDRSubmit`` → ``AMRAuthInstallSubmitFDRData``) performs the
        upload and only then answers ``FDRSubmitAck``. That upload is not implemented here, which is why
        ``FDRSubmit`` is not advertised in ``SUPPORTED_MESSAGE_TYPES``; if restored sends it anyway there is
        no honest acknowledgement to give, so say so instead of leaving the silence unexplained.
        """
        self.logger.error(
            "restored asked for an FDR data submission "
            f"(class {message.get('DataClass')!r}, instance {message.get('DataInstance')!r}); uploading to "
            "Apple's FDR data store is not implemented, so no FDRSubmitAck will be sent"
        )

    async def handle_restore_protocol_msg(self, message: dict[str, Any]) -> None:
        """
        restored announces the transport it picked from our ``SupportedHostProtocols``.

        Apple's host (MobileDevice ``_receive_socket_message``) keeps the current usbmuxd socket
        for ``MuxSocket`` and fails the restore for anything else; we only offer ``MuxSocket``, so
        no reply is needed. Mirrors idevicerestore, which logs the message and carries on.
        """
        arguments = typing.cast(dict[str, Any], message.get("Arguments") or {})
        protocol = arguments.get("RestoreProtocol")
        if protocol == "MuxSocket":
            self.logger.info("restored selected the MuxSocket restore protocol")
        else:
            self.logger.warning(f"restored asked for an unsupported restore protocol: {protocol!r}")

    async def handle_restore_attestation(self, message: dict[str, Any]) -> None:
        self.logger.debug(message)
        assert self._restored is not None
        await self._restored.send({"RestoreShouldAttest": False})

    async def _connect_to_restored_service(self):
        while True:
            try:
                self._restored = await RestoredClient.create(await self.device.get_ecid())
                break
            except (ConnectionFailedError, NoDeviceConnectedError):
                await asyncio.sleep(1)

    async def restore_device(self) -> None:
        self.logger.debug("waiting for device to connect for restored service")
        await self._connect_to_restored_service()

        assert self._restored is not None
        self.logger.info(f"hardware info: {self._restored.hardware_info}")
        self.logger.info(f"version: {self._restored.version}")
        self.logger.info(f"saved_debug_info: {self._restored.saved_debug_info}")

        recovery_tss = self.recovery.require_tss()
        if recovery_tss.bb_ticket is not None:
            # initial TSS response contains a baseband ticket
            self.bbtss = recovery_tss

        if self._ignore_fdr:
            self.logger.info("Establishing a mock FDR listener")
            self._fdr = await ServiceConnection.create_using_usbmux(
                self._restored.udid, FDRClient.SERVICE_PORT, connection_type="USB"
            )
        else:
            self.logger.info("Starting FDR listener task")
            self._tasks.append(start_fdr_task(fdr_type.FDR_CTRL, udid=self._restored.udid))

        sep = typing.cast(dict[str, Any], self.build_identity["Manifest"]["SEP"]).get("Info")
        spp = self.build_identity["Info"].get("SystemPartitionPadding")
        opts = RestoreOptions(
            firmware_preflight_info=self._firmware_preflight_info,
            sep=sep,
            macos_variant=self.macos_variant,
            build_identity=self.build_identity,
            restore_boot_args=self.recovery.restore_boot_args,
            spp=spp,
            restore_behavior=self.build_identity.restore_behavior,
            msp=self.build_identity.minimum_system_partition,
            recovery_variant=self.recovery_variant,
            recovery_os_partition_sizes=self._recovery_os_partition_sizes(),
        )

        # start the restore process
        await self._restored.start_restore(opts)

        # this is the restore process loop, it reads each message in from
        # restored and passes that data on to its specific handler
        while not self._restore_finished:
            # finally, if any of these message handlers returned -1 then we encountered
            # an unrecoverable error, so we need to bail.
            message = await self._restored.recv()

            # discover what kind of message has been received
            message_type = message.get("MsgType")

            if message_type in self._handlers:
                try:
                    await self._handlers[message_type](message)
                except RestoreFailedError:
                    # final: the device sends nothing more, so waiting for the next message would hang
                    raise
                except Exception:
                    self.logger.exception(f"Failed to handle {message_type}")
            else:
                # there might be some other message types i'm not aware of, but I think
                # at least the "previous error logs" messages usually end up here
                self.logger.warning(f"unhandled message type received: {message}")

    def _recovery_os_partition_sizes(self) -> Optional[tuple[int, int]]:
        if self.recovery_variant is None:
            return None
        file_sizes = {member.filename: member.file_size for member in self.ipsw.filelist}
        return recovery_os_partition_size(self.recovery_variant, file_sizes)

    async def update(self):
        self._preflight_info = await self.device.get_preflight_info()
        self._firmware_preflight_info = await self.device.get_firmware_preflight_info()

        # Batched prefetch is OPT-IN via --tss-batch. When on, every prefetchable peripheral
        # ticket in tss.PREFETCHABLE_UPDATERS is requested together with the AP ticket (one
        # request, no extra round-trip); during the restore a prefetched ticket is served
        # only when the device asks with the identical request. When off (default), every
        # per-component request is a live TSS request during the restore.
        tracked: list[TrackedPrefetch] = []
        if self._enable_tss_batch:
            tracked = await self._prepare_tss_riders()
        else:
            self.logger.info("TSS batched prefetch disabled (default); reactive requests only")

        await self.recovery.boot_ramdisk()
        if tracked:
            self._store_tss_riders(tracked)

        try:
            # device is finally in restore mode, let's do this
            await self.restore_device()
        finally:
            if self._enable_tss_batch:
                self._log_tss_prefetch_summary()

    def _log_tss_prefetch_summary(self) -> None:
        """Emit a clear summary of how many gs.apple.com POSTs the prefetch cache saved."""
        prefetched = list(self._prefetched_updater_tss.keys())
        hits = [u for u, o in self._tss_prefetch_outcomes if o == "hit"]
        drifts = [u for u, o in self._tss_prefetch_outcomes if o == "miss-drift"]
        plain_misses = [u for u, o in self._tss_prefetch_outcomes if o == "miss-nodrift"]

        # The riders cost no request of their own (they travel in the AP request), so each hit
        # is one live TSS request saved during the restore.
        self.logger.info("=" * 64)
        self.logger.info("TSS PREFETCH SUMMARY")
        self.logger.info("=" * 64)
        self.logger.info(f"  prefetched up-front : {len(prefetched)} {prefetched}")
        self.logger.info(f"  hits                : {len(hits)} {hits}")
        self.logger.info(f"  request mismatches  : {len(drifts)} {drifts}")
        self.logger.info(f"  not prefetched      : {len(plain_misses)} {plain_misses}")
        self.logger.info(f"  >> TSS requests saved during the restore: {len(hits)}")
        self.logger.info("=" * 64)

    async def _get_service_for_data_request(self, message: dict[str, Any]) -> ServiceConnection:
        assert self._restored is not None
        data_port = message.get("DataPort")
        if data_port is None:
            return self._restored.service
        data_type = message["DataType"]
        data_port = message["DataPort"]

        self.logger.info(f"Connecting to {data_type} data port ({data_port})")

        while True:
            try:
                service = await ServiceConnection.create_using_usbmux(
                    self._restored.udid, data_port, connection_type="USB"
                )
                break
            except ConnectionFailedError:
                self.logger.debug("Retrying connection...")

        if not service:
            raise ConnectionFailedError(f"Failed to connect to the {data_type} data port {data_port}.")

        self.logger.info(f"Connected to {data_type} data port ({data_port})")
        return service
