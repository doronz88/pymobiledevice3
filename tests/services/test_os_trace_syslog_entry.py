import plistlib
import struct
from typing import Any, cast
from uuid import UUID

import pytest
from bytestruct import TruncatedDataError

from pymobiledevice3.services.os_trace import (
    OsTraceService,
    SyslogLabel,
    SyslogLogLevel,
    SyslogRecordType,
    _SyslogRecordHeader,
    parse_syslog_entry,
)

# a record as an iOS 27.0 device sent it
RECORD = bytes.fromhex(
    "020200000081000000f5000000f5000000000000001479ae4d23f432da85f682c2a31afb7f1700aa070100000000807308010000000080"
    "fe73cc6a00000000cef5030002011302fc06ed01c4af6d1b0a00000084500000000000001479ae4d23f432da85f682c2a31afb7f170015"
    "000000000000000000685c08000000000000002f7573722f6c6962657865632f6c6f636174696f6e64002f7573722f6c6962657865632f"
    "6c6f636174696f6e6400434c3a20496e636f6d696e67206d65737361676500"
)
_LEVEL_OFFSET = 68


def test_a_record_is_parsed_into_its_fields() -> None:
    entry = parse_syslog_entry(RECORD)

    assert entry.pid == 245
    assert entry.procid == 245
    assert entry.level is SyslogLogLevel.INFO
    assert entry.filename == "/usr/libexec/locationd"
    assert entry.image_name == "/usr/libexec/locationd"
    assert entry.message == "CL: Incoming message"
    assert entry.thread_id == 0x5084
    assert entry.image_uuid == UUID("1479ae4d-23f4-32da-85f6-82c2a31afb7f")
    assert entry.process_image_uuid == UUID("1479ae4d-23f4-32da-85f6-82c2a31afb7f")


def test_the_mach_timestamp_is_the_whole_tick_count() -> None:
    # the two bytes ahead of it (ed 01 here) are another field, not its low bits
    assert parse_syslog_entry(RECORD).mach_timestamp == 0xA1B6DAFC4


def test_parse_syslog_entry_truncated_header() -> None:
    with pytest.raises(TruncatedDataError):
        parse_syslog_entry(RECORD[:128])


def test_an_unknown_level_still_parses() -> None:
    record = bytearray(RECORD)
    record[_LEVEL_OFFSET] = 0x7F
    entry = parse_syslog_entry(bytes(record))
    assert entry.level == 0x7F and isinstance(entry.level, SyslogLogLevel)


# a log record as an iOS 27.4 device sent it (RECORD above is an activity creation, read the same way)
LOG_RECORD = bytes.fromhex(
    "020800000081000000260000002600000000000000912b09e66e2f3de1b9c92c687f68de321b007a050500000000800000000000000000"
    "d953296b0000000096d7060004022402b43c514a3c1da95ac1010000e1f9050000000000c3e6b7f190b0351385277fafab09efe7460012"
    "00000038b003001700000008000000000000002f7573722f6c6962657865632f72756e6e696e67626f61726464002f53797374656d2f4c"
    "6962726172792f507269766174654672616d65776f726b732f52756e6e696e67426f6172642e6672616d65776f726b2f52756e6e696e67"
    "426f6172640050726f63657373696e67206576656e747300636f6d2e6170706c652e72756e6e696e67626f6172640067656e6572616c00"
)
_TYPE_OFFSET = 1
_MESSAGE_SIZE_OFFSET = 109


def test_a_log_record_carries_its_label_and_image_offset() -> None:
    entry = parse_syslog_entry(LOG_RECORD)

    assert entry.level is SyslogLogLevel.DEBUG
    assert entry.filename == "/usr/libexec/runningboardd"
    assert entry.image_name == "/System/Library/PrivateFrameworks/RunningBoard.framework/RunningBoard"
    assert entry.message == "Processing events"
    assert entry.label == SyslogLabel(subsystem="com.apple.runningboard", category="general")
    assert entry.image_offset == 0x3B038
    assert entry.mach_timestamp == 0x1C15AA91D3C


def test_the_message_size_of_a_log_record_is_32_bit() -> None:
    message = b"m" * 0x10000
    record = bytearray(LOG_RECORD)
    start = LOG_RECORD.index(b"Processing events\x00")
    record[start : start + 18] = message + b"\x00"
    record[_MESSAGE_SIZE_OFFSET : _MESSAGE_SIZE_OFFSET + 4] = (len(message) + 1).to_bytes(4, "little")

    entry = parse_syslog_entry(bytes(record))

    assert entry.message == message.decode()
    assert entry.label == SyslogLabel(subsystem="com.apple.runningboard", category="general")


def test_an_activity_record_has_no_label() -> None:
    # what follows its name size is the creator activity and the image offset, not the sizes of a label
    assert _SyslogRecordHeader.parse(RECORD).type is SyslogRecordType.ACTIVITY_CREATE
    assert _SyslogRecordHeader.parse(LOG_RECORD).type is SyslogRecordType.LOG_MESSAGE
    assert parse_syslog_entry(RECORD).label is None


def test_a_record_of_an_unknown_type_still_parses() -> None:
    record = bytearray(LOG_RECORD)
    record[_TYPE_OFFSET] = 0x40
    entry = parse_syslog_entry(bytes(record))
    # what its header ends with is not known, so neither are the strings after the image name
    assert entry.filename == "/usr/libexec/runningboardd"
    assert entry.message == "" and entry.label is None and not entry.is_activity


class _Connection:
    """The relay's side of a stream: the reply to the request, then the records."""

    def __init__(self, records: list[bytes]) -> None:
        reply = plistlib.dumps({"Status": "RequestSuccessful"})
        self.incoming = struct.pack("<IH", 2, len(reply)) + reply
        self.incoming += b"".join(b"\x02" + struct.pack("<I", len(record)) + record for record in records)
        self.request: dict[str, Any] = {}

    async def send_plist(self, request: dict[str, Any]) -> None:
        self.request = request

    async def recvall(self, size: int) -> bytes:
        if not self.incoming:
            raise EOFError
        data, self.incoming = self.incoming[:size], self.incoming[size:]
        return data


@pytest.mark.asyncio
async def test_the_stream_asks_for_log_messages_only() -> None:
    # activities and legacy trace messages are other record types, which have no log line to give
    connection = _Connection([LOG_RECORD])
    service = OsTraceService(lockdown=cast(Any, None), service=cast(Any, connection))

    with pytest.raises(EOFError):
        async for entry in service.syslog():
            assert entry.message == "Processing events"

    assert connection.request["MessageFilter"] == 4


_TAIL_OFFSET = 109
_HEADER_SIZE = 129
_FILENAME_AND_IMAGE_NAME = b"/usr/libexec/locationd\x00" * 2


def _record(record_type: SyslogRecordType, tail: bytes, strings: bytes) -> bytes:
    """A record of another type, made of the header of the activity creation: only the tail and its strings differ."""
    record = bytearray(RECORD[:_TAIL_OFFSET] + tail.ljust(_HEADER_SIZE - _TAIL_OFFSET, b"\x00"))
    record[_TYPE_OFFSET : _TYPE_OFFSET + 4] = struct.pack("<I", record_type)
    return bytes(record) + _FILENAME_AND_IMAGE_NAME + strings


def test_an_activity_creation_is_named_after_its_activity() -> None:
    entry = parse_syslog_entry(RECORD)

    assert entry.type is SyslogRecordType.ACTIVITY_CREATE and entry.is_activity
    assert entry.message == "CL: Incoming message"
    assert entry.image_offset == 0x85C68
    assert (entry.activity_id, entry.parent_activity_id) == (0x80000000000107AA, 0x8000000000010873)


def test_a_log_message_tells_the_activity_it_was_logged_in() -> None:
    entry = parse_syslog_entry(LOG_RECORD)

    assert entry.type is SyslogRecordType.LOG_MESSAGE and not entry.is_activity
    assert (entry.activity_id, entry.parent_activity_id) == (0x800000000005057A, 0)


# The three below are laid out as diagnosticd's serializer writes them: no device sent one to check against


def test_an_activity_user_action_is_named_after_its_action() -> None:
    record = _record(SyslogRecordType.ACTIVITY_USERACTION, struct.pack("<HI", 7, 0x1234), b"tapped\x00")
    entry = parse_syslog_entry(record)

    assert entry.is_activity and entry.message == "tapped" and entry.image_offset == 0x1234
    assert entry.image_name == "/usr/libexec/locationd"


def test_an_activity_transition_has_no_name() -> None:
    entry = parse_syslog_entry(_record(SyslogRecordType.ACTIVITY_TRANSITION, b"", b""))

    assert entry.is_activity and entry.message == "" and entry.image_offset == 0


def test_a_legacy_trace_message_leaves_its_payload_out() -> None:
    record = _record(SyslogRecordType.TRACE_MESSAGE, struct.pack("<III", 6, 4, 0x1234), b"trace\x00bpli")
    entry = parse_syslog_entry(record)

    assert not entry.is_activity and entry.message == "trace" and entry.image_offset == 0x1234
    assert entry.label is None
