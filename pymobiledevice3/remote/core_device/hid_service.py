"""
HID services exposed by the Developer Disk Image's ``dtuhidd`` daemon.

Two RemoteXPC services are wrapped here:

- :class:`IndigoHIDService` (``com.apple.coredevice.hid.indigo``) — generic HID
  events: buttons and touches (digitizer), both in a
  ``{messageType, payload, featureIdentifier}`` envelope. Scroll and
  vendor-defined events are not implemented.

- :class:`UniversalHIDServiceService` (``com.apple.coredevice.hid.universalhidservice``)
  — exposes the device's already-registered HID surfaces. ``list_connected_services``
  enumerates them (each has a ``_ServiceID``) and ``send_report`` posts a raw
  HID report byte-string to a specific surface. Both use the same plain envelope
  as :class:`IndigoHIDService.send_button` and are confirmed working.
"""

import asyncio
import contextlib
import struct
import time
from collections.abc import AsyncGenerator, Iterable, Sequence
from typing import Any, NamedTuple, Optional

from pymobiledevice3.remote.core_device.device_info import DeviceInfoService, select_display
from pymobiledevice3.remote.remote_service import RemoteService
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService
from pymobiledevice3.remote.xpc_message import XpcInt64Type, XpcUInt64Type

HID_BUTTON_STATE_DOWN = 1
HID_BUTTON_STATE_UP = 2
HID_BUTTON_STATE_CANCELED = 3

DIGITIZER_EVENT_START = 0
DIGITIZER_EVENT_POSITION = 1
DIGITIZER_EVENT_END = 2

# A touch with an edge is a system edge gesture, e.g. swiping up from the bottom goes home
DIGITIZER_EDGE_NONE = 0
DIGITIZER_EDGE_TOP = 1
DIGITIZER_EDGE_LEFT = 2
DIGITIZER_EDGE_BOTTOM = 3
DIGITIZER_EDGE_RIGHT = 4

# Other targets are display IDs (DeviceInfoService.get_display_info)
DIGITIZER_TARGET_MAIN_SCREEN = 0

# Wire formats and authentication model for the universalhidservice touch path.
# Decoded by sniffing Xcode-mirror sessions with ``misc/remotexpc_sniffer.py``.
#
# Three surfaces, three report shapes:
#
# 1) **Gesture / pointer surface** — 19-byte report (rid=0x13). Drives the
#    *visual* cursor in the mirror window. The target ``_ServiceID`` is
#    session-specific and not enumerated by :meth:`list_connected_services`
#    (sniffs of two different sessions used 0x100001007 and 0x10000aa0d —
#    both have the high bit-32 set).
#
#        | byte  | meaning                                  |
#        |-------|------------------------------------------|
#        | 0     | report ID (0x13)                         |
#        | 1-4   | X position  (Int32 LE)                   |
#        | 5-8   | Y position  (Int32 LE)                   |
#        | 9-10  | reserved (0x0000)                        |
#        | 11-16 | host timestamp (Mach-abs, 6 bytes LE)    |
#        | 17-18 | reserved (0x0000)                        |
#
# 2) **mainTouchscreen** — 58-byte report (rid=0x09), ``_ServiceID = 257``.
#    Carries the actual touch position and contact state.
#
#        | byte  | meaning                                  |
#        |-------|------------------------------------------|
#        | 0     | report ID (0x09)                         |
#        | 1     | number of contacts in this report        |
#        | 2     | maximum contacts (constant 0x05)         |
#        | 3-27  | five 5-byte contact slots (see below)    |
#        | 28-39 | 12 reserved bytes (all 0 in captures)    |
#        | 40-43 | constant 0x02 0x00 0x00 0x00             |
#        | 44-49 | host timestamp (Mach-abs, 6 bytes LE)    |
#        | 50-57 | 8 reserved bytes (all 0 in captures)     |
#
#    Each contact slot is ``[state][X: UInt16 LE][Y: UInt16 LE]``. ``state``
#    is ``0xC0 | identity`` while touching (bits 7-6 = touch + in-range) and
#    the bare ``identity`` (0..4) on release. The single-contact reports Xcode
#    sends use identity 2, hence ``0xC2`` = contact, ``0x02`` = release.
#
#    A **tap** is one ``CONTACT`` + one ``RELEASE`` at the same (X, Y).
#    A **drag** is a stream of ``CONTACT`` reports advancing X/Y, terminated
#    by one ``RELEASE`` at the final position — there is no separate
#    touch-begin/end opcode; every ``CONTACT`` is "in contact at this position".
#    With several fingers, every report carries every contact still down,
#    each keeping its identity, and a release is that contact reported once
#    more without the touch bits. Layout from jkcoxson/idevice ``hid.rs``.
#
# 3) **Virtual keyboard** — 39-byte report (rid=0x01). Unlike the two touch
#    surfaces this one isn't pre-registered on the device; the host has to
#    call ``createService`` first with a HID keyboard report descriptor +
#    ``UniversalControlVirtualService=True`` and a chosen ``_ServiceID``
#    (decoded from a sniff of macOS Universal Control mirroring a hardware
#    keyboard onto the device).
#
#        | byte  | meaning                                  |
#        |-------|------------------------------------------|
#        | 0     | report ID (0x01)                         |
#        | 1-30  | 240-bit usage bitmap (LE bit order)      |
#        | 31-36 | host timestamp (Mach-abs, 6 bytes LE)    |
#        | 37-38 | reserved (0x0000)                        |
#
#    The bitmap covers HID Keyboard usage page 0x07. Bit ``u % 8`` of
#    byte ``1 + (u // 8)`` set ⇔ usage code ``u`` is currently pressed.
#    ASCII letters ``a..z`` are usages 0x04..0x1D; modifiers Ctrl/Shift/
#    Alt/GUI are 0xE0..0xE7. Every report carries the *full pressed set*
#    — to release a key, resend the report with that bit cleared. Each
#    keypress in the sniff = one report with the bit set, then one with
#    it cleared.
#
# **Authentication gate — an active media stream is required.** Without one,
# dtuhidd publishes our HID surfaces as ``authenticated: NO; builtIn: NO;
# eventSource: externalAccessory`` and backboardd silently drops every
# digitizer event with "ignoring digitizer event for display <main> from
# unsupported service". Firing ``action.mediastreamstart`` (the call that
# opens Xcode's screen-mirror video pipe) flips those flags to YES and
# routes the reports all the way through to UIKit as real
# ``UIEventTypeTouches``. The stream just needs to be running — its RTP
# payload can be discarded. :func:`touch_session` opens such a stream as
# an ``async with`` context.

DIGITIZER_REPORT_ID = 0x13  # gesture surface — rid byte
TOUCHSCREEN_REPORT_ID = 0x09  # mainTouchscreen — rid byte
KEYBOARD_REPORT_ID = 0x01  # virtual keyboard — rid byte
TOUCHSCREEN_STATE_CONTACT = 0xC2  # "contact in progress at this position"
TOUCHSCREEN_STATE_RELEASE = 0x02  # release contact
TOUCHSCREEN_STATE_TOUCHING = 0xC0  # touch + in-range bits, OR'd with the contact identity
TOUCHSCREEN_CONTACT_COUNT_MAXIMUM = 5
_TOUCHSCREEN_REPORT_SIZE = 58
_TOUCHSCREEN_CONTACTS_OFFSET = 3
_TOUCHSCREEN_CONTACT_SIZE = 5

# _ServiceIDs of statically-registered surfaces (see ``list_connected_services``):
DIGITIZER_SURFACE_MAIN_TOUCHSCREEN = 257  # 0x101 — true digitizer (58-byte rid=0x09)
DIGITIZER_SURFACE_TOUCHSCREEN_GESTURE = 1281  # 0x501 — trackpad-style pointer (19-byte rid=0x13)
# Default _ServiceID for the host-registered virtual keyboard. The high
# bit-32 marks it as session-specific, matching the convention macOS
# Universal Control uses for its mirrored peripherals.
KEYBOARD_SURFACE_DEFAULT_SERVICE_ID = 0x100002001
# How long iOS is given to attach a new virtual keyboard after createService
# replies. A Shift pressed while it is still attaching stays latched after its
# release: text starting with a capital came out all upper-case until the next
# shifted key. Nothing signals the attach (the keyboard is listed by
# ``list_connected_services`` right away and its entry does not change), so
# this is a pause; 0.1 s was already enough on the device it was measured on.
KEYBOARD_ATTACH_SETTLE_SECONDS = 0.3
# How long :func:`touch_session` waits after the media stream starts before
# yielding. backboardd re-matches the HID surfaces against the authenticated
# stream asynchronously, and a touch sent before that lands on an
# ``externalAccessory`` surface and is dropped. Nothing reports the re-match,
# so this is a pause. 0.1 s was enough on an iPhone 15 Pro; an iPhone 11 needed
# 0.4 s, and 0.3 s dropped the first touch every time (#2036).
TOUCH_AUTH_SETTLE_SECONDS = 0.5

# HID Keyboard usage codes (page 0x07) -- the bits that go into the
# 240-bit bitmap of :func:`build_keyboard_report`. Only the keys we
# actually translate to from the VNC/web frontends are named; arbitrary
# usages can still be sent by their raw integer.
KEY_A, KEY_B, KEY_C, KEY_D, KEY_E, KEY_F, KEY_G, KEY_H = 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B
KEY_I, KEY_J, KEY_K, KEY_L, KEY_M, KEY_N, KEY_O, KEY_P = 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13
KEY_Q, KEY_R, KEY_S, KEY_T, KEY_U, KEY_V, KEY_W, KEY_X = 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B
KEY_Y, KEY_Z = 0x1C, 0x1D
KEY_1, KEY_2, KEY_3, KEY_4, KEY_5 = 0x1E, 0x1F, 0x20, 0x21, 0x22
KEY_6, KEY_7, KEY_8, KEY_9, KEY_0 = 0x23, 0x24, 0x25, 0x26, 0x27
KEY_ENTER, KEY_ESC, KEY_BACKSPACE, KEY_TAB, KEY_SPACE = 0x28, 0x29, 0x2A, 0x2B, 0x2C
KEY_MINUS, KEY_EQUAL, KEY_LBRACKET, KEY_RBRACKET = 0x2D, 0x2E, 0x2F, 0x30
KEY_BACKSLASH, KEY_SEMICOLON, KEY_APOSTROPHE = 0x31, 0x33, 0x34
KEY_GRAVE, KEY_COMMA, KEY_DOT, KEY_SLASH = 0x35, 0x36, 0x37, 0x38
KEY_CAPS_LOCK = 0x39
KEY_F1, KEY_F2, KEY_F3, KEY_F4, KEY_F5, KEY_F6 = 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F
KEY_F7, KEY_F8, KEY_F9, KEY_F10, KEY_F11, KEY_F12 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x45
KEY_RIGHT, KEY_LEFT, KEY_DOWN, KEY_UP = 0x4F, 0x50, 0x51, 0x52
KEY_LEFT_CTRL, KEY_LEFT_SHIFT, KEY_LEFT_ALT, KEY_LEFT_GUI = 0xE0, 0xE1, 0xE2, 0xE3
KEY_RIGHT_CTRL, KEY_RIGHT_SHIFT, KEY_RIGHT_ALT, KEY_RIGHT_GUI = 0xE4, 0xE5, 0xE6, 0xE7

# Map a printable ASCII character to the (usage, shift?) it produces on a
# US keyboard layout. ``shift`` is True iff the host must hold Left-Shift
# to produce the character (e.g. ``!`` is shift-1). Used by the CLI's
# ``keyboard type`` and by the web viewer's keydown handler when an event
# only carries the resolved character (no ``KeyboardEvent.code``).
ASCII_TO_HID: dict[str, tuple[int, bool]] = {}
for _ch, _usage in zip("abcdefghijklmnopqrstuvwxyz", range(KEY_A, KEY_Z + 1)):
    ASCII_TO_HID[_ch] = (_usage, False)
    ASCII_TO_HID[_ch.upper()] = (_usage, True)
for _ch, _usage in zip("1234567890", range(KEY_1, KEY_0 + 1)):
    ASCII_TO_HID[_ch] = (_usage, False)
for _ch, _shifted, _usage in [
    ("!", "1", KEY_1),
    ("@", "2", KEY_2),
    ("#", "3", KEY_3),
    ("$", "4", KEY_4),
    ("%", "5", KEY_5),
    ("^", "6", KEY_6),
    ("&", "7", KEY_7),
    ("*", "8", KEY_8),
    ("(", "9", KEY_9),
    (")", "0", KEY_0),
]:
    ASCII_TO_HID[_ch] = (_usage, True)
ASCII_TO_HID.update({
    " ": (KEY_SPACE, False),
    "\t": (KEY_TAB, False),
    "\n": (KEY_ENTER, False),
    "-": (KEY_MINUS, False),
    "_": (KEY_MINUS, True),
    "=": (KEY_EQUAL, False),
    "+": (KEY_EQUAL, True),
    "[": (KEY_LBRACKET, False),
    "{": (KEY_LBRACKET, True),
    "]": (KEY_RBRACKET, False),
    "}": (KEY_RBRACKET, True),
    "\\": (KEY_BACKSLASH, False),
    "|": (KEY_BACKSLASH, True),
    ";": (KEY_SEMICOLON, False),
    ":": (KEY_SEMICOLON, True),
    "'": (KEY_APOSTROPHE, False),
    '"': (KEY_APOSTROPHE, True),
    "`": (KEY_GRAVE, False),
    "~": (KEY_GRAVE, True),
    ",": (KEY_COMMA, False),
    "<": (KEY_COMMA, True),
    ".": (KEY_DOT, False),
    ">": (KEY_DOT, True),
    "/": (KEY_SLASH, False),
    "?": (KEY_SLASH, True),
})

# HID descriptor declaring this surface as a Generic-Desktop Keyboard.
# The bitmap report we actually send doesn't match this descriptor's
# layout (modifier byte + 6-key array); dtuhidd accepts the divergence
# because the same divergence shows up in the captured Universal Control
# session. The descriptor's job is just to identify the surface as a
# keyboard so backboardd hides the on-screen software keyboard while the
# host is connected.
_KEYBOARD_REPORT_DESCRIPTOR = bytes([
    0x05,
    0x01,  # Usage Page (Generic Desktop)
    0x09,
    0x06,  # Usage (Keyboard)
    0xA1,
    0x01,  # Collection (Application)
    0x05,
    0x07,  # Usage Page (Keyboard)
    0x19,
    0xE0,
    0x29,
    0xE7,  # Usage Min/Max -> 8 modifier keys
    0x15,
    0x00,
    0x25,
    0x01,
    0x95,
    0x08,
    0x75,
    0x01,
    0x81,
    0x02,  # 8-bit modifier byte
    0x95,
    0x01,
    0x75,
    0x08,
    0x81,
    0x01,  # 8-bit reserved
    0x05,
    0x07,
    0x19,
    0x00,
    0x29,
    0xFF,
    0x15,
    0x00,
    0x26,
    0xFF,
    0x00,
    0x95,
    0x06,
    0x75,
    0x08,
    0x81,
    0x00,  # 6-key array
    0x05,
    0x08,
    0x19,
    0x01,
    0x29,
    0x05,
    0x15,
    0x00,
    0x25,
    0x01,
    0x95,
    0x05,
    0x75,
    0x01,
    0x91,
    0x02,  # LED output
    0x95,
    0x01,
    0x75,
    0x03,
    0x91,
    0x01,  # 3 padding bits
    0xC0,
])


def build_digitizer_report(x: int, y: int, timestamp: Optional[int] = None) -> bytes:
    """Build a 19-byte gesture/pointer HID report (report ID 0x13).

    ``x`` and ``y`` are signed 32-bit; ``timestamp`` is a 48-bit Mach-abs-style
    monotonic value (defaults to ``time.monotonic_ns()`` truncated to 48 bits —
    the gesture recognizer only cares about monotonicity and inter-frame deltas).
    """
    if timestamp is None:
        timestamp = time.monotonic_ns() & ((1 << 48) - 1)
    return (
        bytes([DIGITIZER_REPORT_ID])
        + struct.pack("<ii", x, y)
        + b"\x00\x00"
        + timestamp.to_bytes(6, "little")
        + b"\x00\x00"
    )


def build_keyboard_report(
    usage_codes: Iterable[int],
    timestamp: Optional[int] = None,
) -> bytes:
    """Build a 39-byte virtual-keyboard HID report (report ID 0x01).

    ``usage_codes`` is the set of HID Keyboard usages currently pressed.
    Pass an empty iterable to release all keys. ``timestamp`` is a 48-bit
    Mach-abs monotonic value (defaults to ``time.monotonic_ns()``
    truncated to 48 bits).

    Bit ``u % 8`` of byte ``1 + (u // 8)`` is set ⇔ usage ``u`` is pressed.
    Usages above 239 cannot be encoded in this report.
    """
    if timestamp is None:
        timestamp = time.monotonic_ns() & ((1 << 48) - 1)
    bitmap = bytearray(30)
    for usage in usage_codes:
        if 0 <= usage < 240:
            bitmap[usage // 8] |= 1 << (usage % 8)
    return bytes([KEYBOARD_REPORT_ID]) + bytes(bitmap) + timestamp.to_bytes(6, "little") + b"\x00\x00"


def build_touchscreen_report(
    state: int,
    x: int,
    y: int,
    timestamp: Optional[int] = None,
) -> bytes:
    """Build a 58-byte mainTouchscreen HID report (report ID 0x09).

    :param state: ``TOUCHSCREEN_STATE_CONTACT`` (0xC2) — a touch sample at
        (x, y) — or ``TOUCHSCREEN_STATE_RELEASE`` (0x02) to lift.
    :param x: X position (UInt16, 0..65535).
    :param y: Y position (UInt16, 0..65535).
    :param timestamp: 48-bit Mach-abs-style monotonic value (defaults to
        ``time.monotonic_ns()`` truncated to 48 bits).
    """
    return _build_touchscreen_report([(state, x, y)], timestamp)


class TouchscreenContact(NamedTuple):
    """One finger in a multi-contact mainTouchscreen report."""

    identity: int
    """Stable 0..4 identity for the lifetime of this contact."""
    x: int
    y: int
    touching: bool = True
    """``False`` lifts the contact (send it once more with the same identity)."""


def build_multitouch_report(contacts: Sequence[TouchscreenContact], timestamp: Optional[int] = None) -> bytes:
    """Build a 58-byte mainTouchscreen report carrying up to five contacts.

    Every contact still down must be in every report. To lift one, include it
    once more with ``touching=False`` and the identity it was down with.
    """
    if len(contacts) > TOUCHSCREEN_CONTACT_COUNT_MAXIMUM:
        raise ValueError(f"at most {TOUCHSCREEN_CONTACT_COUNT_MAXIMUM} contacts per report, got {len(contacts)}")
    identities = [contact.identity for contact in contacts]
    for identity in identities:
        if not 0 <= identity < TOUCHSCREEN_CONTACT_COUNT_MAXIMUM:
            raise ValueError(f"contact identity must be 0..{TOUCHSCREEN_CONTACT_COUNT_MAXIMUM - 1}, got {identity}")
    if len(set(identities)) != len(identities):
        raise ValueError(f"duplicate contact identity in {identities}")
    return _build_touchscreen_report(
        [((TOUCHSCREEN_STATE_TOUCHING if c.touching else 0) | c.identity, c.x, c.y) for c in contacts],
        timestamp,
    )


def _build_touchscreen_report(slots: Sequence[tuple[int, int, int]], timestamp: Optional[int]) -> bytes:
    """Lay out ``(state, x, y)`` contact slots in a mainTouchscreen report."""
    if timestamp is None:
        timestamp = time.monotonic_ns() & ((1 << 48) - 1)
    report = bytearray(_TOUCHSCREEN_REPORT_SIZE)
    report[0:3] = bytes([TOUCHSCREEN_REPORT_ID, len(slots), TOUCHSCREEN_CONTACT_COUNT_MAXIMUM])
    for index, (state, x, y) in enumerate(slots):
        offset = _TOUCHSCREEN_CONTACTS_OFFSET + index * _TOUCHSCREEN_CONTACT_SIZE
        report[offset : offset + _TOUCHSCREEN_CONTACT_SIZE] = struct.pack("<BHH", state, x & 0xFFFF, y & 0xFFFF)
    report[40:44] = b"\x02\x00\x00\x00"
    report[44:50] = (timestamp & ((1 << 48) - 1)).to_bytes(6, "little")
    return bytes(report)


def build_digitizer_event(
    x: float,
    y: float,
    event_type: int,
    *,
    second: Optional[tuple[float, float]] = None,
    edge: int = DIGITIZER_EDGE_NONE,
    target: int = DIGITIZER_TARGET_MAIN_SCREEN,
) -> dict[str, Any]:
    """Build an ``IndigoDigitizerEvent``. Coordinates are fractions (0..1) of the screen; ``second`` is a second
    finger."""
    payload: dict[str, Any] = {
        "pointOne": {"x": float(x), "y": float(y)},
        "eventType": XpcUInt64Type(event_type),
        "edge": XpcUInt64Type(edge),
        "target": XpcUInt64Type(target),
    }
    if second is not None:
        payload["pointTwo"] = {"x": float(second[0]), "y": float(second[1])}
    for point in payload["pointOne"], payload.get("pointTwo", {"x": 0.0, "y": 0.0}):
        if not (0 <= point["x"] <= 1 and 0 <= point["y"] <= 1):
            raise ValueError(f"coordinates must be between 0 and 1, got ({point['x']}, {point['y']})")
    return {
        "messageType": "IndigoDigitizerEvent",
        "payload": payload,
        "featureIdentifier": "com.apple.coredevice.feature.remote.hid.digitizer",
    }


class IndigoHIDService(RemoteService):
    """Generic HID events: hardware buttons and touches."""

    SERVICE_NAME = "com.apple.coredevice.hid.indigo"

    def __init__(self, rsd: RemoteServiceDiscoveryService):
        super().__init__(rsd, self.SERVICE_NAME)

    async def close(self) -> None:
        # dtuhidd dispatches messages async; if we close immediately the FIN can arrive
        # before the last enqueued body gets delivered to the handler and the message is
        # dropped during channel cancel.
        try:
            if self._service is not None:
                await asyncio.sleep(0.1)
        finally:
            # Still close when cancelled during the wait
            await super().close()

    async def send_button(self, usage_page: int, usage_code: int, state: int) -> None:
        """Send an ``IndigoButtonEvent`` — a single hardware-button state change.

        :param usage_page: HID usage page (UInt16). E.g. ``0x0C`` (Consumer) for
                           media buttons, ``0x09`` (Button) for generic buttons.
        :param usage_code: HID usage code (UInt16). Specific to the usage page.
        :param state: One of ``HID_BUTTON_STATE_DOWN`` / ``UP`` / ``CANCELED``.
        """
        await self.service.send_request({
            "messageType": "IndigoButtonEvent",
            "payload": {
                "state": XpcUInt64Type(state),
                "usagePage": XpcUInt64Type(usage_page),
                "usageCode": XpcUInt64Type(usage_code),
            },
            "featureIdentifier": "com.apple.coredevice.feature.remote.hid.button",
        })

    async def send_digitizer(
        self,
        x: float,
        y: float,
        event_type: int,
        *,
        second: Optional[tuple[float, float]] = None,
        edge: int = DIGITIZER_EDGE_NONE,
        target: int = DIGITIZER_TARGET_MAIN_SCREEN,
    ) -> None:
        """Send an ``IndigoDigitizerEvent``, see :func:`build_digitizer_event`."""
        await self.service.send_request(
            build_digitizer_event(x, y, event_type, second=second, edge=edge, target=target)
        )

    async def tap(self, x: float, y: float, hold: float = 0.05, target: int = DIGITIZER_TARGET_MAIN_SCREEN) -> None:
        await self.send_digitizer(x, y, DIGITIZER_EVENT_START, target=target)
        await asyncio.sleep(hold)
        await self.send_digitizer(x, y, DIGITIZER_EVENT_END, target=target)

    async def drag(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        steps: int = 20,
        duration: float = 0.3,
        edge: int = DIGITIZER_EDGE_NONE,
        second: Optional[tuple[float, float, float, float]] = None,
        target: int = DIGITIZER_TARGET_MAIN_SCREEN,
    ) -> None:
        """Drag from (x1, y1) to (x2, y2). ``second`` is (x1, y1, x2, y2) of a second finger, e.g. for a pinch."""
        if steps < 1:
            raise ValueError("steps must be at least 1")
        sx1, sy1, sx2, sy2 = second or (0.0, 0.0, 0.0, 0.0)
        second_end = (sx2, sy2) if second else None
        # Validate both ends first, so an invalid drag sends nothing
        build_digitizer_event(x1, y1, DIGITIZER_EVENT_START, second=(sx1, sy1) if second else None)
        build_digitizer_event(x2, y2, DIGITIZER_EVENT_END, second=second_end)
        for i in range(steps + 1):
            t = i / steps
            other = (sx1 + (sx2 - sx1) * t, sy1 + (sy2 - sy1) * t) if second else None
            event_type = DIGITIZER_EVENT_START if i == 0 else DIGITIZER_EVENT_POSITION
            if i:
                await asyncio.sleep(duration / steps)
            await self.send_digitizer(
                x1 + (x2 - x1) * t, y1 + (y2 - y1) * t, event_type, second=other, edge=edge, target=target
            )
        await self.send_digitizer(x2, y2, DIGITIZER_EVENT_END, second=second_end, edge=edge, target=target)


class UniversalHIDServiceService(RemoteService):
    """Inspect and drive the device's registered HID surfaces.

    The device exposes a small set of pre-registered surfaces (e.g. the real
    touchscreen at ``_ServiceID 257``, the trackpad-style gesture surface at
    1281, the side-button cluster at 1026); :meth:`list_connected_services`
    enumerates them and :meth:`send_report` delivers a raw HID report byte
    string to one of them.
    """

    SERVICE_NAME = "com.apple.coredevice.hid.universalhidservice"

    def __init__(self, rsd: RemoteServiceDiscoveryService):
        super().__init__(rsd, self.SERVICE_NAME)

    async def list_connected_services(self) -> dict[str, Any]:
        """Enumerate the device's currently registered HID surfaces."""
        return await self.service.send_receive_request({
            "featureIdentifier": "com.apple.coredevice.feature.remote.universalhidservice",
            "messageType": "Request",
            "payload": {"connectedServices": {}},
        })

    async def touchscreen_service_id(self, display_unique_id: Optional[str]) -> int:
        """Return the ``_ServiceID`` of the touchscreen that drives a display.

        A device with several panels (a foldable) registers one touchscreen per
        panel, each tagged with its display's ``uniqueId`` (see
        :meth:`DeviceInfoService.get_display_info`) as ``displayUUID``: on the
        first such device, 257 drives the cover panel and 258 the inner one.
        Falls back to :data:`DIGITIZER_SURFACE_MAIN_TOUCHSCREEN` when no
        touchscreen carries ``display_unique_id``.
        """
        if display_unique_id is not None:
            response = await self.list_connected_services()
            for service in response.get("connectedServices", []):
                if service.get("displayUUID") == display_unique_id and "_ServiceID" in service:
                    return int(service["_ServiceID"])
        return DIGITIZER_SURFACE_MAIN_TOUCHSCREEN

    async def active_touchscreen_service_id(self) -> int:
        """Return the ``_ServiceID`` of the touchscreen of the built-in display in use.

        On a foldable that is the panel currently lit (see :func:`select_display`).
        """
        async with DeviceInfoService(self.rsd) as info:
            display = select_display(await info.get_display_info())
        return await self.touchscreen_service_id(display.get("uniqueId"))

    async def send_report(self, service_id: int, report: bytes) -> None:
        """Deliver a raw HID report to one of the device's HID surfaces.

        :param service_id: ``_ServiceID`` of the target surface — discoverable
                           via :meth:`list_connected_services`. Known static
                           values include ``257`` (mainTouchscreen) and
                           ``1281`` (touchscreenGesture).
        :param report: Raw HID report bytes. The layout is surface-specific
                       and only known by sniffing ``devicectl`` — see
                       ``misc/remotexpc_sniffer.py``. The first byte is the
                       HID report ID.
        """
        await self.service.send_request({
            "featureIdentifier": "com.apple.coredevice.feature.remote.universalhidservice",
            "messageType": "Request",
            "payload": {"send": {"_0": report, "_1": XpcUInt64Type(service_id)}},
        })

    async def send_digitizer(
        self,
        x: int,
        y: int,
        service_id: int,
        timestamp: Optional[int] = None,
    ) -> None:
        """Send a single 19-byte gesture/pointer report at (``x``, ``y``).

        Equivalent to ``send_report(service_id, build_digitizer_report(...))``.
        Used to move the visual cursor in the mirror window — for an actual
        on-screen touch you also need :meth:`send_touchscreen`.
        """
        await self.send_report(service_id, build_digitizer_report(x, y, timestamp))

    async def send_touchscreen(
        self,
        state: int,
        x: int,
        y: int,
        service_id: int = DIGITIZER_SURFACE_MAIN_TOUCHSCREEN,
        timestamp: Optional[int] = None,
    ) -> None:
        """Send a single 58-byte mainTouchscreen report at (``x``, ``y``).

        ``state`` is :data:`TOUCHSCREEN_STATE_CONTACT` for an in-progress touch
        sample or :data:`TOUCHSCREEN_STATE_RELEASE` to lift.
        """
        await self.send_report(service_id, build_touchscreen_report(state, x, y, timestamp))

    async def send_multitouch(
        self,
        contacts: Sequence[TouchscreenContact],
        service_id: int = DIGITIZER_SURFACE_MAIN_TOUCHSCREEN,
        timestamp: Optional[int] = None,
    ) -> None:
        """Send one mainTouchscreen report carrying up to five contacts.

        See :func:`build_multitouch_report` for how contacts go down and up.
        """
        await self.send_report(service_id, build_multitouch_report(contacts, timestamp))

    async def multi_tap(
        self,
        positions: Sequence[tuple[int, int]],
        service_id: int = DIGITIZER_SURFACE_MAIN_TOUCHSCREEN,
        hold: float = 0.05,
    ) -> None:
        """Tap one to five (x, y) positions at once, as simultaneous fingers."""
        await self.multi_drag([(x, y, x, y) for x, y in positions], steps=0, duration=hold, service_id=service_id)

    async def multi_drag(
        self,
        paths: Sequence[tuple[int, int, int, int]],
        steps: int = 30,
        duration: float = 0.6,
        service_id: int = DIGITIZER_SURFACE_MAIN_TOUCHSCREEN,
    ) -> None:
        """Move one to five fingers together, each along its own straight line.

        Each path is ``(x1, y1, x2, y2)``. All fingers go down at their start
        points in one report, advance together over ``steps`` reports spread
        across ``duration`` seconds, and lift together at their end points.
        Two fingers moving apart zoom in, towards each other pinch, and in
        parallel make a two-finger swipe. ``steps=0`` holds the fingers still
        for ``duration`` (a multi-finger tap).
        """
        if not 1 <= len(paths) <= TOUCHSCREEN_CONTACT_COUNT_MAXIMUM:
            raise ValueError(f"need 1..{TOUCHSCREEN_CONTACT_COUNT_MAXIMUM} contacts, got {len(paths)}")

        def frame(t: float, touching: bool = True) -> list[TouchscreenContact]:
            return [
                TouchscreenContact(identity, round(x1 + (x2 - x1) * t), round(y1 + (y2 - y1) * t), touching)
                for identity, (x1, y1, x2, y2) in enumerate(paths)
            ]

        await self.send_multitouch(frame(0), service_id)
        if steps <= 0:
            await asyncio.sleep(duration)
        for i in range(1, max(steps, 0) + 1):
            await asyncio.sleep(duration / steps)
            await self.send_multitouch(frame(i / steps), service_id)
        await self.send_multitouch(frame(1, touching=False), service_id)

    async def create_keyboard_service(
        self,
        service_id: int = KEYBOARD_SURFACE_DEFAULT_SERVICE_ID,
        product: str = "pymobiledevice3 virtual keyboard",
        manufacturer: str = "pymobiledevice3",
        vendor_id: int = 0x05AC,
        product_id: int = 0x0250,
    ) -> int:
        """Register a host-side virtual HID keyboard with ``dtuhidd``.

        Returns the ``_ServiceID`` ``dtuhidd`` ends up using -- usually the
        one we requested. Subsequent reports must be addressed to that ID.
        Returns only after :data:`KEYBOARD_ATTACH_SETTLE_SECONDS`, so the
        caller's first report finds the keyboard attached.

        Same auth gate as touch: a media stream must be running, otherwise
        backboardd publishes the new surface as ``externalAccessory`` and
        drops every report. Open :func:`touch_session` first (or any
        equivalent ``DisplayService.start_video_stream`` context) and call
        this inside it.

        Payload structure mirrors a sniffed macOS Universal Control session
        registering a real Keychron keyboard onto the device. Notable type
        choices, all confirmed against that sniff:

        - ``PrimaryUsage``/``PrimaryUsagePage`` are ``UInt64`` at the top
          level, ``Int64`` inside ``_CoreDevice_codablePropertyStorage``.
        - ``ProductID``/``VendorID``/``DeviceUsage*`` are ``Int64`` everywhere.
        - ``_ServiceID`` is ``UInt64`` everywhere.
        - ``UniversalControlVirtualService``/``ReportDescriptor``/
          ``Manufacturer``/``Transport`` live ONLY inside the storage block.
        - Every value inside the storage block is wrapped in a Swift-
          Codable type envelope -- ``{"bool": ...}`` / ``{"int": ...}`` /
          ``{"string": ...}`` / ``{"data": ...}`` / ``{"array": [...]}`` /
          ``{"dictionary": {...}}`` / ``{"uint": ...}``. dtuhidd's
          decoder rejects raw bools/ints under that key with
          ``DecodingError.typeMismatch: dictionary required here``.
        """
        usage_page_i = XpcInt64Type(1)
        usage_i = XpcInt64Type(6)
        vendor = XpcInt64Type(vendor_id)
        prod = XpcInt64Type(product_id)
        svc_id = XpcUInt64Type(service_id)
        top_pair = {"DeviceUsage": usage_i, "DeviceUsagePage": usage_page_i}
        # Storage block follows the Swift Codable property-list shape:
        # every leaf is {<type-tag>: <value>}, every dict is
        # {"dictionary": {...}}, every list is {"array": [...]}.
        storage: dict[str, Any] = {
            "Manufacturer": {"string": manufacturer},
            "Product": {"string": product},
            "ProductID": {"int": prod},
            "VendorID": {"int": vendor},
            "PrimaryUsage": {"int": usage_i},
            "PrimaryUsagePage": {"int": usage_page_i},
            "DeviceUsagePairs": {
                "array": [
                    {
                        "dictionary": {
                            "DeviceUsage": {"int": usage_i},
                            "DeviceUsagePage": {"int": usage_page_i},
                        }
                    }
                ]
            },
            "Transport": {"string": "USB"},
            "ReportDescriptor": {"data": _KEYBOARD_REPORT_DESCRIPTOR},
            "UniversalControlVirtualService": {"bool": True},
            "_ServiceID": {"uint": svc_id},
        }
        response = await self.service.send_receive_request({
            "featureIdentifier": "com.apple.coredevice.feature.remote.universalhidservice",
            "messageType": "Request",
            "payload": {
                "createService": {
                    "_0": {
                        "DeviceUsagePairs": [top_pair],
                        "PrimaryUsage": XpcUInt64Type(6),
                        "PrimaryUsagePage": XpcUInt64Type(1),
                        "Product": product,
                        "ProductID": prod,
                        "VendorID": vendor,
                        "_CoreDevice_codablePropertyStorage": storage,
                        "_ServiceID": svc_id,
                    }
                }
            },
        })
        service_id = int(response.get("serviceID", service_id))
        await asyncio.sleep(KEYBOARD_ATTACH_SETTLE_SECONDS)
        return service_id

    async def send_keyboard(
        self,
        service_id: int,
        usage_codes: Iterable[int] = (),
        timestamp: Optional[int] = None,
    ) -> None:
        """Send a single 39-byte virtual-keyboard report.

        ``usage_codes`` is the *full set* of HID Keyboard usages currently
        held down. Pass an empty iterable to release all keys. The report
        is delta-less: every send overwrites whatever the device thought
        was pressed.
        """
        await self.send_report(service_id, build_keyboard_report(usage_codes, timestamp))


@contextlib.asynccontextmanager
async def touch_session(
    rsd: RemoteServiceDiscoveryService,
    *,
    display_id: int = 1,
) -> AsyncGenerator["UniversalHIDServiceService", None]:
    """Open a :class:`UniversalHIDServiceService` with an active media stream
    holding backboardd's auth gate open.

    Yields a service handle that delivers touch reports all the way through to
    UIKit. Without the stream the same reports get silently dropped — see the
    module-level "Authentication gate" comment for the full backstory.

    Usage::

        async with touch_session(rsd) as svc:
            await svc.send_touchscreen(TOUCHSCREEN_STATE_CONTACT, x, y)
            ...
            await svc.send_touchscreen(TOUCHSCREEN_STATE_RELEASE, x, y)

    The stream's RTP payload is discarded by a background drain task — we just
    need a session to exist for the duration of the gestures.
    """
    # Local imports to avoid a circular dependency with display_service / screen_stream.
    from pymobiledevice3.remote.core_device.display_service import DisplayService
    from pymobiledevice3.remote.core_device.screen_stream import open_media_receiver

    sender_ip = rsd.service.address[0]

    display = DisplayService(rsd)
    await display.__aenter__()
    try:
        # Bind the (discarded) RTP receiver on the right transport — pytcp stack over the
        # userspace tunnel, host kernel socket otherwise — and advertise the matching address so
        # the device can actually reach it (a host kernel socket is unreachable over userspace).
        transport, receiver_ip = open_media_receiver(display, (1 * 1024 * 1024,))

        async def _drain() -> None:
            try:
                while True:
                    await transport.recv()
            except (asyncio.CancelledError, OSError):
                pass

        # Fail fast if the device's media-stream daemon is wedged — without
        # the timeout the call hangs indefinitely on a half-open RemoteXPC
        # channel. The user's standing advice is "reboot proactively".
        try:
            await asyncio.wait_for(
                display.start_video_stream(
                    receiver_ip=receiver_ip,
                    receiver_port=transport.port,
                    sender_ip=sender_ip,
                    display_id=display_id,
                ),
                timeout=10.0,
            )
        except asyncio.TimeoutError as exc:
            raise RuntimeError(
                "Timed out starting the media stream that gates HID auth. "
                "The device's mediastream / dtuhidd daemon is likely wedged "
                "— reboot the device and retry."
            ) from exc
        await asyncio.sleep(TOUCH_AUTH_SETTLE_SECONDS)
        drain_task = asyncio.create_task(_drain())
        try:
            async with UniversalHIDServiceService(rsd) as hid:
                yield hid
        finally:
            drain_task.cancel()
            with contextlib.suppress(BaseException):
                await drain_task
            # Best-effort teardown, so the device releases the session.
            with contextlib.suppress(Exception):
                await display.stop_media_stream(stop_all=True)
            transport.close()
    finally:
        with contextlib.suppress(BaseException):
            await display.__aexit__(None, None, None)
