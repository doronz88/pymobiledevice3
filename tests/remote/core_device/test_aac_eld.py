import array
import sys
from typing import Any

import pytest

from pymobiledevice3.remote.core_device.aac_eld import AACELDDecoder, LibavAACELDDecoder

# The AU the device sends for silence.
SILENT_AU = bytes.fromhex("00683400")

# The first 60 ms of a 12000-peak sine (440 Hz left, 1 kHz right), encoded by AudioToolbox as
# AAC-ELD 48 kHz stereo with 480-sample frames.
SINE_AUS = [
    bytes.fromhex(au)
    for au in [
        "7d1034000f49536221804e53fc4fbd9c74bb174b9ba22dd558c5e22403eff40b3edfbc539e8f6ccef43b2612af5faa3c5db39560d3f43f5d64bdf1bd9360f0f1768ae5ee4ea921a36ef8c21cda8610eada59b32cecd976766c8cecd93e77ec8cefea2cf8349c18c1632ac1560ab65583182ad82e0ab055811a48d247046926ab0850115ebe5ff9dceb84b854992dcdc976e9ec6f0121def7cde3b5ef7da29e40bd93531388f038fc95257743d8a1b3a9565c66eab2cb946cb8fd5ab181ade0a334eff52517eae628835731441ab48a13962103962103962103962109cb1081cb1081e923a48d223488d223488d2234945223488d2525527a4aa4a0",
        "7d0003efff29436621c44077edf9ff3afa7dce14697c2db5bac90ffcfc3c3c0686d305d5beac1e98c3f3f081e1c7a9e569f4f04ea0cd67215b472ebccafce12ad0ecc39b5cd7b02045f68e284288c10efbfdbff0f83e9fb9fabd8b555ae6ffef751bacef051de041df90d53533cf883f9971fc07f00cd46e05760bbe406c88",
        "7d0001ffff21446512410fdbfbffccfddf16864f2bb196eae43e03f0f0f1ccb7ba1f88d6229a49a79f52a71d3c3671974e5b17c73882f9dc195525f6910402003304450147022204a0777dff1feaf3ffb38f3e77d582d75e7e7f81c171b0a9c92ad841a24354d4cf3e206756fe09abbb8554076b43957287083ac44480",
        "7d0000bfff1f436789410ffb7aff3f1f0f892b23db832c5bacc8cb91b93d8ef815bfb305e68c17cd9567cfbedf1db96f3b02db90dd6cbeaf15cb8d5bfaad734d9787f48b6360f3c2068e276218c14f53fb7fabe0fa7ee7d7b6912d7667e7ff000e4e14cc9477b6834486a9a99e7c41fcca0857b1ee4ac6c1c6571f97579b587280",
        "7d00051fff21436789410feff6fc7eefc6a5ada2ee2376ea37f054781e240f66e04190e6ac5a6ae4db3f796db2bded7e7a5a7ba002d23020b1485781823bf6364442068e046488c10f53fb7fabe3feefc3a67d3b2d7663e7ff1c1e4e14cc9477b6834486a9a99e7c4ec0063413d974e6b30db4308879b4d6c011044011",
        "7d0003ffff27436789410ffb67e3cfefe4d5b58792c5bab9083c78bfc068b2a45e7d402a1c5bbfc9d3c3aadf1b32de18b3e9cbcb06a2b629431dd932904d4fdf33903d1081a3811122403bd4fedfeaf8ffb9f77c2c25aeccfcff0381c9c299928ef6d06890d53533cf8819df404763e86ba6e7f93b4f3ca354c46b0d40",
    ]
]


def _decoders() -> list[Any]:
    decoders = [pytest.param(LibavAACELDDecoder, id="libav", marks=pytest.mark.skipif(not _has_av(), reason="no PyAV"))]
    if sys.platform == "darwin":
        decoders.append(pytest.param(AACELDDecoder, id="audiotoolbox"))
    return decoders


def _has_av() -> bool:
    try:
        import av  # noqa: F401  # pyright: ignore[reportMissingImports, reportUnusedImport]
    except ModuleNotFoundError:
        return False
    return True


@pytest.mark.parametrize("decoder_cls", _decoders())
def test_decodes_480_sample_frames(decoder_cls: Any) -> None:
    decoder = decoder_cls()
    frames = [array.array("h", decoder.decode(au)) for au in SINE_AUS]
    assert [len(frame) for frame in frames] == [480 * 2] * len(SINE_AUS)
    # read as 512-sample frames these AUs fail to decode; read right they reproduce the sine's peak
    assert 11000 < max(map(abs, frames[-1])) < 13000


@pytest.mark.parametrize("decoder_cls", _decoders())
def test_decodes_silence(decoder_cls: Any) -> None:
    assert decoder_cls().decode(SILENT_AU) == bytes(480 * 4)


@pytest.mark.skipif(sys.platform == "darwin", reason="AudioToolbox decodes on macOS")
def test_decoder_uses_libav_off_macos() -> None:
    pytest.importorskip("av")
    assert AACELDDecoder().decode(SILENT_AU) == bytes(480 * 4)
