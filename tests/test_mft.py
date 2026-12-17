from __future__ import annotations

import io
import struct
from typing import BinaryIO

import pytest

from dissect.ntfs.c_ntfs import FILE_NUMBER_MFT, FILE_RECORD_SEGMENT_IN_USE
from dissect.ntfs.exceptions import BrokenMftError, MftNotAvailableError, VolumeNotAvailableError
from dissect.ntfs.mft import Mft, MftRecord
from dissect.ntfs.ntfs import NTFS
from dissect.ntfs.util import apply_fixup


def test_mft(mft_bin: BinaryIO) -> None:
    fs = NTFS(mft=mft_bin)

    assert fs.mft
    assert len(list(fs.mft.segments())) == 37

    with pytest.raises(VolumeNotAvailableError):
        assert fs.mft.get(FILE_NUMBER_MFT).open()


@pytest.mark.parametrize("corrupt_offset", [4, 510])
def test_mft_segments_skips_fixup_errors(mft_bin: BinaryIO, corrupt_offset: int) -> None:
    """A malformed record must not hide later readable records, including deleted files."""
    data = bytearray(mft_bin.read())
    original = NTFS(mft=io.BytesIO(data))
    expected = {record.segment: record.filenames() for record in original.mft.segments()}
    del expected[1]

    # Damage either the fixup offset or a sector trailer in $MFTMirr.
    data[1024 + corrupt_offset] ^= 1
    # Mark the later Random.bin record as deleted.
    data[33 * 1024 + 22] &= ~FILE_RECORD_SEGMENT_IN_USE
    fs = NTFS(mft=io.BytesIO(data))

    records = {record.segment: record for record in fs.mft.segments()}
    assert {segment: record.filenames() for segment, record in records.items()} == expected
    assert records[33].filename == "Random.bin"
    assert not records[33].header.Flags & FILE_RECORD_SEGMENT_IN_USE

    # Direct access must still reject the damaged record with a parser error.
    with pytest.raises(BrokenMftError, match=r"[Ff]ixup") as exc_info:
        fs.mft.get(1)
    assert isinstance(exc_info.value.__cause__, ValueError)


@pytest.fixture
def file_record(mft_bin: BinaryIO) -> bytearray:
    mft_bin.seek(41 * 1024)
    return bytearray(mft_bin.read(1024))


@pytest.mark.parametrize("length", [4, 5, 41, 42, 511, 512, 513, 1023])
def test_mft_rejects_truncated_records(file_record: bytearray, length: int) -> None:
    with pytest.raises(BrokenMftError):
        MftRecord.from_bytes(file_record[:length])
    with pytest.raises(BrokenMftError):
        MftRecord.from_fh(io.BytesIO(file_record[:length]), 0)


@pytest.mark.parametrize("size", [0, 512, 2048])
def test_mft_rejects_inconsistent_record_size(file_record: bytearray, size: int) -> None:
    struct.pack_into("<I", file_record, 28, size)
    with pytest.raises(BrokenMftError, match="record size"):
        MftRecord.from_bytes(file_record)


@pytest.mark.parametrize("count", [0, 1, 2, 4, 255])
def test_mft_rejects_inconsistent_fixup_count(file_record: bytearray, count: int) -> None:
    struct.pack_into("<H", file_record, 6, count)
    with pytest.raises(BrokenMftError, match="Fixup count"):
        MftRecord.from_bytes(file_record)


@pytest.mark.parametrize("offset", [8, 16, 40])
def test_mft_rejects_fixup_array_inside_header(file_record: bytearray, offset: int) -> None:
    struct.pack_into("<H", file_record, 4, offset)
    with pytest.raises(BrokenMftError, match="Fixup offset out of range"):
        MftRecord.from_bytes(file_record)


def test_mft_rejects_fixup_array_overlapping_attributes(file_record: bytearray) -> None:
    struct.pack_into("<H", file_record, 20, 52)
    with pytest.raises(BrokenMftError, match="Fixup offset out of range"):
        MftRecord.from_bytes(file_record)


def test_mft_rejects_fixup_array_overlapping_trailer(file_record: bytearray) -> None:
    struct.pack_into("<H", file_record, 4, 506)
    struct.pack_into("<H", file_record, 20, 520)
    file_record[506:512] = b"\xaa\xaa\x11\x11\xaa\xaa"
    file_record[1022:1024] = b"\xaa\xaa"
    with pytest.raises(BrokenMftError, match="Fixup offset out of range"):
        MftRecord.from_bytes(file_record)


@pytest.mark.parametrize(("size", "fixup_offset", "attribute_offset"), [(1024, 42, 48), (4096, 48, 72)])
def test_mft_accepts_legacy_header_and_large_record(
    file_record: bytearray, size: int, fixup_offset: int, attribute_offset: int
) -> None:
    original = MftRecord.from_bytes(file_record)
    attributes = original.data[original.header.FirstAttributeOffset : original.header.BytesInUse]
    data = bytearray(size)
    data[:42] = original.data[:42]
    data[attribute_offset : attribute_offset + len(attributes)] = attributes
    struct.pack_into("<HH", data, 4, fixup_offset, size // 512 + 1)
    struct.pack_into("<H", data, 20, attribute_offset)
    struct.pack_into("<II", data, 24, attribute_offset + len(attributes), size)
    data[fixup_offset : fixup_offset + 2] = b"\xaa\xaa"
    for sector in range(size // 512):
        trailer = (sector + 1) * 512 - 2
        replacement = fixup_offset + 2 * (sector + 1)
        data[replacement : replacement + 2] = data[trailer : trailer + 2]
        data[trailer : trailer + 2] = b"\xaa\xaa"

    record = MftRecord.from_bytes(data)

    assert record.filename == original.filename == "File.txt"
    assert record.open().read() == original.open().read() == b"Contents here"


@pytest.mark.parametrize("offset", [0, 2, 506])
def test_apply_fixup_rejects_array_overlapping_header_or_trailer(offset: int) -> None:
    data = bytearray(1024)
    if offset == 506:
        data[506:512] = b"\xaa\xaa\x11\x11\xaa\xaa"
        data[1022:1024] = b"\xaa\xaa"
    struct.pack_into("<H", data, 4, offset)
    with pytest.raises(ValueError, match="Fixup offset out of range"):
        apply_fixup(data)


def test_apply_fixup_accepts_array_ending_before_trailer() -> None:
    data = bytearray(1024)
    struct.pack_into("<H", data, 4, 504)
    data[504:512] = b"\xaa\xaa\x11\x11\x22\x22\xaa\xaa"
    data[1022:1024] = b"\xaa\xaa"
    original = bytes(data)

    fixed = apply_fixup(data)

    assert fixed[510:512] == b"\x11\x11"
    assert fixed[1022:1024] == b"\x22\x22"
    assert bytes(data) == original


def test_mft_record_get_no_mft(mft_bin: BinaryIO) -> None:
    fs = NTFS(mft=mft_bin)

    root = fs.mft.root
    fs.mft = None

    with pytest.raises(MftNotAvailableError):
        root.get("$MFT")


def test_mft_record() -> None:
    # Single MFT record of the $MFT file itself.
    data = bytes.fromhex(
        "46494c453000030051511000000000000100010038000100a001000000040000"
        "0000000000000000070000000000000002000000000000001000000060000000"
        "00001800000000004800000018000000d2145d665666d801d2145d665666d801"
        "d2145d665666d801d2145d665666d80106000000000000000000000000000000"
        "0000000000010000000000000000000000000000000000003000000068000000"
        "00001800000003004a000000180001000500000000000500d2145d665666d801"
        "d2145d665666d801d2145d665666d801d2145d665666d8010040000000000000"
        "00400000000000000600000000000000040324004d0046005400000000000000"
        "8000000048000000010040000000060000000000000000003f00000000000000"
        "4000000000000000000004000000000000000400000000000000040000000000"
        "2140550200000000b00000005000000001004000000005000000000000000000"
        "0100000000000000400000000000000000200000000000000810000000000000"
        "0810000000000000210154022101d1fd0000000000000000ffffffff00000000"
        "00000400000000002140550200000000b0000000500000000100400000000500"
        "0000000000000000010000000000000040000000000000000020000000000000"
        "08100000000000000810000000000000210154022101d1fd0000000000000200"
        "ffffffff00000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000200"
    )
    record = MftRecord.from_bytes(data)
    attrs = record.attributes

    assert not record.resident
    assert record.filename == "$MFT"
    assert record.filenames() == ["$MFT"]
    assert record.is_file()
    assert record.size() == 262144
    assert len(attrs) == 4

    mft = Mft(io.BytesIO(data))
    record = mft.get(0)
    assert record.filename == "$MFT"
    assert record.filenames() == ["$MFT"]


def test_mft_records_segment_number(mft_bin: BinaryIO) -> None:
    fs = NTFS(mft=mft_bin)
    assert fs.mft

    records_forward = list(fs.mft.segments(0, 4))
    assert len(records_forward) == 5
    assert records_forward[0].filename == "$MFT"
    assert records_forward[4].filename == "$AttrDef"

    records_backwards = list(fs.mft.segments(4, 0))
    assert len(records_backwards) == 5
    assert records_backwards[0].filename == "$AttrDef"
    assert records_backwards[4].filename == "$MFT"


def test_mft_record_reparse_cloud(mft_bin: BinaryIO) -> None:
    """Test if the ``MftRecord.is_cloud_file()`` method works correctly."""
    fs = NTFS(mft=mft_bin)

    data = bytes.fromhex(
        "46494c4530000300279c0086000000000b000100380001001003000000040000000000000000000007000000748a00000600"
        "0108000000001000000060000000000000000000000048000000180000001084449ee606dc014e3201a4e606dc01d6857682"
        "e706dc01b3012f82e706dc012004000000000000000000000000000000000000310900000000000000000000b860d4210000"
        "0000300000007000000000000000000004005800000018000100e3a00100000002001084449ee606dc011084449ee606dc01"
        "1084449ee606dc011084449ee606dc010000000000000000000000000000000020000000000000000b036500780061006d00"
        "70006c0065002e00740078007400400000002800000000000000000005001000000018000000579007b6d972f011ba7f000c"
        "296de6358000000050000000000018000000010031000000180000005468697320697320616e206578616d706c652066696c"
        "6520696e20746865204f6e65447269766520666f6c646572210d0a00200044006f00c0000000880100000000000000000600"
        "6c010000180000001a600090640100000180e8015db1004665527041e8879700e401000002000a0080070001006000000048"
        "0804006400380600080082c8006c1100600168003c5b1508014ed0004e010ed8000e0a30000400e0000e0004004635006803"
        "000660041e001400310306000006343632656230003432393832353439003566623337313062006263313465386632143530"
        "0426002527373765003164303837356139003534356238623664003535373332653230203866396233054f39390066383435"
        "3161306300333134393234393400383135653664613840363138313065861334003335353935303465006462346466636135"
        "0030613037313162614061393830666685133000383466326434363308323766801535383338203561313537000b33628438"
        "3005770038613680060037616331333136370062310018543d78730185220000a0a54fa67401809337c8f6bf2b214700b52e"
        "a7965bd16b7cc0aff06cabfa05980b0630030725860400000000ffffffff8279471100000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000600"
    )
    record = MftRecord.from_bytes(data, fs)

    assert record.filename == "example.txt"
    assert record.is_reparse_point()
    assert record.is_cloud_file()
    assert record.open().read() == b"This is an example file in the OneDrive folder!\r\n"


def test_mft_record_reparse_cloud_full(ntfs_cloud_bin: BinaryIO) -> None:
    """Test if offline saved OneDrive MftRecords can be found and read succesfully."""
    fs = NTFS(ntfs_cloud_bin)

    record = fs.mft.get("OneDrive/example.txt")
    assert record.filename == "example.txt"
    assert record.is_cloud_file()
    assert record.is_file()
    assert record.open().read() == b"This is an example file in the OneDrive folder!\r\n"
