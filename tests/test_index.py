from __future__ import annotations

import io
import struct
from array import array
from typing import BinaryIO
from unittest.mock import Mock

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, c_ntfs
from dissect.ntfs.index import IndexEntry, Match, _cmp_filename, _cmp_ulong
from dissect.ntfs.ntfs import NTFS

ASCII_UPCASE = array("H", [code - 32 if 0x61 <= code <= 0x7A else code for code in range(0x10000)])


def mock_filename_entry(filename: str) -> IndexEntry:
    attribute = bytes(
        c_ntfs._FILE_NAME(
            FileNameLength=len(filename),
            FileName=filename,
        )
    )
    header = c_ntfs._INDEX_ENTRY(
        Length=len(c_ntfs._INDEX_ENTRY) + len(attribute),
        KeyLength=len(attribute),
    )
    data = bytes(header) + attribute

    mock_root = Mock(attribute_type=ATTRIBUTE_TYPE_CODE.FILE_NAME)
    mock_index = Mock(root=mock_root, upcase=ASCII_UPCASE)
    return IndexEntry(mock_index, io.BytesIO(data), 0)


def mock_ulong_entry(value: int) -> IndexEntry:
    header = c_ntfs._INDEX_ENTRY(
        Length=len(c_ntfs._INDEX_ENTRY) + 4,
        KeyLength=4,
    )
    data = bytes(header) + struct.pack("<I", value)

    mock_root = Mock(attribute_type=ATTRIBUTE_TYPE_CODE.UNUSED)
    mock_index = Mock(root=mock_root)
    return IndexEntry(mock_index, io.BytesIO(data), 0)


def test_cmp_filename() -> None:
    entry = mock_filename_entry("bbbb")

    assert _cmp_filename(entry, "CCCC") == Match.Greater
    assert _cmp_filename(entry, "BBBB") == Match.Equal
    assert _cmp_filename(entry, "BBBA") == Match.Less
    assert _cmp_filename(entry, "BBBBA") == Match.Greater
    assert _cmp_filename(entry, "BBBBB") == Match.Greater

    entry = mock_filename_entry("C_20127.NLS")
    assert _cmp_filename(entry, "CONFIG") == Match.Less


def test_cmp_ulong() -> None:
    entry = mock_ulong_entry(100)

    assert _cmp_ulong(entry, 99) == Match.Less
    assert _cmp_ulong(entry, 100) == Match.Equal
    assert _cmp_ulong(entry, 101) == Match.Greater


def test_index_lookup(ntfs_bin: BinaryIO) -> None:
    fs = NTFS(ntfs_bin)

    root = fs.mft.get("Large Directory")
    assert len(root.listdir()) == 2048

    for i in range(2048):
        entry = root.get(f"Directory {i}")
        assert entry.filename == f"Directory {i}"


UPCASE_NAMES = {
    "uni": [
        "straße.txt",
        "strasse.txt",
        "აბგ.txt",
        "ÿ_ydiaeresis.txt",
        "\uff21_fullwidth.txt",
        "\U0001f600_emoji.txt",
        "\U00010428_deseret.txt",
        "\u0131_dotless.txt",
        "ǅ_titlecase.txt",
        "ς_finalsigma.txt",
        "ẞ_capsharp.txt",
        "ﬁ_ligature.txt",
        "中文.txt",
        "CaseOnly.txt",
        "caseonly.txt",
        "a.txt",
        "m.txt",
        "z.txt",
        "~tilde.txt",
    ],
    "street": ["Strasbourg.pdf", "Strassenverkehr.pdf", "Straub.pdf", "Straße.pdf"],
    "emoji": ["\U0001f4f7 photo.jpg", "\uff08copy\uff09.txt", "\ue000pua.txt", "豈compat.txt", "plain.txt", "zzz.txt"],
    "fuss": ["Fuß.txt", "FUSS.txt"],
    "ligature": ["ﬁle.txt", "file.txt"],
}


def test_index_lookup_upcase(ntfs_upcase_bin: BinaryIO) -> None:
    fs = NTFS(ntfs_upcase_bin)

    for directory, names in UPCASE_NAMES.items():
        assert sorted(fs.mft.get(directory).listdir()) == sorted(names)

        for name in names:
            assert fs.mft.get(f"{directory}/{name}").open().read() == name.encode()

    # Lookups are case-insensitive by the $UpCase table, which doesn't upcase ß
    assert fs.mft.get("UNI/STRASSE.TXT").open().read() == b"strasse.txt"
    assert fs.mft.get("fuss/fuß.TXT").open().read() == "Fuß.txt".encode()
    assert fs.mft.get("LIGATURE/FILE.TXT").open().read() == b"file.txt"

    assert fs.upcase[ord("a")] == ord("A")
    assert fs.upcase[ord("ß")] == ord("ß")


def test_index_lookup_upcase_no_volume(ntfs_upcase_bin: BinaryIO) -> None:
    # Without a volume the $UpCase file can't be read, so the default table is used
    volume = NTFS(ntfs_upcase_bin)
    fs = NTFS(mft=io.BytesIO(volume.mft.get(0).open().read()))

    # These directories have only a resident index root, so they can be searched without a volume
    for directory in ("street", "fuss", "ligature"):
        record = fs.mft.get(volume.mft.get(directory).segment)
        for name in UPCASE_NAMES[directory]:
            assert record.get(name).filename == name


def test_default_upcase_table(ntfs_upcase_bin: BinaryIO) -> None:
    from dissect.ntfs.upcase import default_upcase_table, upcase_table

    fs = NTFS(ntfs_upcase_bin)
    assert fs.upcase == upcase_table(fs.mft.get("$UpCase").open().read())
    assert fs.upcase == default_upcase_table()

    table = upcase_table(b"a\x00b\x00")
    assert table[:3] == array("H", [ord("a"), ord("b"), 2])
    assert table[0xFFFF] == 0xFFFF
