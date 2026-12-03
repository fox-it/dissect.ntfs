from __future__ import annotations

import io
import struct
from typing import BinaryIO
from unittest.mock import Mock

import pytest

from dissect.ntfs import exceptions
from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, c_ntfs
from dissect.ntfs.index import IndexEntry, Match, _cmp_filename, _cmp_ulong
from dissect.ntfs.ntfs import NTFS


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
    mock_index = Mock(root=mock_root)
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


def test_index_bitmap(ntfs_indx_bitmap_bin: BinaryIO) -> None:
    fs = NTFS(ntfs_indx_bitmap_bin)
    kept = {f"file_{i:03d}_{'p' * 30}.txt" for i in range(0, 400, 20)}

    big = fs.mft.get("big")
    assert sorted(entry.attribute.file_name for entry in big.iterdir()) == sorted(kept)

    records = big.listdir(dereference=True)
    assert set(records) == kept
    assert all(record.open().read() == name.encode() for name, record in records.items())

    # The index buffers that were freed still contain the entries of 23 deleted files
    unallocated = list(big.index("$I30").unallocated_entries())
    assert len(unallocated) == 23
    assert not {entry.attribute.file_name for entry in unallocated} & kept

    # Their MFT records were freed, or reused for files in another directory, so the sequence numbers no longer match
    reused = 0
    for entry in unallocated:
        with pytest.raises(exceptions.BrokenReferenceError):
            entry.dereference()

        record = fs.mft.get(entry.header.FileReference.SegmentNumberLowPart)
        reused += record.filename.startswith("new_")

    assert reused == 12

    with pytest.raises(exceptions.FileNotFoundError):
        fs.mft.get("big/file_001_pppppppppppppppppppppppppppppp.txt")
