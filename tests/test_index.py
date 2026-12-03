from __future__ import annotations

import io
import struct
from typing import TYPE_CHECKING, BinaryIO
from unittest.mock import Mock

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, c_ntfs
from dissect.ntfs.index import Index, IndexEntry, Match, _cmp_filename, _cmp_ulong
from dissect.ntfs.mft import MAX_CACHED_INDEXES
from dissect.ntfs.ntfs import NTFS

if TYPE_CHECKING:
    import pytest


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


def _count_entry_parses(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls = [0]
    init = IndexEntry.__init__

    def counting(self: IndexEntry, *args, **kwargs) -> None:
        calls[0] += 1
        init(self, *args, **kwargs)

    monkeypatch.setattr(IndexEntry, "__init__", counting)
    return calls


def test_index_lookups_reuse_parsed_nodes(ntfs_bin: BinaryIO, monkeypatch: pytest.MonkeyPatch) -> None:
    # Looking up every child of a large directory by name walked the index B-tree from a fresh
    # Index each time, parsing every entry of every node it passed again: the parse count grew
    # with lookups times node size. Reusing the parsed nodes, every entry is parsed about once.
    fs = NTFS(ntfs_bin)
    root = fs.mft.get("Large Directory")
    total = sum(1 for _ in root.index("$I30").entries())

    calls = _count_entry_parses(monkeypatch)
    for i in range(2048):
        assert root.get(f"Directory {i}").filename == f"Directory {i}"
    assert calls[0] <= 2 * total


def test_record_index_is_reused(ntfs_bin: BinaryIO) -> None:
    fs = NTFS(ntfs_bin)
    root = fs.mft.get("Large Directory")
    assert root.index("$I30") is root.index("$I30")


def test_reused_index_lists_the_same_entries(ntfs_bin: BinaryIO) -> None:
    fs = NTFS(ntfs_bin)
    root = fs.mft.get("Large Directory")

    def rows(index: Index) -> list[tuple]:
        return [(e.key, e.header.FileReference.SegmentNumberLowPart, e.header.Flags) for e in index.entries()]

    fresh = rows(Index(root, "$I30"))
    assert rows(root.index("$I30")) == fresh
    assert rows(root.index("$I30")) == fresh
    assert len(fresh) >= 2048


def test_a_listing_stopped_early_is_not_kept_short(ntfs_bin: BinaryIO) -> None:
    fs = NTFS(ntfs_bin)
    root = fs.mft.get("Large Directory")
    total = sum(1 for _ in Index(root, "$I30").entries())

    for i, _ in enumerate(root.index("$I30").entries()):
        if i == 2:
            break
    assert sum(1 for _ in root.index("$I30").entries()) == total


def test_each_index_of_a_record_is_kept_apart(ntfs_bin: BinaryIO) -> None:
    fs = NTFS(ntfs_bin)
    secure = fs.mft.get("$Secure")
    sii, sdh = secure.index("$SII"), secure.index("$SDH")
    assert (sii.name, sdh.name) == ("$SII", "$SDH")
    assert secure.index("$SII") is sii


def test_the_index_cache_stays_bounded(ntfs_bin: BinaryIO) -> None:
    fs = NTFS(ntfs_bin)
    root = fs.mft.get("Large Directory")
    for i in range(MAX_CACHED_INDEXES * 2):
        root.get(f"Directory {i}").index("$I30")
    assert len(fs.mft._indexes) == MAX_CACHED_INDEXES
