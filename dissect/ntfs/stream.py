from __future__ import annotations

import io
from typing import BinaryIO

from dissect.util import lznt1
from dissect.util.stream import RunlistStream


def _zero_invalid(data: bytes, offset: int, valid_size: int | None) -> bytes:
    """Replace the part of ``data``, read at ``offset``, that lies beyond ``valid_size`` with zeros."""
    if valid_size is None or offset + len(data) <= valid_size:
        return data

    keep = max(0, valid_size - offset)
    return data[:keep] + b"\x00" * (len(data) - keep)


class ValidDataRunlistStream(RunlistStream):
    """Specialized :class:`~dissect.util.stream.RunlistStream` for NTFS streams with a valid data length.

    NTFS doesn't initialize the clusters between the valid data length and the end of a stream when it extends a file,
    so they can still hold data of other, deleted files. NTFS reads that range as zeros, and so does this stream.

    Args:
        fh: The source file-like object.
        runlist: The runlist for this stream in cluster units.
        size: The size of the stream. This can be smaller than the total sum of clusters (to account for slack space).
        cluster_size: The cluster size in bytes.
        valid_size: The valid data length of the stream in bytes.
    """

    def __init__(self, fh: BinaryIO, runlist: list[tuple[int, int]], size: int, cluster_size: int, valid_size: int):
        super().__init__(fh, runlist, size, cluster_size)
        self.valid_size = valid_size

    def _read(self, offset: int, length: int) -> bytes:
        if offset >= self.valid_size:
            return b"\x00" * max(0, min(length, self.size - offset))
        return _zero_invalid(super()._read(offset, length), offset, self.valid_size)


class CompressedRunlistStream(RunlistStream):
    """Specialized :class:`~dissect.util.stream.RunlistStream` for reading NTFS compressed streams.

    Args:
        fh: The source file-like object.
        runlist: The runlist for this stream in block units.
        size: The size of the stream. This can be smaller than the total sum of blocks (to account for slack space).
        compression_unit: The compression unit of for this stream.
        valid_size: Optional valid data length of the stream in bytes, beyond which the stream reads as zeros.
    """

    def __init__(
        self,
        fh: BinaryIO,
        runlist: list[tuple[int, int]],
        size: int,
        cluster_size: int,
        compression_unit: int,
        valid_size: int | None = None,
    ):
        # RunlistStream has block_size but we want to make cluster_size available to be more in line with NTFS naming
        self.cluster_size = cluster_size
        self.compression_unit = compression_unit
        self.compression_unit_size = cluster_size << compression_unit
        self.valid_size = valid_size

        self._cu_blocks = []

        # First use the compression_unit_size to set the alignment of AlignedStream
        super().__init__(fh, runlist, size, self.compression_unit_size)
        # This also sets the block_size of RunlistStream, so reset that to the correct cluster_size
        self.block_size = cluster_size

    @property
    def runlist(self) -> list[tuple[int, int]]:
        return self._runlist

    @runlist.setter
    def runlist(self, runlist: list[tuple[int, int]]) -> None:
        self._runlist = runlist

        runs = []
        block_num = 0
        current = 2**self.compression_unit

        # Build a list of aligned CU blocks
        for lcn, count in runlist:
            while count > 0:
                use = min(count, current)
                runs.append((lcn, use))

                current -= use
                count -= use
                if lcn is not None:
                    lcn += use

                if current == 0:
                    block_num += 1
                    self._cu_blocks.append(runs)
                    runs = []
                    current = 2**self.compression_unit

    def _read(self, offset: int, length: int) -> bytes:
        # Compressed data is split over compression units (typically 64KB, or 16 clusters)
        # Each compression unit is exactly this size. Compressed data uncompresses to this size
        # Since the AlignedStream is aligned to this size, we just have to take care of reading
        # these compression units and decompressing them
        read_list = []

        # Calculate which CU block we should be reading from
        cu_block = offset // self.compression_unit_size
        cu_offset = cu_block * self.compression_unit_size

        start_offset = cu_offset
        total_remaining = self.size - cu_offset

        while length > 0:
            if self.valid_size is not None and cu_offset >= self.valid_size:
                # Nothing beyond the valid data length needs to be read or decompressed
                read_list.append(b"\x00" * self.compression_unit_size)
                length -= self.compression_unit_size
                total_remaining -= self.compression_unit_size
                cu_offset += self.compression_unit_size
                cu_block += 1
                continue

            buf = []
            buf_len = 0
            compressed = False

            for lcn, run_count in self._cu_blocks[cu_block]:
                # If a run is followed by a sparse run within the same CU, the run is compressed
                if lcn is None:
                    compressed = True
                    continue

                run_len = run_count * self.block_size
                self._fh.seek(lcn * self.block_size)
                buf.append(self._fh.read(run_len))
                buf_len += run_len

                if buf_len == total_remaining:
                    break

            if not buf:
                # Completely sparse CU
                read_list.append(b"\x00" * self.compression_unit_size)
            elif compressed:
                # Compressed CU
                try:
                    buf.append(b"\x00" * 64)
                    read_list.append(lznt1.decompress(io.BytesIO(b"".join(buf)))[: self.compression_unit_size])
                except Exception:
                    raise IOError("Decompression failed")
            else:
                # Uncompressed CU
                read_list.append(b"".join(buf))

            length -= self.compression_unit_size
            total_remaining -= self.compression_unit_size
            cu_offset += self.compression_unit_size
            cu_block += 1

        return _zero_invalid(b"".join(read_list), start_offset, self.valid_size)
