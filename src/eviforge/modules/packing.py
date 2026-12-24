"""The compression that Microsoft uses for macro code (MS-OVBA 2.4.1) and for files on NTFS (LZNT1). Both work on chunks of 4 KB."""
from __future__ import annotations

CHUNK = 4096


def unpack_chunks(data: bytes, at: int = 0, most: int = 64 << 20) -> bytes:
    """Everything up to the end of the data, or up to the first place that makes no sense."""
    out = bytearray()
    while at + 2 <= len(data) and len(out) < most:
        head = data[at] | data[at + 1] << 8
        if not head:
            break
        out += bytes(-len(out) % CHUNK)
        end, start = min(len(data), at + (head & 0xFFF) + 3), len(out)
        at += 2
        if not head & 0x8000:
            out += data[at:end]
            at = end
            continue
        while at < end:
            flags = data[at]
            at += 1
            for bit in range(8):
                if at >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[at])
                    at += 1
                    continue
                token = int.from_bytes(data[at:at + 2], "little")
                at += 2
                here = len(out)
                bits = max((here - start - 1).bit_length(), 4)
                length, back = (token & (0xFFFF >> bits)) + 3, (token >> (16 - bits)) + 1
                if back > here - start:
                    return bytes(out)
                piece = out[here - back:here - back + length]
                out += piece if len(piece) == length else (piece * (length // back + 1))[:length]
        at = end
    return bytes(out[:most])
