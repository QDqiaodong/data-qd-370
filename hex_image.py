"""Validate Intel HEX media and expose the sparse address image."""
from dataclasses import dataclass
from string import hexdigits

ADDRESS_SPACE = 1 << 32
MAX_RECORDS = 65536
MAX_BYTES = 1 << 20


class HexError(ValueError):
    pass


@dataclass(frozen=True)
class Span:
    start: int
    data: bytes


def record(line, number):
    if isinstance(line, bytes):
        try:
            line = line.decode('ascii')
        except UnicodeDecodeError as exc:
            raise HexError(f'line {number}: non-ASCII record') from exc
    line = line.removesuffix('\n').removesuffix('\r')
    if not 11 <= len(line) <= 521 or not line.startswith(':') or len(line) % 2 == 0:
        raise HexError(f'line {number}: invalid record envelope')
    if any(char not in hexdigits for char in line[1:]):
        raise HexError(f'line {number}: invalid hexadecimal')
    raw = bytes.fromhex(line[1:])
    count, offset, kind, data = raw[0], int.from_bytes(raw[1:3], 'big'), raw[3], raw[4:-1]
    if len(data) != count or sum(raw) & 255:
        raise HexError(f'line {number}: byte count or checksum mismatch')
    return offset, kind, data


def parse(source):
    """Read from a binary stream; return sorted coalesced spans after verified EOF."""
    addresses = {}
    base = number = 0
    ended = False
    while line := source.readline(524):
        number += 1
        if number > MAX_RECORDS or ended:
            raise HexError(f'line {number}: record after EOF or record budget exceeded')
        offset, kind, data = record(line, number)
        if kind == 0:
            start = base + offset
            if not data or offset + len(data) > 65536 or start + len(data) > ADDRESS_SPACE:
                raise HexError(f'line {number}: data exceeds addressing window')
            for address, value in enumerate(data, start):
                if address in addresses and addresses[address] != value:
                    raise HexError(f'line {number}: conflicting data at {address:#x}')
                addresses[address] = value
            if len(addresses) > MAX_BYTES:
                raise HexError(f'line {number}: image byte budget exceeded')
        elif kind == 1 and not offset and not data:
            ended = True
        elif kind in (2, 4) and not offset and len(data) == 2:
            base = int.from_bytes(data, 'big') << (4 if kind == 2 else 16)
        else:
            raise HexError(f'line {number}: unsupported or invalid control record')
    if not ended:
        raise HexError('missing EOF record')
    spans = []
    start = 0
    values = bytearray()
    for address in sorted(addresses):
        if values and address != start + len(values):
            spans.append(Span(start, bytes(values)))
            values.clear()
        if not values:
            start = address
        values.append(addresses[address])
    if values:
        spans.append(Span(start, bytes(values)))
    return tuple(spans)
