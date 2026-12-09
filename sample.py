"""Synthetic manufacturing payload, with deliberately out-of-order records."""


def row(kind, offset, data=b''):
    raw = bytes([len(data)]) + offset.to_bytes(2, 'big') + bytes([kind]) + data
    return b':' + (raw + bytes([-sum(raw) & 255])).hex().upper().encode() + b'\n'


# Independently listed Intel HEX bytes, including two literal checksums.
SAMPLE = (b':020000040001F9\n' + row(0, 2, b'CD') + row(0, 0, b'AB')
          + row(0, 1, b'B') + row(2, 0, b'\x00\x10') + row(0, 3, b'Z') + b':00000001FF\n')
