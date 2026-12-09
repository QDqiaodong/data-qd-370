"""Builders for offline synthetic Intel HEX fixtures (inert ASCII-like bytes)."""
from sample import row


def _walk(addr, data):
    """Yield (linear_base, offset, chunk) records for a contiguous span."""
    pos = 0
    base = None
    while pos < len(data):
        new_base = (addr + pos) >> 16
        if new_base != base:
            base = new_base
            yield ('base', base & 0xffff)
        offset = (addr + pos) & 0xffff
        limit = min(255, 65536 - offset, len(data) - pos)
        yield ('data', offset, data[pos:pos + limit])
        pos += limit


def build_hex(spans):
    """Serialize (start, data) spans into a verified Intel HEX byte string."""
    out = bytearray()
    base = None
    for start, data in spans:
        for item in _walk(start, data):
            if item[0] == 'base':
                if item[1] != base:
                    base = item[1]
                    out += row(4, 0, base.to_bytes(2, 'big'))
            else:
                _, offset, chunk = item
                out += row(0, offset, chunk)
    out += row(1, 0)
    return bytes(out)


def page_fill(page_index, tag):
    """Deterministic unique 4 KiB page content for a (page, revision) pair.

    The first four bytes encode a per (page, tag) seed; the repeating tail
    then makes the full content unique across all synthetic pages.
    """
    seed = ((tag & 0xff) << 24) | page_index
    header = seed.to_bytes(4, 'big')
    body = bytes(((seed + b) & 0xff) for b in range(4096 - len(header)))
    return header + body


def full_image_hex(tag):
    spans = [(p * 4096, page_fill(p, tag)) for p in range(256)]
    return build_hex(spans)


def revision_hex(page_indices, tag):
    spans = [(p * 4096, page_fill(p, tag)) for p in page_indices]
    return build_hex(spans)
