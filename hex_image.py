"""Validate Intel HEX media and expose the sparse address image.

The module also provides a local, cross-process reopenable reference-image
store.  The store keeps whole 4 KiB aligned pages as content-addressed blobs
plus a small JSON metadata file, and coordinates processes with file locks.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from string import hexdigits

ADDRESS_SPACE = 1 << 32
MAX_RECORDS = 65536
MAX_BYTES = 1 << 20

# Reference-image store constants.
IMAGE_START = 0
IMAGE_END = 0x100000          # addresses 0..0xfffff, one MiB
PAGE_SIZE = 1 << 12           # 4096 bytes
PAGE_COUNT = IMAGE_END // PAGE_SIZE   # 256 pages per generation
MAX_REVISION_PAGES = 64
MAX_PAGE_SLOTS = 272
MAX_STORE_BYTES = 1440 * 1024

_META = 'metadata.json'
_LOCK = 'lock'
_TXN_LOCK = 'txn.lock'
_PENDING = 'pending.json'
_PAGES = 'pages'


class HexError(ValueError):
    pass


class StoreError(Exception):
    """A store-level rejection; ``reason`` carries the stable error code."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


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


# ---------------------------------------------------------------------------
# Reference-image store
# ---------------------------------------------------------------------------

def _root(root):
    return os.fspath(root)


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def _locked(root, name):
    """Exclusive cross-process lock held for the duration of the block."""
    fd = os.open(os.path.join(root, name), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _meta_path(root):
    return os.path.join(root, _META)


def _load_meta(root):
    try:
        with open(_meta_path(root), encoding='utf-8') as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise StoreError('state') from exc


def _save_meta(root, meta):
    """Atomically replace metadata, so every read sees one full generation."""
    tmp = os.path.join(root, _META + '.tmp')
    with open(tmp, 'w', encoding='utf-8') as handle:
        json.dump(meta, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, _meta_path(root))
    _fsync_dir(root)


def _page_path(root, digest):
    return os.path.join(root, _PAGES, digest[:2], digest)


def _write_page(root, content):
    """Persist a page blob if absent; return its content hash."""
    digest = hashlib.sha256(content).hexdigest()
    path = _page_path(root, digest)
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + '.tmp'
        with open(tmp, 'wb') as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        _fsync_dir(os.path.dirname(path))
    return digest


def _gc(root, meta):
    """Drop page blobs no longer referenced by metadata or a live handoff."""
    keep = set()
    for pages in meta['generations'].values():
        keep.update(pages)
    pending = os.path.join(root, _PENDING)
    if os.path.exists(pending):
        with open(pending, encoding='utf-8') as handle:
            keep.update(json.load(handle)['candidate'])
    base = os.path.join(root, _PAGES)
    for dirpath, _dirnames, filenames in os.walk(base):
        for name in filenames:
            if name.endswith('.tmp') or name not in keep:
                os.unlink(os.path.join(dirpath, name))


def _recover(root):
    """Roll back a handoff whose publisher process is gone.

    Runs at the start of every entry point, which includes the first reopen
    after a process abort.  A still-running publisher holds the transaction
    lock, so its handoff is never touched by another process.
    """
    for name in (_META + '.tmp',):
        path = os.path.join(root, name)
        if os.path.exists(path):
            os.unlink(path)
    pending = os.path.join(root, _PENDING)
    if not os.path.exists(pending):
        return
    txn_fd = os.open(os.path.join(root, _TXN_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(txn_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return  # another process owns the handoff and is still alive
        # The transaction lock is free: the publisher died between candidate
        # persistence and commit.  Discard the candidate record and any blobs
        # that nothing still references.
        meta = _load_meta(root)
        os.unlink(pending)
        try:
            _gc(root, meta)
        except (OSError, ValueError, json.JSONDecodeError):
            pass
        _fsync_dir(root)
    finally:
        fcntl.flock(txn_fd, fcntl.LOCK_UN)
        os.close(txn_fd)


def _ensure_initialized(root):
    os.makedirs(os.path.join(root, _PAGES), exist_ok=True)
    for name in (_LOCK, _TXN_LOCK):
        path = os.path.join(root, name)
        if not os.path.exists(path):
            with open(path, 'w', encoding='utf-8'):
                pass


def _collect_pages(spans):
    """Turn validated spans into page-index -> full-page bytes.

    Raises HexError when a byte falls outside the 0..0xfffff window or when
    any touched page is not covered in full.
    """
    collected = {}
    for span in spans:
        start, data = span.start, span.data
        if start < IMAGE_START or start + len(data) > IMAGE_END:
            raise HexError(f'data at {start:#x} falls outside the image window')
        first = start // PAGE_SIZE
        last = (start + len(data) - 1) // PAGE_SIZE
        for index in range(first, last + 1):
            page_start = index * PAGE_SIZE
            lo = max(start, page_start) - start
            hi = min(start + len(data), page_start + PAGE_SIZE) - start
            piece = data[lo:hi]
            if len(piece) != PAGE_SIZE:
                raise HexError(
                    f'revision covers page {index} partially instead of a full '
                    f'{PAGE_SIZE}-byte aligned page')
            collected[index] = bytes(piece)
    return collected


def install(root, source):
    """Install the generation-1 reference image into an empty store."""
    root = _root(root)
    _ensure_initialized(root)
    with _locked(root, _LOCK):
        _recover(root)
        if os.path.exists(_meta_path(root)):
            raise StoreError('state')
        spans = parse(source)
        pages = _collect_pages(spans)
        if len(pages) != PAGE_COUNT:
            raise HexError('install requires a complete cover of addresses 0..0xfffff')
        hashes = [None] * PAGE_COUNT
        for index, content in pages.items():
            hashes[index] = _write_page(root, content)
        meta = {'current': 1, 'generations': {'1': hashes}, 'pinned': None}
        _save_meta(root, meta)
    return 1


def pin(root, expected):
    """Pin the current generation as the single quality-control reference."""
    root = _root(root)
    _ensure_initialized(root)
    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        if expected != meta['current']:
            raise StoreError('stale')
        pinned = meta['pinned']
        if pinned is not None:
            if pinned['generation'] == expected:
                return pinned['token']
            raise StoreError('reference')
        token = secrets.token_hex(16)
        meta['pinned'] = {'generation': expected, 'token': token}
        _save_meta(root, meta)
        return token


def release(root, token):
    """Release a pinned reference; the credential stops working afterwards."""
    root = _root(root)
    _ensure_initialized(root)
    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        pinned = meta['pinned']
        if pinned is None or not secrets.compare_digest(pinned['token'], str(token)):
            raise StoreError('reference')
        meta['pinned'] = None
        old_generation = str(pinned['generation'])
        if old_generation != str(meta['current']):
            meta['generations'].pop(old_generation, None)
        _save_meta(root, meta)
        _gc(root, meta)


def read(root, token, start, size):
    """Read at most one page of bytes from the current or a pinned generation."""
    root = _root(root)
    _ensure_initialized(root)
    if size < 0 or size > PAGE_SIZE:
        raise StoreError('range')
    if start < IMAGE_START or start + size > IMAGE_END:
        raise StoreError('range')
    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        if token is None:
            generation = meta['current']
        else:
            pinned = meta['pinned']
            if pinned is None or not secrets.compare_digest(pinned['token'], str(token)):
                raise StoreError('reference')
            generation = pinned['generation']
        hashes = meta['generations'][str(generation)]
        first = start // PAGE_SIZE
        last = (start + size - 1) // PAGE_SIZE if size else first
        if first != last:
            raise StoreError('range')
        if size == 0:
            return generation, b''
        with open(_page_path(root, hashes[first]), 'rb') as handle:
            handle.seek(start - first * PAGE_SIZE)
            data = handle.read(size)
        return generation, data


def publish(root, expected, source, at_gate):
    """Publish a revision after a handoff that other processes can observe."""
    root = _root(root)
    _ensure_initialized(root)
    pending = os.path.join(root, _PENDING)
    txn_fd = os.open(os.path.join(root, _TXN_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    lock_fd = os.open(os.path.join(root, _LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    committed = False
    handoff_open = False
    try:
        # The transaction lock serializes publishers and marks liveness for
        # recovery; it is held until the handoff commits or aborts.
        fcntl.flock(txn_fd, fcntl.LOCK_EX)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        lock_held = True
        _recover(root)
        meta = _load_meta(root)
        # Generation expiry outranks every other rejection.
        if expected != meta['current']:
            raise StoreError('stale')
        spans = parse(source)  # malformed intake never enters the handoff
        pages = _collect_pages(spans)
        if not 1 <= len(pages) <= MAX_REVISION_PAGES:
            raise HexError(
                f'revision must cover 1..{MAX_REVISION_PAGES} complete aligned pages')
        candidate = list(meta['generations'][str(meta['current'])])
        for index, content in pages.items():
            candidate[index] = _write_page(root, content)
        # Candidate bytes are now durable; record the handoff before the main
        # lock is released.
        tmp = pending + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as handle:
            json.dump({'expected': expected, 'candidate': candidate}, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, pending)
        _fsync_dir(root)
        handoff_open = True

        # Handoff point: other processes may read, pin or release while the
        # publisher waits here.
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        lock_held = False
        try:
            at_gate()
        except Exception as exc:
            # Abort the handoff while still off the main lock; the txn lock
            # guarantees no other process can treat this candidate as live.
            if os.path.exists(pending):
                rollback_meta = _load_meta(root)
                os.unlink(pending)
                _gc(root, rollback_meta)
                _fsync_dir(root)
            handoff_open = False
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            lock_held = True
            raise exc

        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        lock_held = True
        meta = _load_meta(root)
        if expected != meta['current']:
            # Another process could not have committed (we hold the txn lock),
            # so expiry here can only come from a reopened-state mismatch.
            raise StoreError('stale')
        pinned = meta['pinned']
        if pinned is not None:
            slots = len(set(candidate) | set(meta['generations'][str(pinned['generation'])]))
        else:
            slots = len(set(candidate))
        if slots > MAX_PAGE_SLOTS:
            raise StoreError('capacity')

        new_generation = meta['current'] + 1
        meta['generations'][str(new_generation)] = candidate
        meta['current'] = new_generation
        # Only the new current generation and a still-pinned reference may
        # remain; every intermediate generation becomes unreachable.
        keep_generations = {str(new_generation)}
        if pinned is not None:
            keep_generations.add(str(pinned['generation']))
        for generation in list(meta['generations']):
            if generation not in keep_generations:
                del meta['generations'][generation]
        _save_meta(root, meta)
        os.unlink(pending)
        handoff_open = False
        _gc(root, meta)
        _fsync_dir(root)
        committed = True
        return new_generation
    finally:
        if not lock_held:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        if handoff_open and os.path.exists(pending):
            # Only this live publisher can reach this point: roll the handoff
            # back so the old generation stays the single visible result.
            meta = _load_meta(root)
            os.unlink(pending)
            _gc(root, meta)
            _fsync_dir(root)
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
        fcntl.flock(txn_fd, fcntl.LOCK_UN)
        os.close(txn_fd)
