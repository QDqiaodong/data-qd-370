"""Validate Intel HEX media and expose the sparse address image.

The module also provides a local, cross-process reopenable reference-image
store.  The store keeps whole 4 KiB aligned pages as content-addressed blobs
plus a small JSON metadata file, and coordinates processes with file locks.

On top of the store it provides a bounded incremental mirror subscription
(``mirror_begin``/``mirror_end``/``mirror_export``) and standby-side staging
and takeover (``mirror_stage``/``mirror_promote``) that hand a fixed target
generation to an independent backup store through a size-bounded spool.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import secrets
import shutil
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

# Bounded incremental mirror constants.
MIRROR_DIR = 'mirror'              # registry inside the main root; staging in backup
MIRROR_REGISTRY = 'registry.json'
MIRROR_SPOOL_STATE = 'state.json'
MIRROR_SPOOL_PAGES = 'pages'
MIRROR_STAGING = 'staging'
MIRROR_MAX_UNION_PAGES = 64
MIRROR_SPOOL_LIMIT = 320 * 1024   # logical bytes of every file in the spool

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
        # Successful commit only: an aborted or killed handoff never reaches
        # this point and therefore never counts toward the mirror subscription.
        # The hook is best-effort bookkeeping and cannot change publish's result.
        _mirror_note_publish(root, meta, new_generation, pages)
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


# ---------------------------------------------------------------------------
# Bounded incremental mirror
#
# A mirror subscription watches one main store.  ``mirror_begin`` records the
# caller's private spool directory in a tiny registry inside the main root; the
# post-commit hook of ``publish`` feeds the subscription the next two *successful*
# revisions.  The second committed generation is the fixed delivery target.
#
# All transfer state that must survive an export-process abort -- the two
# generation codes, the full per-page SHA-256 tuples and the complete bodies of
# the pages that actually differ -- lives in the caller's spool, so a reopened
# export can finish the original target even after the main store has published
# newer generations and garbage-collected the old ones.
# ---------------------------------------------------------------------------

def _mirror_registry_path(root):
    return os.path.join(root, MIRROR_DIR, MIRROR_REGISTRY)


def _mirror_spool_dir(spool):
    return os.path.join(os.fspath(spool), MIRROR_DIR)


def _mirror_state_path(spool):
    return os.path.join(_mirror_spool_dir(spool), MIRROR_SPOOL_STATE)


def _mirror_spool_pages_dir(spool):
    return os.path.join(_mirror_spool_dir(spool), MIRROR_SPOOL_PAGES)


def _mirror_stage_dir(backup, key):
    return os.path.join(backup, MIRROR_DIR, MIRROR_STAGING, key)


def _mirror_read_json(path):
    with open(path, encoding='utf-8') as handle:
        return json.load(handle)


def _mirror_write_json(path, obj):
    """Atomically replace a JSON file and fsync the containing directory."""
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as handle:
        json.dump(obj, handle, separators=(',', ':'))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    _fsync_dir(directory)


def _mirror_load_registry(root):
    """Return the active subscription registry, or None when there is none."""
    try:
        registry = _mirror_read_json(_mirror_registry_path(root))
    except FileNotFoundError:
        return None
    if not isinstance(registry, dict) or not isinstance(registry.get('spool'), str):
        return None
    return registry


def _mirror_offer_parts(offer):
    """Validate an offer and return normalized ``(start, target, start_d, target_d)``."""
    try:
        start_gen, target_gen, start_digests, target_digests = offer
    except (TypeError, ValueError) as exc:
        raise StoreError('mirror_integrity') from exc
    start_digests = list(start_digests)
    target_digests = list(target_digests)
    if (len(start_digests) != PAGE_COUNT
            or len(target_digests) != PAGE_COUNT):
        raise StoreError('mirror_integrity')
    return start_gen, target_gen, start_digests, target_digests


def _mirror_offer_key(start_gen, target_gen, start_digests, target_digests):
    payload = json.dumps(
        [start_gen, target_gen, start_digests, target_digests],
        separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def _mirror_store_page(directory, page, data, digest):
    """Persist one complete page body atomically under ``directory/<page>``."""
    os.makedirs(directory, exist_ok=True)
    dest = os.path.join(directory, str(page))
    if os.path.exists(dest) and os.path.getsize(dest) == PAGE_SIZE:
        with open(dest, 'rb') as handle:
            if hashlib.sha256(handle.read()).hexdigest() == digest:
                return
    tmp = dest + '.tmp'
    with open(tmp, 'wb') as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, dest)
    _fsync_dir(directory)


def _mirror_note_publish(root, meta, generation, touched_pages):
    """Record a committed publish against the root's active mirror subscription.

    Invoked by ``publish`` while the main lock is held.  Mirror bookkeeping is
    deliberately best effort: any failure here is swallowed so that the main
    publish still returns its new generation exactly as contracted.
    """
    try:
        registry = _mirror_load_registry(root)
        if registry is None:
            return
        spool = registry['spool']
        state_path = _mirror_state_path(spool)
        try:
            state = _mirror_read_json(state_path)
        except (FileNotFoundError, json.JSONDecodeError):
            return
        if not isinstance(state, dict):
            return
        # The target is fixed by the second successful publish; later
        # revisions (including the generation used to overwrite unsent pages)
        # never move it.  A cancelled subscription stays cancelled.
        if state.get('status') == 'cancelled' or state.get('target_gen') is not None:
            return

        pages = sorted({int(page) for page in touched_pages})
        state.setdefault('events', []).append({'gen': generation, 'pages': pages})
        if len(state['events']) < 2:
            _mirror_write_json(state_path, state)
            return

        union_pages = sorted({page for event in state['events']
                              for page in event['pages']})
        state['union_pages'] = union_pages
        if len(union_pages) > MIRROR_MAX_UNION_PAGES:
            # Bounded capacity exceeded: cancel the mirror.  The two publishes
            # have already committed and remain fully available in the root.
            state['status'] = 'cancelled'
            state['cancel_reason'] = 'mirror_capacity'
            _mirror_write_json(state_path, state)
            return

        target_digests = list(meta['generations'][str(generation)])
        start_digests = list(state['start_digests'])
        diff_pages = [page for page in range(PAGE_COUNT)
                      if start_digests[page] != target_digests[page]]
        state['target_gen'] = generation
        state['target_digests'] = target_digests
        state['diff_pages'] = diff_pages

        # Capture the deliverable bodies before marking the target ready.  The
        # state file is the commit marker and is replaced last; every body it
        # references is already durable in the spool.
        pages_dir = _mirror_spool_pages_dir(spool)
        for page in diff_pages:
            digest = target_digests[page]
            source = _page_path(root, digest)
            with open(source, 'rb') as handle:
                body = handle.read()
            if (len(body) != PAGE_SIZE
                    or hashlib.sha256(body).hexdigest() != digest):
                raise StoreError('state')
            _mirror_store_page(pages_dir, page, body, digest)

        _mirror_write_json(state_path, state)
    except Exception:
        # Never let mirror tracking perturb the main store's publish contract.
        pass


def mirror_begin(root, spool, expected):
    """Open the single bounded mirror subscription on ``root``.

    The subscription starts at generation ``expected`` (the generation the
    standby already holds) and delivers the target fixed by the next two
    successful publishes.  ``spool`` is a caller-owned empty directory, kept
    separate from both the main root and the standby root.  Returns the
    subscription id.
    """
    root = _root(root)
    spool = os.fspath(spool)
    _ensure_initialized(root)
    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        if expected != meta['current']:
            raise StoreError('stale')
        if _mirror_load_registry(root) is not None:
            raise StoreError('state')

        start_digests = list(meta['generations'][str(expected)])
        spool_dir = _mirror_spool_dir(spool)
        os.makedirs(_mirror_spool_pages_dir(spool), exist_ok=True)
        state = {
            'id': secrets.token_hex(16),
            'start_gen': expected,
            'start_digests': start_digests,
            'events': [],
            'union_pages': None,
            'target_gen': None,
            'target_digests': None,
            'diff_pages': None,
            'status': 'active',
            'cancel_reason': None,
        }
        _mirror_write_json(_mirror_state_path(spool), state)

        registry_dir = os.path.join(root, MIRROR_DIR)
        os.makedirs(registry_dir, exist_ok=True)
        registry = {'spool': os.path.abspath(spool), 'id': state['id']}
        _mirror_write_json(_mirror_registry_path(root), registry)
    return state['id']


def mirror_end(root):
    """End the root's mirror subscription and release mirror-private data.

    Idempotent: calling it when no subscription is registered is a no-op.
    """
    root = _root(root)
    _ensure_initialized(root)
    with _locked(root, _LOCK):
        _recover(root)
        registry = _mirror_load_registry(root)
        if registry is None:
            return None
        try:
            os.unlink(_mirror_registry_path(root))
        except FileNotFoundError:
            pass
        try:
            os.rmdir(os.path.join(root, MIRROR_DIR))
        except OSError:
            # The directory may hold nothing else of ours; leave it if not empty.
            pass
        spool = registry.get('spool')
        if isinstance(spool, str):
            shutil.rmtree(_mirror_spool_dir(spool), ignore_errors=True)
    return None


def mirror_export(root, acknowledged, receive):
    """Stream the fixed target's changed pages that are not yet acknowledged.

    Returns the offer ``(start_gen, target_gen, start_digests, target_digests)``
    with 256 lowercase SHA-256 tuples ordered by page address.  Once the target
    exists, changed unacknowledged pages are offered to ``receive`` in ascending
    page order, each with its complete 4096-byte body, exactly once per call.
    Pages successfully staged on the standby are reported through
    ``acknowledged`` on the next (possibly reopened) call.
    """
    root = _root(root)
    registry = _mirror_load_registry(root)
    if registry is None:
        raise StoreError('state')
    spool = registry['spool']
    try:
        state = _mirror_read_json(_mirror_state_path(spool))
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        raise StoreError('state') from exc

    if state.get('status') == 'cancelled':
        raise StoreError(state.get('cancel_reason') or 'mirror_capacity')
    target_gen = state.get('target_gen')
    if target_gen is None:
        raise StoreError('mirror_pending')

    start_gen = state['start_gen']
    start_digests = tuple(state['start_digests'])
    target_digests = tuple(state['target_digests'])
    offer = (start_gen, target_gen, start_digests, target_digests)

    acknowledged_pages = set()
    for item in acknowledged or ():
        try:
            acknowledged_pages.add(int(item))
        except (TypeError, ValueError) as exc:
            raise StoreError('state') from exc

    pages_dir = _mirror_spool_pages_dir(spool)
    for page in state['diff_pages']:
        page = int(page)
        if page in acknowledged_pages:
            continue
        digest = target_digests[page]
        body = None
        try:
            with open(os.path.join(pages_dir, str(page)), 'rb') as handle:
                body = handle.read()
        except FileNotFoundError:
            body = None
        if (body is None or len(body) != PAGE_SIZE
                or hashlib.sha256(body).hexdigest() != digest):
            # Defensive fallback: the main store may still hold the blob even
            # though the spool copy is absent.  Persist it for later resumes.
            try:
                with open(_page_path(root, digest), 'rb') as handle:
                    body = handle.read()
            except FileNotFoundError as exc:
                raise StoreError('state') from exc
            if (len(body) != PAGE_SIZE
                    or hashlib.sha256(body).hexdigest() != digest):
                raise StoreError('state')
            try:
                _mirror_store_page(pages_dir, page, body, digest)
            except OSError:
                pass
        receive(offer, page, body)
    return offer


def mirror_stage(backup, offer, page, data):
    """Validate and durably stage one target difference page on the standby.

    Wrong-length or wrong-hash bodies, pages outside the target's difference
    set and unknown offers raise ``StoreError('mirror_integrity')``.  Staging
    the same page with identical bytes repeatedly succeeds.  Staging never
    changes the generation that ``read(backup, None, ...)`` sees.
    """
    backup = _root(backup)
    start_gen, target_gen, start_digests, target_digests = _mirror_offer_parts(offer)
    if isinstance(page, bool) or not isinstance(page, int) or not 0 <= page < PAGE_COUNT:
        raise StoreError('mirror_integrity')
    if isinstance(data, (bytes, bytearray, memoryview)):
        data = bytes(data)
    else:
        raise StoreError('mirror_integrity')
    if len(data) != PAGE_SIZE:
        raise StoreError('mirror_integrity')
    digest = hashlib.sha256(data).hexdigest()
    if start_digests[page] == target_digests[page] or digest != target_digests[page]:
        raise StoreError('mirror_integrity')

    _ensure_initialized(backup)
    key = _mirror_offer_key(start_gen, target_gen, start_digests, target_digests)
    with _locked(backup, _LOCK):
        stage_dir = _mirror_stage_dir(backup, key)
        os.makedirs(stage_dir, exist_ok=True)
        page_path = os.path.join(stage_dir, f'page_{page}')
        if os.path.exists(page_path):
            with open(page_path, 'rb') as handle:
                existing = handle.read()
            if hashlib.sha256(existing).hexdigest() != digest:
                raise StoreError('mirror_integrity')
            return digest
        tmp_path = page_path + '.tmp'
        with open(tmp_path, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, page_path)
        _fsync_dir(stage_dir)
    return digest


def mirror_promote(backup, offer):
    """Take the standby over to the offer's target generation.

    The standby's current generation and its complete start-page digest tuple
    must match the offer's start identity (otherwise ``stale``), and every page
    that differs between start and target must be present as a valid staged
    body (otherwise ``incomplete``).  Rejections and staging itself leave the
    readable start generation untouched.  On success the target code is
    returned and the standby store alone can read the whole target image,
    including pages inherited from the start generation.
    """
    backup = _root(backup)
    start_gen, target_gen, start_digests, target_digests = _mirror_offer_parts(offer)
    _ensure_initialized(backup)
    key = _mirror_offer_key(start_gen, target_gen, start_digests, target_digests)
    with _locked(backup, _LOCK):
        _recover(backup)
        meta = _load_meta(backup)
        if meta['current'] != start_gen:
            raise StoreError('stale')
        held_start = meta['generations'].get(str(start_gen))
        if held_start is None or list(held_start) != start_digests:
            raise StoreError('stale')

        diff_pages = [page for page in range(PAGE_COUNT)
                      if start_digests[page] != target_digests[page]]
        stage_dir = _mirror_stage_dir(backup, key)
        bodies = {}
        for page in diff_pages:
            page_path = os.path.join(stage_dir, f'page_{page}')
            try:
                with open(page_path, 'rb') as handle:
                    body = handle.read()
            except FileNotFoundError as exc:
                raise StoreError('incomplete') from exc
            if (len(body) != PAGE_SIZE
                    or hashlib.sha256(body).hexdigest() != target_digests[page]):
                raise StoreError('incomplete')
            bodies[page] = body

        # Every difference page is valid and durable: materialize the target
        # generation inside the standby's own content-addressed store.
        for body in bodies.values():
            _write_page(backup, body)
        meta['current'] = target_gen
        meta['generations'][str(target_gen)] = list(target_digests)
        pinned = meta.get('pinned')
        keep_generations = {str(target_gen)}
        if pinned is not None:
            keep_generations.add(str(pinned['generation']))
        for generation in list(meta['generations']):
            if generation not in keep_generations:
                del meta['generations'][generation]
        _save_meta(backup, meta)

        # The staged copies have been consumed into the store; release the
        # mirror-private staging area for this offer.
        shutil.rmtree(stage_dir, ignore_errors=True)
        _gc(backup, meta)
        _fsync_dir(backup)
    return target_gen
