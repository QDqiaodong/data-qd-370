"""Validate Intel HEX media and expose the sparse address image.

The module also provides a local, cross-process reopenable reference-image
store.  The store keeps whole 4 KiB aligned pages as content-addressed blobs
plus a small JSON metadata file, and coordinates processes with file locks.

On top of the store it provides a bounded incremental mirror subscription
(``mirror_begin``/``mirror_end``/``mirror_export``) and standby-side staging
and takeover (``mirror_stage``/``mirror_promote``) that hand a fixed target
generation to an independent backup store through a size-bounded spool.  A main
station can additionally opt into bounded bad-page repair
(``enable_repair``/``repair_pages``) backed by a caller-owned reserve directory.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import secrets
import shutil
import zlib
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

# Bounded bad-page repair constants.
REPAIR_STATE = 'state.json'       # binding + confirmed damage, inside reserve
REPAIR_COPIES = 'copies'          # compressed recovery copies, inside reserve
REPAIR_RESERVE_LIMIT = 320 * 1024  # logical bytes of every file in reserve
REPAIR_MAX_SUSPECTS = 8
REPAIR_MAX_RECOVERED = 2          # at most two real corruptions per repair
_REPAIR_MAGIC = b'HIREPAIR1\n'

_META = 'metadata.json'
_LOCK = 'lock'
_TXN_LOCK = 'txn.lock'
_PENDING = 'pending.json'
_PAGES = 'pages'
_REPAIR = 'repair.json'           # root-side binding to the reserve directory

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


def _write_page(root, content, verify=False):
    """Persist a page blob if absent; return its content hash.

    With ``verify`` set (an repair-enabled store), an existing blob is read
    back and replaced when its bytes no longer match the address, so incoming
    revision material can durably restore a previously damaged page body.
    """
    digest = hashlib.sha256(content).hexdigest()
    path = _page_path(root, digest)
    healthy = os.path.exists(path)
    if healthy and verify:
        try:
            with open(path, 'rb') as handle:
                existing = handle.read()
            healthy = (len(existing) == len(content)
                       and hashlib.sha256(existing).hexdigest() == digest)
        except OSError:
            healthy = False
    if not healthy:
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
        try:
            _repair_reconcile(root, meta)
        except (OSError, ValueError, json.JSONDecodeError, zlib.error):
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


# ---------------------------------------------------------------------------
# Bounded bad-page repair
#
# ``enable_repair`` permanently binds one store to one caller-owned ``reserve``
# directory.  The reserve holds a small JSON state file (binding, and the set of
# digests a repair has already confirmed corrupt across restarts) plus one
# compressed recovery copy per digest a live generation references.  Copies are
# captured at enable time, for incoming revision material, and for the surviving
# generations after every commit, so all recoveries are pure decompression.
# Repair material is guarded by an exclusive reserve lock that is never taken
# while a distinct store lock is held, and a store lock is never taken while the
# reserve lock is held, so reads, publishes and repairs never stall in a cycle.
#
# Corruption is always a *whole page body* called out by its SHA-256: blob
# bodies are addressed by digest, so every address sharing a digest shares
# exactly one physical body.  ``read`` verifies that body before returning it.
# ---------------------------------------------------------------------------

def _handoff_alive(root, pending):
    """Whether ``pending`` belongs to a publisher that is still running."""
    txn_fd = os.open(os.path.join(root, _TXN_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(txn_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(txn_fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(txn_fd)


def _repair_state_path(reserve):
    return os.path.join(os.fspath(reserve), REPAIR_STATE)


def _repair_copy_dir(reserve):
    return os.path.join(os.fspath(reserve), REPAIR_COPIES)


def _repair_copy_path(reserve, digest):
    return os.path.join(_repair_copy_dir(reserve), digest)


def _repair_read_state(reserve):
    try:
        with open(_repair_state_path(reserve), encoding='utf-8') as handle:
            state = json.load(handle)
    except (FileNotFoundError, OSError, ValueError):
        return None
    if not isinstance(state, dict) or state.get('magic') != 'HIREPAIR1':
        return None
    return state


def _repair_write_state(reserve, state):
    """Atomically replace the reserve state, fsyncing file and directory."""
    path = _repair_state_path(reserve)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as handle:
        json.dump(state, handle, separators=(',', ':'), sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    _fsync_dir(os.fspath(reserve))


def _repair_copy_digests(reserve):
    """Digests whose compressed recovery copy is present in the reserve."""
    try:
        names = os.listdir(_repair_copy_dir(reserve))
    except OSError:
        return set()
    return {name for name in names if len(name) == 64}


def _repair_copy_store(reserve, digest, body):
    """Persist a compressed recovery copy atomically; idempotent."""
    path = _repair_copy_path(reserve, digest)
    if os.path.exists(path):
        return
    os.makedirs(_repair_copy_dir(reserve), exist_ok=True)
    encoded = zlib.compress(body, 9)
    tmp = path + '.tmp'
    with open(tmp, 'wb') as handle:
        handle.write(encoded)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    _fsync_dir(_repair_copy_dir(reserve))


def _repair_copy_load(reserve, digest):
    """Return the decompressed recovery body if it still hashes correctly."""
    try:
        with open(_repair_copy_path(reserve, digest), 'rb') as handle:
            encoded = handle.read()
    except OSError:
        return None
    try:
        body = zlib.decompress(encoded)
    except zlib.error:
        return None
    return body if _body_ok(digest, body) else None


def _repair_copy_drop(reserve, digest):
    try:
        os.unlink(_repair_copy_path(reserve, digest))
    except OSError:
        return
    _fsync_dir(_repair_copy_dir(reserve))


def _repair_known_damaged(root, reserve, needed):
    """Return the digests in ``needed`` still known to be corrupted.

    A page is corrupted exactly when its body no longer hashes to its digest.
    That is also the durable cross-process record: writing an exact body back
    (a successful repair or incoming revision material carrying the digest)
    makes the page whole again.  Confirmation records for pages that have since
    become whole are dropped here, which needs the reserve lock, so the caller
    must hold it.
    """
    if reserve is None:
        return set()
    state = _repair_read_state(reserve)
    if state is None:
        return set()
    damaged = set()
    for digest in needed:
        if not _body_ok(digest, _page_body(root, digest)):
            damaged.add(digest)
    confirmed = state.get('confirmed', [])
    still_bad = sorted(digest for digest in confirmed
                       if not _body_ok(digest, _page_body(root, digest)))
    if still_bad != list(confirmed):
        state['confirmed'] = still_bad
        _repair_write_state(reserve, state)
    return damaged


def _page_body(root, digest):
    """Return the stored body for ``digest`` or None when absent/unreadable."""
    try:
        with open(_page_path(root, digest), 'rb') as handle:
            return handle.read()
    except OSError:
        return None


def _body_ok(digest, body):
    return body is not None and hashlib.sha256(body).hexdigest() == digest


def _page_usable(root, digest):
    """Whether a page body may be served as a normal result.

    Only a body whose bytes hash exactly to its address is served.  A page a
    repair confirmed corrupt stays corrupt until something durably restores the
    original bytes -- a successful ``repair_pages`` or incoming revision
    material carrying the same digest -- never a read-time substitution from
    the reserve.  This differs from a merely whole body only in prose: a page
    is corrupt here exactly while its bytes do not hash to its digest.
    """
    return _body_ok(digest, _page_body(root, digest))


def _live_generations(meta):
    """Generations still reachable by a reader: current plus any pinned one."""
    generations = {str(meta['current'])}
    pinned = meta.get('pinned')
    if pinned is not None:
        generations.add(str(pinned['generation']))
    return generations


def _referenced_digests(meta):
    digests = set()
    for generation in _live_generations(meta):
        digests.update(meta['generations'].get(generation, ()))
    return digests


def _repair_read_state_by_root(root):
    """Locate the reserve bound to ``root`` via the store's small binding file."""
    try:
        with open(os.path.join(root, _REPAIR), encoding='utf-8') as handle:
            binding = json.load(handle)
    except (FileNotFoundError, OSError, ValueError):
        return None
    reserve = binding.get('reserve') if isinstance(binding, dict) else None
    if not isinstance(reserve, str):
        return None
    state = _repair_read_state(reserve)
    if state is None:
        return None
    if os.path.abspath(state.get('root', '')) != os.path.abspath(root):
        return None
    return state


@contextlib.contextmanager
def _repair_reserve_lock(reserve):
    """Exclusive repair-section lock living inside the reserve directory."""
    reserve = os.fspath(reserve)
    fd = os.open(os.path.join(reserve, 'lock'), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _repair_reconcile(root, meta):
    """Make the reserve match the live generations after a metadata change.

    Called with the store lock held, right after a commit, release, abort,
    rollback or first reopen.  A recovery copy is guaranteed for every digest a
    surviving generation still references, so the generations left behind keep
    the same bad-page recovery capability.  A surviving live body already
    damaged at this point is restored from its copy: such a body was whole when
    the surviving generation was committed, so its copy must exist.  Copies and
    confirmed records for digests no surviving generation references are
    dropped, keeping the reserve within its bound.
    """
    state = _repair_read_state_by_root(root)
    if state is None:
        return
    reserve = state['reserve']
    live = _referenced_digests(meta)
    with _repair_reserve_lock(reserve):
        disk = _repair_read_state(reserve)
        if disk is None:
            return
        present = _repair_copy_digests(reserve)
        for digest in live:
            body = _page_body(root, digest)
            if _body_ok(digest, body):
                if digest not in present:
                    _repair_copy_store(reserve, digest, body)
                    present.add(digest)
            elif digest in present:
                recovered = _repair_copy_load(reserve, digest)
                if recovered is not None:
                    _write_page(root, recovered, verify=True)
        for digest in present - live:
            _repair_copy_drop(reserve, digest)
        confirmed = [digest for digest in disk.get('confirmed', []) if digest in live]
        if confirmed != list(disk.get('confirmed', [])):
            disk['confirmed'] = confirmed
            _repair_write_state(reserve, disk)


def enable_repair(root, reserve):
    """Enable bounded bad-page repair for a station's main store.

    ``reserve`` is an independent, caller-provided directory that must be
    empty of foreign content when first bound and keeps the recovery material
    usable across process restarts.  Enabling succeeds only on an installed
    store whose in-use pages are all healthy and that has no live handoff.  Repeating it
    for the same store and directory succeeds; binding a different directory
    to the store, or the same store to a different directory, raises
    ``StoreError('state')``.  A standby store is never repair-enabled.
    """
    root = _root(root)
    reserve = os.fspath(reserve)
    _ensure_initialized(root)
    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        current_binding = _repair_read_state_by_root(root)
        existing = _repair_read_state(reserve)
        # Repeat enable for the same binding is a no-op.
        if current_binding is not None:
            if os.path.abspath(current_binding['reserve']) != os.path.abspath(reserve):
                raise StoreError('state')
            return None
        if existing is not None:
            # The reserve already serves some store; it cannot be rebound.
            raise StoreError('state')
        pending = os.path.join(root, _PENDING)
        if os.path.exists(pending) and _handoff_alive(root, pending):
            raise StoreError('state')
        allowed = {REPAIR_COPIES, 'lock', REPAIR_STATE, REPAIR_STATE + '.tmp'}
        leftovers = set(os.listdir(reserve))
        if leftovers and not leftovers <= allowed:
            # A non-empty, foreign directory cannot become the reserve.
            raise StoreError('state')
        # Every in-use page body must be byte-perfect right now; capture each
        # into the reserve so later damage anywhere can be repaired exactly.
        for digest in sorted(_referenced_digests(meta)):
            body = _page_body(root, digest)
            if not _body_ok(digest, body):
                raise StoreError('corrupt')
            _repair_copy_store(reserve, digest, body)
        state = {
            'magic': 'HIREPAIR1',
            'root': os.path.abspath(root),
            'reserve': os.path.abspath(reserve),
            'confirmed': [],
        }
        _repair_write_state(reserve, state)
        tmp = os.path.join(root, _REPAIR + '.tmp')
        with open(tmp, 'w', encoding='utf-8') as handle:
            json.dump({'reserve': os.path.abspath(reserve)}, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, os.path.join(root, _REPAIR))
        _fsync_dir(root)
    return None


def _repair_validate_suspects(suspects):
    if isinstance(suspects, (str, bytes)):
        raise StoreError('range')
    try:
        items = list(suspects)
    except TypeError as exc:
        raise StoreError('range') from exc
    if not 1 <= len(items) <= REPAIR_MAX_SUSPECTS:
        raise StoreError('range')
    digests = []
    for item in items:
        if (not isinstance(item, str) or len(item) != 64
                or item != item.lower()
                or any(char not in '0123456789abcdef' for char in item)):
            raise StoreError('range')
        if item not in digests:
            digests.append(item)
    return digests


def repair_pages(root, suspects):
    """Verify and, when bounded, byte-exactly restore suspect page bodies.

    ``suspects`` lists this repair's whole set of 1..8 distinct lowercase
    SHA-256 digests still referenced by the current or pinned generation.  A
    malformed list raises ``StoreError('range')``; a digest nothing references
    raises ``StoreError('stale')``.  Digests listed but intact are fine;
    unlisted bodies are trusted to be intact.  At most two real corruptions are
    recoverable and are restored byte exactly, returning a lexicographically
    sorted tuple of repaired digests.  Three or more corruptions raise
    ``StoreError('unrecoverable')`` without rewriting any bad body, yet the
    confirmed damage is persisted in the reserve and survives restarts until
    repaired or no longer referenced.  A repair never changes a generation or
    the quality-control credential.
    """
    root = _root(root)
    _ensure_initialized(root)
    digests = _repair_validate_suspects(suspects)

    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        live = _referenced_digests(meta)
    if any(digest not in live for digest in digests):
        raise StoreError('stale')

    state = _repair_read_state_by_root(root)
    if state is None:
        raise StoreError('state')
    reserve = state['reserve']

    # Never hold the store lock while taking the reserve lock: a publisher
    # waiting at the gate must stay able to reopen the store.
    with _repair_reserve_lock(reserve):
        state = _repair_read_state(reserve)
        if state is None:
            raise StoreError('state')
        confirmed = set(state.get('confirmed', []))
        # A listed digest is damaged exactly when the body on disk does not hash
        # to it.  Listing an already-sound digest (even one previously
        # confirmed) is a no-op that answers with the empty tuple.
        damaged = []
        for digest in digests:
            if _body_ok(digest, _page_body(root, digest)):
                confirmed.discard(digest)
                continue
            damaged.append(digest)

        if len(damaged) > REPAIR_MAX_RECOVERED:
            confirmed.update(damaged)
            state['confirmed'] = sorted(confirmed)
            _repair_write_state(reserve, state)
            raise StoreError('unrecoverable')

        for digest in damaged:
            body = _repair_copy_load(reserve, digest)
            if body is None:
                # No usable copy: the damage cannot be undone byte exactly.
                confirmed.add(digest)
                state['confirmed'] = sorted(confirmed)
                _repair_write_state(reserve, state)
                raise StoreError('unrecoverable')
            _write_page(root, body, verify=True)
            confirmed.discard(digest)
        state['confirmed'] = sorted(confirmed)
        _repair_write_state(reserve, state)

    return tuple(sorted(damaged))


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
        _repair_reconcile(root, meta)


def read(root, token, start, size):
    """Read at most one page of bytes from the current or a pinned generation.

    In a repair-enabled store the addressed page body is verified against its
    SHA-256 before any byte is handed back; a missing, truncated or altered
    body raises ``StoreError('corrupt')`` while other intact pages of the same
    generation remain readable.  Stores that never enabled repair keep the
    original byte-for-byte behavior.
    """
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
        digest = hashes[first]
        state = _repair_read_state_by_root(root)
        if state is not None:
            if not _page_usable(root, digest):
                raise StoreError('corrupt')
            offset = start - first * PAGE_SIZE
            return generation, _page_body(root, digest)[offset:offset + size]
        with open(_page_path(root, digest), 'rb') as handle:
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
        repair_state = _repair_read_state_by_root(root)
        candidate = list(meta['generations'][str(meta['current'])])
        for index, content in pages.items():
            digest = _write_page(
                root, content, verify=repair_state is not None)
            candidate[index] = digest
            if repair_state is not None:
                # Incoming correct material hands the candidate a recovery copy
                # and, if it matches a currently damaged page, restores it.
                _repair_copy_store(repair_state['reserve'], digest, content)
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
                _repair_reconcile(root, rollback_meta)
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

        if _repair_read_state_by_root(root) is not None:
            # The candidate and every reference still pinned must be free of
            # known corruption before this generation may become current.  A
            # digest whose reference both sides drop no longer blocks, even if
            # the dying old generation cannot be recovered whole.
            needed = set(candidate)
            pinned_generation = meta.get('pinned')
            if pinned_generation is not None:
                needed |= set(meta['generations'][str(pinned_generation['generation'])])
            with _repair_reserve_lock(repair_state['reserve']):
                damaged = _repair_known_damaged(
                    root, repair_state['reserve'], needed)
            if damaged:
                raise StoreError('corrupt')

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
        _repair_reconcile(root, meta)
        if repair_state is not None:
            # The surviving set (new current plus any still-pinned reference)
            # must keep a recovery copy for every referenced digest, made while
            # still holding the store lock so no repairer needs the store.  The
            # commit has already happened, so this is best-effort like the
            # mirror hook and cannot change publish's result.
            live = _referenced_digests(meta)
            try:
                with _repair_reserve_lock(repair_state['reserve']):
                    present = _repair_copy_digests(repair_state['reserve'])
                    for digest in live - present:
                        body = _page_body(root, digest)
                        if _body_ok(digest, body):
                            _repair_copy_store(repair_state['reserve'], digest, body)
            except (OSError, ValueError):
                pass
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
            _repair_reconcile(root, meta)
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
