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

Finally it supports cross-generation trial receipts for a fixed checklist
(``qual_setup``/``qual_record``/``qual_allocate``): one root binds one
independent dossier and one table of 1..128 byte intervals; receipts sampled
from up to two generations back are classified stale/pass/mismatch against the
change history and current bytes, and allocation matches every check to a
distinct witnessing station.

It also supports offline workstation edits for offline synthetic base images
(``edit_open``/``edit_commit``/``edit_close``): two stations draft and sample
disjoint regions of one generation, and a commit merges its adjusted bytes onto
the generation current when the edit takes effect while refusing any adjustment
that depends on calibration bytes changed since sampling.

It also provides a reopenable, out-of-order readback capture log
(``capture_open``/``capture_write``/``capture_resolve``/``capture_poll``/
``capture_ack``): a dedicated journal freezes the SHA-256 identities of the pages
arranged at opening, stages one private sample behind a readiness callback,
publishes a contiguous prefix for reviewers, and reclaims acknowledged
page bodies while retaining replay/conflict identities.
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

# Offline workstation edit constants.
EDIT_DIR = 'edit'                 # per-work-directory ledger, inside the work dir
EDIT_LEDGER = 'ledger.json'
EDIT_MAX_CREDENTIALS = 2          # live (unclosed) drafts per root
EDIT_MAX_REGIONS = 16
EDIT_MAX_REGION_BYTES = 4096
EDIT_MAX_TOUCHED_PAGES = 8
EDIT_WORK_LIMIT = 192 * 1024      # total logical bytes across both work dirs
EDIT_MAGIC = 'HIEDIT1'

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
        qual_old_hashes = list(meta['generations'][str(meta['current'])])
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
        # Qualification change history is accounted while the new generation is
        # already readable and before the handoff record is removed, so a
        # publisher killed on the way out still leaves the interval-change
        # record.  The qual entry points reconcile any remaining gap lazily.
        _qual_note_publish(root, qual_old_hashes, new_generation, candidate)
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


# ---------------------------------------------------------------------------
# Cross-generation qualification receipts
#
# A trial station applies for release with receipts recorded against earlier
# generations of the installed reference image.  ``qual_setup`` binds one
# installed generation-1 main store to one caller-owned, initially empty
# dossier and one fixed checklist of 1..128 ``(probe, start, size)`` intervals
# (check numbers are distinct integers in 1..128; intervals are 1..32 bytes
# inside the 1 MiB window and may cross pages or overlap).  The binding is
# one-shot: a second setup, or setup once the store has advanced past
# generation 1, raises ``StoreError('state')``.
#
# Each ``qual_record`` batch is validated whole before anything is persisted;
# every report gets one of ``stale``/``pass``/``mismatch`` in input order.  A
# receipt is stale when its sampling generation is in the future or more than
# two generations behind the current one, or when any *successful* publish
# after the sampling generation changed bytes inside its interval -- even if a
# later revision changed those bytes back.  Passing receipts are durably kept
# as ``(probe, station)`` credentials with their sampling generation and bytes;
# identical repeated receipts add no credential.  ``qual_allocate`` returns the
# current generation and a sorted ``(probe, station)`` assignment covering
# every check with a still-valid receipt and no station witnessing two checks,
# or ``None`` when no such matching exists.
#
# The durable interval-change history lives in the dossier as a list of
# ``{g, p}`` events (the successful publish of generation ``g`` changed the
# intervals of probes ``p``).  The publish commit hook accounts the exact
# old->new interval transition while holding the store lock; every qual entry
# point also reconciles a generation it observes that the hook did not account
# for (for example because the publisher was killed between the metadata become
# readable and the hook), comparing the current intervals with the dossier's
# last baseline.  All qual lock ordering is root lock -> dossier lock, the same
# order the publish hook uses, so the gate wait and killed-commit paths stay
# deadlock-free.  Interval bytes are read with exact ``pread`` segments so a
# 128-check/64-page workstation stays inside its read budget.
# ---------------------------------------------------------------------------

QUAL_BINDING = 'qual.json'          # root-side pointer to the dossier
QUAL_STATE = 'qual-state.json'       # dossier-side fixed table + credentials
QUAL_LOCK = 'qual.lock'             # dossier cross-process lock
QUAL_MAGIC = 'HIQUAL1'
QUAL_MAX_PROBES = 128
QUAL_MAX_REPORTS = 128
QUAL_MAX_STATION = 128
QUAL_MAX_INTERVAL = 32
QUAL_LOOKBACK = 2                   # receipts may sample C-2..C


def _qual_binding_path(root):
    return os.path.join(root, QUAL_BINDING)


def _qual_state_path(dossier):
    return os.path.join(os.fspath(dossier), QUAL_STATE)


def _qual_load_binding(root):
    """Return the root's qual binding dict, or None when not enabled."""
    try:
        with open(_qual_binding_path(root), encoding='utf-8') as handle:
            binding = json.load(handle)
    except (FileNotFoundError, OSError, ValueError):
        return None
    if not isinstance(binding, dict) or not isinstance(binding.get('dossier'), str):
        return None
    return binding


def _qual_load_state(dossier):
    try:
        with open(_qual_state_path(dossier), 'rb') as handle:
            state = json.loads(handle.read().decode('utf-8'))
    except (FileNotFoundError, OSError, ValueError):
        return None
    if not isinstance(state, dict) or state.get('magic') != QUAL_MAGIC:
        return None
    return state


def _qual_write_state(dossier, state):
    """Atomically replace the dossier state, fsyncing file and directory."""
    directory = os.fspath(dossier)
    os.makedirs(directory, exist_ok=True)
    path = _qual_state_path(dossier)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as handle:
        json.dump(state, handle, separators=(',', ':'), sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    _fsync_dir(directory)


@contextlib.contextmanager
def _qual_dossier_lock(dossier):
    """Exclusive cross-process lock living inside the dossier directory."""
    dossier = os.fspath(dossier)
    os.makedirs(dossier, exist_ok=True)
    fd = os.open(os.path.join(dossier, QUAL_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        # A writer killed mid-replace may have left the fixed temp file; the
        # lock guarantees no live writer remains.  The logical-size budget
        # counts temps, so drop the stale one before proceeding.
        try:
            stale = _qual_state_path(dossier) + '.tmp'
            if os.path.exists(stale):
                os.unlink(stale)
        except OSError:
            pass
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _qual_validate_probes(probes):
    """Validate the fixed checklist; return ``(ordered_items, table)``.

    ``ordered_items`` is the setup input order as ``(probe, start, size)``;
    ``table`` maps each distinct probe number to ``(start, size)``.
    """
    if isinstance(probes, (str, bytes)):
        raise StoreError('range')
    try:
        items = list(probes)
    except TypeError as exc:
        raise StoreError('range') from exc
    if not 1 <= len(items) <= QUAL_MAX_PROBES:
        raise StoreError('range')
    ordered = []
    table = {}
    for item in items:
        if not isinstance(item, (tuple, list)) or len(item) != 3:
            raise StoreError('range')
        probe, start, size = item
        if isinstance(probe, bool) or not isinstance(probe, int):
            raise StoreError('range')
        if not 1 <= probe <= QUAL_MAX_PROBES or probe in table:
            raise StoreError('range')
        if isinstance(start, bool) or not isinstance(start, int) or start < 0:
            raise StoreError('range')
        if isinstance(size, bool) or not isinstance(size, int):
            raise StoreError('range')
        if not 1 <= size <= QUAL_MAX_INTERVAL:
            raise StoreError('range')
        if start + size > IMAGE_END:
            raise StoreError('range')
        ordered.append((probe, start, size))
        table[probe] = (start, size)
    return ordered, table


def _qual_validate_reports(table, generation, reports):
    """Validate one report batch against the fixed table.

    Returns normalized ``(probe, station, bytes)`` tuples in input order.
    Every structural problem raises ``StoreError('range')`` before any state
    is touched, so a rejected batch leaves no partial credentials.
    """
    if isinstance(generation, bool) or not isinstance(generation, int) or generation <= 0:
        raise StoreError('range')
    if isinstance(reports, (str, bytes)):
        raise StoreError('range')
    try:
        items = list(reports)
    except TypeError as exc:
        raise StoreError('range') from exc
    if not 1 <= len(items) <= QUAL_MAX_REPORTS:
        raise StoreError('range')
    normalized = []
    for item in items:
        if not isinstance(item, (tuple, list)) or len(item) != 3:
            raise StoreError('range')
        probe, station, data = item
        if isinstance(probe, bool) or not isinstance(probe, int) or probe not in table:
            raise StoreError('range')
        if isinstance(station, bool) or not isinstance(station, int):
            raise StoreError('range')
        if not 1 <= station <= QUAL_MAX_STATION:
            raise StoreError('range')
        if isinstance(data, (bytes, bytearray, memoryview)):
            data = bytes(data)
        else:
            raise StoreError('range')
        if len(data) != table[probe][1]:
            raise StoreError('range')
        normalized.append((probe, station, data))
    return normalized


def _qual_read_segment(root, digest, offset, length):
    """Read exactly ``length`` bytes from one content-addressed page body."""
    path = _page_path(root, digest)
    fd = os.open(path, os.O_RDONLY)
    try:
        chunks = []
        remaining = length
        pos = offset
        while remaining > 0:
            chunk = os.pread(fd, remaining, pos)
            if not chunk:
                raise OSError('short read of qualification page body')
            chunks.append(chunk)
            pos += len(chunk)
            remaining -= len(chunk)
        return b''.join(chunks)
    finally:
        os.close(fd)


def _qual_interval_bytes(root, hashes, start, size):
    """Read a checklist interval, crossing at most one 4 KiB page boundary.

    Intervals are at most 32 bytes, so a segment read never pulls a whole
    page; this keeps the process read-character budget bounded.
    """
    result = bytearray()
    pos = start
    remaining = size
    while remaining > 0:
        page = pos // PAGE_SIZE
        offset = pos - page * PAGE_SIZE
        take = min(remaining, PAGE_SIZE - offset)
        result += _qual_read_segment(root, hashes[page], offset, take)
        pos += take
        remaining -= take
    return bytes(result)


def _qual_receipt_stale(sampling_generation, probe, current, events):
    """The durable staleness predicate shared by record and allocation."""
    if sampling_generation > current or sampling_generation < current - QUAL_LOOKBACK:
        return True
    for event in events:
        if not isinstance(event, dict):
            continue
        try:
            changed_generation = int(event.get('g', 0))
        except (TypeError, ValueError):
            continue
        # The publish that created ``changed_generation`` happened after the
        # receipt was sampled and touched this interval's bytes.
        if changed_generation > sampling_generation and probe in event.get('p', ()):
            return True
    return False


def _qual_reconcile(state, probes, current_generation, intervals):
    """Fold an unaccounted current generation into the change history.

    The publish hook normally records the exact transition.  If the current
    generation advanced without the hook completing (publisher killed right
    after the metadata became readable), diff the current intervals against
    the dossier baseline of the last accounted generation and attribute the
    difference to the observed current generation.  Returns whether state
    changed.  Caller holds the root lock and the dossier lock.
    """
    events = state.setdefault('events', [])
    if not isinstance(events, list):
        events = []
        state['events'] = events
    try:
        accounted = int(state.get('accounted', 1))
    except (TypeError, ValueError):
        accounted = 1
    dirty = False
    if current_generation > accounted:
        baseline = state.get('baseline')
        if not isinstance(baseline, dict):
            baseline = {}
        changed = []
        for probe, _start, _size in probes:
            old_hex = baseline.get(str(probe))
            try:
                old_bytes = bytes.fromhex(old_hex) if isinstance(old_hex, str) else None
            except ValueError:
                old_bytes = None
            if old_bytes != intervals[probe]:
                changed.append(probe)
        events.append({'g': current_generation, 'p': sorted(changed)})
        state['accounted'] = current_generation
        dirty = True
    baseline_now = {str(probe): intervals[probe].hex() for probe, _s, _z in probes}
    if state.get('baseline') != baseline_now:
        state['baseline'] = baseline_now
        dirty = True
    return dirty


def _qual_matching(probe_ids, edges):
    """Return ``((probe, station), ...)`` sorted by probe, or None.

    A station may witness at most one check; this is a bipartite matching of
    every required probe to one of its currently valid stations.  Kuhn
    augmenting paths with ascending station order are deterministic and any
    complete matching is accepted by the contract.
    """
    ordered = sorted(probe_ids)
    station_owner = {}

    def augment(probe, seen):
        for station in edges.get(probe, ()):
            if station in seen:
                continue
            seen.add(station)
            owner = station_owner.get(station)
            if owner is None or augment(owner, seen):
                station_owner[station] = probe
                return True
        return False

    for probe in ordered:
        if not augment(probe, set()):
            return None
    station_of_probe = {probe: station for station, probe in station_owner.items()}
    return tuple((probe, station_of_probe[probe]) for probe in ordered)


def _qual_prune_creds(creds, current, events):
    """Drop persisted receipts that can no longer testify at ``current``.

    Staleness for a fixed sampled generation is monotonic (the generation
    window only shrinks and change events only accumulate), so pruning never
    removes a receipt allocation could still select.  Returns the number of
    removed records.  ``creds`` maps ``str(probe)`` to a list of compact
    ``[station, generation, bytes_hex]`` receipts.
    """
    removed = 0
    if not isinstance(creds, dict):
        return removed
    for probe_key, records in list(creds.items()):
        try:
            probe = int(probe_key)
        except (TypeError, ValueError):
            del creds[probe_key]
            removed += 1
            continue
        if not isinstance(records, list):
            del creds[probe_key]
            removed += 1
            continue
        kept = []
        for record in records:
            if not isinstance(record, (list, tuple)) or len(record) != 3:
                removed += 1
                continue
            try:
                station = int(record[0])
                sampled = int(record[1])
                receipt_hex = record[2]
                bytes.fromhex(receipt_hex)
            except (TypeError, ValueError):
                removed += 1
                continue
            if not 1 <= station <= QUAL_MAX_STATION:
                removed += 1
                continue
            if _qual_receipt_stale(sampled, probe, current, events):
                removed += 1
                continue
            kept.append(list(record))
        if kept:
            creds[probe_key] = kept
        else:
            del creds[probe_key]
    return removed


def qual_setup(root, dossier, probes):
    """Bind one installed generation-1 main store to a dossier and checklist.

    ``dossier`` must be an independent empty directory (created if missing).
    The checklist has 1..128 ``(probe, start, size)`` entries with distinct
    probe numbers in 1..128, 1..32-byte intervals fully inside
    ``0..0xfffff``; intervals may cross pages and overlap.  Returns ``None``.
    A repeated setup, a second binding of the same root, or setup on a store
    whose current generation is not 1 raises ``StoreError('state')``;
    malformed checklists raise ``StoreError('range')``.
    """
    root = _root(root)
    dossier = os.fspath(dossier)
    ordered, _table = _qual_validate_probes(probes)
    _ensure_initialized(root)
    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        if meta.get('current') != 1:
            raise StoreError('state')
        if _qual_load_binding(root) is not None:
            raise StoreError('state')
        os.makedirs(dossier, exist_ok=True)
        try:
            leftovers = os.listdir(dossier)
        except OSError as exc:
            raise StoreError('state') from exc
        if leftovers:
            raise StoreError('state')

        hashes = meta['generations']['1']
        baseline = {
            str(probe): _qual_interval_bytes(root, hashes, start, size).hex()
            for probe, start, size in ordered
        }
        state = {
            'magic': QUAL_MAGIC,
            'root': os.path.abspath(root),
            'probes': [[probe, start, size] for probe, start, size in ordered],
            'accounted': 1,
            'baseline': baseline,
            'events': [],
            'creds': {},
        }
        with _qual_dossier_lock(dossier):
            # The dossier state is durable first; the root binding is the
            # commit marker that makes the qualification section visible.
            _qual_write_state(dossier, state)
            binding_tmp = _qual_binding_path(root) + '.tmp'
            with open(binding_tmp, 'w', encoding='utf-8') as handle:
                json.dump({'dossier': os.path.abspath(dossier)}, handle,
                          separators=(',', ':'))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(binding_tmp, _qual_binding_path(root))
            _fsync_dir(root)
    return None


def qual_record(root, generation, reports):
    """Classify and durably admit one batch of 1..128 trial receipts.

    Returns the status tuple (``stale``/``pass``/``mismatch``) aligned with
    ``reports``.  Invalid generation, checklist references, station numbers or
    byte lengths raise ``StoreError('range')`` with no partial persistence;
    calling on a root that never enabled qualification raises
    ``StoreError('state')``.  Only exact current-byte matches that are not
    stale become durable ``(probe, station)`` credentials.
    """
    root = _root(root)
    _ensure_initialized(root)
    binding = _qual_load_binding(root)
    if binding is None:
        raise StoreError('state')
    dossier = binding['dossier']

    # Validate the whole batch against the fixed table before taking any lock
    # or mutating state; a malformed batch leaves no partial records.
    early_state = _qual_load_state(dossier)
    if (early_state is None or early_state.get('magic') != QUAL_MAGIC
            or os.path.abspath(early_state.get('root', '')) != os.path.abspath(root)
            or not isinstance(early_state.get('probes'), list)):
        raise StoreError('state')
    probe_items = [(int(item[0]), int(item[1]), int(item[2]))
                   for item in early_state['probes']]
    table = {probe: (start, size) for probe, start, size in probe_items}
    normalized = _qual_validate_reports(table, generation, reports)

    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        current = int(meta['current'])
        hashes = meta['generations'][str(current)]
        intervals = {
            probe: _qual_interval_bytes(root, hashes, start, size)
            for probe, start, size in probe_items
        }
        with _qual_dossier_lock(dossier):
            state = _qual_load_state(dossier)
            if (state is None or state.get('magic') != QUAL_MAGIC
                    or os.path.abspath(state.get('root', '')) != os.path.abspath(root)):
                raise StoreError('state')
            dirty = _qual_reconcile(state, probe_items, current, intervals)
            events = state.get('events', [])
            creds = state.setdefault('creds', {})
            if not isinstance(creds, dict):
                creds = {}
                state['creds'] = creds

            statuses = []
            for probe, station, data in normalized:
                if _qual_receipt_stale(generation, probe, current, events):
                    statuses.append('stale')
                    continue
                if data != intervals[probe]:
                    statuses.append('mismatch')
                    continue
                statuses.append('pass')
                records = creds.setdefault(str(probe), [])
                if not isinstance(records, list):
                    records = []
                    creds[str(probe)] = records
                entry = [station, generation, data.hex()]
                # Repeated identical valid receipts add no credential.
                if entry not in records:
                    records.append(entry)
                    dirty = True
            if _qual_prune_creds(creds, current, events):
                dirty = True
            if dirty:
                _qual_write_state(dossier, state)
    return tuple(statuses)


def qual_allocate(root):
    """Return ``(current_generation, assignment)`` for release judgment.

    ``assignment`` is a tuple of ``(probe, station)`` pairs sorted by probe
    number when every checklist check has a still-valid receipt and no
    station witnesses more than one check; otherwise ``assignment`` is None.
    The decision uses one current generation and the atomically committed
    credential set.  It never touches the quality-control pin or credential.
    """
    root = _root(root)
    _ensure_initialized(root)
    binding = _qual_load_binding(root)
    if binding is None:
        raise StoreError('state')
    dossier = binding['dossier']

    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        current = int(meta['current'])
        hashes = meta['generations'][str(current)]
        with _qual_dossier_lock(dossier):
            state = _qual_load_state(dossier)
            if (state is None or state.get('magic') != QUAL_MAGIC
                    or os.path.abspath(state.get('root', '')) != os.path.abspath(root)
                    or not isinstance(state.get('probes'), list)):
                raise StoreError('state')
            probe_items = [(int(item[0]), int(item[1]), int(item[2]))
                           for item in state['probes']]
            intervals = {
                probe: _qual_interval_bytes(root, hashes, start, size)
                for probe, start, size in probe_items
            }
            dirty = _qual_reconcile(state, probe_items, current, intervals)
            events = state.get('events', [])
            creds = state.get('creds', {})
            if not isinstance(creds, dict):
                creds = {}

            edges = {}
            for probe, _start, _size in probe_items:
                stations = []
                records = creds.get(str(probe), [])
                if isinstance(records, list):
                    for record in records:
                        if not isinstance(record, (list, tuple)) or len(record) != 3:
                            continue
                        try:
                            station = int(record[0])
                            sampling_generation = int(record[1])
                            receipt_bytes = bytes.fromhex(record[2])
                        except (TypeError, ValueError):
                            continue
                        if not 1 <= station <= QUAL_MAX_STATION:
                            continue
                        if _qual_receipt_stale(
                                sampling_generation, probe, current, events):
                            continue
                        if receipt_bytes != intervals[probe]:
                            continue
                        stations.append(station)
                edges[probe] = sorted(set(stations))

            assignment = _qual_matching([probe for probe, _s, _z in probe_items], edges)
            if _qual_prune_creds(creds, current, events):
                dirty = True
            if dirty:
                _qual_write_state(dossier, state)
    return current, assignment


def _qual_note_publish(root, old_hashes, new_generation, new_hashes):
    """Record the exact probe-interval change of a committed publish.

    Best-effort hook invoked inside ``publish`` immediately after the new
    metadata becomes readable.  Any failure is swallowed so qualification
    bookkeeping can never change the publish contract; ``qual_record`` and
    ``qual_allocate`` reconcile a missing/partial accounting themselves.
    """
    try:
        binding = _qual_load_binding(root)
        if binding is None:
            return
        dossier = binding['dossier']
        with _qual_dossier_lock(dossier):
            state = _qual_load_state(dossier)
            if state is None or state.get('magic') != QUAL_MAGIC:
                return
            if os.path.abspath(state.get('root', '')) != os.path.abspath(root):
                return
            probes = [(int(item[0]), int(item[1]), int(item[2]))
                      for item in state['probes']]
            events = state.setdefault('events', [])
            if any(isinstance(event, dict)
                   and int(event.get('g', -1)) == new_generation for event in events):
                return
            changed = []
            baseline = {}
            for probe, start, size in probes:
                old_bytes = _qual_interval_bytes(root, old_hashes, start, size)
                new_bytes = _qual_interval_bytes(root, new_hashes, start, size)
                baseline[str(probe)] = new_bytes.hex()
                if old_bytes != new_bytes:
                    changed.append(probe)
            events.append({'g': new_generation, 'p': sorted(changed)})
            state['accounted'] = new_generation
            state['baseline'] = baseline
            _qual_write_state(dossier, state)
    except Exception:
        # Never let qualification tracking perturb the main publish result.
        pass




# ---------------------------------------------------------------------------
# Offline workstation edits
#
# Two stations adjust different fields of one offline base image from readings
# of the same generation.  After the first revision commits, a plain
# ``publish`` from the second station sees ``stale`` even though its bytes are
# disjoint.  ``edit_open`` claims and samples a draft, ``edit_commit`` merges
# the draft's adjusted bytes onto whatever generation is current when the edit
# takes effect (so a concurrent same-page edit survives), and ``edit_close``
# releases the draft.  A draft whose read-only dependency moved, or whose own
# adjusted byte moved away from both its sample and the submitted value since
# sampling, is refused with ``conflict`` so no adjustment derived from changed
# calibration readings is ever applied.
#
# The samples live in the station's own work directory; the root keeps only a
# small credential record and replay receipt in ``metadata.json``.  That keeps
# the credential usable after a station restart independently of the
# quality-control pin, and lets a retried commit after an aborted reply return
# the original result code even after later publishes.
# ---------------------------------------------------------------------------

def _edit_ledger_path(work):
    return os.path.join(os.fspath(work), EDIT_DIR, EDIT_LEDGER)


def _edit_read_ledger(work):
    """Return a work directory's draft ledger, or None when unreadable."""
    try:
        with open(_edit_ledger_path(work), encoding='utf-8') as handle:
            ledger = json.load(handle)
    except (FileNotFoundError, OSError, ValueError):
        return None
    if not isinstance(ledger, dict) or ledger.get('magic') != EDIT_MAGIC:
        return None
    if not isinstance(ledger.get('root'), str):
        return None
    return ledger


def _edit_write_ledger(work, ledger):
    """Atomically replace a work directory's ledger file and fsync its dir."""
    path = _edit_ledger_path(work)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as handle:
        json.dump(ledger, handle, separators=(',', ':'))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    _fsync_dir(os.path.dirname(path))


@contextlib.contextmanager
def _edit_work_lock(work):
    """Exclusive lock serialising every request on one work directory."""
    directory = os.fspath(work)
    lock_dir = os.path.join(directory, EDIT_DIR)
    os.makedirs(lock_dir, exist_ok=True)
    fd = os.open(os.path.join(lock_dir, 'lock'), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        stale = _edit_ledger_path(work) + '.tmp'
        if os.path.exists(stale):
            os.unlink(stale)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _edit_usable_work(work):
    """Validate the caller-owned per-draft work directory path."""
    if isinstance(work, (bytes, bytearray, memoryview)):
        raise StoreError('state')
    try:
        path = os.fspath(work)
    except TypeError as exc:
        raise StoreError('state') from exc
    if not path:
        raise StoreError('state')
    if os.path.exists(path):
        if not os.path.isdir(path):
            raise StoreError('state')
        if not os.access(path, os.W_OK | os.X_OK):
            raise StoreError('state')
        return path
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as exc:
        raise StoreError('state') from exc
    if not os.access(path, os.W_OK | os.X_OK):
        raise StoreError('state')
    return path


def _edit_validate_regions(regions):
    """Validate the draft regions; return ``(normalized, touched_pages)``."""
    if isinstance(regions, (str, bytes)):
        raise StoreError('range')
    try:
        items = list(regions)
    except TypeError as exc:
        raise StoreError('range') from exc
    if not 1 <= len(items) <= EDIT_MAX_REGIONS:
        raise StoreError('range')
    normalized = []
    covered = set()
    touched = set()
    writable_seen = False
    for item in items:
        if not isinstance(item, (tuple, list)) or len(item) != 3:
            raise StoreError('range')
        start, size, writable = item
        if isinstance(start, bool) or not isinstance(start, int):
            raise StoreError('range')
        if isinstance(size, bool) or not isinstance(size, int):
            raise StoreError('range')
        if not isinstance(writable, bool):
            raise StoreError('range')
        if not 1 <= size <= EDIT_MAX_REGION_BYTES:
            raise StoreError('range')
        if start < IMAGE_START or start + size > IMAGE_END:
            raise StoreError('range')
        span = range(start, start + size)
        if covered.intersection(span):
            raise StoreError('range')
        covered.update(span)
        first = start // PAGE_SIZE
        last = (start + size - 1) // PAGE_SIZE
        touched.update(range(first, last + 1))
        writable_seen = writable_seen or writable
        normalized.append((start, size, writable))
    if len(touched) > EDIT_MAX_TOUCHED_PAGES or not writable_seen:
        raise StoreError('range')
    return tuple(normalized), frozenset(touched)


def _edit_sample(root, hashes, start, size):
    """Read the exact bytes of one interval from a generation."""
    return _qual_interval_bytes(root, hashes, start, size)


def _edit_credentials(meta):
    creds = meta.get('edit_credentials')
    if not isinstance(creds, dict):
        creds = {}
        meta['edit_credentials'] = creds
    return creds


def _edit_receipts(meta):
    receipts = meta.get('edit_receipts')
    if not isinstance(receipts, dict):
        receipts = {}
        meta['edit_receipts'] = receipts
    return receipts


def _edit_prune(meta, root):
    """Forget credentials whose work ledger is gone, foreign or closed.

    A credential is live exactly while its work directory still holds a ledger
    naming the same token and root; a deleted work directory frees its capacity
    slot on the next entry point, and its replay receipt goes with it.  Returns
    whether ``meta`` changed.
    """
    creds = meta.get('edit_credentials')
    if not isinstance(creds, dict):
        return False
    receipts = meta.get('edit_receipts')
    dirty = False
    root_abs = os.path.abspath(root)
    for token in list(creds):
        entry = creds[token]
        work = entry.get('work') if isinstance(entry, dict) else None
        ledger = _edit_read_ledger(work) if isinstance(work, str) else None
        alive = (ledger is not None
                 and str(ledger.get('token')) == str(token)
                 and ledger.get('root') == root_abs
                 and ledger.get('closed') is not True)
        if not alive:
            del creds[token]
            if isinstance(receipts, dict):
                receipts.pop(str(token), None)
            dirty = True
    if dirty:
        if not creds:
            meta.pop('edit_credentials', None)
        if isinstance(receipts, dict) and not receipts:
            meta.pop('edit_receipts', None)
    return dirty


def _edit_credential(meta, token):
    creds = meta.get('edit_credentials')
    if not isinstance(creds, dict):
        return None
    entry = creds.get(str(token))
    if isinstance(entry, dict) and isinstance(entry.get('work'), str):
        return entry
    return None


def edit_open(root, work, expected, regions):
    """Open a draft against the current generation and sample its regions.

    ``work`` is a per-draft empty directory owned by the calling station; a
    missing or unusable one raises ``state``.  ``expected`` must equal the
    root's current generation, else ``stale``.  ``regions`` are 1..16
    non-overlapping ``(start, size, writable)`` items, 1..4096 bytes each, fully
    inside the image, touching at most eight pages and with at least one
    writable item; anything else raises ``range``.  A third live, unclosed
    credential raises ``capacity``.  Returns ``(token, samples)`` with the
    sampled byte tuple of each region in input order.  The credential and its
    samples survive a station restart and are independent of the
    quality-control pin.
    """
    root = _root(root)
    work = _edit_usable_work(work)
    normalized, _touched = _edit_validate_regions(regions)
    _ensure_initialized(root)
    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        if _edit_prune(meta, root):
            _save_meta(root, meta)
        # A commit killed between persisting page bodies and replacing the
        # metadata leaves orphaned blobs; sweep them on this reopen.
        _gc(root, meta)
        if expected != meta['current']:
            raise StoreError('stale')
        creds = _edit_credentials(meta)
        if len(creds) >= EDIT_MAX_CREDENTIALS:
            raise StoreError('capacity')

        try:
            names = os.listdir(work)
        except OSError as exc:
            raise StoreError('state') from exc
        foreign = [name for name in names if name != EDIT_DIR]
        if foreign:
            raise StoreError('state')
        if EDIT_DIR in names:
            # A ledger still owned by a live credential must not be trampled;
            # the directory is otherwise a scratch pad whose stale ledger from
            # a closed or replaced draft is discarded for the new one.
            existing = _edit_read_ledger(work)
            if (existing is not None
                    and str(existing.get('token')) in creds):
                raise StoreError('state')
            try:
                shutil.rmtree(os.path.join(work, EDIT_DIR), ignore_errors=True)
            except OSError as exc:
                raise StoreError('state') from exc

        hashes = meta['generations'][str(meta['current'])]
        samples = tuple(_edit_sample(root, hashes, start, size)
                        for start, size, _writable in normalized)
        token = secrets.token_hex(16)
        ledger = {
            'magic': EDIT_MAGIC,
            'root': os.path.abspath(root),
            'token': token,
            'generation': meta['current'],
            'regions': [[start, size, writable]
                        for start, size, writable in normalized],
            'samples': [sample.hex() for sample in samples],
        }
        with _edit_work_lock(work):
            _edit_write_ledger(work, ledger)
        creds[token] = {'work': os.path.abspath(work),
                        'root': os.path.abspath(root),
                        'generation': meta['current']}
        _save_meta(root, meta)
    return token, samples


def _edit_validate_updates(normalized, updates):
    """Validate the full-length new bytes of every writable region."""
    writable = [index for index, item in enumerate(normalized) if item[2]]
    if isinstance(updates, (str, bytes)):
        raise StoreError('range')
    try:
        items = list(updates)
    except TypeError as exc:
        raise StoreError('range') from exc
    if len(items) != len(writable):
        raise StoreError('range')
    result = []
    for index, item in zip(writable, items):
        size = normalized[index][1]
        if isinstance(item, (bytes, bytearray, memoryview)):
            data = bytes(item)
        else:
            raise StoreError('range')
        if len(data) != size:
            raise StoreError('range')
        result.append(data)
    return result


def _edit_updates_hash(validated):
    payload = json.dumps([data.hex() for data in validated],
                         separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def _edit_load_draft(root, meta, token):
    """Return ``(entry, work, normalized, samples)`` or raise ``reference``."""
    entry = _edit_credential(meta, token)
    if entry is None:
        raise StoreError('reference')
    work = entry['work']
    ledger = _edit_read_ledger(work)
    if (ledger is None or str(ledger.get('token')) != str(token)
            or ledger.get('root') != entry.get('root')
            or ledger.get('closed') is True):
        raise StoreError('reference')
    try:
        normalized = tuple((int(start), int(size), bool(writable))
                           for start, size, writable in ledger['regions'])
        samples = tuple(bytes.fromhex(value) for value in ledger['samples'])
    except (KeyError, TypeError, ValueError) as exc:
        raise StoreError('state') from exc
    if len(samples) != len(normalized):
        raise StoreError('state')
    return entry, work, normalized, samples


def _edit_merge(root, hashes, normalized, samples, validated):
    """Merge the draft onto ``hashes``; return ``(changed, pages)``.

    ``pages`` maps each touched page index to its new complete body.  Only
    offsets whose submitted byte differs from the region's sample are this
    draft's adjustment; every other offset keeps the current byte.  Raises
    ``conflict`` when a read-only interval no longer equals its sample or an
    adjusted offset currently holds neither the sampled nor the submitted
    byte.
    """
    conflict = False
    pages = {}
    writable = [(index, item) for index, item in enumerate(normalized)
                if item[2]]
    for (index, (start, size, _writable)), update in zip(writable, validated):
        sample = samples[index]
        current = _edit_sample(root, hashes, start, size)
        for offset in range(size):
            proposed = update[offset:offset + 1]
            sampled = sample[offset:offset + 1]
            if proposed == sampled:
                continue  # not this draft's adjustment: keep current value
            live = current[offset:offset + 1]
            if live == sampled:
                target = proposed[0]
            elif live == proposed:
                continue  # another station already wrote the same byte
            else:
                conflict = True
                continue
            address = start + offset
            page = address // PAGE_SIZE
            body = pages.get(page)
            if body is None:
                body = bytearray(_edit_page_body(root, hashes[page]))
                pages[page] = body
            body[address - page * PAGE_SIZE] = target
    for index, (start, size, writable) in enumerate(normalized):
        if writable:
            continue
        if _edit_sample(root, hashes, start, size) != samples[index]:
            conflict = True
    if conflict:
        raise StoreError('conflict')
    return bool(pages), pages


def _edit_page_body(root, digest):
    with open(_page_path(root, digest), 'rb') as handle:
        return handle.read()


def _edit_commit_locked(root, meta, token, validated, updates_hash):
    """Decide and durably commit one draft with the store lock held."""
    receipts = _edit_receipts(meta)
    receipt = receipts.get(str(token))
    if isinstance(receipt, dict):
        if receipt.get('hash') == updates_hash:
            return int(receipt['generation'])
        raise StoreError('request')
    entry, work, normalized, samples = _edit_load_draft(root, meta, token)

    current = meta['current']
    hashes = meta['generations'][str(current)]
    changed, pages = _edit_merge(root, hashes, normalized, samples, validated)

    if not changed:
        receipts[str(token)] = {'hash': updates_hash, 'generation': current}
        _save_meta(root, meta)
        return current

    candidate = list(hashes)
    for page, body in pages.items():
        candidate[page] = hashlib.sha256(bytes(body)).hexdigest()
    pinned = meta.get('pinned')
    if pinned is not None:
        slots = len(set(candidate) | set(meta['generations'][str(pinned['generation'])]))
    else:
        slots = len(set(candidate))
    if slots > MAX_PAGE_SLOTS:
        raise StoreError('capacity')
    # Capacity passed: persist the new bodies, then commit atomically.
    for page, body in pages.items():
        _write_page(root, bytes(body))

    new_generation = current + 1
    meta['generations'][str(new_generation)] = candidate
    meta['current'] = new_generation
    keep = {str(new_generation)}
    if pinned is not None:
        keep.add(str(pinned['generation']))
    for generation in list(meta['generations']):
        if generation not in keep:
            del meta['generations'][generation]
    receipts[str(token)] = {'hash': updates_hash, 'generation': new_generation}
    _save_meta(root, meta)
    _qual_note_publish(root, list(hashes), new_generation, candidate)
    _gc(root, meta)
    _repair_reconcile(root, meta)
    return new_generation


def edit_commit(root, token, updates, at_gate):
    """Commit one draft onto the generation current when the edit takes effect.

    ``updates`` gives the full-length new bytes of every writable region, in
    sampled order.  Only offsets differing from the region's original sample
    are this draft's adjustment and every other byte keeps the current value.
    Against the generation current after the handoff, a read-only interval
    that differs from its sample, or an adjusted offset holding neither its
    sample nor the submitted byte, rejects the whole draft with ``conflict``
    and keeps it for a retry.

    For a legal uncommitted draft ``at_gate()`` runs exactly once after
    validation and before the final judgement, with no main lock held, so plain
    publishes, reads and the other workstation's edits may complete meanwhile.
    An exception there, or a kill before the edit takes effect, leaves no
    committed result.  A committed draft replays its original result code for
    the same updates and raises ``request`` for different updates, without
    re-entering the gate, even after the process died before replying and later
    publishes advanced the store.  Malformed intervals or updates raise
    ``range``; an unknown or closed credential raises ``reference``.
    """
    root = _root(root)
    token = str(token)
    _ensure_initialized(root)

    # Pre-flight: resolve the credential and validate the request before the
    # handoff.  A replay is answered here and never enters the gate.
    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        if _edit_prune(meta, root):
            _save_meta(root, meta)
        # Reclaim page blobs an aborted edit commit wrote but never committed;
        # holding the main lock excludes any live plain publisher's blob write.
        _gc(root, meta)
        entry, work, normalized, samples = _edit_load_draft(root, meta, token)
        validated = _edit_validate_updates(normalized, updates)
        updates_hash = _edit_updates_hash(validated)
        receipt = _edit_receipts(meta).get(str(token))
        if isinstance(receipt, dict):
            if receipt.get('hash') == updates_hash:
                return int(receipt['generation'])
            raise StoreError('request')

    at_gate()

    txn_fd = os.open(os.path.join(root, _TXN_LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    lock_fd = os.open(os.path.join(root, _LOCK), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(txn_fd, fcntl.LOCK_EX)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        _recover(root)
        meta = _load_meta(root)
        if _edit_prune(meta, root):
            _save_meta(root, meta)
        entry, work, normalized, samples = _edit_load_draft(root, meta, token)
        if _edit_validate_updates(normalized, updates) != validated:
            raise StoreError('request')
        return _edit_commit_locked(root, meta, token, validated, updates_hash)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
        fcntl.flock(txn_fd, fcntl.LOCK_UN)
        os.close(txn_fd)


def edit_close(root, token):
    """Close one draft credential and release its work material.

    Removes the credential, its replay receipt and the work directory's edit
    ledger (region table and samples).  An unknown or already closed
    credential raises ``reference``.
    """
    root = _root(root)
    token = str(token)
    _ensure_initialized(root)
    with _locked(root, _LOCK):
        _recover(root)
        meta = _load_meta(root)
        if _edit_prune(meta, root):
            _save_meta(root, meta)
        entry = _edit_credential(meta, token)
        if entry is None:
            raise StoreError('reference')
        work = entry['work']
        ledger = _edit_read_ledger(work)
        if (ledger is None or str(ledger.get('token')) != str(token)
                or ledger.get('root') != entry.get('root')
                or ledger.get('closed') is True):
            raise StoreError('reference')
        with _edit_work_lock(work):
            # Release the draft's work material: the ledger holding the region
            # table and samples is deleted, freeing the scratch pad for reuse.
            shutil.rmtree(os.path.join(work, EDIT_DIR), ignore_errors=True)
        del meta['edit_credentials'][token]
        receipts = meta.get('edit_receipts')
        if isinstance(receipts, dict):
            receipts.pop(token, None)
            if not receipts:
                meta.pop('edit_receipts', None)
        if not meta.get('edit_credentials'):
            meta.pop('edit_credentials', None)
        _save_meta(root, meta)
    return None


# ---------------------------------------------------------------------------
# Out-of-order readback capture log
#
# A sampling station arranges 1..128 complete page readbacks in sampling order
# and sends them to one dedicated journal, possibly out of sequence.  Opening
# captures the SHA-256 identity of each page in the generation current at that
# moment; those digests are the frozen comparison even if the base image is
# later revised or its old blobs are garbage-collected.  The journal never uses
# the quality-control pin.
#
# A write first persists its complete body and a private pending record, then
# invokes ``at_ready`` without the journal lock.  A normal callback publishes
# the record; a kill or callback exception leaves the pending body invisible.
# The sampling station can later call ``capture_resolve`` in a reopened process
# without resending bytes.  Reviewers poll only a contiguous public prefix and
# acknowledge that prefix; acknowledged bodies are reclaimed while every
# sequence's hash identity remains for idempotent replay and conflict checks.
#
# At most the 64 sequence numbers in the sliding window after the confirmed
# prefix can have bodies on disk, so the 64 * 4096-byte body ceiling plus the
# compact identity state stays within the 288 KiB journal limit.  Poll reads
# bodies only for pages whose stored hash differs from the frozen reference.
# ---------------------------------------------------------------------------

CAPTURE_MAGIC = 'HICAPJ1'
CAPTURE_STATE_NAME = 'capture-state.json'
CAPTURE_LOCK_NAME = 'capture.lock'
CAPTURE_BODIES_DIR = 'bodies'
CAPTURE_MAX_PAGES = 128
CAPTURE_WINDOW = 64
CAPTURE_MAX_LIMIT = 64
CAPTURE_JOURNAL_LIMIT = 288 * 1024
_CAPTURE_PENDING = 0
_CAPTURE_PUBLIC = 1


def _capture_journal_path(journal):
    """Normalize a journal path and reject non-path-like values as state."""
    try:
        path = os.fspath(journal)
    except TypeError as exc:
        raise StoreError('state') from exc
    if isinstance(path, bytes):
        try:
            path = os.fsdecode(path)
        except UnicodeDecodeError as exc:
            raise StoreError('state') from exc
    if not isinstance(path, str) or not path:
        raise StoreError('state')
    return path


def _capture_check_int(value, minimum, maximum):
    """Validate a non-bool integer parameter in an inclusive range."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise StoreError('range')
    if value < minimum or value > maximum:
        raise StoreError('range')
    return value


def _capture_validate_pages(pages):
    """Validate the ordered 1..128 page-number arrangement."""
    if isinstance(pages, (str, bytes, bytearray, memoryview)):
        raise StoreError('range')
    try:
        items = list(pages)
    except TypeError as exc:
        raise StoreError('range') from exc
    if not 1 <= len(items) <= CAPTURE_MAX_PAGES:
        raise StoreError('range')
    normalized = []
    for page in items:
        if (isinstance(page, bool) or not isinstance(page, int)
                or not 0 <= page < PAGE_COUNT):
            raise StoreError('range')
        normalized.append(page)
    return tuple(normalized)


def _capture_normalize_data(data):
    """Accept bytes-like complete pages and reject anything else."""
    if isinstance(data, memoryview):
        try:
            data = data.tobytes()
        except (ValueError, TypeError) as exc:
            raise StoreError('range') from exc
    elif isinstance(data, bytearray):
        data = bytes(data)
    elif not isinstance(data, bytes):
        raise StoreError('range')
    if len(data) != PAGE_SIZE:
        raise StoreError('range')
    return data


def _capture_ensure_directory(path, create):
    try:
        if create:
            os.makedirs(path, exist_ok=True)
    except OSError as exc:
        raise StoreError('state') from exc
    if not os.path.isdir(path):
        raise StoreError('state')
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        raise StoreError('state')


@contextlib.contextmanager
def _capture_lock(journal, create_directory=False):
    """Exclusive cross-process lock for all journal state transitions."""
    path = _capture_journal_path(journal)
    _capture_ensure_directory(path, create_directory)
    lock_path = os.path.join(path, CAPTURE_LOCK_NAME)
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as exc:
        raise StoreError('state') from exc
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _capture_state_path(journal):
    return os.path.join(_capture_journal_path(journal), CAPTURE_STATE_NAME)


def _capture_bodies_dir(journal):
    return os.path.join(_capture_journal_path(journal), CAPTURE_BODIES_DIR)


def _capture_body_path(journal, seq):
    return os.path.join(_capture_bodies_dir(journal), f'{seq}.page')


def _capture_save_state(journal, state):
    """Atomically replace the compact journal state and fsync the directory."""
    path = _capture_journal_path(journal)
    destination = os.path.join(path, CAPTURE_STATE_NAME)
    temporary = destination + '.tmp'
    try:
        with open(temporary, 'w', encoding='utf-8') as handle:
            json.dump(state, handle, separators=(',', ':'), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
        _fsync_dir(path)
    except (OSError, TypeError, ValueError) as exc:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise StoreError('state') from exc


def _capture_load_state(journal):
    """Load and minimally validate the durable capture journal state."""
    path = _capture_journal_path(journal)
    try:
        with open(os.path.join(path, CAPTURE_STATE_NAME), 'rb') as handle:
            raw = handle.read()
        state = json.loads(raw)
    except (FileNotFoundError, OSError, UnicodeDecodeError, ValueError) as exc:
        raise StoreError('state') from exc
    if not isinstance(state, dict) or state.get('magic') != CAPTURE_MAGIC:
        raise StoreError('state')
    pages = state.get('pages')
    refs = state.get('refs')
    records = state.get('records')
    confirmed = state.get('confirmed')
    pending = state.get('pending')
    if not isinstance(pages, list) or not 1 <= len(pages) <= CAPTURE_MAX_PAGES:
        raise StoreError('state')
    if (not isinstance(refs, list) or len(refs) != len(pages)
            or any(not isinstance(digest, str) or len(digest) != 64
                   for digest in refs)):
        raise StoreError('state')
    if (not isinstance(records, list) or len(records) != len(pages)):
        raise StoreError('state')
    for record in records:
        if record is None:
            continue
        if (not isinstance(record, list) or len(record) != 2
                or not isinstance(record[0], str) or len(record[0]) != 64
                or record[1] not in (_CAPTURE_PENDING, _CAPTURE_PUBLIC)):
            raise StoreError('state')
    if (isinstance(confirmed, bool) or not isinstance(confirmed, int)
            or not 0 <= confirmed <= len(pages)):
        raise StoreError('state')
    if pending is not None and (
            isinstance(pending, bool) or not isinstance(pending, int)
            or not 1 <= pending <= len(pages)):
        raise StoreError('state')
    return state


def _capture_unlink_quiet(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise StoreError('state') from exc


def _capture_reclaim_confirmed(journal, state):
    """Delete bodies already covered by the durable confirmed prefix."""
    for seq in range(1, int(state['confirmed']) + 1):
        _capture_unlink_quiet(_capture_body_path(journal, seq))
    with contextlib.suppress(OSError):
        _fsync_dir(_capture_bodies_dir(journal))


def _capture_recover(journal, state):
    """Remove crash temps and orphan bodies after a process abort.

    The caller holds the journal lock, so a live writer's atomic temp or a
    pending record's body is never mistaken for garbage.
    """
    path = _capture_journal_path(journal)
    bodies_dir = _capture_bodies_dir(journal)
    for directory in (path, bodies_dir):
        try:
            names = os.listdir(directory)
        except FileNotFoundError:
            continue
        for name in names:
            if name.endswith('.tmp'):
                _capture_unlink_quiet(os.path.join(directory, name))

    _capture_reclaim_confirmed(journal, state)

    try:
        names = os.listdir(bodies_dir)
    except FileNotFoundError:
        return
    live_sequences = set()
    for seq, record in enumerate(state.get('records', ()), start=1):
        if record is not None:
            live_sequences.add(seq)
    for name in names:
        if not name.endswith('.page'):
            continue
        stem = name[:-len('.page')]
        if not stem.isdigit():
            _capture_unlink_quiet(os.path.join(bodies_dir, name))
            continue
        seq = int(stem)
        if seq not in live_sequences:
            _capture_unlink_quiet(os.path.join(bodies_dir, name))
    with contextlib.suppress(OSError):
        _fsync_dir(bodies_dir)


def _capture_write_body(journal, seq, data, digest):
    """Persist one complete page body atomically; its name is sequence-based."""
    body_path = _capture_body_path(journal, seq)
    temporary = body_path + '.tmp'
    try:
        with open(temporary, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, body_path)
        _fsync_dir(_capture_bodies_dir(journal))
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise StoreError('state') from exc
    if hashlib.sha256(data).hexdigest() != digest:
        # The digest was computed by the caller; this is a defensive check.
        raise StoreError('state')


def _capture_reference_digests(root, expected, pages):
    """Freeze the page identities of the expected current generation."""
    root_path = _root(root)
    _ensure_initialized(root_path)
    with _locked(root_path, _LOCK):
        _recover(root_path)
        meta = _load_meta(root_path)
        if expected != meta.get('current'):
            raise StoreError('stale')
        hashes = meta['generations'][str(meta['current'])]
        cache = {}
        references = []
        for page in pages:
            digest = hashes[page]
            if page not in cache:
                body = _page_body(root_path, digest)
                if (body is None or len(body) != PAGE_SIZE
                        or hashlib.sha256(body).hexdigest() != digest):
                    raise StoreError('state')
                cache[page] = digest
            references.append(cache[page])
    return references


def capture_open(root, journal, expected, pages):
    """Open one durable readback capture journal against the current generation.

    ``pages`` is the sampling-order arrangement of 1..128 page numbers in
    0..255; sequence numbers are 1-based positions in that tuple.  ``expected``
    must equal the root's current generation.  The journal must be a dedicated
    empty directory (a missing directory is created).  A second open of the same
    journal raises ``StoreError('state')``.  Returns ``None`` on success and
    raises ``StoreError('stale')`` for an expired expectation.
    """
    pages = _capture_validate_pages(pages)
    if isinstance(expected, bool) or not isinstance(expected, int) or expected <= 0:
        raise StoreError('range')
    journal_path = _capture_journal_path(journal)

    with _capture_lock(journal_path, create_directory=True):
        state_path = _capture_state_path(journal_path)
        if os.path.exists(state_path):
            raise StoreError('state')
        # A crash during the first atomic state write may leave only its temp.
        _capture_unlink_quiet(state_path + '.tmp')
        try:
            entries = os.listdir(journal_path)
        except OSError as exc:
            raise StoreError('state') from exc
        if any(name != CAPTURE_LOCK_NAME for name in entries):
            raise StoreError('state')

        references = _capture_reference_digests(root, expected, pages)
        os.makedirs(_capture_bodies_dir(journal_path), exist_ok=True)
        state = {
            'magic': CAPTURE_MAGIC,
            'root': os.path.abspath(_root(root)),
            'pages': list(pages),
            'refs': references,
            'confirmed': 0,
            'pending': None,
            'records': [None] * len(pages),
        }
        _capture_save_state(journal_path, state)
    return None


def capture_write(journal, seq, data, at_ready):
    """Stage one complete readback and publish it after ``at_ready`` returns.

    An already public sequence with identical SHA-256 content returns
    ``stored`` even after acknowledgement; different content raises
    ``conflict``.  While one unresolved staging record exists, every other
    write raises ``state``.  New sequences must lie in the 64-number window
    after the confirmed prefix; otherwise ``window``.  The callback runs once
    after durable staging and without the journal lock.  If it raises or the
    process is killed, the pending body stays invisible until
    :func:`capture_resolve`.
    """
    journal_path = _capture_journal_path(journal)
    seq = _capture_check_int(seq, 1, CAPTURE_MAX_PAGES)
    payload = _capture_normalize_data(data)
    if not callable(at_ready):
        raise StoreError('range')
    digest = hashlib.sha256(payload).hexdigest()

    with _capture_lock(journal_path):
        state = _capture_load_state(journal_path)
        _capture_recover(journal_path, state)
        count = len(state['pages'])
        if seq > count:
            raise StoreError('range')

        record = state['records'][seq - 1]
        if isinstance(record, list) and record[1] == _CAPTURE_PUBLIC:
            if record[0] == digest:
                return 'stored'
            raise StoreError('conflict')

        if state['pending'] is not None or (
                isinstance(record, list) and record[1] == _CAPTURE_PENDING):
            raise StoreError('state')

        confirmed = int(state['confirmed'])
        if seq <= confirmed:
            # A confirmed prefix always retains its public identity record.
            raise StoreError('state')
        if seq > confirmed + CAPTURE_WINDOW:
            raise StoreError('window')

        _capture_write_body(journal_path, seq, payload, digest)
        state['records'][seq - 1] = [digest, _CAPTURE_PENDING]
        state['pending'] = seq
        _capture_save_state(journal_path, state)

    # The staging record is durable and private.  Release the journal lock for
    # the handoff callback so reviewers may poll and acknowledge older,
    # already public prefix samples while this sample waits.
    at_ready()

    with _capture_lock(journal_path):
        state = _capture_load_state(journal_path)
        _capture_recover(journal_path, state)
        record = state['records'][seq - 1] if seq <= len(state['pages']) else None
        body_path = _capture_body_path(journal_path, seq)
        if (state.get('pending') != seq
                or not isinstance(record, list)
                or record[0] != digest
                or record[1] != _CAPTURE_PENDING
                or not os.path.isfile(body_path)
                or os.path.getsize(body_path) != PAGE_SIZE):
            raise StoreError('state')

        record[1] = _CAPTURE_PUBLIC
        state['pending'] = None
        _capture_save_state(journal_path, state)
    return 'stored'


def capture_resolve(journal, seq, accept):
    """Resolve one crash- or callback-left pending staging record.

    ``accept=True`` makes the staged sample public and returns ``stored``;
    ``accept=False`` discards its body and record and returns ``discarded``.
    A missing or differently numbered pending record raises ``state``.
    """
    journal_path = _capture_journal_path(journal)
    seq = _capture_check_int(seq, 1, CAPTURE_MAX_PAGES)
    if not isinstance(accept, bool):
        raise StoreError('range')

    with _capture_lock(journal_path):
        state = _capture_load_state(journal_path)
        _capture_recover(journal_path, state)
        count = len(state['pages'])
        if seq > count:
            raise StoreError('range')
        record = state['records'][seq - 1]
        if (state.get('pending') != seq
                or not isinstance(record, list)
                or record[1] != _CAPTURE_PENDING):
            raise StoreError('state')

        body_path = _capture_body_path(journal_path, seq)
        if accept:
            if not os.path.isfile(body_path) or os.path.getsize(body_path) != PAGE_SIZE:
                raise StoreError('state')
            record[1] = _CAPTURE_PUBLIC
            state['pending'] = None
            _capture_save_state(journal_path, state)
            return 'stored'

        # Mark the discard atomically first; recovery removes the orphan body
        # if this process dies before the unlink below.
        state['records'][seq - 1] = None
        state['pending'] = None
        _capture_save_state(journal_path, state)
        _capture_unlink_quiet(body_path)
        _capture_unlink_quiet(body_path + '.tmp')
        with contextlib.suppress(OSError):
            _fsync_dir(_capture_bodies_dir(journal_path))
        return 'discarded'


def capture_poll(journal, limit):
    """Poll the contiguous public prefix without acknowledging it.

    Returns ``(through, differences)``.  At most ``limit`` (1..64) consecutive
    public sequences beginning immediately after the confirmed prefix are
    covered; a missing or pending sequence stops the scan.  ``through`` is the
    last covered sequence and equals the confirmed sequence for an empty scan.
    ``differences`` is ascending ``(seq, page, data)`` for complete stored
    readbacks whose SHA-256 differs from the frozen reference page identity.
    """
    journal_path = _capture_journal_path(journal)
    limit = _capture_check_int(limit, 1, CAPTURE_MAX_LIMIT)

    with _capture_lock(journal_path):
        state = _capture_load_state(journal_path)
        _capture_recover(journal_path, state)
        pages = state['pages']
        references = state['refs']
        records = state['records']
        through = int(state['confirmed'])
        differences = []

        for _ in range(limit):
            seq = through + 1
            if seq > len(pages):
                break
            record = records[seq - 1]
            if not isinstance(record, list) or record[1] != _CAPTURE_PUBLIC:
                break
            through = seq
            if record[0] == references[seq - 1]:
                continue

            body_path = _capture_body_path(journal_path, seq)
            try:
                with open(body_path, 'rb') as handle:
                    data = handle.read()
            except OSError as exc:
                raise StoreError('state') from exc
            if (len(data) != PAGE_SIZE
                    or hashlib.sha256(data).hexdigest() != record[0]):
                raise StoreError('state')
            differences.append((seq, int(pages[seq - 1]), data))

    return through, tuple(differences)


def capture_ack(journal, through):
    """Confirm a contiguous public prefix and reclaim its page bodies.

    Returns the resulting confirmed sequence.  Re-acknowledging an already
    confirmed prefix has no effect.  A ``through`` that crosses a missing or
    still-private sample raises ``gap``; an out-of-range integer raises
    ``range``.  Hash identities are retained so identical replays remain
    idempotent and changed replays remain conflicts after body reclamation.
    """
    journal_path = _capture_journal_path(journal)
    through = _capture_check_int(through, 0, CAPTURE_MAX_PAGES)

    with _capture_lock(journal_path):
        state = _capture_load_state(journal_path)
        _capture_recover(journal_path, state)
        count = len(state['pages'])
        if through > count:
            raise StoreError('range')
        confirmed = int(state['confirmed'])
        if through <= confirmed:
            return confirmed

        records = state['records']
        for seq in range(confirmed + 1, through + 1):
            record = records[seq - 1]
            if not isinstance(record, list) or record[1] != _CAPTURE_PUBLIC:
                raise StoreError('gap')

        state['confirmed'] = through
        _capture_save_state(journal_path, state)
        _capture_reclaim_confirmed(journal_path, state)
        return through
