"""Acceptance tests for bounded bad-page repair in the reference-image store.

Each scenario uses only offline synthetic pages (``hexbuild`` fill patterns).
Page bodies on disk are replaced by equal-length corrupt bytes to reproduce a
bad-blob situation; a station that enabled repair must then refuse to hand them
to the detector, allow a bounded repair of at most two real corruptions, keep
confirmed damage durable across restarts, and let the publisher refuse or admit
a handoff accordingly.
"""
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from io import BytesIO
from pathlib import Path

import hex_image
from hex_image import (StoreError, enable_repair, install, pin, publish, read,
                       release, repair_pages)
from hexbuild import full_image_hex, page_fill, revision_hex

PROJECT = Path(__file__).resolve().parent
WORKER = PROJECT / 'storeworker.py'
BUDGET = 1440 * 1024
RESERVE_LIMIT = 320 * 1024
PAGE = 4096


def sha(data):
    return hashlib.sha256(data).hexdigest()


def directory_size(root):
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            total += os.path.getsize(os.path.join(dirpath, name))
    return total


def digest_list(root, generation):
    with open(os.path.join(root, 'metadata.json'), encoding='utf-8') as handle:
        return list(json.load(handle)['generations'][str(generation)])


def corrupt(root, digest, filler=b'\xde\xad\xbe\xef'):
    """Replace a page body with equal-length bad bytes (keeps file length)."""
    path = os.path.join(root, 'pages', digest[:2], digest)
    with open(path, 'r+b') as handle:
        handle.write((filler * (PAGE // len(filler) + 1))[:PAGE])


def page_of(root, generation, index):
    return digest_list(root, generation)[index]


class Worker:
    """One-shot subprocess returning its JSON result."""

    def __init__(self, root):
        self.root = root
        self.tmp = tempfile.mkdtemp()
        self.n = 0

    def run(self, command, wait=True):
        self.n += 1
        base = Path(self.tmp) / f'cmd{self.n}'
        cmd_path, result_path = str(base) + '.in', str(base) + '.out'
        with open(cmd_path, 'w', encoding='utf-8') as handle:
            json.dump(command, handle)
        proc = subprocess.Popen(
            [sys.executable, '-I', str(WORKER), self.root, cmd_path, result_path])
        if not wait:
            return proc, result_path
        proc.wait(timeout=60)
        with open(result_path, encoding='utf-8') as handle:
            return json.load(handle)

    def wait_for(self, marker, timeout=30):
        deadline = time.monotonic() + timeout
        while not os.path.exists(marker):
            if time.monotonic() > deadline:
                raise TimeoutError(marker)
            time.sleep(0.02)

    def read_result(self, result_path):
        with open(result_path, encoding='utf-8') as handle:
            return json.load(handle)


def _two_page_hex(page_a, page_b, body):
    """Intel HEX writing the same ``body`` at the start of two aligned pages."""
    from hexbuild import build_hex
    return build_hex([(page_a * PAGE, body), (page_b * PAGE, body)])


class RepairUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = str(self.base / 'main')
        self.reserve = str(self.base / 'reserve')
        os.makedirs(self.reserve)
        with BytesIO(full_image_hex(tag=1)) as source:
            self.assertEqual(install(self.root, source), 1)

    def tearDown(self):
        self.tmp.cleanup()

    def test_enable_binds_and_repeat_binding(self):
        enable_repair(self.root, self.reserve)
        enable_repair(self.root, self.reserve)  # repeat is a no-op
        other = str(self.base / 'other')
        os.makedirs(other)
        with self.assertRaises(StoreError) as ctx:
            enable_repair(self.root, other)
        self.assertEqual(ctx.exception.reason, 'state')
        # binding a second, different store to an already-bound reserve is
        # refused too
        second = str(self.base / 'second')
        with BytesIO(full_image_hex(tag=1)) as source:
            install(second, source)
        with self.assertRaises(StoreError) as ctx:
            enable_repair(second, self.reserve)
        self.assertEqual(ctx.exception.reason, 'state')
        self.assertLessEqual(directory_size(self.reserve), RESERVE_LIMIT)

    def test_enable_requires_healthy_pages(self):
        bad = page_of(self.root, 1, 0)
        corrupt(self.root, bad)
        with self.assertRaises(StoreError) as ctx:
            enable_repair(self.root, self.reserve)
        self.assertEqual(ctx.exception.reason, 'corrupt')
        # a store that never enabled repair keeps the original read behavior
        self.assertEqual(read(self.root, None, 0, 1)[0], 1)

    def test_read_raises_on_missing_truncated_and_altered_bodies(self):
        enable_repair(self.root, self.reserve)
        d0 = page_of(self.root, 1, 0)
        d1 = page_of(self.root, 1, 1)
        os.unlink(os.path.join(self.root, 'pages', d0[:2], d0))
        with self.assertRaises(StoreError) as ctx:
            read(self.root, None, 0, 1)
        self.assertEqual(ctx.exception.reason, 'corrupt')
        # an intact sibling page is still readable
        self.assertEqual(read(self.root, None, PAGE, PAGE), (1, page_fill(1, 1)))
        with open(os.path.join(self.root, 'pages', d1[:2], d1), 'wb') as handle:
            handle.write(page_fill(1, 1)[:PAGE - 1])
        with self.assertRaises(StoreError) as ctx:
            read(self.root, None, PAGE, PAGE)
        self.assertEqual(ctx.exception.reason, 'corrupt')

    def test_shared_digest_corruption_is_one_repair(self):
        dup_root = str(self.base / 'dup')
        dup_reserve = str(self.base / 'dup-reserve')
        os.makedirs(dup_reserve)
        with BytesIO(full_image_hex(tag=1)) as source:
            install(dup_root, source)
        enable_repair(dup_root, dup_reserve)
        # one revision writing identical bytes at two addresses dedups to a
        # single physical page body in the metadata
        with BytesIO(_two_page_hex(3, 4, b'\x55' * PAGE)) as source:
            publish(dup_root, 1, source, lambda: None)
        pair = digest_list(dup_root, 2)
        self.assertEqual(pair[3], pair[4])
        shared_digest = pair[3]
        corrupt(dup_root, shared_digest)
        for page in (3, 4):
            with self.assertRaises(StoreError) as ctx:
                read(dup_root, None, page * PAGE, PAGE)
            self.assertEqual(ctx.exception.reason, 'corrupt')
        # repairing the one shared digest restores both addresses
        self.assertEqual(repair_pages(dup_root, [shared_digest]), (shared_digest,))
        for page in (3, 4):
            self.assertEqual(read(dup_root, None, page * PAGE, PAGE),
                             (2, b'\x55' * PAGE))

    def test_suspect_validation_reasons(self):
        enable_repair(self.root, self.reserve)
        good = page_of(self.root, 1, 5)
        for bad in ([], ['A' * 64], ['a' * 63], ['f' * 69], 'x' * 64,
                    [good] * 9, [good, 'Z' * 64], [12345], [None]):
            with self.subTest(suspects=bad), self.assertRaises(StoreError) as ctx:
                repair_pages(self.root, bad)
            self.assertEqual(ctx.exception.reason, 'range')
        # duplicate digests collapse to one suspect (allowed)
        self.assertEqual(repair_pages(self.root, [good, good]), ())

        # publish generation 2 changing pages 200 and 201, then generation 3
        # changing both again: generation 2 and its unique digests become
        # unreferenced, so a repair naming one is stale.
        with BytesIO(revision_hex([200, 201], tag=2)) as source:
            publish(self.root, 1, source, lambda: None)
        gone = digest_list(self.root, 2)[200]
        with BytesIO(revision_hex([200, 201], tag=3)) as source:
            publish(self.root, 2, source, lambda: None)
        self.assertNotIn(gone, digest_list(self.root, 3))
        with self.assertRaises(StoreError) as ctx:
            repair_pages(self.root, [gone])
        self.assertEqual(ctx.exception.reason, 'stale')

    def test_zero_one_two_three_corruptions(self):
        enable_repair(self.root, self.reserve)
        d0, d1, d2, d3 = (page_of(self.root, 1, i) for i in range(4))
        # listing only intact pages returns the empty tuple
        self.assertEqual(repair_pages(self.root, [d0, d1]), ())
        # one real corruption is repaired byte exactly
        corrupt(self.root, d1)
        self.assertEqual(repair_pages(self.root, [d1]), (d1,))
        self.assertEqual(read(self.root, None, PAGE, PAGE), (1, page_fill(1, 1)))
        self.assertEqual(repair_pages(self.root, [d1]), ())  # already whole
        # two real corruptions in one call are both repaired, sorted by digest
        corrupt(self.root, d2)
        corrupt(self.root, d3)
        self.assertEqual(repair_pages(self.root, [d3, d0, d2]), tuple(sorted([d2, d3])))
        self.assertEqual(read(self.root, None, 2 * PAGE, PAGE),
                         (1, page_fill(2, 1)))
        # three real corruptions are unrecoverable and never rewritten
        corrupt(self.root, d0)
        corrupt(self.root, d1)
        corrupt(self.root, d2)
        paths = {d: os.path.join(self.root, 'pages', d[:2], d) for d in (d0, d1, d2)}
        sizes = {d: os.path.getsize(path) for d, path in paths.items()}
        with self.assertRaises(StoreError) as ctx:
            repair_pages(self.root, [d0, d1, d2])
        self.assertEqual(ctx.exception.reason, 'unrecoverable')
        self.assertEqual(sizes, {d: os.path.getsize(p) for d, p in paths.items()})
        for index, d in enumerate((d0, d1, d2)):
            with self.assertRaises(StoreError) as ctx:
                read(self.root, None, index * PAGE, PAGE)
            self.assertEqual(ctx.exception.reason, 'corrupt')
        # the damaged digests are still known after a process reopen
        reopened = Worker(self.root)
        result = reopened.run({'op': 'repair', 'suspects': [d0, d1, d2]})
        self.assertEqual(result['reason'], 'unrecoverable')

    def test_repair_does_not_change_generations_or_credential(self):
        token = pin(self.root, 1)
        enable_repair(self.root, self.reserve)
        d = page_of(self.root, 1, 10)
        corrupt(self.root, d)
        self.assertEqual(repair_pages(self.root, [d]), (d,))
        with open(os.path.join(self.root, 'metadata.json'), encoding='utf-8') as h:
            meta = json.load(h)
        self.assertEqual(meta['current'], 1)
        self.assertEqual(meta['pinned']['token'], token)
        self.assertEqual(read(self.root, token, 10 * PAGE, PAGE), (1, page_fill(10, 1)))

    def test_incoming_material_repairs_confirmed_bad_digests(self):
        enable_repair(self.root, self.reserve)
        ds = [page_of(self.root, 1, i) for i in (0, 1, 2)]
        for d in ds:
            corrupt(self.root, d)
        with self.assertRaises(StoreError):
            repair_pages(self.root, ds)  # unrecoverable: three corruptions
        marker = {}

        def at_gate():
            marker['generation'] = read(self.root, None, 5 * PAGE, PAGE)[0]

        # A revision that supplies the exact original bodies again is incoming
        # material restoring the digests; the handoff must commit.
        with BytesIO(revision_hex([0, 1, 2], tag=1)) as source:
            self.assertEqual(publish(self.root, 1, source, at_gate), 2)
        self.assertEqual(marker['generation'], 1)
        for index in (0, 1, 2):
            self.assertEqual(read(self.root, None, index * PAGE, PAGE),
                             (2, page_fill(index, 1)))

    def test_reserve_reconcile_tracks_live_generations(self):
        token = pin(self.root, 1)
        enable_repair(self.root, self.reserve)
        enable_repair(self.root, self.reserve)
        with BytesIO(revision_hex(list(range(4)), tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        live = set(digest_list(self.root, 1)) | set(digest_list(self.root, 2))
        copies = set(os.listdir(os.path.join(self.reserve, 'copies')))
        self.assertEqual(copies, live)
        self.assertLessEqual(directory_size(self.reserve), RESERVE_LIMIT)
        release(self.root, token)
        copies = set(os.listdir(os.path.join(self.reserve, 'copies')))
        self.assertEqual(copies, set(digest_list(self.root, 2)))


class GateRepairAcceptanceTests(unittest.TestCase):
    """The task's multi-process narrative, with real killed/reopened publishers."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = str(self.base / 'main')
        self.reserve = str(self.base / 'reserve')
        os.makedirs(self.reserve)
        with BytesIO(full_image_hex(tag=1)) as source:
            self.assertEqual(install(self.root, source), 1)
        self.worker = Worker(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def _start_publish(self, name, tag, expected, indices, hex_bytes=None):
        hex_path = Path(self.worker.tmp) / f'{name}.hex'
        hex_path.write_bytes(hex_bytes if hex_bytes is not None
                             else revision_hex(indices, tag))
        gate_dir = Path(self.worker.tmp) / f'gate-{name}'
        gate_dir.mkdir(exist_ok=True)
        reached = str(gate_dir / 'reached')
        release_file = str(gate_dir / 'release')
        for marker in (reached, release_file):
            if os.path.exists(marker):
                os.unlink(marker)
        proc, result_path = self.worker.run(
            {'op': 'publish', 'expected': expected, 'hex_path': str(hex_path),
             'gate': {'reached': reached, 'release': release_file}}, wait=False)
        return proc, result_path, reached, release_file

    def _assert_read(self, op, generation, data, token=None, start=0, size=PAGE):
        result = self.worker.run({'op': op, 'start': start, 'size': size,
                                  **({'token': token} if token else {})})
        self.assertEqual(result.get('error_type'), None, result)
        self.assertEqual(result['generation'], generation)
        self.assertEqual(bytes.fromhex(result['data']), data)

    def test_two_address_shared_page_at_gate(self):
        # generation 1 is fixed and quality-controlled; generation 2 introduces
        # one physical body shared by two addresses; a generation-3 candidate
        # then waits at the handoff while bodies are damaged.
        token = pin(self.root, 1)
        enable_repair(self.root, self.reserve)
        body = bytes(range(256)) * 16
        with BytesIO(_two_page_hex(3, 4, body)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        gen2 = digest_list(self.root, 2)
        self.assertEqual(gen2[3], gen2[4])  # one shared physical body
        shared = gen2[3]
        gen1_page3 = digest_list(self.root, 1)[3]

        proc, result_path, reached, release_file = self._start_publish(
            'gen3', 3, 2, [5])
        self.worker.wait_for(reached)

        # damage the shared gen2 body (two addresses) and a gen1 body only the
        # pinned generation still references.
        corrupt(self.root, shared)
        corrupt(self.root, gen1_page3)
        # reads of the bad pages are refused on both generations, while intact
        # pages of each generation still serve from another process.
        for start in (3 * PAGE, 4 * PAGE):
            result = self.worker.run({'op': 'read', 'start': start, 'size': PAGE})
            self.assertEqual(result['reason'], 'corrupt')
            self.assertEqual(result['error_type'], 'StoreError')
        pinned = self.worker.run(
            {'op': 'read', 'token': token, 'start': 3 * PAGE, 'size': PAGE})
        self.assertEqual(pinned['reason'], 'corrupt')
        intact = self.worker.run({'op': 'read', 'start': 6 * PAGE, 'size': PAGE})
        self.assertEqual(intact['generation'], 2)
        self.assertEqual(bytes.fromhex(intact['data']), page_fill(6, 1))

        # the two damaged digests are recovered within the read budget: the
        # measured rchar delta plus new mapping stays under 256 KiB.
        result = self.worker.run({'op': 'repair', 'suspects': [shared, gen1_page3]})
        self.assertEqual(result.get('error_type'), None, result)
        self.assertEqual(result['repaired'], sorted([shared, gen1_page3]))
        # rchar delta plus the two freshly mapped store blobs and two reserve
        # copies stay inside the single-repair read bound.
        mapped = sum(os.path.getsize(os.path.join(self.root, 'pages', d[:2], d))
                     for d in (shared, gen1_page3))
        mapped += sum(os.path.getsize(os.path.join(self.reserve, 'copies', d))
                      for d in (shared, gen1_page3))
        self.assertLessEqual(result['rchar'] + mapped, 256 * 1024)
        # both generations now read every page again, shared body included
        self._assert_read('read', 2, body, start=3 * PAGE, size=PAGE)
        self._assert_read('read', 2, body, start=4 * PAGE, size=PAGE)
        self._assert_read('read', 1, page_fill(3, 1), token=token,
                          start=3 * PAGE, size=PAGE)

        # terminate the waiting candidate: the handoff rolls back to gen2 and
        # the repair capability survives the reopen.
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=60)
        reopened = self.worker.run({'op': 'read', 'start': 0, 'size': PAGE})
        self.assertEqual(reopened['generation'], 2)
        self.assertFalse(os.path.exists(os.path.join(self.root, 'pending.json')))
        self._assert_read('read', 2, body, start=3 * PAGE, size=PAGE)
        self._assert_read('read', 1, page_fill(3, 1), token=token,
                          start=3 * PAGE, size=PAGE)
        # a fresh two-corruption repair still succeeds after the reopen
        d0 = [digest_list(self.root, 2)[i] for i in (10, 11)]
        for d in d0:
            corrupt(self.root, d)
        result = self.worker.run({'op': 'repair', 'suspects': d0})
        self.assertEqual(result.get('error_type'), None, result)
        self.assertEqual(result['repaired'], sorted(d0))
        self.assertLessEqual(directory_size(self.root), BUDGET)
        self.assertLessEqual(directory_size(self.reserve), RESERVE_LIMIT)

    def test_three_corruptions_block_unless_candidate_drops_references(self):
        # generation 2 introduces three new pages; pin generation 1 first so
        # quality control keeps it referenced.
        token = pin(self.root, 1)
        enable_repair(self.root, self.reserve)
        pages = [16, 17, 18]
        with BytesIO(revision_hex(pages, tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        new_digests = [digest_list(self.root, 2)[p] for p in pages]
        # confirm three real corruptions of live generation 2 pages
        for d in new_digests:
            corrupt(self.root, d)
        with self.assertRaises(StoreError) as ctx:
            repair_pages(self.root, new_digests)
        self.assertEqual(ctx.exception.reason, 'unrecoverable')

        # a candidate replaces every reference to those three in the current
        # generation and drops the old current generation entirely; the pinned
        # quality-control generation 1 never referenced them.
        replacement = revision_hex(pages, tag=3)
        proc, result_path, reached, release_file = self._start_publish(
            'gen3', 3, 2, pages, hex_bytes=replacement)
        self.worker.wait_for(reached)
        # still pinned to gen1 only: the candidate secures everything, but the
        # QC credential still reads gen1, which is untouched.
        self._assert_read('read', 1, page_fill(0, 1), token=token, start=0, size=PAGE)
        # while QC still holds generation 2 references? It holds gen 1 only,
        # so the candidate can drop the bad generation 2 pages.  Release QC is
        # not needed here: no remaining generation references the bad digests.
        Path(release_file).write_text('go')
        proc.wait(timeout=60)
        self.assertEqual(self.worker.read_result(result_path), {'generation': 3})
        self.assertEqual(read(self.root, None, 16 * PAGE, PAGE), (3, page_fill(16, 3)))
        self.assertLessEqual(directory_size(self.reserve), RESERVE_LIMIT)

    def test_quality_control_pin_after_bad_page_blocks_candidate(self):
        # gen2 has three live corrupt pages; QC pins generation 2 at the gate,
        # so the candidate that would drop them still cannot commit.
        enable_repair(self.root, self.reserve)
        pages = [32, 33, 34]
        with BytesIO(revision_hex(pages, tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        new_digests = [digest_list(self.root, 2)[p] for p in pages]
        for d in new_digests:
            corrupt(self.root, d)
        with self.assertRaises(StoreError) as ctx:
            repair_pages(self.root, new_digests)
        self.assertEqual(ctx.exception.reason, 'unrecoverable')

        proc, result_path, reached, release_file = self._start_publish(
            'gen3', 3, 2, pages)
        self.worker.wait_for(reached)
        # another process pins the corrupted current generation 2 at the gate
        pinned = self.worker.run({'op': 'pin', 'expected': 2})
        self.assertNotIn('error_type', pinned)
        token = pinned['token']
        # QC still references the three confirmed-bad pages: release refused
        Path(release_file).write_text('go')
        proc.wait(timeout=60)
        result = self.worker.read_result(result_path)
        self.assertEqual(result['reason'], 'corrupt')
        # current generation unchanged
        self.assertEqual(read(self.root, None, 0, 1)[0], 2)
        self.assertFalse(os.path.exists(os.path.join(self.root, 'pending.json')))
        # old QC credential and old generation survive the refusal
        self.assertEqual(read(self.root, token, 0, 1)[0], 2)

        # resending the same candidate: release QC while waiting -> succeeds.
        proc, result_path, reached, release_file = self._start_publish(
            'gen3b', 3, 2, pages)
        self.worker.wait_for(reached)
        released = self.worker.run({'op': 'release', 'token': token})
        self.assertEqual(released, {'ok': True})
        dead = self.worker.run({'op': 'read', 'token': token, 'start': 0, 'size': 1})
        self.assertEqual(dead['reason'], 'reference')
        Path(release_file).write_text('go')
        proc.wait(timeout=60)
        self.assertEqual(self.worker.read_result(result_path), {'generation': 3})
        with self.assertRaises(StoreError):
            read(self.root, token, 0, 1)
        self.assertEqual(read(self.root, None, 0, 1)[0], 3)

    def test_reopen_then_damage_generation_three_within_budget(self):
        enable_repair(self.root, self.reserve)
        with BytesIO(revision_hex(list(range(8)), tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        with BytesIO(revision_hex(list(range(8, 16)), tag=3)) as source:
            self.assertEqual(publish(self.root, 2, source, lambda: None), 3)
        fresh = Worker(self.root)
        # after a full process reopen, corrupt two live gen3 bodies and repair
        d0 = digest_list(self.root, 3)[8]
        d1 = digest_list(self.root, 3)[9]
        corrupt(self.root, d0)
        corrupt(self.root, d1)
        self.assertEqual(fresh.run({'op': 'read', 'start': 8 * PAGE, 'size': 1})['reason'],
                         'corrupt')
        result = fresh.run({'op': 'repair', 'suspects': [d1, d0]})
        self.assertEqual(result.get('error_type'), None, result)
        self.assertEqual(result['repaired'], sorted([d0, d1]))
        self.assertLessEqual(result['rchar'], 256 * 1024)
        for index in (8, 9):
            gen, data = read(self.root, None, index * PAGE, PAGE)
            self.assertEqual((gen, data), (3, page_fill(index, 3)))
        self.assertLessEqual(directory_size(self.root), BUDGET)
        self.assertLessEqual(directory_size(self.reserve), RESERVE_LIMIT)


if __name__ == '__main__':
    unittest.main(verbosity=2)
