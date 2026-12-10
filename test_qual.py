"""Tests for cross-generation qualification receipts (qual_setup/record/
allocate).

The cross-process acceptance class reproduces the task narrative: a
cross-page check plus a second check on the same page; gen-1 receipts recorded
at a handoff, publisher killed and reopened with release still possible; a
revision changing only the cross-page check's right-end byte committed just
before the publisher is killed, after which reopen must refuse; the
distinct-station matching rule; a revert that leaves the gen-1 cross-page
receipt stale while the untouched check stays usable; and the 128-check /
64-page read-budget measurement in a real station subprocess.
"""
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
from hex_image import (StoreError, install, publish, qual_allocate,
                       qual_record, qual_setup, read)
from hexbuild import (build_hex, full_image_hex, page_fill, revision_hex)

PROJECT = Path(__file__).resolve().parent
WORKER = PROJECT / 'qualworker.py'
BUDGET = 896 * 1024
DOSSIER_LIMIT = 256 * 1024
ROOT_LIMIT = 1440 * 1024
PAGE = 4096


def directory_size(root):
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            total += os.path.getsize(os.path.join(dirpath, name))
    return total


def wait_generation(root, generation, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with open(os.path.join(root, 'metadata.json'), encoding='utf-8') as h:
                meta = json.load(h)
            if meta.get('current') == generation:
                return
        except (FileNotFoundError, json.JSONDecodeError):
            pass
        time.sleep(0.005)
    raise TimeoutError(f'generation {generation} never became readable')


class Worker:
    """One-shot or long-running qualworker subprocess driven by JSON files."""

    def __init__(self, root):
        self.root = root
        self.tmp = tempfile.mkdtemp(prefix='qual-worker-')
        self.n = 0

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _paths(self):
        self.n += 1
        base = Path(self.tmp) / f'cmd{self.n}'
        return str(base) + '.in', str(base) + '.out'

    def run(self, command, wait=True):
        cmd_path, result_path = self._paths()
        with open(cmd_path, 'w', encoding='utf-8') as handle:
            json.dump(command, handle)
        proc = subprocess.Popen(
            [sys.executable, '-I', str(WORKER), self.root, cmd_path, result_path])
        if not wait:
            return proc, result_path
        proc.wait(timeout=120)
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


# The two acceptance checks: P1 crosses the page0/page1 boundary with its
# right-end byte at address 0x1000 (page 1 offset 0); P2 is another check on
# page 0.
CROSS_PROBE = (1, PAGE - 1, 2)          # 0xfff + 0x1000
SAME_PROBE = (2, 100, 4)                 # page 0 bytes 100..103
ACCEPT_PROBES = [CROSS_PROBE, SAME_PROBE]


def cross_gen1_bytes():
    return page_fill(0, 1)[PAGE - 1:PAGE] + page_fill(1, 1)[0:1]


def same_gen1_bytes():
    return page_fill(0, 1)[100:104]


def flipped_page1_body():
    body = bytearray(page_fill(1, 1))
    body[0] ^= 0xFF
    return bytes(body)


def cross_gen2_bytes():
    return page_fill(0, 1)[PAGE - 1:PAGE] + flipped_page1_body()[:1]


class QualUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = str(self.base / 'main')
        self.dossier = str(self.base / 'dossier')
        with BytesIO(full_image_hex(tag=1)) as source:
            self.assertEqual(install(self.root, source), 1)

    def tearDown(self):
        self.tmp.cleanup()

    def test_setup_binds_once_and_requires_generation_one(self):
        self.assertIsNone(qual_setup(self.root, self.dossier, ACCEPT_PROBES))
        # The binding and fixed table are durable files.
        self.assertTrue(os.path.isfile(os.path.join(self.dossier, 'qual-state.json')))
        self.assertTrue(os.path.isfile(os.path.join(self.root, 'qual.json')))
        # Repeat enablement is refused, unlike the idempotent repair binding.
        with self.assertRaises(StoreError) as ctx:
            qual_setup(self.root, self.dossier, ACCEPT_PROBES)
        self.assertEqual(ctx.exception.reason, 'state')
        # A second, independent dossier cannot bind the same root.
        other = str(self.base / 'other-dossier')
        os.makedirs(other)
        with self.assertRaises(StoreError) as ctx:
            qual_setup(self.root, other, ACCEPT_PROBES)
        self.assertEqual(ctx.exception.reason, 'state')
        # Setup only succeeds on the installed generation 1.
        later_root = str(self.base / 'later')
        with BytesIO(full_image_hex(tag=1)) as source:
            install(later_root, source)
        with BytesIO(revision_hex([0], tag=2)) as source:
            publish(later_root, 1, source, lambda: None)
        with self.assertRaises(StoreError) as ctx:
            qual_setup(later_root, str(self.base / 'later-dossier'), ACCEPT_PROBES)
        self.assertEqual(ctx.exception.reason, 'state')
        # A non-empty foreign dossier is not an empty independent archive.
        foreign = str(self.base / 'foreign')
        os.makedirs(foreign)
        with open(os.path.join(foreign, 'junk'), 'wb') as h:
            h.write(b'x')
        fresh_root = str(self.base / 'fresh')
        with BytesIO(full_image_hex(tag=1)) as source:
            install(fresh_root, source)
        with self.assertRaises(StoreError) as ctx:
            qual_setup(fresh_root, foreign, ACCEPT_PROBES)
        self.assertEqual(ctx.exception.reason, 'state')

    def test_setup_rejects_malformed_checklists_with_range(self):
        bad_tables = [
            [],
            [(p, 0, 1) for p in range(1, 129)] + [(129, 0, 1)],  # 129 items
            [(0, 0, 1)],            # probe number below 1
            [(129, 0, 1)],          # probe number above 128
            [(1, 0, 0)],            # zero length
            [(1, 0, 33)],           # length above 32
            [(1, -1, 1)],           # negative start
            [(1, 0xfffff, 2)],      # interval past the window end
            [(1, 0x100000, 1)],     # start at window end
            [(1, 0, 1), (1, 10, 1)],  # duplicate check number
            [(1, 10, 1), (1.0, 20, 1)],
            ['nope'],
            'not a checklist',
            [(1, 0)],               # short tuple
        ]
        for table in bad_tables:
            with self.subTest(table=table):
                with self.assertRaises(StoreError) as ctx:
                    qual_setup(self.root, str(self.base / f'd-{id(table)}'), table)
                self.assertEqual(ctx.exception.reason, 'range')
        # A rejected setup left no binding and no dossier state.
        self.assertFalse(os.path.exists(os.path.join(self.root, 'qual.json')))

    def test_unenabled_store_reports_state(self):
        empty_root = str(self.base / 'empty')
        for call in (lambda: qual_record(self.root, 1, [(1, 1, b'x')]),
                     lambda: qual_allocate(self.root)):
            with self.assertRaises(StoreError) as ctx:
                call()
            self.assertEqual(ctx.exception.reason, 'state')
        # A root that was never installed at all behaves the same way.
        missing = str(self.base / 'missing-root')
        with self.assertRaises(StoreError) as ctx:
            qual_allocate(missing)
        self.assertEqual(ctx.exception.reason, 'state')

    def test_record_validation_and_atomic_batch(self):
        qual_setup(self.root, self.dossier, ACCEPT_PROBES)
        b1, b2 = cross_gen1_bytes(), same_gen1_bytes()
        good = [(1, 1, b1), (2, 2, b2)]
        self.assertEqual(qual_record(self.root, 1, good), ('pass', 'pass'))
        self.assertEqual(qual_allocate(self.root),
                         (1, ((1, 1), (2, 2))))

        bad_batches = [
            (0, good),                                   # non-positive generation
            (-3, good),
            (1.5, good),
            (True, good),
            (1, []),                                     # no reports
            (1, good * 64 + good),                       # 130 reports (dup ok count)
            (1, [(3, 1, b'')]),                          # unknown probe
            (1, [(1, 0, b'\x00')]),                      # station 0
            (1, [(1, 129, b'\x00')]),                    # station 129
            (1, [(1, '1', b'\x00')]),                    # non-int station
            (1, [(1, 1, b'')]),                          # wrong length (needs 2)
            (1, [(2, 2, b'abc')]),                       # wrong length (needs 4)
            (1, [(1, 1, 'bytes')]),                      # non-bytes payload
            (1, 'reports'),
        ]
        for generation, batch in bad_batches:
            with self.subTest(generation=generation, batch=batch):
                with self.assertRaises(StoreError) as ctx:
                    qual_record(self.root, generation, batch)
                self.assertEqual(ctx.exception.reason, 'range')
        # The invalid mixed batch must not admit its one valid report either.
        with self.assertRaises(StoreError):
            qual_record(self.root, 1, [(1, 9, b1), (2, 2, b2[:3])])
        state = json.loads(Path(self.dossier, 'qual-state.json').read_text())
        self.assertEqual(set(state['creds']), {'1', '2'})
        self.assertNotIn('9', [r[0] for r in state['creds']['1']])
        # Existing credentials and allocation are untouched.
        self.assertEqual(qual_allocate(self.root),
                         (1, ((1, 1), (2, 2))))

    def test_pass_duplicate_mismatch_and_matching(self):
        qual_setup(self.root, self.dossier, ACCEPT_PROBES)
        b1, b2 = cross_gen1_bytes(), same_gen1_bytes()
        self.assertEqual(qual_record(self.root, 1, [(1, 1, b1)]), ('pass',))
        self.assertEqual(qual_record(self.root, 1, [(2, 2, b2)]), ('pass',))
        self.assertEqual(qual_allocate(self.root),
                         (1, ((1, 1), (2, 2))))
        # Identical repeated valid receipts return pass but add no record.
        self.assertEqual(qual_record(self.root, 1, [(1, 1, b1), (1, 1, b1)]),
                         ('pass', 'pass'))
        state = json.loads(Path(self.dossier, 'qual-state.json').read_text())
        self.assertEqual(len(state['creds']['1']), 1)
        # A wrong byte payload is mismatch and changes no credential.
        self.assertEqual(
            qual_record(self.root, 1, [(1, 1, b1[:-1] + b'\x00')]),
            ('mismatch',))
        self.assertEqual(qual_allocate(self.root),
                         (1, ((1, 1), (2, 2))))
        # Both checks attested by the same station cannot be assigned.
        self.assertEqual(
            qual_record(self.root, 1, [(1, 7, b1), (2, 7, b2)]),
            ('pass', 'pass'))
        current, assignment = qual_allocate(self.root)
        self.assertEqual(current, 1)
        # Old distinct-station receipts still form a solution (any matching).
        self.assertEqual(assignment, ((1, 1), (2, 2)))
        # Remove the old edges conceptually by advancing? Instead build the
        # strict conflict graph on a fresh store below.

    def test_station_conflict_blocks_until_distinct_witness(self):
        qual_setup(self.root, self.dossier, ACCEPT_PROBES)
        b1, b2 = cross_gen1_bytes(), same_gen1_bytes()
        # Both checks only ever witnessed by station 5.
        self.assertEqual(
            qual_record(self.root, 1, [(1, 5, b1), (2, 5, b2)]),
            ('pass', 'pass'))
        self.assertEqual(qual_allocate(self.root), (1, None))
        # A second station witnesses one check: matching becomes possible.
        self.assertEqual(qual_record(self.root, 1, [(2, 6, b2)]), ('pass',))
        self.assertEqual(qual_allocate(self.root),
                         (1, ((1, 5), (2, 6))))

    def test_matching_helper_kuhn_and_ordering(self):
        match = hex_image._qual_matching
        # Classic greedy trap: P1 may take 1, but P2 only has 1; Kuhn
        # reassigns P1 to station 2.
        self.assertEqual(match([1, 2], {1: [1, 2], 2: [1]}),
                         ((1, 2), (2, 1)))
        self.assertIsNone(match([1, 2], {1: [1], 2: [1]}))
        self.assertEqual(match([3, 1, 2], {1: [9], 2: [8], 3: [7]}),
                         ((1, 9), (2, 8), (3, 7)))
        self.assertIsNone(match([1, 2, 3], {1: [1], 2: [1], 3: [1]}))

    def test_overlapping_and_cross_page_intervals(self):
        probes = [(1, 4090, 10), (2, 4095, 2), (3, 4096, 16)]
        qual_setup(self.root, self.dossier, probes)
        expected = {
            1: page_fill(0, 1)[4090:4096] + page_fill(1, 1)[0:4],
            2: page_fill(0, 1)[4095:4096] + page_fill(1, 1)[0:1],
            3: page_fill(1, 1)[0:16],
        }
        reports = [(p, p, expected[p]) for p in (1, 2, 3)]
        self.assertEqual(qual_record(self.root, 1, reports),
                         ('pass', 'pass', 'pass'))
        self.assertEqual(qual_allocate(self.root),
                         (1, ((1, 1), (2, 2), (3, 3))))
        # Changing page 1 byte at offset 2 lies inside probes 1 and 3 but not
        # probe 2's right byte is offset 0; the hook marks exactly those.
        body = bytearray(page_fill(1, 1))
        body[2] ^= 0x5A
        with BytesIO(build_hex([(PAGE, bytes(body))])) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        state = json.loads(Path(self.dossier, 'qual-state.json').read_text())
        self.assertEqual(state['events'][-1], {'g': 2, 'p': [1, 3]})
        # Gen-1 receipts for affected probes are stale; probe 2 stays valid.
        self.assertEqual(qual_record(self.root, 1, [
            (1, 1, expected[1]), (2, 2, expected[2]), (3, 3, expected[3])]),
            ('stale', 'pass', 'stale'))

    def test_age_window_future_and_changes_outside_intervals(self):
        probes = [(1, 0, 1)]
        qual_setup(self.root, self.dossier, probes)
        byte1 = page_fill(0, 1)[0:1]
        self.assertEqual(qual_record(self.root, 1, [(1, 1, byte1)]), ('pass',))
        # Revisions on unrelated pages advance generations without touching
        # the check interval.
        for tag, page, expected in ((2, 200, 1), (3, 201, 2), (4, 202, 3)):
            with BytesIO(revision_hex([page], tag=tag)) as source:
                self.assertEqual(publish(self.root, expected, source, lambda: None),
                                 tag)
        # At current 4 the gen-1 receipt is exactly three generations old:
        # over-age (window is C-2..C).
        self.assertEqual(qual_record(self.root, 1, [(1, 1, byte1)]),
                         ('stale',))
        # A future sampling generation is stale even with matching bytes.
        self.assertEqual(qual_record(self.root, 5, [(1, 1, byte1)]),
                         ('stale',))
        # A fresh current-generation receipt passes.
        cur_gen, data = read(self.root, None, 0, 1)
        self.assertEqual(cur_gen, 4)
        self.assertEqual(qual_record(self.root, 4, [(1, 1, data)]), ('pass',))
        self.assertEqual(qual_allocate(self.root), (4, ((1, 1),)))

    def test_gate_record_then_abort_keeps_old_generation_credentials(self):
        qual_setup(self.root, self.dossier, ACCEPT_PROBES)
        b1, b2 = cross_gen1_bytes(), same_gen1_bytes()
        marker = {}

        class Boom(Exception):
            pass

        def at_gate():
            # Another station records gen-1 receipts while the handoff waits.
            marker['status'] = qual_record(
                self.root, 1, [(1, 1, b1), (2, 2, b2)])
            marker['alloc'] = qual_allocate(self.root)
            raise Boom()

        with BytesIO(revision_hex([200], tag=7)) as source:
            with self.assertRaises(Boom):
                publish(self.root, 1, source, at_gate)
        self.assertEqual(marker['status'], ('pass', 'pass'))
        self.assertEqual(marker['alloc'], (1, ((1, 1), (2, 2))))
        self.assertFalse(os.path.exists(os.path.join(self.root, 'pending.json')))
        # Credentials survived the aborted candidate; the old generation stays.
        self.assertEqual(read(self.root, None, 0, 1)[0], 1)
        self.assertEqual(qual_allocate(self.root),
                         (1, ((1, 1), (2, 2))))

    def test_change_history_survives_byte_revert(self):
        qual_setup(self.root, self.dossier, ACCEPT_PROBES)
        b1, b2 = cross_gen1_bytes(), same_gen1_bytes()
        qual_record(self.root, 1, [(1, 1, b1), (2, 2, b2)])
        # Gen 2 changes only the cross-check's right-end byte.
        with BytesIO(build_hex([(PAGE, flipped_page1_body())])) as source:
            publish(self.root, 1, source, lambda: None)
        self.assertEqual(qual_allocate(self.root), (2, None))
        # Gen 3 publishes the original bytes back.
        with BytesIO(build_hex([(PAGE, page_fill(1, 1))])) as source:
            publish(self.root, 2, source, lambda: None)
        # The gen-1 cross-check receipt is still stale because gen 2 changed
        # the interval even though gen 3 restored the exact bytes; the other
        # check's gen-1 receipt remains a pass.
        self.assertEqual(
            qual_record(self.root, 1, [(1, 1, b1), (2, 2, b2)]),
            ('stale', 'pass'))
        state = json.loads(Path(self.dossier, 'qual-state.json').read_text())
        gens = [e['g'] for e in state['events'] if e['p']]
        self.assertIn(2, gens)
        self.assertIn(3, gens)


class QualCrossProcessAcceptanceTests(unittest.TestCase):
    """The exact narrative from the task statement, across real processes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = str(self.base / 'main')
        self.dossier = str(self.base / 'dossier')
        self.worker_dir = self.base / 'workers'
        self.worker_dir.mkdir()
        with BytesIO(full_image_hex(tag=1)) as source:
            self.assertEqual(install(self.root, source), 1)
        qual_setup(self.root, self.dossier, ACCEPT_PROBES)
        self.worker = Worker(self.root)

    def tearDown(self):
        self.worker.cleanup()
        self.tmp.cleanup()

    def _start_gated_publish(self, name, hex_bytes, expected):
        hex_path = self.worker_dir / f'{name}.hex'
        hex_path.write_bytes(hex_bytes)
        gate_dir = self.worker_dir / f'gate-{name}'
        gate_dir.mkdir(exist_ok=True)
        reached = str(gate_dir / 'reached')
        release = str(gate_dir / 'release')
        for marker in (reached, release):
            if os.path.exists(marker):
                os.unlink(marker)
        proc, result_path = self.worker.run(
            {'op': 'publish', 'expected': expected, 'hex_path': str(hex_path),
             'gate': {'reached': reached, 'release': release}}, wait=False)
        return proc, result_path, reached, release

    def test_full_acceptance_narrative(self):
        b1, b2 = cross_gen1_bytes(), same_gen1_bytes()

        # ---- Step 1: a handoff waits; gen-1 receipts are recorded from two
        # different stations by another process; the publisher is killed. ---
        proc, result_path, reached, release_file = self._start_gated_publish(
            'handoff-gen2-unrelated', revision_hex([200], tag=7), 1)
        self.worker.wait_for(reached)
        rec = self.worker.run({'op': 'record', 'generation': 1, 'reports': [
            [1, 1, b1.hex()], [2, 2, b2.hex()]]})
        self.assertEqual(rec.get('statuses'), ['pass', 'pass'], rec)
        at_gate_alloc = self.worker.run({'op': 'allocate'})
        self.assertEqual(at_gate_alloc['generation'], 1)
        self.assertEqual(at_gate_alloc['assignment'], [[1, 1], [2, 2]])
        sizes = self.worker.run({'op': 'size', 'dossier': self.dossier})
        self.assertTrue(sizes['pending'])
        self.assertLessEqual(sizes['root_size'], ROOT_LIMIT)
        self.assertLessEqual(sizes['dossier_size'], DOSSIER_LIMIT)

        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=60)
        self.assertIsNotNone(proc.returncode)

        # First reopen runs rollback; accepted receipts still testify.
        reopened = Worker(self.root)
        try:
            alloc = reopened.run({'op': 'allocate'})
            self.assertEqual(alloc, {'generation': 1,
                                      'assignment': [[1, 1], [2, 2]]})
            sizes = reopened.run({'op': 'size', 'dossier': self.dossier})
            self.assertFalse(sizes['pending'])
            self.assertLessEqual(sizes['dossier_size'], DOSSIER_LIMIT)
        finally:
            reopened.cleanup()

        # ---- Step 2: republish changing only the cross-check right-end
        # byte; kill the publisher the moment gen 2 is readable. -------------
        gen2_hex = build_hex([(PAGE, flipped_page1_body())])
        gen2_path = self.worker_dir / 'gen2-cross-right.hex'
        gen2_path.write_bytes(gen2_hex)
        proc, result_path = self.worker.run(
            {'op': 'publish', 'expected': 1, 'hex_path': str(gen2_path)},
            wait=False)
        wait_generation(self.root, 2)
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=60)

        # Reopen must not release the invalidated gen-1 cross receipt.
        alloc = self.worker.run({'op': 'allocate'})
        self.assertEqual(alloc['generation'], 2)
        self.assertIsNone(alloc['assignment'])
        # New records against the new generation reflect the change too:
        # the gen-1 cross receipt is stale; the untouched check passes.
        rec = self.worker.run({'op': 'record', 'generation': 1, 'reports': [
            [1, 1, b1.hex()], [2, 2, b2.hex()]]})
        self.assertEqual(rec['statuses'], ['stale', 'pass'])

        # ---- Step 3: both checks have fresh pass receipts but from the same
        # station; release must wait for distinct stations. ------------------
        nb1 = cross_gen2_bytes()
        rec = self.worker.run({'op': 'record', 'generation': 2, 'reports': [
            [1, 2, nb1.hex()], [2, 2, b2.hex()]]})
        self.assertEqual(rec['statuses'], ['pass', 'pass'])
        self.assertIsNone(self.worker.run({'op': 'allocate'})['assignment'])
        rec = self.worker.run({'op': 'record', 'generation': 2,
                               'reports': [[2, 3, b2.hex()]]})
        self.assertEqual(rec['statuses'], ['pass'])
        alloc = self.worker.run({'op': 'allocate'})
        self.assertEqual(alloc['generation'], 2)
        self.assertEqual(alloc['assignment'], [[1, 2], [2, 3]])

        # ---- Step 4: next version restores the original bytes.  The gen-1
        # cross-check receipt stays stale; the other check stays usable. ----
        restore = build_hex([(PAGE, page_fill(1, 1))])
        with BytesIO(restore) as source:
            self.assertEqual(publish(self.root, 2, source, lambda: None), 3)
        rec = self.worker.run({'op': 'record', 'generation': 1, 'reports': [
            [1, 1, b1.hex()], [2, 2, b2.hex()]]})
        self.assertEqual(rec['statuses'], ['stale', 'pass'])
        # A fresh gen-3 cross receipt from station 1 completes the matching
        # with the still-valid station-2/3 witnesses of check 2.
        rec = self.worker.run({'op': 'record', 'generation': 3,
                               'reports': [[1, 1, b1.hex()]]})
        self.assertEqual(rec['statuses'], ['pass'])
        alloc = self.worker.run({'op': 'allocate'})
        self.assertEqual(alloc['generation'], 3)
        self.assertEqual(alloc['assignment'], [[1, 1], [2, 2]])
        self.assertLessEqual(directory_size(self.dossier), DOSSIER_LIMIT)
        self.assertLessEqual(directory_size(self.root), ROOT_LIMIT)

    def test_reopen_in_fresh_process_keeps_accepted_receipts(self):
        b1, b2 = cross_gen1_bytes(), same_gen1_bytes()
        rec = self.worker.run({'op': 'record', 'generation': 1, 'reports': [
            [1, 11, b1.hex()], [2, 12, b2.hex()]]})
        self.assertEqual(rec['statuses'], ['pass', 'pass'])
        fresh = Worker(self.root)
        try:
            alloc = fresh.run({'op': 'allocate'})
            self.assertEqual(alloc, {'generation': 1,
                                      'assignment': [[1, 11], [2, 12]]})
            # Duplicate recording from the reopened process is idempotent.
            rec = fresh.run({'op': 'record', 'generation': 1, 'reports': [
                [1, 11, b1.hex()], [2, 12, b2.hex()]]})
            self.assertEqual(rec['statuses'], ['pass', 'pass'])
            state = json.loads(Path(self.dossier, 'qual-state.json').read_text())
            self.assertEqual(len(state['creds']['1']), 1)
            self.assertEqual(len(state['creds']['2']), 1)
        finally:
            fresh.cleanup()

    def test_128_checks_64_pages_allocation_and_read_budget(self):
        # 128 checks: one 32-byte intra-page interval and one 32-byte
        # cross-page interval per revised page 0..63.  The last cross interval
        # reaches inherited page 64 (gen-1 content).
        probes = []
        expected = {}
        for p in range(64):
            probe_a = 2 * p + 1
            probe_b = 2 * p + 2
            probes.append((probe_a, p * PAGE + 100, 32))
            expected[probe_a] = page_fill(p, 2)[100:132]
            probes.append((probe_b, p * PAGE + 4080, 32))
            expected[probe_b] = (
                page_fill(p, 2)[4080:4096]
                + (page_fill(p + 1, 2)[:16] if p < 63
                   else page_fill(64, 1)[:16]))
        self.assertEqual(len(probes), 128)
        # Rebind a fresh dossier/root scenario inside this same store is not
        # allowed, so use a dedicated store for the 128-check table.
        big_root = str(self.base / 'big-main')
        big_dossier = str(self.base / 'big-dossier')
        with BytesIO(full_image_hex(tag=1)) as source:
            install(big_root, source)
        qual_setup(big_root, big_dossier, probes)

        hex_bytes = revision_hex(list(range(64)), tag=2)
        reports = [[probe, probe, expected[probe].hex()]
                    for probe in range(1, 129)]
        worker = Worker(big_root)
        try:
            result = worker.run({'op': 'stress', 'expected': 1,
                                 'hex_hex': hex_bytes.hex(),
                                 'reports': reports,
                                 'dossier': big_dossier})
        finally:
            worker.cleanup()
        self.assertNotIn('error_type', result, result)
        self.assertEqual(result['generation'], 2)
        self.assertEqual(result['current'], 2)
        self.assertEqual(set(result['statuses']), {'pass'})
        assignment = result['assignment']
        self.assertEqual(len(assignment), 128)
        self.assertEqual(assignment, [[p, p] for p in range(1, 129)])
        # The metered window is publish entry -> qual_allocate return.
        self.assertLessEqual(result['budget_total'], BUDGET,
                             f"rchar={result['rchar']} maps={result['maps']}")
        self.assertLessEqual(result['dossier_size'], DOSSIER_LIMIT)
        self.assertLessEqual(result['root_size'], ROOT_LIMIT)
        # A reopened allocation in a fresh process agrees and stays bounded.
        fresh = Worker(big_root)
        try:
            alloc = fresh.run({'op': 'allocate'})
            self.assertEqual(alloc['generation'], 2)
            self.assertEqual(alloc['assignment'],
                             [[p, p] for p in range(1, 129)])
            size = fresh.run({'op': 'size', 'dossier': big_dossier})
            self.assertLessEqual(size['dossier_size'], DOSSIER_LIMIT)
            self.assertLessEqual(size['root_size'], ROOT_LIMIT)
        finally:
            fresh.cleanup()


if __name__ == '__main__':
    unittest.main(verbosity=2)
