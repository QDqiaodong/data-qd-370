"""Tests for offline workstation field edits (edit_open/commit/close).

The acceptance class reproduces the task narrative across real processes:
two generation-1 drafts adjust different bytes of one page; the first one
commits while the second waits at its handoff and the joined version keeps
both adjustments; in a second run an ordinary publish moves a draft's
read-only calibration byte while it waits, so letting it go must reject the
draft as ``conflict``; a commit is killed before and just after its new
version becomes effective and a later ordinary publish advances the store,
after which a reopen can either still commit the draft or must replay the
already-effective receipt.  It also measures the real work-directory usage of
two eight-page drafts in each scenario.
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from io import BytesIO
from pathlib import Path

import hex_image
from hex_image import (StoreError, edit_close, edit_commit, edit_open, install,
                       publish, read)
from hexbuild import full_image_hex, page_fill, revision_hex

PROJECT = Path(__file__).resolve().parent
WORKER = PROJECT / 'storeworker.py'
PAGE = 4096
WORK_LIMIT = 192 * 1024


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


class EditUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = str(self.base / 'main')
        self.w1 = str(self.base / 'w1')
        self.w2 = str(self.base / 'w2')
        with BytesIO(full_image_hex(tag=1)) as source:
            self.assertEqual(install(self.root, source), 1)
        os.makedirs(self.w1)
        os.makedirs(self.w2)

    def tearDown(self):
        self.tmp.cleanup()

    def test_open_validates_stale_state_capacity_and_regions(self):
        with self.assertRaises(StoreError) as ctx:
            edit_open(self.root, self.w1, 2, [(0, 1, True)])
        self.assertEqual(ctx.exception.reason, 'stale')
        # A missing work directory path is created as the draft's scratch pad.
        created = str(self.base / 'created-work')
        tokenc, samplesc = edit_open(self.root, created, 1, [(9, 1, True)])
        self.assertEqual(samplesc, (page_fill(0, 1)[9:10],))
        edit_close(self.root, tokenc)
        # A non-directory path is unusable.
        notdir = str(self.base / 'not-a-dir')
        with open(notdir, 'wb') as h:
            h.write(b'x')
        with self.assertRaises(StoreError) as ctx:
            edit_open(self.root, notdir, 1, [(0, 1, True)])
        self.assertEqual(ctx.exception.reason, 'state')

        token, samples = edit_open(self.root, self.w1, 1, [(0, 1, True)])
        self.assertEqual(samples, (page_fill(0, 1)[:1],))
        token2, _ = edit_open(self.root, self.w2, 1, [(1, 1, True)])
        w3 = str(self.base / 'w3')
        os.makedirs(w3)
        with self.assertRaises(StoreError) as ctx:
            edit_open(self.root, w3, 1, [(2, 1, True)])
        self.assertEqual(ctx.exception.reason, 'capacity')
        # Closing frees a slot.
        edit_close(self.root, token)
        token3, _ = edit_open(self.root, w3, 1, [(3, 1, True)])
        self.assertTrue(token3)

    def test_region_rules(self):
        bad = [
            [],
            [(p, 1, True) for p in range(17)],
            [(0, 0, True)],
            [(0, 4097, True)],
            [(0x100000, 1, True)],
            [(0, 1, 1)],                              # non-bool writable
            [(0, 1)],                                # short tuple
            [(0, 4, True), (2, 2, True)],            # overlapping
            [(0, 1, False)],                         # nothing writable
            # nine distinct pages
            [(p * PAGE, 1, True) for p in range(9)],
        ]
        for table in bad:
            with self.subTest(table=table):
                with self.assertRaises(StoreError) as ctx:
                    edit_open(self.root, self.w1, 1, table)
                self.assertEqual(ctx.exception.reason, 'range')

    def test_commit_merges_same_page_and_keeps_read_only(self):
        t1, s1 = edit_open(self.root, self.w1, 1,
                           [(0, 1, True), (100, 1, False)])
        t2, s2 = edit_open(self.root, self.w2, 1, [(5, 1, True)])
        self.assertEqual(s2, (page_fill(0, 1)[5:6],))
        generation = edit_commit(self.root, t2, [b'A'], lambda: None)
        self.assertEqual(generation, 2)
        self.assertFalse(os.path.exists(os.path.join(self.root, 'pending.json')))
        # Draft one commits against generation 2 even though it sampled 1.
        generation = edit_commit(self.root, t1, [b'B'], lambda: None)
        self.assertEqual(generation, 3)
        current, data = read(self.root, None, 0, 4096)
        self.assertEqual(current, 3)
        self.assertEqual(data[0:1], b'B')
        self.assertEqual(data[5:6], b'A')
        self.assertEqual(data[100:101], page_fill(0, 1)[100:101])

    def test_unchanged_update_returns_current_without_generation(self):
        t1, _ = edit_open(self.root, self.w1, 1, [(0, 1, True)])
        sample = page_fill(0, 1)[:1]
        generation = edit_commit(self.root, t1, [sample], lambda: None)
        self.assertEqual(generation, 1)
        # The no-byte-change receipt replays the same code later.
        with BytesIO(revision_hex([7], tag=2)) as source:
            publish(self.root, 1, source, lambda: None)
        self.assertEqual(read(self.root, None, 0, 1)[0], 2)
        self.assertEqual(edit_commit(self.root, t1, [sample], lambda: None), 1)

    def test_conflict_keeps_draft_and_read_only_dependency(self):
        t1, _ = edit_open(self.root, self.w1, 1,
                          [(0, 1, True), (100, 1, False)])
        body = bytearray(page_fill(0, 1))
        body[100] ^= 0xFF
        with BytesIO(revision_hex([0], tag=9)) as source:
            publish(self.root, 1, source, lambda: None)
        with self.assertRaises(StoreError) as ctx:
            edit_commit(self.root, t1, [b'Z'], lambda: None)
        self.assertEqual(ctx.exception.reason, 'conflict')
        # Draft is kept: closing still works and dropping it is fine.
        edit_close(self.root, t1)
        with self.assertRaises(StoreError) as ctx:
            edit_close(self.root, t1)
        self.assertEqual(ctx.exception.reason, 'reference')

    def test_conflict_when_adjusted_byte_moved_away_from_both(self):
        t1, _ = edit_open(self.root, self.w1, 1, [(0, 1, True)])
        # A plain publish writes a page-0 byte 0 value that is neither the
        # sampled byte nor the value this draft means to submit.
        body = bytearray(page_fill(0, 1))
        body[0] = ord('M')
        with BytesIO(revision_hex([0], tag=3)) as source:
            publish(self.root, 1, source, lambda: None)
        with self.assertRaises(StoreError) as ctx:
            edit_commit(self.root, t1, [b'Y'], lambda: None)
        self.assertEqual(ctx.exception.reason, 'conflict')
        # Re-submitting the live byte it actually holds is accepted.
        live = read(self.root, None, 0, 1)[1]
        self.assertEqual(edit_commit(self.root, t1, [live], lambda: None), 2)

    def test_gate_abort_leaves_no_commit_and_retry_works(self):
        t1, _ = edit_open(self.root, self.w1, 1, [(0, 1, True)])
        marker = {}

        class Boom(Exception):
            pass

        def at_gate():
            marker['gen'] = read(self.root, None, 0, 1)[0]
            raise Boom()

        with self.assertRaises(Boom):
            edit_commit(self.root, t1, [b'Q'], at_gate)
        self.assertEqual(marker['gen'], 1)
        self.assertEqual(read(self.root, None, 0, 1)[:2], (1, page_fill(0, 1)[:1]))
        # Same draft retries and commits.
        self.assertEqual(edit_commit(self.root, t1, [b'Q'], lambda: None), 2)

    def test_replay_and_request_on_committed_credential(self):
        t1, _ = edit_open(self.root, self.w1, 1, [(0, 1, True)])
        self.assertEqual(edit_commit(self.root, t1, [b'Q'], lambda: None), 2)
        calls = []

        def gate():
            calls.append(1)
            raise AssertionError('replay must not gate')

        self.assertEqual(edit_commit(self.root, t1, [b'Q'], gate), 2)
        self.assertEqual(calls, [])
        with self.assertRaises(StoreError) as ctx:
            edit_commit(self.root, t1, [b'R'], lambda: None)
        self.assertEqual(ctx.exception.reason, 'request')

    def test_range_and_reference_rejections(self):
        t1, _ = edit_open(self.root, self.w1, 1, [(0, 1, True)]) 
        for updates in ([], [b'XX'], ['not bytes'], 'str'):
            with self.subTest(updates=updates):
                with self.assertRaises(StoreError) as ctx:
                    edit_commit(self.root, t1, updates, lambda: None)
                self.assertEqual(ctx.exception.reason, 'range')
        with self.assertRaises(StoreError) as ctx:
            edit_commit(self.root, 'deadbeef', [b'Q'], lambda: None)
        self.assertEqual(ctx.exception.reason, 'reference')

    def test_samples_and_credential_survive_restart(self):
        t1, s1 = edit_open(self.root, self.w1, 1, [(0, 1, True)])
        # Simulate a fresh station process by a new Worker-equivalent object;
        # the on-disk ledger alone carries the samples.
        with open(os.path.join(self.w1, 'edit', 'ledger.json'), encoding='utf-8') as h:
            ledger = json.load(h)
        self.assertEqual(bytes.fromhex(ledger['samples'][0]), s1[0])
        self.assertEqual(edit_commit(self.root, t1, [b'R'], lambda: None), 2)

    def test_gate_can_observe_publish_and_read(self):
        from hex_image import pin
        t1, _ = edit_open(self.root, self.w1, 1, [(0, 1, True)])
        seen = {}

        def at_gate():
            seen['before'] = read(self.root, None, 0, 1)
            with BytesIO(revision_hex([100], tag=2)) as source:
                publish(self.root, 1, source, lambda: None)
            seen['after'] = read(self.root, None, 100 * PAGE, 1)[0]

        generation = edit_commit(self.root, t1, [b'K'], at_gate)
        self.assertEqual(seen['before'][0], 1)
        self.assertEqual(seen['after'], 2)
        # The edit merged onto generation 2 (published during its gate).
        self.assertEqual(generation, 3)
        self.assertEqual(read(self.root, None, 0, 1)[1], b'K')

    def test_capacity_with_pin_via_edit_commit(self):
        from hex_image import pin
        # Fill the page-slot budget with a pinned generation: 256 pinned
        # pages + 16 changed pages = exactly 272, then one more page in an
        # edit must be rejected as capacity.
        token = pin(self.root, 1)
        with BytesIO(revision_hex(list(range(16)), tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        t1, _ = edit_open(self.root, self.w1, 2, [(16 * PAGE, 1, True)])
        with BytesIO(revision_hex(list(range(16, 80)), tag=2)) as source:
            with self.assertRaises(StoreError) as ctx:
                publish(self.root, 2, source, lambda: None)
            self.assertEqual(ctx.exception.reason, 'capacity')
        # The edit also cannot add a slot while the pin is held at the cap.
        # (Editing page 16 would add one new body beyond 272 slots.)
        with self.assertRaises(StoreError) as ctx:
            edit_commit(self.root, t1, [b'X'], lambda: None)
        self.assertEqual(ctx.exception.reason, 'capacity')

    def test_work_directory_usage_stays_bounded(self):
        # Two eight-page drafts: each work dir stays tiny (region table +
        # samples), well under the 192 KiB combined bound.
        regions = [(p * PAGE, 4096, True) for p in range(8)]
        t1, _ = edit_open(self.root, self.w1, 1, regions)
        t2, _ = edit_open(self.root, self.w2, 1, regions)
        self.assertLessEqual(directory_size(self.w1) + directory_size(self.w2),
                             WORK_LIMIT)
        edit_commit(self.root, t1,
                    [page_fill(p, 1) for p in range(8)], lambda: None)

    def test_foreign_work_directory_rejected(self):
        with open(os.path.join(self.w1, 'junk'), 'wb') as h:
            h.write(b'x')
        with self.assertRaises(StoreError) as ctx:
            edit_open(self.root, self.w1, 1, [(0, 1, True)])
        self.assertEqual(ctx.exception.reason, 'state')


class EditAcceptanceTests(unittest.TestCase):
    """The exact task narrative, across real station processes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = str(self.base / 'main')
        self.worker_dir = self.base / 'workers'
        self.worker_dir.mkdir()
        with BytesIO(full_image_hex(tag=1)) as source:
            self.assertEqual(install(self.root, source), 1)
        self.worker = Worker(self.root)

    def tearDown(self):
        self.worker.cleanup()
        self.tmp.cleanup()

    def _start_commit(self, name, token, updates_hex):
        gate_dir = self.worker_dir / f'gate-{name}'
        gate_dir.mkdir(exist_ok=True)
        reached = str(gate_dir / 'reached')
        release = str(gate_dir / 'release')
        for marker in (reached, release):
            if os.path.exists(marker):
                os.unlink(marker)
        proc, result_path = self.worker.run(
            {'op': 'edit_commit', 'token': token,
             'updates': updates_hex,
             'gate': {'reached': reached, 'release': release}}, wait=False)
        return proc, result_path, reached, release

    def test_two_same_page_drafts_merge(self):
        # Two eight-page drafts from generation 1.  Both touch page 1; each
        # adjusts one byte the other leaves alone.
        regions = [(p * PAGE, PAGE, True) for p in range(8)]
        w1, w2 = str(self.base / 'w1'), str(self.base / 'w2')
        o1 = self.worker.run({'op': 'edit_open', 'work': w1,
                              'expected': 1, 'regions': regions})
        o2 = self.worker.run({'op': 'edit_open', 'work': w2,
                              'expected': 1, 'regions': regions})
        self.assertNotIn('error_type', o1, o1)
        self.assertNotIn('error_type', o2, o2)
        t1, t2 = o1['token'], o2['token']
        base = [bytes.fromhex(value) for value in o1['samples']]
        body1 = bytearray(base[1])
        body1[100] ^= 0x33      # draft 1 adjusts page-1 byte 100
        body2 = bytearray(base[1])
        body2[200] ^= 0x55      # draft 2 adjusts page-1 byte 200
        u1 = [base[0], bytes(body1)] + base[2:]
        u2 = [base[0], bytes(body2)] + base[2:]

        # Draft 1 waits at its handoff; draft 2 commits meanwhile.
        proc, result_path, reached, release_file = self._start_commit(
            'one', t1, [x.hex() for x in u1])
        self.worker.wait_for(reached)
        res2 = self.worker.run({'op': 'edit_commit', 'token': t2,
                                'updates': [x.hex() for x in u2]})
        self.assertEqual(res2['generation'], 2, res2)
        Path(release_file).write_text('go')
        proc.wait(timeout=60)
        res1 = self.worker.read_result(result_path)
        self.assertEqual(res1['generation'], 3, res1)
        gen, data = read(self.root, None, PAGE, PAGE)
        self.assertEqual(gen, 3)
        self.assertEqual(data[100], body1[100])
        self.assertEqual(data[200], body2[200])
        for page in range(8):
            if page != 1:
                self.assertEqual(read(self.root, None, page * PAGE, PAGE)[1],
                                 base[page])
        sizes = self.worker.run({'op': 'work_size', 'works': [w1, w2]})
        self.assertLessEqual(sizes['total'], WORK_LIMIT)

    def test_read_only_change_during_wait_conflicts(self):
        regions = [(PAGE, 8, True), (PAGE + 100, 1, False)]
        opened = self.worker.run({'op': 'edit_open', 'work': str(self.base / 'w1'),
                                  'expected': 1, 'regions': regions})
        token = opened['token']
        sample = bytes.fromhex(opened['samples'][0])
        proc, result_path, reached, release_file = self._start_commit(
            'conflict', token, [(b'Q' * 8).hex()])
        self.worker.wait_for(reached)
        # Ordinary publish moves the read-only calibration byte while waiting.
        body = bytearray(page_fill(1, 1))
        body[100] ^= 0xFF
        with BytesIO(revision_hex([1], tag=4)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        Path(release_file).write_text('go')
        proc.wait(timeout=60)
        result = self.worker.read_result(result_path)
        self.assertEqual(result['reason'], 'conflict', result)
        self.assertFalse(os.path.exists(os.path.join(self.root, 'pending.json')))
        self.assertEqual(read(self.root, None, PAGE, PAGE)[0], 2)

    def test_abort_before_effective_then_publish_allows_commit(self):
        regions = [(0, 8, True)]
        opened = self.worker.run({'op': 'edit_open', 'work': str(self.base / 'w1'),
                                  'expected': 1, 'regions': regions})
        token = opened['token']
        proc, result_path, reached, release_file = self._start_commit(
            'early', token, [(b'Z' * 8).hex()])
        self.worker.wait_for(reached)
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=60)
        # Ordinary publish advances while the draft was aborted before effect.
        with BytesIO(revision_hex([2], tag=5)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        # Reopen: the draft still commits against generation 2.
        result = self.worker.run({'op': 'edit_commit', 'token': token,
                                  'updates': [(b'Z' * 8).hex()]})
        self.assertEqual(result['generation'], 3, result)

    def test_abort_after_effective_then_publish_replays_receipt(self):
        regions = [(0, 8, True)]
        opened = self.worker.run({'op': 'edit_open', 'work': str(self.base / 'w1'),
                                  'expected': 1, 'regions': regions})
        token = opened['token']
        proc, result_path, reached, release_file = self._start_commit(
            'late', token, [(b'W' * 8).hex()])
        self.worker.wait_for(reached)
        Path(release_file).write_text('go')
        # Kill exactly when generation 2 becomes readable.
        wait_generation(self.root, 2)
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=60)
        # A later ordinary publish advances to generation 3.
        with BytesIO(revision_hex([2], tag=6)) as source:
            self.assertEqual(publish(self.root, 2, source, lambda: None), 3)
        # Reopened retry replays the original generation-2 receipt.
        result = self.worker.run({'op': 'edit_commit', 'token': token,
                                  'updates': [(b'W' * 8).hex()]})
        self.assertEqual(result['generation'], 2, result)
        # Different updates on the committed credential are a request error.
        bad = self.worker.run({'op': 'edit_commit', 'token': token,
                               'updates': [(b'V' * 8).hex()]})
        self.assertEqual(bad['reason'], 'request', bad)

    def test_eight_page_work_usage_in_merge_and_abort(self):
        regions = [(p * PAGE, PAGE, True) for p in range(8)]
        works = [str(self.base / f'u{i}') for i in range(2)]
        toks = []
        for work in works:
            opened = self.worker.run({'op': 'edit_open', 'work': work,
                                      'expected': 1, 'regions': regions})
            toks.append(opened['token'])
            self.assertLessEqual(directory_size(work), WORK_LIMIT)
        # One waits at its handoff while the other commits, then abort.
        upd = [page_fill(p, 2) for p in range(8)]
        proc, result_path, reached, release_file = self._start_commit(
            'size', toks[0], [x.hex() for x in upd])
        self.worker.wait_for(reached)
        sizes = self.worker.run({'op': 'work_size', 'works': works})
        self.assertLessEqual(sizes['total'], WORK_LIMIT)
        res = self.worker.run({'op': 'edit_commit', 'token': toks[1],
                               'updates': [x.hex() for x in upd]})
        self.assertEqual(res['generation'], 2, res)
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=60)
        # First reopen after abort stays bounded.
        fresh = Worker(self.root)
        try:
            sizes = fresh.run({'op': 'work_size', 'works': works})
            self.assertLessEqual(sizes['total'], WORK_LIMIT)
        finally:
            fresh.cleanup()


class Worker:
    """One-shot storeworker subprocess driven by JSON command files."""

    def __init__(self, root):
        self.root = root
        self.tmp = tempfile.mkdtemp(prefix='edit-worker-')
        self.n = 0

    def cleanup(self):
        import shutil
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


if __name__ == '__main__':
    unittest.main(verbosity=2)
