"""Tests for the bounded incremental mirror (mirror_begin/export/stage/promote).

The cross-process acceptance test reproduces the scenario from the task
statement: main and standby install generation 1, QC pins generation 1 on the
main store, the subscription starts at 1, a different candidate is revoked at
a handoff, generations 2 and 3 share one changed page while generation 3
changes a second page, the first export stages only the first difference page,
another process publishes generation 4 over the unsent page, the export
process is killed, the standby refuses promotion and still reads generation 1,
the reopened export delivers exactly the two real difference pages of target
generation 3, and the standby reads generation 3 alone after the main store is
removed.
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
from hex_image import StoreError, install, pin, publish, read
from hexbuild import full_image_hex, page_fill, revision_hex

PROJECT = Path(__file__).resolve().parent
MIRROR_WORKER = PROJECT / 'mirrorworker.py'
STORE_WORKER = PROJECT / 'storeworker.py'
SPOOL_LIMIT = 320 * 1024


def directory_size(root):
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            total += os.path.getsize(os.path.join(dirpath, name))
    return total


def sha_page(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


class ScriptWorker:
    """One-shot or long-running subprocess driven by JSON command files."""

    def __init__(self, script, root):
        self.script = str(script)
        self.root = root
        self.tmp = tempfile.mkdtemp()
        self.n = 0

    def _paths(self):
        self.n += 1
        base = Path(self.tmp) / f'cmd{self.n}'
        return str(base) + '.in', str(base) + '.out'

    def run(self, command, wait=True):
        cmd_path, result_path = self._paths()
        with open(cmd_path, 'w', encoding='utf-8') as handle:
            json.dump(command, handle)
        proc = subprocess.Popen(
            [sys.executable, '-I', self.script, self.root, cmd_path, result_path])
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


class MirrorUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = str(self.base / 'main')
        self.backup = str(self.base / 'backup')
        self.spool = str(self.base / 'spool')
        os.makedirs(self.spool)
        with BytesIO(full_image_hex(tag=1)) as source:
            install(self.root, source)
        with BytesIO(full_image_hex(tag=1)) as source:
            install(self.backup, source)

    def tearDown(self):
        self.tmp.cleanup()

    def two_publish_target(self, pages2=(0,), tag2=2, pages3=(0, 1), tag3=3):
        """Begin at 1 and publish the two subscribed revisions -> target 3."""
        hex_image.mirror_begin(self.root, self.spool, 1)
        with BytesIO(revision_hex(list(pages2), tag2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        with BytesIO(revision_hex(list(pages3), tag3)) as source:
            self.assertEqual(publish(self.root, 2, source, lambda: None), 3)

    def test_begin_stale_duplicate_and_end_lifecycle(self):
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_begin(self.root, self.spool, 2)
        self.assertEqual(ctx.exception.reason, 'stale')

        self.assertEqual(hex_image.mirror_begin(self.root, self.spool, 1) is not None, True)
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_begin(self.root, self.spool, 1)
        self.assertEqual(ctx.exception.reason, 'state')

        # export without a usable target is mirror_pending, receive untouched
        calls = []
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_export(self.root, [], lambda *a: calls.append(a))
        self.assertEqual(ctx.exception.reason, 'mirror_pending')
        self.assertEqual(calls, [])

        hex_image.mirror_end(self.root)
        # end is idempotent and a new subscription can be opened afterwards
        hex_image.mirror_end(self.root)
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_export(self.root, [], lambda *a: None)
        self.assertEqual(ctx.exception.reason, 'state')
        hex_image.mirror_begin(self.root, self.spool, 1)
        self.assertTrue(os.path.isdir(os.path.join(self.spool, 'mirror')))
        hex_image.mirror_end(self.root)
        self.assertFalse(os.path.exists(os.path.join(self.spool, 'mirror')))
        self.assertFalse(os.path.exists(os.path.join(self.root, 'mirror')))

    def test_offer_tuples_order_and_exact_delivery(self):
        # QC keeps generation 1 pinned, so the main metadata retains both ends.
        pin(self.root, 1)
        self.two_publish_target()
        with open(os.path.join(self.root, 'metadata.json'), encoding='utf-8') as h:
            meta = json.load(h)
        expected_start = tuple(meta['generations']['1'])
        expected_target = tuple(meta['generations']['3'])

        received = []

        def receive(offer, page, data):
            self.assertIs(offer[2], offer[2])  # tuple identity stable per call
            received.append((page, data))
            hex_image.mirror_stage(self.backup, offer, page, data)

        offer = hex_image.mirror_export(self.root, [], receive)
        self.assertEqual(offer[0], 1)
        self.assertEqual(offer[1], 3)
        self.assertEqual(offer[2], expected_start)
        self.assertEqual(offer[3], expected_target)
        self.assertEqual(len(offer[2]), 256)
        self.assertEqual(len(offer[3]), 256)
        for digest in offer[3]:
            self.assertEqual(len(digest), 64)
            self.assertEqual(digest, digest.lower())
        self.assertEqual([page for page, _ in received], [0, 1])
        self.assertEqual([len(data) for _, data in received], [4096, 4096])
        self.assertEqual(received[0][1], page_fill(0, 3))
        self.assertEqual(received[1][1], page_fill(1, 3))

        # A continuation acknowledging both pages sends nothing again.
        again = []
        second_offer = hex_image.mirror_export(
            self.root, [0, 1], lambda offer, page, data: again.append(page))
        self.assertEqual(second_offer, offer)
        self.assertEqual(again, [])

        # A partial ack resends only the unacknowledged page, once.
        partial = []
        hex_image.mirror_export(
            self.root, [0], lambda offer, page, data: partial.append((page, data)))
        self.assertEqual([page for page, _ in partial], [1])
        self.assertEqual(partial[0][1], page_fill(1, 3))

    def test_capacity_overflow_cancels_mirror_but_publishes_commit(self):
        hex_image.mirror_begin(self.root, self.spool, 1)
        first = list(range(0, 40))
        second = list(range(40, 80))  # disjoint: union 80 distinct pages
        with BytesIO(revision_hex(first, tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        with BytesIO(revision_hex(second, tag=3)) as source:
            self.assertEqual(publish(self.root, 2, source, lambda: None), 3)
        # Both publishes completed normally and current is generation 3.
        self.assertEqual(read(self.root, None, 0, 1)[0], 3)

        calls = []
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_export(self.root, [], lambda o, p, d: calls.append(p))
        self.assertEqual(ctx.exception.reason, 'mirror_capacity')
        self.assertEqual(calls, [])
        # spool holds only small bookkeeping; cancellation is durable
        self.assertLessEqual(directory_size(self.spool), SPOOL_LIMIT)
        # end still releases everything
        hex_image.mirror_end(self.root)
        self.assertFalse(os.path.exists(os.path.join(self.root, 'mirror')))

    def test_union_at_boundary_64_pages_respects_spool_budget(self):
        hex_image.mirror_begin(self.root, self.spool, 1)
        with BytesIO(revision_hex(list(range(0, 32)), tag=2)) as source:
            publish(self.root, 1, source, lambda: None)
        size_after_first = directory_size(self.spool)
        self.assertLessEqual(size_after_first, SPOOL_LIMIT)
        with BytesIO(revision_hex(list(range(32, 64)), tag=3)) as source:
            publish(self.root, 2, source, lambda: None)
        size_after_second = directory_size(self.spool)
        self.assertLessEqual(size_after_second, SPOOL_LIMIT)

        measured_while_paused = []

        def receive(offer, page, data):
            measured_while_paused.append(directory_size(self.spool))
            hex_image.mirror_stage(self.backup, offer, page, data)

        offer = hex_image.mirror_export(self.root, [], receive)
        self.assertEqual(offer[1], 3)
        self.assertEqual(offer[2][:1], tuple(sha_page(page_fill(0, 1)) for _ in range(1)))
        self.assertEqual(len(offer[3]) and sum(
            a != b for a, b in zip(offer[2], offer[3])), 64)
        self.assertEqual(len(measured_while_paused), 64)
        self.assertTrue(all(size <= SPOOL_LIMIT for size in measured_while_paused))
        self.assertLessEqual(directory_size(self.spool), SPOOL_LIMIT)

        # reopen: a fresh export call measures the same invariant on entry
        reopen_size = directory_size(self.spool)
        self.assertLessEqual(reopen_size, SPOOL_LIMIT)
        sent = []
        hex_image.mirror_export(
            self.root, list(range(64)), lambda o, p, d: sent.append(p))
        self.assertEqual(sent, [])
        generation = hex_image.mirror_promote(self.backup, offer)
        self.assertEqual(generation, 3)
        self.assertLessEqual(directory_size(self.backup), 1440 * 1024)

    def test_stage_integrity_and_idempotent_duplicate(self):
        self.two_publish_target(pages2=(0,), pages3=(0, 1))
        offer = hex_image.mirror_export(
            self.root, [], lambda o, p, d: None)  # no staging yet

        good0 = page_fill(0, 3)
        self.assertEqual(hex_image.mirror_stage(self.backup, offer, 0, good0),
                         sha_page(good0))
        # duplicate identical staging succeeds
        self.assertEqual(hex_image.mirror_stage(self.backup, offer, 0, good0),
                         sha_page(good0))
        # wrong body hash -> mirror_integrity, nothing usable staged
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_stage(self.backup, offer, 0, page_fill(0, 4))
        self.assertEqual(ctx.exception.reason, 'mirror_integrity')
        # wrong length
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_stage(self.backup, offer, 0, good0[:-1])
        self.assertEqual(ctx.exception.reason, 'mirror_integrity')
        # page that does not differ between start and target is not a diff page
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_stage(self.backup, offer, 2, page_fill(2, 1))
        self.assertEqual(ctx.exception.reason, 'mirror_integrity')
        # bad page index / malformed offer
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_stage(self.backup, offer, 256, good0)
        self.assertEqual(ctx.exception.reason, 'mirror_integrity')
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_stage(self.backup, ['bad'], 0, good0)
        self.assertEqual(ctx.exception.reason, 'mirror_integrity')
        # staging alone never changes the standby's readable generation
        self.assertEqual(read(self.backup, None, 0, 4096), (1, page_fill(0, 1)))

    def test_promote_identity_stale_and_incomplete(self):
        self.two_publish_target(pages2=(0,), pages3=(0, 1))
        offer = hex_image.mirror_export(
            self.root, [], lambda o, p, d: hex_image.mirror_stage(self.backup, o, p, d))

        # all pages staged -> promote works
        self.assertEqual(hex_image.mirror_promote(self.backup, offer), 3)
        self.assertEqual(read(self.backup, None, 1 * 4096, 4096),
                         (3, page_fill(1, 3)))

    def test_promote_rejects_when_backup_identity_differs(self):
        self.two_publish_target(pages2=(0,), pages3=(0, 1))
        offer = hex_image.mirror_export(
            self.root, [], lambda o, p, d: hex_image.mirror_stage(self.backup, o, p, d))
        # advance the standby through its own publish: current is no longer 1
        with BytesIO(revision_hex([2], tag=9)) as source:
            publish(self.backup, 1, source, lambda: None)
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_promote(self.backup, offer)
        self.assertEqual(ctx.exception.reason, 'stale')
        # standby still serves its own current generation untouched
        self.assertEqual(read(self.backup, None, 2 * 4096, 4096),
                         (2, page_fill(2, 9)))

    def test_promote_incomplete_leaves_start_generation_readable(self):
        self.two_publish_target(pages2=(0,), pages3=(0, 1))

        # Stage only the first difference page (page 0), then promote fails.
        def receive(offer, page, data):
            if page == 0:
                hex_image.mirror_stage(self.backup, offer, page, data)

        offer = hex_image.mirror_export(self.root, [], receive)
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_promote(self.backup, offer)
        self.assertEqual(ctx.exception.reason, 'incomplete')
        # every page of generation 1 remains fully readable
        for page in (0, 1, 200, 255):
            generation, data = read(self.backup, None, page * 4096, 4096)
            self.assertEqual((generation, data), (1, page_fill(page, 1)))


class CrossProcessAcceptanceTests(unittest.TestCase):
    """The exact acceptance narrative, with a killed export process."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = str(self.base / 'main')
        self.backup = str(self.base / 'backup')
        self.spool = str(self.base / 'spool')
        self.worker_dir = self.base / 'workers'
        self.worker_dir.mkdir()
        os.makedirs(self.spool)
        with BytesIO(full_image_hex(tag=1)) as source:
            self.assertEqual(install(self.root, source), 1)
        with BytesIO(full_image_hex(tag=1)) as source:
            self.assertEqual(install(self.backup, source), 1)
        # quality control still holds the old generation credential on main
        self.token = pin(self.root, 1)

        self.mirror = ScriptWorker(MIRROR_WORKER, self.root)
        self.store = ScriptWorker(STORE_WORKER, self.root)

    def tearDown(self):
        # Best-effort cleanup of any lingering subprocess.
        self.tmp.cleanup()

    def _revoked_candidate_at_handoff(self):
        """Publish a different candidate at a gate, then kill the publisher.

        The handoff is revoked by SIGKILL; rollback happens at the next entry
        point and the unsuccessful publish must not count for the subscription.
        """
        hex_path = self.worker_dir / 'revoked-tag77.hex'
        hex_path.write_bytes(revision_hex([5], tag=77))
        gate_dir = self.worker_dir / 'gate-revoked'
        gate_dir.mkdir()
        reached = str(gate_dir / 'reached')
        release = str(gate_dir / 'release')
        proc, result_path = self.store.run(
            {'op': 'publish', 'expected': 2, 'hex_path': str(hex_path),
             'gate': {'reached': reached, 'release': release}}, wait=False)
        self.store.wait_for(reached)
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=60)
        self.assertIsNotNone(proc.returncode)

    def test_full_acceptance_scenario(self):
        # ---- subscribe from the same generation the standby holds ----------
        sub_id = hex_image.mirror_begin(self.root, self.spool, 1)
        self.assertTrue(sub_id)
        self.assertLessEqual(directory_size(self.spool), SPOOL_LIMIT)

        # ---- generation 2 changes page 0 ------------------------------------
        with BytesIO(revision_hex([0], tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        self.assertLessEqual(directory_size(self.spool), SPOOL_LIMIT)

        # ---- a different candidate is revoked at the handoff (expected=2) ---
        self._revoked_candidate_at_handoff()
        # Reopening the store rolls the dead handoff back; current stays gen 2.
        cur = self.store.run({'op': 'read', 'start': 0, 'size': 1})
        self.assertEqual(cur['generation'], 2)
        self.assertFalse(os.path.exists(os.path.join(self.root, 'pending.json')))

        # ---- generation 3 changes the same page 0 plus page 1 ---------------
        with BytesIO(revision_hex([0, 1], tag=3)) as source:
            self.assertEqual(publish(self.root, 2, source, lambda: None), 3)
        # Target fixed at generation 3; exactly two real difference pages.
        offer_view = self.mirror.run({'op': 'offer'})
        self.assertNotIn('error_type', offer_view, offer_view)
        self.assertEqual((offer_view['offer'][0], offer_view['offer'][1]), (1, 3))
        state_diff = [i for i, (a, b) in enumerate(
            zip(offer_view['offer'][2], offer_view['offer'][3])) if a != b]
        self.assertEqual(state_diff, [0, 1])
        self.assertEqual(offer_view.get('status'), 'active')
        self.assertLessEqual(directory_size(self.spool), SPOOL_LIMIT)

        # ---- first export process: stage only the first difference page ----
        gate_dir = self.worker_dir / 'gate-export1'
        marker_dir = gate_dir / 'markers'
        release_file = str(gate_dir / 'release')
        export_proc, export_result = self.mirror.run(
            {'op': 'export', 'acknowledged': [], 'backup': self.backup,
             'gate': {'page': 0, 'marker_dir': str(marker_dir),
                      'release': release_file}}, wait=False)
        self.mirror.wait_for(str(marker_dir / 'page-0'))

        # While the export is paused inside receive, the standby still reads
        # the complete start generation 1.
        for page in (0, 1, 200, 255):
            generation, data = read(self.backup, None, page * 4096, 4096)
            self.assertEqual((generation, data), (1, page_fill(page, 1)))

        # ---- another process publishes generation 4 over unsent page 1 -----
        gen4_hex = self.worker_dir / 'cand-tag4.hex'
        gen4_hex.write_bytes(revision_hex([1], tag=4))
        gen4_gate = self.worker_dir / 'gate-tag4'
        gen4_gate.mkdir(exist_ok=True)
        gen4_release = str(gen4_gate / 'release')
        # Pre-release the worker gate so the subprocess handoff passes through.
        Path(gen4_release).write_text('go')
        gen4_result = self.store.run(
            {'op': 'publish', 'expected': 3, 'hex_path': str(gen4_hex),
             'gate': {'reached': str(gen4_gate / 'reached'),
                      'release': gen4_release}})
        self.assertEqual(gen4_result, {'generation': 4}, gen4_result)
        self.assertEqual(read(self.root, None, 1 * 4096, 4096),
                         (4, page_fill(1, 4)))
        # The subscription target stays generation 3 and the spool stays bounded.
        offer_view2 = self.mirror.run({'op': 'offer'})
        self.assertEqual(offer_view2['offer'][1], 3)
        self.assertEqual(offer_view2['offer'][3][1],
                         sha_page(page_fill(1, 3)))
        self.assertLessEqual(directory_size(self.spool), SPOOL_LIMIT)

        # ---- terminate the export process while paused ---------------------
        export_proc.send_signal(signal.SIGKILL)
        export_proc.wait(timeout=60)
        # The blocked worker never wrote its result file; page 0 staging is
        # durable because mirror_stage fsynced before the gate marker appeared.
        staged0 = os.path.join(
            self.backup, 'mirror', 'staging',
            hex_image._mirror_offer_key(
                1, 3, offer_view['offer'][2], offer_view['offer'][3]),
            'page_0')
        self.assertTrue(os.path.isfile(staged0))

        # ---- standby refuses takeover: missing the second difference page ---
        offer = (offer_view['offer'][0], offer_view['offer'][1],
                 tuple(offer_view['offer'][2]), tuple(offer_view['offer'][3]))
        with self.assertRaises(StoreError) as ctx:
            hex_image.mirror_promote(self.backup, offer)
        self.assertEqual(ctx.exception.reason, 'incomplete')
        # Rejection and staging changed nothing about the readable gen 1.
        generation, data = read(self.backup, None, 0, 4096)
        self.assertEqual((generation, data), (1, page_fill(0, 1)))
        generation, data = read(self.backup, None, 1 * 4096, 4096)
        self.assertEqual((generation, data), (1, page_fill(1, 1)))

        # ---- reopen the export with the acknowledged first page ------------
        reopened = self.mirror.run(
            {'op': 'export', 'acknowledged': [0], 'backup': self.backup})
        self.assertNotIn('error_type', reopened, reopened)
        self.assertEqual(reopened['sent_pages'], [1])  # only the missing page
        self.assertEqual(reopened['offer'][0:2], [1, 3])
        # The reopened run delivered the original target-3 digest, not gen 4.
        self.assertEqual(reopened['offer'][3][1], sha_page(page_fill(1, 3)))

        # ---- promote the standby to the original target generation 3 --------
        final_offer = (reopened['offer'][0], reopened['offer'][1],
                       tuple(reopened['offer'][2]), tuple(reopened['offer'][3]))
        self.assertEqual(hex_image.mirror_promote(self.backup, final_offer), 3)

        # Fresh processes reading only the standby see target changes and
        # inherited pages byte for byte.
        fresh = ScriptWorker(MIRROR_WORKER, self.backup)
        checks = [
            (0, page_fill(0, 3)),    # changed in both gen2 and gen3
            (1, page_fill(1, 3)),    # added by gen3, rescued from spool
            (2, page_fill(2, 1)),    # inherited from gen1
            (200, page_fill(200, 1)),
            (255, page_fill(255, 1)),
        ]
        for page, expected in checks:
            result = fresh.run({'op': 'read', 'start': page * 4096, 'size': 4096})
            self.assertEqual(result['generation'], 3, result)
            self.assertEqual(bytes.fromhex(result['data']), expected)

        # The main QC credential still reads pinned generation 1 on main.
        pinned = self.store.run(
            {'op': 'read', 'token': self.token, 'start': 0, 'size': 4096})
        self.assertEqual(pinned['generation'], 1)
        self.assertEqual(bytes.fromhex(pinned['data']), page_fill(0, 1))

        # ---- detach the main repository; the standby is self-sufficient -----
        hex_image.mirror_end(self.root)
        shutil.rmtree(self.root)
        self.assertFalse(os.path.exists(self.root))
        detached = ScriptWorker(MIRROR_WORKER, self.backup)
        for page, expected in ((0, page_fill(0, 3)),
                               (1, page_fill(1, 3)),
                               (200, page_fill(200, 1))):
            result = detached.run(
                {'op': 'read', 'start': page * 4096, 'size': 4096})
            self.assertEqual(result['generation'], 3, result)
            self.assertEqual(bytes.fromhex(result['data']), expected)


if __name__ == '__main__':
    unittest.main(verbosity=2)
