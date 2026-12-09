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
from hex_image import HexError, StoreError, install, pin, publish, read, release
from hexbuild import (build_hex, full_image_hex, page_fill, revision_hex)

PROJECT = Path(__file__).resolve().parent
WORKER = PROJECT / 'storeworker.py'
BUDGET = 1440 * 1024


def directory_size(root):
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            total += os.path.getsize(os.path.join(dirpath, name))
    return total


def expected_bytes(tag, indices):
    return b''.join(page_fill(p, tag) for p in indices)


class Worker:
    """One-shot subprocess returning its JSON result."""

    def __init__(self, root):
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


class StoreUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def install_gen1(self):
        with BytesIO(full_image_hex(tag=1)) as source:
            self.assertEqual(install(self.root, source), 1)

    def test_install_and_read_full_generation(self):
        self.install_gen1()
        generation, data = read(self.root, None, 0, 4096)
        self.assertEqual((generation, data), (1, page_fill(0, 1)))
        generation, data = read(self.root, None, 100, 16)
        self.assertEqual(generation, 1)
        self.assertEqual(data, page_fill(0, 1)[100:116])
        # last page tail
        generation, data = read(self.root, None, 0xffff0, 16)
        self.assertEqual((generation, data), (1, page_fill(255, 1)[0xff0:0x1000]))

    def test_install_rejects_non_empty_store_and_bad_hex(self):
        self.install_gen1()
        with BytesIO(full_image_hex(tag=2)) as source:
            with self.assertRaises(StoreError) as ctx:
                install(self.root, source)
        self.assertEqual(ctx.exception.reason, 'state')
        root2 = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(root2))
        # parser errors are reused unchanged
        with BytesIO(b':0100000001FF\n') as source:
            with self.assertRaises(HexError):
                install(root2, source)
        # incomplete cover
        with BytesIO(revision_hex([0], tag=1)) as source:
            with self.assertRaises(HexError):
                install(root2, source)
        self.assertFalse(os.path.exists(os.path.join(root2, 'metadata.json')))

    def test_install_rejects_bytes_outside_window_and_partial_page(self):
        root2 = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(root2))
        bad_window = revision_hex([0], 1)
        bad_window = bad_window.replace(b':00000001FF', b'')
        bad_window += build_hex([(0x100000, b'X')]) + b':00000001FF\n'
        with BytesIO(bad_window) as source:
            with self.assertRaises(HexError):
                install(root2, source)
        root3 = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(root3))
        partial = build_hex([(0, b'A' * 100)])
        with BytesIO(partial) as source:
            with self.assertRaises(HexError):
                install(root3, source)

    def test_pin_release_and_credential_lifecycle(self):
        self.install_gen1()
        token = pin(self.root, 1)
        self.assertEqual(pin(self.root, 1), token)  # same credential reused
        generation, data = read(self.root, token, 0, 8)
        self.assertEqual(generation, 1)
        with self.assertRaises(StoreError) as ctx:
            pin(self.root, 2)
        self.assertEqual(ctx.exception.reason, 'stale')
        with self.assertRaises(StoreError) as ctx:
            read(self.root, 'deadbeef', 0, 8)
        self.assertEqual(ctx.exception.reason, 'reference')
        release(self.root, token)
        with self.assertRaises(StoreError) as ctx:
            read(self.root, token, 0, 8)
        self.assertEqual(ctx.exception.reason, 'reference')
        with self.assertRaises(StoreError) as ctx:
            release(self.root, token)
        self.assertEqual(ctx.exception.reason, 'reference')

    def test_publish_basic_handoff_and_page_inheritance(self):
        self.install_gen1()
        pages = list(range(0, 16))
        marker = {}

        def at_gate():
            # inside the handoff the old generation is still the only view
            generation, data = read(self.root, None, 0, 4096)
            marker['gate'] = (generation, data)
            self.assertEqual(directory_size(self.root) <= BUDGET, True)

        with BytesIO(revision_hex(pages, tag=2)) as source:
            new_generation = publish(self.root, 1, source, at_gate)
        self.assertEqual(new_generation, 2)
        self.assertEqual(marker['gate'], (1, page_fill(0, 1)))
        generation, data = read(self.root, None, 0, 4096)
        self.assertEqual((generation, data), (2, page_fill(0, 2)))
        # untouched page is inherited byte for byte
        generation, data = read(self.root, None, 200 * 4096, 4096)
        self.assertEqual((generation, data), (2, page_fill(200, 1)))
        # no reference pinned: old generation is gone
        with self.assertRaises(StoreError) as ctx:
            pin(self.root, 1)
        self.assertEqual(ctx.exception.reason, 'stale')
        self.assertLessEqual(directory_size(self.root), BUDGET)

    def test_publish_validation_errors_never_enter_handoff(self):
        self.install_gen1()

        def boom():
            raise AssertionError('gate must not run')

        # stale outranks malformed input
        with BytesIO(b'not a hex file') as source:
            with self.assertRaises(StoreError) as ctx:
                publish(self.root, 99, source, boom)
        self.assertEqual(ctx.exception.reason, 'stale')
        # malformed intake -> HexError, store untouched
        with BytesIO(b':0100000001FF\n') as source:
            with self.assertRaises(HexError):
                publish(self.root, 1, source, boom)
        # too many pages
        big = revision_hex(list(range(65)), tag=2)
        with BytesIO(big) as source:
            with self.assertRaises(HexError):
                publish(self.root, 1, source, boom)
        # partial page
        partial = build_hex([(0, b'Q' * 10)])
        with BytesIO(partial) as source:
            with self.assertRaises(HexError):
                publish(self.root, 1, source, boom)
        # nothing was staged
        self.assertFalse(os.path.exists(os.path.join(self.root, 'pending.json')))
        self.assertEqual(read(self.root, None, 0, 1), (1, page_fill(0, 1)[:1]))

    def test_publish_with_pin_keeps_two_generations(self):
        self.install_gen1()
        token = pin(self.root, 1)
        with BytesIO(revision_hex([0, 1], tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        # pinned generation still readable through the credential
        generation, data = read(self.root, token, 0, 4096)
        self.assertEqual((generation, data), (1, page_fill(0, 1)))
        generation, data = read(self.root, None, 0, 4096)
        self.assertEqual((generation, data), (2, page_fill(0, 2)))
        # only one reference at a time
        with self.assertRaises(StoreError) as ctx:
            pin(self.root, 2)
        self.assertEqual(ctx.exception.reason, 'reference')

    def test_capacity_and_dedup_slots(self):
        self.install_gen1()
        token = pin(self.root, 1)
        # 16-page revision: 256 + 16 = 272 slots, exactly at capacity
        with BytesIO(revision_hex(list(range(16)), tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        # 64 more changed pages against the pinned gen1: 256 + 16 + 64 = 336
        sixty_four = list(range(16, 80))
        with BytesIO(revision_hex(sixty_four, tag=3)) as source:
            with self.assertRaises(StoreError) as ctx:
                publish(self.root, 2, source, lambda: None)
        self.assertEqual(ctx.exception.reason, 'capacity')
        # old current and reference stay usable
        self.assertEqual(read(self.root, None, 0, 1), (2, page_fill(0, 2)[:1]))
        self.assertEqual(read(self.root, token, 0, 1), (1, page_fill(0, 1)[:1]))
        self.assertFalse(os.path.exists(os.path.join(self.root, 'pending.json')))
        self.assertLessEqual(directory_size(self.root), BUDGET)

        # identical content dedups: republishing pages with gen-1 content while
        # gen1 is pinned costs no extra slot
        same = revision_hex(list(range(16)), tag=1)
        with BytesIO(same) as source:
            self.assertEqual(publish(self.root, 2, source, lambda: None), 3)
        generation, data = read(self.root, None, 0, 4096)
        self.assertEqual((generation, data), (3, page_fill(0, 1)))

    def test_intermediate_generations_are_dropped_while_reference_held(self):
        self.install_gen1()
        token = pin(self.root, 1)
        with BytesIO(revision_hex([0], tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        with BytesIO(revision_hex([1], tag=3)) as source:
            self.assertEqual(publish(self.root, 2, source, lambda: None), 3)
        with open(os.path.join(self.root, 'metadata.json'), encoding='utf-8') as h:
            meta = json.load(h)
        self.assertEqual(set(meta['generations']), {'1', '3'})
        # pinned reference and current are both intact
        self.assertEqual(read(self.root, token, 0, 4096), (1, page_fill(0, 1)))
        self.assertEqual(read(self.root, None, 1 * 4096, 4096),
                         (3, page_fill(1, 3)))
        # every blob on disk belongs to one of the two live generations
        live = set(meta['generations']['1']) | set(meta['generations']['3'])
        blobs = {name for dirpath, _d, files in os.walk(
            os.path.join(self.root, 'pages')) for name in files}
        self.assertEqual(blobs, live)
        release(self.root, token)
        with open(os.path.join(self.root, 'metadata.json'), encoding='utf-8') as h:
            meta = json.load(h)
        self.assertEqual(set(meta['generations']), {'3'})

    def test_read_range_rules(self):
        self.install_gen1()
        for kwargs in (dict(start=-1, size=1), dict(start=0, size=4097),
                       dict(start=0x100000, size=1), dict(start=0xfff, size=2)):
            with self.assertRaises(StoreError) as ctx:
                read(self.root, None, kwargs['start'], kwargs['size'])
            self.assertEqual(ctx.exception.reason, 'range')

    def test_window_edges_empty_read_and_last_address(self):
        self.install_gen1()
        # the final byte of the window is reachable and belongs to page 255
        generation, data = read(self.root, None, 0xfffff, 1)
        self.assertEqual((generation, data), (1, page_fill(255, 1)[-1:]))
        # zero-length reads return the current code and no bytes
        generation, data = read(self.root, None, 0xffff0, 0)
        self.assertEqual((generation, data), (1, b''))
        # revision touching the last page must cover the whole page
        with BytesIO(build_hex([(0xffff0, b'Z' * 16)])) as source:
            with self.assertRaises(HexError):
                publish(self.root, 1, source, lambda: None)
        with BytesIO(revision_hex([255], tag=5)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        generation, data = read(self.root, None, 0xffff0, 16)
        self.assertEqual((generation, data), (2, page_fill(255, 5)[0xff0:]))

    def test_install_rejects_a_store_that_already_has_metadata(self):
        self.install_gen1()
        with BytesIO(full_image_hex(2)) as source:
            with self.assertRaises(StoreError) as ctx:
                install(self.root, source)
        self.assertEqual(ctx.exception.reason, 'state')
        # the rejected install changed nothing
        self.assertEqual(read(self.root, None, 0, 1), (1, page_fill(0, 1)[:1]))

    def test_gate_exception_aborts_handoff(self):
        self.install_gen1()

        class Boom(Exception):
            pass

        with BytesIO(revision_hex([0], tag=2)) as source:
            with self.assertRaises(Boom):
                publish(self.root, 1, source, lambda: (_ for _ in ()).throw(Boom()))
        self.assertFalse(os.path.exists(os.path.join(self.root, 'pending.json')))
        self.assertEqual(read(self.root, None, 0, 4096), (1, page_fill(0, 1)))
        # retry with the same expected generation works
        with BytesIO(revision_hex([0], tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)


class CrossProcessAcceptanceTests(unittest.TestCase):
    """The acceptance script from the task statement, across real processes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.worker = Worker(self.root)
        with BytesIO(full_image_hex(tag=1)) as source:
            self.assertEqual(install(self.root, source), 1)

    def tearDown(self):
        self.tmp.cleanup()

    def _start_publish(self, tag, expected, indices):
        hex_path = Path(self.worker.tmp) / f'cand-tag{tag}.hex'
        hex_path.write_bytes(revision_hex(indices, tag))
        gate_dir = Path(self.worker.tmp) / f'gate-tag{tag}'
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

    def _check_reads(self, token):
        # current gen2 and pinned gen1 both readable from another process
        cur = self.worker.run({'op': 'read', 'start': 0, 'size': 4096})
        self.assertEqual(cur['generation'], 2)
        self.assertEqual(bytes.fromhex(cur['data']), page_fill(0, 2))
        pinned = self.worker.run(
            {'op': 'read', 'token': token, 'start': 255 * 4096, 'size': 4096})
        self.assertEqual(pinned['generation'], 1)
        self.assertEqual(bytes.fromhex(pinned['data']), page_fill(255, 1))

    def test_full_acceptance_scenario(self):
        sixteen = list(range(16))
        sixty_four = list(range(16, 80))

        # pin generation 1
        token = pin(self.root, 1)
        self.assertEqual(pin(self.root, 1), token)

        # publish a 16-page revision -> generation 2, still under capacity
        with BytesIO(revision_hex(sixteen, tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        self.assertLessEqual(directory_size(self.root), BUDGET)

        # attempt 1: same 64-page candidate three times; gate lets it through
        # while the reference is still held -> capacity rejection
        proc, result_path, reached, release_file = self._start_publish(3, 2, sixty_four)
        self.worker.wait_for(reached)
        Path(release_file).write_text('go')
        proc.wait(timeout=60)
        result = self.worker.read_result(result_path)
        self.assertEqual(result, {'error_type': 'StoreError', 'reason': 'capacity',
                                  'message': 'capacity'})
        self.assertEqual(read(self.root, None, 0, 1), (2, page_fill(0, 2)[:1]))
        self.assertLessEqual(directory_size(self.root), BUDGET)

        # attempt 2: stop at the handoff; another process reads both
        # generations, measures occupancy, then the publisher is killed
        proc, result_path, reached, release_file = self._start_publish(3, 2, sixty_four)
        self.worker.wait_for(reached)
        self._check_reads(token)
        size = self.worker.run({'op': 'size'})
        self.assertTrue(size['pending'])
        self.assertLessEqual(size['size'], BUDGET)
        proc.send_signal(signal.SIGKILL)
        proc.wait(timeout=60)

        # first reopen after the abort: any entry point runs the rollback
        reopened_read = self.worker.run({'op': 'read', 'start': 0, 'size': 1})
        self.assertEqual(reopened_read['generation'], 2)
        reopened = self.worker.run({'op': 'size'})
        self.assertFalse(reopened['pending'])
        self.assertLessEqual(reopened['size'], BUDGET)
        # both generations remain byte-correct and retry with expected=2 works
        self._check_reads(token)
        self.assertEqual(read(self.root, None, 16 * 4096, 4),
                         (2, page_fill(16, 1)[:4]))

        # attempt 3: at the handoff the reference is released, then let it go
        proc, result_path, reached, release_file = self._start_publish(3, 2, sixty_four)
        self.worker.wait_for(reached)
        release_result = self.worker.run({'op': 'release', 'token': token})
        self.assertEqual(release_result, {'ok': True})
        # old credential dead even while the handoff is still open
        bad = self.worker.run({'op': 'read', 'token': token, 'start': 0, 'size': 1})
        self.assertEqual(bad['reason'], 'reference')
        Path(release_file).write_text('go')
        proc.wait(timeout=60)
        result = self.worker.read_result(result_path)
        self.assertEqual(result, {'generation': 3})

        # generation 3 content: 64 revised pages, rest inherited from gen2
        generation, data = read(self.root, None, 16 * 4096, 4096)
        self.assertEqual((generation, data), (3, page_fill(16, 3)))
        generation, data = read(self.root, None, 0, 4096)
        self.assertEqual((generation, data), (3, page_fill(0, 2)))
        with self.assertRaises(StoreError) as ctx:
            read(self.root, token, 0, 1)
        self.assertEqual(ctx.exception.reason, 'reference')
        self.assertLessEqual(directory_size(self.root), BUDGET)

        # keep replacing the same 64 pages: handoff and return-time occupancy,
        # generation codes and bytes are verified every time
        for tag in range(4, 9):
            proc, result_path, reached, release_file = self._start_publish(
                tag, tag - 1, sixty_four)
            self.worker.wait_for(reached)
            at_gate = self.worker.run({'op': 'size'})
            self.assertTrue(at_gate['pending'])
            self.assertLessEqual(at_gate['size'], BUDGET)
            # readers only ever see the previous complete generation at the gate
            cur = self.worker.run({'op': 'read', 'start': 79 * 4096, 'size': 4096})
            self.assertEqual(cur['generation'], tag - 1)
            self.assertEqual(bytes.fromhex(cur['data']),
                             page_fill(79, tag - 1 if tag - 1 >= 3 else 2))
            Path(release_file).write_text('go')
            proc.wait(timeout=60)
            self.assertEqual(self.worker.read_result(result_path),
                             {'generation': tag})
            self.assertLessEqual(directory_size(self.root), BUDGET)
            generation, data = read(self.root, None, 79 * 4096, 4096)
            self.assertEqual((generation, data), (tag, page_fill(79, tag)))
            generation, data = read(self.root, None, 0, 4096)
            self.assertEqual((generation, data), (tag, page_fill(0, 2)))

    def test_publish_can_be_pinned_from_another_process_at_gate(self):
        sixteen = list(range(16))
        proc, result_path, reached, release_file = self._start_publish(2, 1, sixteen)
        self.worker.wait_for(reached)
        pinned = self.worker.run({'op': 'pin', 'expected': 1})
        self.assertNotIn('error_type', pinned)
        token = pinned['token']
        Path(release_file).write_text('go')
        proc.wait(timeout=60)
        self.assertEqual(self.worker.read_result(result_path), {'generation': 2})
        # the cross-process pin survived and holds generation 1
        generation, data = read(self.root, token, 0, 4096)
        self.assertEqual((generation, data), (1, page_fill(0, 1)))
        self.assertEqual(read(self.root, None, 0, 1)[0], 2)
        self.assertLessEqual(directory_size(self.root), BUDGET)

    def test_two_publishers_serialize_second_sees_stale(self):
        # both callers expected generation 1; only the first can commit.  The
        # transaction lock parks B until A fully completes, so B's stale check
        # wins before any candidate of B is staged.
        proc_a, res_a, reached_a, rel_a = self._start_publish(2, 1, list(range(4)))
        self.worker.wait_for(reached_a)
        proc_b, res_b, _reached_b, _rel_b = self._start_publish(
            9, 1, list(range(4, 8)))
        Path(rel_a).write_text('go')
        proc_a.wait(timeout=60)
        self.assertEqual(self.worker.read_result(res_a), {'generation': 2})
        proc_b.wait(timeout=60)
        result = self.worker.read_result(res_b)
        self.assertEqual(result['reason'], 'stale')
        self.assertFalse(os.path.exists(os.path.join(self.root, 'pending.json')))
        self.assertEqual(read(self.root, None, 0, 1)[0], 2)
        self.assertLessEqual(directory_size(self.root), BUDGET)

    def test_reopen_preserves_store_without_open_handoff(self):
        token = pin(self.root, 1)
        with BytesIO(revision_hex([3], tag=2)) as source:
            self.assertEqual(publish(self.root, 1, source, lambda: None), 2)
        fresh = Worker(self.root)
        cur = fresh.run({'op': 'read', 'start': 3 * 4096, 'size': 4096})
        self.assertEqual(cur['generation'], 2)
        old = fresh.run({'op': 'read', 'token': token, 'start': 3 * 4096,
                         'size': 4096})
        self.assertEqual(old['generation'], 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
