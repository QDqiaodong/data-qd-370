"""Subprocess worker for cross-process qualification tests. Run with: python -I.

Operations:
  setup      {dossier, probes}
  record     {generation, reports: [[probe, station, data_hex], ...]}
  allocate   {}
  read       {start, size, token?}
  size       {}
  publish    {expected, hex_path, gate?: {reached, release}}
  stress     {expected, hex_hex, reports: [[p, s, data_hex], ...]}
             Runs publish -> qual_record -> qual_allocate with the read-char
             and regular-file-mapping budget measured from publish entry to
             allocate return; payloads are decoded before the baseline.
"""
import base64
import json
import os
import sys
import time
from io import BytesIO

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import hex_image  # noqa: E402


def directory_size(root):
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            total += os.path.getsize(os.path.join(dirpath, name))
    return total


def read_rchar():
    with open('/proc/self/io', encoding='utf-8') as handle:
        for line in handle:
            if line.startswith('rchar:'):
                return int(line.split()[1])
    return 0


def regular_mapping_total():
    """Sum of virtual lengths of mappings backed by existing regular files."""
    total = 0
    with open('/proc/self/maps', encoding='utf-8') as handle:
        for line in handle:
            fields = line.split()
            if len(fields) < 6:
                continue
            path = fields[-1]
            if not path.startswith('/') or not os.path.isfile(path):
                continue
            low, high = fields[0].split('-')
            total += int(high, 16) - int(low, 16)
    return total


def main():
    root, command_path, result_path = sys.argv[1:4]
    with open(command_path, encoding='utf-8') as handle:
        command = json.load(handle)
    op = command['op']
    result = {}
    try:
        if op == 'setup':
            hex_image.qual_setup(root, command['dossier'], command['probes'])
            result = {'ok': True}
        elif op == 'record':
            reports = [
                (int(p), int(s), bytes.fromhex(d))
                for p, s, d in command['reports']
            ]
            statuses = hex_image.qual_record(
                root, int(command['generation']), reports)
            result = {'statuses': list(statuses)}
        elif op == 'allocate':
            generation, assignment = hex_image.qual_allocate(root)
            result = {
                'generation': generation,
                'assignment': (None if assignment is None
                                else [list(pair) for pair in assignment]),
            }
        elif op == 'read':
            generation, data = hex_image.read(
                root, command.get('token'), command['start'], command['size'])
            result = {'generation': generation, 'data': data.hex()}
        elif op == 'size':
            result = {
                'root_size': directory_size(root),
                'pending': os.path.exists(os.path.join(root, 'pending.json')),
                'dossier_size': directory_size(command['dossier'])
                if command.get('dossier') else None,
            }
        elif op == 'publish':
            gate = command.get('gate')

            def at_gate():
                if gate is None:
                    return
                with open(gate['reached'], 'w', encoding='utf-8') as handle:
                    handle.write('1')
                deadline = time.monotonic() + 60
                while not os.path.exists(gate['release']):
                    if time.monotonic() > deadline:
                        raise RuntimeError('gate timeout')
                    time.sleep(0.02)

            with open(command['hex_path'], 'rb') as source:
                generation = hex_image.publish(
                    root, command['expected'], source, at_gate)
            result = {'generation': generation}
        elif op == 'stress':
            # All incoming material and receipts are already in memory before
            # the metered window starts.
            if 'hex_b64' in command:
                hex_bytes = base64.b64decode(command['hex_b64'])
            else:
                hex_bytes = bytes.fromhex(command['hex_hex'])
            reports = [
                (int(p), int(s), bytes.fromhex(d))
                for p, s, d in command['reports']
            ]
            rchar_before = read_rchar()
            maps_before = regular_mapping_total()
            with BytesIO(hex_bytes) as source:
                generation = hex_image.publish(
                    root, int(command['expected']), source, lambda: None)
            statuses = hex_image.qual_record(root, generation, reports)
            current, assignment = hex_image.qual_allocate(root)
            rchar_after = read_rchar()
            maps_after = regular_mapping_total()
            dossier = command.get('dossier')
            result = {
                'generation': generation,
                'current': current,
                'statuses': list(statuses),
                'assignment': (None if assignment is None
                                else [list(pair) for pair in assignment]),
                'rchar': rchar_after - rchar_before,
                'maps': max(0, maps_after - maps_before),
                'budget_total': (rchar_after - rchar_before)
                                + max(0, maps_after - maps_before),
                'root_size': directory_size(root),
                'dossier_size': directory_size(dossier) if dossier else None,
            }
        else:
            raise ValueError(f'unknown op {op}')
    except Exception as exc:  # report any failure back to the parent
        result = {'error_type': type(exc).__name__,
                  'reason': getattr(exc, 'reason', None),
                  'message': str(exc)}
    with open(result_path, 'w', encoding='utf-8') as handle:
        json.dump(result, handle)


if __name__ == '__main__':
    main()
