"""Subprocess worker for cross-process store tests. Run with: python -I."""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import hex_image  # noqa: E402


def directory_size(root):
    total = 0
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            total += os.path.getsize(os.path.join(dirpath, name))
    return total


def main():
    root, command_path, result_path = sys.argv[1:4]
    with open(command_path, encoding='utf-8') as handle:
        command = json.load(handle)
    op = command['op']
    result = {}
    rchar_before = None
    try:
        if op == 'read':
            generation, data = hex_image.read(
                root, command.get('token'), command['start'], command['size'])
            result = {'generation': generation, 'data': data.hex()}
        elif op == 'pin':
            result = {'token': hex_image.pin(root, command['expected'])}
        elif op == 'release':
            hex_image.release(root, command['token'])
            result = {'ok': True}
        elif op == 'size':
            result = {'size': directory_size(root),
                      'pending': os.path.exists(os.path.join(root, 'pending.json')),
                      'dossier_size': directory_size(command['dossier'])
                      if command.get('dossier') else None}
        elif op == 'qual_setup':
            hex_image.qual_setup(root, command['dossier'], command['probes'])
            result = {'ok': True}
        elif op == 'qual_record':
            reports = [(int(p), int(s), bytes.fromhex(d))
                       for p, s, d in command['reports']]
            statuses = hex_image.qual_record(
                root, int(command['generation']), reports)
            result = {'statuses': list(statuses)}
        elif op == 'qual_allocate':
            generation, assignment = hex_image.qual_allocate(root)
            result = {'generation': generation,
                      'assignment': None if assignment is None
                      else [list(pair) for pair in assignment]}
        elif op == 'qual_stress':
            # Metered workstation sequence: payloads are decoded in memory
            # before the rchar/mapping baseline, and the window runs from
            # entering publish through qual_allocate returning.
            import base64
            from io import BytesIO

            if 'hex_b64' in command:
                hex_bytes = base64.b64decode(command['hex_b64'])
            else:
                hex_bytes = bytes.fromhex(command['hex_hex'])
            reports = [(int(p), int(s), bytes.fromhex(d))
                       for p, s, d in command['reports']]

            def _rchar():
                with open('/proc/self/io', encoding='utf-8') as handle:
                    for line in handle:
                        if line.startswith('rchar:'):
                            return int(line.split()[1])
                return 0

            def _maps_total():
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

            rchar_before = _rchar()
            maps_before = _maps_total()
            with BytesIO(hex_bytes) as source:
                generation = hex_image.publish(
                    root, int(command['expected']), source, lambda: None)
            statuses = hex_image.qual_record(root, generation, reports)
            current, assignment = hex_image.qual_allocate(root)
            rchar_delta = _rchar() - rchar_before
            maps_delta = max(0, _maps_total() - maps_before)
            result = {
                'generation': generation,
                'current': current,
                'statuses': list(statuses),
                'assignment': None if assignment is None
                else [list(pair) for pair in assignment],
                'rchar': rchar_delta,
                'maps': maps_delta,
                'budget_total': rchar_delta + maps_delta,
                'root_size': directory_size(root),
                'dossier_size': directory_size(command['dossier'])
                if command.get('dossier') else None,
            }
        elif op == 'enable_repair':
            hex_image.enable_repair(root, command['reserve'])
            result = {'ok': True}
        elif op == 'repair':
            suspects = command['suspects']
            # Measure the process's read-character count across the call.
            with open('/proc/self/io', encoding='utf-8') as handle:
                rchar_before = int(
                    next(line for line in handle if line.startswith('rchar:')).split()[1])
            repaired = hex_image.repair_pages(root, suspects)
            with open('/proc/self/io', encoding='utf-8') as handle:
                rchar_after = int(
                    next(line for line in handle if line.startswith('rchar:')).split()[1])
            result = {'repaired': list(repaired), 'rchar': rchar_after - rchar_before}
        elif op == 'publish':
            gate = command.get('gate')

            def at_gate():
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
        elif op == 'edit_open':
            token, samples = hex_image.edit_open(
                root, command['work'], command['expected'],
                command['regions'])
            result = {'token': token,
                      'samples': [sample.hex() for sample in samples]}
        elif op == 'edit_commit':
            gate = command.get('gate')

            def edit_gate():
                if gate is None:
                    return
                with open(gate['reached'], 'w', encoding='utf-8') as handle:
                    handle.write('1')
                deadline = time.monotonic() + 60
                while not os.path.exists(gate['release']):
                    if time.monotonic() > deadline:
                        raise RuntimeError('gate timeout')
                    time.sleep(0.02)

            updates = [bytes.fromhex(item) for item in command['updates']]
            generation = hex_image.edit_commit(
                root, command['token'], updates, edit_gate)
            result = {'generation': generation}
        elif op == 'edit_close':
            hex_image.edit_close(root, command['token'])
            result = {'ok': True}
        elif op == 'work_size':
            sizes = [directory_size(path) for path in command['works']]
            result = {'sizes': sizes, 'total': sum(sizes)}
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
