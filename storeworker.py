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
                      'pending': os.path.exists(os.path.join(root, 'pending.json'))}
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
