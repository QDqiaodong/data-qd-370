"""Subprocess worker for cross-process mirror tests. Run with: python -I."""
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
    sent_pages = []
    try:
        if op == 'begin':
            result = {'id': hex_image.mirror_begin(
                root, command['spool'], command['expected'])}
        elif op == 'end':
            hex_image.mirror_end(root)
            result = {'ok': True}
        elif op == 'offer':
            registry = hex_image._mirror_load_registry(root)
            state = hex_image._mirror_read_json(
                hex_image._mirror_state_path(registry['spool']))
            result = {
                'offer': [state['start_gen'], state['target_gen'],
                          state['start_digests'], state['target_digests']],
                'status': state.get('status'),
                'cancel_reason': state.get('cancel_reason'),
            }
        elif op == 'export':
            backup = command.get('backup')
            gate = command.get('gate')

            def receive(offer, page, data):
                sent_pages.append(page)
                if backup is not None:
                    hex_image.mirror_stage(backup, offer, page, data)
                if gate is not None and page == gate.get('page'):
                    marker = os.path.join(gate['marker_dir'], f'page-{page}')
                    os.makedirs(gate['marker_dir'], exist_ok=True)
                    with open(marker, 'w', encoding='utf-8') as handle:
                        handle.write('1')
                    deadline = time.monotonic() + 60
                    while not os.path.exists(gate['release']):
                        if time.monotonic() > deadline:
                            raise RuntimeError('mirror gate timeout')
                        time.sleep(0.02)

            offer = hex_image.mirror_export(
                root, command.get('acknowledged', []), receive)
            result = {
                'offer': [offer[0], offer[1], list(offer[2]), list(offer[3])],
                'sent_pages': sent_pages,
            }
        elif op == 'stage':
            data = bytes.fromhex(command['data_hex'])
            digest = hex_image.mirror_stage(
                command['backup'], command['offer'], command['page'], data)
            result = {'digest': digest}
        elif op == 'promote':
            generation = hex_image.mirror_promote(
                command['backup'], command['offer'])
            result = {'generation': generation}
        elif op == 'read':
            generation, data = hex_image.read(
                root, command.get('token'), command['start'], command['size'])
            result = {'generation': generation, 'data': data.hex()}
        elif op == 'size':
            result = {'size': directory_size(root)}
        else:
            raise ValueError(f'unknown op {op}')
    except Exception as exc:  # report any failure back to the parent
        result = {'error_type': type(exc).__name__,
                  'reason': getattr(exc, 'reason', None),
                  'message': str(exc),
                  'sent_pages': sent_pages}
    with open(result_path, 'w', encoding='utf-8') as handle:
        json.dump(result, handle)


if __name__ == '__main__':
    main()
