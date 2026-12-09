"""End-to-end walkthrough of the reopenable reference-image store."""
import tempfile
from io import BytesIO
from pathlib import Path

from hex_image import StoreError, install, pin, publish, read, release
from hexbuild import full_image_hex, page_fill, revision_hex

with tempfile.TemporaryDirectory() as root:
    # generation 1: the complete 1 MiB reference image
    generation = install(root, BytesIO(full_image_hex(tag=1)))
    print(f'installed generation {generation}')

    # the station keeps a cross-process credential for the QC reference
    token = pin(root, 1)
    print(f'pinned reference with credential {token[:8]}...')

    # a 16-page revision becomes generation 2 after the handoff gate
    gate_events = []

    def at_gate():
        current, _ = read(root, None, 0, 1)
        gate_events.append(current)  # only the old generation is visible here

    generation = publish(root, 1, BytesIO(revision_hex(list(range(16)), 2)), at_gate)
    print(f'after gate (visible generation {gate_events[0]}): current is generation {generation}')

    # reopening the store: the saved credential still reaches generation 1
    generation, data = read(root, token, 0, 4096)
    assert data == page_fill(0, 1)
    current, data = read(root, None, 0, 4096)
    assert (current, data) == (2, page_fill(0, 2))
    print(f'reopen read: pinned generation {generation}, current generation {current}')

    # 64 more changed pages exceed 272 slots while generation 1 stays pinned
    try:
        publish(root, 2, BytesIO(revision_hex(list(range(16, 80)), 3)), lambda: None)
    except StoreError as exc:
        print(f'over-capacity revision rejected: {exc.reason}')

    # releasing the reference frees its slots and lets the revision commit
    release(root, token)
    generation = publish(root, 2, BytesIO(revision_hex(list(range(16, 80)), 3)),
                         lambda: None)
    print(f'reference released; revision committed as generation {generation}')
    try:
        read(root, token, 0, 1)
    except StoreError as exc:
        print(f'old credential now rejected: {exc.reason}')

    files = [p for p in Path(root).rglob('*') if p.is_file()]
    page_blobs = [p for p in files if p.parent.name != root and p.name not in
                  ('lock', 'txn.lock', 'metadata.json')]
    total = sum(p.stat().st_size for p in files)
    print(f'store holds {len(page_blobs)} content-addressed page blobs, '
          f'{len(files)} files totalling {total / 1024:.1f} KiB (<= 1440 KiB)')
