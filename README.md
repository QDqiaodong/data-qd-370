# Intel HEX sparse image intake and reference-image store

A manufacturing intake validates an Intel HEX image and returns sorted, coalesced spans of addressable bytes. `hex_image.parse(binary_stream)` supports data, end-of-file, extended segment address, and extended linear address records. The parser checks each record's declared length and checksum, enforces the 16-bit record window and 32-bit address space, permits exact overlapping bytes, and rejects conflicting bytes. A missing EOF or anything after EOF raises `HexError`. The parser accepts LF and CRLF, bounds line length and limits input to 65,536 records and 1 MiB of unique addressed bytes. It leaves unmapped gaps sparse.

The same module implements a local, reopenable reference-image store whose state lives entirely inside one dedicated directory (`root`), so a station process can be restarted and keep reading a previous reference through its saved credential.

## Store API

All five entry points are safe to call from different processes at the same time; cross-process coordination uses `flock(2)`.

- `install(root, source)` accepts, only into an empty store, an HEX image that completely covers addresses `0..0xfffff` with full 4096-byte aligned pages, and returns generation code `1`.
- `publish(root, expected, source, at_gate)` applies a revision covering 1..64 complete aligned pages inside the same window; pages not supplied inherit the current image. Parser failures, partial pages and out-of-window bytes raise `HexError` and never enter the handoff. After the candidate bytes are durable, `at_gate()` is called once without the main lock, so other processes can read, pin or release while the publisher waits. After the gate, the then-current reference decides the outcome: an expired `expected` raises `stale`, exceeding the 272-page-slot capacity raises `capacity`; otherwise an incremented generation code is returned. Content-identical pages share one slot.
- `pin(root, expected)` pins the current generation as the single quality-control reference and returns a credential usable after reopen. Re-pinning the same generation returns the same credential; a different live reference is rejected with `reference`, a stale expectation with `stale`.
- `release(root, token)` invalidates the credential; any later read with it fails with `reference`.
- `read(root, token, start, size)` returns `(generation, bytes)` for at most one page inside the window; `token=None` reads the current generation, a valid token reads the pinned one.

Rejections are reported as `StoreError(reason)` with stable reasons `stale`, `reference`, `capacity`, `range` and `state`; at the two gated entry points generation expiry is checked first. A publisher killed at the handoff leaves a rollback record that the next entry point of the reopened store cleans up; the old current generation and the existing reference stay readable, and the original expected code can be retried. The total logical length of every file in the store, including candidate pages, logs and temporary files, stays within 1440 KiB at every gate wait, rejection, successful return and first reopen after an abort.

Python 3.11 standard library. The fixtures are synthetic maps containing inert bytes. Other Intel HEX record types, including start addresses, are outside this position-only profile.

```sh
python3 -B -m unittest -v
python3 -B demo.py
python3 -B store_demo.py
```

The demo reads `5a` at `0x00000103`, `41424344` at `0x00010000`, and rejects a conflicting repeat at `0x103`. `store_demo.py` walks an install, pin, gated revision, reopen read through the saved credential, capacity rejection and release.
