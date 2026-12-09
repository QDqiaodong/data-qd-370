# Intel HEX sparse image intake

A manufacturing intake validates an Intel HEX image and returns sorted, coalesced spans of addressable bytes. `hex_image.parse(binary_stream)` supports data, end-of-file, extended segment address, and extended linear address records. The parser checks each record's declared length and checksum, enforces the 16-bit record window and 32-bit address space, permits exact overlapping bytes, and rejects conflicting bytes. A missing EOF or anything after EOF raises `HexError`. The parser accepts LF and CRLF, bounds line length and limits input to 65,536 records and 1 MiB of unique addressed bytes. It leaves unmapped gaps sparse.

Python 3.11 standard library. The fixture is a synthetic address map containing inert ASCII bytes. Other Intel HEX record types, including start addresses, are outside this position-only profile.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

The demo reads `5a` at `0x00000103`, `41424344` at `0x00010000`, and rejects a conflicting repeat at `0x103`.
