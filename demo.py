from pathlib import Path
from tempfile import TemporaryDirectory

from hex_image import HexError, parse
from sample import SAMPLE, row

with TemporaryDirectory() as tmp:
    path = Path(tmp) / 'job.hex'
    path.write_bytes(SAMPLE)
    with path.open('rb') as source:
        observed = [(span.start, span.data) for span in parse(source)]
    assert observed == [(0x103, b'Z'), (0x10000, b'ABCD')]
    for address, data in observed:
        print(f'{address:#010x}: {data.hex()}')
    path.write_bytes(SAMPLE[:-12] + row(0, 3, b'Q') + row(1, 0))
    with path.open('rb') as source:
        try:
            parse(source)
        except HexError as exc:
            print(f'Rejected input: {exc}')
        else:
            raise AssertionError('accepted conflicting overlap')
