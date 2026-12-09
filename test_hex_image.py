from io import BytesIO
import unittest

from hex_image import HexError, Span, parse
from sample import SAMPLE, row


class ImageTests(unittest.TestCase):
    def test_address_modes_overlap_and_sparse_output(self):
        expected = (Span(0x103, b'Z'), Span(0x10000, b'ABCD'))
        self.assertEqual(parse(BytesIO(SAMPLE)), expected)
        self.assertEqual(parse(BytesIO(SAMPLE.replace(b'\n', b'\r\n'))), expected)

    def test_conflict_identifies_absolute_address(self):
        bad = row(4, 0, b'\0\1') + row(0, 1, b'A') + row(0, 1, b'B') + row(1, 0)
        with self.assertRaisesRegex(HexError, '0x10001'):
            parse(BytesIO(bad))

    def test_checksum_bad_control_and_eof(self):
        for data, error in ((b':0100000001FF\n', 'checksum'), (row(4, 1, b'\0\1'), 'control'),
                            (SAMPLE[:-12], 'missing EOF'), (SAMPLE + row(0, 0, b'X'), 'after EOF'),
                            (b':' + b'00' * 800 + b'\n', 'envelope')):
            with self.subTest(error=error), self.assertRaisesRegex(HexError, error):
                parse(BytesIO(data))

    def test_last_address_and_crossing_window(self):
        base = row(4, 0, b'\xff\xff')
        self.assertEqual(parse(BytesIO(base + row(0, 65535, b'v') + row(1, 0))), (Span(0xffffffff, b'v'),))
        with self.assertRaisesRegex(HexError, 'addressing window'):
            parse(BytesIO(base + row(0, 65535, b'vw') + row(1, 0)))
