import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location('usb', pathlib.Path(__file__).parents[1] / 'tools' / 'netatmo_usb.py')
usb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(usb)


class UsbTests(unittest.TestCase):
    def test_counter_pattern_including_wraparound(self):
        reports = [usb.HEARTBEAT_PREFIX + v.to_bytes(2, 'big') + bytes(((42 - (v >> 8) - (v & 255)) % 256,)) + bytes(49)
                   for v in (65534, 65535, 0, 1)]
        result = usb.summarize(reports)
        self.assertEqual(result['known_pattern_reports'], 4)
        self.assertTrue(result['counter_is_consecutive'])
        self.assertTrue(result['counter_check_sum_is_constant'])

    def test_message_length_and_checksum(self):
        message = bytes.fromhex('55 04 00 38 00 9d 27') + bytes(49)
        self.assertEqual(usb.parse_usb_message(message), bytes.fromhex('00 38 00 9d'))
        corrupted = message[:5] + bytes((message[5] ^ 1,)) + message[6:]
        with self.assertRaisesRegex(ValueError, 'checksum'):
            usb.parse_usb_message(corrupted)
        with self.assertRaisesRegex(ValueError, 'truncated'):
            usb.parse_usb_message(bytes.fromhex('55 ff 38'))

    def test_extended_message_length(self):
        payload = bytes(range(256))
        header = bytes.fromhex('55 00 01 00')
        checksum = bytes((-(sum(header[1:]) + sum(payload)) % 256,))
        self.assertEqual(usb.parse_usb_message(header + payload + checksum), payload)

    def test_candidate_transport_envelope(self):
        payload = bytes.fromhex('00 42 12 34 00 09') + b'opaque'
        decoded = usb.parse_transport_message(payload)
        self.assertEqual((decoded['kind'], decoded['sequence'], decoded['channel']), (0x42, 0x1234, 9))
        self.assertEqual(decoded['body'], b'opaque')
        with self.assertRaisesRegex(ValueError, 'unsupported'):
            usb.parse_transport_message(bytes.fromhex('00 42 12'))
        with self.assertRaisesRegex(ValueError, 'unsupported'):
            usb.parse_transport_message(bytes.fromhex('00 38 00 00 00 00'))

    def test_internal_record_type_length_and_truncation(self):
        data = bytes.fromhex('20 00 02 00 00 01') + b'extra'
        self.assertEqual(usb.parse_internal_record(data), (0x20, b'\x00\x01', 6))
        with self.assertRaisesRegex(ValueError, 'header'):
            usb.parse_internal_record(b'\x20\x00')
        with self.assertRaisesRegex(ValueError, 'body'):
            usb.parse_internal_record(bytes.fromhex('20 00 02 00 00'))

    def test_fragment_reassembly(self):
        first = bytes((1, 2)) + b'a' * 56
        last = bytes((1, 1)) + b'b' * 56
        self.assertEqual(usb.reassemble_hid([first, last]), [b'a' * 56 + b'b' * 56])

    def test_fragment_gaps_are_rejected(self):
        continuation = bytes((1, 1)) + bytes(56)
        incomplete = bytes((1, 2)) + bytes(56)
        with self.assertRaisesRegex(ValueError, 'continuation'):
            usb.reassemble_hid([continuation])
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            usb.reassemble_hid([incomplete])

    def test_unrecognized_report_content_is_not_exposed(self):
        result = usb.summarize([b'private-example'])
        self.assertEqual(result['known_pattern_reports'], 0)
        self.assertNotIn('private-example', str(result))


if __name__ == '__main__':
    unittest.main()
