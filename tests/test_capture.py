import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("capture", pathlib.Path(__file__).parents[1] / "tools" / "netatmo_capture.py")
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)


class CaptureTests(unittest.TestCase):
    def test_fragmented_and_coalesced_records_with_retransmission(self):
        stream = bytes.fromhex("000203006162630102010078")
        payload = capture.reassemble([(100, stream[:3]), (103, stream[3:8]),
                                      (103, stream[3:8]), (108, stream[8:])])
        self.assertEqual(capture.records(payload), [("0002", 3), ("0102", 1)])

    def test_wraparound(self):
        self.assertEqual(capture.reassemble([(4294967294, b"ab"), (0, b"cd")]), b"abcd")

    def test_gap_is_rejected(self):
        with self.assertRaisesRegex(capture.CaptureError, "gap"):
            capture.reassemble([(100, b"a"), (102, b"b")])

    def test_conflicting_retransmission_is_rejected(self):
        with self.assertRaisesRegex(capture.CaptureError, "conflicting"):
            capture.reassemble([(100, b"abc"), (101, b"X")])

    def test_truncated_record_is_rejected(self):
        with self.assertRaisesRegex(capture.CaptureError, "incomplete"):
            capture.records(bytes.fromhex("000203006162"))

    def test_no_payload_does_not_expose_data(self):
        summary = capture.summarize({"station_to_server": [(1, bytes.fromhex("00020300616263"))]})
        self.assertEqual(summary["station_to_server"]["payload_lengths"], [3])
        self.assertNotIn("abc", str(summary))


if __name__ == "__main__":
    unittest.main()
