"""Python 3 and WeeWX compatibility smoke tests; no network calls."""
import importlib
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1] / 'bin'))
try:
    driver = importlib.import_module('user.netatmo')
except ModuleNotFoundError as exc:
    if exc.name != 'weewx':
        raise
    driver = None


@unittest.skipIf(driver is None, 'WeeWX is not installed')
class DriverTests(unittest.TestCase):
    def test_incomplete_sniff_mode_fails_explicitly(self):
        with self.assertRaisesRegex(NotImplementedError, 'sniff mode'):
            driver.NetatmoDriver(mode='sniff')

    def test_http_request_uses_bytes_and_does_not_log_secrets(self):
        class Response:
            def read(self, size):
                return b'{"ok": true}'
        with patch.object(driver.urllib.request, 'urlopen', return_value=Response()) as urlopen, \
             patch.object(driver, 'logdbg') as log:
            result = driver.CloudClient.post_request('/test', {'password': 'private-example'})
        self.assertTrue(result['ok'])
        self.assertIsInstance(urlopen.call_args.args[0].data, bytes)
        self.assertNotIn('private-example', str(log.call_args_list))


if __name__ == '__main__':
    unittest.main()
