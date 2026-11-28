import socket
import unittest
from unittest.mock import patch, MagicMock
import url_check as u


class URLCheckTests(unittest.TestCase):
    def test_exact_path(self):
        self.assertEqual(u.parse_target('https://app.example.com/health'), ('app.example.com', '/health'))

    def test_rejected_urls(self):
        for url in ('http://example.com', 'https://user@example.com', 'https://example.com:8443',
                    'https://example.com/a?token=x', 'https://example.com/#', 'https://localhost',
                    'https://127.0.0.1', 'https://example.com//other', 'https://example.com/../a',
                    'https://example.com/%2e', 'https://example.com/a\n', 'https://[::1]'):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    u.parse_target(url)

    @patch('url_check.socket.getaddrinfo')
    def test_reject_private_or_mixed_dns(self, lookup):
        for addr in ('127.0.0.1', '10.0.0.1', '169.254.169.254', '224.0.0.1', '192.0.2.1'):
            lookup.return_value = [(socket.AF_INET, 1, 6, '', ('8.8.8.8', 443)),
                                   (socket.AF_INET, 1, 6, '', (addr, 443))]
            with self.subTest(addr=addr):
                with self.assertRaises(ValueError):
                    u.public_address('app.example.com')

    @patch('url_check.socket.getaddrinfo')
    def test_public_pin(self, lookup):
        lookup.return_value = [(socket.AF_INET, 1, 6, '', ('8.8.8.8', 443))]
        self.assertEqual(u.public_address('app.example.com'), '8.8.8.8')

    @patch('url_check.PinnedHTTPS')
    @patch('url_check.public_address', return_value='8.8.8.8')
    def test_redirect_not_followed(self, dns, factory):
        conn = factory.return_value
        conn.getresponse.return_value.status = 302
        conn.getresponse.return_value.getheader.return_value = ''
        report = u.check('https://app.example.com/health')
        self.assertEqual(report['http_status'], 302)
        self.assertEqual(report['verdict'], 'OBSERVED_ONLY')
        self.assertFalse(report['release_authorized'])
        self.assertFalse(report['integrity_verified'])
        self.assertFalse(report['redirect_followed'])
        factory.assert_called_once_with('app.example.com', '8.8.8.8')
        conn.request.assert_called_once()
        self.assertEqual(conn.request.call_args.args, ('HEAD', '/health'))
        conn.getresponse.return_value.read.assert_not_called()
        conn.close.assert_called_once()

    @patch('url_check.PinnedHTTPS')
    @patch('url_check.public_address', side_effect=ValueError('rejected'))
    def test_fail_closed(self, dns, factory):
        self.assertEqual(u.check('https://app.example.com')['verdict'], 'HOLD')
        factory.assert_not_called()

    @patch('url_check.PinnedHTTPS')
    @patch('url_check.public_address', return_value='8.8.8.8')
    def test_connection_failure(self, dns, factory):
        factory.return_value.request.side_effect = OSError('sensitive error')
        report = u.check('https://app.example.com')
        self.assertEqual(report['verdict'], 'HOLD')
        self.assertNotIn('sensitive', str(report))
        factory.return_value.close.assert_called_once()


if __name__ == '__main__':
    unittest.main()
