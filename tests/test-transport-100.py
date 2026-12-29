"""Simulated HTTPS responses; never open a socket."""
import importlib.util
import pathlib
import unittest
from unittest import mock

p = pathlib.Path(__file__).resolve().parents[1]/'tools/check-transport.py'
spec = importlib.util.spec_from_file_location('transport', str(p))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class TransportTest(unittest.TestCase):
    def setUp(self):
        self.factory=mock.Mock()
        self.conn=self.factory.return_value
        self.conn.sock.version.return_value='TLSv1.3'
        self.res=self.conn.getresponse.return_value
        self.res.status=200
        self.res.getheader.side_effect=lambda name: {'Strict-Transport-Security':'max-age=31536000'}.get(name)
        self.res.getheaders.return_value=[('Set-Cookie','PHPSESSID=fictitious; Secure; HttpOnly; SameSite=Lax')]

    def test_http_no_network(self):
        self.assertEqual(m.check('http://192.168.56.51/',self.factory),2)
        self.factory.assert_not_called()

    def test_no_credentials_or_query(self):
        for url in ('https://user:pass@example.org/','https://example.org/?secret=x'):
            with self.assertRaises(ValueError): m.check(url,self.factory)
        self.factory.assert_not_called()

    def test_trust_and_cookie_flags(self):
        self.assertEqual(m.check('https://example.org/',self.factory),0)
        context=self.factory.call_args[1]['context']
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode,m.ssl.CERT_REQUIRED)
        self.res.getheaders.return_value=[('Set-Cookie','PHPSESSID=fictitious; HttpOnly; SameSite=Lax')]
        self.assertEqual(m.check('https://example.org/',self.factory),1)

    def test_missing_cookie_incomplete(self):
        self.res.getheaders.return_value=[]
        self.assertEqual(m.check('https://example.org/',self.factory),2)

    def test_downgrade_redirect_refused(self):
        self.res.status=302
        self.res.getheader.side_effect=lambda name: 'http://example.org/' if name=='Location' else ''
        self.assertEqual(m.check('https://example.org/',self.factory),1)
        self.conn.request.assert_called_once()

if __name__=='__main__': unittest.main(verbosity=2)
