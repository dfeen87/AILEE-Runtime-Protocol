import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('directory', ROOT/'scripts/build_directory.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
VERIFY = Path(os.environ['AILEE_VERIFY'])
COMMIT = '0'*40

class DirectoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root/'listings').mkdir()
        shutil.copyfile(ROOT/'tests/fixtures/provider.json', self.root/'listings/provider.json')
        for name in ('index.html','status.js','.nojekyll'):
            shutil.copyfile(ROOT/name,self.root/name)

    def test_active_record_qualifies_and_hash_agrees(self):
        record, = module.read_records(self.root/'listings')
        now = record['body']['issued_at']
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/'site'
            result = module.build(self.root, out, VERIFY, now, COMMIT)
            self.assertEqual(result['active_provider_listings'],1)
            self.assertEqual(result['active_request_listings'],0)
            self.assertEqual(result['public_feed_sha256'],hashlib.sha256((out/'feed.json').read_bytes()).hexdigest())
            self.assertEqual(json.loads((out/'feed.json').read_bytes()), [record])
            self.assertEqual(len(list((out/'issuers').iterdir())),1)
            self.assertFalse(result['funding_verified'])
            self.assertFalse(result['work_authorized'])
    def test_expired_record_disappears(self):
        record, = module.read_records(self.root/'listings')
        now = record['body']['listing']['entry']['expires_at']
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/'site'
            result = module.build(self.root, out, VERIFY, now, COMMIT)
            self.assertEqual(result['active_provider_listings'],0)
            self.assertEqual(result['expired_or_opted_out'],1)
            self.assertEqual((out/'feed.json').read_bytes(),b'[]\n')
            self.assertEqual(list((out/'issuers').iterdir()),[])
    def test_static_quickstart_and_fallback(self):
        page=(ROOT/'index.html').read_text()
        self.assertIn('ailee-verify service discover-url --url https://dfeen87.github.io/AILEE-Service-Directory/feed.json --trust trusted-keys.json --at "$(date +%s)"',page)
        self.assertIn('Live counts appear when JavaScript is available',page)
        self.assertIn('independently authenticated service keys',page)
        self.assertIn('href="feed.json"',page)

    def test_empty_catalog(self):
        (self.root/'listings/provider.json').unlink()
        (self.root/'listings').rmdir()
        result = module.build(self.root,self.root/'empty',VERIFY,100,COMMIT)
        self.assertEqual(result['active_provider_listings'],0)
        self.assertEqual(result['active_request_listings'],0)
        self.assertEqual((self.root/'empty/feed.json').read_bytes(),b'[]\n')
    def test_duplicate_field_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); (d/'a.json').write_text('{"body":{},"body":{},"signature":""}')
            with self.assertRaises(ValueError): module.read_records(d)
    def test_opt_out_not_active(self):
        record, = module.read_records(self.root/'listings')
        record['body']['listing']['entry']['opt_in']=False
        self.assertEqual(module.active_records([record],record['body']['issued_at']),[])
    def test_repeat_build_has_same_feed_bytes(self):
        record, = module.read_records(self.root/'listings')
        with tempfile.TemporaryDirectory() as tmp:
            a=Path(tmp)/'a'; b=Path(tmp)/'b'
            module.build(self.root,a,VERIFY,record['body']['issued_at'],COMMIT)
            module.build(self.root,b,VERIFY,record['body']['issued_at'],COMMIT)
            self.assertEqual((a/'feed.json').read_bytes(),(b/'feed.json').read_bytes())
            self.assertEqual((a/'status.json').read_bytes(),(b/'status.json').read_bytes())
            with self.assertRaises(ValueError): module.build(self.root,a,VERIFY,record['body']['issued_at'],COMMIT)
if __name__ == '__main__': unittest.main()
