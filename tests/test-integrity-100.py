"""No database, no services: runtime inventory and native source gate."""
import hashlib
import pathlib
import tempfile
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'plugin/MultiFactorAuth/maintenance'))
from core_patch import PatchError, git_blob
import runtime_integrity as runtime
import auth_boundary as boundary

class IntegrityTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        (self.root/'src').mkdir()
        (self.root/'vendor').mkdir()
        (self.root/'src/a.php').write_bytes(b'alpha')
        (self.root/'vendor/b.php').write_bytes(b'beta')

    def test_canonical_and_descriptor_excluded(self):
        expected = hashlib.sha256(('src/a.php\0'+hashlib.sha256(b'alpha').hexdigest()+'\n'
                    +'vendor/b.php\0'+hashlib.sha256(b'beta').hexdigest()+'\n').encode()).hexdigest()
        self.assertEqual(runtime.tree_digest(str(self.root)),expected)
        (self.root/runtime.MODE_FILE).write_text('{}')
        self.assertEqual(runtime.tree_digest(str(self.root)),expected)

    def test_mutation_removal_and_addition(self):
        original = runtime.tree_digest(str(self.root))
        p=self.root/'vendor/b.php'
        p.write_bytes(b'changed')
        self.assertNotEqual(runtime.tree_digest(str(self.root)),original)
        p.unlink()
        self.assertNotEqual(runtime.tree_digest(str(self.root)),original)
        p.write_bytes(b'beta')
        (self.root/'src/new.php').write_text('unexpected')
        self.assertNotEqual(runtime.tree_digest(str(self.root)),original)

    def test_unsafe_runtime_entries(self):
        p=self.root/'src/a.php'
        p.chmod(0o666)
        with self.assertRaises(PatchError): runtime.tree_digest(str(self.root))
        p.chmod(0o644)
        link=self.root/'link'
        link.symlink_to(p)
        with self.assertRaises(PatchError): runtime.tree_digest(str(self.root))
        link.unlink()
        link.symlink_to(self.root/'src',target_is_directory=True)
        with self.assertRaises(PatchError): runtime.tree_digest(str(self.root))
        link.unlink()
        import os
        os.link(str(p),str(link))
        with self.assertRaises(PatchError): runtime.tree_digest(str(self.root))

    def test_boundary_different_missing_and_link(self):
        p=self.root/'src/a.php'
        refs={'10.2':{'src/a.php':(git_blob(b'alpha'),hashlib.sha256(b'alpha').hexdigest())}}
        with mock.patch.object(boundary,'REFERENCES',refs):
            boundary.verify_boundary(str(self.root),'10.2')
            p.write_bytes(b'changed')
            with self.assertRaises(PatchError): boundary.verify_boundary(str(self.root),'10.2')
            p.unlink()
            with self.assertRaises(OSError): boundary.verify_boundary(str(self.root),'10.2')
            p.symlink_to(self.root/'vendor/b.php')
            with self.assertRaises(PatchError): boundary.verify_boundary(str(self.root),'10.2')

if __name__=='__main__': unittest.main(verbosity=2)
