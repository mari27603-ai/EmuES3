import importlib.util
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('deps',ROOT/'batocera/bootstrap_deps.py')
deps=importlib.util.module_from_spec(spec);spec.loader.exec_module(deps)


class ExtractionTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('xz'),'external xz unavailable')
    def test_buildroot_without_lzma(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d);payload=path/'payload';payload.write_bytes(b'zig fixture')
            source=path/'fixture.tar.xz';out=path/'out';out.mkdir()
            real=tarfile.open
            with real(source,'w:xz') as archive:archive.add(payload,arcname='payload')
            def no_lzma(*args,**kwargs):
                if len(args)>1 and args[1]=='r:xz':raise tarfile.CompressionError('lzma unavailable')
                return real(*args,**kwargs)
            with patch.object(deps.tarfile,'open',side_effect=no_lzma):deps.extract_zig(source,out)
            self.assertEqual((out/'payload').read_bytes(),b'zig fixture')

    def test_preexpanded_tar_requires_matching_checksum(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d);payload=path/'payload';payload.write_bytes(b'zig fixture')
            raw=path/'fixture.tar';out=path/'out';out.mkdir()
            with tarfile.open(raw,'w:') as archive:archive.add(payload,arcname='payload')
            with self.assertRaisesRegex(ValueError,'checksum mismatch'):
                deps.extract_zig(path/'unused',out,raw,'bad')
            self.assertFalse((out/'payload').exists())
            deps.extract_zig(path/'unused',out,raw,deps.sha(raw))
            self.assertEqual((out/'payload').read_bytes(),b'zig fixture')


if __name__=='__main__':unittest.main()
