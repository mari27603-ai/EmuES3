"""Synthetic regression tests; no external executable or game data is needed."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PROBE_PATH = ROOT / 'EmuES3-LocalProbe-Recovery-V79.py'
REFERENCE_PATH = ROOT / 'EmuES3-Recovery-V79.py'
spec = importlib.util.spec_from_file_location('probe_v79', PROBE_PATH)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class CompilerProbeTests(unittest.TestCase):
    def setUp(self):
        probe.compiler_identity.cache_clear()

    def tearDown(self):
        probe.compiler_identity.cache_clear()

    def test_success_is_cached_and_bounded(self):
        with patch.object(probe.subprocess, 'check_output', return_value=b'compiler 1\n') as run:
            self.assertEqual(probe.compiler_identity('cc'), 'compiler 1\n')
            self.assertEqual(probe.compiler_identity('cc'), 'compiler 1\n')
            run.assert_called_once_with(['cc', '--version'], timeout=30, stderr=subprocess.STDOUT)

    def test_timeout_is_explicit_and_retryable(self):
        with patch.object(probe.subprocess, 'check_output', side_effect=[subprocess.TimeoutExpired('cc', 30), b'ok']) as run:
            with self.assertRaisesRegex(probe.ProbeStop, 'exceeded 30 seconds'):
                probe.compiler_identity('cc')
            self.assertEqual(probe.compiler_identity('cc'), 'ok')
            self.assertEqual(run.call_count, 2)

    def test_empty_version_rejected(self):
        with patch.object(probe.subprocess, 'check_output', return_value=b'\n'):
            with self.assertRaisesRegex(probe.ProbeStop, 'empty version'):
                probe.compiler_identity('cc')


class ReportTests(unittest.TestCase):
    def test_default_reports_are_distinct(self):
        self.assertEqual(probe.W.VERSION, '0.79-recovery')
        self.assertEqual(Path(probe.TRANSLATED_REPORT_PATH).name, 'EmuES3-V79.json')
        self.assertNotEqual(probe.TRANSLATED_REPORT_PATH, probe.W.REFERENCE_REPORT_PATH)
        self.assertNotEqual(Path(probe.TRANSLATED_REPORT_PATH).name, Path(probe.W.REFERENCE_REPORT_PATH).name)

    def test_atomic_write_keeps_previous_report_on_serialization_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / 'report.json'
            probe.W.write_report(dest, {'complete': True, 'sequence': 1})
            original = dest.read_bytes()
            with self.assertRaises(TypeError):
                probe.W.write_report(dest, {'unsupported': object()})
            self.assertEqual(original, dest.read_bytes())
            probe.W.write_report(dest, {'complete': True, 'sequence': 2})
            self.assertEqual(json.loads(dest.read_bytes())['sequence'], 2)
            self.assertEqual(list(dest.parent.iterdir()), [dest])

    def test_reference_inventory_and_failed_setup_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            fixture = work / 'fixture.exe'
            fixture.write_bytes(probe.W.build_fixture())
            result = subprocess.run([sys.executable, str(REFERENCE_PATH), '--exe', str(fixture), '--inventory'], cwd=work, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            reference = work / probe.W.REFERENCE_REPORT_PATH
            data = json.loads(reference.read_bytes())
            self.assertEqual((data['version'], data['kind']), ('0.79-recovery', 'pe32_startup'))
            bad = work / 'invalid.exe'
            bad.write_bytes(b'not a PE')
            result = subprocess.run([sys.executable, str(PROBE_PATH), '--exe', str(bad)], cwd=work, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 1, result.stderr.decode())
            translated = json.loads((work / probe.TRANSLATED_REPORT_PATH).read_bytes())
            self.assertEqual((translated['version'], translated['kind']), ('0.79-recovery', 'translated_startup'))
            self.assertTrue(translated['complete'])  # A complete diagnostic is not successful execution.
            self.assertEqual(translated['runtime']['phases'][-1]['reason'], 'setup_failed')
            self.assertTrue(reference.exists())


if __name__ == '__main__':
    unittest.main()
