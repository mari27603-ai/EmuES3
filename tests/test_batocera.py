import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]


class BatoceraInstallTests(unittest.TestCase):
    def test_isolated_system_and_diagnostic_entry(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            install=[sys.executable,str(ROOT/'batocera'/'install.py'),'--root',d]
            for _ in range(2):
                run=subprocess.run(install,capture_output=True,timeout=30)
                self.assertEqual(run.returncode,0,run.stderr.decode())
            cfg=root/'system/configs/emulationstation/es_systems_emues3.cfg'
            system=ET.parse(cfg).find('system')
            self.assertEqual(system.findtext('name'),'emues3')
            self.assertEqual(system.findtext('extension'),'.emues3')
            self.assertIn('%ROM%',system.findtext('command'))
            entry=root/'roms/emues3/arcade-pc.emues3'
            self.assertEqual(json.loads(entry.read_text())['mode'],'diagnostic')
            self.assertIn('test ARM64',ET.parse(entry.parent/'gamelist.xml').findtext('game/name'))
            launcher=root/'system/emues3/launcher.py'
            run=subprocess.run([sys.executable,str(launcher),str(entry)],capture_output=True,timeout=30)
            self.assertEqual(run.returncode,1)
            self.assertIn('local executable missing',(launcher.parent/'logs/last-launch.log').read_text())
            cfg.write_text('custom configuration')
            run=subprocess.run(install,capture_output=True,timeout=30)
            self.assertNotEqual(run.returncode,0)
            self.assertEqual(cfg.read_text(),'custom configuration')


if __name__=='__main__':unittest.main()
