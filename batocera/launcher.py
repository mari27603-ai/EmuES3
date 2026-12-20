#!/usr/bin/env python3
"""Batocera launch adapter for the bounded EmuES3 V79 diagnostic runtime."""
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

BASE = Path(__file__).resolve().parent
USERDATA = BASE.parent.parent
ROMS = USERDATA / 'roms' / 'emues3'


def main():
    if len(sys.argv) != 2:
        return 2
    entry = Path(sys.argv[1]).resolve()
    logs = BASE / 'logs'
    logs.mkdir(parents=True, exist_ok=True)
    log = logs / 'last-launch.log'
    with log.open('w', encoding='utf-8') as out:
        def note(message):
            print(message, file=out, flush=True)
        try:
            if entry.parent != ROMS.resolve() or entry.suffix != '.emues3':
                raise ValueError('invalid EmuES3 launcher entry')
            data = json.loads(entry.read_text(encoding='utf-8'))
            if not isinstance(data, dict) or not isinstance(data.get('exe'),str):
                raise ValueError('invalid EmuES3 launch descriptor')
            if data.get('mode') != 'diagnostic':
                raise ValueError('only diagnostic launches are supported by V79')
            exe = Path(data['exe']).resolve()
            if not exe.is_relative_to(USERDATA.resolve()) or not exe.is_file():
                raise ValueError('local executable missing: ' + str(exe))
            if platform.machine().lower() not in ('aarch64', 'arm64'):
                raise ValueError('native ARM64 expected')
            deps=BASE/'deps-v1'
            if deps.is_dir():
                os.environ['PATH']=str(deps/'bin')+os.pathsep+os.environ.get('PATH','')
                vendor=str(deps/'python')
                sys.path.insert(0,vendor)
                os.environ['PYTHONPATH']=vendor+os.pathsep+os.environ.get('PYTHONPATH','')
            if not (shutil.which('clang') or shutil.which('cc')):
                raise ValueError('native C compiler unavailable on Batocera')
            import capstone  # ARM64 requires the x86 decoder, not a host x86 objdump.
            if not list(capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32).disasm(b'\x90',0x1000)):
                raise ValueError('Capstone x86 decoder unavailable')
            cache = BASE / 'native-cache-v79'
            cache.mkdir(mode=0o700, exist_ok=True)
            report = BASE / 'reports' / 'EmuES3-V79.json'
            note('EmuES3 V79 — diagnostic ARM64; graphic/audio output not implemented')
            note('Executable: ' + str(exe))
            cmd = [sys.executable, str(BASE / 'EmuES3-LocalProbe-Recovery-V79.py'),
                   '--exe', str(exe), '--require-arm64', '--decoder', 'capstone',
                   '--cache-dir', str(cache), '--out', str(report),
                   '--budget', '1000000', '--max-batches', '600', '--timeout-ms', '120000']
            result = subprocess.run(cmd, stdout=out, stderr=subprocess.STDOUT, cwd=BASE, timeout=180)
            note('Exit status: ' + str(result.returncode))
            return result.returncode
        except (OSError,ValueError,KeyError,ImportError,subprocess.TimeoutExpired) as exc:
            note('Launch blocked: ' + str(exc))
            return 1


if __name__ == '__main__':
    raise SystemExit(main())
