#!/usr/bin/env python3
"""Download verified ARM64 dependencies on Termux; install locally on Batocera."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

ZIG_NAME='zig-aarch64-linux-0.15.2.tar.xz'
ZIG_SHA='958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f'
CAP_NAME='capstone-5.0.9-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.whl'
CAP_SHA='41772ad0c71aa5d3e97d541e802593c2e71fb94ac7e20d4202f97ce2a3eb8ed5'


def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def fetch(url,dest,digest):
    if dest.exists() and sha(dest)==digest:return
    temp=dest.with_suffix(dest.suffix+'.partial')
    with urllib.request.urlopen(url,timeout=60) as response,temp.open('wb') as out:
        while chunk:=response.read(1<<20):out.write(chunk)
    if sha(temp)!=digest:raise ValueError('checksum mismatch: '+dest.name)
    temp.replace(dest)


def download(folder):
    folder.mkdir(parents=True,exist_ok=True)
    fetch('https://ziglang.org/download/0.15.2/'+ZIG_NAME,folder/ZIG_NAME,ZIG_SHA)
    with urllib.request.urlopen('https://pypi.org/pypi/capstone/5.0.9/json',timeout=30) as f:metadata=json.load(f)
    matches=[x for x in metadata['urls'] if x['filename']==CAP_NAME and x['digests']['sha256']==CAP_SHA]
    if len(matches)!=1:raise ValueError('pinned Capstone wheel unavailable')
    fetch(matches[0]['url'],folder/CAP_NAME,CAP_SHA)
    print('Verified archives:',folder)


def verify(deps):
    if platform.machine().lower() not in ('aarch64','arm64'):raise ValueError('ARM64 Linux target required')
    env=os.environ.copy();env['PYTHONPATH']=str(deps/'python')
    subprocess.run([sys.executable,'-c','import capstone; assert list(capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32).disasm(b"\\x90",4096)); print("Capstone:",capstone.__version__)'],env=env,check=True,timeout=30)
    cc=deps/'bin'/'cc'
    subprocess.run([str(cc),'--version'],check=True,timeout=30)
    with tempfile.TemporaryDirectory(dir=deps.parent) as temp:
        source=Path(temp)/'probe.c';library=Path(temp)/'probe.so'
        source.write_text('int emues3_probe(void) { return 79; }\n')
        subprocess.run([str(cc),'-std=c11','-O1','-ffp-contract=off','-fPIC','-shared',str(source),'-o',str(library),'-lm'],check=True,timeout=300)
        lib=ctypes.CDLL(str(library));assert lib.emues3_probe()==79
    print('ARM64 shared library compiled and loaded successfully')


def extract_zig(source,stage,expanded=None,expanded_sha=None):
    # Batocera's Buildroot Python may have no _lzma module. The compressed
    # source is SHA-256 verified before this function is called.
    if expanded is not None:
        if not expanded_sha or sha(expanded)!=expanded_sha:raise ValueError('expanded tar checksum mismatch')
        with tarfile.open(expanded,'r:') as archive:archive.extractall(stage,filter='data')
        return
    try:
        with tarfile.open(source,'r:xz') as archive:archive.extractall(stage,filter='data')
        return
    except tarfile.CompressionError:
        pass
    xz=shutil.which('xz')
    seven=shutil.which('7z') or shutil.which('7zz') or shutil.which('7za')
    if xz:cmd=[xz,'-dc','--',str(source)]
    elif seven:cmd=[seven,'x','-so',str(source)]
    else:raise ValueError('No XZ decoder on target; supply a verified --expanded-tar from Termux')
    with tempfile.TemporaryDirectory(prefix='.zig-unpack-',dir=stage.parent) as temp:
        raw=Path(temp)/'zig.tar'
        with raw.open('wb') as out:subprocess.run(cmd,stdout=out,check=True,timeout=300)
        with tarfile.open(raw,'r:') as archive:archive.extractall(stage,filter='data')


def install(folder,base,expanded=None,expanded_sha=None):
    if platform.machine().lower() not in ('aarch64','arm64'):raise ValueError('installation must run on ARM64 Linux')
    for name,digest in ((ZIG_NAME,ZIG_SHA),(CAP_NAME,CAP_SHA)):
        if sha(folder/name)!=digest:raise ValueError('checksum mismatch: '+name)
    base.mkdir(parents=True,exist_ok=True);target=base/'deps-v1'
    if target.exists():verify(target);return
    with tempfile.TemporaryDirectory(prefix='.deps-stage-',dir=base) as temp:
        stage=Path(temp)/'deps-v1';stage.mkdir()
        extract_zig(folder/ZIG_NAME,stage,expanded,expanded_sha)
        with zipfile.ZipFile(folder/CAP_NAME) as wheel:
            for entry in wheel.infolist():
                path=Path(entry.filename)
                if path.is_absolute() or '..' in path.parts:raise ValueError('unsafe wheel path')
            wheel.extractall(stage/'python')
        bindir=stage/'bin';bindir.mkdir();cache=stage/'zig-cache';cache.mkdir()
        wrapper=bindir/'cc';wrapper.write_text('#!/bin/sh\nset -eu\nD=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)\nexport ZIG_GLOBAL_CACHE_DIR="$D/zig-cache"\nexport ZIG_LOCAL_CACHE_DIR="$D/zig-cache/local"\nif [ "$#" -eq 1 ] && [ "$1" = --version ]; then\n  printf "Zig C compiler "\n  exec "$D/zig-aarch64-linux-0.15.2/zig" version\nfi\nexec "$D/zig-aarch64-linux-0.15.2/zig" cc -target aarch64-linux-gnu "$@"\n')
        wrapper.chmod(0o755)
        (bindir/'clang').symlink_to('cc')
        verify(stage)
        stage.rename(target)
    print('Dependencies ready:',target)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['download','install','verify']);p.add_argument('folder',type=Path);p.add_argument('--base',type=Path,default=Path('/userdata/system/emues3'));p.add_argument('--expanded-tar',type=Path);p.add_argument('--expanded-sha');a=p.parse_args()
    if a.action=='download':download(a.folder)
    elif a.action=='install':install(a.folder,a.base,a.expanded_tar,a.expanded_sha)
    else:verify(a.base/'deps-v1')


if __name__=='__main__':main()
