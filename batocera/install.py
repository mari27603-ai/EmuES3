#!/usr/bin/env python3
"""Install the EmuES3 system overlay without changing other ES systems."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import xml.etree.ElementTree as ET

SOURCE = Path(__file__).resolve().parent
FILES = ('EmuES3-V21.py','EmuES3-Recovery-V79.py','EmuES3-LocalProbe-Recovery-V79.py')


def write_new(path, content):
    if path.exists():
        if path.read_text(encoding='utf-8') != content:
            raise SystemExit('Existing custom file differs; retained: ' + str(path))
        return
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(content,encoding='utf-8')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path('/userdata'))
    p.add_argument('--game',type=Path,help='Local PE32 executable, under /userdata')
    p.add_argument('--title',default='Mario Kart Arcade GP DX')
    p.add_argument('--source',type=Path,default=SOURCE.parent)
    a=p.parse_args();root=a.root.resolve();base=root/'system'/'emues3';roms=root/'roms'/'emues3'
    if not root.is_dir():p.error('userdata directory missing')
    if a.game:
        game=a.game.resolve()
        if not game.is_relative_to(root):p.error('game must be under userdata')
    else:
        candidates=sorted((root/'roms').rglob('MK_AGP3_FINAL.exe')) if (root/'roms').is_dir() else []
        if len(candidates)>1:p.error('multiple matching executables; specify --game')
        game=candidates[0].resolve() if candidates else roms/'games'/'MK_AGP3_FINAL.exe'
    if not game.is_relative_to(root):p.error('game resolves outside userdata')
    for name in FILES:
        if not (a.source/name).is_file():p.error('missing source: '+name)
    launcher=SOURCE/'launcher.py'
    if not launcher.is_file():p.error('missing launcher.py')
    system=ET.Element('systemList');node=ET.SubElement(system,'system')
    for key,value in [('fullname','EmuES3 - Arcade PC'),('name','emues3'),('manufacturer','EmuES3'),('hardware','arcade'),('path',str(roms)),('extension','.emues3'),('command',f'python3 {base}/launcher.py %ROM%'),('platform','ignore'),('theme','emues3')]:
        ET.SubElement(node,key).text=value
    ET.indent(system);config='<?xml version="1.0" encoding="UTF-8"?>\n'+ET.tostring(system,encoding='unicode')+'\n'
    cfg=root/'system'/'configs'/'emulationstation'/'es_systems_emues3.cfg'
    entry=roms/'arcade-pc.emues3';gamlist=roms/'gamelist.xml'
    descriptor=json.dumps({'mode':'diagnostic','exe':str(game)},ensure_ascii=False,indent=2)+'\n'
    gl=ET.Element('gameList');g=ET.SubElement(gl,'game')
    for key,value in [('path','./'+entry.name),('name',a.title+' — test ARM64'),('desc','EmuES3 V79 : validation du moteur de traduction. Rendu graphique et audio non encore disponibles.')]:ET.SubElement(g,key).text=value
    ET.indent(gl);gamelist='<?xml version="1.0" encoding="UTF-8"?>\n'+ET.tostring(gl,encoding='unicode')+'\n'
    # Check every user-facing file before writing anything, preserving custom changes.
    for path,content in [(cfg,config),(entry,descriptor),(gamlist,gamelist)]:
        if path.exists() and path.read_text(encoding='utf-8')!=content:p.error('custom file already exists; retained: '+str(path))
    base.mkdir(parents=True,exist_ok=True);roms.mkdir(parents=True,exist_ok=True)
    for name in FILES:shutil.copy2(a.source/name,base/name)
    shutil.copy2(launcher,base/'launcher.py')
    write_new(entry,descriptor);write_new(gamlist,gamelist);write_new(cfg,config)
    print('EmuES3 system installed:',cfg)
    print('Executable:',game)
    if not game.is_file():print('NOT FOUND: place your local game files at the path above, or edit the .emues3 entry.')
    print('Refresh/restart EmulationStation manually. Last launch log:',base/'logs'/'last-launch.log')


if __name__=='__main__':main()
