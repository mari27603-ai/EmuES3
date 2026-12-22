#!/usr/bin/env python3
import pathlib,struct,re,collections
G=pathlib.Path('/userdata/roms/emues3/games')
# D3D10 tokenized shader opcode values from d3d10tokenizedprogramformat.hpp
ops=collections.Counter(); stages=collections.Counter(); formats=collections.Counter()
for p in G.rglob('*'):
 if not p.is_file() or p.stat().st_size>256*1024*1024:continue
 try:b=p.read_bytes()
 except OSError:continue
 if b[:4]==b'DDS ' and len(b)>=128:
  h,w=struct.unpack_from('<II',b,12);f=b[84:88];formats[f]+=w*h
 for m in re.finditer(b'DXBC',b):
  o=m.start()
  try:
   one,size,n=struct.unpack_from('<III',b,o+20)
   if one!=1 or not 32<=size<=len(b)-o or not 1<=n<=128 or 32+4*n>size:continue
   for j in range(n):
    c=struct.unpack_from('<I',b,o+32+4*j)[0]
    if c+16>size or b[o+c:o+c+4] not in (b'SHDR',b'SHEX'):continue
    length,version,total=struct.unpack_from('<III',b,o+c+4)
    if length<8 or c+8+length>size or total*4>length:continue
    stage=version>>16; i=2
    while i<total:
     t=struct.unpack_from('<I',b,o+c+8+i*4)[0];op=t&2047;ln=(t>>24)&127
     if op==53 and i+1<total:ln=struct.unpack_from('<I',b,o+c+8+(i+1)*4)[0]
     if not ln or i+ln>total:break
     ops[(stage,op)]+=1;i+=ln
    stages[(stage,i==total)]+=1
  except struct.error:continue
print('SHADER PARSE',dict(stages))
for stage in sorted(set(k[0] for k in ops)):
 print('STAGE',stage,'OPCODE COUNTS',sorted((op,n) for (s,op),n in ops.items() if s==stage))
print('DDS base level decoded RGBA bytes',[(repr(f),n*4) for f,n in formats.items()])
print('=== PE GRAPHICS IMPORTS ===')
for p in G.glob('*.exe'):
 b=p.read_bytes()
 try:
  pe=struct.unpack_from('<I',b,60)[0]; ns=struct.unpack_from('<H',b,pe+6)[0]; sz=struct.unpack_from('<H',b,pe+20)[0]; opt=pe+24; magic=struct.unpack_from('<H',b,opt)[0]; wide=magic==0x20b; dd=opt+(112 if wide else 96); rva=struct.unpack_from('<I',b,dd+8)[0]; sections=[]
  for i in range(ns):
   a=opt+sz+i*40; vs,va,rs,rp=struct.unpack_from('<IIII',b,a+8);sections.append((va,rs,rp))
  def off(r):
   for va,rs,rp in sections:
    if va<=r<va+rs:return rp+r-va
   raise ValueError(r)
  def string(a):return b[a:b.index(0,a)].decode('ascii','replace')
  a=off(rva)
  while True:
   oft,_,_,name,ft=struct.unpack_from('<IIIII',b,a);a+=20
   if not name:break
   dll=string(off(name))
   if not re.search('d3d|dxgi|dinput|xinput',dll,re.I):continue
   print(p.name,dll)
   q=off(oft or ft); step=8 if wide else 4
   while True:
    x=int.from_bytes(b[q:q+step],'little');q+=step
    if not x:break
    print(' ', 'ordinal '+str(x&65535) if x>>(step*8-1) else string(off(x)+2))
 except (ValueError,struct.error,IndexError) as e:print('PE parse error',p,e)
