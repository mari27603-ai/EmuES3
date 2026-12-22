#!/usr/bin/env python3
import pathlib,re,struct,json,collections,subprocess
B=pathlib.Path('/userdata/system/emues3')
G=pathlib.Path('/userdata/roms/emues3/games')
D=B/'diagnostics/V281-287';D.mkdir(parents=True,exist_ok=True)
v=subprocess.run(['vulkaninfo'],capture_output=True,text=True,timeout=45).stdout
required='geometryShader robustBufferAccess shaderStorageImageWriteWithoutFormat shaderDrawParameters depthClamp depthBiasClamp fillModeNonSolid sampleRateShading shaderClipDistance shaderCullDistance textureCompressionBC hostQueryReset occlusionQueryPrecise independentBlend multiViewport fullDrawIndexUint32 shaderImageGatherExtended transformFeedback geometryStreams'.split()
print('=== DXVK 1.10.3 FL10 requirements ===')
for k in required:
 m=re.search(r'^\s*'+k+r'\s*=\s*(true|false)',v,re.M)
 print(k,m.group(1) if m else 'UNKNOWN')
print('=== GAME GRAPHICS INVENTORY ===')
counts=collections.Counter(); examples={}; apis=collections.Counter()
for p in G.rglob('*'):
 if not p.is_file():continue
 try:
  if p.stat().st_size>256*1024*1024: counts['skipped_large']+=1;continue
  b=p.read_bytes()
 except OSError:continue
 if p.suffix.lower() in ('.exe','.dll'):
  hits=re.findall(rb'(?i)(?:d3d(?:9|10(?:_1|core)?|11|12)|dxgi|d3dcompiler_[0-9]+|opengl32)\.dll',b)
  if hits: print(p.relative_to(G),sorted(set(x.decode().lower() for x in hits)));apis.update(x.decode().lower() for x in hits)
 for m in re.finditer(b'DXBC',b):
  o=m.start()
  try:
   one,size,n=struct.unpack_from('<III',b,o+20)
   if one!=1 or not 32<=size<=len(b)-o or not 1<=n<=128 or 32+4*n>size:continue
   for j in range(n):
    c=struct.unpack_from('<I',b,o+32+4*j)[0]
    if c+12>size:continue
    tag=b[o+c:o+c+4]
    if tag not in (b'SHDR',b'SHEX'):continue
    length,token=struct.unpack_from('<II',b,o+c+4)
    if length<8 or c+8+length>size:continue
    stage={0:'PS',1:'VS',2:'GS',3:'HS',4:'DS',5:'CS'}.get(token>>16,'unknown')
    key=f'{stage}_{(token>>4)&15}_{token&15}'
    counts[key]+=1;examples.setdefault(key,str(p.relative_to(G)))
  except struct.error:continue
 if b[:4]==b'DDS ' and len(b)>=128:
  fourcc=b[84:88];counts['DDS '+repr(fourcc)]+=1
print('SHADERS/TEXTURES',json.dumps(counts,indent=2))
print('EXAMPLES',json.dumps(examples,indent=2))
print('API strings (not verified imports)',dict(apis))
print('Static scan only: packed or runtime-generated shaders may be absent.')
