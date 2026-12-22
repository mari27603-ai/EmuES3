#!/bin/sh
B=/userdata/system/emues3
L=$B/emuvk/Lavapipe-V218
D=$B/diagnostics/V292-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
echo "REPORT $D"
F=$(find "$B" /usr/lib -name 'libLLVM.so.19.1' 2>/dev/null | head -1)
if [ -z "$F" ]; then
 echo '=== Download Debian arm64 LLVM19 ==='
 U=https://deb.debian.org/debian/pool/main/l/llvm-toolchain-19/
 curl -fsSL --max-time 40 "$U" -o "$D/index.html" || exit 1
 N=$(python3 - "$D/index.html" <<'PY'
import re,sys
s=open(sys.argv[1]).read()
a=re.findall(r'href="(libllvm19_[^"]+_arm64\.deb)"',s)
print(next((x for x in reversed(a) if 'deb12' in x),a[-1] if a else ''))
PY
)
 [ -n "$N" ] || exit 2
 curl -fsSL --max-time 300 "$U$N" -o "$D/llvm.deb" || exit 3
 python3 - "$D" <<'PY'
import pathlib,sys,tarfile,io
d=pathlib.Path(sys.argv[1]);b=(d/'llvm.deb').read_bytes();p=8
while p+60<=len(b):
 h=b[p:p+60];n=int(h[48:58]);name=h[:16].strip().rstrip(b'/');p+=60
 if name.startswith(b'data.tar'):
  with tarfile.open(fileobj=io.BytesIO(b[p:p+n]),mode='r:*') as t:
   t.extractall(d/'llvm',filter='data')
  break
 p+=n+n%2
PY
 F=$(find "$D/llvm" -name 'libLLVM.so.19.1' | head -1)
fi
[ -n "$F" ] || exit 4
export LD_LIBRARY_PATH="$(dirname "$F"):$L:$L/extracted/usr/lib/aarch64-linux-gnu:${LD_LIBRARY_PATH:-}"
echo "LLVM $F"
ldd "$L/libvulkan_lvp.so" 2>&1 | tee "$D/deps.log"
ldd "$F" 2>&1 | tee "$D/llvm-deps.log"
if grep -q 'not found' "$D/deps.log" "$D/llvm-deps.log"; then echo 'DEPENDENCIES STILL MISSING'; exit 5; fi
S="$D/v291.sh"
curl -fsSL https://raw.githubusercontent.com/mari27603-ai/EmuES3/f5299a3079bafab3f9e6d6db3c7c8bcdb57ff166/diagnostics/V291-local-lvp.sh -o "$S" && sh "$S"
