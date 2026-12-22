#!/bin/sh
set -u
B=/userdata/system/emues3
W=$B/emubridge/wine-10.0-amd64-wow64/bin
D=$B/diagnostics/V258-265-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
BOX=$(command -v box64) || exit 1
export DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run
export BOX64_DYNAREC=1 WINEDEBUG=-all
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10,d3d10core,d3d11,wined3d=b'
export PATH="$W:$PATH"
exec 3>&1
exec >"$D/report.txt" 2>&1
echo "REPORT $D" >&3
run() {
 name=$1; secs=$2; shift 2
 timeout "$secs" "$@" >"$D/$name.log" 2>&1
 rc=$?
 echo "$name EXIT=$rc"
 tail -12 "$D/$name.log"
 return "$rc"
}
echo '=== V258 inventory ==='
"$BOX" --version 2>&1 | head -5
find "$W/.." -iname kernel32.dll -o -iname ntdll.dll -o -iname wow64cpu.dll
for P in "$B/diagnostics/V257/prefix-wow64" "$D/prefix"; do
 export WINEPREFIX="$P"
 unset WINEARCH
 echo "=== V259 prefix $P ==="
 if [ ! -d "$P" ]; then
   run boot 150 "$BOX" "$W/wine" wineboot.exe -i || true
 fi
 for a in system32 syswow64; do
   ls -l "$P/drive_c/windows/$a/kernel32.dll" "$P/drive_c/windows/$a/ntdll.dll"
 done
 echo '=== V260 Windows 64 and 32 ==='
 run cmd64 35 "$BOX" "$W/wine" 'C:\windows\system32\cmd.exe' /c ver || true
 if run cmd32 35 "$BOX" "$W/wine" 'C:\windows\syswow64\cmd.exe' /c ver; then
   echo '=== V261-263 D3D readback ==='
   export WINEDEBUG=+loaddll,+seh
   run readback 90 "$BOX" "$W/wine" "$B/diagnostics/V255/V255-readback.exe" || true
   grep -E 'BEGIN|END|PIXELS|could not load' "$D/readback.log"
   export WINEDEBUG=-all
   if grep -q 'PIXELS 1360x768.*PASS' "$D/readback.log"; then
     echo 'V264-265 presentation/game: pending dedicated probe'
     timeout 15 "$BOX" "$W/wineserver" -k
     break
   fi
 fi
 timeout 15 "$BOX" "$W/wineserver" -k
done
cat "$D/report.txt" >&3
