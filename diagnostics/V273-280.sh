#!/bin/sh
B=/userdata/system/emues3
W=$B/emubridge/wine-10.0-amd64-wow64/bin
D=$B/diagnostics/V273-280-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
BOX=$(command -v box64) || exit 1
P=$(find "$B/diagnostics" -maxdepth 2 -type d -name prefix | grep '/V258-265-' | sort | tail -1)
[ -f "$P/drive_c/windows/syswow64/kernel32.dll" ] || exit 2
echo "REPORT $D"
export DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1
export PATH="$W:$PATH"
{
echo '=== Vulkan features ==='
timeout 30 vulkaninfo >"$D/vulkan.txt" 2>&1
grep -E 'geometryShader |tessellationShader |shaderInt64 |shaderFloat64 |transformFeedback |robustBufferAccess2 |nullDescriptor |dynamicRendering |synchronization2 |descriptorIndexing ' "$D/vulkan.txt"
echo '=== Existing DXVK DLLs ==='
find "$B" -iname dxgi.dll -o -iname d3d10core.dll -o -iname d3d11.dll >"$D/dlls.txt"
head -60 "$D/dlls.txt"
for ver in 2.3.1 1.10.3; do
 echo "=== DXVK $ver ==="
 A="$D/dxvk-$ver.tar.gz"
 curl -fL --connect-timeout 15 --max-time 180 "https://github.com/doitsujin/dxvk/releases/download/v$ver/dxvk-$ver.tar.gz" -o "$A" || continue
 tar -xzf "$A" -C "$D" || continue
 export WINEPREFIX="$D/prefix-$ver"
 cp -a "$P" "$WINEPREFIX" || continue
 for a in x32 x64; do
  dest=syswow64
  [ "$a" = x64 ] && dest=system32
  for dll in dxgi d3d10core d3d11 d3d10 d3d10_1; do
   f="$D/dxvk-$ver/$a/$dll.dll"
   [ ! -f "$f" ] || cp "$f" "$WINEPREFIX/drive_c/windows/$dest/$dll.dll"
  done
 done
 export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10core,d3d11=n;d3d10,d3d10_1=n,b'
 export DXVK_LOG_PATH="$D" DXVK_LOG_LEVEL=info WINEDEBUG=+winediag
 unset WINE_D3D_CONFIG LIBGL_ALWAYS_SOFTWARE
 timeout -k 5 90 "$BOX" "$W/wine" "$B/diagnostics/V255/V255-readback.exe" >"$D/dxvk-$ver.log" 2>&1
 echo "EXIT=$?"
 tail -60 "$D/dxvk-$ver.log"
 timeout -k 3 12 "$BOX" "$W/wineserver" -k
 if grep -q 'PIXELS 1360x768.*PASS' "$D/dxvk-$ver.log"; then echo "PASS $ver"; break; fi
done
} 2>&1 | tee "$D/report.txt"
