#!/bin/sh
B=/userdata/system/emues3
W=$B/emubridge/wine-10.0-amd64-wow64/bin
D=$B/diagnostics/V266-272-$(date +%Y%m%d-%H%M%S)
mkdir -p "$D"
BOX=$(command -v box64) || exit 1
P=$(find "$B/diagnostics" -maxdepth 2 -type d -name prefix | grep '/V258-265-' | sort | tail -1)
[ -n "$P" ] && [ -f "$P/drive_c/windows/syswow64/kernel32.dll" ] || exit 2
export WINEPREFIX="$P" DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/var/run BOX64_DYNAREC=1 WINEDEBUG=-all
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d;dxgi,d3d10,d3d10core,d3d11,wined3d=b'
export PATH="$W:$PATH"
echo "REPORT $D"
{
echo "PREFIX $P"
for c in glxinfo vulkaninfo; do
 if command -v "$c" >/dev/null; then timeout 20 "$c" $( [ "$c" = glxinfo ] && echo -B || echo --summary ) 2>&1 | head -60; fi
done
for mode in default glsl vulkan software; do
 unset WINE_D3D_CONFIG LIBGL_ALWAYS_SOFTWARE
 case "$mode" in
 glsl) export WINE_D3D_CONFIG='renderer=gl,shader_backend=glsl';;
 vulkan) export WINE_D3D_CONFIG='renderer=vulkan';;
 software) export LIBGL_ALWAYS_SOFTWARE=1 WINE_D3D_CONFIG='renderer=gl,shader_backend=glsl';;
 esac
 echo "=== $mode ==="
 export WINEDEBUG=+winediag
 timeout -k 5 75 "$BOX" "$W/wine" "$B/diagnostics/V255/V255-readback.exe" >"$D/$mode.log" 2>&1
 echo "EXIT=$?"
 grep -E 'BEGIN|END|PIXELS|feature level|err:|could not load' "$D/$mode.log" | tail -35
 timeout -k 3 12 "$BOX" "$W/wineserver" -k
 if grep -q 'PIXELS 1360x768.*PASS' "$D/$mode.log"; then echo "PASS BACKEND=$mode"; break; fi
done
} 2>&1 | tee "$D/report.txt"
