#!/bin/bash
# Выпуск для Windows: NiiiiiiConnect-Setup-<версия>.exe (установщик) и NiiiiiiConnect-<версия>-win-x64.zip (без установки).
# Нужны рядом с программой: xray.exe, wintun.dll, geoip.dat, geosite.dat, dvp/ (см. THIRD-PARTY.md). Результат — в setup/out/.
set -e; cd "$(dirname "$0")"; R=$(cd ..; pwd)
F=/c/Windows/Microsoft.NET/Framework64/v4.0.30319
V=$(grep -oP 'AssemblyVersion\("\K[0-9]+\.[0-9]+\.[0-9]+' ../app/NiiiiiiGame.cs)
PY=${PY:-python}
rm -rf stage out; mkdir -p stage/dvp out
(cd ../app && OUT=../setup/stage/NiiiiiiConnect.exe bash build.sh)
cp "$R/xray.exe" "$R/wintun.dll" "$R/geoip.dat" "$R/geosite.dat" stage/; cp "$R/dvp/DWrite.dll" "$R/dvp/force-proxy.dll" "$R/dvp/nc-voice.dll" stage/dvp/
grep -q "$(sha256sum < "$R/dvp/nc-voice.dll" | cut -c1-64 | tr a-f A-F)" ../app/NiiiiiiGame.cs || { echo "VoiceSha в NiiiiiiGame.cs не от этого nc-voice.dll"; exit 1; }
cp THIRD-PARTY.md stage/
"$PY" -I -c "
import zipfile, os, sys
with zipfile.ZipFile(sys.argv[2], 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for d, _, fs in os.walk(sys.argv[1]):
        for f in fs: p = os.path.join(d, f); z.write(p, os.path.relpath(p, sys.argv[1]))
" stage payload.zip
cp payload.zip "out/NiiiiiiConnect-$V-win-x64.zip"
printf '[assembly: System.Reflection.AssemblyVersion("%s.0")]\n[assembly: System.Reflection.AssemblyTitle("Niiiiii Connect Setup")]\n' "$V" > Ver.cs
"$F/csc.exe" -nologo -target:winexe -optimize -codepage:65001 -win32icon:../app/app.ico -out:"out/NiiiiiiConnect-Setup-$V.exe" -resource:payload.zip,payload.zip \
  -r:$F/System.IO.Compression.dll -r:$F/System.IO.Compression.FileSystem.dll -r:$F/System.Windows.Forms.dll -r:$F/System.Core.dll Setup.cs Ver.cs
rm -rf stage payload.zip Ver.cs
(cd out && sha256sum * > SHA256SUMS.txt); ls -la out | awk 'NR>3{print $5, $9}'
