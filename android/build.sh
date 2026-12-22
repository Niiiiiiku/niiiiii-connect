#!/bin/bash
# Сборка APK без Gradle: aapt2 → javac → d8 → zipalign → apksigner. Нужны: JDK 17+, Android SDK (platforms;android-35, build-tools;35.0.0),
# libv2ray.aar (ядро Xray для Android, github.com/2dust/AndroidLibXrayLite) в $LIBS. Подпись — ключ из $KEYSTORE (создаётся при первой сборке).
set -e; cd "$(dirname "$0")"; PY=${PY:-python3}
SDK=${ANDROID_SDK:-$HOME/Android/sdk}; BT=$SDK/build-tools/35.0.0; JAR=$SDK/platforms/android-35/android.jar
LIBS=${LIBS:-$HOME/Android/libs}; KEYSTORE=${KEYSTORE:-$HOME/Android/niiiiii-release.jks}
V=$(grep -oP 'versionName="\K[^"]+' AndroidManifest.xml)
CV=$(grep -oP 'String VER = "\K[^"]+' src/com/niiiiii/connect/Core.java); [ "$CV" = "$V" ] || { echo "!! версия в Core.java ($CV) не равна versionName ($V)"; exit 1; }   # 23.12: 1.2.0 вышла с VER 1.1.20
EXE=; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXE=.exe; BAT=.bat ;; esac
rm -rf out/build; mkdir -p out/build/{res,classes,dex,aar,apk}
cp ../desktop/ui.html assets/ui.html
"$PY" -I -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$LIBS/libv2ray.aar" out/build/aar
"$BT/aapt2$EXE" compile --dir res -o out/build/res.zip
"$BT/aapt2$EXE" link -o out/build/base.apk -I "$JAR" --manifest AndroidManifest.xml -A assets --java out/build/gen out/build/res.zip --min-sdk-version 26 --target-sdk-version 35 --version-name "$V"
W(){ [ -n "$EXE" ] && cygpath -w "$1" || echo "$1"; }; SEP=":"; [ -n "$EXE" ] && SEP=";"
javac -nowarn -encoding UTF-8 --release 11 -cp "$(W "$JAR")$SEP$(W out/build/aar/classes.jar)" -d out/build/classes $(find src out/build/gen -name '*.java') 2>&1 | grep -v "^Note:" || true
[ -f out/build/classes/com/niiiiii/connect/MainActivity.class ] || { echo "javac: ошибка"; exit 1; }
"$BT/d8$BAT" --release --min-api 26 --lib "$JAR" --output out/build/dex $(find out/build/classes -name '*.class') out/build/aar/classes.jar
cp out/build/base.apk out/build/u.apk
(cd out/build/dex && "$PY" -I -c "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],'a'); z.write('classes.dex')" ../u.apk)
(cd out/build/aar && "$PY" -I -c "
import zipfile,sys,os
z=zipfile.ZipFile(sys.argv[1],'a',zipfile.ZIP_DEFLATED)
for abi in ('arm64-v8a','armeabi-v7a','x86_64'):
    p='jni/'+abi+'/libgojni.so'
    if os.path.exists(p): z.write(p,'lib/'+abi+'/libgojni.so')
" ../u.apk)
"$BT/zipalign$EXE" -f -p 4 out/build/u.apk out/build/a.apk
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -keystore "$KEYSTORE" -alias niiiiii -keyalg RSA -keysize 3072 -validity 10000 -storepass "${KS_PASS:?задайте KS_PASS}" -keypass "$KS_PASS" -dname "CN=Niiiiii Connect" >/dev/null
fi
"$BT/apksigner$BAT" sign --ks "$KEYSTORE" --ks-key-alias niiiiii --ks-pass env:KS_PASS --out "out/NiiiiiiConnect-$V.apk" out/build/a.apk
rm -rf out/build; ls -la out/*.apk | awk '{print $5, $9}'
