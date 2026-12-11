#!/bin/sh
# Установка Niiiiii Connect на Linux и macOS (без прав администратора):
#   sh install.sh            — поставить или обновить
#   sh install.sh --remove   — удалить вместе с подписками и настройками
# Ядро Xray скачивается с официальной страницы выпусков XTLS/Xray-core, контрольная сумма сверяется.
set -eu
XRAY_VER="26.11.9"
SRC=$(cd "$(dirname "$0")" && pwd)
OS=$(uname -s); ARCH=$(uname -m)
if [ "$OS" = Darwin ]; then
  DATA="$HOME/Library/Application Support/Niiiiii Connect"
  case "$ARCH" in arm64) PKG=macos-arm64-v8a ;; *) PKG=macos-64 ;; esac
else
  DATA="${XDG_DATA_HOME:-$HOME/.local/share}/niiiiii-connect"
  case "$ARCH" in x86_64|amd64) PKG=linux-64 ;; aarch64|arm64) PKG=linux-arm64-v8a ;; armv7l) PKG=linux-arm32-v7a ;; *) echo "Неизвестная архитектура: $ARCH"; exit 1 ;; esac
fi
APP="$DATA/app"; BIN="$DATA/bin"

if [ "${1:-}" = "--remove" ]; then
  [ -f "$DATA/ui.json" ] && pkill -f "$APP/niiiiii_connect.py" 2>/dev/null || true
  rm -rf "$DATA" "$HOME/.local/share/applications/niiiiii-connect.desktop" "$HOME/.local/bin/niiiiii-connect" "$HOME/Applications/Niiiiii Connect.app"
  echo "Niiiiii Connect удалена."; exit 0
fi

command -v python3 >/dev/null || { echo "Нужен Python 3.8 или новее (python3). На macOS: xcode-select --install"; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || { echo "Нужен Python 3.8 или новее"; exit 1; }
command -v curl >/dev/null || { echo "Нужна программа curl"; exit 1; }

mkdir -p "$APP" "$BIN"; chmod 700 "$DATA"
cp "$SRC/niiiiii_connect.py" "$SRC/ui.html" "$APP/"
[ -f "$SRC/icon.png" ] && cp "$SRC/icon.png" "$APP/"

if [ ! -x "$BIN/xray" ] || ! "$BIN/xray" version 2>/dev/null | grep -q "Xray $XRAY_VER"; then
  T=$(mktemp -d); U="https://github.com/XTLS/Xray-core/releases/download/v$XRAY_VER/Xray-$PKG.zip"
  echo "Скачиваю ядро Xray $XRAY_VER ($PKG)…"
  curl -fsSL --proto =https -o "$T/x.zip" "$U"; curl -fsSL --proto =https -o "$T/x.dgst" "$U.dgst"
  WANT=$(grep -i 'SHA2-256' "$T/x.dgst" | head -1 | awk '{print $NF}')
  # 11.12, аудит: суммы закреплены в установщике — подмена файла и .dgst на странице выпуска не пройдёт
  case "$XRAY_VER/$PKG" in
    26.11.9/linux-64) PIN=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
    26.11.9/linux-arm64-v8a) PIN=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
    26.11.9/linux-arm32-v7a) PIN=19c51e08a6562705fb1cb032a84fd87df21d7e27b194f035be7e754dbe3a97b3 ;;
    26.11.9/macos-64) PIN=488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0 ;;
    26.11.9/macos-arm64-v8a) PIN=233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26 ;;
    *) PIN=$WANT ;;
  esac
  [ "$WANT" = "$PIN" ] || WANT=
  if command -v sha256sum >/dev/null; then GOT=$(sha256sum "$T/x.zip" | awk '{print $1}'); else GOT=$(shasum -a 256 "$T/x.zip" | awk '{print $1}'); fi
  [ -n "$WANT" ] && [ "$WANT" = "$GOT" ] || { echo "Контрольная сумма ядра не совпала — установка остановлена"; rm -rf "$T"; exit 1; }
  python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2], ["xray", "geoip.dat", "geosite.dat"])' "$T/x.zip" "$T/x"
  install -m 755 "$T/x/xray" "$BIN/xray"; for f in geoip.dat geosite.dat; do [ -f "$BIN/$f" ] || cp "$T/x/$f" "$BIN/$f"; done
  rm -rf "$T"
fi
# базы правил: свои из пакета (как у Niiiiii VPS), иначе из выпуска Xray
for f in geoip.dat geosite.dat; do [ -f "$SRC/$f" ] && cp "$SRC/$f" "$BIN/$f"; done

if [ "$OS" = Darwin ]; then
  A="$HOME/Applications/Niiiiii Connect.app/Contents"; mkdir -p "$A/MacOS" "$A/Resources"
  cat > "$A/MacOS/niiiiii-connect" <<EOF
#!/bin/sh
exec /usr/bin/env python3 "$APP/niiiiii_connect.py" "\$@"
EOF
  chmod 755 "$A/MacOS/niiiiii-connect"
  cat > "$A/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Niiiiii Connect</string><key>CFBundleIdentifier</key><string>com.niiiiii.connect</string>
<key>CFBundleExecutable</key><string>niiiiii-connect</string><key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.1.0</string><key>LSUIElement</key><true/>
</dict></plist>
EOF
  echo "Готово. Программа: ~/Applications/Niiiiii Connect.app (или: python3 \"$APP/niiiiii_connect.py\")"
else
  mkdir -p "$HOME/.local/bin" "$HOME/.local/share/applications"
  printf '#!/bin/sh\nexec python3 "%s/niiiiii_connect.py" "$@"\n' "$APP" > "$HOME/.local/bin/niiiiii-connect"; chmod 755 "$HOME/.local/bin/niiiiii-connect"
  cat > "$HOME/.local/share/applications/niiiiii-connect.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Niiiiii Connect
Comment=Подключение к серверам по подписке
Exec=$HOME/.local/bin/niiiiii-connect
Icon=$APP/icon.png
Terminal=false
Categories=Network;
EOF
  echo "Готово. Niiiiii Connect есть в меню программ, или команда: niiiiii-connect"
fi
