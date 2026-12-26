#!/bin/bash
# Сборка NiiiiiiConnect.exe (Niiiiii Connect): csc из .NET Framework 4.x (есть в любой Windows 10/11), C# 5, WPF. Значок app.ico рисует сама программа (--icon).
set -e; cd "$(dirname "$0")"
F=/c/Windows/Microsoft.NET/Framework64/v4.0.30319; W=$F/WPF
build() { "$F/csc.exe" -nologo -target:winexe -optimize -codepage:65001 -out:${OUT:-../NiiiiiiConnect.exe} $1 -resource:ui.xaml,ui.xaml \
  -r:$W/PresentationFramework.dll -r:$W/PresentationCore.dll -r:$W/WindowsBase.dll -r:$F/System.Xaml.dll -r:$F/System.Web.Extensions.dll -r:$F/System.Windows.Forms.dll -r:$F/System.Drawing.dll -r:$F/System.dll NiiiiiiGame.cs Core.cs Routing.cs Glow.cs; }
[ -f app.ico ] || { build ""; ../NiiiiiiConnect.exe --icon "$(cygpath -w "$PWD/app.ico")"; }
build "-win32icon:app.ico"; echo "собрано: $(ls -la ${OUT:-../NiiiiiiConnect.exe} | awk '{print $5}') байт"
