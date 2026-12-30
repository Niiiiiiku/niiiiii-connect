# Niiiiii Connect

Программа для подключения к серверам по подписке: Windows, Android, Linux и macOS. Ядро — [Xray](https://github.com/XTLS/Xray-core).
Подходит для любой подписки: ссылка подписки (`https://…`) или ссылки серверов `vless`, `vmess`, `trojan`, `ss`, `hysteria2`.

## Скачать

Все файлы — на странице **[Releases](../../releases/latest)**.

| Система | Файл | Как поставить |
|---|---|---|
| Windows 10/11 | `NiiiiiiConnect-Setup-…exe` | Запустить. Права администратора не нужны. Если Windows покажет «Система Windows защитила ваш компьютер» — «Подробнее» → «Выполнить в любом случае» (у программы нет платной подписи). Без установки — `…-win-x64.zip`. |
| Android 8+ | `NiiiiiiConnect-….apk` | Открыть файл на телефоне и разрешить установку из этого источника. При первом подключении Android спросит разрешение на VPN. |
| Linux, macOS | `NiiiiiiConnect-…-linux-macos.tar.gz` | Распаковать и выполнить `sh install.sh`. Нужен Python 3.8+ (на macOS: `xcode-select --install`). Ядро Xray скачивается с официальной страницы выпусков, контрольная сумма сверяется. Удалить: `sh install.sh --remove`. |

Контрольные суммы — в `SHA256SUMS.txt` выпуска.

## Что умеет

- Подписки с названием, сроком и трафиком из заголовков подписки, правила маршрутизации подписки (формат Happ).
- Список серверов с пингом, «Авто» и балансировка — как задано в подписке.
- Режимы: «По подписке» и «Весь трафик».
- Windows: прокси системы или **TUN** (весь трафик компьютера, переключатель на главном экране), правила для программ, игры напрямую, Discord через сервер (чат, голос, стримы; новый Discord Phoenix тоже), импорт из INCY.
- Android: VPN для всех приложений, само приложение идёт мимо VPN.
- Linux и macOS: прокси системы (GNOME, KDE, macOS) или TUN (нужен пароль администратора). Окно открывается в браузере на `127.0.0.1`, доступ — только по ссылке с ключом.

Ключи, подписки и настройки хранятся только на устройстве. Программа никуда их не отправляет, кроме сервера подписки (при обновлении подписки отправляется ключ устройства `X-Hwid`, его можно выключить в настройках).

## Сборка из исходников

- **Windows** (`windows/`): `bash app/build.sh` — нужен только .NET Framework 4.x из Windows. Выпуск с установщиком: `bash setup/build-release.sh` (рядом с программой должны лежать `xray.exe`, `wintun.dll`, `geoip.dat`, `geosite.dat`, `dvp/`, см. `setup/THIRD-PARTY.md`). Голосовой модуль нового Discord: `bash voice/build.sh` (Rust и компоновщик Visual Studio).
- **Android** (`android/`): `bash build.sh` — JDK 17+, Android SDK (`platforms;android-35`, `build-tools;35.0.0`) и `libv2ray.aar` из [AndroidLibXrayLite](https://github.com/2dust/AndroidLibXrayLite). Gradle не нужен.
- **Linux, macOS** (`desktop/`): сборка не нужна, `sh install.sh`.

## Лицензия

Код — [MIT](LICENSE). Сторонние компоненты — со своими лицензиями, см. [windows/setup/THIRD-PARTY.md](windows/setup/THIRD-PARTY.md).
