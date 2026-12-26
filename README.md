# AI Guard (Claude × Agy) — v6.0.4

[![Latest Release](https://img.shields.io/github/v/release/MulphanN1/ai-guard?label=release&color=3186ff)](https://github.com/MulphanN1/ai-guard/releases/latest)
[![CI](https://github.com/MulphanN1/ai-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/MulphanN1/ai-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-38c980)](LICENSE)

Автономная утилита для Windows 10/11 (x64) для безопасной работы с **Claude AI**, **Google Antigravity 2.0**, **`agy.exe` CLI** и **Gemini** через любой VPN.

## Скачать готовый `.exe`

Перейди в **[Releases](https://github.com/MulphanN1/ai-guard/releases/latest)**:
- **`AIGuard-vX.Y.Z-Windows-x64-Portable.exe`** — один готовый файл (`--onefile`), скачал и запустил.
- **`AIGuard-vX.Y.Z-Windows-x64.zip`** — быстрая сборка (`--onedir`, старт ~0.3 с), распакуй в постоянную папку и запускай `AIGuard.exe`.
- **`SHA256SUMS.txt`** — контрольные суммы релизов.

> Личные настройки хранятся отдельно в `%APPDATA%\AIGuard\` (или рядом в `data\`, если создать пустой файл `portable.flag`).

## Возможности v6.0

- **Два режима в одном приложении** (+ два ярлыка на Рабочем столе: `AI Guard (Простой)` и `AI Guard (Расширенный)`):
  - **Простой режим:** один экран с кольцом статуса и **цикличной автопочинкой** (`AutoHealEngine`) — сам проверяет и чинит VPN, DNS/DoH, Firewall KS, пояс и Chrome, а как только всё зелёное, открывает кнопки запуска.
  - **Расширенный режим:** полная проверка IP/региона/Google GL, процессы, Kill-Switch, риски, история выходов и тонкие настройки.
- **Постоянные права администратора без окон UAC:** один клик «Включить права админа (без UAC)» создаёт 4 задачи Планировщика Windows (`HighestAvailable`) — дальше оба ярлыка и автозапуск стартуют сразу от админа без UAC.
- **Надёжный Tunnel Watchdog (`iphlpapi.dll`):** проверяет реальный маршрут `0.0.0.0/0` (~1 с реакция) и игнорирует `Radmin VPN`, `Teredo`, `Hyper-V` и другие псевдо-адаптеры.
- **Windows Firewall Kill-Switch:** блокирует прямой IPv4+IPv6 выход `Antigravity.exe`, `language_server.exe`, `agy.exe`, `Claude` (и опционально `Chrome`) мимо VPN. Статус читается через `netsh`.
- **Строгий DNS DoH (NRPT):** включает `1.1.1.1` / `1.0.0.1` без открытого UDP-фолбэка на `8.8.8.8`. На ноутбуках можно отключить тумблером **«Менять системный DNS Windows»** и в 1 клик нажать **«Вернуть обычный DNS»**, чтобы не ломать captive-порталы вроде `bmstu_wifi` и домашний DNS.
- **Параллельная проверка Google API:** устраняет ложные падения индекса из-за подвисания одного из эндпоинтов (`cloudcode-pa` / `generativelanguage`).
- **Встроенное автообновление из GitHub Releases:** кнопка `⬆ Обновить` появляется автоматически при выходе нового релиза (с проверкой `SHA256SUMS.txt`, запуском апдейтера вне Job Object задачи Планировщика и атомарным перезапуском).
- **Запуск ИИ-приложений без прав админа:** `Antigravity.exe`, `Claude Desktop` и `Chrome` стартуют с обычными правами (Medium IL через токен `explorer.exe`), чтобы глобальные хоткеи и авто-вставка (UIPI) в сторонних утилитах продолжали работать.
- **Экстренный Kill-Switch `Ctrl+Alt+K`:** мгновенно закрывает защищаемые процессы и сбрасывает кэш DNS.

## Запуск из исходников и сборка

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe src\main.py
```

Сборка обоих релизных артефактов + privacy-проверка + `SHA256SUMS.txt`:

```powershell
.\.venv\Scripts\python.exe build.py --all --check-privacy
```

Релизы публикуются автоматически через GitHub Actions (`.github/workflows/release.yml`) при пуше тега `v*`.

## Как устроено автообновление

1. Через ~3,5 секунды после запуска (или по кнопке **«Проверить обновления»** в Настройках) AI Guard опрашивает `https://api.github.com/repos/MulphanN1/ai-guard/releases/latest`.
2. Если версия в релизе новее текущей — появляется кнопка **`⬆ Обновить до v…`** в шапке Простого режима и в сайдбаре Расширенного.
3. По клику программа скачивает подходящий артефакт (`.zip` для `--onedir` или `-Portable.exe` для `--onefile`), сверяет его контрольную сумму с **`SHA256SUMS.txt`**, атомарно заменяет файлы (не трогая конфиг и `data\`) и перезапускается через `AIGuard_Simple` (если включены права админа без UAC).
