# AI Guard (Claude × Agy) — v6.0.1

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
- **Строгий DNS DoH (NRPT):** включает `1.1.1.1` / `1.0.0.1` без открытого UDP-фолбэка на `8.8.8.8`.
- **Параллельная проверка Google API:** устраняет ложные падения индекса из-за подвисания одного из эндпоинтов (`cloudcode-pa` / `generativelanguage`).
- **Встроенное автообновление из GitHub Releases:** кнопка `⬆ Обновить` появляется автоматически при выходе нового релиза (с проверкой `SHA256SUMS.txt` и перезапуском).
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
