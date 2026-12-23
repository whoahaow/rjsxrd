> **Language:** [Русский](installation.md) · [English](installation.en.md)

# Установка и запуск генератора

## Требования

- Python 3.10+ (проверено на 3.12 — версия CI и окружения разработки)
- Git (для `--use-git`)
- (Опционально) Xray-core — скачивается автоматически

## Установка

```bash
git clone https://github.com/whoahaow/rjsxrd
cd rjsxrd
uv venv --python 3.12 .venv
uv pip install --python .venv/Scripts/python.exe -r source/requirements.txt
```

Путь к интерпретатору зависит от ОС: `.venv/Scripts/python.exe` — Windows, `.venv/bin/python` — Linux и macOS. Тестовый тулчейн ставится отдельно (`-r source/requirements-dev.txt`), см. [Окружение для разработки](../development/development-environment.md).

## Настройка

Настройки задаются через `.env` файл в корне проекта (необязательно — все параметры имеют разумные значения по умолчанию). Скопируйте шаблон и заполните:

```bash
cp .env.example ../.env   # .env в корне проекта
nano ../.env              # укажите GITHUB_TOKEN и REPO_NAME
```

Полный список переменных и их значения по умолчанию — в `source/config/settings.py`.

### Основные переменные

| Переменная | Обязательная | Описание |
|------------|-------------|----------|
| `GITHUB_TOKEN` | да | GitHub Personal Access Token (доступ repo) |
| `REPO_NAME` | да | Репозиторий в формате `owner/repo` |
| `TELEGRAM_BOT_TOKEN` | нет | Токен бота для уведомлений |
| `TELEGRAM_CHAT_ID` | нет | ID чата для уведомлений |

### Xray верификация

| Переменная | По умолчанию | Описание |
|------------|-------------|----------|
| `TEST_PING_URLS` | gstatic/generate_204 | URL(ы) для ping-теста (через запятую) |
| `TLS_FINGERPRINT` | chrome | Отпечаток TLS (chrome/firefox/safari/edge/randomized) |
| `ENABLE_FRAGMENT` | true | TLS fragment (stealth) — защита от DPI |
| `FRAGMENT_PACKETS` | tlshello | Тип пакетов для фрагментации |
| `FRAGMENT_LENGTH` | 100-200 | Диапазон длины фрагментов |
| `FRAGMENT_INTERVAL` | 10-20 | Диапазон интервала фрагментов |
| `XRAY_STARTUP_TIMEOUT` | 3 | Таймаут запуска Xray-core (сек) |
| `XRAY_BATCH_SIZE` | 200 | Конфигов на один Xray в batch-режиме (50-2000) |
| `XRAY_BATCH_PROCESSES` | 1 | Параллельных Xray процессов в batch-режиме |
| `XRAY_BATCH_PING_CONCURRENCY` | 200 | Асинхронных ping-запросов внутри chunk (10-1000) |
| `XRAY_BATCH_STARTUP_DELAY_MS` | 200 | Задержка перед пингом (мс) |
| `XRAY_BATCH_PORT_RANGE_SIZE` | 2000 | Диапазон портов на chunk |

## Запуск

```bash
python main.py
```

Конфиги появятся в `../githubmirror/`.

> **Примечание:** по умолчанию генератор создаёт только папку `bypass/` (проверенные конфиги). Остальные наборы (`default/`, `bypass-unsecure/`, `split-by-protocols/`, `tg-proxy/`, raw-файлы) включаются feature-флагами `--enable-*` — см. [CLI-справочник](cli-reference.md).

**Локальное тестирование без загрузки:**

```bash
python main.py --dry-run
```

**Для VPS (cron, основной):**

```bash
python main.py --use-git --no-proxy-check
```

**Для GitHub Actions (резервный):**

```bash
python main.py --use-git --no-proxy-check
```

## Развёртывание на VPS

Для ежечасного обновления конфигов используется VPS со скриптом `source/scripts/setup-vps.sh`:

1. Запустите скрипт setup-vps.sh на чистой Ubuntu/Debian VPS
2. Скрипт установит Python, зависимости, Xray-core и настроит cron
3. Cron-запуск: `python main.py --use-git --no-proxy-check` каждый час

Юнит `rjsxrd.service` работает с `PrivateTmp=true`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ReadWritePaths=/opt/rjsxrd /var/log/rjsxrd`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` и `TimeoutStartSec=45min`; `ProtectHome` не задан, чтобы SSH-ключи и gitconfig пользователя сервиса продолжали работать. Сгенерированный `/opt/rjsxrd/run.sh` держит `flock`-лок в `/opt/rjsxrd/.rjsxrd.lock` (общий для systemd и ручных запусков, в отличие от изолированного `/tmp`), в git-режиме делает pre-run `git fetch` + `pull --rebase` и подтягивает `source/requirements.txt` в `venv` только при изменении sha256-штампа.

**Примечание:** GitHub Actions используется как резервный канал (каждые 2 дня). Основной pipeline работает на VPS.

**Ссылки по теме:**
- [GitHub Actions limits](https://docs.github.com/en/actions/reference/limits) — бесплатный лимит 2000 минут/месяц
- [GitHub Acceptable Use Policy](https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies) — Actions предназначены для CI/CD, а не для постоянного хостинга задач
- [Scheduled workflows disablement](https://stackoverflow.com/questions/67184368/prevent-scheduled-github-actions-from-becoming-disabled) — GitHub отключает scheduled workflows после 60 дней без активности в репозитории

## Проверка здоровья

Перед запуском генератор выполняет 5 проверок через `health_check.py`:

| Проверка | Что проверяет | Критичность |
|----------|---------------|-------------|
| интернет | TCP-соединение с DNS-серверами (1.1.1.1, 8.8.8.8, 77.88.8.8 и др., таймаут 2 с каждый) | 🟡 предупреждение |
| дисковое пространство | `shutil.disk_usage` — минимум 100 MB свободно | 🟡 предупреждение |
| память | `psutil.virtual_memory` — минимум 256 MB | 🟡 предупреждение |
| Xray-core | существует ли бинарник, исполняемый ли | 🟡 предупреждение |
| GitHub-токен | не пустой, длиннее 10 символов | 🟡 предупреждение |

Одной строкой в логе отдаётся и версия бинарника: её спрашивают у самого `xray version`, когда
бинарник найден и исполняем, и сверяют с релизом, на котором проверяли правила отбраковки
(`v26.12.22` — `RULES_VERIFIED_AGAINST` в `utils/xray_compat.py`). Установленный бинарник по
умолчанию остаётся как есть: автообновление до `releases/latest` выключено, а `XRAY_VERSION`
задаёт версию для установки. Расхождение — не провал проверки, а сигнал, что правила пора
перечитать: оно видно в логе того прогона, где всё поехало. Проверкой оно не стало намеренно —
новая версия xray всё ещё может валидировать конфиги, и останавливать из-за этого публикацию
незачем.

Проверка интернета не блокирует запуск — при её неудаче генератор продолжает работу с предупреждением.

При `--tcp-ping` или `--skip-xray` генератор не требует Xray-core.

## Источники конфигов

Основной список URL находится в `source/config/URLS.txt`. Файл парсится функцией `parse_urls_file()` — секции определяются по маркерам `#`:

| Секция | Маркер | Назначение |
|--------|--------|------------|
| `# default` | `# yaml` / `# telegram` / `# extra_bypass` не найдены | Основные источники |
| `# extra_bypass` | `extra` или `bypass` в строке | Дополнительные для bypass-наборов |
| `# yaml` | `yaml` в строке | Clash/Surge — конвертируются через `yaml_converter.py` |
| `# telegram` | `telegram` или `tg` в строке | Источники Telegram-прокси |

**Autodetect base64:** каждый URL проверяется на base64-кодировку. Эвристики: соотношение newline (<10%), отсутствие `://`, соотношение пробелов (<5%), состав символов (только A-Za-z0-9+/=).

Чтобы добавить источник, просто поместите URL под соответствующим заголовком. Мёртвые URL удаляются автоматически после 3 последовательных ошибок загрузки (через `URLStats`). Отказ от приватного адреса ошибкой загрузки не считается: такой источник остаётся в файле и попадает в отчёт прогона с хостом и адресом.

## Зависимости

**Основные:**

| Пакет | Назначение |
|-------|------------|
| `curl_cffi` | HTTP-клиент с TLS-фingerprint (в 2-3x быстрее requests) |
| `PyGithub` | GitHub API |
| `PyYAML` | Парсинг Clash/Surge YAML |
| `requests[socks]` | HTTP через прокси (резервный) |
| `tqdm` | Прогресс-бары |
| `psutil` | Управление процессами Xray |

**Опционально:**

| Пакет | Назначение |
|-------|------------|
| `aiodns` | Асинхронный DNS (ускорение верификации) |
| `dnspython` | DNS-утилиты |

**Для разработки:**

```
pytest pytest-cov pytest-asyncio pytest-xdist pytest-mock
```
