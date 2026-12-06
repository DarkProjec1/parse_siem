# Multi-Agent Security Collector (MAC)

Мультиагентная система автоматизированного сбора и обработки данных
о событиях информационной безопасности.

**Дисциплина:** Автоматизация сбора информации

---

## Цель

Автоматизировать сбор, нормализацию и обогащение данных из множественных
источников для последующей передачи в аналитическое ядро ИАСБ.

### Задачи

1. Автоматическое подключение к разнородным источникам
2. Параллельный сбор из нескольких источников
3. Приведение данных к единому формату
4. Обогащение (GeoIP, репутация IP, User-Agent)
5. Отказоустойчивость и сохранность данных

---

## Архитектура

**Агент-сборщик — один тип.**
Логи, TI, CSV, NetFlow — это **режимы** (`--mode`) одного агента.
Количество экземпляров = **N** (горизонтальное масштабирование).

```
ИСТОЧНИКИ (логи | TI API | CSV | NetFlow)
        │
        ▼
  АГЕНТ-ДИСПЕТЧЕР          сигнал в лог, контейнеры сам не поднимает
        │
        ▼
  АГЕНТ-СБОРЩИК × N     режимы: log | ti | file | netflow
        │
        ▼
     REDIS (очереди, AOF)
   raw → normalized → enriched
        │
        ▼
  НОРМАЛИЗАТОР × N
        │
        ▼
  ОБОГАТИТЕЛЬ × N
        │
        ▼
  ХРАНИТЕЛЬ × N  →  PostgreSQL (raw_logs, представление iasb_events)
                 ↘  data/buffer/*.jsonl, если БД недоступна
```

| Тип агента    | Экземпляров | Роль                                      |
|---------------|-------------|-------------------------------------------|
| Dispatcher    | 1+          | Мониторинг очередей, сигнал на scale      |
| **Collector** | **N**       | Сбор (режимы log / ti / file / netflow)   |
| Normalizer    | N           | Единый JSON                               |
| Enricher      | N           | GeoIP, репутация, UA, URI-мета            |
| Persistence   | N           | Batch-запись в PostgreSQL                 |

Диспетчер при превышении порога пишет в лог `scale workers`. Это сигнал оператору.
Процесс не вызывает Docker и не меняет число контейнеров.

---

## Структура проекта

```
multiagent_security_collector/
├── mac/                          # Основной Python-пакет
│   ├── __main__.py               # CLI: python -m mac <agent>
│   ├── config.py
│   ├── models.py                 # Raw / Normalized / Enriched / Error
│   ├── parsers.py                # nginx/apache, CSV, NetFlow v5/v9/IPFIX
│   ├── queue/redis_queue.py
│   └── agents/
│       ├── dispatcher.py
│       ├── collector.py
│       ├── modes/                # log, ti, file, netflow
│       ├── normalizer.py
│       ├── enricher.py
│       └── persistence.py
├── configs/init_db.sql           # raw_logs PARTITION BY RANGE + iasb_events
├── scripts/generate_test_logs.py
├── tests/
├── data/                         # Runtime (логи, csv, buffer, cache, geoip)
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
├── .env.example
└── README.md
```

---

## Модели данных

| Модель | Где живёт | Смысл |
|--------|-----------|--------|
| `RawEvent` | `raw_data_queue` | Как пришло из источника: строка лога, кусок CSV, пакет NetFlow, индикатор TI |
| `NormalizedEvent` | `normalized_queue` | Общие поля: время, src/dst IP, порты, метод, URI, статус, байты, протокол, UA |
| `EnrichedEvent` | `enriched_queue`, таблица `raw_logs` | Нормализованное событие плюс GeoIP, репутация, разбор URI и User-Agent |
| `ErrorEvent` | `error_queue` | Ошибка одного сообщения. Остальной поток не останавливается |

Репутация IP не хранится в памяти обогатителя. Её пишет сборщик TI в Redis-хеш
`TI_CACHE_KEY` (по умолчанию `ti_cache`): поле — IP, значение — JSON
`is_malicious`, `threat_score`, `sources`, `tags`. Туда же смотрит обогатитель.

Контракт чтения для аналитики — представление `iasb_events` (те же столбцы, что у
обогащённого события, плюс `id` и `created_at`). Пример:

```sql
SELECT timestamp, src_ip, source_type, status_code, reputation
FROM iasb_events
WHERE timestamp >= NOW() - INTERVAL '1 day'
ORDER BY timestamp;
```

`raw_logs` разбита по месяцам (`PARTITION BY RANGE (timestamp)`), индексы:
`src_ip`, `timestamp`, `source_type`, а также пары `(src_ip, timestamp)` и
`(source_type, timestamp)`. Скрипт `configs/init_db.sql` выполняется только на
пустой каталог данных PostgreSQL. Если том уже создан старой схемой без секций:

```powershell
docker compose down -v
docker compose up -d postgres
```

Команда удаляет данные в томе. Для уже работающего тома представление
`iasb_events` можно создать отдельно, но месячные секции появятся только на новом томе.

---

## Быстрый старт

### Windows (PowerShell)

```powershell
cd D:\multiagent_security_collector
Copy-Item .env.example .env

docker compose up -d redis postgres

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:PYTHONPATH = "."

# отдельные окна PowerShell, в каждом снова активировать venv и PYTHONPATH
python -m mac collector --mode log
python -m mac normalizer
python -m mac enricher
python -m mac persistence

python scripts/generate_test_logs.py --file data/logs/access.log --rate 100 --count 500
```

Если выполнение скриптов запрещено политикой PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### Linux / macOS

```bash
cd multiagent_security_collector
cp .env.example .env

docker compose up -d redis postgres

python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export PYTHONPATH=.

python -m mac collector --mode log
python -m mac normalizer
python -m mac enricher
python -m mac persistence

python scripts/generate_test_logs.py --file data/logs/access.log --rate 100 --count 500
```

Перед `docker compose` файл `.env` должен существовать: сервисы агентов читают `env_file: .env`.
Внутри контейнеров хост Redis и PostgreSQL — `redis` и `postgres`, не `localhost`.
Для запуска агентов в Compose поправьте в `.env` `REDIS_HOST=redis` и `POSTGRES_HOST=postgres`.
Для агентов на Windows рядом с опубликованными портами оставьте `localhost`.

### Весь контур в Docker и масштабирование

```powershell
docker compose up -d --scale collector-log=3 --scale normalizer=2 --scale enricher=2 --scale persistence=2
```

Так поднимаются все сервисы из `docker-compose.yml`, а указанные — в нескольких экземплярах.
Диспетчер только сообщает, что очередь выросла. Добавить воркера нужно этой командой
(или вторым процессом `python -m mac ...` с другим `COLLECTOR_ID`).

Режимы сборщика, если они нужны по отдельности:

```powershell
python -m mac collector --mode ti
python -m mac collector --mode file
python -m mac collector --mode netflow
python -m mac dispatcher
```

NetFlow слушает UDP `NETFLOW_PORT` (2055). CSV кладутся в `data/csv` и после разбора
уходят в `data/archive` кусками по `CSV_CHUNK_ROWS` строк. Ключи OTX и AbuseIPDB
необязательны: без них сборщик пишет в лог, что опрос пропущен, и не подставляет
выдуманные адреса. Опрос при заданных ключах — раз в 24 часа. Если API недоступен,
остаётся последний успешный хеш в Redis (и копия в `TI_LOCAL_CACHE`).

`VIRUSTOTAL_API_KEY` в `.env` зарезервирован и сборщиком не вызывается.
Сбор по SSH не входит в контур: источники — журнал, TI API, CSV, NetFlow
и каталог исследовательских наборов `data/datasets`.

### Наборы для первоначального наполнения дипломной базы

Режим `dataset` не заменяет чтение access-лога. Он читает файлы из `data/datasets`
и пишет те же события в `raw_logs`. Имя набора и класс атаки лежат в `extra`
(`dataset`, `attack_label`, `attack_name`). Представление `iasb_events` отдаёт
эти три поля отдельными столбцами. В интерфейсе они видны в колонке «Угроза».

| Каталог | Что попадает в событие | Ограничение |
|---------|------------------------|-------------|
| `biblio-us17` | метод, URI, код, размер; метка ATTACK или CLEAN | нет IP; полный набор выдают по запросу с idus.us.es |
| `cic-ids2017` | IP, порты, протокол, байты, имя атаки | это потоки, не HTTP access log |
| `cse-cic-ids2018` | порт назначения, протокол, метка | часто нет IP источника |
| `unsw-nb15` | класс атаки; IP есть в полном CSV | учебная выборка training-set без адресов |
| `loghub` | текст журнала | нет разметки HTTP-атак |

За один файл берётся не больше `DATASET_MAX_ROWS` (по умолчанию 8000). Повторный
импорт того же файла пропускается, пока рядом лежит `имя.imported`.

```powershell
python scripts/fetch_research_datasets.py
docker compose up -d collector-dataset normalizer enricher persistence
```

---

## Проверка

Страница с очередями и содержимым базы: после `docker compose up -d` откройте
[http://localhost:8080](http://localhost:8080). Поиск, фильтр по источнику и
щелчок по строке показывают полную запись. Страница сама обновляется раз в 5 секунд.

Юнит-тесты не требуют Docker:

```powershell
$env:PYTHONPATH = "."
python -m pytest
```

Очереди и база, когда инфраструктура запущена:

```powershell
docker exec -it (docker compose ps -q redis) redis-cli LLEN raw_data_queue
docker exec -it (docker compose ps -q redis) redis-cli HLEN ti_cache
docker exec -it (docker compose ps -q postgres) psql -U mac_user -d security_events -c "SELECT count(*) FROM iasb_events;"
```

Интеграционный прогон против Compose (нужны Redis, PostgreSQL и четыре агента):

1. `docker compose up -d redis postgres`
2. В четырёх терминалах: `collector --mode log`, `normalizer`, `enricher`, `persistence`
3. `python scripts/generate_test_logs.py --file data/logs/access.log --rate 20 --count 100`
4. `SELECT count(*) FROM iasb_events` больше нуля
5. Оборвать PostgreSQL (`docker compose stop postgres`): новые события появляются
   файлами `data/buffer/batch-*.jsonl`, а не пропадают
6. `docker compose start postgres`: хранитель дописывает буфер в `raw_logs`
7. Оборвать Redis: агенты пишут `Redis operation failed` и ждут, не завершаясь.
   После `docker compose start redis` очередь (AOF) снова читается

Критерии, которые закрывает этот репозиторий:

| Проверка | Как убедиться |
|----------|----------------|
| Redis недоступен | Агент ждёт с паузой, уже принятые сообщения остаются в AOF |
| PostgreSQL недоступен | Пачка в `data/buffer`, после восстановления — в `raw_logs` |
| Секции по времени | `\d+ raw_logs` показывает PARTITION BY RANGE, после нового тома |
| TI | Без ключей — предупреждение и пустой результат; с ключами — хеш `ti_cache` |
| NetFlow v5 | В событии есть src/dst IP, порты, протокол, байты; чужая версия — в `error_queue` |
| Ошибка разбора | Одна строка в `error_queue`, следующие обрабатываются |
| Стык с ИАСБ | `SELECT ... FROM iasb_events` |

---

## Очереди Redis

| Очередь            | Направление                 |
|--------------------|-----------------------------|
| raw_data_queue     | Collector → Normalizer      |
| normalized_queue   | Normalizer → Enricher       |
| enriched_queue     | Enricher → Persistence      |
| error_queue        | Все агенты → ошибки         |

---

## Технологический стек

| Компонент     | Технология           |
|---------------|----------------------|
| Язык          | Python 3.11+         |
| Async         | asyncio, aiohttp     |
| Очередь       | Redis 7 (AOF)        |
| БД            | PostgreSQL 14+       |
| Валидация     | pydantic 2           |
| GeoIP         | geoip2 (MaxMind)     |
| User-Agent    | user-agents          |
| Файлы         | watchdog             |
| Контейнеры    | Docker Compose       |

Графического интерфейса нет. Настройки — `.env` и аргументы CLI.

---

## Отказоустойчивость

| Сценарий             | Реакция                                      |
|----------------------|----------------------------------------------|
| Падение сборщика     | Данные в Redis сохраняются (AOF)             |
| Падение Redis        | `push` / `pop` ждут с нарастающей паузой     |
| Падение PostgreSQL   | Пачка дописывается в `data/buffer/*.jsonl` и позже сливается в БД |
| Рост очереди         | Диспетчер пишет сигнал `scale workers`       |
| Ошибка парсинга      | Сообщение в `error_queue`, работа продолжается |
| TI API недоступен    | Остаётся прошлый хеш `ti_cache` / локальный JSON |

---

## Стык с дипломом

MAC — подсистема сбора. Аналитическое ядро ИАСБ в этот репозиторий не входит
и здесь не реализуется.

Ядро читает уже собранные события:

- представление `iasb_events` — стабильный контракт `SELECT`;
- при необходимости та же таблица `raw_logs` (помесячные секции).

Запись в эти объекты со стороны ИАСБ не предполагается. Сбор на этом контуре
заканчивается: источник → очередь → нормализация → обогащение → `raw_logs`.

Учебный проект. Свободное использование в образовательных целях.
