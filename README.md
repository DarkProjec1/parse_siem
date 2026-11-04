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
  АГЕНТ-ДИСПЕТЧЕР
        │
        ▼
  АГЕНТ-СБОРЩИК × N     режимы: log | ti | file | netflow
        │
        ▼
     REDIS (очереди)
   raw → normalized → enriched
        │
        ▼
  НОРМАЛИЗАТОР × N
        │
        ▼
  ОБОГАТИТЕЛЬ × N
        │
        ▼
  ХРАНИТЕЛЬ × N  →  PostgreSQL
```

| Тип агента    | Экземпляров | Роль                                      |
|---------------|-------------|-------------------------------------------|
| Dispatcher    | 1+          | Мониторинг очередей, сигнал на scale      |
| **Collector** | **N**       | Сбор (режимы log / ti / file / netflow)   |
| Normalizer    | N           | Единый JSON                               |
| Enricher      | N           | GeoIP, репутация, UA, URI-мета            |
| Persistence   | N           | Batch-запись в PostgreSQL                 |

---

## Структура проекта

```
multiagent_security_collector/
├── mac/                          # Основной Python-пакет
│   ├── __init__.py
│   ├── __main__.py               # CLI: python -m mac <agent>
│   ├── config.py                 # Настройки (pydantic-settings)
│   ├── models.py                 # Raw / Normalized / Enriched
│   ├── logging_setup.py
│   ├── queue/
│   │   └── redis_queue.py        # Асинхронный клиент Redis
│   ├── agents/
│   │   ├── base.py               # BaseAgent (lifecycle)
│   │   ├── dispatcher.py
│   │   ├── collector.py          # Единый сборщик
│   │   ├── modes/                # Режимы сборщика
│   │   │   ├── log.py
│   │   │   ├── ti.py
│   │   │   ├── file.py
│   │   │   └── netflow.py
│   │   ├── normalizer.py
│   │   ├── enricher.py
│   │   └── persistence.py
│   └── db/
├── configs/
│   └── init_db.sql
├── scripts/
│   └── generate_test_logs.py
├── tests/
│   └── test_models.py
├── data/                         # Runtime-данные (не в git)
│   ├── logs/
│   ├── csv/
│   ├── archive/
│   ├── errors/
│   └── geoip/
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
├── .env.example
└── README.md
```

---

## Быстрый старт

```bash
cd multiagent_security_collector
cp .env.example .env

# Инфраструктура
docker compose up -d redis postgres

# Зависимости
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export PYTHONPATH=.

# Агенты (отдельные терминалы)
python -m mac collector --mode log
python -m mac normalizer
python -m mac enricher
python -m mac persistence

# Нагрузка
python scripts/generate_test_logs.py --file data/logs/access.log --rate 100
```

### Масштабирование

```bash
# 3 сборщика логов + 2 нормализатора
docker compose up --scale collector-log=3 --scale normalizer=2
```

### Проверка

```bash
redis-cli LLEN raw_data_queue
docker exec -it <postgres> psql -U mac_user -d security_events \
  -c "SELECT count(*) FROM raw_logs;"
```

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
| Очередь       | Redis 7              |
| БД            | PostgreSQL 14+       |
| Валидация     | pydantic             |
| GeoIP         | geoip2 (MaxMind)     |
| User-Agent    | user-agents          |
| Файлы         | watchdog             |
| Контейнеры    | Docker Compose       |

---

## Отказоустойчивость

| Сценарий             | Реакция                                      |
|----------------------|----------------------------------------------|
| Падение сборщика     | Данные в Redis сохраняются                   |
| Падение Redis        | Агенты ждут восстановления                   |
| Падение PostgreSQL   | (расширение) буфер SQLite                    |
| Рост очереди         | Диспетчер сигнализирует → scale              |
| Ошибка парсинга      | Строка в error_queue, работа продолжается    |

---

## Фраза для защиты

> Разработанная мультиагентная система состоит из пяти типов агентов:  
> диспетчера, **единого агента-сборщика** (логи, TI, CSV и NetFlow — режимы  
> одного агента, количество экземпляров N), нормализатора, обогатителя и  
> хранителя. Агенты взаимодействуют через асинхронную очередь Redis, что  
> обеспечивает параллельную обработку и отказоустойчивость. Система  
> приводит разнородные данные к единому формату, обогащает их геолокацией  
> и репутацией IP и сохраняет в PostgreSQL для последующего анализа.

---

Учебный проект. Свободное использование в образовательных целях.
