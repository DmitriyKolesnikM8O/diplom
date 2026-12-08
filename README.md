# peaudit

[![CI](https://github.com/DmitriyKolesnikM8O/diplom/actions/workflows/ci.yml/badge.svg)](https://github.com/DmitriyKolesnikM8O/diplom/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#лицензия)

**Открытый инструмент статического анализа PE-файлов.** Устойчивый к враждебному
входу парсер, структурные проверки, три независимых вердикта и машиночитаемый отчёт.

`peaudit` создаётся как **экспресс-анализатор структуры**, а не антивирус: он не
дизассемблирует код, не эмулирует его и не запускает исследуемый файл. Задача —
быстро и объяснимо показать, что не так с PE-файлом, насколько он соответствует
спецификации и как на него может отреагировать загрузчик Windows.

## Что он делает

- **Разбирает PE настолько глубоко, насколько возможно.** Ошибка в одном заголовке
  не обрывает анализ: она становится диагностикой, разбор продолжается (partial parsing).
- **Не падает и не зависает на повреждённых файлах.** Zero-copy чтение с проверкой
  границ, лимиты на секции, директории, импорты, ресурсы и глубину рекурсии.
- **Объясняет каждую находку.** Правило, поле, смещение, ожидаемое и фактическое
  значение, ссылка на спецификацию.
- **Даёт три независимых вердикта:**
  - `spec` — соответствие спецификации Microsoft PE/COFF;
  - `loader` — примет ли файл загрузчик Windows и не сломается ли он;
  - `security` — структурные аномалии и признаки сокрытия данных.
- **Работает как CLI и как библиотека.** JSON/JSONL для скриптов и CI/CD, C ABI для
  встраивания в сторонние приложения (DLL на Windows, `.so` на Linux).

Отдельный класс правил (`PE-LDR-*`) фиксирует **расхождение интерпретаций**
(parser differential): случаи, когда разные парсеры и загрузчик по-разному
понимают один и тот же деформированный файл.

## Статус

Версия 1.0.0: фазы 0–12 плана работ закрыты.

- **Парсер.** DOS/COFF/optional header, таблица секций, RVA-маппинг в трёх
  моделях (спецификация, загрузчик, «максимум virtual/raw»), импорты, экспорты,
  ресурсы, TLS, debug, таблица сертификатов, Rich Header, overlay, контрольная
  сумма, энтропия файла, секций и скользящего окна.
- **Правила.** 54 правила и диагностики парсера; каждая находка несёт поле,
  смещение, ожидание и фактическое значение.
- **Отчёт.** Схема 1.4: три вердикта, детерминированный порядок, JSON/JSONL.
- **Интерфейсы.** CLI (`scan`, `batch`, `rules`, `schema`, `version`) и C ABI
  на `.dll`/`.so`.
- **Проверено на корпусах.** 1000 файлов System32 — 0 падений и 0 структурных
  ложных срабатываний; Corkami — 52/52 ожидаемых срабатываний. Методика,
  цифры и оговорки — [`docs/experiments/`](docs/experiments/).
- **Сравнено с аналогами.** `pefile`, Manalyze и Detect It Easy прогнаны на тех
  же файлах: падений 0 у всех, отличие — в доле файлов, для которых инструмент
  не даёт модели (1.8% у `peaudit` и `pefile`, 11.0% у Manalyze, 19.8% у
  `goblin` на Corkami). См.
  [`2026-12-07-phase13-analogues`](docs/experiments/2026-12-07-phase13-analogues/README.md).

Дальше — сравнение с `pefile`/Manalyze/DIE и упаковка релиза: фаза 13 в
[`materials/roadmap.md`](materials/roadmap.md). Каталог запланированных правил —
[`materials/rules_catalog.md`](materials/rules_catalog.md).

## Быстрый старт

Требуется Rust 1.88 или новее (edition 2024). Версия закреплена в
`rust-toolchain.toml`, MSRV объявлен в `Cargo.toml` и проверяется отдельной
job'ой CI.

```powershell
# все проверки: форматирование, clippy, тесты, документация
cargo xtask ci

# лицензии, уязвимости и источники (нужен cargo-deny; то же делает CI-job `deny`)
cargo deny --all-features check

# сборка
cargo build --workspace --release
```

`cargo xtask ci` повторяет job'ы CI, но не запускает то, что идёт минутами:
soak на миллионе мутированных входов (`cargo xtask soak`, отдельный
еженедельный job) и сборку под 32-битную цель (job `test (i686)`). Сам soak —
`#[ignore]`-тест, поэтому в обычном `cargo test` его нет.

## Проверка на корпусах

```powershell
# Corkami по пину из corpus/corkami.toml (checkout в corpus/ не коммитится)
cargo xtask corpus fetch

# FP на System32 + recall на Corkami + сверка с goblin, одной командой
cargo xtask experiment --dataset all --limit 1000
```

Результаты складываются в `docs/experiments/<date>/`; методика и цифры
прогона фазы 11 — в
[`docs/experiments/2026-12-04-phase11/`](docs/experiments/2026-12-04-phase11/README.md),
контрольный перепрогон после оптимизаций — в
[`docs/experiments/2026-12-06-phase12/regression.md`](docs/experiments/2026-12-06-phase12/regression.md).

## Использование

```powershell
# один файл: сводка, три вердикта, находки с полем и смещением
peaudit scan .\file.exe

# полный отчёт по схеме v1.4
peaudit scan .\file.exe --json --output report.json

# файл из stdin: `Get-Content -Raw` испортил бы двоичные данные
cmd /c "peaudit scan - --json < file.exe"

# каталог: один JSON-отчёт на строку, рекурсивно, в несколько потоков
peaudit batch .\samples --recursive --jsonl --output reports.jsonl

# каталог правил
peaudit rules list
peaudit rules explain PE-SEC-007

# JSON-схема отчёта
peaudit schema --output report.schema.json
```

> В PowerShell 5.1 оператор `>` пишет UTF-16, поэтому для JSON используйте
> `--output` (или `cmd /c`, если нужен именно редирект).

### Коды возврата

| Код | Значение |
|---|---|
| 0 | нет находок на уровне `--fail-on` и выше |
| 1 | есть находки на уровне `--fail-on` и выше (или `--strict` отверг файл) |
| 2 | ошибка аргументов или ввода-вывода |
| 3 | внутренняя ошибка |

По умолчанию гейт — `--fail-on high` по профилю `security`. Невалидный PE —
не ошибка: печатается отчёт, код зависит от находок.

### Форматы вывода

- без флагов — читаемая сводка;
- `--json` — полный отчёт по [`docs/report.schema.json`](docs/report.schema.json);
  `--pretty` добавляет отступы;
- `--jsonl` — тот же отчёт одной строкой, формат для `batch`.

`--min-severity` скрывает находки только в человекочитаемом выводе: JSON всегда
содержит все находки и все три вердикта. `--limit KEY=VALUE` переопределяет
safety-лимиты, например `--limit max-file-size=16777216`. Полный справочник —
[`docs/cli.md`](docs/cli.md).

## Структура репозитория

```
crates/peaudit-core/   парсер, модель, правила, отчёт (вся логика, без I/O)
crates/peaudit-cli/    CLI: аргументы, вывод, коды возврата
crates/peaudit-ffi/    C ABI: cdylib/staticlib для встраивания
xtask/                 служебные команды: ci, corpus, experiment, schema
docs/                  документация инструмента: архитектура, схема отчёта, правила
materials/             рабочие материалы ВКР: план, исследование, каталог правил
```

Зависимости направлены только внутрь: `cli` и `ffi` используют `core`, а `core`
не знает ни про файловую систему, ни про CLI, ни про FFI.

## Документация

| Документ | Содержание |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | слои, поток данных, принципы |
| [`docs/cli.md`](docs/cli.md) | команды, флаги, коды возврата, лимиты |
| [`docs/ffi.md`](docs/ffi.md) | C ABI: сборка, владение памятью, коды ошибок |
| [`docs/adr/`](docs/adr/) | архитектурные решения: partial parsing, три профиля |
| [`docs/backlog.md`](docs/backlog.md) | сознательно отложенные идеи |
| [`docs/experiments/`](docs/experiments/) | зафиксированные замеры производительности |
| [`materials/analysis.md`](materials/analysis.md) | анализ ниши, цель и задачи ВКР |
| [`materials/roadmap.md`](materials/roadmap.md) | фазы разработки и критерии готовности |
| [`materials/rules_catalog.md`](materials/rules_catalog.md) | каталог правил с приоритетами |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | как участвовать и что проверять перед коммитом |
| [`SECURITY.md`](SECURITY.md) | что считается уязвимостью и как сообщить |

## Ограничения

Сознательно **вне scope**: дизассемблирование, эмуляция, распаковка, песочница,
ML-классификаторы, сетевые запросы, проверка подписи Authenticode (PKCS#7), GUI,
YARA-движок, лечение и карантин.

Инструмент не запускает исследуемые файлы и не является средством обнаружения
вредоносного ПО — он оценивает **структурный риск** и объясняет его.

## Лицензия

MIT или Apache-2.0, на выбор. См. [`LICENSE-MIT`](LICENSE-MIT) и
[`LICENSE-APACHE`](LICENSE-APACHE).
