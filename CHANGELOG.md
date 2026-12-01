# Changelog

Формат — [Keep a Changelog](https://keepachangelog.com/), версионирование — SemVer.

## [Unreleased]

### Added

- Каркас workspace: `peaudit-core`, `peaudit-cli`, `peaudit-ffi`, `xtask`.
- Линты (`unsafe_code`, `unwrap_used`, `expect_used`, `panic`) и `cargo xtask ci`.
- CI на GitHub Actions: Ubuntu + Windows, fmt/clippy/test/doc/release build.
- Лицензии MIT/Apache-2.0, `CONTRIBUTING.md`, `SECURITY.md`, `docs/`.
- `peaudit-core`: безопасный `Reader` — zero-copy, проверка границ, `peek`/`slice`/`sub_reader`, курсор не двигается при ошибке.
- `peaudit-core`: ошибки и диагностики как данные (`ParseError`, `Diagnostic`) с ожидаемым и фактическим значением; реестр стабильных кодов.
- `peaudit-core`: safety-лимиты, отделённые от порогов спецификации (`spec.rs`).
- `peaudit-core`: SHA-256/SHA-1/MD5 и энтропия со скользящим окном; базовый бенчмарк 10 МиБ — 159 мс, 62.9 МиБ/с.
- Политика хэшей: по умолчанию только SHA-256, SHA-1/MD5 — по флагу `--hashes all` (в 5.5 раза быстрее на 10 МиБ).
- CI: job'ы MSRV 1.85, 32-битная цель `i686-unknown-linux-gnu`, `cargo-deny`; Dependabot для `cargo` и `github-actions`.
- `peaudit-core`: разбор заголовков PE с partial parsing — `pe::dos`, `pe::coff`, `pe::optional` (PE32/PE32+), `pe::section`, `PeFile::parse` и `StructureOffsets`. Ошибка в одной структуре не скрывает остальные.
- `peaudit-core`: `ParseState` (`failed`/`partial`/`complete`) описывает глубину разбора, а не валидность файла; находки — дело правил.
- `peaudit-core`: имена секций хранятся как `[u8; 8]` без потерь и аллокаций (`name_bytes`/`name_str`).
- `peaudit-core`: 17 стабильных кодов диагностики для разбора заголовков (`dos.*`, `pe.*`, `coff.*`, `optional.*`, `directories.*`, `sections.*`); реестр не содержит заготовок.
- `peaudit-core`: `testutil::PeBuilder` — минимальный валидный PE32/PE32+ с доступом к смещениям и патчами полей; используется и тестами, и `xtask`.
- Тесты: golden-снапшоты модели PE32/PE32+ (`tests/parse_headers.rs`) и корпусный прогон по системным файлам (`tests/system_corpus.rs`, под `--ignored`).
- Корпусная проверка: 4000 файлов из `C:\Windows\System32` — все `complete`, ни одной диагностики; замер — `docs/experiments/2026-11-23-pe-corpus-baseline.md`.
- `peaudit-core`: `pe::rva` — перевод RVA в файловое смещение по трём моделям (`Spec`, `Loader`, `MaxVirtualRaw`) с явным `ZeroFill` и `Unmapped`; `resolve_rva` возвращает все три ответа сразу, `offset_to_rva` делает обратный перевод.
- `peaudit-core`: `derived::Derived` — производные величины: `HeadersSize` (объявленный `SizeOfHeaders` против фактического конца таблицы секций, округления по `FileAlignment`) и `ImageSize` (объявленный `SizeOfImage` против `align_up(max(VA + VirtualSize), SectionAlignment)`). Величина, которую нельзя вычислить, — `None`, а не диагностика.
- `peaudit-core`: `Derived::section_entropy` — энтропия каждой секции считается один раз при разборе: диапазон обрезан по файлу, мерится по присутствующим байтам, `truncated` отмечает секцию, чьи raw-данные не влезли в файл. `Derived` из-за `Vec` больше не `Copy` (остался `Clone`).
- `peaudit-core`: `pe::overlay` — данные после образа разбиты на `leading`/`certificate`/`trailing`: подпись — не overlay, данные после подписи — overlay; каталог сертификатов обрезается по концу файла, overlay никогда не начинается внутри заголовков.
- `peaudit-core`: `pe::checksum` — PE checksum с маскированием поля (а не пропуском слов) и прибавлением длины файла; `0` трактуется как «не задано». Векторы закреплены `MapFileAndCheckSumW` (PE32 `0x9205`, PE32+ `0x36EF`, `notepad.exe` `0x618DE`).
- `examples/dump_headers`: печатает и производные величины — размер заголовков, образ, разбиение overlay и checksum.
- Корпусная проверка производных величин на 1000 файлах `System32`: 0 расхождений по `SizeOfHeaders` и `SizeOfImage`, 149 встроенных подписей и ни одного overlay, 0 секций с усечёнными raw-данными, 999 заданных checksum без расхождений; замер — `docs/experiments/2026-11-24-derived-values-corpus.md`.
- `peaudit-core::analysis`: движок правил — `Finding`/`Evidence`, `trait Rule: Sync`, `RuleMeta`, `AnalysisContext`, `Findings` с защитой от точных дублей и детерминированной сортировкой, статический реестр (`LazyLock`) с проверками уникальности ID и стабильности порядка.
- `peaudit-core::analysis`: три профиля (`spec`, `loader`, `security`) и скоринг: веса `0/1/4/10/20`, множитель confidence `0.5/0.75/1.0`, кап семьи 25, итог ≤ 100, уровни `clean`…`critical`.
- `peaudit-core::analysis::rules`: первые 15 правил — `PE-COFF-001`, `PE-COFF-003`, `PE-OPT-002`, `PE-OPT-003`, `PE-OPT-004`, `PE-OPT-005`, `PE-OPT-006`, `PE-OPT-008`, `PE-OPT-013`, `PE-SEC-001`, `PE-SEC-002`, `PE-SEC-005`, `PE-SEC-007`, `PE-SEC-012`, `PE-SEC-013`. Условия, уже покрытые диагностиками парсера, правилами не дублируются (ADR-0005).
- `peaudit-core::report`: `Report` и JSON-контракт `schema_version = "1.0"` — разбор, три вердикта, находки, метрики (headers/image/overlay/checksum/entropy) и применённые лимиты; `verdicts = null` при `ParseState::Failed` (ADR-0006).
- `docs/report-schema.md` и `docs/report.schema.json`: человекочитаемый и машинный контракт отчёта; тест валидирует реальные отчёты и отдельно проверяет, что валидатор отвергает сломанный документ.
- `cargo xtask rules-doc`: генерация `docs/rules.md` из `RuleMeta`; тест `rules_doc` падает, если файл разошёлся с кодом.
- Корпусная проверка правил на 1000 файлах `System32`: 0 находок на всех 15 правилах; счётчики и примеры срабатываний выводятся в `tests/system_corpus.rs`.
- `peaudit-cli`: команды `scan` (файл или stdin), `batch` (каталог, рекурсия, `std::thread`, до 32 потоков), `rules list|explain`, `schema` (схема вкомпилирована в бинарник), `version`.
- `peaudit-cli`: форматы вывода — человекочитаемая сводка, `--json` (с `--pretty`), `--jsonl`; `--output FILE`; `--min-severity` фильтрует только человекочитаемый вывод, JSON всегда содержит все находки.
- `peaudit-cli`: коды возврата как контракт — `0` гейт не сработал, `1` находка на уровне `--fail-on` (или отказ `--strict`), `2` ошибка аргументов/ввода-вывода, `3` внутренняя ошибка; в `batch` код `2` приоритетнее `1`.
- `peaudit-cli`: гейт по severity отдельной находки выбранного профиля (`--profile`, `--fail-on`), а не по score; `--fail-on never` отключает гейт.
- `peaudit-cli`: размер входа проверяется до чтения, stdin читается через `Read::take(max + 1)`; `--limit KEY=VALUE` переопределяет safety-лимиты.
- `peaudit-core`: `HashSelection::NONE` для `--no-hashes`.
- `docs/cli.md`: справочник по командам, флагам, лимитам, профилям и кодам возврата.
- Тесты CLI: 23 unit-теста и 29 интеграционных (`assert_cmd`, `predicates`, `tempfile`) — коды возврата, stdin, JSON/JSONL, `--output`, лимиты, `batch`.
- `peaudit-core`: `pe::rich` — модель Rich-заголовка (`RichHeader`, `RichEntry`), разбор `DanS`/`Rich` с обратным XOR-поиском и проверка checksum. Алгоритм восстановлен по линкеру и подтверждён на реальных файлах: seed — смещение `DanS`, сумма `rol32(byte[i], i % 32)` по DOS-заглушке с пропуском `e_lfanew` плюс `rol32(comp.id, count % 32)` по записям. Зануленный `DanS` восстанавливается по checksum; число записей ограничено 16 384, истинное значение хранится отдельно.
- `peaudit-core`: `testutil::PeBuilder::with_rich`/`with_rich_key` — сборка валидного или намеренно испорченного Rich-блока с пересчётом `e_lfanew`, `SizeOfHeaders` и `PointerToRawData`.
- `peaudit-core::analysis::rules`: шесть правил Rich — `PE-RICH-001` (невалидный ключ), `PE-RICH-002` (зануление/ключ 0), `PE-RICH-004` (дубликаты и нулевые `count`), `PE-RICH-005` (перекрытие PE-заголовка), `PE-RICH-006` (абсурдное число записей), `PE-RICH-007` (ненулевой разрыв до `PE\0\0`). `PE-RICH-003` отложено до фазы 8: нужна эвристика по импортам и PDB-пути.
- Корпусная проверка Rich на 1000 файлах `System32`: 995 заголовков, 1 расхождение checksum (`tcblaunch.exe`, ключ устарел при правдоподобных записях), 0 занулённых, максимум 16 записей.
- `peaudit-core`: `Derived::window_entropy` — профиль скользящего окна (размер из `limits.max_entropy_window`, порог 7.8 бит/байт) по первым 16 МиБ файла, и `Derived::overlay_entropy` — энтропия данных вне образа как одного потока. `SectionEntropy` получил `content_size` и `zeros`, посчитанные по `min(VirtualSize, SizeOfRawData)`, а не по raw-диапазону с паддингом.
- `peaudit-core::analysis::rules`: пять правил энтропии — `PE-ENT-001` (файл), `PE-ENT-002` (секция, `.rsrc` с пониженной уверенностью), `PE-ENT-003` (всплеск окна только в исполняемой секции), `PE-ENT-004` (шумный `.text` рядом с обычными данными), `PE-ENT-005` (`.text` почти из одних нулей).
- `peaudit-core::analysis::rules`: шесть правил overlay — `PE-OVL-001` (presence, вес 0), `PE-OVL-002` (энтропия), `PE-OVL-003` (сигнатура файла: `MZ`, `PE`, `ELF`, `PK`, `7z`, `Rar!`), `PE-OVL-004` (конфликт с таблицей сертификатов), `PE-OVL-005` (груз больше половины файла и мегабайта), `PE-OVL-006` (вложенный образ по ненулевому смещению).
- Корпусная проверка фазы 7 на 1000 файлах `System32` (страйд-выборка): 0 неизвестных структурных находок; 25 энтропийных на 19 файлах (1.9 %), все — сжатые ресурсы и плотные блоки кода; один настоящий overlay `amdsmi.exe` (11.4 МБ), одна устаревшая checksum (`atimpc64.dll`) и один невалидный Rich-ключ (`tcblaunch.exe`). Замер и разбор — `docs/experiments/2026-11-28-rich-entropy-overlay-corpus.md`.
- Схема отчёта `1.3`: в `metrics.entropy.window` добавлен блок `code` (`max`, `offset`, `section`) — лучшее окно внутри исполняемых секций; изменения аддитивные.
- `Derived::code_window` и `entropy::max_window`: максимум окна считается по каждой исполняемой секции отдельно, а не выборкой из глобального профиля по смещению. Плотный блок в `.data`/`.rsrc` больше не маскирует всплеск в `.text` (`PE-ENT-003`); регрессия закреплена тестом.
- Пороги энтропии сведены в `src/entropy.rs` (`HIGH_ENTROPY_THRESHOLD` 7.2, `WINDOW_SPIKE_THRESHOLD` 7.8, `PLAIN_DATA_THRESHOLD` 5.0, `EMPTY_CODE_RATIO` 0.9): флаг `high` в отчёте и пороги правил больше не могут разъехаться.
- Корпусный тест выбирает файлы страйдом по всему списку, а не префиксом: префикс A–E не содержал ни `kernel32`/`ntdll`, ни одного overlay.
- Проверка overlay на реальных установщиках (`Package Cache`, `Downloads`): 43 из 47 файлов несут контейнер после образа (`MSCF`/`zlb`/zlib, энтропия ≈ 8.0); `PE-OVL-001/002` срабатывают на всех, `PE-OVL-005` — на трёх крупнейших. `PE-OVL-003` молчит: контейнеры установщиков сознательно не входят в список сигнатур.
- Тест скоринга фиксирует, что полностью упакованный образ остаётся `notice` (score 9), а не `suspicious`: анализатор не выдаёт энтропию за вердикт.
- `peaudit-core`: `pe::imports` — разбор директории импортов: 20-байтные дескрипторы, thunk-массивы 4/8 байт, ординалы и имена. Отсутствие терминатора, thunk за концом файла и нечитаемое имя сохраняются как флаги модели (их отчитают правила фазы 8), а превышение `max_imports`/`max_thunks_per_import` — как `limit.exceeded`. Таблица разбирается после секций, потому что RVA указывают в их raw-данные.
- `peaudit-core`: `pe::exports` — разбор директории экспортов: 40-байтный `IMAGE_EXPORT_DIRECTORY`, таблица адресов, таблица имён и параллельная таблица ординалов. Имена привязываются к функциям через ординалы, а не по позиции; экспорт считается forwarded, когда его RVA попадает внутрь директории, и тогда читается строка `Module.Function`. Каждая из трёх таблиц описывается отдельно (`ExportArray`): `present` против `declared`, `truncated`, `is_unmapped`. `NameRef` и общие помощники (`slice_at`, `cstr_ref`, `map_file_offset`, `limit_diagnostic`) вынесены в `pe/mod.rs`, чтобы ими пользовались все вложенные директории.
- `peaudit-core`: нулевой RVA директории теперь означает «директории нет» независимо от `Size` — и для импортов, и для экспортов. Иначе файл с `VirtualAddress = 0` заставлял бы читать DOS-заголовок как таблицу.
- Корпусная проверка экспортов на 1000 файлах `System32`: 798 файлов экспортируют 42 865 функций и 31 659 имён, из них 1 574 forwarded; немапповых директорий и таблиц, усечённых таблиц, имён вне диапазона и нечитаемых forwarder'ов — 0.
- `peaudit-core`: `pe::resources` — дерево ресурсов: 16-байтные `IMAGE_RESOURCE_DIRECTORY`, 8-байтные записи, UTF-16 имена по ссылке, 16-байтные `IMAGE_RESOURCE_DATA_ENTRY`. Узлы лежат в арене, поэтому цикл не раздувает модель: путь хранится стеком, и повтор директории на пути считается, а не обходится. Глубина ограничена `max_resource_depth` (safety-потолок 32; спецификационные 3 уровня проверяет будущее `PE-RES-001`). Бюджет `max_resource_nodes` считает и узлы, и записи — иначе одна директория на 65 535 записей съела бы память. Payload вне файла, нечитаемая запись и усечённая директория — флаги модели.
- Корпусная проверка ресурсов на 1000 файлах `System32`: 988 файлов, 10 869 директорий, 7 647 payload; циклов, превышений глубины, усечений, нечитаемых директорий и payload вне файла — 0.

### Fixed

- `peaudit-core`: файл, обрезанный внутри каталога директорий, больше не может получить состояние `complete` — `directories.truncated` стал уровнем `error`, как и усечение любой другой структуры.
- `peaudit-core`: убран мёртвый путь в разборе подписи `PE\0\0` вместе с недостижимой веткой чтения.
- `peaudit-core`: `PE-OPT-006` больше не срабатывает на managed-сборках: при непустом каталоге `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR` точку входа задаёт CLI-заголовок, и `AddressOfEntryPoint = 0` законен (`powershell_ise.exe` — реальный пример). Условие уточнено в `materials/rules_catalog.md`.
- `peaudit-cli`: `version` больше не паникует при закрытом stdout — вывод идёт через общий `Sink`; сообщения об ошибках пишутся в stderr без `eprintln!`, который паникует при закрытом stderr.
- `peaudit-cli`: сообщение о превышении лимита для stdin больше не выдаёт размер пробы (`max + 1`) за размер входа.
- `peaudit-core`: проходы по секциям (`metrics.entropy.sections[]` и `metrics.entropy.window.code`) ограничены бюджетом в один размер файла каждый. Валидный образ с непересекающимися секциями в бюджет укладывается всегда; файл, у которого тысячи заголовков указывают на одни и те же байты, больше не заставляет анализатор перечитывать их тысячи раз (до 4096 × 512 МиБ работы на каждом проходе). Секции, до которых бюджет не дошёл, имеют `size: 0`; `truncated` по-прежнему описывает только усечение файла.

### Changed

- **Схема отчёта `1.2`**: в `metrics.entropy` добавлены `window` (`size`, `max`, `offset`, `high`, `windows`) и `overlay` (`entropy`, `size`). Изменение аддитивное, поэтому minor; `docs/report-schema.md` и `docs/report.schema.json` обновлены, пример в документации — реальный вывод.
- **Схема отчёта `1.1`**: добавлены значения `category` — `rich`, `overlay`, `entropy`. Изменение аддитивное (новые варианты перечисления), поэтому minor; ADR-0006 и `docs/report-schema.md` обновлены.
- **ADR-0005**: диагностика фиксирует решение парсера, находка — несоответствие спецификации; правило не дублирует диагностику. Следствие — убрана диагностика `coff.no-sections` (её заменит правило `PE-COFF-001`).
- `peaudit-core`: из `Limits` удалён `max_directories` — каталог директорий ограничен спецификацией (16 записей, 128 байт) и в safety-лимите не нуждается.
- Тесты ядра: 145 unit-тестов; добавлены мутационный property-тест, тест достижимости каждого кода реестра и 7 тестов на ранее непокрытые ветки.
- **ADR-0006**: `verdicts` в отчёте — `Option`, `null` при `ParseState::Failed`; детерминизм JSON — часть контракта (нет времени, длительностей и неупорядоченных коллекций); `schema_version` — часть документа.
- `peaudit-core` получил зависимость `serde` (сериализация отчёта) и dev-зависимость `serde_json` (тесты схемы); `xtask` зависит от `peaudit-core` для генерации `docs/rules.md`.
- `materials/rules_catalog.md`: добавлен раздел 0 «Покрыто диагностикой парсера (ADR-0005)» — `PE-DOS-001/002/003/006`, `PE-COFF-002`, `PE-OPT-001`, `PE-OPT-007`.
- Тесты ядра: 254 unit-теста (+2 `ignored`), 11 тестов схемы отчёта, 1 тест актуальности `docs/rules.md`.
- Тесты ядра: 307 unit-тестов (+2 `ignored`), 6 golden-тестов разбора, 11 тестов схемы отчёта, 1 тест актуальности `docs/rules.md`; `peaudit-cli` — 24 unit-теста и 34 интеграционных.
- Тесты ядра: 256 unit-тестов (+2 `ignored`); `peaudit-cli` — 23 unit-теста и 29 интеграционных.
- `peaudit-cli` получил dev-зависимости `assert_cmd`, `predicates`, `tempfile` (MIT/Apache-2.0, только тесты; ядро не затронуто).
- `--strict` реализован как гейт по диагностикам уровня `error`, а не как отказ от partial parsing: парсер всегда разбирает столько, сколько может, а флаг только меняет код возврата. ADR-0003 уточнён под это поведение.
- `peaudit-cli`: `batch` получил `--output FILE`, как у `scan` и `schema`; в PowerShell 5.1 это ещё и единственный способ получить UTF-8 JSONL без `cmd /c`.
- `docs/cli.md`: уточнено, что в `--jsonl` итоговая сводка не печатается, а ошибки видны в stderr и коде возврата; описаны отказ от обхода junction'ов и буферизация отчётов.
- `README.md`: примеры больше не используют `Get-Content -Raw` (портит двоичные данные) и `>` в PowerShell 5.1 (пишет UTF-16).
- Тесты CLI: 24 unit-теста (добавлен тест на junction) и 34 интеграционных (приоритет кода 2 в `batch`, сортировка при `--jobs`, `--output`, `--strict` в human и JSON).
