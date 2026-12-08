# Правила `peaudit`

> Файл сгенерирован командой `cargo xtask rules-doc`. Не редактировать вручную.
> Источник — `RuleMeta` каждого правила в `crates/peaudit-core/src/analysis/rules/`.
> Каталог-бэклог (что ещё планируется) — `materials/rules_catalog.md`.

Всего правил: 54.

| ID | Severity | Confidence | Profiles | Правило |
|---|---|---|---|---|
| `PE-COFF-001` | high | high | spec, loader, security | Аномальное число секций |
| `PE-COFF-003` | high | high | spec, loader, security | Machine не соответствует magic |
| `PE-OPT-002` | medium | high | spec, loader | Неверный SizeOfImage |
| `PE-OPT-003` | high | high | spec, loader | Неверный SizeOfHeaders |
| `PE-OPT-004` | high | high | spec, loader | Неверный FileAlignment |
| `PE-OPT-005` | high | high | spec, loader | Неверный SectionAlignment |
| `PE-OPT-006` | high | high | spec, loader, security | Точка входа вне исполняемой секции |
| `PE-OPT-008` | low | high | spec, security | Контрольная сумма не совпадает |
| `PE-OPT-013` | critical | high | spec, loader, security | Заголовки больше файла |
| `PE-SEC-001` | critical | high | spec, loader, security | Сырые данные секции вне файла |
| `PE-SEC-002` | medium | high | spec, security | VirtualSize = 0 при наличии данных |
| `PE-SEC-003` | medium | high | spec, security | SizeOfRawData не кратен FileAlignment |
| `PE-SEC-005` | high | high | spec, loader, security | Пересечение секций в памяти |
| `PE-SEC-007` | high | high | security | Секция одновременно записываемая и исполняемая |
| `PE-SEC-012` | high | high | spec, loader, security | Сырые данные секции внутри заголовков |
| `PE-SEC-013` | medium | high | spec, security | Хвостовые пустые секции |
| `PE-SEC-019` | high | high | security | Данные между секциями вне отображения |
| `PE-EXP-001` | high | high | spec, loader, security | Директория экспортов вне образа |
| `PE-EXP-002` | medium | high | spec, security | Forwarded export вне образа |
| `PE-EXP-003` | medium | high | spec, security | Несогласованные массивы экспорта |
| `PE-IMP-001` | high | high | spec, loader, security | Директория импортов вне образа |
| `PE-IMP-002` | high | high | spec, loader, security | Цикл или переполнение дескрипторов импорта |
| `PE-IMP-003` | high | high | spec, loader, security | Thunk или имя импорта вне границ |
| `PE-IMP-004` | low | medium | security | Нет импортов или только ординалы |
| `PE-IMP-005` | info | low | security | Подозрительный набор API |
| `PE-RES-001` | high | high | spec, loader, security | Цикл, границы или глубина дерева ресурсов |
| `PE-RES-002` | info | medium | security | Высокая энтропия ресурса |
| `PE-TLS-001` | info | high | security | TLS callbacks присутствуют |
| `PE-TLS-002` | high | high | spec, loader, security | TLS вне образа |
| `PE-TLS-003` | medium | medium | security | Callback в неисполняемой памяти |
| `PE-TLS-004` | high | high | spec, loader, security | Массив callbacks без терминатора |
| `PE-DBG-001` | medium | high | spec, loader, security | Debug directory вне образа |
| `PE-DBG-002` | info | low | security | Аномальный PDB-путь |
| `PE-CERT-001` | high | high | spec, loader, security | Certificate table невалиден |
| `PE-CERT-002` | medium | medium | security | Данные после подписи |
| `PE-CERT-003` | medium | high | spec, loader, security | Директория без подписи |
| `PE-CERT-004` | medium | high | spec, loader, security | Certificate table пересекается с секцией |
| `PE-RICH-001` | medium | high | security | Невалидный ключ Rich |
| `PE-RICH-002` | medium | high | security | Зануление Rich-заголовка |
| `PE-RICH-004` | low | medium | security | Несогласованные build ID |
| `PE-RICH-005` | high | high | spec, loader, security | Rich-блок перекрывает PE-заголовок |
| `PE-RICH-006` | low | high | security | Абсурдное число записей Rich |
| `PE-RICH-007` | low | medium | security | Разрыв между Rich и PE-заголовком |
| `PE-RICH-003` | info | low | security | Rich отсутствует у MSVC-образа |
| `PE-OVL-001` | info | high | security | Overlay присутствует |
| `PE-OVL-002` | medium | medium | security | Высокая энтропия overlay |
| `PE-OVL-003` | high | high | security | Исполняемый или архивный заголовок в overlay |
| `PE-OVL-005` | medium | high | security | Огромный overlay |
| `PE-OVL-006` | high | high | security | Вложенный PE в overlay |
| `PE-ENT-001` | low | medium | security | Высокая энтропия файла |
| `PE-ENT-002` | medium | medium | security | Высокая энтропия секции |
| `PE-ENT-003` | medium | medium | security | Всплеск энтропии в скользящем окне |
| `PE-ENT-004` | medium | low | security | Упакованный код |
| `PE-ENT-005` | info | medium | security | Аномально низкая энтропия кода |

## PE-COFF-001 — Аномальное число секций

- **Severity:** high
- **Confidence:** high
- **Category:** coff
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Спецификация требует хотя бы одну секцию и допускает не более 96. Ноль секций означает, что загрузчику нечего отображать, а число больше 96 не поддерживает ни загрузчик, ни таблица секций: разные парсеры читают разное количество записей, и структура файла перестаёт быть однозначной.

## PE-COFF-003 — Machine не соответствует magic

- **Severity:** high
- **Confidence:** high
- **Category:** coff
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Поле Machine задаёт архитектуру, а magic необязательного заголовка — разрядность и раскладку полей. Их расхождение (например, amd64 с PE32) означает, что часть полей прочитана по чужой раскладке: загрузчик и сторонний парсер увидят разные значения одной и той же структуры.

## PE-OPT-002 — Неверный SizeOfImage

- **Severity:** medium
- **Confidence:** high
- **Category:** optional
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

SizeOfImage должен быть равен align_up(max(VirtualAddress + VirtualSize), SectionAlignment). Если значение меньше, часть образа не отображается; если больше — загрузчик резервирует лишнюю память. Расхождение также означает, что два парсера по-разному определят границу образа и места для overlay.

## PE-OPT-003 — Неверный SizeOfHeaders

- **Severity:** high
- **Confidence:** high
- **Category:** optional
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

SizeOfHeaders задаёт конец области заголовков и начало данных секций. Значение меньше фактического конца таблицы секций означает, что таблица выходит за объявленные заголовки: загрузчик ищет секции по SizeOfOptionalHeader, а инструмент, доверяющий SizeOfHeaders, увидит данные там, где на самом деле заголовки. Значение должно быть кратно FileAlignment, иначе граница заголовков не совпадает с границей отображения.

## PE-OPT-004 — Неверный FileAlignment

- **Severity:** high
- **Confidence:** high
- **Category:** optional
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

FileAlignment задаёт выравнивание данных секций в файле. Спецификация требует степень двойки в диапазоне [0x200, 0x10000]. Исключение — low-alignment образы, где SectionAlignment меньше 0x1000 и FileAlignment равен ему. Любое другое значение делает границы секций неоднозначными.

## PE-OPT-005 — Неверный SectionAlignment

- **Severity:** high
- **Confidence:** high
- **Category:** optional
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

SectionAlignment задаёт шаг отображения секций в памяти. Он должен быть степенью двойки и не меньше FileAlignment; иначе секции в памяти перекрываются или начинаются внутри страницы, и загрузчик отображает не то, что описано в таблице.

## PE-OPT-006 — Точка входа вне исполняемой секции

- **Severity:** high
- **Confidence:** high
- **Category:** optional
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

AddressOfEntryPoint — RVA первой выполняемой инструкции. У исполняемого образа без флага DLL нулевая точка входа означает, что запускать нечего. Ненулевая точка входа, не попадающая ни в одну секцию с правом выполнения или с кодом, означает, что загрузчик передаст управление данным, а не коду. У DLL нулевая точка входа допустима, как и у managed сборки: CLR берёт точку входа из CLI-заголовка, а не из AddressOfEntryPoint.

## PE-OPT-008 — Контрольная сумма не совпадает

- **Severity:** low
- **Confidence:** high
- **Category:** optional
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Ненулевой CheckSum должен совпадать с суммой, посчитанной по файлу с замаскированным полем. Несовпадение означает, что файл изменили после вычисления суммы (или сумму скопировали из другого файла). Нулевое значение — «не задано»: многие легитимные сборки его не заполняют, поэтому оно не является находкой.

## PE-OPT-013 — Заголовки больше файла

- **Severity:** critical
- **Confidence:** high
- **Category:** optional
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

SizeOfHeaders больше размера файла означает, что данные секций начинаются за концом файла: загрузчик либо откажется отображать образ, либо отобразит только заголовки. Это же значение используют инструменты для поиска overlay, поэтому расхождение с реальным размером файла делает разбор неоднозначным.

## PE-SEC-001 — Сырые данные секции вне файла

- **Severity:** critical
- **Confidence:** high
- **Category:** section
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

PointerToRawData + SizeOfRawData выходит за конец файла. Загрузчик отобразит только присутствующие байты, а инструмент, читающий по объявленному размеру, получит ошибку или мусор. Обрезанная секция — типичный способ спрятать настоящий код в хвосте, который никто не проверяет.

## PE-SEC-002 — VirtualSize = 0 при наличии данных

- **Severity:** medium
- **Confidence:** high
- **Category:** section
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

VirtualSize задаёт размер секции в памяти. Если он равен нулю, а SizeOfRawData больше нуля, загрузчик использует SizeOfRawData, а парсер, доверяющий VirtualSize, решит, что секция пуста. Разные ответы на вопрос «что отображено» — основа parser differential.

## PE-SEC-003 — SizeOfRawData не кратен FileAlignment

- **Severity:** medium
- **Confidence:** high
- **Category:** section
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Размер сырых данных секции не кратен FileAlignment. Загрузчик читает данные блоками выравнивания, а инструмент, доверяющий SizeOfRawData, остановится на объявленном байте. Хвост блока при этом остаётся в файле и не попадает в отчёт: так дописывают данные, не меняя конец секции.

## PE-SEC-005 — Пересечение секций в памяти

- **Severity:** high
- **Confidence:** high
- **Category:** section
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Две секции занимают пересекающиеся диапазоны RVA. Загрузчик отобразит их поверх друг друга, и содержимое по общим адресам будет зависеть от порядка отображения. Один парсер увидит код одной секции, другой — данные другой.

## PE-SEC-007 — Секция одновременно записываемая и исполняемая

- **Severity:** high
- **Confidence:** high
- **Category:** section
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Флаги MEM_WRITE и MEM_EXECUTE вместе дают страницу W+X: код может переписать сам себя, а данные — стать кодом. Легитимные образы держат код и данные раздельно; W+X чаще встречается у распаковщиков, шеллкодов и инжекторов.

## PE-SEC-012 — Сырые данные секции внутри заголовков

- **Severity:** high
- **Confidence:** high
- **Category:** section
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

PointerToRawData меньше SizeOfHeaders: объявленные данные секции лежат там, где находятся заголовки. Загрузчик отобразит секцию из области, которую другой инструмент считает заголовками, и содержимое по одному адресу будет разным в зависимости от того, что именно читать.

## PE-SEC-013 — Хвостовые пустые секции

- **Severity:** medium
- **Confidence:** high
- **Category:** section
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

В конце таблицы объявлены секции с нулевыми VirtualSize и SizeOfRawData. Они ничего не отображают, но входят в NumberOfSections: инструменты, читающие таблицу целиком, и инструменты, останавливающиеся на первой пустой секции, увидят разное число секций. Это классический приём расхождения парсеров.

## PE-SEC-019 — Данные между секциями вне отображения

- **Severity:** high
- **Confidence:** high
- **Category:** section
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Между сырыми диапазонами двух секций лежат ненулевые байты, которые не принадлежат ни одной секции и не являются overlay. Загрузчик их не отображает, а инструмент, читающий только секции, их не видит. Щель появляется, когда дописывают данные и сдвигают следующую секцию, не меняя концы предыдущих.

## PE-EXP-001 — Директория экспортов вне образа

- **Severity:** high
- **Confidence:** high
- **Category:** export
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Каталог экспортов объявлен, но его RVA не отображается в секцию либо сам 40-байтный IMAGE_EXPORT_DIRECTORY не помещается в файл. Загрузчик читает этот заголовок при загрузке модуля, поэтому неверный адрес означает, что экспортируемые функции описаны не там, где лежат, и разбор по объявленной структуре ничего не значит.

## PE-EXP-002 — Forwarded export вне образа

- **Severity:** medium
- **Confidence:** high
- **Category:** export
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Экспорт помечен как forwarded — его RVA указывает внутрь каталога экспортов, где должна лежать строка Module.Function, — но строка не читается или не имеет формы Module.Function. Загрузчик пытается перенаправить вызов по этой строке, поэтому повреждённый форвардер означает, что адрес подменён или каталог перенесён.

## PE-EXP-003 — Несогласованные массивы экспорта

- **Severity:** medium
- **Confidence:** high
- **Category:** export
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Таблицы адресов, имён и ординалов описывают один и тот же набор функций, поэтому их объявленные длины должны сходиться, а каждый индекс в таблице ординалов — попадать в таблицу адресов. Расхождение означает, что каталог правили по частям: загрузчик и статический анализ увидят разные наборы экспортов.

## PE-IMP-001 — Директория импортов вне образа

- **Severity:** high
- **Confidence:** high
- **Category:** import
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Каталог импортов объявлен, но его RVA не отображается ни в одну секцию либо объявленный размер выходит за конец файла. Загрузчик не сможет прочитать дескрипторы: он либо откажется загружать образ, либо прочитает по этому адресу чужие байты. Оба варианта означают, что таблица импортов описана не там, где лежит.

## PE-IMP-002 — Цикл или переполнение дескрипторов импорта

- **Severity:** high
- **Confidence:** high
- **Category:** import
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Цепочка IMAGE_IMPORT_DESCRIPTOR должна заканчиваться полностью нулевым дескриптором. Без него загрузчик читает следующий блок как ещё один импорт: это либо ошибка компоновки, либо способ заставить анализатор и загрузчик увидеть разные таблицы. Разбор останавливает конец файла или safety-лимит, поэтому истинное число дескрипторов может быть больше прочитанного.

## PE-IMP-003 — Thunk или имя импорта вне границ

- **Severity:** high
- **Confidence:** high
- **Category:** import
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Таблица thunk'ов, запись IMAGE_IMPORT_BY_NAME или имя модуля не отображаются в файл. Загрузчик разрешает импорт по этим адресам, поэтому нечитаемая запись означает, что таблица описывает не то, что в файле: адрес подменён, секция усечена или таблица перенесена.

## PE-IMP-004 — Нет импортов или только ординалы

- **Severity:** low
- **Confidence:** medium
- **Category:** import
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Пользовательский EXE обычно импортирует хотя бы функции среды выполнения. Пустая таблица импортов характерна для шелл-кода, упакованных заглушек и образов, которые разрешают API сами. Импорт только по ординалам скрывает имена функций от статического анализа. Правило описательное: оно отмечает свойство файла, а не доказывает вредоносность.

## PE-IMP-005 — Подозрительный набор API

- **Severity:** info
- **Confidence:** low
- **Category:** import
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Один модуль импортирует и запись в память другого процесса, и создание потока в нём. Это минимальный набор для классической инъекции кода. Правило — заметка с нулевым весом: те же функции вызывают отладчики, установщики и средства мониторинга, поэтому совпадение само по себе ничего не доказывает и не должно менять оценку.

## PE-RES-001 — Цикл, границы или глубина дерева ресурсов

- **Severity:** high
- **Confidence:** high
- **Category:** resource
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Дерево ресурсов должно быть конечным и лежать в файле. Повтор узла на текущем пути превращает рекурсивный обход в бесконечный; узел, чей заголовок или записи не помещаются в файл, описывает данные, которых нет; payload, объявленный за концом файла, загрузчик прочитать не сможет. Отдельно отмечается дерево глубже safety-лимита: парсер не прячет такие узлы молча, а сообщает о них как о находке.

## PE-RES-002 — Высокая энтропия ресурса

- **Severity:** info
- **Confidence:** medium
- **Category:** resource
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Payload ресурса больше 4 КиБ имеет энтропию выше 7.2 бит на байт. Сжатые и зашифрованные данные неотличимы по распределению байт, а легитимные ресурсы (PNG-иконки, манифесты, ICC-профили) сжаты почти всегда, поэтому правило информационное: оно указывает место, где могут лежать упакованные данные, и не влияет на score. Payload'ы одной секции сводятся в одну находку — это одно наблюдение, а не N дефектов.

## PE-TLS-001 — TLS callbacks присутствуют

- **Severity:** info
- **Confidence:** high
- **Category:** tls
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Образ объявляет адреса функций, которые загрузчик вызывает до точки входа. Механизм штатный: его используют инициализация, антиотладочные приёмы и среда выполнения. Правило — заметка с нулевым весом, которая фиксирует факт, но не меняет оценку.

## PE-TLS-002 — TLS вне образа

- **Severity:** high
- **Confidence:** high
- **Category:** tls
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Директория TLS, массив callbacks или сам callback не отображаются в файл. Все указатели TLS — виртуальные адреса, поэтому неверное значение означает, что загрузчик либо не найдёт функции инициализации, либо прочитает по этому адресу чужие байты. Оба варианта — нарушение структуры, а не эвристика.

## PE-TLS-003 — Callback в неисполняемой памяти

- **Severity:** medium
- **Confidence:** medium
- **Category:** tls
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Адрес TLS callback попадает в секцию без права выполнения. Загрузчик передаст управление по этому адресу до точки входа, поэтому вызывать оттуда код нельзя: адрес либо указывает на данные, либо неверно вычислен. Правило смотрит только на флаг секции и не анализирует байты.

## PE-TLS-004 — Массив callbacks без терминатора

- **Severity:** high
- **Confidence:** high
- **Category:** tls
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Массив адресов TLS callbacks должен заканчиваться нулевым адресом. Без него загрузчик читает следующие байты как продолжение массива: это либо ошибка компоновки, либо способ заставить анализатор и загрузчик увидеть разное число функций инициализации. Разбор останавливает конец файла или safety-лимит, поэтому истинная длина массива может быть больше прочитанной.

## PE-DBG-001 — Debug directory вне образа

- **Severity:** medium
- **Confidence:** high
- **Category:** debug
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Каталог отладочной информации объявлен, но его RVA не отображается в файл, размер не кратен 28 байтам, запись ссылается на неотображаемый адрес, а payload выходит за конец файла. Загрузчик этот каталог не читает, поэтому нарушение не мешает запуску, но отладчик и сервер символов пойдут по указателям, которых в файле нет.

## PE-DBG-002 — Аномальный PDB-путь

- **Severity:** info
- **Confidence:** low
- **Category:** debug
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

CodeView-запись содержит абсолютный путь к PDB на машине сборки или путь без завершающего NUL в пределах записи. Формат путь не ограничивает, поэтому это заметка с нулевым весом: абсолютный путь выдаёт окружение сборки, а обрезанный может скрывать настоящий адрес от инструментов, которые читают его иначе.

## PE-CERT-001 — Certificate table невалиден

- **Severity:** high
- **Confidence:** high
- **Category:** certificate
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Таблица сертификатов объявлена за концом файла, её размер не кратен 8 байтам, запись WIN_CERTIFICATE короче заголовка, выходит за таблицу или её payload не помещается в файл. Проверяющая подпись программа и структурный анализатор читают такую таблицу по-разному: одна часть записей для них просто не существует.

## PE-CERT-002 — Данные после подписи

- **Severity:** medium
- **Confidence:** medium
- **Category:** certificate
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

После таблицы сертификатов в файле лежат ещё данные. Authenticode подписывает образ и таблицу, но не хвост за ней, поэтому такой хвост не проверяется при проверке подписи и не отображается загрузчиком. Это место, где может лежать вторая полезная нагрузка.

## PE-CERT-003 — Директория без подписи

- **Severity:** medium
- **Confidence:** high
- **Category:** certificate
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Directory entry 4 объявляет ненулевой Size, но её VirtualAddress равен нулю. Для этого каталога VirtualAddress — файловое смещение, поэтому нулевое значение означает «таблицы нет»; размер без смещения описывает подпись, которой в файле не лежит. Инструменты, читающие только Size, могут считать образ подписанным.

## PE-CERT-004 — Certificate table пересекается с секцией

- **Severity:** medium
- **Confidence:** high
- **Category:** certificate
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Диапазон таблицы сертификатов пересекается с raw-данными секции. Таблица должна лежать после образа: если она начинается внутри секции, то либо секция, либо подпись описаны не там, где лежат, и один из потребителей прочитает чужие байты. Правило сравнивает только объявленные диапазоны и не разбирает содержимое.

## PE-RICH-001 — Невалидный ключ Rich

- **Severity:** medium
- **Confidence:** high
- **Category:** rich
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Ключ в конце Rich-блока должен совпадать с checksum, вычисленным по DOS-заглушке и записям. Несовпадение означает, что блок изменили после сборки: убрали или подменили записи, перенесли блок. Легитимный линкер такого не делает.

## PE-RICH-002 — Зануление Rich-заголовка

- **Severity:** medium
- **Confidence:** high
- **Category:** rich
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Ключ равен нулю или сигнатура DanS заменена нулями. Оба варианта означают намеренную попытку убрать сведения о сборке: загрузчик Rich не читает, поэтому файл продолжает работать, а атрибуция теряется.

## PE-RICH-004 — Несогласованные build ID

- **Severity:** low
- **Confidence:** medium
- **Category:** rich
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Линкер агрегирует записи по comp.id, поэтому одно значение не должно встречаться дважды, а count не должен быть нулевым. Дубликаты и нулевые счётчики появляются, когда блок правят вручную: добавляют записи, чтобы подделать отпечаток инструментов, или обнуляют часть полей.

## PE-RICH-005 — Rich-блок перекрывает PE-заголовок

- **Severity:** high
- **Confidence:** high
- **Category:** rich
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Конец Rich-блока заходит за e_lfanew, то есть блок пересекается с PE-сигнатурой или COFF-заголовком. Такой файл не мог быть создан линкером: блок либо дописан поверх заголовков, либо e_lfanew уменьшен, чтобы спрятать настоящую точку входа разбора.

## PE-RICH-006 — Абсурдное число записей Rich

- **Severity:** low
- **Confidence:** high
- **Category:** rich
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Блок объявляет больше десяти тысяч записей. Реальный Rich-заголовок содержит единицы или десятки записей; огромное число означает, что e_lfanew или положение Rich подобраны так, чтобы раздуть разбор, либо блок сфабрикован. Модель хранит только безопасное число записей, но истинный размер виден здесь.

## PE-RICH-007 — Разрыв между Rich и PE-заголовком

- **Severity:** low
- **Confidence:** medium
- **Category:** rich
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Между концом Rich-блока и PE-сигнатурой лежат ненулевые байты. Линкер дополняет этот промежуток нулями; данные в нём не отображаются и не проверяются, поэтому туда удобно дописать строку, второй заголовок или полезную нагрузку.

## PE-RICH-003 — Rich отсутствует у MSVC-образа

- **Severity:** info
- **Confidence:** low
- **Category:** rich
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

CodeView-запись с путём к PDB означает, что образ собран совместимым с Microsoft тулчейном: линкер оставил отладочную информацию. Такой линкер по умолчанию пишет и Rich-заголовок, поэтому его отсутствие при наличии PDB — повод посмотреть на файл внимательнее: блок могли вычистить, чтобы скрыть версию тулчейна. Это заметка с нулевым весом, а не вердикт: PDB можно оставить, а Rich удалить и штатной утилитой.

## PE-OVL-001 — Overlay присутствует

- **Severity:** info
- **Confidence:** high
- **Category:** overlay
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

После последней секции лежат данные вне образа. Если файл подписан, область заканчивается там, где начинается таблица сертификатов: байты после подписи — отдельный дефект PE-CERT-002. Загрузчик overlay не отображает, поэтому он не ломает образ и не проверяется при разборе заголовков. Само по себе наличие overlay — метрика: так выглядят инсталляторы и самораспаковывающиеся архивы; значение имеет содержимое, которое проверяют следующие правила.

## PE-OVL-002 — Высокая энтропия overlay

- **Severity:** medium
- **Confidence:** medium
- **Category:** overlay
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Байты вне образа имеют энтропию выше 7.0 бит на байт при размере больше килобайта. Так выглядит зашифрованный или сжатый полезный груз: распределение близко к равномерному, и восстановить структуру без распаковки нельзя. Сжатый ресурс в overlay даёт то же значение, поэтому уверенность средняя.

## PE-OVL-003 — Исполняемый или архивный заголовок в overlay

- **Severity:** high
- **Confidence:** high
- **Category:** overlay
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Данные вне образа начинаются с сигнатуры другого файла: MZ, PE, ELF, ZIP, 7z или RAR. Это уже не «данные после секций», а второй файл, дописанный к образу. Загрузчик его не увидит, а извлечь и запустить может любой распаковщик — типичная схема доставки.

## PE-OVL-005 — Огромный overlay

- **Severity:** medium
- **Confidence:** high
- **Category:** overlay
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Данные вне образа занимают больше половины файла и больше мегабайта. Образ при этом может быть крошечным: всё остальное — груз, который загрузчик не видит. Для инсталлятора это норма, для исполняемого файла с одной секцией — признак того, что полезная часть лежит в хвосте.

## PE-OVL-006 — Вложенный PE в overlay

- **Severity:** high
- **Confidence:** high
- **Category:** overlay
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

В первых мегабайтах данных вне образа по ненулевому смещению найдена сигнатура PE или пара MZ с корректным e_lfanew и PE-заголовком. Это готовый исполняемый файл внутри файла: его достаточно вырезать, чтобы получить отдельный образ. Легитимные инсталляторы тоже так делают, поэтому находка требует контекста, но структурно это сокрытие.

## PE-ENT-001 — Высокая энтропия файла

- **Severity:** low
- **Confidence:** medium
- **Category:** entropy
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Энтропия всего файла выше 7.2 бит на байт. Так выглядит упакованный или зашифрованный образ: код сжат в один поток, и распределение байт близко к равномерному. Легитимные инсталляторы и самораспаковывающиеся архивы дают то же значение, поэтому находка — сигнал присмотреться, а не приговор.

## PE-ENT-002 — Высокая энтропия секции

- **Severity:** medium
- **Confidence:** medium
- **Category:** entropy
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Исполняемая секция больше 4 КиБ имеет энтропию выше 7.2 бит на байт. Сжатый или зашифрованный код неотличим по распределению байт от случайного, а большой объём исключает совпадение. Секции данных не проверяются: сжатые ресурсы и плотные таблицы — обычное дело, за них отвечает PE-RES-002, и смешивать их с кодом значило бы выдавать ложные срабатывания.

## PE-ENT-003 — Всплеск энтропии в скользящем окне

- **Severity:** medium
- **Confidence:** medium
- **Category:** entropy
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

В скользящем окне исполняемой секции энтропия достигает 7.8 бит на байт. Обычный машинный код такой однородности не даёт; так выглядит зашифрованный или сжатый блок, вставленный в код. Данные вне кода (ресурсы, .rdata) проверяются отдельно: сжатые ресурсы — норма, и смешивать их с кодом значило бы выдавать ложные срабатывания. Смещение окна показывает, где искать.

## PE-ENT-004 — Упакованный код

- **Severity:** medium
- **Confidence:** low
- **Category:** entropy
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Секция кода имеет высокую энтропию, а секции данных — низкую. При обычной упаковке сжимают весь образ, и данные выглядят так же случайно, как код; картина «шумный код рядом с обычными данными» означает, что сжат только код или в него встроен зашифрованный блок.

## PE-ENT-005 — Аномально низкая энтропия кода

- **Severity:** info
- **Confidence:** medium
- **Category:** entropy
- **Since:** 1.0.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Секция .text почти целиком заполнена нулями. Настоящий код так не выглядит: либо секция объявлена ради размера и адресов, либо код лежит в другом месте и загружается во время работы. В обоих случаях карта секций перестаёт описывать то, что выполняется.
