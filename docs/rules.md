# Правила `peaudit`

> Файл сгенерирован командой `cargo xtask rules-doc`. Не редактировать вручную.
> Источник — `RuleMeta` каждого правила в `crates/peaudit-core/src/analysis/rules/`.
> Каталог-бэклог (что ещё планируется) — `materials/rules_catalog.md`.

Всего правил: 32.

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
| `PE-SEC-005` | high | high | spec, loader, security | Пересечение секций в памяти |
| `PE-SEC-007` | high | high | security | Секция одновременно записываемая и исполняемая |
| `PE-SEC-012` | high | high | spec, loader, security | Сырые данные секции внутри заголовков |
| `PE-SEC-013` | medium | high | spec, security | Хвостовые пустые секции |
| `PE-RICH-001` | medium | high | security | Невалидный ключ Rich |
| `PE-RICH-002` | medium | high | security | Зануление Rich-заголовка |
| `PE-RICH-004` | low | medium | security | Несогласованные build ID |
| `PE-RICH-005` | high | high | spec, loader, security | Rich-блок перекрывает PE-заголовок |
| `PE-RICH-006` | low | high | security | Абсурдное число записей Rich |
| `PE-RICH-007` | low | medium | security | Разрыв между Rich и PE-заголовком |
| `PE-OVL-001` | info | high | security | Overlay присутствует |
| `PE-OVL-002` | medium | medium | security | Высокая энтропия overlay |
| `PE-OVL-003` | high | high | security | Исполняемый или архивный заголовок в overlay |
| `PE-OVL-004` | medium | high | spec, security | Конфликт overlay с таблицей сертификатов |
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
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Спецификация требует хотя бы одну секцию и допускает не более 96. Ноль секций означает, что загрузчику нечего отображать, а число больше 96 не поддерживает ни загрузчик, ни таблица секций: разные парсеры читают разное количество записей, и структура файла перестаёт быть однозначной.

## PE-COFF-003 — Machine не соответствует magic

- **Severity:** high
- **Confidence:** high
- **Category:** coff
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Поле Machine задаёт архитектуру, а magic необязательного заголовка — разрядность и раскладку полей. Их расхождение (например, amd64 с PE32) означает, что часть полей прочитана по чужой раскладке: загрузчик и сторонний парсер увидят разные значения одной и той же структуры.

## PE-OPT-002 — Неверный SizeOfImage

- **Severity:** medium
- **Confidence:** high
- **Category:** optional
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

SizeOfImage должен быть равен align_up(max(VirtualAddress + VirtualSize), SectionAlignment). Если значение меньше, часть образа не отображается; если больше — загрузчик резервирует лишнюю память. Расхождение также означает, что два парсера по-разному определят границу образа и места для overlay.

## PE-OPT-003 — Неверный SizeOfHeaders

- **Severity:** high
- **Confidence:** high
- **Category:** optional
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

SizeOfHeaders задаёт конец области заголовков и начало данных секций. Значение меньше фактического конца таблицы секций означает, что таблица выходит за объявленные заголовки: загрузчик ищет секции по SizeOfOptionalHeader, а инструмент, доверяющий SizeOfHeaders, увидит данные там, где на самом деле заголовки. Значение должно быть кратно FileAlignment, иначе граница заголовков не совпадает с границей отображения.

## PE-OPT-004 — Неверный FileAlignment

- **Severity:** high
- **Confidence:** high
- **Category:** optional
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

FileAlignment задаёт выравнивание данных секций в файле. Спецификация требует степень двойки в диапазоне [0x200, 0x10000]. Исключение — low-alignment образы, где SectionAlignment меньше 0x1000 и FileAlignment равен ему. Любое другое значение делает границы секций неоднозначными.

## PE-OPT-005 — Неверный SectionAlignment

- **Severity:** high
- **Confidence:** high
- **Category:** optional
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

SectionAlignment задаёт шаг отображения секций в памяти. Он должен быть степенью двойки и не меньше FileAlignment; иначе секции в памяти перекрываются или начинаются внутри страницы, и загрузчик отображает не то, что описано в таблице.

## PE-OPT-006 — Точка входа вне исполняемой секции

- **Severity:** high
- **Confidence:** high
- **Category:** optional
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

AddressOfEntryPoint — RVA первой выполняемой инструкции. У исполняемого образа без флага DLL нулевая точка входа означает, что запускать нечего. Ненулевая точка входа, не попадающая ни в одну секцию с правом выполнения или с кодом, означает, что загрузчик передаст управление данным, а не коду. У DLL нулевая точка входа допустима, как и у managed сборки: CLR берёт точку входа из CLI-заголовка, а не из AddressOfEntryPoint.

## PE-OPT-008 — Контрольная сумма не совпадает

- **Severity:** low
- **Confidence:** high
- **Category:** optional
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Ненулевой CheckSum должен совпадать с суммой, посчитанной по файлу с замаскированным полем. Несовпадение означает, что файл изменили после вычисления суммы (или сумму скопировали из другого файла). Нулевое значение — «не задано»: многие легитимные сборки его не заполняют, поэтому оно не является находкой.

## PE-OPT-013 — Заголовки больше файла

- **Severity:** critical
- **Confidence:** high
- **Category:** optional
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

SizeOfHeaders больше размера файла означает, что данные секций начинаются за концом файла: загрузчик либо откажется отображать образ, либо отобразит только заголовки. Это же значение используют инструменты для поиска overlay, поэтому расхождение с реальным размером файла делает разбор неоднозначным.

## PE-SEC-001 — Сырые данные секции вне файла

- **Severity:** critical
- **Confidence:** high
- **Category:** section
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

PointerToRawData + SizeOfRawData выходит за конец файла. Загрузчик отобразит только присутствующие байты, а инструмент, читающий по объявленному размеру, получит ошибку или мусор. Обрезанная секция — типичный способ спрятать настоящий код в хвосте, который никто не проверяет.

## PE-SEC-002 — VirtualSize = 0 при наличии данных

- **Severity:** medium
- **Confidence:** high
- **Category:** section
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

VirtualSize задаёт размер секции в памяти. Если он равен нулю, а SizeOfRawData больше нуля, загрузчик использует SizeOfRawData, а парсер, доверяющий VirtualSize, решит, что секция пуста. Разные ответы на вопрос «что отображено» — основа parser differential.

## PE-SEC-005 — Пересечение секций в памяти

- **Severity:** high
- **Confidence:** high
- **Category:** section
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Две секции занимают пересекающиеся диапазоны RVA. Загрузчик отобразит их поверх друг друга, и содержимое по общим адресам будет зависеть от порядка отображения. Один парсер увидит код одной секции, другой — данные другой.

## PE-SEC-007 — Секция одновременно записываемая и исполняемая

- **Severity:** high
- **Confidence:** high
- **Category:** section
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Флаги MEM_WRITE и MEM_EXECUTE вместе дают страницу W+X: код может переписать сам себя, а данные — стать кодом. Легитимные образы держат код и данные раздельно; W+X чаще встречается у распаковщиков, шеллкодов и инжекторов.

## PE-SEC-012 — Сырые данные секции внутри заголовков

- **Severity:** high
- **Confidence:** high
- **Category:** section
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

PointerToRawData меньше SizeOfHeaders: объявленные данные секции лежат там, где находятся заголовки. Загрузчик отобразит секцию из области, которую другой инструмент считает заголовками, и содержимое по одному адресу будет разным в зависимости от того, что именно читать.

## PE-SEC-013 — Хвостовые пустые секции

- **Severity:** medium
- **Confidence:** high
- **Category:** section
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

В конце таблицы объявлены секции с нулевыми VirtualSize и SizeOfRawData. Они ничего не отображают, но входят в NumberOfSections: инструменты, читающие таблицу целиком, и инструменты, останавливающиеся на первой пустой секции, увидят разное число секций. Это классический приём расхождения парсеров.

## PE-RICH-001 — Невалидный ключ Rich

- **Severity:** medium
- **Confidence:** high
- **Category:** rich
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Ключ в конце Rich-блока должен совпадать с checksum, вычисленным по DOS-заглушке и записям. Несовпадение означает, что блок изменили после сборки: убрали или подменили записи, перенесли блок. Легитимный линкер такого не делает.

## PE-RICH-002 — Зануление Rich-заголовка

- **Severity:** medium
- **Confidence:** high
- **Category:** rich
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Ключ равен нулю или сигнатура DanS заменена нулями. Оба варианта означают намеренную попытку убрать сведения о сборке: загрузчик Rich не читает, поэтому файл продолжает работать, а атрибуция теряется.

## PE-RICH-004 — Несогласованные build ID

- **Severity:** low
- **Confidence:** medium
- **Category:** rich
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Линкер агрегирует записи по comp.id, поэтому одно значение не должно встречаться дважды, а count не должен быть нулевым. Дубликаты и нулевые счётчики появляются, когда блок правят вручную: добавляют записи, чтобы подделать отпечаток инструментов, или обнуляют часть полей.

## PE-RICH-005 — Rich-блок перекрывает PE-заголовок

- **Severity:** high
- **Confidence:** high
- **Category:** rich
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Конец Rich-блока заходит за e_lfanew, то есть блок пересекается с PE-сигнатурой или COFF-заголовком. Такой файл не мог быть создан линкером: блок либо дописан поверх заголовков, либо e_lfanew уменьшен, чтобы спрятать настоящую точку входа разбора.

## PE-RICH-006 — Абсурдное число записей Rich

- **Severity:** low
- **Confidence:** high
- **Category:** rich
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Блок объявляет больше десяти тысяч записей. Реальный Rich-заголовок содержит единицы или десятки записей; огромное число означает, что e_lfanew или положение Rich подобраны так, чтобы раздуть разбор, либо блок сфабрикован. Модель хранит только безопасное число записей, но истинный размер виден здесь.

## PE-RICH-007 — Разрыв между Rich и PE-заголовком

- **Severity:** low
- **Confidence:** medium
- **Category:** rich
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Между концом Rich-блока и PE-сигнатурой лежат ненулевые байты. Линкер дополняет этот промежуток нулями; данные в нём не отображаются и не проверяются, поэтому туда удобно дописать строку, второй заголовок или полезную нагрузку.

## PE-OVL-001 — Overlay присутствует

- **Severity:** info
- **Confidence:** high
- **Category:** overlay
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

После последней секции (и вне таблицы сертификатов) лежат данные. Загрузчик их не отображает, поэтому они не могут сломать образ и не проверяются при разборе заголовков. Само по себе наличие overlay — метрика: так выглядят инсталляторы и самораспаковывающиеся архивы; значение имеет содержимое, которое проверяют следующие правила.

## PE-OVL-002 — Высокая энтропия overlay

- **Severity:** medium
- **Confidence:** medium
- **Category:** overlay
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Байты вне образа имеют энтропию выше 7.0 бит на байт при размере больше килобайта. Так выглядит зашифрованный или сжатый полезный груз: распределение близко к равномерному, и восстановить структуру без распаковки нельзя. Сжатый ресурс в overlay даёт то же значение, поэтому уверенность средняя.

## PE-OVL-003 — Исполняемый или архивный заголовок в overlay

- **Severity:** high
- **Confidence:** high
- **Category:** overlay
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Данные вне образа начинаются с сигнатуры другого файла: MZ, PE, ELF, ZIP, 7z или RAR. Это уже не «данные после секций», а второй файл, дописанный к образу. Загрузчик его не увидит, а извлечь и запустить может любой распаковщик — типичная схема доставки.

## PE-OVL-004 — Конфликт overlay с таблицей сертификатов

- **Severity:** medium
- **Confidence:** high
- **Category:** overlay
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Таблица сертификатов выходит за конец файла или пересекается с данными вне образа. Спецификация требует, чтобы она лежала после секций и входила в файл целиком: подпись, которая обрезана или наложена на overlay, не проверяется, а данные под ней можно подменить, не меняя оглавление подписи.

## PE-OVL-005 — Огромный overlay

- **Severity:** medium
- **Confidence:** high
- **Category:** overlay
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Данные вне образа занимают больше половины файла и больше мегабайта. Образ при этом может быть крошечным: всё остальное — груз, который загрузчик не видит. Для инсталлятора это норма, для исполняемого файла с одной секцией — признак того, что полезная часть лежит в хвосте.

## PE-OVL-006 — Вложенный PE в overlay

- **Severity:** high
- **Confidence:** high
- **Category:** overlay
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

В первых мегабайтах данных вне образа по ненулевому смещению найдена сигнатура PE или пара MZ с корректным e_lfanew и PE-заголовком. Это готовый исполняемый файл внутри файла: его достаточно вырезать, чтобы получить отдельный образ. Легитимные инсталляторы тоже так делают, поэтому находка требует контекста, но структурно это сокрытие.

## PE-ENT-001 — Высокая энтропия файла

- **Severity:** low
- **Confidence:** medium
- **Category:** entropy
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Энтропия всего файла выше 7.2 бит на байт. Так выглядит упакованный или зашифрованный образ: код сжат в один поток, и распределение байт близко к равномерному. Легитимные инсталляторы и самораспаковывающиеся архивы дают то же значение, поэтому находка — сигнал присмотреться, а не приговор.

## PE-ENT-002 — Высокая энтропия секции

- **Severity:** medium
- **Confidence:** medium
- **Category:** entropy
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Секция больше 4 КиБ имеет энтропию выше 7.2 бит на байт. Сжатый или зашифрованный код неотличим по распределению байт от случайного, а большой объём исключает совпадение. Для секции ресурсов уверенность понижена: сжатые ресурсы — обычное дело, но и они заслуживают взгляда.

## PE-ENT-003 — Всплеск энтропии в скользящем окне

- **Severity:** medium
- **Confidence:** medium
- **Category:** entropy
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

В скользящем окне исполняемой секции энтропия достигает 7.8 бит на байт. Обычный машинный код такой однородности не даёт; так выглядит зашифрованный или сжатый блок, вставленный в код. Данные вне кода (ресурсы, .rdata) проверяются отдельно: сжатые ресурсы — норма, и смешивать их с кодом значило бы выдавать ложные срабатывания. Смещение окна показывает, где искать.

## PE-ENT-004 — Упакованный код

- **Severity:** medium
- **Confidence:** low
- **Category:** entropy
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Секция кода имеет высокую энтропию, а секции данных — низкую. При обычной упаковке сжимают весь образ, и данные выглядят так же случайно, как код; картина «шумный код рядом с обычными данными» означает, что сжат только код или в него встроен зашифрованный блок.

## PE-ENT-005 — Аномально низкая энтропия кода

- **Severity:** info
- **Confidence:** medium
- **Category:** entropy
- **Since:** 0.1.0
- **References:** https://learn.microsoft.com/windows/win32/debug/pe-format, materials/rules_catalog.md

Секция .text почти целиком заполнена нулями. Настоящий код так не выглядит: либо секция объявлена ради размера и адресов, либо код лежит в другом месте и загружается во время работы. В обоих случаях карта секций перестаёт описывать то, что выполняется.
