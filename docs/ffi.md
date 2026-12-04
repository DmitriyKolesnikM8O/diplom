# Встраивание: C ABI

`peaudit` собирается в разделяемую и статическую библиотеку
(`peaudit-ffi`: `cdylib`, `staticlib`, `rlib`) и предоставляет три функции.
Вся логика анализа остаётся в `peaudit-core`; FFI-слой только проверяет
аргументы, ловит паники и передаёт JSON.

Заголовок — [`include/peaudit.h`](../include/peaudit.h). Он генерируется из
исходников командой `cargo xtask ffi-header`; `cargo xtask ci` проверяет, что
закоммиченная версия не разошлась с кодом (`ffi-header --check`).

## Сборка

```sh
cargo build -p peaudit-ffi --release
```

Результат:

| Платформа | Файлы в `target/release/` |
|---|---|
| Windows | `peaudit_ffi.dll`, `peaudit_ffi.lib`, `peaudit_ffi.dll.lib` |
| Linux | `libpeaudit_ffi.so`, `libpeaudit_ffi.a` |
| macOS | `libpeaudit_ffi.dylib`, `libpeaudit_ffi.a` |

Для статической линковки используйте `peaudit_ffi.lib`/`libpeaudit_ffi.a`.
Для динамической — DLL/`.so` и заголовок; на Linux при запуске нужен
`LD_LIBRARY_PATH`, на Windows — DLL рядом с исполняемым файлом.

## API

```c
int32_t peaudit_scan(const uint8_t *data, size_t len,
                     const char *options_json, char **out_json);
void    peaudit_string_free(char *text);
const char *peaudit_version(void);
```

### `peaudit_scan`

Анализирует `len` байт по адресу `data` и записывает отчёт в `*out_json`.

- `data` не сохраняется после вызова: буфер можно освобождать сразу.
- `options_json` может быть `NULL` или пустой строкой — тогда действуют
  значения по умолчанию.
- `*out_json` заполняется на каждом пути: отчётом при успехе и, когда это
  возможно, документом ошибки при сбое. Оно остаётся `NULL`, только если
  документ не удалось построить. Строку нужно освободить через
  `peaudit_string_free`.

Возвращаемые коды:

| Код | Константа | Значение |
|---|---|---|
| 0 | `PEAUDIT_OK` | Отчёт готов |
| 1 | `PEAUDIT_ERROR_ARGUMENT` | `data` равен `NULL` или `len` больше лимита (512 МиБ) |
| 2 | `PEAUDIT_ERROR_OPTIONS` | `options_json` — не UTF-8, не JSON, неизвестное поле или неверное имя хэша |
| 3 | `PEAUDIT_ERROR_PANIC` | Внутри анализа произошла паника; она перехвачена на границе |
| 4 | `PEAUDIT_ERROR_INTERNAL` | Отчёт не удалось сериализовать или выделить строку |

Документ ошибки:

```json
{"error":{"code":2,"kind":"invalid-options","message":"invalid options JSON: ..."}}
```

Поле `kind` стабильно, `message` — для человека и может уточняться.

### `peaudit_string_free`

Освобождает строку, полученную из `peaudit_scan`. `NULL` допустим и ничего не
делает. Повторное освобождение или освобождение чужого указателя —
неопределённое поведение, как в `free`.

### `peaudit_version`

Возвращает версию библиотеки строкой, которая живёт всё время работы
процесса. Освобождать её нельзя.

## Опции

`options_json` — объект JSON. Неизвестные поля отвергаются, чтобы опечатка не
меняла анализ молча.

| Поле | Тип | По умолчанию | Смысл |
|---|---|---|---|
| `hashes` | массив строк | `["sha256"]` | Какие дайджесты считать: `sha256`, `sha1`, `md5`. Пустой массив — не считать ничего |

```json
{"hashes":["sha256","md5"]}
```

Safety-лимиты в этой версии ABI фиксированы значениями по умолчанию
(`Limits::default`): вызывающая сторона передаёт уже готовый буфер, поэтому
ограничение размера проверяется до разбора, а остальные потолки — внутри
парсера. Настраиваемые лимиты — возможное расширение, но оно потребует
отдельного поля и версии контракта.

## Пример на C

```c
#include <stdio.h>
#include <stdlib.h>
#include "peaudit.h"

int main(void) {
    unsigned char data[] = {'M', 'Z'};
    char *json = NULL;

    int32_t code = peaudit_scan(data, sizeof data, NULL, &json);
    if (code != PEAUDIT_OK) {
        fprintf(stderr, "scan failed: %d\n", code);
        peaudit_string_free(json);
        return 1;
    }

    puts(json);
    peaudit_string_free(json);
    return 0;
}
```

Полный пример с чтением файла и проверкой ошибок —
[`crates/peaudit-ffi/c/smoke.c`](../crates/peaudit-ffi/c/smoke.c). Он собирается
и запускается в CI:

```sh
cargo build -p peaudit-ffi --release
cc -std=c11 -Wall -Wextra -Werror -Iinclude \
   crates/peaudit-ffi/c/smoke.c -Ltarget/release -lpeaudit_ffi -o ffi-smoke
LD_LIBRARY_PATH=target/release ./ffi-smoke testdata/minimal-pe32.exe
```

Фикстура `testdata/minimal-pe32.exe` детерминирована и пересоздаётся командой
`cargo xtask fixture` из `PeBuilder`.

## Потоки и паники

- Функции не хранят состояния между вызовами: один и тот же буфер можно
  анализировать из нескольких потоков одновременно.
- Паника не пересекает границу: каждый вход обёрнут в `catch_unwind`, а
  результат паники превращается в код 3 и документ ошибки. Поэтому в
  release-профиле **нельзя** включать `panic = "abort"` — иначе перехват
  невозможен. Текущий профиль использует размотку по умолчанию.
- Детерминизм сохраняется: одинаковые байты и опции дают побайтно одинаковый
  JSON, поле `file.path` в библиотечном режиме отсутствует.

## Ограничения

- Проверка подписи PKCS#7, дизассемблирование, эмуляция и сеть не входят в
  библиотеку так же, как и в CLI.
- ABI не является стабильным на уровне структуры `Report`: контракт — это JSON
  и `schema_version`. Поле, добавленное в отчёт, не ломает C-код; удаление или
  смена смысла поля требует повышения версии схемы.
