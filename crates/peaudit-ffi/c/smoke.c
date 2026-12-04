/*
 * Smoke test for the peaudit C ABI.
 *
 * It is compiled and run in CI against the release shared library:
 *
 *   cc -std=c11 -Wall -Wextra -Werror -Iinclude \
 *      crates/peaudit-ffi/c/smoke.c -Ltarget/release -lpeaudit_ffi -o ffi-smoke
 *   LD_LIBRARY_PATH=target/release ./ffi-smoke testdata/minimal-pe32.exe
 *
 * The test proves four things that only the real boundary can prove: the
 * symbols link, a report crosses the boundary as JSON, an error is reported
 * without unwinding, and every returned string is released exactly once.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "peaudit.h"

static int failures;

static void check(int condition, const char *what) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures += 1;
    }
}

static unsigned char *read_file(const char *path, size_t *out_len) {
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return NULL;
    }

    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return NULL;
    }
    long size = ftell(file);
    if (size <= 0) {
        fclose(file);
        return NULL;
    }
    rewind(file);

    unsigned char *data = malloc((size_t)size);
    if (data == NULL) {
        fclose(file);
        return NULL;
    }
    size_t read = fread(data, 1, (size_t)size, file);
    fclose(file);

    if (read != (size_t)size) {
        free(data);
        return NULL;
    }

    *out_len = read;
    return data;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <pe-file>\n", argv[0]);
        return 2;
    }

    const char *version = peaudit_version();
    check(version != NULL && version[0] != '\0', "peaudit_version is not empty");

    size_t len = 0;
    unsigned char *data = read_file(argv[1], &len);
    if (data == NULL) {
        fprintf(stderr, "cannot read %s\n", argv[1]);
        return 2;
    }

    char *json = NULL;

    int32_t code = peaudit_scan(data, len, NULL, &json);
    check(code == PEAUDIT_OK, "a valid PE scans successfully");
    check(json != NULL, "a successful scan stores JSON");
    check(json != NULL && strstr(json, "\"schema_version\"") != NULL,
          "the report carries a schema version");
    check(json != NULL && strstr(json, "\"complete\"") != NULL,
          "the fixture parses completely");
    peaudit_string_free(json);
    json = NULL;

    code = peaudit_scan(data, len, "{\"hashes\":[\"sha1\",\"md5\"]}", &json);
    check(code == PEAUDIT_OK, "options JSON is accepted");
    check(json != NULL && strstr(json, "\"md5\"") != NULL,
          "the requested digest is present");
    peaudit_string_free(json);
    json = NULL;

    code = peaudit_scan(data, len, "{", &json);
    check(code == PEAUDIT_ERROR_OPTIONS, "malformed options are rejected");
    check(json != NULL && strstr(json, "\"invalid-options\"") != NULL,
          "the error kind is machine-readable");
    peaudit_string_free(json);
    json = NULL;

    code = peaudit_scan(NULL, 0, NULL, &json);
    check(code == PEAUDIT_ERROR_ARGUMENT, "a null buffer is rejected");
    check(json != NULL, "an error still carries a document");
    peaudit_string_free(json);

    peaudit_string_free(NULL);

    free(data);

    if (failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }

    printf("ffi smoke: ok (peaudit %s, %zu bytes)\n", version, len);
    return 0;
}
