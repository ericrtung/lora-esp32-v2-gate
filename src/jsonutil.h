#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Validates one JSON value (RFC 8259, UTF-8, depth <= 16) and writes it without whitespace.
bool json_minify(const char *in, size_t in_len, char *out, size_t out_cap, size_t *out_len);
// Finds a member of a top-level object in minified JSON; returns the raw value span.
bool json_member(const char *json, size_t len, const char *key, const char **value,
                 size_t *value_len);
// Decodes a raw JSON string value into a NUL-terminated buffer; rejects NUL characters.
bool json_string(const char *value, size_t len, char *out, size_t out_cap);

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    bool failed;
} strbuf_t;

void sb_init(strbuf_t *sb, size_t initial);
void sb_free(strbuf_t *sb);
void sb_append(strbuf_t *sb, const char *data, size_t len);
void sb_puts(strbuf_t *sb, const char *text);
void sb_printf(strbuf_t *sb, const char *format, ...) __attribute__((format(printf, 2, 3)));
// Appends a quoted, escaped JSON string.
void sb_json_string(strbuf_t *sb, const char *text);
