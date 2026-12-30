#include "jsonutil.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *p;
    const char *end;
    char *out;
    size_t used;
    size_t cap;
    unsigned depth;
} parser_t;

static void skip_ws(parser_t *ps)
{
    while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' ||
                               *ps->p == '\r')) {
        ++ps->p;
    }
}

static bool emit(parser_t *ps, const char *data, size_t len)
{
    if (ps->used + len > ps->cap) {
        return false;
    }
    memcpy(ps->out + ps->used, data, len);
    ps->used += len;
    return true;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c |= 0x20;
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static bool utf8_sequence(const unsigned char *s, const unsigned char *end, size_t *len)
{
    unsigned char c = s[0];
    uint32_t cp;
    size_t n;
    if (c < 0x80) {
        *len = 1;
        return true;
    } else if ((c & 0xe0) == 0xc0) {
        n = 2;
        cp = c & 0x1f;
    } else if ((c & 0xf0) == 0xe0) {
        n = 3;
        cp = c & 0x0f;
    } else if ((c & 0xf8) == 0xf0) {
        n = 4;
        cp = c & 0x07;
    } else {
        return false;
    }
    if (end - s < (ptrdiff_t)n) {
        return false;
    }
    for (size_t i = 1; i < n; ++i) {
        if ((s[i] & 0xc0) != 0x80) {
            return false;
        }
        cp = cp << 6 | (s[i] & 0x3f);
    }
    static const uint32_t min[] = {0, 0, 0x80, 0x800, 0x10000};
    if (cp < min[n] || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
        return false;
    }
    *len = n;
    return true;
}

static bool parse_string(parser_t *ps)
{
    const char *start = ps->p++;
    while (ps->p < ps->end) {
        unsigned char c = (unsigned char)*ps->p;
        if (c == '"') {
            ++ps->p;
            return emit(ps, start, ps->p - start);
        }
        if (c < 0x20) {
            return false;
        }
        if (c == '\\') {
            if (++ps->p >= ps->end) {
                return false;
            }
            char e = *ps->p;
            if (e == 'u') {
                if (ps->end - ps->p < 5) {
                    return false;
                }
                for (int i = 1; i <= 4; ++i) {
                    if (hex_value(ps->p[i]) < 0) {
                        return false;
                    }
                }
                ps->p += 5;
            } else if (strchr("\"\\/bfnrt", e) && e) {
                ++ps->p;
            } else {
                return false;
            }
            continue;
        }
        size_t n;
        if (!utf8_sequence((const unsigned char *)ps->p, (const unsigned char *)ps->end, &n)) {
            return false;
        }
        ps->p += n;
    }
    return false;
}

static bool parse_number(parser_t *ps)
{
    const char *start = ps->p;
    if (ps->p < ps->end && *ps->p == '-') {
        ++ps->p;
    }
    if (ps->p >= ps->end) {
        return false;
    }
    if (*ps->p == '0') {
        ++ps->p;
    } else if (*ps->p >= '1' && *ps->p <= '9') {
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') {
            ++ps->p;
        }
    } else {
        return false;
    }
    if (ps->p < ps->end && *ps->p == '.') {
        const char *digits = ++ps->p;
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') {
            ++ps->p;
        }
        if (ps->p == digits) {
            return false;
        }
    }
    if (ps->p < ps->end && (*ps->p == 'e' || *ps->p == 'E')) {
        ++ps->p;
        if (ps->p < ps->end && (*ps->p == '+' || *ps->p == '-')) {
            ++ps->p;
        }
        const char *digits = ps->p;
        while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') {
            ++ps->p;
        }
        if (ps->p == digits) {
            return false;
        }
    }
    return emit(ps, start, ps->p - start);
}

static bool parse_value(parser_t *ps);

static bool parse_container(parser_t *ps, char open, char close)
{
    if (++ps->depth > 16 || !emit(ps, &open, 1)) {
        return false;
    }
    ++ps->p;
    skip_ws(ps);
    if (ps->p < ps->end && *ps->p == close) {
        ++ps->p;
        --ps->depth;
        return emit(ps, &close, 1);
    }
    for (;;) {
        skip_ws(ps);
        if (open == '{') {
            if (ps->p >= ps->end || *ps->p != '"' || !parse_string(ps)) {
                return false;
            }
            skip_ws(ps);
            if (ps->p >= ps->end || *ps->p != ':' || !emit(ps, ":", 1)) {
                return false;
            }
            ++ps->p;
        }
        if (!parse_value(ps)) {
            return false;
        }
        skip_ws(ps);
        if (ps->p >= ps->end) {
            return false;
        }
        char c = *ps->p++;
        if (c == close) {
            --ps->depth;
            return emit(ps, &close, 1);
        }
        if (c != ',' || !emit(ps, ",", 1)) {
            return false;
        }
    }
}

static bool parse_literal(parser_t *ps, const char *word)
{
    size_t n = strlen(word);
    if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, word, n) != 0) {
        return false;
    }
    ps->p += n;
    return emit(ps, word, n);
}

static bool parse_value(parser_t *ps)
{
    skip_ws(ps);
    if (ps->p >= ps->end) {
        return false;
    }
    switch (*ps->p) {
    case '{':
        return parse_container(ps, '{', '}');
    case '[':
        return parse_container(ps, '[', ']');
    case '"':
        return parse_string(ps);
    case 't':
        return parse_literal(ps, "true");
    case 'f':
        return parse_literal(ps, "false");
    case 'n':
        return parse_literal(ps, "null");
    default:
        return parse_number(ps);
    }
}

bool json_minify(const char *in, size_t in_len, char *out, size_t out_cap, size_t *out_len)
{
    parser_t ps = {.p = in, .end = in + in_len, .out = out, .cap = out_cap};
    if (!parse_value(&ps)) {
        return false;
    }
    skip_ws(&ps);
    if (ps.p != ps.end) {
        return false;
    }
    *out_len = ps.used;
    return true;
}

// Returns the end of the minified value starting at p, or NULL.
static const char *value_end(const char *p, const char *end)
{
    int depth = 0;
    bool in_string = false;
    for (; p < end; ++p) {
        char c = *p;
        if (in_string) {
            if (c == '\\') {
                ++p;
            } else if (c == '"') {
                in_string = false;
                if (depth == 0) {
                    return p + 1;
                }
            }
        } else if (c == '"') {
            in_string = true;
        } else if (c == '{' || c == '[') {
            ++depth;
        } else if (c == '}' || c == ']') {
            if (depth == 0) {
                return p;
            }
            if (--depth == 0) {
                return p + 1;
            }
        } else if (c == ',' && depth == 0) {
            return p;
        }
    }
    return depth == 0 && !in_string ? end : NULL;
}

bool json_member(const char *json, size_t len, const char *key, const char **value,
                 size_t *value_len)
{
    const char *p = json, *end = json + len;
    if (len < 2 || *p != '{') {
        return false;
    }
    ++p;
    size_t key_len = strlen(key);
    while (p < end && *p == '"') {
        const char *k = p + 1;
        const char *k_end = value_end(p, end);
        if (!k_end || k_end >= end || *k_end != ':') {
            return false;
        }
        const char *v = k_end + 1;
        const char *v_end = value_end(v, end);
        if (!v_end) {
            return false;
        }
        if ((size_t)(k_end - 1 - k) == key_len && memcmp(k, key, key_len) == 0) {
            *value = v;
            *value_len = v_end - v;
            return true;
        }
        p = v_end;
        if (p < end && *p == ',') {
            ++p;
        }
    }
    return false;
}

bool json_string(const char *value, size_t len, char *out, size_t out_cap)
{
    if (len < 2 || value[0] != '"' || value[len - 1] != '"' || out_cap == 0) {
        return false;
    }
    size_t used = 0;
    for (size_t i = 1; i < len - 1; ++i) {
        unsigned char c = value[i];
        char buf[4];
        size_t n = 1;
        buf[0] = c;
        if (c == '\\') {
            char e = value[++i];
            static const char from[] = "\"\\/bfnrt", to[] = "\"\\/\b\f\n\r\t";
            const char *hit = e == 'u' ? NULL : strchr(from, e);
            if (hit) {
                buf[0] = to[hit - from];
            } else if (e == 'u' && i + 4 < len) {
                uint32_t cp = 0;
                for (int k = 1; k <= 4; ++k) {
                    cp = cp << 4 | hex_value(value[i + k]);
                }
                i += 4;
                if (cp >= 0xd800 && cp <= 0xdbff && i + 6 < len && value[i + 1] == '\\' &&
                    value[i + 2] == 'u') {
                    uint32_t lo = 0;
                    for (int k = 3; k <= 6; ++k) {
                        lo = lo << 4 | hex_value(value[i + k]);
                    }
                    if (lo < 0xdc00 || lo > 0xdfff) {
                        return false;
                    }
                    cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                    i += 6;
                } else if (cp >= 0xd800 && cp <= 0xdfff) {
                    return false;
                }
                if (cp == 0) {
                    return false;
                } else if (cp < 0x80) {
                    buf[0] = cp;
                } else if (cp < 0x800) {
                    buf[0] = 0xc0 | cp >> 6;
                    buf[1] = 0x80 | (cp & 0x3f);
                    n = 2;
                } else if (cp < 0x10000) {
                    buf[0] = 0xe0 | cp >> 12;
                    buf[1] = 0x80 | (cp >> 6 & 0x3f);
                    buf[2] = 0x80 | (cp & 0x3f);
                    n = 3;
                } else {
                    buf[0] = 0xf0 | cp >> 18;
                    buf[1] = 0x80 | (cp >> 12 & 0x3f);
                    buf[2] = 0x80 | (cp >> 6 & 0x3f);
                    buf[3] = 0x80 | (cp & 0x3f);
                    n = 4;
                }
            } else {
                return false;
            }
        }
        if (used + n >= out_cap) {
            return false;
        }
        memcpy(out + used, buf, n);
        used += n;
    }
    out[used] = '\0';
    return true;
}

void sb_init(strbuf_t *sb, size_t initial)
{
    sb->data = malloc(initial);
    sb->len = 0;
    sb->cap = sb->data ? initial : 0;
    sb->failed = sb->data == NULL;
}

void sb_free(strbuf_t *sb)
{
    free(sb->data);
    sb->data = NULL;
    sb->len = sb->cap = 0;
}

static bool reserve(strbuf_t *sb, size_t extra)
{
    if (sb->failed) {
        return false;
    }
    if (sb->len + extra + 1 <= sb->cap) {
        return true;
    }
    size_t cap = sb->cap ? sb->cap : 256;
    while (cap < sb->len + extra + 1) {
        cap *= 2;
    }
    char *data = realloc(sb->data, cap);
    if (!data) {
        sb->failed = true;
        return false;
    }
    sb->data = data;
    sb->cap = cap;
    return true;
}

void sb_append(strbuf_t *sb, const char *data, size_t len)
{
    if (reserve(sb, len)) {
        memcpy(sb->data + sb->len, data, len);
        sb->len += len;
        sb->data[sb->len] = '\0';
    }
}

void sb_puts(strbuf_t *sb, const char *text)
{
    sb_append(sb, text, strlen(text));
}

void sb_printf(strbuf_t *sb, const char *format, ...)
{
    char buf[512];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);
    if (n < 0 || n >= (int)sizeof(buf)) {
        sb->failed = true;
        return;
    }
    sb_append(sb, buf, n);
}

void sb_json_string(strbuf_t *sb, const char *text)
{
    sb_append(sb, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p == '"' || *p == '\\') {
            char esc[2] = {'\\', *p};
            sb_append(sb, esc, 2);
        } else if (*p < 0x20 || *p == 0x7f) {
            sb_printf(sb, "\\u%04x", *p);
        } else {
            sb_append(sb, (const char *)p, 1);
        }
    }
    sb_append(sb, "\"", 1);
}
