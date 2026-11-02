/* SPDX-License-Identifier: MXFDL-1.0 */
#include "mxuti/jcs.h"
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum { JNULL, JBOOL, JINT, JSTR, JARR, JOBJ } jtype;

typedef struct jval {
    jtype t;
    union {
        int  b;
        long long i;
        char *s;
        struct { struct jval **items; size_t n; } arr;
        struct { char **keys; struct jval **vals; size_t n; } obj;
    } v;
} jval;

typedef struct { const char *p, *end; } parser;

static char g_err[256];
const char *mxuti_jcs_error(void) { return g_err; }
static void set_err(const char *m) { snprintf(g_err, sizeof(g_err), "%s", m); }

static void skip_ws(parser *ps) {
    while (ps->p < ps->end &&
           (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r'))
        ps->p++;
}

static int utf8_enc(uint32_t cp, char *o, size_t *n) {
    if (cp < 0x80)      { o[0] = (char)cp; *n = 1; }
    else if (cp < 0x800) { o[0] = (char)(0xC0|(cp>>6));
                           o[1] = (char)(0x80|(cp&0x3F)); *n = 2; }
    else if (cp < 0x10000) { o[0] = (char)(0xE0|(cp>>12));
                             o[1] = (char)(0x80|((cp>>6)&0x3F));
                             o[2] = (char)(0x80|(cp&0x3F)); *n = 3; }
    else { o[0] = (char)(0xF0|(cp>>18));
           o[1] = (char)(0x80|((cp>>12)&0x3F));
           o[2] = (char)(0x80|((cp>>6)&0x3F));
           o[3] = (char)(0x80|(cp&0x3F)); *n = 4; }
    return 0;
}

static jval *jnew(jtype t) {
    jval *v = calloc(1, sizeof(*v));
    if (v) v->t = t;
    return v;
}

static int grow(void **buf, size_t *cap, size_t need, size_t elem) {
    if (need <= *cap) return 0;
    size_t nc = *cap ? *cap : 4;
    while (nc < need) nc *= 2;
    void *nb = realloc(*buf, nc * elem);
    if (!nb) return -1;
    *buf = nb; *cap = nc;
    return 0;
}

static jval *parse_string(parser *ps) {
    size_t cap = 16, len = 0;
    char *buf;
    if (ps->p >= ps->end || *ps->p != '"') { set_err("expected string"); return NULL; }
    ps->p++;
    buf = malloc(cap);
    if (!buf) { set_err("oom"); return NULL; }
    while (ps->p < ps->end) {
        unsigned char c = (unsigned char)*ps->p;
        if (c == '"') {
            jval *v;
            ps->p++;
            buf[len] = 0;
            v = jnew(JSTR);
            if (!v) { free(buf); set_err("oom"); return NULL; }
            v->v.s = buf;
            return v;
        }
        if (c < 0x20) { free(buf); set_err("control char in string"); return NULL; }
        if (c == '\\') {
            char tmp[5]; size_t tl = 0;
            char e;
            ps->p++;
            if (ps->p >= ps->end) { free(buf); set_err("eof in escape"); return NULL; }
            e = *ps->p++;
            switch (e) {
                case '"':  tmp[0]='"';  tl=1; break;
                case '\\': tmp[0]='\\'; tl=1; break;
                case '/':  tmp[0]='/';  tl=1; break;
                case 'b':  tmp[0]='\b'; tl=1; break;
                case 'f':  tmp[0]='\f'; tl=1; break;
                case 'n':  tmp[0]='\n'; tl=1; break;
                case 'r':  tmp[0]='\r'; tl=1; break;
                case 't':  tmp[0]='\t'; tl=1; break;
                case 'u': {
                    uint32_t cp = 0; int i;
                    if (ps->end - ps->p < 4) { free(buf); set_err("bad \\u"); return NULL; }
                    for (i = 0; i < 4; i++) {
                        char h = ps->p[i]; int d;
                        if      (h >= '0' && h <= '9') d = h - '0';
                        else if (h >= 'a' && h <= 'f') d = h - 'a' + 10;
                        else if (h >= 'A' && h <= 'F') d = h - 'A' + 10;
                        else { free(buf); set_err("bad hex in \\u"); return NULL; }
                        cp = (cp << 4) | (uint32_t)d;
                    }
                    ps->p += 4;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        uint32_t lo = 0;
                        if (ps->end - ps->p < 6 || ps->p[0] != '\\' || ps->p[1] != 'u') {
                            free(buf); set_err("unpaired high surrogate"); return NULL;
                        }
                        ps->p += 2;
                        for (i = 0; i < 4; i++) {
                            char h = ps->p[i]; int d;
                            if      (h >= '0' && h <= '9') d = h - '0';
                            else if (h >= 'a' && h <= 'f') d = h - 'a' + 10;
                            else if (h >= 'A' && h <= 'F') d = h - 'A' + 10;
                            else { free(buf); set_err("bad hex in low surrogate"); return NULL; }
                            lo = (lo << 4) | (uint32_t)d;
                        }
                        ps->p += 4;
                        if (lo < 0xDC00 || lo > 0xDFFF) { free(buf); set_err("bad low surrogate"); return NULL; }
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        free(buf); set_err("unpaired low surrogate"); return NULL;
                    }
                    utf8_enc(cp, tmp, &tl);
                    break;
                }
                default: free(buf); set_err("unknown escape"); return NULL;
            }
            if (len + tl + 1 > cap) {
                char *nb;
                while (len + tl + 1 > cap) cap *= 2;
                nb = realloc(buf, cap);
                if (!nb) { free(buf); set_err("oom"); return NULL; }
                buf = nb;
            }
            memcpy(buf + len, tmp, tl);
            len += tl;
        } else {
            if (len + 2 > cap) {
                char *nb = realloc(buf, cap * 2);
                if (!nb) { free(buf); set_err("oom"); return NULL; }
                buf = nb; cap *= 2;
            }
            buf[len++] = (char)c;
            ps->p++;
        }
    }
    free(buf);
    set_err("unterminated string");
    return NULL;
}

static jval *parse_number(parser *ps) {
    const char *start = ps->p;
    int neg = 0, overflow = 0;
    long long v = 0;
    jval *n;
    if (*ps->p == '-') { neg = 1; ps->p++; }
    if (ps->p >= ps->end || !isdigit((unsigned char)*ps->p)) { set_err("bad number"); return NULL; }
    if (*ps->p == '0' && ps->p + 1 < ps->end && isdigit((unsigned char)ps->p[1])) {
        set_err("leading zero"); return NULL;
    }
    while (ps->p < ps->end && isdigit((unsigned char)*ps->p)) {
        if (v > (9223372036854775807LL - (*ps->p - '0')) / 10) overflow = 1;
        else v = v * 10 + (*ps->p - '0');
        ps->p++;
    }
    if (ps->p < ps->end && (*ps->p == '.' || *ps->p == 'e' || *ps->p == 'E')) {
        set_err("non-integer numbers not supported in v1"); return NULL;
    }
    if (ps->p - start > 20) { set_err("number token too long"); return NULL; }
    if (overflow) { set_err("integer overflow"); return NULL; }
    n = jnew(JINT);
    if (!n) { set_err("oom"); return NULL; }
    n->v.i = neg ? -v : v;
    return n;
}

static jval *parse_value(parser *ps);

static jval *parse_array(parser *ps) {
    jval *v;
    size_t cap = 0;
    ps->p++;
    v = jnew(JARR);
    if (!v) { set_err("oom"); return NULL; }
    skip_ws(ps);
    if (ps->p < ps->end && *ps->p == ']') { ps->p++; return v; }
    for (;;) {
        jval *item;
        skip_ws(ps);
        item = parse_value(ps);
        if (!item) return NULL;
        if (grow((void**)&v->v.arr.items, &cap, v->v.arr.n + 1, sizeof(jval*)) != 0) {
            set_err("oom"); return NULL;
        }
        v->v.arr.items[v->v.arr.n++] = item;
        skip_ws(ps);
        if (ps->p >= ps->end) { set_err("unexpected eof in array"); return NULL; }
        if (*ps->p == ',') { ps->p++; continue; }
        if (*ps->p == ']') { ps->p++; return v; }
        set_err("expected , or ] in array");
        return NULL;
    }
}

static jval *parse_object(parser *ps) {
    jval *v;
    size_t kcap = 0, vcap = 0;
    ps->p++;
    v = jnew(JOBJ);
    if (!v) { set_err("oom"); return NULL; }
    skip_ws(ps);
    if (ps->p < ps->end && *ps->p == '}') { ps->p++; return v; }
    for (;;) {
        jval *k, *val;
        size_t i;
        skip_ws(ps);
        k = parse_string(ps);
        if (!k) return NULL;
        for (i = 0; i < v->v.obj.n; i++) {
            if (!strcmp(v->v.obj.keys[i], k->v.s)) {
                set_err("duplicate object key");
                free(k->v.s); free(k); return NULL;
            }
        }
        skip_ws(ps);
        if (ps->p >= ps->end || *ps->p != ':') {
            set_err("expected :"); free(k->v.s); free(k); return NULL;
        }
        ps->p++;
        val = parse_value(ps);
        if (!val) { free(k->v.s); free(k); return NULL; }
        if (grow((void**)&v->v.obj.keys, &kcap, v->v.obj.n + 1, sizeof(char*)) != 0 ||
            grow((void**)&v->v.obj.vals, &vcap, v->v.obj.n + 1, sizeof(jval*)) != 0) {
            set_err("oom"); free(k->v.s); free(k); return NULL;
        }
        v->v.obj.keys[v->v.obj.n] = k->v.s;
        v->v.obj.vals[v->v.obj.n] = val;
        v->v.obj.n++;
        free(k);
        skip_ws(ps);
        if (ps->p >= ps->end) { set_err("unexpected eof in object"); return NULL; }
        if (*ps->p == ',') { ps->p++; continue; }
        if (*ps->p == '}') { ps->p++; return v; }
        set_err("expected , or } in object");
        return NULL;
    }
}

static jval *parse_value(parser *ps) {
    skip_ws(ps);
    if (ps->p >= ps->end) { set_err("unexpected eof"); return NULL; }
    switch (*ps->p) {
        case '"': return parse_string(ps);
        case 't':
            if (ps->end - ps->p >= 4 && !memcmp(ps->p, "true", 4)) {
                jval *v = jnew(JBOOL); ps->p += 4; if (v) v->v.b = 1; return v;
            }
            set_err("bad literal"); return NULL;
        case 'f':
            if (ps->end - ps->p >= 5 && !memcmp(ps->p, "false", 5)) {
                jval *v = jnew(JBOOL); ps->p += 5; if (v) v->v.b = 0; return v;
            }
            set_err("bad literal"); return NULL;
        case 'n':
            if (ps->end - ps->p >= 4 && !memcmp(ps->p, "null", 4)) {
                ps->p += 4; return jnew(JNULL);
            }
            set_err("bad literal"); return NULL;
        case '[': return parse_array(ps);
        case '{': return parse_object(ps);
        default:
            if (*ps->p == '-' || (*ps->p >= '0' && *ps->p <= '9'))
                return parse_number(ps);
            set_err("unexpected character");
            return NULL;
    }
}

static void jfree(jval *v) {
    if (!v) return;
    switch (v->t) {
        case JSTR: free(v->v.s); break;
        case JARR:
            for (size_t i = 0; i < v->v.arr.n; i++) jfree(v->v.arr.items[i]);
            free(v->v.arr.items); break;
        case JOBJ:
            for (size_t i = 0; i < v->v.obj.n; i++) {
                free(v->v.obj.keys[i]);
                jfree(v->v.obj.vals[i]);
            }
            free(v->v.obj.keys); free(v->v.obj.vals); break;
        default: break;
    }
    free(v);
}

typedef struct { char *buf; size_t len, cap; } sbuf;

static int sb_put(sbuf *s, const char *d, size_t n) {
    if (s->len + n + 1 > s->cap) {
        size_t nc = s->cap ? s->cap : 256;
        char *nb;
        while (nc < s->len + n + 1) nc *= 2;
        nb = realloc(s->buf, nc);
        if (!nb) return -1;
        s->buf = nb; s->cap = nc;
    }
    memcpy(s->buf + s->len, d, n);
    s->len += n;
    s->buf[s->len] = 0;
    return 0;
}
static int sb_puts(sbuf *s, const char *t) { return sb_put(s, t, strlen(t)); }
static int sb_putc(sbuf *s, char c)        { return sb_put(s, &c, 1); }

static int write_string(sbuf *s, const char *str) {
    const unsigned char *p;
    if (sb_putc(s, '"')) return -1;
    for (p = (const unsigned char *)str; *p; p++) {
        unsigned char c = *p;
        switch (c) {
            case '"':  if (sb_puts(s, "\\\"")) return -1; break;
            case '\\': if (sb_puts(s, "\\\\")) return -1; break;
            case '\b': if (sb_puts(s, "\\b"))  return -1; break;
            case '\f': if (sb_puts(s, "\\f"))  return -1; break;
            case '\n': if (sb_puts(s, "\\n"))  return -1; break;
            case '\r': if (sb_puts(s, "\\r"))  return -1; break;
            case '\t': if (sb_puts(s, "\\t"))  return -1; break;
            default:
                if (c < 0x20) {
                    char t[8];
                    snprintf(t, sizeof(t), "\\u%04x", c);
                    if (sb_puts(s, t)) return -1;
                } else if (sb_putc(s, (char)c)) return -1;
        }
    }
    return sb_putc(s, '"');
}

static int write_value(sbuf *s, const jval *v) {
    switch (v->t) {
        case JNULL: return sb_puts(s, "null");
        case JBOOL: return sb_puts(s, v->v.b ? "true" : "false");
        case JINT: {
            char t[32];
            snprintf(t, sizeof(t), "%lld", v->v.i);
            return sb_puts(s, t);
        }
        case JSTR: return write_string(s, v->v.s);
        case JARR:
            if (sb_putc(s, '[')) return -1;
            for (size_t i = 0; i < v->v.arr.n; i++) {
                if (i && sb_putc(s, ',')) return -1;
                if (write_value(s, v->v.arr.items[i])) return -1;
            }
            return sb_putc(s, ']');
        case JOBJ: {
            size_t n = v->v.obj.n, i, j;
            size_t *idx;
            if (n == 0) return sb_puts(s, "{}");
            idx = malloc(n * sizeof(*idx));
            if (!idx) return -1;
            for (i = 0; i < n; i++) idx[i] = i;
            for (i = 1; i < n; i++) {
                size_t t = idx[i];
                j = i;
                while (j > 0 && strcmp(v->v.obj.keys[idx[j-1]], v->v.obj.keys[t]) > 0) {
                    idx[j] = idx[j-1]; j--;
                }
                idx[j] = t;
            }
            if (sb_putc(s, '{')) { free(idx); return -1; }
            for (i = 0; i < n; i++) {
                if (i && sb_putc(s, ',')) { free(idx); return -1; }
                if (write_string(s, v->v.obj.keys[idx[i]])) { free(idx); return -1; }
                if (sb_putc(s, ':')) { free(idx); return -1; }
                if (write_value(s, v->v.obj.vals[idx[i]])) { free(idx); return -1; }
            }
            free(idx);
            return sb_putc(s, '}');
        }
    }
    return -1;
}

int mxuti_jcs_canonicalize(const char *json, size_t len, char **out, size_t *out_len) {
    parser ps;
    jval *v;
    sbuf s = {0};
    g_err[0] = 0;
    ps.p = json; ps.end = json + len;
    v = parse_value(&ps);
    if (!v) return -1;
    skip_ws(&ps);
    if (ps.p != ps.end) { set_err("trailing data after JSON value"); jfree(v); return -1; }
    if (write_value(&s, v)) {
        set_err("write failure"); jfree(v); free(s.buf); return -1;
    }
    jfree(v);
    *out = s.buf;
    *out_len = s.len;
    return 0;
}

void mxuti_jcs_free(char *buf) { free(buf); }

/* ---- Public accessor API ---- */

mxuti_json *mxuti_json_parse(const char *json, size_t len) {
    parser ps;
    jval *v;
    g_err[0] = 0;
    ps.p = json; ps.end = json + len;
    v = parse_value(&ps);
    if (!v) return NULL;
    skip_ws(&ps);
    if (ps.p != ps.end) { set_err("trailing data"); jfree(v); return NULL; }
    return v;
}

void mxuti_json_free(mxuti_json *v) { jfree(v); }

int mxuti_json_type(const mxuti_json *v) {
    if (!v) return -1;
    switch (v->t) {
        case JNULL: return MXUTI_JSON_NULL;
        case JBOOL: return MXUTI_JSON_BOOL;
        case JINT:  return MXUTI_JSON_INT;
        case JSTR:  return MXUTI_JSON_STR;
        case JARR:  return MXUTI_JSON_ARR;
        case JOBJ:  return MXUTI_JSON_OBJ;
    }
    return -1;
}

int mxuti_json_bool(const mxuti_json *v) {
    if (!v || v->t != JBOOL) return 0;
    return v->v.b;
}

long long mxuti_json_int(const mxuti_json *v) {
    if (!v || v->t != JINT) return 0;
    return v->v.i;
}

const char *mxuti_json_string(const mxuti_json *v) {
    if (!v || v->t != JSTR) return NULL;
    return v->v.s;
}

size_t mxuti_json_array_len(const mxuti_json *v) {
    if (!v || v->t != JARR) return 0;
    return v->v.arr.n;
}

const mxuti_json *mxuti_json_array_get(const mxuti_json *v, size_t i) {
    if (!v || v->t != JARR || i >= v->v.arr.n) return NULL;
    return v->v.arr.items[i];
}

size_t mxuti_json_object_len(const mxuti_json *v) {
    if (!v || v->t != JOBJ) return 0;
    return v->v.obj.n;
}

const char *mxuti_json_object_key(const mxuti_json *v, size_t i) {
    if (!v || v->t != JOBJ || i >= v->v.obj.n) return NULL;
    return v->v.obj.keys[i];
}

const mxuti_json *mxuti_json_object_value(const mxuti_json *v, size_t i) {
    if (!v || v->t != JOBJ || i >= v->v.obj.n) return NULL;
    return v->v.obj.vals[i];
}

const mxuti_json *mxuti_json_object_get(const mxuti_json *v, const char *key) {
    size_t i;
    if (!v || v->t != JOBJ || !key) return NULL;
    for (i = 0; i < v->v.obj.n; i++)
        if (!strcmp(v->v.obj.keys[i], key)) return v->v.obj.vals[i];
    return NULL;
}
