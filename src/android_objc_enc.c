/*
 * Objective-C method type encoding -> ABI notation, for the Android bridge.
 *
 * Lifted from AArchX's src/objcbridge.c (the ob_conv / ob_notation part, the
 * engine that turns an arm64 runtime's method type encoding into the ABI
 * engine's signature notation: "i(pp)" for int f(id, void*), "d(d)" for
 * double sin(double), and so on).  objcbridge.c itself is full of macOS
 * specifics (the host libobjc, dlopen, the native-mode bridge); the encoding
 * reader is not: it is pure text handling plus the ABI notation grammar.
 *
 * The only caller on Android is the Objective-C message bridge (android_objc.c):
 * a guest's objc_msgSend reaches the host runtime, which answers the method and
 * its type encoding, and this turns that encoding into the signature the ABI
 * engine (src/abi.c) needs to move the arguments from x86 registers to arm64
 * ones.
 */
#include "ocerz/types.h"
#include "ocerz/abi.h"
#include "ocerz/objcbridge.h"

#include <ctype.h>
#include <string.h>

typedef struct ObOut {
    char *buf;
    size_t cap;
    size_t len;
    int overflow;
} ObOut;

#define OB_BLOCK 1
#define OB_FNPTR 2
#define OB_OBJECT 3

static void ob_put(ObOut *o, char c)
{
    if (o->len + 1 >= o->cap) {
        o->overflow = 1;
        return;
    }
    o->buf[o->len++] = c;
    o->buf[o->len] = '\0';
}

enum { OB_RESULT, OB_ARG, OB_MEMBER };

static const char *ob_quals(const char *p)
{
    while (*p && strchr("rnNoORVA", *p))
        p++;
    return p;
}

static const char *ob_offset(const char *p)
{
    while (*p == '-' || isdigit((unsigned char)*p))
        p++;
    return p;
}

static const char *ob_group_end(const char *p, char open, char close)
{
    int depth = 0;
    for (; *p; p++) {
        if (*p == '"') {
            const char *q = strchr(p + 1, '"');
            if (!q)
                return NULL;
            p = q;
        } else if (*p == open) {
            depth++;
        } else if (*p == close && --depth == 0) {
            return p + 1;
        }
    }
    return NULL;
}

static const char *ob_skip(const char *p)
{
    p = ob_quals(p);
    switch (*p) {
    case '\0':
        return NULL;
    case '^':
    case 'j':
        return ob_skip(p + 1);
    case '@':
        p++;
        if (*p == '?')
            return p[1] == '<' ? ob_group_end(p + 1, '<', '>') : p + 1;
        if (*p == '"') {
            const char *q = strchr(p + 1, '"');
            return q ? q + 1 : NULL;
        }
        return p;
    case '{':
        return ob_group_end(p, '{', '}');
    case '(':
        return ob_group_end(p, '(', ')');
    case '[':
        return ob_group_end(p, '[', ']');
    case 'b':
        p++;
        while (isdigit((unsigned char)*p))
            p++;
        return p;
    default:
        return p + 1;
    }
}

static const char *ob_int_layout(const char *p, unsigned long *size, unsigned long *align)
{
    p = ob_quals(p);
    unsigned long s = 0, a = 0;
    switch (*p) {
    case 'c': case 'C': case 'B':
        s = a = 1, p++;
        break;
    case 's': case 'S':
        s = a = 2, p++;
        break;
    case 'i': case 'I': case 'l': case 'L':
        s = a = 4, p++;
        break;
    case 'q': case 'Q': case '*': case '#': case ':': case '%':
        s = a = 8, p++;
        break;
    case '@': case '^':
        p = ob_skip(p);
        s = a = 8;
        break;
    case '[': {
        unsigned long n = 0, es = 0;
        for (p++; isdigit((unsigned char)*p) && n <= 4096; p++)
            n = n * 10 + (unsigned long)(*p - '0');
        p = ob_int_layout(p, &es, &a);
        if (!p || *p != ']' || n == 0)
            return NULL;
        s = n * es, p++;
        break;
    }
    case '{':
    case '(': {
        char close = *p == '{' ? '}' : ')';
        int is_union = *p == '(';
        while (*p && *p != '=' && *p != close)
            p++;
        if (*p != '=')
            return NULL;
        p++;
        unsigned long end = 0;
        a = 1;
        while (*p != close) {
            if (*p == '"') {
                const char *q = strchr(p + 1, '"');
                if (!q)
                    return NULL;
                p = q + 1;
                continue;
            }
            unsigned long ms = 0, ma = 0;
            p = *p ? ob_int_layout(p, &ms, &ma) : NULL;
            if (!p)
                return NULL;
            a = ma > a ? ma : a;
            end = is_union ? (ms > end ? ms : end) : (end + ma - 1) / ma * ma + ms;
        }
        if (end == 0)
            return NULL;
        s = (end + a - 1) / a * a, p++;
        break;
    }
    default:
        return NULL;
    }
    *size = s, *align = a;
    return p;
}

static const struct {
    const char *encoding;
    const char *notation;
} g_ob_bitfield_structs[] = {
    { "{?=b8b4b1b1b18[8S]}", "{uHHHHHHHH}" },
};

static const char *ob_known_bitfield_struct(const char *p, const char **after)
{
    const char *end = ob_group_end(p, '{', '}');
    if (!end)
        return NULL;
    for (size_t k = 0; k < sizeof g_ob_bitfield_structs / sizeof g_ob_bitfield_structs[0]; k++) {
        size_t n = strlen(g_ob_bitfield_structs[k].encoding);
        if ((size_t)(end - p) == n && memcmp(p, g_ob_bitfield_structs[k].encoding, n) == 0) {
            *after = end;
            return g_ob_bitfield_structs[k].notation;
        }
    }
    return NULL;
}

static const char *ob_conv(const char *p, ObOut *o, int where, int *rc, int *special)
{
    p = ob_quals(p);
    switch (*p) {
    case 'c': ob_put(o, 'b'); return p + 1;
    case 'C': ob_put(o, 'B'); return p + 1;
    case 's': ob_put(o, 'h'); return p + 1;
    case 'S': ob_put(o, 'H'); return p + 1;
    case 'i': ob_put(o, 'i'); return p + 1;
    case 'I': ob_put(o, 'u'); return p + 1;
    case 'l': ob_put(o, 'i'); return p + 1;
    case 'L': ob_put(o, 'u'); return p + 1;
    case 'q': ob_put(o, 'l'); return p + 1;
    case 'Q': ob_put(o, 'L'); return p + 1;
    case 'f': ob_put(o, 'f'); return p + 1;
    case 'd': ob_put(o, 'd'); return p + 1;
    case 'B': ob_put(o, 'b'); return p + 1;
    case 'v':
        if (where != OB_RESULT) {
            *rc = OCERZ_OBJC_VOID_VALUE;
            return NULL;
        }
        ob_put(o, 'v');
        return p + 1;
    case '*':
    case '#':
    case ':':
    case '%':
        ob_put(o, 'p');
        return p + 1;
    case '@':
    case '^': {
        const char *q = ob_skip(p);
        if (!q) {
            *rc = OCERZ_OBJC_MALFORMED;
            return NULL;
        }
        if (*p == '@' && p[1] == '?' && where != OB_MEMBER) {
            if (special)
                *special = OB_BLOCK;
            ob_put(o, 'k');
            ob_put(o, '{');
            ob_put(o, '}');
            return q;
        }
        if (special && p[1] == '?')
            *special = *p == '@' ? OB_BLOCK : OB_FNPTR;
        else if (special && *p == '@')
            *special = OB_OBJECT;
        ob_put(o, 'p');
        return q;
    }
    case '[': {
        if (where != OB_MEMBER) {
            const char *q = ob_group_end(p, '[', ']');
            if (!q) {
                *rc = OCERZ_OBJC_MALFORMED;
                return NULL;
            }
            ob_put(o, 'p');
            return q;
        }
        p++;
        unsigned long count = 0;
        while (isdigit((unsigned char)*p)) {
            count = count * 10 + (unsigned long)(*p - '0');
            if (count > OCERZ_ABI_STRUCT_MEMBERS) {
                *rc = OCERZ_OBJC_ENGINE;
                return NULL;
            }
            p++;
        }
        if (count == 0) {
            *rc = OCERZ_OBJC_ENGINE;
            return NULL;
        }
        const char *after = NULL;
        for (unsigned long k = 0; k < count; k++) {
            after = ob_conv(p, o, OB_MEMBER, rc, NULL);
            if (!after)
                return NULL;
        }
        if (*after != ']') {
            *rc = OCERZ_OBJC_MALFORMED;
            return NULL;
        }
        return after + 1;
    }
    case '{': {
        const char *known = ob_known_bitfield_struct(p, &p);
        if (known) {
            for (; *known; known++)
                ob_put(o, *known);
            return p;
        }
        p++;
        while (*p && *p != '=' && *p != '}')
            p++;
        if (*p == '}') {
            *rc = OCERZ_OBJC_OPAQUE;
            return NULL;
        }
        if (*p != '=') {
            *rc = OCERZ_OBJC_MALFORMED;
            return NULL;
        }
        p++;
        ob_put(o, '{');
        int members = 0;
        for (;;) {
            if (*p == '"') {
                const char *q = strchr(p + 1, '"');
                if (!q) {
                    *rc = OCERZ_OBJC_MALFORMED;
                    return NULL;
                }
                p = q + 1;
            }
            if (*p == '}')
                break;
            if (*p == '\0') {
                *rc = OCERZ_OBJC_MALFORMED;
                return NULL;
            }
            p = ob_conv(p, o, OB_MEMBER, rc, NULL);
            if (!p)
                return NULL;
            members++;
        }
        if (members == 0) {
            *rc = OCERZ_OBJC_OPAQUE;
            return NULL;
        }
        ob_put(o, '}');
        return p + 1;
    }
    case '(': {
        unsigned long size = 0, align = 0;
        const char *q = ob_int_layout(p, &size, &align);
        if (!q) {
            *rc = OCERZ_OBJC_UNION;
            return NULL;
        }
        if (size / align > OCERZ_ABI_STRUCT_MEMBERS) {
            *rc = OCERZ_OBJC_ENGINE;
            return NULL;
        }
        char unit = align == 1 ? 'b' : align == 2 ? 'h' : align == 4 ? 'i' : 'l';
        if (where != OB_MEMBER)
            ob_put(o, '{');
        for (unsigned long k = 0; k < size / align; k++)
            ob_put(o, unit);
        if (where != OB_MEMBER)
            ob_put(o, '}');
        return q;
    }
    case 'b':
        *rc = OCERZ_OBJC_BITFIELD;
        return NULL;
    case 'D':
        *rc = OCERZ_OBJC_LONG_DOUBLE;
        return NULL;
    case 'j':
        *rc = OCERZ_OBJC_COMPLEX;
        return NULL;
    case 't':
    case 'T':
        *rc = OCERZ_OBJC_INT128;
        return NULL;
    case '?':
        *rc = OCERZ_OBJC_UNKNOWN;
        return NULL;
    default:
        *rc = OCERZ_OBJC_MALFORMED;
        return NULL;
    }
}

static int ob_notation(const char *encoding, char *out, size_t outlen, int *nargs, uint32_t *blocks,
                       uint32_t *fnptrs, uint32_t *objects)
{
    char local[OCERZ_OBJC_NOTATION_MAX];
    ObOut o = { out ? out : local, out ? outlen : sizeof local, 0, 0 };
    int rc = OCERZ_OBJC_OK, n = 0;
    uint32_t bmask = 0, fmask = 0, omask = 0;

    if (o.cap == 0)
        return OCERZ_OBJC_TOO_LONG;
    o.buf[0] = '\0';
    if (!encoding || !*encoding)
        return OCERZ_OBJC_MALFORMED;

    const char *p = ob_conv(encoding, &o, OB_RESULT, &rc, NULL);
    if (!p)
        return rc;
    p = ob_offset(p);
    ob_put(&o, '(');
    while (*p) {
        int special = 0;
        if (n >= OCERZ_ABI_MAX_ARGS)
            return OCERZ_OBJC_TOO_MANY_ARGS;
        p = ob_conv(p, &o, OB_ARG, &rc, &special);
        if (!p)
            return rc;
        if (special == OB_BLOCK)
            bmask |= 1u << n;
        else if (special == OB_FNPTR)
            fmask |= 1u << n;
        else if (special == OB_OBJECT)
            omask |= 1u << n;
        p = ob_offset(p);
        n++;
        if (o.overflow)
            return OCERZ_OBJC_TOO_LONG;
    }
    ob_put(&o, ')');
    if (o.overflow)
        return OCERZ_OBJC_TOO_LONG;

    OcerzAbiSig sig;
    if (ocerz_abi_parse(o.buf, &sig) != OCERZ_OK)
        return OCERZ_OBJC_ENGINE;
    if (nargs)
        *nargs = n;
    if (blocks)
        *blocks = bmask;
    if (fnptrs)
        *fnptrs = fmask;
    if (objects)
        *objects = omask;
    return OCERZ_OBJC_OK;
}


/* Public entry: an ObjC method type encoding (as method_getTypeEncoding returns it) to the
   ABI notation src/abi.c parses.  Returns 0 on success like ocerz_abi_parse. */
int ocerz_android_objc_notation(const char *encoding, char *out, size_t outlen, int *nargs)
{
    return ob_notation(encoding, out, outlen, nargs, NULL, NULL, NULL);
}
