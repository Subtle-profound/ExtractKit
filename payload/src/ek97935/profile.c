// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 CVE-2026-97935 research contributors
//
// Minimal runtime profile loader: flat "key=value" text file.
// Lines starting with '#' are comments; values are trimmed at both ends.

#define _GNU_SOURCE
#include "profile.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *trim_inplace(char *s)
{
    char *end;

    while (*s && isspace((unsigned char)*s))
        s++;
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
        *--end = 0;
    return s;
}

int profile_load(struct profile *profile, const char *path)
{
    FILE *f;
    char line[8192];
    unsigned int lineno = 0;

    if (!profile || !path)
        return -1;
    memset(profile, 0, sizeof(*profile));
    f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "profile: cannot open %s: %s\n", path,
                strerror(errno));
        return -1;
    }

    while (fgets(line, sizeof(line), f)) {
        char *p, *eq, *key, *value;
        size_t len = strlen(line);

        lineno++;
        if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
            fprintf(stderr, "profile: %s:%u: line too long\n", path, lineno);
            fclose(f);
            profile_free(profile);
            return -1;
        }
        p = trim_inplace(line);
        if (!*p || *p == '#')
            continue;
        eq = strchr(p, '=');
        if (!eq) {
            fprintf(stderr, "profile: %s:%u: missing '='\n", path, lineno);
            fclose(f);
            profile_free(profile);
            return -1;
        }
        *eq = 0;
        key = trim_inplace(p);
        value = trim_inplace(eq + 1);
        if (!*key || !*value) {
            fprintf(stderr, "profile: %s:%u: empty key or value\n", path,
                    lineno);
            fclose(f);
            profile_free(profile);
            return -1;
        }
        if (profile_get(profile, key)) {
            fprintf(stderr, "profile: %s:%u: duplicate key %s\n", path,
                    lineno, key);
            fclose(f);
            profile_free(profile);
            return -1;
        }
        {
            struct profile_entry *ne = realloc(
                profile->entries,
                (profile->count + 1) * sizeof(*profile->entries));

            if (!ne) {
                fprintf(stderr, "profile: out of memory\n");
                fclose(f);
                profile_free(profile);
                return -1;
            }
            profile->entries = ne;
            profile->entries[profile->count].key = strdup(key);
            profile->entries[profile->count].value = strdup(value);
            if (!profile->entries[profile->count].key ||
                !profile->entries[profile->count].value) {
                fprintf(stderr, "profile: out of memory\n");
                fclose(f);
                profile_free(profile);
                return -1;
            }
            profile->count++;
        }
    }
    if (ferror(f)) {
        fprintf(stderr, "profile: read error on %s\n", path);
        fclose(f);
        profile_free(profile);
        return -1;
    }
    fclose(f);
    return 0;
}

void profile_free(struct profile *profile)
{
    if (!profile)
        return;
    for (size_t i = 0; i < profile->count; i++) {
        free(profile->entries[i].key);
        free(profile->entries[i].value);
    }
    free(profile->entries);
    memset(profile, 0, sizeof(*profile));
}

const char *profile_get(const struct profile *profile, const char *key)
{
    if (!profile || !key)
        return NULL;
    for (size_t i = 0; i < profile->count; i++) {
        if (!strcmp(profile->entries[i].key, key))
            return profile->entries[i].value;
    }
    return NULL;
}

int profile_get_u64(const struct profile *profile, const char *key,
                    uint64_t *value)
{
    const char *text = profile_get(profile, key);
    char *end = NULL;
    unsigned long long v;

    if (!text || !value)
        return -1;
    errno = 0;
    v = strtoull(text, &end, 0);
    if (errno || end == text)
        return -1;
    while (end && isspace((unsigned char)*end))
        end++;
    if (end && *end)
        return -1;
    *value = (uint64_t)v;
    return 0;
}

int profile_parse_hex_bytes(const char *text, unsigned char *out,
                            size_t cap, size_t *out_len)
{
    const char *p = text;
    size_t n = 0;

    if (!text || !out || !out_len)
        return -1;
    while (*p) {
        unsigned int v = 0;
        int digits = 0;

        while (*p && isspace((unsigned char)*p))
            p++;
        if (!*p)
            break;
        while (*p && !isspace((unsigned char)*p)) {
            unsigned int d;

            if (*p >= '0' && *p <= '9')
                d = (unsigned int)(*p - '0');
            else if (*p >= 'a' && *p <= 'f')
                d = (unsigned int)(*p - 'a' + 10);
            else if (*p >= 'A' && *p <= 'F')
                d = (unsigned int)(*p - 'A' + 10);
            else
                return -1;
            if (digits >= 2)
                return -1;
            v = (v << 4) | d;
            digits++;
            p++;
        }
        if (!digits || n >= cap)
            return -1;
        out[n++] = (unsigned char)v;
    }
    *out_len = n;
    return n ? 0 : -1;
}
