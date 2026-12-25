/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 CVE-2026-97935 research contributors */
#ifndef CVE202697935_PROFILE_H
#define CVE202697935_PROFILE_H

#include <stddef.h>
#include <stdint.h>

struct profile_entry {
    char *key;
    char *value;
};

struct profile {
    struct profile_entry *entries;
    size_t count;
};

int profile_load(struct profile *profile, const char *path);
void profile_free(struct profile *profile);

const char *profile_get(const struct profile *profile, const char *key);
int profile_get_u64(const struct profile *profile, const char *key,
                    uint64_t *value);

int profile_parse_hex_bytes(const char *text, unsigned char *out,
                            size_t cap, size_t *out_len);

#endif
