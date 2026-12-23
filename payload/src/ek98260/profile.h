/* SPDX-License-Identifier: MIT
 * EK-98260 runtime profile: the calibration values are read from a text file,
 * never compiled into the payload.  Addresses are link-time kernel virtual
 * addresses; the payload adds the runtime KASLR slide itself.
 */
#ifndef EK98260_PROFILE_H
#define EK98260_PROFILE_H
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/utsname.h>

struct kbuild {
    const char *release;
    unsigned long long static_timer_site;
    unsigned long long timer_site_low21;
    unsigned long long copy_process_low21;
    unsigned long long selinux_state;
    unsigned long long panic_on_warn;
    unsigned long long root_user;
    unsigned long long init_user_ns;
    unsigned long long init_ucounts;
    unsigned long long init_groups;
    unsigned long long off_task_cred;
    unsigned long long cred_req;
    unsigned long long cred_alloc;
    unsigned long long timer_alloc;
    unsigned long long task_alloc_bytes;
    unsigned long long task_alloc_max;
    unsigned int cred_uid_off;
    unsigned int selinux_cred_off;
};

#define EK98260_PROFILE_NUM 17
static const char *const ek98260_profile_keys[EK98260_PROFILE_NUM] = {
    "static_timer_site", "timer_site_low21", "copy_process_low21",
    "selinux_state", "panic_on_warn", "root_user", "init_user_ns",
    "init_ucounts", "init_groups", "off_task_cred", "cred_req",
    "cred_alloc", "timer_alloc", "task_alloc_bytes", "task_alloc_max",
    "cred_uid_off", "selinux_cred_off",
};

static char *ek98260_trim(char *s)
{
    char *end;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n'))
        *--end = '\0';
    return s;
}

static int ek98260_u64(const char *s, unsigned long long *out)
{
    unsigned long long v = 0;
    unsigned base = 10, d;
    if (!*s) return -1;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16; s += 2;
        if (!*s) return -1;
    }
    for (; *s; s++) {
        if (*s >= '0' && *s <= '9') d = (unsigned)(*s - '0');
        else if (base == 16 && *s >= 'a' && *s <= 'f') d = (unsigned)(*s - 'a' + 10);
        else if (base == 16 && *s >= 'A' && *s <= 'F') d = (unsigned)(*s - 'A' + 10);
        else return -1;
        if (v > (ULLONG_MAX - d) / base) return -1;
        v = v * base + d;
    }
    *out = v;
    return 0;
}

static int ek98260_bad(char *why, size_t n, const char *msg)
{
    snprintf(why, n, "%s", msg);
    return -1;
}

/* Strict and complete: every one of the 18 keys is required exactly once;
 * unknown keys, duplicate keys, overlong lines and malformed numbers are
 * rejected rather than defaulted.  Geometry is validated before any use. */
static int ek98260_read_profile(const char *path, struct kbuild *b, char *release,
                               size_t release_len, char *why, size_t why_len)
{
    FILE *f;
    unsigned long long v[EK98260_PROFILE_NUM];
    unsigned seen = 0;
    int seen_release = 0;
    char line[512];
    if (!why || why_len == 0) return -1;
    why[0] = '\0';
    if (!path || !*path) return ek98260_bad(why, why_len, "profile path is empty");
    f = fopen(path, "re");
    if (!f) return ek98260_bad(why, why_len, "profile cannot be opened");
    memset(b, 0, sizeof(*b));
    memset(v, 0, sizeof(v));
    while (fgets(line, sizeof(line), f)) {
        char *p, *eq, *val;
        size_t plen = strlen(line);
        int i, matched = -1;
        if (plen == sizeof(line) - 1 && line[plen - 1] != '\n') {
            fclose(f); return ek98260_bad(why, why_len, "profile line too long");
        }
        p = ek98260_trim(line);
        if (!*p || *p == '#') continue;
        eq = strchr(p, '=');
        if (!eq) { fclose(f); return ek98260_bad(why, why_len, "profile line has no key=value"); }
        *eq = '\0';
        val = ek98260_trim(eq + 1);
        p = ek98260_trim(p);
        if (!strcmp(p, "release")) {
            size_t i, len = strlen(val);
            if (seen_release) { fclose(f); return ek98260_bad(why, why_len, "duplicate release"); }
            if (len == 0 || len >= release_len) { fclose(f); return ek98260_bad(why, why_len, "invalid release length"); }
            for (i = 0; i < len; i++)
                if ((unsigned char)val[i] < 0x21 || (unsigned char)val[i] > 0x7e) {
                    fclose(f); return ek98260_bad(why, why_len, "invalid character in release");
                }
            memcpy(release, val, len + 1);
            seen_release = 1;
            continue;
        }
        for (i = 0; i < EK98260_PROFILE_NUM; i++)
            if (!strcmp(p, ek98260_profile_keys[i])) { matched = i; break; }
        if (matched < 0) { fclose(f); return ek98260_bad(why, why_len, "unknown profile key"); }
        if (seen & (1u << matched)) { fclose(f); return ek98260_bad(why, why_len, "duplicate profile key"); }
        if (ek98260_u64(val, &v[matched])) { fclose(f); return ek98260_bad(why, why_len, "malformed numeric value"); }
        seen |= 1u << matched;
    }
    if (ferror(f)) { fclose(f); return ek98260_bad(why, why_len, "profile read error"); }
    fclose(f);
    if (!seen_release || seen != ((1u << EK98260_PROFILE_NUM) - 1u))
        return ek98260_bad(why, why_len, "profile is missing required keys");
    if (v[15] > UINT_MAX || v[16] > UINT_MAX)
        return ek98260_bad(why, why_len, "layout offset exceeds 32 bits");

    /* Canonical link-time kernel addresses have high 16 bits set. */
    for (int i = 0; i < EK98260_PROFILE_NUM; i++)
        if (i == 0 || (i >= 3 && i <= 8))
            if ((v[i] >> 48) != 0xffffu) return ek98260_bad(why, why_len, "kernel address is not canonical");
    if (v[1] == 0 || v[1] != (v[0] & 0x1fffffull))
        return ek98260_bad(why, why_len, "timer_site_low21 does not match static_timer_site");
    if (v[2] == 0 || v[2] >= 0x200000ull)
        return ek98260_bad(why, why_len, "copy_process_low21 is outside the timer window");
    if (v[13] < 0x800ull || v[13] > 0x200000ull)
        return ek98260_bad(why, why_len, "task_alloc_bytes is outside the supported range");
    if (v[14] < v[13] || v[14] > 0x200000ull)
        return ek98260_bad(why, why_len, "task_alloc_max is smaller than task_alloc_bytes or too large");
    if (v[9] == 0 || (v[9] & 7ull) || v[9] > v[13] - 8ull)
        return ek98260_bad(why, why_len, "off_task_cred is not a valid task_struct member offset");
    if (v[10] < 0x80ull || v[10] > v[11] || v[11] > 0x10000ull || (v[11] & 7ull))
        return ek98260_bad(why, why_len, "cred_req/cred_alloc geometry is invalid");
    if (v[12] < 0x40ull || v[12] > 0x10000ull || (v[12] & 7ull))
        return ek98260_bad(why, why_len, "timer_alloc is not a valid allocation size");
    if ((v[15] != 4 && v[15] != 8) || v[15] + 4ull > v[10])
        return ek98260_bad(why, why_len, "cred_uid_off is unsupported");
    if ((v[16] != 0 && v[16] != 8) || v[16] + 8ull > v[10])
        return ek98260_bad(why, why_len, "selinux_cred_off is unsupported");

    b->release = release;
    b->static_timer_site = v[0]; b->timer_site_low21 = v[1]; b->copy_process_low21 = v[2];
    b->selinux_state = v[3]; b->panic_on_warn = v[4]; b->root_user = v[5];
    b->init_user_ns = v[6]; b->init_ucounts = v[7]; b->init_groups = v[8];
    b->off_task_cred = v[9]; b->cred_req = v[10]; b->cred_alloc = v[11];
    b->timer_alloc = v[12]; b->task_alloc_bytes = v[13]; b->task_alloc_max = v[14];
    b->cred_uid_off = (unsigned int)v[15]; b->selinux_cred_off = (unsigned int)v[16];
    return 0;
}

/* Load EXTRACTKIT_98260_PROFILE, then require uname().release to equal its
 * release string byte-for-byte.  There is no built-in fallback table. */
static const struct kbuild *kbuild_current(char *release, size_t release_len)
{
    static struct kbuild loaded;
    static char profile_release[128];
    char why[192];
    struct utsname u;
    const char *path = getenv("EXTRACTKIT_98260_PROFILE");
    if (!path || !*path) {
        fprintf(stderr, "[-] EXTRACTKIT_98260_PROFILE is not set\n");
        return NULL;
    }
    if (uname(&u) != 0 || !u.release[0] || strlen(u.release) >= release_len) {
        fprintf(stderr, "[-] cannot read running kernel release\n");
        return NULL;
    }
    snprintf(release, release_len, "%s", u.release);
    if (ek98260_read_profile(path, &loaded, profile_release, sizeof(profile_release), why, sizeof(why)) != 0) {
        fprintf(stderr, "[-] profile rejected (%s): %s\n", why, path);
        return NULL;
    }
    if (strcmp(profile_release, u.release) != 0) {
        fprintf(stderr, "[-] profile release mismatch: profile=%s running=%s\n", profile_release, u.release);
        return NULL;
    }
    return &loaded;
}

static void kbuild_dump(const struct kbuild *k, FILE *out)
{
    fprintf(out, "  profile release: %s\n", k->release);
    for (int i = 0; i < EK98260_PROFILE_NUM; i++) {
        unsigned long long val;
        switch (i) {
        case 0: val = k->static_timer_site; break; case 1: val = k->timer_site_low21; break;
        case 2: val = k->copy_process_low21; break; case 3: val = k->selinux_state; break;
        case 4: val = k->panic_on_warn; break; case 5: val = k->root_user; break;
        case 6: val = k->init_user_ns; break; case 7: val = k->init_ucounts; break;
        case 8: val = k->init_groups; break; case 9: val = k->off_task_cred; break;
        case 10: val = k->cred_req; break; case 11: val = k->cred_alloc; break;
        case 12: val = k->timer_alloc; break; case 13: val = k->task_alloc_bytes; break;
        case 14: val = k->task_alloc_max; break; case 15: val = k->cred_uid_off; break;
        default: val = k->selinux_cred_off; break;
        }
        fprintf(out, "  %s=0x%llx\n", ek98260_profile_keys[i], val);
    }
}
#endif