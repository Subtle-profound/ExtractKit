/*
 * CVE-2026-98260 per-build kernel configuration.
 *
 * One file per kernel under timer/kbuilds/, indexed below. Add a kernel with
 * `timer-extract <boot.img> --add`, which writes the profile and registers it.
 * `timer build` prints the profile the running kernel matched.
 */
#ifndef KBUILDS_H
#define KBUILDS_H

#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>

struct kbuild
{
    const char *release; /* exact `uname -r` string */
    unsigned long long static_timer_site; /* do_timer_create+0x94 */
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

/* --- build includes (timer-extract registers here) --- */
#include "kbuilds/6.12.69-android16-6-g5fd39602326e-ab16372235-4k.h"
#include "kbuilds/6.6.118-android15-8-g554929766a0d-abogki544555896-4k.h"
#include "kbuilds/6.1.128-android14-11-g52c266270871.h"
#include "kbuilds/6.1.128-android14-11-gdb3dc12cc397.h"
#include "kbuilds/6.1.157-android14-11-g08de1e2b38ba.h"
#include "kbuilds/6.1.157-android14-11-g17aaa32c57d4.h"
#include "kbuilds/6.1.157-android14-11-g2646292297b1.h"
#include "kbuilds/6.1.157-android14-11-g3306a328b7be.h"
#include "kbuilds/6.1.157-android14-11-g8ad5c88ab453.h"
#include "kbuilds/6.1.157-android14-11-gaaa383620ebf.h"
#include "kbuilds/6.1.157-android14-11-gce4c681b9fb2.h"
#include "kbuilds/6.1.157-android14-11-gce4e205aeafb.h"
#include "kbuilds/6.1.157-android14-11-geea2a15bc40e.h"
#include "kbuilds/6.1.157-android14-11-maybe-dirty.h"
#include "kbuilds/6.6.118-android15-8-g0908354dac1b-ab16143355-4k.h"
#include "kbuilds/6.6.118-android15-8-g893e848657cc-4k.h"
#include "kbuilds/6.6.118-android15-8-ga812a1946391-abogki576098434-4k.h"
#include "kbuilds/6.6.118-android15-8-gf17133276a57-abogki518694926-4k.h"
#include "kbuilds/6.6.139-android15-8-g160d27909d27-abogki586174352-4k.h"
#include "kbuilds/6.6.30-android15-8-g1717db422626-abogki388572729-4k.h"
#include "kbuilds/6.6.30-android15-8-ge59d9bc7b81b-4k.h"
#include "kbuilds/6.6.89-android15-8-g082e5a98dac1-abogki463734347-4k.h"
/* --- end build includes --- */

static const struct kbuild *const kbuild_table[] = {
    /* --- build entries (timer-extract registers here) --- */
    &kbuild_6_12_69_android16_6_g5fd39602326e_ab16372235_4k,
    &kbuild_6_6_118_android15_8_g554929766a0d_abogki544555896_4k,
    &kbuild_6_1_128_android14_11_g52c266270871,
    &kbuild_6_1_128_android14_11_gdb3dc12cc397,
    &kbuild_6_1_157_android14_11_g08de1e2b38ba,
    &kbuild_6_1_157_android14_11_g17aaa32c57d4,
    &kbuild_6_1_157_android14_11_g2646292297b1,
    &kbuild_6_1_157_android14_11_g3306a328b7be,
    &kbuild_6_1_157_android14_11_g8ad5c88ab453,
    &kbuild_6_1_157_android14_11_gaaa383620ebf,
    &kbuild_6_1_157_android14_11_gce4c681b9fb2,
    &kbuild_6_1_157_android14_11_gce4e205aeafb,
    &kbuild_6_1_157_android14_11_geea2a15bc40e,
    &kbuild_6_1_157_android14_11_maybe_dirty,
    &kbuild_6_6_118_android15_8_g0908354dac1b_ab16143355_4k,
    &kbuild_6_6_118_android15_8_g893e848657cc_4k,
    &kbuild_6_6_118_android15_8_ga812a1946391_abogki576098434_4k,
    &kbuild_6_6_118_android15_8_gf17133276a57_abogki518694926_4k,
    &kbuild_6_6_139_android15_8_g160d27909d27_abogki586174352_4k,
    &kbuild_6_6_30_android15_8_g1717db422626_abogki388572729_4k,
    &kbuild_6_6_30_android15_8_ge59d9bc7b81b_4k,
    &kbuild_6_6_89_android15_8_g082e5a98dac1_abogki463734347_4k,
/* --- end build entries --- */
};

#define KBUILD_COUNT (sizeof(kbuild_table) / sizeof(kbuild_table[0]))

/* Exact `uname -r` match only; NULL when the running kernel is unsupported. */
static const struct kbuild *kbuild_lookup(const char *release)
{
    size_t i;

    if (!release)
        return NULL;
    for (i = 0; i < KBUILD_COUNT; i++)
        if (!strcmp(release, kbuild_table[i]->release))
            return kbuild_table[i];
    return NULL;
}

/* Running kernel's profile; `release` (optional) receives `uname -r`. */
static const struct kbuild *kbuild_current(char *release, size_t len)
{
    struct utsname u;

    if (uname(&u))
        return NULL;
    if (release && len)
        snprintf(release, len, "%s", u.release);
    return kbuild_lookup(u.release);
}

static void kbuild_print_supported(FILE *out)
{
    size_t i;

    for (i = 0; i < KBUILD_COUNT; i++)
        fprintf(out, "    %s\n", kbuild_table[i]->release);
}

static void kbuild_dump(const struct kbuild *b, FILE *out)
{
    fprintf(out, "release            %s\n", b->release);
    fprintf(out, "STATIC_TIMER_SITE  %#llx\n", b->static_timer_site);
    fprintf(out, "TIMER_SITE_LOW21   %#llx\n", b->timer_site_low21);
    fprintf(out, "COPY_PROCESS_LOW21 %#llx\n", b->copy_process_low21);
    fprintf(out, "SELINUX_STATE      %#llx\n", b->selinux_state);
    fprintf(out, "PANIC_ON_WARN      %#llx\n", b->panic_on_warn);
    fprintf(out, "ROOT_USER          %#llx\n", b->root_user);
    fprintf(out, "INIT_USER_NS       %#llx\n", b->init_user_ns);
    fprintf(out, "INIT_UCOUNTS       %#llx\n", b->init_ucounts);
    fprintf(out, "INIT_GROUPS        %#llx\n", b->init_groups);
    fprintf(out, "OFF_TASK_CRED      %#llx\n", b->off_task_cred);
    fprintf(out, "CRED_REQ/ALLOC     %#llx/%#llx\n", b->cred_req, b->cred_alloc);
    fprintf(out, "TIMER_ALLOC        %#llx\n", b->timer_alloc);
    fprintf(out, "TASK_ALLOC_BYTES   %#llx\n", b->task_alloc_bytes);
    fprintf(out, "TASK_ALLOC_MAX     %#llx\n", b->task_alloc_max);
    fprintf(out, "CRED_UID_OFF       %#x\n", b->cred_uid_off);
    fprintf(out, "SELINUX_CRED_OFF   %#x\n", b->selinux_cred_off);
}

#endif /* KBUILDS_H */
