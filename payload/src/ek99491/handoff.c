/* 99491 收尾边界：链内不再链接任何 KernelSU 装载器（ksu_boot.c / ko_patch.c）。
 * 仅保留两条只读辅助：默认符号表路径拼接、--cache 明确报未实现。 */
#include <stdio.h>
#include <stddef.h>
#include <sys/utsname.h>
#include "ksu_boot.h"

void ksu_default_syms(const struct cve99491_profile *prof, char *buf, size_t size)
{
    struct utsname u;

    if (uname(&u) == 0 && u.release[0])
        snprintf(buf, size, "%s/ko-syms-%s.txt", prof->ksu_workdir, u.release);
    else
        snprintf(buf, size, "%s/ko-syms-unknown.txt", prof->ksu_workdir);
}

int ksu_cache_prepare(const struct cve99491_profile *prof)
{
    (void)prof;
    fprintf(stderr, "[-] ksu: --cache is disabled; the chain no longer stages a loader\n");
    return -1;
}

int ko_syms_check(const char *path, const char *release, int *count_out, char *err, size_t errlen)
{
    (void)path; (void)release; (void)count_out;
    if (err && errlen) snprintf(err, errlen, "ko symbol check moved to ek-loader");
    return -1;
}

int ksu_pm_probe(const struct cve99491_profile *prof, const char *pkg)
{
    (void)prof; (void)pkg;
    return -1;
}
