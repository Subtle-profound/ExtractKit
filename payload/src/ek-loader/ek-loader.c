/* ek-loader — ExtractKit 模块装载器（patch / load）
 *
 * 目的：替换 EK-53361 里的 bindko / patchko / loadko 三个黑盒子命令，并把
 *       「kopatch → finit_module」这条路线做成四条链共用的用户态预处理。
 *
 * 机制（与 M6+Forge 的 kopatch 同源，独立实现）：
 *   1) 符号固化：把 symtab 里 SHN_UNDEF 的符号改成 SHN_ABS，st_value =
 *      链接期地址(syms.txt) + KASLR slide；syms.txt 里没有的，退到
 *      /proc/kallsyms 的实时地址。内核 simplify_symbols() 只对 UND 查导出表，
 *      改成 ABS 后直接用 st_value —— 这就是「一颗 ko 通吃同 KMI 不同补丁级」。
 *   2) vermagic：只换 release 前缀，flags 尾巴沿用原串（比写死 GKI flags 安全）。
 *   3) setenforce：把对 setenforce 的 CALL26 站点写成 NOP 并清掉该 reloc，
 *      避免模块 init 自己把 enforcing 关掉（我们另有 sig_enforce 处理）。
 *
 * 不做的事：不改 __versions；CRC 不符由内核拒绝，原样报错。
 *
 * 构建：NDK clang --target=aarch64-linux-android33 -O2 -s -static
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <elf.h>

#define EK_USAGE   2
#define EK_FORMAT  3
#define EK_MISSING 4
#define EK_IO      5
#define EK_LOAD    6

#ifndef __NR_finit_module
#define __NR_finit_module 273
#endif

#define NOP_A64 0xd503201fU

struct blob { unsigned char *p; size_t n; };

struct syment { char *name; uint64_t addr; };

struct table { struct syment *v; int n, cap; };

static int read_file(const char *path, struct blob *b)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz <= 0) { fclose(f); return -1; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    b->p = (unsigned char *)malloc((size_t)sz);
    if (!b->p) { fclose(f); return -1; }
    b->n = fread(b->p, 1, (size_t)sz, f);
    fclose(f);
    return b->n == (size_t)sz ? 0 : -1;
}

static int write_file(const char *path, const struct blob *b)
{
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = fwrite(b->p, 1, b->n, f);
    int ok = (w == b->n);
    if (fclose(f) != 0) ok = 0;
    return ok ? 0 : -1;
}

static int in_range(const struct blob *b, const void *p, size_t len)
{
    const unsigned char *q = (const unsigned char *)p;
    return q >= b->p && q + len <= b->p + b->n;
}

static Elf64_Ehdr *ehdr(struct blob *b)
{
    if (b->n < sizeof(Elf64_Ehdr)) return NULL;
    Elf64_Ehdr *e = (Elf64_Ehdr *)b->p;
    if (memcmp(e->e_ident, ELFMAG, SELFMAG) != 0) return NULL;
    if (e->e_ident[EI_CLASS] != ELFCLASS64 || e->e_ident[EI_DATA] != ELFDATA2LSB) return NULL;
    if (e->e_machine != EM_AARCH64) return NULL;
    return e;
}

static Elf64_Shdr *shdr(struct blob *b, int i)
{
    Elf64_Ehdr *e = ehdr(b);
    if (!e || e->e_shoff == 0 || i < 0 || i >= (int)e->e_shnum) return NULL;
    if (e->e_shentsize != sizeof(Elf64_Shdr)) return NULL;
    Elf64_Shdr *s = (Elf64_Shdr *)(b->p + e->e_shoff + (size_t)i * sizeof(Elf64_Shdr));
    if (!in_range(b, s, sizeof(*s))) return NULL;
    return s;
}

static const char *shstr(struct blob *b, int i)
{
    Elf64_Shdr *s = shdr(b, i);
    Elf64_Shdr *str = shdr(b, (int)ehdr(b)->e_shstrndx);
    if (!s || !str || str->sh_offset + str->sh_size > b->n) return "";
    if (s->sh_name >= str->sh_size) return "";
    return (const char *)(b->p + str->sh_offset + s->sh_name);
}

static int find_section(struct blob *b, const char *name)
{
    Elf64_Ehdr *e = ehdr(b);
    if (!e) return -1;
    for (int i = 0; i < (int)e->e_shnum; i++)
        if (strcmp(shstr(b, i), name) == 0) return i;
    return -1;
}

static void table_add(struct table *t, const char *name, uint64_t addr)
{
    if (t->n == t->cap) {
        int nc = t->cap ? t->cap * 2 : 512;
        struct syment *nv = (struct syment *)realloc(t->v, (size_t)nc * sizeof(*nv));
        if (!nv) return;
        t->v = nv; t->cap = nc;
    }
    t->v[t->n].name = strdup(name);
    t->v[t->n].addr = addr;
    if (t->v[t->n].name) t->n++;
}

static uint64_t table_get(const struct table *t, const char *name)
{
    for (int i = 0; i < t->n; i++)
        if (strcmp(t->v[i].name, name) == 0) return t->v[i].addr;
    return 0;
}

static int load_syms(const char *path, struct table *t)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\n' || *p == '\r' || *p == 0) continue;
        char *sp = p;
        while (*sp && *sp != ' ' && *sp != '\t') sp++;
        if (!*sp) continue;
        *sp++ = 0;
        while (*sp == ' ' || *sp == '\t') sp++;
        char *hex = sp;
        char *end = NULL;
        uint64_t v = strtoull(hex, &end, 16);
        if (end == hex) continue;
        table_add(t, p, v);
    }
    fclose(f);
    return 0;
}

static void print_name_list(const char *key, char **names, int n)
{
    for (int i = 0; i < n; i++) printf("%s=%s\n", key, names[i]);
}

/* /proc/kallsyms 一次性扫描，填充 want[] 里仍然为 0 的项。
 * 返回 1 表示文件读到了但所有地址都是 0 —— kptr_restrict 掩码，不是符号不存在。 */
static int kallsyms_fill(struct table *want)
{
    FILE *f = fopen("/proc/kallsyms", "r");
    if (!f) return 0;
    int lines = 0, nonzero = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char addr[32], type[8], name[256];
        if (sscanf(line, "%31s %7s %255s", addr, type, name) != 3) continue;
        lines++;
        uint64_t a = strtoull(addr, NULL, 16);
        if (a) nonzero++;
        for (int i = 0; i < want->n; i++) {
            if (want->v[i].addr == 0 && strcmp(want->v[i].name, name) == 0) {
                want->v[i].addr = a;
                break;
            }
        }
    }
    fclose(f);
    return lines > 0 && nonzero == 0;
}

/* 9.719：把 .modinfo 整段复制到 ko 尾部并追加新 vermagic（GROW），
 * 与 ek99491/ko_patch.c 的 patch_vermagic 同源。原槽放不下新 release 时
 * 旧逻辑 too_long 放弃、ko 保留错误 vermagic → finit_module EPERM。
 * 返回 0；state 经 out_state 回传，magic 经 vmg_out 回传。 */
static int patch_vermagic_grow(struct blob *b, const char *release,
                               const char **out_state, char *vmg_out, size_t vmg_cap)
{
    *out_state = "absent";
    if (!release || !*release) return 0;

    int idx = find_section(b, ".modinfo");
    if (idx < 0) return 0;
    Elf64_Shdr *ms0 = shdr(b, idx);
    if (!ms0 || ms0->sh_type == SHT_NOBITS) { *out_state = "modinfo_bounds"; return 0; }
    uint64_t old_off = ms0->sh_offset;
    size_t old_size = (size_t)ms0->sh_size;
    if (!in_range(b, b->p + old_off, old_size) || old_size == 0) {
        *out_state = "modinfo_bounds"; return 0;
    }

    unsigned char *old = b->p + old_off;
    char suffix[256] = {0};
    for (size_t i = 0; i + 9 <= old_size; i++) {
        if (memcmp(old + i, "vermagic=", 9) == 0) {
            const char *v = (const char *)(old + i + 9);
            size_t max = old_size - (i + 9);
            size_t vl = strnlen(v, max);
            const char *sp = memchr(v, ' ', vl);
            if (sp) {
                size_t sl = (size_t)(v + vl - sp);
                if (sl >= sizeof(suffix)) sl = sizeof(suffix) - 1;
                memcpy(suffix, sp, sl);
                suffix[sl] = 0;
            }
            break;
        }
    }

    char magic[512];
    if (snprintf(magic, sizeof(magic), "%s%s", release, suffix) >= (int)sizeof(magic)) {
        *out_state = "vermagic_len"; return 0;
    }
    size_t magic_len = strlen(magic);

    size_t new_size = old_size + 10 + magic_len;   /* "vermagic=" + magic + NUL */
    unsigned char *blob = (unsigned char *)malloc(new_size);
    if (!blob) { *out_state = "oom"; return 0; }
    memcpy(blob, old, old_size);

    /* 旧键改名保留（zermagic=），避免内核读到两个 vermagic= 产生歧义 */
    for (size_t i = 0; i + 9 <= old_size; i++)
        if (memcmp(blob + i, "vermagic=", 9) == 0)
            memcpy(blob + i, "zermagic=", 9);

    memcpy(blob + old_size, "vermagic=", 9);
    memcpy(blob + old_size + 9, magic, magic_len);
    blob[old_size + 9 + magic_len] = 0;

    size_t new_off = b->n;
    unsigned char *grown = (unsigned char *)realloc(b->p, new_off + new_size);
    if (!grown) { free(blob); *out_state = "oom"; return 0; }
    b->p = grown;
    memcpy(b->p + new_off, blob, new_size);
    free(blob);
    b->n = new_off + new_size;

    /* realloc 后所有旧指针失效：按新 b 重算段表项 */
    Elf64_Shdr *ms = shdr(b, idx);
    if (!ms) { *out_state = "modinfo_bounds"; return 0; }
    ms->sh_offset = new_off;
    ms->sh_size = new_size;

    snprintf(vmg_out, vmg_cap, "%s", magic);
    *out_state = "rewritten";
    return 0;
}

static int patch_cmd(int argc, char **argv)
{
    if (argc < 4) return EK_USAGE;
    const char *in = argv[2], *out = argv[3];
    const char *syms_path = NULL, *release = NULL;
    const char *enforce_sym = "setenforce";
    int no_enforce = 0;
    uint64_t slide = 0;
    int have_slide = 0;

    for (int i = 4; i < argc; i++) {
        if (!strcmp(argv[i], "--syms") && i + 1 < argc) syms_path = argv[++i];
        else if (!strcmp(argv[i], "--slide") && i + 1 < argc) {
            const char *s = argv[++i];
            if (*s == '-') { fprintf(stderr, "ek-loader: negative slide\n"); return EK_FORMAT; }
            char *end = NULL;
            slide = strtoull(s, &end, 0);
            if (end == s) { fprintf(stderr, "ek-loader: bad slide\n"); return EK_FORMAT; }
            have_slide = 1;
        }
        else if (!strcmp(argv[i], "--release") && i + 1 < argc) release = argv[++i];
        else if (!strcmp(argv[i], "--no-enforce")) no_enforce = 1;
        else { fprintf(stderr, "ek-loader: unknown arg %s\n", argv[i]); return EK_USAGE; }
    }

    if (release && !*release) { fprintf(stderr, "ek-loader: empty release\n"); return EK_FORMAT; }
    if (have_slide && (slide & 0x1fffffULL)) {
        printf("SLIDE_ALIGN=bad slide=0x%llx\n", (unsigned long long)slide);
        return EK_FORMAT;
    }

    struct blob b;
    if (read_file(in, &b) != 0) { perror("ek-loader: read"); return EK_IO; }
    if (!ehdr(&b)) { fprintf(stderr, "ek-loader: not ELF64 LE aarch64\n"); return EK_FORMAT; }

    int isym = find_section(&b, ".symtab");
    if (isym < 0) { printf("PATCH_RC=1\nWHY=no_symtab\n"); return EK_FORMAT; }
    Elf64_Shdr *symsh = shdr(&b, isym);
    Elf64_Shdr *strsh = symsh ? shdr(&b, (int)symsh->sh_link) : NULL;
    if (!symsh || !strsh || symsh->sh_entsize != sizeof(Elf64_Sym) ||
        !in_range(&b, b.p + symsh->sh_offset, symsh->sh_size) ||
        !in_range(&b, b.p + strsh->sh_offset, strsh->sh_size)) {
        printf("PATCH_RC=1\nWHY=bad_symtab\n"); return EK_FORMAT;
    }

    struct table syms = {0};
    if (syms_path && load_syms(syms_path, &syms) != 0) {
        printf("PATCH_RC=1\nWHY=no_syms_file path=%s\n", syms_path);
        return EK_IO;
    }

    Elf64_Sym *sym = (Elf64_Sym *)(b.p + symsh->sh_offset);
    int nsym = (int)(symsh->sh_size / sizeof(Elf64_Sym));

    /* 把所有 UND 且 syms 里没有的名字收进 want，供 kallsyms 兜底 */
    struct table want = {0};
    for (int i = 1; i < nsym; i++) {
        if (sym[i].st_shndx != SHN_UNDEF) continue;
        if (sym[i].st_name >= strsh->sh_size) continue;
        const char *name = (const char *)(b.p + strsh->sh_offset + sym[i].st_name);
        if (!memchr(name, 0, strsh->sh_size - sym[i].st_name)) continue;
        if (table_get(&syms, name)) continue;
        int skip = 0;
        for (int k = 0; k < want.n; k++) if (!strcmp(want.v[k].name, name)) { skip = 1; break; }
        if (!skip) table_add(&want, name, 0);
    }
    int masked = want.n ? kallsyms_fill(&want) : 0;

    int patched = 0, fallback = 0, missing = 0;
    char **miss = (char **)calloc((size_t)(nsym + 1), sizeof(char *));
    for (int i = 1; i < nsym; i++) {
        if (sym[i].st_shndx != SHN_UNDEF) continue;
        if (sym[i].st_name >= strsh->sh_size) continue;
        const char *name = (const char *)(b.p + strsh->sh_offset + sym[i].st_name);
        if (!memchr(name, 0, strsh->sh_size - sym[i].st_name)) continue;
        if (!*name) continue;

        uint64_t addr = 0;
        int from_kallsyms = 0;
        addr = table_get(&syms, name);
        if (addr && have_slide) addr += slide;
        if (!addr) {
            uint64_t ka = table_get(&want, name);
            if (ka) { addr = ka; from_kallsyms = 1; }
        }
        if (!addr) {
            if (miss) miss[missing] = (char *)name;
            missing++;
            continue;
        }
        sym[i].st_shndx = SHN_ABS;
        sym[i].st_value = addr;
        if (from_kallsyms) fallback++; else patched++;
    }

    /* setenforce 站点：CALL26 → NOP，并清 reloc */
    int nop_sites = 0, bad_sites = 0;
    int enforce_present = 0;
    for (int i = 0; i < nsym; i++)
        if (sym[i].st_name < strsh->sh_size &&
            memchr(b.p + strsh->sh_offset + sym[i].st_name, 0, strsh->sh_size - sym[i].st_name) &&
            !strcmp((const char *)(b.p + strsh->sh_offset + sym[i].st_name), enforce_sym))
            enforce_present = 1;

    Elf64_Ehdr *e = ehdr(&b);
    if (no_enforce && enforce_present) {
        for (int s = 0; s < (int)e->e_shnum; s++) {
            Elf64_Shdr *rsh = shdr(&b, s);
            if (!rsh || rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            if (!in_range(&b, b.p + rsh->sh_offset, rsh->sh_size)) continue;
            /* ET_REL 的 r_offset 是目标节内偏移，不是文件偏移。 */
            Elf64_Shdr *target = shdr(&b, (int)rsh->sh_info);
            if (!target || target->sh_type == SHT_NOBITS ||
                !in_range(&b, b.p + target->sh_offset, target->sh_size)) continue;
            Elf64_Rela *rel = (Elf64_Rela *)(b.p + rsh->sh_offset);
            int nrel = (int)(rsh->sh_size / sizeof(Elf64_Rela));
            for (int i = 0; i < nrel; i++) {
                int si = (int)ELF64_R_SYM(rel[i].r_info);
                int ty = (int)ELF64_R_TYPE(rel[i].r_info);
                if (si <= 0 || si >= nsym) continue;
                if (ty != R_AARCH64_CALL26 && ty != R_AARCH64_JUMP26) continue;
                if (sym[si].st_name >= strsh->sh_size) continue;
                if (!memchr(b.p + strsh->sh_offset + sym[si].st_name, 0, strsh->sh_size - sym[si].st_name)) continue;
                if (strcmp((const char *)(b.p + strsh->sh_offset + sym[si].st_name), enforce_sym)) continue;
                if ((rel[i].r_offset & 3) || rel[i].r_offset > target->sh_size ||
                    target->sh_size - rel[i].r_offset < 4) { bad_sites++; continue; }
                uint32_t *insn = (uint32_t *)(b.p + target->sh_offset + rel[i].r_offset);
                if ((*insn & 0x7c000000U) != 0x14000000U) { bad_sites++; continue; } /* 不是 B/BL */
                *insn = NOP_A64;
                rel[i].r_info = R_AARCH64_NONE;
                rel[i].r_addend = 0;
                nop_sites++;
            }
        }
    }

    /* vermagic：GROW（与 ek99491 patch_vermagic 同源，9.719） */
    char vmg_out[256] = {0};
    const char *vmg_state = "absent";
    if (patch_vermagic_grow(&b, release, &vmg_state, vmg_out, sizeof(vmg_out)) != 0)
        vmg_state = "vermagic_failed";
    /* 指定了 release 就必须真的换成功；不能带着旧 vermagic 假装 PATCH_RC=0。 */
    if (release && strcmp(vmg_state, "rewritten") != 0) {
        printf("PATCH_RC=1\nWHY=vermagic_failed\nVERMAGIC_STATE=%s\n", vmg_state);
        free(miss);
        return EK_FORMAT;
    }
    /* 符号存在但模块没有直接 B/BL 调用 setenforce（例如仅取地址）时，没有站点需要
     * 修补，不是失败。只有确实发现站点却无法安全改写成 NOP 才拒绝输出。 */
    if (no_enforce && enforce_present && bad_sites != 0) {
        printf("PATCH_RC=1\nWHY=no_enforce_site\nNOENFORCE_SITES=%d\nNOENFORCE_BAD=%d\n", nop_sites, bad_sites);
        free(miss);
        return EK_FORMAT;
    }

    if (missing) {
        if (masked) printf("KALLSYMS_MASKED=1\nWHY=kallsyms_masked\n");
        else printf("WHY=missing_syms\n");
        printf("PATCH_RC=1\nPATCHED=%d\nFALLBACK=%d\nMISSING=%d\n", patched, fallback, missing);
        print_name_list("MISSING_SYM", miss, missing);
        free(miss);
        return EK_MISSING;
    }
    if (write_file(out, &b) != 0) { perror("ek-loader: write"); return EK_IO; }

    printf("PATCH_RC=0\n");
    printf("PATCHED=%d\nFALLBACK=%d\nMISSING=0\n", patched, fallback);
    printf("VERMAGIC_STATE=%s\n", vmg_state);
    if (vmg_out[0]) printf("VERMAGIC=%s\n", vmg_out);
    printf("NOENFORCE=%s sites=%d\n", !enforce_present ? "absent" : (no_enforce ? (nop_sites ? "patched" : "no_sites") : "kept"), nop_sites);
    printf("OUT=%s\nOUT_SIZE=%zu\n", out, b.n);
    free(miss);
    return 0;
}

static const char *modinfo_get(struct blob *b, const char *key)
{
    int imi = find_section(b, ".modinfo");
    if (imi < 0) return NULL;
    Elf64_Shdr *ms = shdr(b, imi);
    if (!ms || !in_range(b, b->p + ms->sh_offset, ms->sh_size)) return NULL;
    size_t klen = strlen(key);
    char *p = (char *)(b->p + ms->sh_offset);
    char *end = p + ms->sh_size;
    while (p < end && *p) {
        size_t len = strnlen(p, (size_t)(end - p));
        if (len > klen && p[klen] == '=' && !strncmp(p, key, klen))
            return p + klen + 1;
        p += len + 1;
    }
    return NULL;
}

static const char *module_name(struct blob *b, char *buf, size_t cap)
{
    const char *n = modinfo_get(b, "name");
    if (!n) return NULL;
    snprintf(buf, cap, "%s", n);
    return buf;
}

static int module_live(const char *name)
{
    FILE *f = fopen("/proc/modules", "r");
    if (!f) return 0;
    char line[512];
    size_t n = strlen(name);
    int hit = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, name, n) && (line[n] == ' ' || line[n] == '\t')) { hit = 1; break; }
    }
    fclose(f);
    return hit;
}

/* 9.736: sig_enforce 清零只放在装载器阶段（uid=0、SELinux Permissive 已由 finalizer 复验）。
 * 先查符号表：没有 sig_enforce 的内核直接跳过，绝不猜测地址。地址命中后先尝试
 * sysfs（0644/toggleable），失败再调用同一 source tree 的 EK-53361 任意目标原语
 * （chain2 --target <link-time addr>，内部自行读取 KASLR slide；原语只把该 bool 减一）。 */
static int read_small(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = 0;
    return (int)n;
}

static uint64_t sig_symbol_link(const char *syms_path)
{
    struct table t = {0};
    if (!syms_path || load_syms(syms_path, &t) != 0) return 0;
    uint64_t a = table_get(&t, "sig_enforce");
    for (int i = 0; i < t.n; i++) free(t.v[i].name);
    free(t.v);
    return a;
}

static uint64_t proc_kallsyms_addr(const char *want)
{
    FILE *f = fopen("/proc/kallsyms", "r");
    if (!f) return 0;
    char line[512], addr[32], type[8], name[256];
    uint64_t a = 0;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%31s %7s %255s", addr, type, name) != 3) continue;
        if (!strcmp(name, want)) { a = strtoull(addr, NULL, 16); break; }
    }
    fclose(f);
    return a;
}

static int sigclear_cmd(int argc, char **argv)
{
    /* syntax: ek-loader sigclear --syms FULL_TABLE
     * Verification only.  The address comes from FULL_TABLE or /proc/kallsyms;
     * the running chain engine has already cleared the byte in its own root
     * window.  This command only re-reads the parameter and, if still
     * writable, clears it through the public sysfs module parameter.  It
     * never forks another chain engine or accepts a profile. */
    const char *syms_path = NULL;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--syms") && i + 1 < argc) syms_path = argv[++i];
        else { fprintf(stderr, "ek-loader: unknown sigclear arg %s\n", argv[i]); return EK_USAGE; }
    }
    const char *param = "/sys/module/module/parameters/sig_enforce";
    char val[64] = {0};
    int has_param = read_small(param, val, sizeof(val)) > 0;
    uint64_t link = sig_symbol_link(syms_path);
    if (!link) link = proc_kallsyms_addr("sig_enforce");
    if (!link) {
        // 全符号表/实时 kallsyms 都没有 sig_enforce：这台内核不执行清零。
        if (has_param) printf("SIGCLEAR=skipped_no_symbol state=%s\n", val);
        else printf("SIGCLEAR=skipped_no_symbol param=absent\n");
        return 0;
    }
    if (!has_param) {
        printf("SIGCLEAR=skipped_absent link=0x%llx\n", (unsigned long long)link);
        return 0;
    }
    char *e = NULL;
    long cur = strtol(val, &e, 10);
    int cur_off = (val[0] == 'N' || val[0] == 'n' || (e != val && cur == 0));
    printf("SIGCLEAR_SYMBOL=sig_enforce link=0x%llx state=%s\n", (unsigned long long)link, val);
    if (cur_off) { printf("SIGCLEAR=already_zero link=0x%llx\n", (unsigned long long)link); return 0; }
    /* 1) sysfs 可写：0644 直接清零并回读确认。 */
    FILE *w = fopen(param, "w");
    if (w) {
        fputs("0\n", w);
        if (fclose(w) == 0) {
            char after[64] = {0};
            if (read_small(param, after, sizeof(after)) > 0 &&
                (after[0] == '0' || after[0] == 'N' || after[0] == 'n')) {
                printf("SIGCLEAR=off_sysfs link=0x%llx readback=0\n", (unsigned long long)link);
                return 0;
            }
        }
        printf("SIGCLEAR_SYSFS=readback_failed\n");
    }
    /* 2) 只读 force 参数：不再借用任何其他链的写原语。运行中的链引擎必须已在
     * 自己的 uid=0/permissive 窗口清零；否则这里 fail-closed。 */
    printf("SIGCLEAR=failed_not_cleared link=0x%llx\n", (unsigned long long)link);
    return EK_LOAD;
}

static int load_cmd(int argc, char **argv)
{
    if (argc < 3) return EK_USAGE;
    const char *ko = argv[2];
    char params[1024] = {0};
    size_t pl = 0;
    for (int i = 3; i < argc; i++) {
        size_t l = strlen(argv[i]);
        if (pl + l + 2 >= sizeof(params)) { fprintf(stderr, "ek-loader: params too long\n"); return EK_USAGE; }
        if (pl) params[pl++] = ' ';
        memcpy(params + pl, argv[i], l);
        pl += l;
        params[pl] = 0;
    }

    struct blob b;
    char name[128] = {0};
    if (read_file(ko, &b) == 0 && ehdr(&b)) module_name(&b, name, sizeof(name));
    if (name[0] && module_live(name)) {
        printf("LOAD_RC=0\nLOAD_STATE=already_live\nMODULE=%s\n", name);
        return 0;
    }

    int fd = open(ko, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { printf("LOAD_RC=1\nLOAD_STATE=open_failed\nERRNO=%d\nERR=%s\n", errno, strerror(errno)); return EK_LOAD; }
    errno = 0;
    long rc = syscall(__NR_finit_module, fd, params, 0);
    int err = errno;
    close(fd);
    if (rc != 0) {
        printf("LOAD_RC=1\nLOAD_STATE=finit_failed\nERRNO=%d\nERR=%s\nPARAMS=%s\n", err, strerror(err), params);
        return EK_LOAD;
    }
    printf("LOAD_RC=0\nLOAD_STATE=finit_ok\nMODULE=%s\nPARAMS=%s\n", name, params);
    if (name[0] && module_live(name)) printf("MODULE_LIVE=1\n");
    else printf("MODULE_LIVE=0\n");
    return 0;
}

static void usage(void)
{
    fprintf(stderr,
        "usage:\n"
        "  ek-loader patch <in.ko> <out.ko> [--syms F] [--slide 0x..] [--release R] [--no-enforce]\n"
        "  ek-loader load <ko> [k=v ...]\n"
        "  ek-loader sigclear --syms F\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) { usage(); return EK_USAGE; }
    if (!strcmp(argv[1], "patch")) return patch_cmd(argc, argv);
    if (!strcmp(argv[1], "load")) return load_cmd(argc, argv);
    if (!strcmp(argv[1], "sigclear")) return sigclear_cmd(argc, argv);
    usage();
    return EK_USAGE;
}
