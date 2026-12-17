// SPDX-License-Identifier: MIT
// EK-53361 adaptive late-load init patcher (9.654, offline adaptation only).
//
// Finds the single "CALL26 -> getenforce; tbnz w0, #0, skip" site inside
// kernelsu_init's .init.text through the ELF64 symtab + .rela.init.text,
// verifies the following "mov w0, #1; CALL26 -> setenforce" shape, then flips
// only that tbnz into the equivalent tbz (clears bit 24).  A normally booting
// (enforcing) kernel still ends up calling setenforce(1); only the permissive
// case skips the re-enable.  Every structural surprise is fail-closed: no
// output file is produced unless the complete shape was verified and the
// written copy is re-read and proven to differ by exactly ONE aligned 4-byte
// instruction word, tbnz w0,#0 (0x37......) -> tbz w0,#0 (0x36......).
// NOTE: that word differs in exactly one bit / one byte VALUE (bit 24 is the
// low bit of the highest little-endian byte), so the read-back check compares
// 4-byte words, never a "4 differing bytes" count.
//
// usage:
//   EK-53361-LLPATCH patch  <in.ko> <out.ko>
//   EK-53361-LLPATCH verify <orig.ko> <patched.ko>
// markers (stdout):
//   EK53361_LLPATCH=ok|absent|reject|verify_ok|verify_reject ...

#include <stdint.h>
#include <stddef.h>
#ifdef EK53361_WASM_CORE
/* wasm32 host build of the production planner/verifier: no libc headers. */
unsigned long strlen(const char *);
int memcmp(const void *, const void *, unsigned long);
void *memcpy(void *, const void *, unsigned long);
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#endif

#define MAX_FILE (64u * 1024u * 1024u)

/* ------------------------------ SHA-256 ------------------------------ */
typedef struct { uint32_t h[8]; uint64_t n; uint8_t buf[64]; size_t bl; } sha256_ctx;
static uint32_t ror32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static const uint32_t K256[64] = {
  0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
  0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
  0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
  0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
  0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
  0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
  0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
  0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};
static void sha256_block(sha256_ctx *c, const uint8_t *p) {
  uint32_t w[64], a, b, cc, d, e, f, g, h, t1, t2; int i;
  for (i = 0; i < 16; i++) w[i] = ((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
  for (i = 16; i < 64; i++) {
    uint32_t s0 = ror32(w[i-15],7) ^ ror32(w[i-15],18) ^ (w[i-15]>>3);
    uint32_t s1 = ror32(w[i-2],17) ^ ror32(w[i-2],19) ^ (w[i-2]>>10);
    w[i] = w[i-16] + s0 + w[i-7] + s1;
  }
  a=c->h[0]; b=c->h[1]; cc=c->h[2]; d=c->h[3]; e=c->h[4]; f=c->h[5]; g=c->h[6]; h=c->h[7];
  for (i = 0; i < 64; i++) {
    uint32_t S1 = ror32(e,6) ^ ror32(e,11) ^ ror32(e,25);
    uint32_t ch = (e & f) ^ (~e & g);
    t1 = h + S1 + ch + K256[i] + w[i];
    uint32_t S0 = ror32(a,2) ^ ror32(a,13) ^ ror32(a,22);
    uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
    t2 = S0 + maj;
    h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
  }
  c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d; c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}
static void sha256(const uint8_t *d, size_t n, char out[65]) {
  sha256_ctx c; size_t i; static const char hx[] = "0123456789abcdef";
  c.h[0]=0x6a09e667u; c.h[1]=0xbb67ae85u; c.h[2]=0x3c6ef372u; c.h[3]=0xa54ff53au;
  c.h[4]=0x510e527fu; c.h[5]=0x9b05688cu; c.h[6]=0x1f83d9abu; c.h[7]=0x5be0cd19u;
  c.n = n; c.bl = 0;
  for (i = 0; i < n; i++) {
    c.buf[c.bl++] = d[i];
    if (c.bl == 64) { sha256_block(&c, c.buf); c.bl = 0; }
  }
  uint64_t bits = (uint64_t)n * 8u;
  c.buf[c.bl++] = 0x80;
  if (c.bl > 56) { while (c.bl < 64) c.buf[c.bl++] = 0; sha256_block(&c, c.buf); c.bl = 0; }
  while (c.bl < 56) c.buf[c.bl++] = 0;
  for (i = 0; i < 8; i++) c.buf[56 + i] = (uint8_t)(bits >> (56 - 8*i));
  sha256_block(&c, c.buf);
  for (i = 0; i < 8; i++) {
    uint32_t v = c.h[i]; int k;
    for (k = 0; k < 4; k++) { uint8_t b = (uint8_t)(v >> (24 - 8*k)); out[i*8 + k*2] = hx[b >> 4]; out[i*8 + k*2 + 1] = hx[b & 15]; }
  }
  out[64] = 0;
}

/* --------------------------- byte helpers --------------------------- */
static int rd16(const uint8_t *d, size_t n, size_t o, uint16_t *v) {
  if (o > n || n - o < 2) return -1; *v = (uint16_t)(d[o] | (d[o+1] << 8)); return 0;
}
static int rd32(const uint8_t *d, size_t n, size_t o, uint32_t *v) {
  if (o > n || n - o < 4) return -1;
  *v = (uint32_t)d[o] | ((uint32_t)d[o+1]<<8) | ((uint32_t)d[o+2]<<16) | ((uint32_t)d[o+3]<<24); return 0;
}
static int rd64(const uint8_t *d, size_t n, size_t o, uint64_t *v) {
  uint32_t lo, hi; if (o > n || n - o < 8) return -1;
  if (rd32(d, n, o, &lo) || rd32(d, n, o + 4, &hi)) return -1;
  *v = (uint64_t)lo | ((uint64_t)hi << 32); return 0;
}
static int in_file(uint64_t off, uint64_t len, size_t fsz) {
  return off <= (uint64_t)fsz && len <= (uint64_t)fsz - off;
}
#ifndef EK53361_WASM_CORE
static int read_file(const char *path, uint8_t **data, size_t *len) {
  FILE *f = fopen(path, "rb"); long sz; uint8_t *b;
  *data = NULL; *len = 0;
  if (!f) return -1;
  if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
  sz = ftell(f);
  if (sz <= 0 || (unsigned long)sz > MAX_FILE) { fclose(f); return -1; }
  if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
  b = (uint8_t *)malloc((size_t)sz);
  if (!b) { fclose(f); return -1; }
  if (fread(b, 1, (size_t)sz, f) != (size_t)sz) { free(b); fclose(f); return -1; }
  fclose(f); *data = b; *len = (size_t)sz; return 0;
}
static int write_file_atomic(const char *out, const uint8_t *data, size_t len) {
  size_t ol = strlen(out); char *tmp; FILE *f; int ok = 0;
  if (ol == 0 || ol > 4000) return -1;
  tmp = (char *)malloc(ol + 5); if (!tmp) return -1;
  memcpy(tmp, out, ol); memcpy(tmp + ol, ".tmp", 5);
  f = fopen(tmp, "wb");
  if (f) {
    size_t w = fwrite(data, 1, len, f);
    int fl = fflush(f), cl = fclose(f);
    if (w == len && fl == 0 && cl == 0 && rename(tmp, out) == 0) ok = 1;
  }
  if (!ok) remove(tmp);
  free(tmp); return ok ? 0 : -1;
}
#endif /* !EK53361_WASM_CORE */

/* ------------------------------ ELF64 ------------------------------- */
#define SHT_PROGBITS 1
#define SHT_SYMTAB 2
#define SHT_STRTAB 3
#define SHT_RELA 4
#define R_AARCH64_CALL26 283u
#define TBNZ_W0_B0 0x37000000u
#define TBZ_W0_B0 0x36000000u

typedef struct {
  uint32_t name_off, type, link, info;
  uint64_t off, size, entsize;
} Sec;

typedef struct {
  size_t init_idx, symtab_idx, rela_idx, init_word; /* init_word = r_offset of the CALL26 */
  uint64_t site_ro;     /* section-relative offset of the tbnz word */
  uint64_t file_off;    /* absolute file offset of the tbnz word */
  uint32_t old_word, new_word;
  uint64_t ksu_val, ksu_size;
} Plan;

static int str_ok(const uint8_t *base, size_t size, uint32_t off, const char *want, int *eq) {
  size_t i = off;
  if (off >= size) return -1;
  while (i < size && base[i] != 0) i++;
  if (i >= size) return -1;
  *eq = (strlen(want) == i - off && memcmp(base + off, want, i - off) == 0);
  return 0;
}

static int parse_elf(const uint8_t *d, size_t n, Sec *secs, size_t shnum,
                     const uint8_t **shstr, size_t *shstr_len, const char **why) {
  uint16_t shentsize, shnum16, shstrndx, machine, etype;
  uint64_t shoff;
  size_t i;
  if (n < 64 || d[0] != 0x7f || d[1] != 'E' || d[2] != 'L' || d[3] != 'F') { *why = "not_elf"; return -1; }
  if (d[4] != 2 || d[5] != 1) { *why = "not_elf64_le"; return -1; }
  if (rd16(d, n, 0x10, &etype) || rd16(d, n, 0x12, &machine)) { *why = "truncated_ehdr"; return -1; }
  if (etype != 1) { *why = "not_et_rel"; return -1; }
  if (machine != 0xB7) { *why = "not_aarch64"; return -1; }
  if (rd64(d, n, 0x28, &shoff) || rd16(d, n, 0x3A, &shentsize) || rd16(d, n, 0x3C, &shnum16) || rd16(d, n, 0x3E, &shstrndx)) {
    *why = "truncated_ehdr"; return -1;
  }
  if (shentsize != 64) { *why = "bad_shentsize"; return -1; }
  if (shnum16 == 0) { *why = "no_shdr"; return -1; }
  shnum = shnum16;
  if (!in_file(shoff, (uint64_t)shnum * 64u, n) || shstrndx >= shnum) { *why = "bad_shdr_table"; return -1; }
  for (i = 0; i < shnum; i++) {
    size_t o = (size_t)shoff + i * 64u; uint32_t t, a, b; uint64_t x;
    if (rd32(d, n, o, &a) || rd32(d, n, o + 4, &t)) { *why = "truncated_shdr"; return -1; }
    if (rd64(d, n, o + 24, &secs[i].off) || rd64(d, n, o + 32, &secs[i].size)) { *why = "truncated_shdr"; return -1; }
    if (rd32(d, n, o + 40, &b) || rd32(d, n, o + 44, &secs[i].info) || rd64(d, n, o + 56, &x)) { *why = "truncated_shdr"; return -1; }
    secs[i].name_off = a; secs[i].type = t; secs[i].link = b; secs[i].entsize = x;
    if (t != 8 /* SHT_NOBITS */ && !in_file(secs[i].off, secs[i].size, n)) { *why = "section_out_of_file"; return -1; }
  }
  if (secs[shstrndx].type != SHT_STRTAB) { *why = "bad_shstrtab"; return -1; }
  *shstr = d + secs[shstrndx].off; *shstr_len = (size_t)secs[shstrndx].size;
  return 0;
}

/* Build the patch plan; returns 0 ok, 1 absent, -1 reject (with *why). */
static int plan_patch(const uint8_t *d, size_t n, Plan *pl, const char **why) {
  static Sec secs[4096]; /* 160 KiB: static storage, not wasm stack */ size_t shnum = 0, i;
  const uint8_t *shstr = NULL; size_t shstr_len = 0, strsz = 0;
  const uint8_t *strs = NULL; size_t symsz = 0, symcnt = 0;
  uint64_t shoff; size_t shstrndx = 0;
  size_t init_idx = (size_t)-1, symtab_idx = (size_t)-1, rela_idx = (size_t)-1;
  uint64_t ksu_val = 0, ksu_size = 0;
  size_t get_idx = (size_t)-1, set_idx = (size_t)-1;
  size_t get_name_hits = 0, set_name_hits = 0, ksu_name_hits = 0;
  uint64_t cand_ro = 0; uint32_t cand_word = 0; int cand_count = 0;
  uint64_t set_hit_ro = 0; int set_hit_count = 0;
  int64_t branch_target = -1;

  {
    uint16_t sn = 0, sx = 0;
    if (rd64(d, n, 0x28, &shoff) || rd16(d, n, 0x3C, &sn) || rd16(d, n, 0x3E, &sx)) { *why = "truncated_ehdr"; return -1; }
    shnum = sn; shstrndx = sx;
  }
  if (shnum == 0 || shnum > 4096 || shstrndx >= shnum) { *why = "bad_shdr_table"; return -1; }
  if (parse_elf(d, n, secs, shnum, &shstr, &shstr_len, why) != 0) return -1;

  for (i = 0; i < shnum; i++) {
    int eq = 0;
    if (str_ok(shstr, shstr_len, secs[i].name_off, ".init.text", &eq) != 0) { *why = "bad_section_name"; return -1; }
    if (eq) {
      if (init_idx != (size_t)-1) { *why = "ambiguous_init_text"; return -1; }
      init_idx = i;
    }
    if (secs[i].type == SHT_SYMTAB) {
      if (symtab_idx != (size_t)-1) { *why = "ambiguous_symtab"; return -1; }
      symtab_idx = i;
    }
  }
  if (init_idx == (size_t)-1) { *why = "no_init_text"; return -1; }
  if (secs[init_idx].type != SHT_PROGBITS || secs[init_idx].size == 0 || secs[init_idx].size % 4 != 0) { *why = "bad_init_text"; return -1; }
  if (symtab_idx == (size_t)-1) { *why = "no_symtab"; return -1; }
  if (secs[symtab_idx].entsize != 24 || secs[symtab_idx].size == 0 || secs[symtab_idx].size % 24 != 0 || secs[symtab_idx].link >= shnum) { *why = "bad_symtab"; return -1; }
  if (secs[secs[symtab_idx].link].type != SHT_STRTAB) { *why = "bad_symtab_strtab"; return -1; }
  strs = d + secs[secs[symtab_idx].link].off; strsz = (size_t)secs[secs[symtab_idx].link].size;
  symsz = (size_t)secs[symtab_idx].size; symcnt = symsz / 24;

  for (i = 0; i < shnum; i++) {
    if (secs[i].type == SHT_RELA && secs[i].info == init_idx) {
      if (rela_idx != (size_t)-1) { *why = "ambiguous_rela_init_text"; return -1; }
      rela_idx = i;
    }
  }
  if (rela_idx == (size_t)-1) { *why = "no_rela_init_text"; return -1; }
  if (secs[rela_idx].link != symtab_idx) { *why = "rela_not_linked_to_symtab"; return -1; }
  if (secs[rela_idx].entsize != 24 || secs[rela_idx].size == 0 || secs[rela_idx].size % 24 != 0) { *why = "bad_rela_table"; return -1; }

  /* symbols: unique names, required undef externals, kernelsu_init inside .init.text */
  for (i = 0; i < symcnt; i++) {
    size_t o = (size_t)secs[symtab_idx].off + i * 24u; uint32_t no; uint16_t shndx; uint64_t val, sz; int eq;
    if (rd32(d, n, o, &no) || rd16(d, n, o + 6, &shndx) || rd64(d, n, o + 8, &val) || rd64(d, n, o + 16, &sz)) { *why = "truncated_symtab"; return -1; }
    if (no >= strsz) { *why = "bad_symbol_name_off"; return -1; }
    { size_t j = no; while (j < strsz && strs[j] != 0) j++; if (j >= strsz) { *why = "unterminated_symbol_name"; return -1; } }
    if (str_ok(strs, strsz, no, "kernelsu_init", &eq) != 0) { *why = "bad_symbol_name"; return -1; }
    if (eq) {
      ksu_name_hits++;
      if (ksu_name_hits == 1) { ksu_val = val; ksu_size = sz; if (shndx != init_idx) { *why = "kernelsu_init_not_in_init_text"; return -1; } }
    }
    if (str_ok(strs, strsz, no, "getenforce", &eq) != 0) { *why = "bad_symbol_name"; return -1; }
    if (eq) { get_name_hits++; if (get_name_hits == 1) { get_idx = i; if (shndx != 0) { *why = "getenforce_not_undef"; return -1; } } }
    if (str_ok(strs, strsz, no, "setenforce", &eq) != 0) { *why = "bad_symbol_name"; return -1; }
    if (eq) { set_name_hits++; if (set_name_hits == 1) { set_idx = i; if (shndx != 0) { *why = "setenforce_not_undef"; return -1; } } }
  }
  if (ksu_name_hits != 1) { *why = ksu_name_hits == 0 ? "no_kernelsu_init_symbol" : "ambiguous_kernelsu_init"; return -1; }
  if (get_name_hits != 1) { *why = get_name_hits == 0 ? "no_getenforce_symbol" : "ambiguous_getenforce"; return -1; }
  if (set_name_hits != 1) { *why = set_name_hits == 0 ? "no_setenforce_symbol" : "ambiguous_setenforce"; return -1; }
  if (ksu_size == 0 || ksu_val >= secs[init_idx].size || ksu_size > secs[init_idx].size - ksu_val) { *why = "kernelsu_init_range_bad"; return -1; }

  /* relocations inside kernelsu_init range */
  {
    size_t relcnt = (size_t)secs[rela_idx].size / 24u;
    size_t j;
    for (j = 0; j < relcnt; j++) {
      size_t o = (size_t)secs[rela_idx].off + j * 24u; uint64_t ro, info; uint32_t ty; size_t sym;
      if (rd64(d, n, o, &ro) || rd64(d, n, o + 8, &info)) { *why = "truncated_rela"; return -1; }
      ty = (uint32_t)(info & 0xffffffffu); sym = (size_t)(info >> 32);
      if (ty != R_AARCH64_CALL26) continue;
      if (sym >= symcnt) { *why = "rela_sym_out_of_range"; return -1; }
      if (sym == get_idx) {
        if (ro < ksu_val || ro >= ksu_val + ksu_size) continue; /* another function calling getenforce */
        if (ro > secs[init_idx].size || secs[init_idx].size - ro < 8) { *why = "rela_site_out_of_range"; return -1; }
        if ((ro & 3) != 0 || (ro - ksu_val) > 0x7fffffffu) { *why = "rela_site_unaligned"; return -1; }
        { uint32_t bl = 0, w = 0; uint64_t fo = secs[init_idx].off + ro;
          if (rd32(d, n, (size_t)fo, &bl) || rd32(d, n, (size_t)(fo + 4), &w)) { *why = "site_out_of_file"; return -1; }
          if ((bl & 0xFC000000u) != 0x94000000u) { *why = "not_a_bl_call26"; return -1; }
          if ((w & 0xFFF8001Fu) != TBNZ_W0_B0) { *why = "next_insn_not_tbnz_w0_b0"; return -1; }
          cand_count++;
          if (cand_count > 1) { *why = "ambiguous_getenforce_site"; return -1; }
          cand_ro = ro; cand_word = w;
          { int32_t imm14 = (int32_t)((w >> 5) & 0x3FFFu); if (imm14 & 0x2000) imm14 -= 0x4000;
            branch_target = (int64_t)ro + 4 + (int64_t)imm14 * 4;
            if (imm14 <= 0 || branch_target <= (int64_t)ro + 7 || branch_target >= (int64_t)secs[init_idx].size || (branch_target & 3) != 0) { *why = "tbnz_target_out_of_range"; return -1; } }
        }
      } else if (sym == set_idx) {
        set_hit_count++;
        if (set_hit_count == 1) set_hit_ro = ro;
      }
    }
  }
  if (cand_count == 0) { *why = "no_getenforce_call_in_kernelsu_init"; return 1; }

  /* shape after the tbnz: exactly one "mov w0,#1; bl setenforce" in a short window,
     located before the branch target (so the patched tbz really skips it). */
  {
    size_t relcnt = (size_t)secs[rela_idx].size / 24u; size_t j; int nshape = 0;
    for (j = 0; j < relcnt; j++) {
      size_t o = (size_t)secs[rela_idx].off + j * 24u; uint64_t ro, info; uint32_t ty; size_t sym;
      if (rd64(d, n, o, &ro) || rd64(d, n, o + 8, &info)) { *why = "truncated_rela"; return -1; }
      ty = (uint32_t)(info & 0xffffffffu); sym = (size_t)(info >> 32);
      if (ty != R_AARCH64_CALL26 || sym != set_idx) continue;
      if (ro < cand_ro + 8 || ro > cand_ro + 0x40 || ro > secs[init_idx].size || secs[init_idx].size - ro < 4 || ro < 4) continue;
      { uint32_t prev = 0, w = 0; uint64_t fo = secs[init_idx].off + ro;
        if (rd32(d, n, (size_t)(fo - 4), &prev) || rd32(d, n, (size_t)fo, &w)) { *why = "shape_out_of_file"; return -1; }
        if ((w & 0xFC000000u) != 0x94000000u) continue;
        if (prev != 0x52800020u) continue; /* mov w0, #1 */
        if ((int64_t)ro >= branch_target) { *why = "setenforce_not_skipped_by_branch"; return -1; }
        nshape++;
        if (nshape > 1) { *why = "ambiguous_setenforce_shape"; return -1; }
        set_hit_ro = ro;
      }
    }
    if (nshape != 1) { *why = "setenforce_mov_shape_not_found"; return -1; }
  }

  {
    uint32_t nw = cand_word & ~0x01000000u;
    if (nw == cand_word || (nw & 0xFFF8001Fu) != TBZ_W0_B0 || (nw & 0x0007FFE0u) != (cand_word & 0x0007FFE0u)) { *why = "cannot_derive_tbz"; return -1; }
    pl->site_ro = cand_ro + 4; pl->file_off = secs[init_idx].off + cand_ro + 4;
    pl->old_word = cand_word; pl->new_word = nw; pl->ksu_val = ksu_val; pl->ksu_size = ksu_size;
    pl->init_idx = init_idx; pl->symtab_idx = symtab_idx; pl->rela_idx = rela_idx; pl->init_word = (size_t)cand_ro;
    if (!in_file(pl->file_off, 4, n)) { *why = "patch_offset_out_of_file"; return -1; }
  }
  (void)set_hit_ro;
  return 0;
}

static const char *diff4_reason(const uint8_t *a, size_t an, const uint8_t *b, size_t bn,
                                uint64_t *off_out, uint32_t *old_out, uint32_t *new_out);
#ifdef EK53361_WASM_CORE
/* Host-side (wasm32) exports: the SAME plan_patch / diff4_reason functions the
   Android binary uses, callable from Node without libc I/O.  Only compiled when
   EK53361_WASM_CORE is defined (build-tmp host verification), never shipped. */
static void zero_plan(Plan *p) { size_t k; for (k = 0; k < sizeof(*p); k++) ((uint8_t *)p)[k] = 0; }
/* returns 0 ok / 1 absent / -1 reject; *why = static reason string */
__attribute__((export_name("ek_plan")))
int ek_plan(const uint8_t *d, size_t n, uint64_t *out5, const char **why) {
  Plan pl; const char *w = "unknown"; int r;
  if (!out5 || !why) return -1;
  out5[0] = 0; out5[1] = 0; out5[2] = 0; out5[3] = 0; out5[4] = 0;
  zero_plan(&pl);
  r = plan_patch(d, n, &pl, &w);
  *why = w;
  if (r != 0) return r;
  out5[0] = pl.file_off; out5[1] = pl.old_word; out5[2] = pl.new_word;
  out5[3] = pl.ksu_val; out5[4] = pl.ksu_size;
  return 0;
}
/* plan_patch + copy + 4-byte word write, exactly like the tool's patch mode.
   out buffer must hold n bytes. returns 0 ok / 1 absent / -1 reject. */
__attribute__((export_name("ek_apply")))
int ek_apply(const uint8_t *d, size_t n, uint8_t *out, uint64_t *out5, const char **why) {
  Plan pl; const char *w = "unknown"; int r;
  if (!out || !out5 || !why) return -1;
  out5[0] = 0; out5[1] = 0; out5[2] = 0; out5[3] = 0; out5[4] = 0;
  zero_plan(&pl);
  r = plan_patch(d, n, &pl, &w);
  *why = w;
  if (r != 0) return r;
  memcpy(out, d, n);
  out[pl.file_off] = (uint8_t)(pl.new_word & 0xff);
  out[pl.file_off + 1] = (uint8_t)((pl.new_word >> 8) & 0xff);
  out[pl.file_off + 2] = (uint8_t)((pl.new_word >> 16) & 0xff);
  out[pl.file_off + 3] = (uint8_t)((pl.new_word >> 24) & 0xff);
  out5[0] = pl.file_off; out5[1] = pl.old_word; out5[2] = pl.new_word;
  out5[3] = pl.ksu_val; out5[4] = pl.ksu_size;
  return 0;
}
/* read-back verification (the tool's verify mode); 0 ok / -1 reject;
   out3 = file_off / old word / new word. */
__attribute__((export_name("ek_diff")))
int ek_diff(const uint8_t *a, size_t an, const uint8_t *b, size_t bn, uint64_t *out3, const char **why) {
  uint64_t off = 0; uint32_t ow = 0, nw = 0; const char *d;
  if (!out3 || !why) return -1;
  out3[0] = 0; out3[1] = 0; out3[2] = 0;
  d = diff4_reason(a, an, b, bn, &off, &ow, &nw);
  if (d) { *why = d; return -1; }
  out3[0] = off; out3[1] = ow; out3[2] = nw; *why = "ok";
  return 0;
}
#endif

/* Read-back check: the two files must be the same length, and exactly ONE
   aligned 4-byte instruction word may differ.  tbnz w0,#0 -> tbz w0,#0 only
   clears bit 24 (0x37xxxxxx -> 0x36xxxxxx, i.e. the top byte changes from 0x37
   to 0x36 - ONE differing byte value inside that word), so counting differing
   BYTES would always reject the correct patch; compare words instead. */
static const char *diff4_reason(const uint8_t *a, size_t an, const uint8_t *b, size_t bn,
                                uint64_t *off_out, uint32_t *old_out, uint32_t *new_out) {
  size_t i, first = 0, diffwords = 0;
  if (an != bn || an < 4 || (an & 3u) != 0) return "size_mismatch";
  for (i = 0; i < an; i += 4) {
    if (a[i] != b[i] || a[i+1] != b[i+1] || a[i+2] != b[i+2] || a[i+3] != b[i+3]) {
      diffwords++;
      if (diffwords == 1) first = i;
    }
  }
  if (diffwords == 0) return "no_instruction_word_diff";
  if (diffwords != 1) return "more_than_one_instruction_word_diff";
  { uint32_t ow=0, nw=0;
    if (rd32(a, an, first, &ow) || rd32(b, bn, first, &nw)) return "size_mismatch";
    if ((ow & 0xFFF8001Fu) != TBNZ_W0_B0) return "orig_not_tbnz_w0_b0";
    if (nw != (ow & ~0x01000000u)) return "new_not_exact_bit24_clear";
    if ((nw & 0xFFF8001Fu) != TBZ_W0_B0) return "new_not_tbz_w0_b0";
    if ((nw & 0x0007FFE0u) != (ow & 0x0007FFE0u)) return "imm14_changed";
    *off_out = first; *old_out = ow; *new_out = nw; }
  return NULL;
}

#ifndef EK53361_WASM_CORE
int main(int argc, char **argv) {
  if (argc != 4) { printf("EK53361_LLPATCH=reject reason=usage\n"); return 4; }
  if (strcmp(argv[1], "patch") == 0) {
    uint8_t *in = NULL, *outb = NULL; size_t n = 0; Plan pl; const char *why = "unknown";
    char sha_a[65], sha_b[65];
    if (strcmp(argv[2], argv[3]) == 0) { printf("EK53361_LLPATCH=reject reason=in_place_forbidden\n"); return 4; }
    remove(argv[3]);
    if (read_file(argv[2], &in, &n) != 0) { printf("EK53361_LLPATCH=reject reason=input_unreadable\n"); return 4; }
    memset(&pl, 0, sizeof(pl));
    { int r = plan_patch(in, n, &pl, &why);
      if (r < 0) { printf("EK53361_LLPATCH=reject reason=%s size=%zu\n", why, n); free(in); return 4; }
      if (r > 0) { printf("EK53361_LLPATCH=absent reason=%s size=%zu\n", why, n); free(in); return 3; } }
    outb = (uint8_t *)malloc(n);
    if (!outb) { printf("EK53361_LLPATCH=reject reason=oom\n"); free(in); return 4; }
    memcpy(outb, in, n);
    outb[pl.file_off+0] = (uint8_t)(pl.new_word & 0xff); outb[pl.file_off+1] = (uint8_t)((pl.new_word >> 8) & 0xff);
    outb[pl.file_off+2] = (uint8_t)((pl.new_word >> 16) & 0xff); outb[pl.file_off+3] = (uint8_t)((pl.new_word >> 24) & 0xff);
    sha256(in, n, sha_a);
    if (write_file_atomic(argv[3], outb, n) != 0) { printf("EK53361_LLPATCH=reject reason=write_failed\n"); free(outb); free(in); return 4; }
    /* independent read-back of the written file */
    { uint8_t *back = NULL; size_t bn = 0; uint64_t off = 0; uint32_t ow = 0, nw = 0; const char *dr;
      if (read_file(argv[3], &back, &bn) != 0) { remove(argv[3]); printf("EK53361_LLPATCH=reject reason=readback_failed\n"); free(outb); free(in); return 4; }
      dr = diff4_reason(in, n, back, bn, &off, &ow, &nw);
      if (dr || off != pl.file_off || ow != pl.old_word || nw != pl.new_word || memcmp(back, outb, n) != 0) {
        remove(argv[3]); free(back); printf("EK53361_LLPATCH=reject reason=readback_mismatch detail=%s\n", dr ? dr : "plan"); free(outb); free(in); return 4; }
      sha256(back, bn, sha_b); free(back);
      printf("EK53361_LLPATCH=ok file_off=0x%llx old=0x%08x new=0x%08x ksu_init=0x%llx ksu_size=0x%llx sha_before=%s sha_after=%s size=%zu\n",
             (unsigned long long)off, (unsigned)ow, (unsigned)nw,
             (unsigned long long)pl.ksu_val, (unsigned long long)pl.ksu_size, sha_a, sha_b, n);
    }
    free(outb); free(in); return 0;
  }
  if (strcmp(argv[1], "verify") == 0) {
    uint8_t *a = NULL, *b = NULL; size_t an = 0, bn = 0; uint64_t off = 0; uint32_t ow = 0, nw = 0; const char *dr; char sha_a[65], sha_b[65];
    if (read_file(argv[2], &a, &an) != 0) { printf("EK53361_LLPATCH=verify_reject reason=orig_unreadable\n"); return 4; }
    if (read_file(argv[3], &b, &bn) != 0) { free(a); printf("EK53361_LLPATCH=verify_reject reason=patched_unreadable\n"); return 4; }
    dr = diff4_reason(a, an, b, bn, &off, &ow, &nw);
    if (dr) { printf("EK53361_LLPATCH=verify_reject reason=%s\n", dr); free(a); free(b); return 4; }
    sha256(a, an, sha_a); sha256(b, bn, sha_b);
    printf("EK53361_LLPATCH=verify_ok file_off=0x%llx old=0x%08x new=0x%08x sha_before=%s sha_after=%s\n",
           (unsigned long long)off, (unsigned)ow, (unsigned)nw, sha_a, sha_b);
    free(a); free(b); return 0;
  }
  printf("EK53361_LLPATCH=reject reason=unknown_mode\n"); return 4;
}
#endif /* !EK53361_WASM_CORE */
