// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
//
// The part that runs in the kernel. One copy is loaded per sandbox and acts
// only on processes in that sandbox's cgroup. The kernel offers the helpers
// used here only to programs under a GPL-compatible licence.

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
// Field offsets are looked up in the running kernel when this is loaded.
#define KERNEL __attribute__((preserve_access_index))

char LICENSE[] SEC("license") = "GPL";

// ---------------------------------------------------------------- the kernel

struct dentry {
	struct dentry *d_parent;
} KERNEL;

struct path {
	struct dentry *dentry;
} KERNEL;

struct file {
	u32 f_mode;
	u32 f_flags;
	struct path f_path;
} KERNEL;

struct task_struct {
	unsigned long atomic_flags;
} KERNEL;

struct pt_regs {
	unsigned long si;
	unsigned long di;
	unsigned long orig_ax;
} KERNEL;

// These two are part of the stable interface and need no lookup.
struct bpf_sock {
	u32 bound_dev_if;
	u32 family;
	u32 type;
	u32 protocol;
};

struct bpf_sock_addr {
	u32 user_family;
	u32 user_ip4;
	u32 user_ip6[4];
	u32 user_port;
};

enum { ARRAY = 2, LPM_TRIE = 11, RINGBUF = 27, TASK_STORAGE = 29 };

static void *(*lookup)(void *map, const void *key) = (void *)1;
static u64 (*current_pid_tgid)(void) = (void *)14;
static long (*current_comm)(void *buffer, u32 size) = (void *)16;
static u64 (*current_cgroup_id)(void) = (void *)80;
static long (*read_user)(void *to, u32 size, const void *from) = (void *)112;
static long (*read_user_string)(void *to, u32 size, const void *from) = (void *)114;
static long (*read_kernel_string)(void *to, u32 size, const void *from) = (void *)115;
static void *(*reserve)(void *ring, u64 size, u64 flags) = (void *)131;
static void (*submit)(void *record, u64 flags) = (void *)132;
static long (*d_path)(struct path *path, char *buffer, u32 size) = (void *)147;
static void *(*task_storage)(void *map, struct task_struct *task, void *value,
			     u64 flags) = (void *)156;
static struct task_struct *(*current_task)(void) = (void *)158;

#define EPERM 1
#define ENOENT 2
#define EACCES 13
#define EXDEV 18
#define EROFS 30
#define ENOSYS 38

#define FMODE_WRITE 2
#define O_TRUNC 01000
#define PFA_NO_NEW_PRIVS 0
#define STORAGE_CREATE 1

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6

// System calls on x86-64.
enum {
	OPEN = 2,
	SOCKET = 41,
	CONNECT = 42,
	EXECVE = 59,
	CREAT = 85,
	OPENAT = 257,
	EXECVEAT = 322,
	CLONE3 = 435,
	OPENAT2 = 437,
};

// ------------------------------------------- set before the programs are loaded

const volatile u64 CGROUP = 0;
// The one address that may be connected to, in network byte order. Port 0
// means none.
const volatile u32 PROXY_PORT = 0;
const volatile u32 PROXY_V4 = 0;
const volatile u32 PROXY_V6[4] = {};

// ----------------------------------------------------------------------- maps

#define PREFIX 256
#define PATH_MAX 4096

struct {
	int (*type)[LPM_TRIE];
	int (*key_size)[4 + PREFIX];
	int (*value_size)[1];
	int (*max_entries)[1024];
	int (*map_flags)[1]; // entries are allocated when they are added
} GRANTS SEC(".maps");

// What one thread is opening. `bits` and the start of `path` together are the
// key for GRANTS.
struct scratch {
	u32 bits;
	char path[PATH_MAX];
	u32 refused;
};

struct {
	int (*type)[TASK_STORAGE];
	int (*map_flags)[1];
	int *key;
	struct scratch *value;
} SCRATCH SEC(".maps");

struct denial {
	u32 pid;
	u32 call;
	u32 error;
	u16 family;
	u16 port;
	u8 address[16];
	char comm[16];
	char path[PREFIX];
};

struct {
	int (*type)[RINGBUF];
	int (*max_entries)[1 << 20];
} DENIALS SEC(".maps");

// Denials that found the ring full.
struct {
	int (*type)[ARRAY];
	int (*max_entries)[1];
	u32 *key;
	u64 *value;
} LOST SEC(".maps");

// ---------------------------------------------------------------------- files

// The sandbox sets itself up with more rights than the program gets, and sets
// this flag when it is done. It is inherited and cannot be taken back.
static inline int confined(struct task_struct *task)
{
	return current_cgroup_id() == CGROUP && task->atomic_flags & (1 << PFA_NO_NEW_PRIVS);
}

// 0, 1 (read) or 2 (read and write) for the path in `s`, which is `length`
// bytes with its final NUL. Grants end in a slash, so the path needs one too,
// or `/srv/a` would cover `/srv/ab`.
static inline int granted(struct scratch *s, long length)
{
	if (length <= 0 || length > PATH_MAX)
		return 0;
	u32 end = (u32)(length - 1) & (PATH_MAX - 1);
	s->path[end] = '/';
	s->bits = (length < PREFIX ? length : PREFIX) * 8;
	u8 *access = lookup(&GRANTS, &s->bits);
	s->path[end] = 0;
	return access ? *access : 0;
}

// 0 if this thread may use `path`, for writing if `needed` is 2.
static inline int judge(struct path *path, int needed)
{
	struct task_struct *task = current_task();

	if (!confined(task))
		return 0;
	struct scratch *s = task_storage(&SCRATCH, task, 0, STORAGE_CREATE);
	if (!s)
		return -EACCES;
	long length = d_path(path, s->path, PATH_MAX);
	if (length <= 0)
		s->path[0] = 0;
	// A pipe or another object that was never in a directory.
	if (length > 0 && s->path[0] != '/')
		return 0;
	if (granted(s, length) >= needed)
		return 0;
	s->refused = 1;
	return -EACCES;
}

SEC("lsm/file_open")
int file_open(u64 *ctx)
{
	struct file *file = (void *)ctx[0];

	return judge(&file->f_path, file->f_mode & FMODE_WRITE || file->f_flags & O_TRUNC ? 2 : 1);
}

// A file that is not granted must not be moved to where it would be, nor be
// changed without being opened. The first argument is the file, or the
// directory with the entry that changes. Creating an empty file has no such
// rule: the kernel does not let programs on that hook look up a path.
#define CHANGE(hook)                                  \
	SEC("lsm/" #hook)                             \
	int hook(u64 *ctx)                            \
	{                                             \
		return judge((struct path *)ctx[0], 2); \
	}

CHANGE(path_truncate)
CHANGE(path_chmod)
CHANGE(path_chown)
CHANGE(path_unlink)
CHANGE(path_rmdir)
CHANGE(path_mkdir)
CHANGE(path_symlink)

SEC("lsm/path_rename")
int path_rename(u64 *ctx)
{
	int refused = judge((struct path *)ctx[0], 2);

	return refused ? refused : judge((struct path *)ctx[2], 2);
}

// The kernel does not say here which path the old name has. Programs copy the
// file when they are told that it lies on another device.
SEC("lsm/path_link")
int path_link(u64 *ctx)
{
	struct dentry *old = (void *)ctx[0];
	struct path *directory = (void *)ctx[1];

	if (confined(current_task()) && old->d_parent != directory->dentry)
		return -EXDEV;
	return judge(directory, 2);
}

// -------------------------------------------------------------------- network

// Only TCP has a hook on every way to connect it.
SEC("cgroup/sock_create")
int sock_create(struct bpf_sock *sock)
{
	return PROXY_PORT && sock->protocol == IPPROTO_TCP;
}

// The relay inside the sandbox listens on the loopback address.
static inline int is_proxy(u32 ip, u32 port)
{
	return PROXY_PORT && port == PROXY_PORT &&
	       ((PROXY_V4 && ip == PROXY_V4) || ip == __builtin_bswap32(0x7f000001));
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *to)
{
	return is_proxy(to->user_ip4, to->user_port);
}

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *to)
{
	u32 a = to->user_ip6[0], b = to->user_ip6[1], c = to->user_ip6[2], d = to->user_ip6[3];

	// An IPv4 address in IPv6 form.
	if (!a && !b && c == __builtin_bswap32(0xffff))
		return is_proxy(d, to->user_port);
	return PROXY_PORT && to->user_port == PROXY_PORT && !PROXY_V4 && a == PROXY_V6[0] &&
	       b == PROXY_V6[1] && c == PROXY_V6[2] && d == PROXY_V6[3];
}

// -------------------------------------------------------------------- reports

// Sees what was refused no matter which layer did it: the rules above, Landlock,
// the system call filter, or a path that does not exist in the sandbox. It
// decides nothing. The path is the resolved one if a rule above refused it, and
// otherwise what the program asked for.
SEC("tp_btf/sys_exit")
int sys_exit(u64 *ctx)
{
	struct pt_regs *regs = (void *)ctx[0];
	long error = -(long)ctx[1];

	if (error != EPERM && error != ENOENT && error != EACCES && error != EROFS &&
	    error != ENOSYS)
		return 0;
	struct task_struct *task = current_task();
	if (!confined(task))
		return 0;
	struct scratch *s = task_storage(&SCRATCH, task, 0, STORAGE_CREATE);
	if (!s)
		return 0;

	u32 call = regs->orig_ax;
	const char *path = 0;
	if (call == OPEN || call == CREAT || call == EXECVE)
		path = (void *)regs->di;
	else if (call == OPENAT || call == OPENAT2 || call == EXECVEAT)
		path = (void *)regs->si;

	int refused = s->refused;
	s->refused = 0;
	if (!refused) {
		s->path[0] = 0;
		long length = path ? read_user_string(s->path, PATH_MAX, path) : 0;
		// Programs look for files that are not there all the time. It is a
		// denial if the path lies outside of what was granted.
		if (error == ENOENT && (s->path[0] != '/' || granted(s, length)))
			return 0;
		// The filter hides this call so that programs use the older one.
		if (error == ENOSYS && call == CLONE3)
			return 0;
	}

	struct denial *d = reserve(&DENIALS, sizeof(*d), 0);
	if (!d) {
		u32 zero = 0;
		u64 *lost = lookup(&LOST, &zero);
		if (lost)
			__sync_fetch_and_add(lost, 1);
		return 0;
	}
	__builtin_memset(d, 0, sizeof(*d));
	d->pid = current_pid_tgid() >> 32;
	d->call = call;
	d->error = error;
	current_comm(d->comm, sizeof(d->comm));
	if (call == SOCKET) {
		d->family = regs->di;
	} else if (call == CONNECT) {
		const char *to = (void *)regs->si;
		read_user(&d->family, 2, to);
		if (d->family == AF_INET || d->family == AF_INET6)
			read_user(&d->port, 2, to + 2);
		if (d->family == AF_INET)
			read_user(d->address, 4, to + 4);
		else if (d->family == AF_INET6)
			read_user(d->address, 16, to + 8);
		else if (d->family == AF_UNIX)
			read_user_string(d->path, sizeof(d->path), to + 2);
	} else {
		read_kernel_string(d->path, sizeof(d->path), s->path);
	}
	submit(d, 0);
	return 0;
}
