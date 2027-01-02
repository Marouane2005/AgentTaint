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

struct inode {
	u16 i_mode;
} KERNEL;

struct hlist_bl_node {
	struct hlist_bl_node **pprev;
} KERNEL;

struct qstr {
	u32 len;
	const char *name;
} KERNEL;

struct dentry {
	struct hlist_bl_node d_hash;
	struct dentry *d_parent;
	struct qstr d_name;
	struct inode *d_inode;
} KERNEL;

struct vfsmount {
	struct dentry *mnt_root;
} KERNEL;

struct mount {
	struct mount *mnt_parent;
	struct dentry *mnt_mountpoint;
	struct vfsmount mnt;
} KERNEL;

struct path {
	struct vfsmount *mnt;
	struct dentry *dentry;
} KERNEL;

struct fs_struct {
	struct path root;
} KERNEL;

struct file {
	u32 f_mode;
	u32 f_flags;
	struct path f_path;
} KERNEL;

struct linux_binprm {
	struct file *file;
} KERNEL;

struct task_struct {
	unsigned long atomic_flags;
	struct fs_struct *fs;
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

enum { ARRAY = 2, PERCPU_ARRAY = 6, LPM_TRIE = 11, RINGBUF = 27, TASK_STORAGE = 29 };

static void *(*lookup)(void *map, const void *key) = (void *)1;
static u64 (*current_pid_tgid)(void) = (void *)14;
static long (*current_comm)(void *buffer, u32 size) = (void *)16;
static u64 (*current_cgroup_id)(void) = (void *)80;
static long (*read_user)(void *to, u32 size, const void *from) = (void *)112;
static long (*read_kernel)(void *to, u32 size, const void *from) = (void *)113;
static long (*read_user_string)(void *to, u32 size, const void *from) = (void *)114;
static long (*read_kernel_string)(void *to, u32 size, const void *from) = (void *)115;
static void *(*reserve)(void *ring, u64 size, u64 flags) = (void *)131;
static void (*submit)(void *record, u64 flags) = (void *)132;
static long (*d_path)(struct path *path, char *buffer, u32 size) = (void *)147;
static void *(*task_storage)(void *map, struct task_struct *task, void *value,
			     u64 flags) = (void *)156;
static struct task_struct *(*current_task)(void) = (void *)158;
// Since Linux 5.17, so only used with a policy.
static long (*repeat)(u32 times, void *body, void *context, u64 flags) = (void *)181;

#define EPERM 1
#define ENOENT 2
#define EACCES 13
#define EXDEV 18
#define EROFS 30
#define ENOSYS 38

#define FMODE_READ 1
#define FMODE_WRITE 2
#define O_TRUNC 01000
#define RENAME_EXCHANGE 2
#define S_IFMT 0170000
#define S_IFDIR 0040000
#define PFA_NO_NEW_PRIVS 0
#define STORAGE_CREATE 1

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6

// System calls on x86-64.
enum {
	OPEN = 2,
	STAT = 4,
	LSTAT = 6,
	SOCKET = 41,
	CONNECT = 42,
	EXECVE = 59,
	CREAT = 85,
	OPENAT = 257,
	NEWFSTATAT = 262,
	EXECVEAT = 322,
	STATX = 332,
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
// Whether there are rules of a policy. If not, the kernel leaves out all that
// belongs to them when it loads a program. If there are, what cannot be found
// is refused.
const volatile u32 RULED = 0;

// ----------------------------------------------------------------------- maps

#define PREFIX 256
#define PATH_MAX 4096
#define NAME_MAX 255

struct {
	int (*type)[LPM_TRIE];
	int (*key_size)[4 + PREFIX];
	int (*value_size)[1];
	int (*max_entries)[1024];
	int (*map_flags)[1]; // entries are allocated when they are added
} GRANTS SEC(".maps");

// The rules of a policy that the kernel decides, as `policy-backend-ebpf`
// compiles them. The value is the number of the rule that refuses, or 0. For
// every question there is an entry. A slot holds one version of the rules,
// complete before ACTIVE names it.
#define QUESTION 254
struct question {
	u32 bits;
	u8 slot;
	u8 class;
	char text[QUESTION];
};

// What is asked. The same numbers as in `policy-backend-ebpf`.
enum {
	READ = 1,
	WRITE = 2,
	RUN = 4,
	CONNECTION = 8,
	BELOW_READ = 16,
	BELOW_WRITE = 32,
	// Not asked about: says that the version is there, even without rules.
	LOADED = 64,
};
enum { BOTH = 1, ADDRESS = 2, PORT = 3, OTHER = 4, EVERY = 5 };

struct {
	int (*type)[LPM_TRIE];
	struct question *key;
	u32 *value;
	int (*max_entries)[3 * 4096]; // three versions, see `overtaken`
	int (*map_flags)[1];
} RULES SEC(".maps");

// The slot that counts. One byte, because nothing longer is sure to be written
// in one step. 0 until the first version is there.
struct {
	int (*type)[ARRAY];
	int (*max_entries)[1];
	u32 *key;
	u8 *value;
} ACTIVE SEC(".maps");

// By slot: LOADED, and the classes that have rules.
struct {
	int (*type)[ARRAY];
	int (*max_entries)[256];
	u32 *key;
	u8 *value;
} CLASSES SEC(".maps");

// What one thread is opening. `bits` and the start of `path` together are the
// key for GRANTS.
struct scratch {
	u32 bits;
	char path[PATH_MAX];
	u32 refused;
	// The rule that refused it, if it was one.
	u32 rule;
	u32 slot;
	struct question question;
	// For `entry_path`: where it is, where it ends, and the path so far, which
	// is written from its end.
	struct dentry *entry, *root;
	struct vfsmount *mnt, *root_mnt;
	u32 at, is_whole;
};

// Kernel 7 allocates task storage with kmalloc_nolock, which cannot hold more
// than 8 KiB. The path walk needs a second PATH_MAX buffer, and keeping both
// in the task made every allocation fail. A failed allocation refuses the open,
// so a granted file such as /etc/passwd came back as permission denied.
_Static_assert(sizeof(struct scratch) <= 6144, "task storage must fit in 8 KiB");

struct {
	int (*type)[TASK_STORAGE];
	int (*map_flags)[1];
	int *key;
	struct scratch *value;
} SCRATCH SEC(".maps");

// One walk buffer per processor. The programs that use it cannot sleep, so
// another thread cannot take the buffer before the walk has copied the path.
struct {
	int (*type)[PERCPU_ARRAY];
	int (*max_entries)[1];
	u32 *key;
	char (*value)[PATH_MAX + NAME_MAX + 1];
} WALK SEC(".maps");

static inline char *walk_buffer(void)
{
	u32 zero = 0;

	return lookup(&WALK, &zero);
}

struct denial {
	u32 pid;
	u32 call;
	u32 error;
	u32 rule;
	u32 slot;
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

// The last file a confined thread opened, and whether that open was refused.
// The ring buffer is not the only place this is kept: the setup check reads it
// when a granted file fails and the ring has nothing.
struct {
	int (*type)[ARRAY];
	int (*max_entries)[1];
	u32 *key;
	char (*value)[PREFIX];
} LAST_PATH SEC(".maps");

struct {
	int (*type)[ARRAY];
	int (*max_entries)[1];
	u32 *key;
	u64 *value;
} LAST_META SEC(".maps");

// --------------------------------------------------------- rules of a policy

static inline u8 active(void)
{
	u32 zero = 0;
	volatile u8 *slot = lookup(&ACTIVE, &zero);

	return slot ? *slot : 0;
}

static inline u32 present(u8 slot)
{
	u32 key = slot;
	volatile u8 *classes = slot ? lookup(&CLASSES, &key) : 0;

	return classes ? *classes : 0;
}

// Whether the rules of `slot` may have been taken away while they were read.
// That happens only after a second newer version is active, so an answer from
// the version before the active one is still a whole one.
static inline int overtaken(u8 slot)
{
	return (u8)(active() - slot) > 1;
}
#define TRIES 4

// Not the number of a rule, but refused like one.
#define MISSING 0xffffffff

// The number of the rule that refuses it, or 0.
static inline u32 answer(struct question *q, u8 slot, u8 class, u32 size)
{
	q->slot = slot;
	q->class = class;
	q->bits = (2 + size) * 8;
	u32 *rule = lookup(&RULES, q);

	return rule ? *rule : MISSING;
}

// Whether no rule is about `classes`. That a version is missing is not no.
static inline int is_free(u32 classes)
{
	u32 there = present(active());

	return there & LOADED && !(there & classes);
}

static inline int refuse(struct scratch *s, u32 rule, u8 slot)
{
	s->refused = 1;
	s->rule = rule == MISSING ? 0 : rule;
	s->slot = slot;
	return -EACCES;
}

// -EACCES if a rule in one of `classes` refuses the path in `s`, which is `length`
// bytes with its final NUL.
static __attribute__((noinline)) int by_path(struct scratch *s, long length, u32 classes)
{
	struct question *q = &s->question;

	if (length <= 1 || length > PATH_MAX)
		return refuse(s, 0, 0);
	u32 end = length - 1, size = QUESTION;
	read_kernel(q->text, QUESTION, s->path);
	// One slash ends a folder, and two end a path that is meant exactly.
	if (end <= QUESTION - 2) {
		// Write both slashes through one pointer. Indexing the second slash
		// from `length` lets the compiler drop the bound the check just made.
		char *slash = &q->text[end];

		slash[0] = '/';
		slash[1] = '/';
		size = end + 2;
	}
	for (int try = 0; try < TRIES; try++) {
		u8 slot = active();
		u32 there = present(slot), rule = there & LOADED ? 0 : MISSING;

		for (u32 class = READ; class <= BELOW_WRITE && !rule; class <<= 1) {
			if (classes & there & class)
				rule = answer(q, slot, class, size);
		}
		if (!overtaken(slot))
			return rule ? refuse(s, rule, slot) : 0;
	}
	return refuse(s, 0, 0);
}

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

static inline int is_gone(struct dentry *entry)
{
	return !entry->d_hash.pprev && entry->d_parent != entry;
}

static inline long entry_path(struct scratch *s, struct path *directory, struct dentry *entry,
			      struct fs_struct *fs);

// `d_path` writes the name. A kernel whose helper prototype does not say that
// can leave the verifier treating the old bytes as still present, and the
// grant check then compares a name the helper never wrote. Reading the buffer
// back through a helper makes those bytes the ones that are compared.
static inline long path_name(struct scratch *s, struct path *path)
{
	long length = d_path(path, s->path, PATH_MAX);

	char *walk = walk_buffer();

	if (length <= 0 || !walk)
		return length;
	if (read_kernel_string(walk, PATH_MAX, s->path) <= 0)
		return length;
	return read_kernel_string(s->path, PATH_MAX, walk);
}

// 0 if this thread may use `path`, for writing if `needed` is 2, and no rule in
// `classes` refuses it.
static inline int judge(struct path *path, int needed, u32 classes)
{
	struct task_struct *task = current_task();

	if (!confined(task))
		return 0;
	struct scratch *s = task_storage(&SCRATCH, task, 0, STORAGE_CREATE);
	if (!s)
		return -EACCES;
	// The kernel adds " (deleted)" to the path of a file that has none any more.
	// Another thread can remove it at any time, and the rules must not take one
	// name for another then.
	int gone = is_gone(path->dentry);
	// `d_path` is the name the grants were written for, and the only source of
	// the " (deleted)" suffix the rules strip below. Walking the mount tree is
	// the fallback when that name is missing or matches no grant: inside the
	// process root the helper can fail, and a walk that stops at a mount can
	// drop the mount's own name.
	long length = path_name(s, path);
	if (RULED && is_gone(path->dentry) != gone) {
		gone = !gone;
		length = path_name(s, path);
		if (is_gone(path->dentry) != gone)
			length = 0;
	}
	if ((!RULED || !gone) &&
	    (length <= 0 || (s->path[0] == '/' && granted(s, length) < needed))) {
		long walked = entry_path(s, path, path->dentry, task->fs);

		if (walked > 0)
			length = walked;
	}
	if (length <= 0)
		s->path[0] = 0;
	// A pipe or another object that was never in a directory.
	if (length > 0 && s->path[0] != '/')
		return 0;
	if (granted(s, length) < needed)
		return refuse(s, 0, 0);
	if (!RULED || !classes || is_free(classes))
		return 0;
	return by_path(s, gone ? length - 10 : length, classes);
}

#define FETCH(to, from) read_kernel(&(to), sizeof(to), &(from))
// Folders and mounts above a file. No path has more names than this.
#define DEPTH (PATH_MAX / 2 + 256)

struct walk {
	struct scratch *s;
};

// Goes one step up. Everything is kept in `s`, because the verifier would try
// every place that a value on the stack can have.
static long step_up(u64 step, struct walk *walk)
{
	struct scratch *s = walk->s;
	struct dentry *entry = s->entry, *top = 0, *parent = 0;
	struct vfsmount *mnt = s->mnt;
	char *path = walk_buffer();
	u32 name_length = 0;
	const char *name = 0;

	if (!path)
		return 1;

	(void)step;
	if (entry == s->root && mnt == s->root_mnt)
		goto whole;
	FETCH(top, mnt->mnt_root);
	if (entry == top) {
		struct mount *here = (void *)mnt - __builtin_preserve_field_info(
							   ((struct mount *)0)->mnt, 0);
		struct mount *above = 0;

		FETCH(above, here->mnt_parent);
		if (above == here)
			goto whole;
		FETCH(s->entry, here->mnt_mountpoint);
		s->mnt = &above->mnt;
		return 0;
	}
	FETCH(parent, entry->d_parent);
	if (parent == entry)
		goto whole;
	FETCH(name_length, entry->d_name.len);
	FETCH(name, entry->d_name.name);
	// 64 bits, or the verifier loses what it knows in the conversions.
	u64 at = s->at, length = name_length;
	if (!parent || !length || length > NAME_MAX || at >= PATH_MAX || at <= length)
		return 1;
	at -= length + 1;
	// Or the compiler works them out again below, where the verifier does not
	// know that they were checked.
	__asm__ volatile("" : "+r"(at), "+r"(length));
	if (at >= PATH_MAX || length > NAME_MAX)
		return 1;
	path[at] = '/';
	if (read_kernel(&path[at + 1], length, name))
		return 1;
	s->at = at;
	s->entry = parent;
	return 0;
whole:
	s->is_whole = 1;
	return 1;
}

// Writes the path of an entry in `directory` to `s`, also of one that does not
// exist yet, and returns its length like `d_path`, or 0 if it cannot be told.
// Not every hook may call `d_path`, and none has the `struct path` of an entry.
static inline long entry_path(struct scratch *s, struct path *directory, struct dentry *entry,
			      struct fs_struct *fs)
{
	struct walk walk = { s };
	char *path = walk_buffer();

	if (!path)
		return 0;
	s->entry = entry;
	s->mnt = directory->mnt;
	FETCH(s->root, fs->root.dentry);
	FETCH(s->root_mnt, fs->root.mnt);
	s->is_whole = 0;
	s->at = PATH_MAX - 1;
	path[PATH_MAX - 1] = 0;
	repeat(DEPTH, step_up, &walk, 0);
	u32 at = s->at;
	if (!s->is_whole || at >= PATH_MAX)
		return 0;
	return read_kernel_string(s->path, PATH_MAX, &path[at]);
}

// The same as `judge`, for the rules only, and for an entry of a directory.
static inline int judge_entry(struct path *directory, struct dentry *entry, u32 classes)
{
	struct task_struct *task = current_task();

	if (!RULED || !confined(task) || is_free(classes))
		return 0;
	struct scratch *s = task_storage(&SCRATCH, task, 0, STORAGE_CREATE);
	if (!s)
		return -EACCES;
	return by_path(s, entry_path(s, directory, entry, task->fs), classes);
}

// An entry that does not exist yet has no inode. The verifier of some kernels
// believes that there always is one: it lets a plain read through, which then
// crashes the machine, and removes a comparison with 0. The helper cannot fault.
static inline int is_directory(struct dentry *entry)
{
	struct inode *inode = 0;
	u16 mode = 0;

	FETCH(inode, entry->d_inode);
	FETCH(mode, inode->i_mode);
	return (mode & S_IFMT) == S_IFDIR;
}

// sys_exit is what normally records a refusal. On some kernels that tracepoint
// does not run for a confined thread, and the path that was refused is then
// lost. Recording it here keeps the setup check able to name the file.
static inline void report_open(void)
{
	struct task_struct *task = current_task();
	struct scratch *s = task_storage(&SCRATCH, task, 0, STORAGE_CREATE);
	struct denial *d;

	if (!s)
		return;
	d = reserve(&DENIALS, sizeof(*d), 0);
	if (!d) {
		u32 zero = 0;
		u64 *lost = lookup(&LOST, &zero);

		if (lost)
			__sync_fetch_and_add(lost, 1);
		return;
	}
	__builtin_memset(d, 0, sizeof(*d));
	d->pid = current_pid_tgid() >> 32;
	d->call = OPENAT;
	d->error = EACCES;
	d->rule = s->rule;
	d->slot = s->slot;
	current_comm(d->comm, sizeof(d->comm));
	read_kernel_string(d->path, sizeof(d->path), s->path);
	submit(d, 0);
}

static inline void remember_open(int refused)
{
	struct task_struct *task = current_task();
	struct scratch *s;
	char *path;
	u64 *meta;
	u32 zero = 0;

	if (!confined(task))
		return;
	s = task_storage(&SCRATCH, task, 0, STORAGE_CREATE);
	path = lookup(&LAST_PATH, &zero);
	meta = lookup(&LAST_META, &zero);
	if (!s || !path || !meta)
		return;
	read_kernel_string(path, PREFIX, s->path);
	*meta += 1;
	if (refused)
		*meta |= 1ULL << 32;
	else
		*meta &= ~(1ULL << 32);
}

SEC("lsm/file_open")
int file_open(u64 *ctx)
{
	struct file *file = (void *)ctx[0];

	int writes = file->f_mode & FMODE_WRITE || file->f_flags & O_TRUNC;
	int reads = file->f_mode & FMODE_READ || !writes;
	int refused = judge(&file->f_path, writes ? 2 : 1, (writes ? WRITE : 0) | (reads ? READ : 0));

	remember_open(refused);
	if (refused)
		report_open();
	return refused;
}

// A file that is not granted must not be moved to where it would be, nor be
// changed without being opened. The first argument is the file.
#define CHANGE(hook)                                           \
	SEC("lsm/" #hook)                                      \
	int hook(u64 *ctx)                                     \
	{                                                      \
		return judge((struct path *)ctx[0], 2, WRITE); \
	}

CHANGE(path_truncate)
CHANGE(path_chmod)
CHANGE(path_chown)

// The first argument is the directory, the second the entry that changes.
#define CHANGE_ENTRY(hook)                                                       \
	SEC("lsm/" #hook)                                                        \
	int hook(u64 *ctx)                                                       \
	{                                                                        \
		struct path *directory = (void *)ctx[0];                         \
		int refused = judge(directory, 2, 0);                            \
                                                                                 \
		return refused ? refused :                                       \
				 judge_entry(directory, (void *)ctx[1], WRITE); \
	}

CHANGE_ENTRY(path_unlink)
CHANGE_ENTRY(path_rmdir)
CHANGE_ENTRY(path_mkdir)
CHANGE_ENTRY(path_symlink)

// Creating a file. Grants are not checked: the kernel does not let programs on
// this hook call `d_path`. Opening the new file is refused then.
SEC("lsm/path_mknod")
int path_mknod(u64 *ctx)
{
	return judge_entry((struct path *)ctx[0], (void *)ctx[1], WRITE);
}

// Under its new name, a file could be read and written as if no rule was there,
// so moving it counts as both, for a folder also for all that is in it.
static inline int moves(u64 *ctx, u32 flags)
{
	struct path *from = (void *)ctx[0], *to = (void *)ctx[2];
	struct dentry *old = (void *)ctx[1], *new = (void *)ctx[3];
	int refused = judge(from, 2, 0);

	if (!refused)
		refused = judge(to, 2, 0);
	// All of the host comes here, not only the sandbox.
	if (refused || !RULED || !confined(current_task()))
		return refused;
	u32 taken = READ | WRITE, replaced = WRITE;
	if (is_directory(old) || is_directory(new)) {
		taken |= BELOW_READ | BELOW_WRITE;
		replaced |= BELOW_WRITE;
	}
	refused = judge_entry(from, old, taken);
	return refused ? refused : judge_entry(to, new, flags & RENAME_EXCHANGE ? taken : replaced);
}

// Only one of these two is loaded. Older kernels have no flags here and ask a
// second time, the other way round, when two files change places.
SEC("lsm/path_rename")
int path_rename(u64 *ctx)
{
	return moves(ctx, ctx[4]);
}

SEC("lsm/path_rename")
int path_rename_old(u64 *ctx)
{
	return moves(ctx, 0);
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
	int refused = judge(directory, 2, 0);
	if (!refused)
		refused = judge_entry(directory, old, READ | WRITE);
	return refused ? refused : judge_entry(directory, (void *)ctx[2], WRITE);
}

// Also asked for the interpreter of a script.
SEC("lsm/bprm_check_security")
int bprm_check_security(u64 *ctx)
{
	struct linux_binprm *program = (void *)ctx[0];

	return judge(&program->file->f_path, 0, RUN);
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

static inline int is_proxy6(u32 a, u32 b, u32 c, u32 d, u32 port)
{
	// An IPv4 address in IPv6 form.
	if (!a && !b && c == __builtin_bswap32(0xffff))
		return is_proxy(d, port);
	return PROXY_PORT && port == PROXY_PORT && !PROXY_V4 && a == PROXY_V6[0] &&
	       b == PROXY_V6[1] && c == PROXY_V6[2] && d == PROXY_V6[3];
}

// Behind the proxy, the gateway decides on every request. So a rule counts for
// it only if it refuses all connections.
static inline int cut_off(void)
{
	struct question q;

	if (!RULED || is_free(CONNECTION))
		return 0;
	__builtin_memset(&q, 0, sizeof(q));
	q.text[0] = EVERY;
	for (int try = 0; try < TRIES; try++) {
		u8 slot = active();
		u32 there = present(slot);
		int refused = there & LOADED ? there & CONNECTION && answer(&q, slot, CONNECTION, 1) : 1;

		if (!overtaken(slot))
			return refused;
	}
	return 1;
}

SEC("cgroup/connect4")
int connect4(struct bpf_sock_addr *to)
{
	return is_proxy(to->user_ip4, to->user_port) && !cut_off();
}

SEC("cgroup/connect6")
int connect6(struct bpf_sock_addr *to)
{
	return is_proxy6(to->user_ip6[0], to->user_ip6[1], to->user_ip6[2], to->user_ip6[3],
			 to->user_port) &&
	       !cut_off();
}

// The rule that refuses the address and port in the question's text.
static inline u32 by_address(struct question *q, u8 slot, int proxy)
{
	u32 there = present(slot), rule;

	if (!(there & LOADED))
		return MISSING;
	if (!(there & CONNECTION))
		return 0;
	if (proxy) {
		q->text[0] = EVERY;
		return answer(q, slot, CONNECTION, 1);
	}
	// The address follows the kind, and the port the address.
	q->text[0] = BOTH;
	rule = answer(q, slot, CONNECTION, 1 + 16 + 2);
	if (rule == MISSING) {
		q->text[0] = ADDRESS;
		rule = answer(q, slot, CONNECTION, 1 + 16);
	}
	if (rule == MISSING) {
		char first = q->text[1], second = q->text[2];

		q->text[0] = PORT;
		q->text[1] = q->text[17];
		q->text[2] = q->text[18];
		rule = answer(q, slot, CONNECTION, 1 + 2);
		q->text[1] = first;
		q->text[2] = second;
	}
	if (rule == MISSING) {
		q->text[0] = OTHER;
		rule = answer(q, slot, CONNECTION, 1);
	}
	return rule;
}

// `connect` comes here first, and only here can a rule be told apart from the
// spec. What gets to a connection in another way meets the two programs above.
SEC("lsm/socket_connect")
int socket_connect(u64 *ctx)
{
	const char *address = (void *)ctx[1];
	struct task_struct *task = current_task();
	u16 family = 0, port = 0;
	u32 ip[4] = {};

	if (!confined(task) || is_free(CONNECTION))
		return 0;
	read_kernel(&family, sizeof(family), address);
	read_kernel(&port, sizeof(port), address + 2);
	if (family == AF_INET) {
		ip[2] = __builtin_bswap32(0xffff);
		read_kernel(&ip[3], 4, address + 4);
	} else if (family == AF_INET6) {
		read_kernel(ip, sizeof(ip), address + 8);
	} else {
		return 0;
	}
	struct scratch *s = task_storage(&SCRATCH, task, 0, STORAGE_CREATE);
	if (!s)
		return -EACCES;
	int proxy = is_proxy6(ip[0], ip[1], ip[2], ip[3], port);
	// The address of no machine is this one.
	if (!ip[0] && !ip[1] && !ip[3]) {
		if (ip[2] == __builtin_bswap32(0xffff))
			ip[3] = __builtin_bswap32(0x7f000001);
		else if (!ip[2])
			ip[3] = __builtin_bswap32(1);
	}
	struct question *q = &s->question;
	__builtin_memcpy(&q->text[1], ip, sizeof(ip));
	__builtin_memcpy(&q->text[17], &port, sizeof(port));
	for (int try = 0; try < TRIES; try++) {
		u8 slot = active();
		u32 rule = by_address(q, slot, proxy);

		if (!overtaken(slot))
			return rule ? refuse(s, rule, slot) : 0;
	}
	return refuse(s, 0, 0);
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
	// A missing file is often found by a stat before any open. uutils cat does
	// that, and reports the failed stat without opening the path.
	if (call == OPEN || call == CREAT || call == EXECVE || call == STAT || call == LSTAT)
		path = (void *)regs->di;
	else if (call == OPENAT || call == OPENAT2 || call == EXECVEAT || call == NEWFSTATAT ||
		 call == STATX)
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
	d->rule = refused ? s->rule : 0;
	d->slot = refused ? s->slot : 0;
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
