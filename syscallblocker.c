/*
 * POC LKM: Syscall Blocker using ftrace
 * Hooks __x64_sys_unlink, __x64_sys_rmdir, __x64_sys_rename.
 * Blocks non-permitted PIDs by sleeping in a wait queue.
 * Permitted PIDs managed via /proc/syscallblocker/permitted
 * (write PID to add; read to list).
 *
 * Compile: make
 * Load: insmod syscallblocker.ko
 * Add PID: echo 1234 > /proc/syscallblocker/permitted
 * Test: In a non-permitted process, try 'rm file' (will hang until permitted).
 * Unload: rmmod syscallblocker (wakes all waiters).
 *
 * Assumptions: CONFIG_FUNCTION_TRACER=y, CONFIG_KPROBES=y, CONFIG_KALLSYMS=y.
 * Compatible with RHEL 9 (kernel 5.14) - uses kprobe for symbol resolution.
 * Warnings: Can deadlock if misused; for POC only.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/version.h>
#include <linux/ftrace.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>  // For signal_pending
#include <linux/slab.h>
#include <linux/string.h>       // For strstrip
#include <linux/kprobes.h>
#include <linux/delay.h>        // For msleep
#include <linux/fs.h>           // For getname/putname
#include <linux/namei.h>        // For VFS operations
#include <linux/dcache.h>       // For dentry operations
#include <asm/ptrace.h>         // For pt_regs

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,11,0)
#include <linux/ftrace.h>       // For ftrace_regs
#endif

#define HOOKS_COUNT 6

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);

static kallsyms_lookup_name_t kallsyms_lookup_name_ptr = NULL;

struct ftrace_hook {
	const char *name;
	void *hook, *orig;
};

struct permitted_pid {
	pid_t pid;
	struct list_head list;
};

static LIST_HEAD(permitted_list);
static spinlock_t permitted_lock;
static DECLARE_WAIT_QUEUE_HEAD(block_waitq);
static bool module_exiting = false;  // Flag to bypass hooks during unload

/* Define a task flag bit to mark processes that just became permitted and should pass through on retry */
#define PF_SYSCALL_BYPASS 0x80000000  /* Use an unused bit in task->flags */

/* Forward declarations */
static asmlinkage long hooked_unlink(const struct pt_regs *regs);
static asmlinkage long hooked_unlinkat(const struct pt_regs *regs);
static asmlinkage long hooked_rmdir(const struct pt_regs *regs);
static asmlinkage long hooked_rename(const struct pt_regs *regs);
static asmlinkage long hooked_renameat(const struct pt_regs *regs);
static asmlinkage long hooked_renameat2(const struct pt_regs *regs);
static ssize_t permitted_read(struct file *file, char __user *ubuf, size_t count, loff_t *ppos);
static ssize_t permitted_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos);
static unsigned long my_kallsyms_lookup_name(const char *name);

/* Kprobe for resolving kallsyms_lookup_name */
static struct kprobe kp = {
	.symbol_name = "kallsyms_lookup_name",
};

static int __init resolve_kallsyms(void)
{
	int ret;

	ret = register_kprobe(&kp);
	if (ret < 0) {
		printk(KERN_ERR "syscallblocker: Failed to register kprobe on kallsyms_lookup_name: %d\n", ret);
		return ret;
	}

	kallsyms_lookup_name_ptr = (kallsyms_lookup_name_t) kp.addr;
	unregister_kprobe(&kp);

	if (!kallsyms_lookup_name_ptr) {
		printk(KERN_ERR "syscallblocker: Failed to resolve kallsyms_lookup_name\n");
		return -ENOENT;
	}

	return 0;
}

static struct ftrace_hook hooks[HOOKS_COUNT] = {
	{ "__x64_sys_unlink", hooked_unlink, NULL },
	{ "__x64_sys_unlinkat", hooked_unlinkat, NULL },
	{ "__x64_sys_rmdir", hooked_rmdir, NULL },
	{ "__x64_sys_rename", hooked_rename, NULL },
	{ "__x64_sys_renameat", hooked_renameat, NULL },
	{ "__x64_sys_renameat2", hooked_renameat2, NULL },
};

/* Actual syscall implementation functions (not wrappers) */
static void *real_unlinkat = NULL;
static void *real_renameat2 = NULL;

/* Kernel internal functions for filename handling */
static struct filename * (*kern_getname)(const char __user *) = NULL;
static void (*kern_putname)(struct filename *) = NULL;

/* VFS functions for actual operations */
static int (*kern_vfs_unlink)(struct user_namespace *, struct inode *, struct dentry *, struct inode **) = NULL;
static int (*kern_vfs_rename)(struct renamedata *) = NULL;

static struct proc_dir_entry *proc_dir, *proc_permitted;

static const struct proc_ops permitted_proc_ops = {
	.proc_read	= permitted_read,
	.proc_write	= permitted_write,
	.proc_lseek	= default_llseek,
};

/* Symbol lookup using resolved kallsyms_lookup_name */
static unsigned long my_kallsyms_lookup_name(const char *name)
{
	if (!kallsyms_lookup_name_ptr)
		return 0;
	return kallsyms_lookup_name_ptr(name);
}

/* Permitted PID management */
static bool is_permitted(pid_t pid)
{
	bool allowed = false;
	unsigned long flags;
	struct permitted_pid *p;

	spin_lock_irqsave(&permitted_lock, flags);
	list_for_each_entry(p, &permitted_list, list) {
		if (p->pid == 0) {  // PID 0 means all processes permitted
			allowed = true;
			break;
		}
		if (p->pid == pid) {
			allowed = true;
			break;
		}
	}
	spin_unlock_irqrestore(&permitted_lock, flags);
	return allowed;
}

static ssize_t permitted_write(struct file *file, const char __user *ubuf,
			       size_t count, loff_t *ppos)
{
	char buf[16];
	pid_t pid;
	struct permitted_pid *entry;
	int ret;
	char *trimmed;

	if (count >= sizeof(buf))
		return -EINVAL;

	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	trimmed = strstrip(buf);

	/* Check for wildcard to permit all processes */
	if (strcmp(trimmed, "*") == 0) {
		entry = kmalloc(sizeof(*entry), GFP_KERNEL);
		if (!entry)
			return -ENOMEM;
		entry->pid = 0;  // PID 0 means "permit all"
		INIT_LIST_HEAD(&entry->list);

		spin_lock(&permitted_lock);
		list_add_tail(&entry->list, &permitted_list);
		spin_unlock(&permitted_lock);

		printk(KERN_INFO "syscallblocker: [WILDCARD] All processes permitted - releasing all blocked syscalls\n");
		wake_up_all(&block_waitq);
		return count;
	}

	/* Check for '-' to disable wildcard and re-enable blocking */
	if (strcmp(trimmed, "-") == 0) {
		struct permitted_pid *tmp;
		int removed = 0;

		spin_lock(&permitted_lock);
		/* Remove all wildcard entries (PID 0) */
		list_for_each_entry_safe(entry, tmp, &permitted_list, list) {
			if (entry->pid == 0) {
				list_del(&entry->list);
				kfree(entry);
				removed++;
			}
		}
		spin_unlock(&permitted_lock);

		printk(KERN_INFO "syscallblocker: [BLOCK-ALL] Wildcard disabled (removed %d entries) - blocking re-enabled\n", removed);
		return count;
	}

	ret = kstrtoint(trimmed, 10, &pid);
	if (ret)
		return ret;

	entry = kmalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return -ENOMEM;

	entry->pid = pid;
	INIT_LIST_HEAD(&entry->list);

	spin_lock(&permitted_lock);
	list_add_tail(&entry->list, &permitted_list);
	spin_unlock(&permitted_lock);

	printk(KERN_INFO "syscallblocker: Added PID %d to permitted list\n", pid);
	wake_up_all(&block_waitq);  // Wake potential waiters

	return count;
}

static ssize_t permitted_read(struct file *file, char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	char *buf;
	ssize_t len = 0;
	struct permitted_pid *p;
	unsigned long flags;
	size_t buf_size = min_t(size_t, PAGE_SIZE, count);
	bool wildcard_active = false;

	if (*ppos)
		return 0;

	buf = kmalloc(buf_size, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	spin_lock_irqsave(&permitted_lock, flags);
	
	/* Check if wildcard is active */
	list_for_each_entry(p, &permitted_list, list) {
		if (p->pid == 0) {
			wildcard_active = true;
			break;
		}
	}

	if (wildcard_active) {
		len = snprintf(buf, buf_size, "[WILDCARD ACTIVE] All processes permitted (write '-' to re-enable blocking)\n");
	} else {
		len = snprintf(buf, buf_size, "Permitted PIDs (write '*' to permit all, '-' to block all):\n");
		list_for_each_entry(p, &permitted_list, list) {
			int n;
			if (p->pid == 0) {
				continue;  // Skip wildcard in detailed list
			} else {
				n = snprintf(buf + len, buf_size - len, "%d\n", p->pid);
			}
			if (n >= buf_size - len)
				break;
			len += n;
		}
	}
	
	spin_unlock_irqrestore(&permitted_lock, flags);

	if (len) {
		if (copy_to_user(ubuf, buf, len)) {
			kfree(buf);
			return -EFAULT;
		}
		*ppos += len;
	}

	kfree(buf);
	return len;
}

/* Ftrace thunk: Redirects entry to hooked functions */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5,11,0)
static void notrace fh_thunk(unsigned long ip, unsigned long parent_ip,
			     struct ftrace_ops *ops, struct ftrace_regs *fregs)
{
	struct pt_regs *regs = ftrace_get_regs(fregs);
	int i;
	pid_t pid;

	if (!regs) {
		printk(KERN_DEBUG "syscallblocker: ftrace_get_regs returned NULL!\n");
		return;
	}

	/* If module is exiting, don't redirect */
	if (module_exiting)
		return;

	/* Check if this process is permitted */
	pid = task_pid_nr(current);
	if (is_permitted(pid)) {
		/* Process is permitted - let syscall through without hooking */
		return;
	}

	/* Not permitted - redirect to our hook which will block */
	for (i = 0; i < HOOKS_COUNT; i++) {
		if (ip == (unsigned long)hooks[i].orig) {
			printk(KERN_DEBUG "syscallblocker: Blocking PID %d (%s) on %s\n",
			       pid, current->comm, hooks[i].name);
			regs->ip = (unsigned long)hooks[i].hook;
			return;
		}
	}
}
#else
static void notrace fh_thunk(unsigned long ip, unsigned long parent_ip,
			     struct ftrace_ops *ops, struct pt_regs *regs)
{
	int i;

	for (i = 0; i < HOOKS_COUNT; i++) {
		if (ip == (unsigned long)hooks[i].orig) {
			regs->ip = (unsigned long)hooks[i].hook;
			return;
		}
	}
}
#endif

static struct ftrace_ops fh_ops = {
	.func = fh_thunk,
	.flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_IPMODIFY |
		 FTRACE_OPS_FL_RECURSION,
};

/* Hooked handlers - these only execute for non-permitted processes */
static asmlinkage long hooked_unlink(const struct pt_regs *regs)
{
	DEFINE_WAIT(wait);
	pid_t pid = task_pid_nr(current);
	asmlinkage long (*orig_unlink)(const struct pt_regs *);
	const char __user *pathname = (const char __user *)regs->di;
	char path_buf[256];
	long copied;

	if (pathname && !IS_ERR(pathname)) {
		copied = strncpy_from_user(path_buf, pathname, sizeof(path_buf) - 1);
		if (copied > 0) {
			path_buf[copied] = '\0';
		} else {
			snprintf(path_buf, sizeof(path_buf), "<error:%ld>", copied);
		}
	} else {
		strcpy(path_buf, "<null>");
	}

	printk(KERN_INFO "syscallblocker: [BLOCKED] unlink('%s') by PID %d (%s) - WAITING\n", 
	       path_buf, pid, current->comm);

	add_wait_queue(&block_waitq, &wait);
	while (!is_permitted(pid) && !module_exiting) {
		if (signal_pending(current)) {
			remove_wait_queue(&block_waitq, &wait);
			set_current_state(TASK_RUNNING);
			return -EINTR;
		}
		set_current_state(TASK_INTERRUPTIBLE);
		schedule();
		pid = task_pid_nr(current);  // Refresh PID
	}
	remove_wait_queue(&block_waitq, &wait);
	set_current_state(TASK_RUNNING);

	if (module_exiting) {
		printk(KERN_INFO "syscallblocker: [RELEASED] unlink('%s') by PID %d - module exiting\n", path_buf, pid);
		return -EINTR;
	}

	printk(KERN_INFO "syscallblocker: [PERMITTED] unlink('%s') by PID %d - executing syscall\n", path_buf, pid);
	
	/* Now call the original syscall */
	orig_unlink = (void *)hooks[0].orig;
	return orig_unlink(regs);
}

static asmlinkage long hooked_rmdir(const struct pt_regs *regs)
{
	DEFINE_WAIT(wait);
	pid_t pid = task_pid_nr(current);
	asmlinkage long (*orig_rmdir)(const struct pt_regs *);
	const char __user *pathname = (const char __user *)regs->di;
	char path_buf[256];
	long copied;

	if (pathname && !IS_ERR(pathname)) {
		copied = strncpy_from_user(path_buf, pathname, sizeof(path_buf) - 1);
		if (copied > 0) {
			path_buf[copied] = '\0';
		} else {
			snprintf(path_buf, sizeof(path_buf), "<error:%ld>", copied);
		}
	} else {
		strcpy(path_buf, "<null>");
	}

	printk(KERN_INFO "syscallblocker: [BLOCKED] rmdir('%s') by PID %d (%s) - WAITING\n", 
	       path_buf, pid, current->comm);

	add_wait_queue(&block_waitq, &wait);
	while (!is_permitted(pid) && !module_exiting) {
		if (signal_pending(current)) {
			remove_wait_queue(&block_waitq, &wait);
			set_current_state(TASK_RUNNING);
			return -EINTR;
		}
		set_current_state(TASK_INTERRUPTIBLE);
		schedule();
		pid = task_pid_nr(current);
	}
	remove_wait_queue(&block_waitq, &wait);
	set_current_state(TASK_RUNNING);

	if (module_exiting) {
		printk(KERN_INFO "syscallblocker: [RELEASED] rmdir('%s') by PID %d - module exiting\n", path_buf, pid);
		return -EINTR;
	}

	printk(KERN_INFO "syscallblocker: [PERMITTED] rmdir('%s') by PID %d - executing syscall\n", path_buf, pid);
	
	orig_rmdir = (void *)hooks[2].orig;
	return orig_rmdir(regs);
}

static asmlinkage long hooked_rename(const struct pt_regs *regs)
{
	DEFINE_WAIT(wait);
	pid_t pid = task_pid_nr(current);
	asmlinkage long (*orig_rename)(const struct pt_regs *);
	const char __user *oldname = (const char __user *)regs->di;
	const char __user *newname = (const char __user *)regs->si;
	char old_buf[256], new_buf[256];
	long copied;

	if (oldname && !IS_ERR(oldname)) {
		copied = strncpy_from_user(old_buf, oldname, sizeof(old_buf) - 1);
		if (copied > 0) old_buf[copied] = '\0'; else snprintf(old_buf, sizeof(old_buf), "<error:%ld>", copied);
	} else {
		strcpy(old_buf, "<null>");
	}
	if (newname && !IS_ERR(newname)) {
		copied = strncpy_from_user(new_buf, newname, sizeof(new_buf) - 1);
		if (copied > 0) new_buf[copied] = '\0'; else snprintf(new_buf, sizeof(new_buf), "<error:%ld>", copied);
	} else {
		strcpy(new_buf, "<null>");
	}

	printk(KERN_INFO "syscallblocker: [BLOCKED] rename('%s' -> '%s') by PID %d (%s) - WAITING\n", 
	       old_buf, new_buf, pid, current->comm);

	add_wait_queue(&block_waitq, &wait);
	while (!is_permitted(pid) && !module_exiting) {
		if (signal_pending(current)) {
			remove_wait_queue(&block_waitq, &wait);
			set_current_state(TASK_RUNNING);
			return -EINTR;
		}
		set_current_state(TASK_INTERRUPTIBLE);
		schedule();
		pid = task_pid_nr(current);
	}
	remove_wait_queue(&block_waitq, &wait);
	set_current_state(TASK_RUNNING);

	if (module_exiting) {
		printk(KERN_INFO "syscallblocker: [RELEASED] rename('%s' -> '%s') by PID %d - module exiting\n", old_buf, new_buf, pid);
		return -EINTR;
	}

	printk(KERN_INFO "syscallblocker: [PERMITTED] rename('%s' -> '%s') by PID %d - executing syscall\n", old_buf, new_buf, pid);
	
	orig_rename = (void *)hooks[3].orig;
	return orig_rename(regs);
}

static asmlinkage long hooked_unlinkat(const struct pt_regs *regs)
{
	DEFINE_WAIT(wait);
	pid_t pid = task_pid_nr(current);
	asmlinkage long (*orig_unlinkat)(const struct pt_regs *);
	int dfd = (int)regs->di;
	const char __user *pathname = (const char __user *)regs->si;
	int flag = (int)regs->dx;
	char path_buf[256];
	long copied;

	if (pathname && !IS_ERR(pathname)) {
		copied = strncpy_from_user(path_buf, pathname, sizeof(path_buf) - 1);
		if (copied > 0) {
			path_buf[copied] = '\0';
		} else {
			snprintf(path_buf, sizeof(path_buf), "<error:%ld>", copied);
		}
	} else {
		strcpy(path_buf, "<null>");
	}

	printk(KERN_INFO "syscallblocker: [BLOCKED] unlinkat(dfd=%d, '%s', flags=0x%x) by PID %d (%s) - WAITING\n", 
	       dfd, path_buf, flag, pid, current->comm);

	add_wait_queue(&block_waitq, &wait);
	while (!is_permitted(pid) && !module_exiting) {
		if (signal_pending(current)) {
			remove_wait_queue(&block_waitq, &wait);
			set_current_state(TASK_RUNNING);
			return -EINTR;
		}
		set_current_state(TASK_INTERRUPTIBLE);
		schedule();
		pid = task_pid_nr(current);
	}
	remove_wait_queue(&block_waitq, &wait);
	set_current_state(TASK_RUNNING);

	if (module_exiting) {
		printk(KERN_INFO "syscallblocker: [RELEASED] unlinkat('%s') by PID %d - module exiting\n", path_buf, pid);
		return -EINTR;
	}

	printk(KERN_INFO "syscallblocker: [PERMITTED] unlinkat('%s') by PID %d - executing syscall\n", path_buf, pid);
	
	orig_unlinkat = (void *)hooks[1].orig;
	return orig_unlinkat(regs);
}

static asmlinkage long hooked_renameat(const struct pt_regs *regs)
{
	DEFINE_WAIT(wait);
	pid_t pid = task_pid_nr(current);
	asmlinkage long (*orig_renameat)(const struct pt_regs *);
	int olddfd = (int)regs->di;
	const char __user *oldname = (const char __user *)regs->si;
	int newdfd = (int)regs->dx;
	const char __user *newname = (const char __user *)regs->r10;
	char old_buf[256], new_buf[256];
	long copied;

	if (oldname && !IS_ERR(oldname)) {
		copied = strncpy_from_user(old_buf, oldname, sizeof(old_buf) - 1);
		if (copied > 0) old_buf[copied] = '\0'; else snprintf(old_buf, sizeof(old_buf), "<error:%ld>", copied);
	} else {
		strcpy(old_buf, "<null>");
	}
	if (newname && !IS_ERR(newname)) {
		copied = strncpy_from_user(new_buf, newname, sizeof(new_buf) - 1);
		if (copied > 0) new_buf[copied] = '\0'; else snprintf(new_buf, sizeof(new_buf), "<error:%ld>", copied);
	} else {
		strcpy(new_buf, "<null>");
	}

	printk(KERN_INFO "syscallblocker: [BLOCKED] renameat(olddfd=%d, '%s', newdfd=%d, '%s') by PID %d (%s) - WAITING\n", 
	       olddfd, old_buf, newdfd, new_buf, pid, current->comm);

	add_wait_queue(&block_waitq, &wait);
	while (!is_permitted(pid) && !module_exiting) {
		if (signal_pending(current)) {
			remove_wait_queue(&block_waitq, &wait);
			set_current_state(TASK_RUNNING);
			return -EINTR;
		}
		set_current_state(TASK_INTERRUPTIBLE);
		schedule();
		pid = task_pid_nr(current);
	}
	remove_wait_queue(&block_waitq, &wait);
	set_current_state(TASK_RUNNING);

	if (module_exiting) {
		printk(KERN_INFO "syscallblocker: [RELEASED] renameat('%s' -> '%s') by PID %d - module exiting\n", old_buf, new_buf, pid);
		return -EINTR;
	}

	printk(KERN_INFO "syscallblocker: [PERMITTED] renameat('%s' -> '%s') by PID %d - executing syscall\n", old_buf, new_buf, pid);
	
	orig_renameat = (void *)hooks[4].orig;
	return orig_renameat(regs);
}

static asmlinkage long hooked_renameat2(const struct pt_regs *regs)
{
	DEFINE_WAIT(wait);
	pid_t pid = task_pid_nr(current);
	asmlinkage long (*orig_renameat2)(const struct pt_regs *);
	int olddfd = (int)regs->di;
	const char __user *oldname = (const char __user *)regs->si;
	int newdfd = (int)regs->dx;
	const char __user *newname = (const char __user *)regs->r10;
	unsigned int flags = (unsigned int)regs->r8;
	char old_buf[256], new_buf[256];
	long copied;

	if (oldname && !IS_ERR(oldname)) {
		copied = strncpy_from_user(old_buf, oldname, sizeof(old_buf) - 1);
		if (copied > 0) old_buf[copied] = '\0'; else snprintf(old_buf, sizeof(old_buf), "<error:%ld>", copied);
	} else {
		strcpy(old_buf, "<null>");
	}
	if (newname && !IS_ERR(newname)) {
		copied = strncpy_from_user(new_buf, newname, sizeof(new_buf) - 1);
		if (copied > 0) new_buf[copied] = '\0'; else snprintf(new_buf, sizeof(new_buf), "<error:%ld>", copied);
	} else {
		strcpy(new_buf, "<null>");
	}

	printk(KERN_INFO "syscallblocker: [BLOCKED] renameat2(olddfd=%d, '%s', newdfd=%d, '%s', flags=0x%x) by PID %d (%s) - WAITING\n", 
	       olddfd, old_buf, newdfd, new_buf, flags, pid, current->comm);

	add_wait_queue(&block_waitq, &wait);
	while (!is_permitted(pid) && !module_exiting) {
		if (signal_pending(current)) {
			remove_wait_queue(&block_waitq, &wait);
			set_current_state(TASK_RUNNING);
			return -EINTR;
		}
		set_current_state(TASK_INTERRUPTIBLE);
		schedule();
		pid = task_pid_nr(current);
	}
	remove_wait_queue(&block_waitq, &wait);
	set_current_state(TASK_RUNNING);

	if (module_exiting) {
		printk(KERN_INFO "syscallblocker: [RELEASED] renameat2('%s' -> '%s') by PID %d - module exiting\n", old_buf, new_buf, pid);
		return -EINTR;
	}

	printk(KERN_INFO "syscallblocker: [PERMITTED] renameat2('%s' -> '%s') by PID %d - executing syscall\n", old_buf, new_buf, pid);
	
	orig_renameat2 = (void *)hooks[5].orig;
	return orig_renameat2(regs);
}

static int __init syscallblocker_init(void)
{
	int i, ret;

	printk(KERN_INFO "syscallblocker: Module init started\n");  // Early debug

	spin_lock_init(&permitted_lock);

	/* Resolve kallsyms_lookup_name via kprobe */
	ret = resolve_kallsyms();
	if (ret) {
		printk(KERN_ERR "syscallblocker: kallsyms resolution failed: %d\n", ret);
		return ret;
	}
	printk(KERN_INFO "syscallblocker: kallsyms resolved at %p\n", kallsyms_lookup_name_ptr);

	/* Resolve original function addresses */
	for (i = 0; i < HOOKS_COUNT; i++) {
		hooks[i].orig = (void *)my_kallsyms_lookup_name(hooks[i].name);
		if (!hooks[i].orig) {
			printk(KERN_ERR "syscallblocker: Failed to resolve %s (check /proc/kallsyms | grep %s)\n", hooks[i].name, hooks[i].name);
			return -ENOENT;
		}
		printk(KERN_INFO "syscallblocker: Hooked %s at %p\n", hooks[i].name, hooks[i].orig);
	}

	/* Resolve actual syscall implementations for calling after blocking */
	real_unlinkat = (void *)my_kallsyms_lookup_name("do_unlinkat");
	real_renameat2 = (void *)my_kallsyms_lookup_name("do_renameat2");
	if (!real_unlinkat || !real_renameat2) {
		printk(KERN_ERR "syscallblocker: Failed to resolve do_unlinkat or do_renameat2\n");
		return -ENOENT;
	}
	printk(KERN_INFO "syscallblocker: Resolved do_unlinkat=%p do_renameat2=%p\n", real_unlinkat, real_renameat2);

	/* Resolve getname/putname for filename handling */
	kern_getname = (void *)my_kallsyms_lookup_name("getname");
	kern_putname = (void *)my_kallsyms_lookup_name("putname");
	if (!kern_getname || !kern_putname) {
		printk(KERN_ERR "syscallblocker: Failed to resolve getname or putname\n");
		return -ENOENT;
	}
	printk(KERN_INFO "syscallblocker: Resolved getname=%p putname=%p\n", kern_getname, kern_putname);

	/* Resolve VFS functions for actual operations */
	kern_vfs_unlink = (void *)my_kallsyms_lookup_name("vfs_unlink");
	kern_vfs_rename = (void *)my_kallsyms_lookup_name("vfs_rename");
	if (!kern_vfs_unlink || !kern_vfs_rename) {
		printk(KERN_ERR "syscallblocker: Failed to resolve vfs_unlink or vfs_rename\n");
		return -ENOENT;
	}
	printk(KERN_INFO "syscallblocker: Resolved vfs_unlink=%p vfs_rename=%p\n", kern_vfs_unlink, kern_vfs_rename);

	/* Set up ftrace filters for each function we want to hook */
	for (i = 0; i < HOOKS_COUNT; i++) {
		ret = ftrace_set_filter_ip(&fh_ops, (unsigned long)hooks[i].orig, 0, 0);
		if (ret) {
			printk(KERN_ERR "syscallblocker: Failed to set filter for %s: %d\n", hooks[i].name, ret);
			goto cleanup_ftrace;
		}
		printk(KERN_INFO "syscallblocker: Set ftrace filter for %s\n", hooks[i].name);
	}

	ret = register_ftrace_function(&fh_ops);
	if (ret) {
		printk(KERN_ERR "syscallblocker: Failed to register ftrace: %d\n", ret);
		goto cleanup_ftrace;
	}

	proc_dir = proc_mkdir("syscallblocker", NULL);
	if (!proc_dir) {
		printk(KERN_ERR "syscallblocker: Failed to create proc dir\n");
		unregister_ftrace_function(&fh_ops);
		ftrace_set_filter_ip(&fh_ops, 0, 1, 1);  // Clear all filters
		return -ENOMEM;
	}

	proc_permitted = proc_create("permitted", 0664, proc_dir, &permitted_proc_ops);
	if (!proc_permitted) {
		printk(KERN_ERR "syscallblocker: Failed to create /proc entry\n");
		proc_remove(proc_dir);
		unregister_ftrace_function(&fh_ops);
		ftrace_set_filter_ip(&fh_ops, 0, 1, 1);  // Clear all filters
		return -ENOMEM;
	}

	printk(KERN_INFO "syscallblocker: Loaded successfully\n");
	return 0;

cleanup_ftrace:
	ftrace_set_filter_ip(&fh_ops, 0, 1, 1);  // Clear all filters
	return ret;
}

static void __exit syscallblocker_exit(void)
{
	struct permitted_pid *p, *tmp;

	printk(KERN_INFO "syscallblocker: Module exit started\n");
	
	/* Set flag to bypass all hooks immediately */
	module_exiting = true;
	smp_mb();  // Memory barrier to ensure all CPUs see the flag
	
	/* Unregister ftrace - this will wait for in-flight hooks to complete */
	printk(KERN_INFO "syscallblocker: Unregistering ftrace...\n");
	unregister_ftrace_function(&fh_ops);
	
	/* Add delay to ensure all CPUs have exited our hook functions */
	msleep(100);
	
	printk(KERN_INFO "syscallblocker: Clearing ftrace filters...\n");
	ftrace_set_filter_ip(&fh_ops, 0, 1, 1);  // Clear all filters
	
	printk(KERN_INFO "syscallblocker: Ftrace unregistered, waking blocked processes\n");
	
	/* Now wake up all blocked processes */
	wake_up_all(&block_waitq);
	
	/* Give woken processes time to exit wait queues */
	msleep(50);

	proc_remove(proc_permitted);
	proc_remove(proc_dir);

	/* Free permitted list */
	spin_lock(&permitted_lock);
	list_for_each_entry_safe(p, tmp, &permitted_list, list) {
		list_del(&p->list);
		kfree(p);
	}
	spin_unlock(&permitted_lock);

	printk(KERN_INFO "syscallblocker: Unloaded\n");
}

module_init(syscallblocker_init);
module_exit(syscallblocker_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("POC");
MODULE_DESCRIPTION("Ftrace-based syscall blocker for unlink/rmdir/rename");
MODULE_VERSION("1.0");