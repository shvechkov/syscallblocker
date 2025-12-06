# Linux Kernel Syscall Blocker - POC

A proof-of-concept Linux kernel module that intercepts and blocks file deletion/rename syscalls using ftrace hooks. Processes are blocked until explicitly permitted via a `/proc` interface.

## Quick Start (For the Impatient)

```bash
# 1. Compile
make clean && make

# 2. Load the module
insmod syscallblocker.ko

# 3. Test blocking - this will hang:
rm testfile &

# 4. Permit specific PID
echo $! > /proc/syscallblocker/permitted

# 5. Or permit ALL processes
echo '*' > /proc/syscallblocker/permitted

# 6. Re-enable blocking for all
echo '-' > /proc/syscallblocker/permitted

# 7. Check permitted PIDs
cat /proc/syscallblocker/permitted

# 8. Unload
rmmod syscallblocker
```

---

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [How It Works](#how-it-works)
- [System Requirements](#system-requirements)
- [Compilation](#compilation)
- [Usage](#usage)
- [Testing](#testing)
- [Architecture Details](#architecture-details)
- [Debugging](#debugging)
- [Limitations & Warnings](#limitations--warnings)
- [License](#license)

---

## Overview

This kernel module demonstrates advanced Linux kernel hooking techniques by intercepting syscalls related to file deletion and renaming. It uses **ftrace** to hook syscall entry points and blocks processes in a wait queue until they are explicitly permitted.

**Hooked Syscalls:**
- `unlink()` - Delete a file
- `unlinkat()` - Delete a file (modern variant with directory fd)
- `rmdir()` - Remove a directory
- `rename()` - Rename a file
- `renameat()` - Rename a file (with directory fds)
- `renameat2()` - Rename a file (modern variant with flags)

---

## Features

- **Ftrace-based hooking** - Uses kernel's ftrace infrastructure for reliable syscall interception  
- **Process blocking** - Non-permitted processes sleep in wait queue until allowed  
- **Per-PID permissions** - Grant permission to specific process IDs  
- **Wildcard support** - Permit all processes at once with `*`  
- **Block-all mode** - Re-enable blocking with `-`  
- **Detailed logging** - Shows blocked operations with filenames, PIDs, and process names  
- **Clean unload** - Safely releases all blocked processes on module removal  
- **Signal handling** - Blocked processes can be interrupted with Ctrl+C  

---

## How It Works

### 1. **Ftrace Hooks**
The module uses ftrace's function tracing capabilities with IP modification (`FTRACE_OPS_FL_IPMODIFY`) to redirect syscall execution:

```
User Process → Syscall → __x64_sys_* → [FTRACE INTERCEPT] → Hook Function
                                                              ↓
                                                      Check if permitted?
                                                              ↓
                                            NO ← Sleep in wait queue
                                            YES → Call original syscall
```

### 2. **Permission Management**
- Maintains a linked list of permitted PIDs
- PID `0` represents wildcard (all processes permitted)
- `/proc/syscallblocker/permitted` interface for runtime control

### 3. **Blocking Mechanism**
- Non-permitted processes call `schedule()` in a wait queue
- Woken up when:
  - Their PID is added to permitted list
  - Wildcard `*` is enabled
  - Module is being unloaded
  - Signal received (Ctrl+C)

### 4. **Argument Extraction**
Hook functions receive `pt_regs *` and extract syscall arguments from registers:
- `rdi` - 1st argument (fd or pathname)
- `rsi` - 2nd argument (pathname)
- `rdx` - 3rd argument (flags or newdfd)
- `r10` - 4th argument (newname)
- `r8` - 5th argument (flags)

---

## System Requirements

- **Linux Kernel**: 5.14+ (tested on RHEL 9.7 with kernel 5.14.0)
- **Kernel Config Requirements**:
  - `CONFIG_FUNCTION_TRACER=y`
  - `CONFIG_KPROBES=y`
  - `CONFIG_KALLSYMS=y`
  - `CONFIG_FTRACE=y`
- **Build Tools**:
  - `kernel-devel` package matching your running kernel
  - `gcc`, `make`

**Check your kernel config:**
```bash
grep -E 'CONFIG_FTRACE|CONFIG_KPROBES|CONFIG_KALLSYMS' /boot/config-$(uname -r)
```

---

## Compilation

### Prerequisites
```bash
# On RHEL/CentOS/Rocky Linux
sudo dnf install kernel-devel-$(uname -r) gcc make

# On Debian/Ubuntu
sudo apt-get install linux-headers-$(uname -r) build-essential
```

### Build
```bash
cd /root/projects/poc
make clean
make
```

**Expected output:**
```
make -C /lib/modules/5.14.0-611.11.1.el9_7.x86_64/build M=/root/projects/poc modules
  CC [M]  /root/projects/poc/syscallblocker.o
  MODPOST /root/projects/poc/Module.symvers
  CC [M]  /root/projects/poc/syscallblocker.mod.o
  LD [M]  /root/projects/poc/syscallblocker.ko
```

**Result:** `syscallblocker.ko` kernel module

---

## Usage

### Load the Module
```bash
sudo insmod syscallblocker.ko
```

**Verify loading:**
```bash
lsmod | grep syscallblocker
dmesg | tail -20
```

**Expected dmesg output:**
```
syscallblocker: Module init started
syscallblocker: Resolved __x64_sys_unlink=...
syscallblocker: Set ftrace filter for __x64_sys_unlinkat
syscallblocker: Loaded successfully
```

### Check Status
```bash
cat /proc/syscallblocker/permitted
```

**Output (initially empty):**
```
Permitted PIDs (write '*' to permit all, '-' to block all):
```

### Permit Specific PID
```bash
# Start a blocked operation in background
rm somefile &
echo $!  # Note the PID

# Permit that PID
echo 1234 > /proc/syscallblocker/permitted
```

### Permit ALL Processes (Wildcard)
```bash
echo '*' > /proc/syscallblocker/permitted
```

**Check status:**
```bash
cat /proc/syscallblocker/permitted
```
**Output:**
```
[WILDCARD ACTIVE] All processes permitted (write '-' to re-enable blocking)
```

### Re-enable Blocking (Block All)
```bash
echo '-' > /proc/syscallblocker/permitted
```

**dmesg output:**
```
syscallblocker: [BLOCK-ALL] Wildcard disabled (removed 1 entries) - blocking re-enabled
```

### Monitor Activity
```bash
# Watch kernel logs in real-time
journalctl --dmesg -f

# Or use dmesg
dmesg -w
```

### Unload the Module
```bash
sudo rmmod syscallblocker
```

**Note:** All blocked processes will be released with `-EINTR` error.

---

## Testing

### Test 1: Basic Blocking
```bash
# Terminal 1: Load module and monitor logs
insmod syscallblocker.ko
journalctl --dmesg -f

# Terminal 2: Try to delete a file
touch testfile
rm testfile
# ^ This will HANG
```

**Expected dmesg:**
```
syscallblocker: Blocking PID 5527 (rm) on __x64_sys_unlinkat
syscallblocker: [BLOCKED] unlinkat(dfd=-100, 'testfile', flags=0x0) by PID 5527 (rm) - WAITING
```

### Test 2: Permit Specific PID
```bash
# Terminal 2: Start deletion in background
rm testfile &
PID=$!

# Note the PID from dmesg, then permit it
echo $PID > /proc/syscallblocker/permitted
```

**Expected dmesg:**
```
syscallblocker: [PERMIT] PID 5527 added to permitted list - waking blocked processes
syscallblocker: [PERMITTED] unlinkat('testfile') by PID 5527 - executing syscall
```

### Test 3: Wildcard Permission
```bash
# Terminal 1
echo '*' > /proc/syscallblocker/permitted

# Terminal 2
rm file1
mv file2 file3
rmdir emptydir
# All operations succeed immediately
```

### Test 4: Re-enable Blocking
```bash
# Disable wildcard
echo '-' > /proc/syscallblocker/permitted

# Try deletion - it will block again
rm testfile
```

### Test 5: Signal Handling
```bash
# Start blocked operation
rm testfile

# Press Ctrl+C
# Process exits with "Interrupted system call" error
```

### Test 6: Rename Operations
```bash
# Test rename syscalls
touch file1
mv file1 file2  # Will block (uses renameat2)
```

**Expected dmesg:**
```
syscallblocker: [BLOCKED] renameat2(olddfd=-100, 'file1', newdfd=-100, 'file2', flags=0x0) by PID 5530 (mv) - WAITING
```

---

## Architecture Details

### Module Structure

```
syscallblocker.c
├── Initialization (syscallblocker_init)
│   ├── Resolve kallsyms_lookup_name via kprobe
│   ├── Resolve syscall addresses
│   ├── Setup ftrace hooks
│   └── Create /proc interface
│
├── Ftrace Hook (fh_thunk)
│   ├── Check if process is permitted
│   ├── If permitted → let syscall pass through
│   └── If not permitted → redirect to hook function
│
├── Hook Functions (hooked_*)
│   ├── Extract arguments from pt_regs
│   ├── Copy filenames from userspace
│   ├── Log blocking event
│   ├── Sleep in wait queue
│   └── Call original syscall when permitted
│
├── Permission Management
│   ├── is_permitted() - Check if PID allowed
│   ├── permitted_write() - Add PID/* or -
│   └── permitted_read() - Show permitted list
│
└── Cleanup (syscallblocker_exit)
    ├── Unregister ftrace hooks
    ├── Wake all blocked processes
    ├── Free memory
    └── Remove /proc interface
```

### Key Data Structures

```c
struct permitted_pid {
    pid_t pid;              // Process ID (0 = wildcard)
    struct list_head list;  // Linked list node
};

static LIST_HEAD(permitted_list);           // List of permitted PIDs
static DECLARE_WAIT_QUEUE_HEAD(block_waitq); // Wait queue for blocked processes
static DEFINE_SPINLOCK(permitted_lock);      // Protects permitted_list
static bool module_exiting;                  // Flag for safe unload
```

### Ftrace Hook Registration

```c
struct ftrace_hook {
    const char *name;  // Syscall symbol name
    void *hook;        // Our hook function
    void *orig;        // Original syscall address
};

static struct ftrace_hook hooks[] = {
    { "__x64_sys_unlink",    hooked_unlink,    NULL },
    { "__x64_sys_unlinkat",  hooked_unlinkat,  NULL },
    { "__x64_sys_rmdir",     hooked_rmdir,     NULL },
    { "__x64_sys_rename",    hooked_rename,    NULL },
    { "__x64_sys_renameat",  hooked_renameat,  NULL },
    { "__x64_sys_renameat2", hooked_renameat2, NULL },
};
```

---

## Debugging

### Enable Debug Output
The module already has extensive logging. Monitor with:
```bash
journalctl --dmesg -f | grep syscallblocker
```

### Common Log Messages

**Blocking:**
```
syscallblocker: [BLOCKED] unlinkat(dfd=-100, 'testfile', flags=0x0) by PID 1234 (rm) - WAITING
```

**Permitted:**
```
syscallblocker: [PERMITTED] unlinkat('testfile') by PID 1234 - executing syscall
```

**Wildcard:**
```
syscallblocker: [WILDCARD] All processes permitted - releasing all blocked syscalls
```

**Block-all:**
```
syscallblocker: [BLOCK-ALL] Wildcard disabled (removed 1 entries) - blocking re-enabled
```

### Debugging Tips

1. **Check if hooks are active:**
   ```bash
   cat /sys/kernel/debug/tracing/enabled_functions | grep __x64_sys
   ```

2. **See what's blocking:**
   ```bash
   ps aux | grep ' D '  # Processes in uninterruptible sleep
   ```

3. **Check module parameters:**
   ```bash
   cat /sys/module/syscallblocker/sections/.text
   ```

4. **Verify ftrace support:**
   ```bash
   ls /sys/kernel/debug/tracing/
   ```

---

## Limitations & Warnings

### **This is a POC - NOT for Production**

**Known Limitations:**

1. **System Stability**: Hooking syscalls can cause system hangs if bugs exist
2. **Performance Impact**: Every hooked syscall checks permission list (spinlock overhead)
3. **Race Conditions**: Brief window between checking permission and executing syscall
4. **No Persistence**: Permitted PIDs lost on module reload
5. **Limited Syscalls**: Only hooks 6 syscalls; apps may use other methods (e.g., `linkat`)
6. **Kernel Version**: Tested only on RHEL 9 (kernel 5.14); may need adjustments for other versions

**Security Warnings:**

- Can be bypassed by:
  - Using non-hooked syscalls
  - Direct filesystem operations
  - Kernel modules loaded after this one
- Not a security solution - purely educational
- Root privileges required to load/unload

**Stability Warnings:**

- **DO NOT** use on production systems
- Module unload may fail if processes stuck in kernel
- System may require reboot if hooks malfunction
- Test in VM or non-critical environment first

---

## Troubleshooting

### Module Won't Load

**Error: "Unknown symbol"**
```bash
# Check kernel symbols
grep kallsyms_lookup_name /proc/kallsyms
```

**Error: "Function not available"**
```bash
# Verify ftrace support
cat /proc/sys/kernel/ftrace_enabled
# Should return 1
```

### Operations Not Blocking

**Check if hooks are registered:**
```bash
dmesg | grep "Set ftrace filter"
# Should show 6 lines for each syscall
```

**Verify wildcards not active:**
```bash
cat /proc/syscallblocker/permitted
# Should NOT show "WILDCARD ACTIVE"
```

### Module Won't Unload

**Blocked processes may prevent unload:**
```bash
# Release all processes first
echo '*' > /proc/syscallblocker/permitted

# Then unload
rmmod syscallblocker
```

### System Hangs

**If system becomes unresponsive:**
- Reboot via hard reset (last resort)
- Use SSH from another machine to unload module
- Check if wildcard was enabled: `cat /proc/syscallblocker/permitted`

---

## Technical Deep Dive

### Why Ftrace Instead of Kprobes?

- **Ftrace** allows IP modification (`FTRACE_OPS_FL_IPMODIFY`) to completely redirect execution
- **Kprobes** only allow pre/post handlers, can't prevent syscall execution
- Ftrace has lower overhead for always-on hooks

### Why Hook `__x64_sys_*` Instead of VFS?

- VFS layer would miss syscalls that fail path resolution
- Syscall layer captures all attempts, even invalid ones
- Easier to extract userspace pointers before kernel validates them

### kallsyms Resolution via Kprobe

RHEL 9 doesn't export `kallsyms_lookup_name`, so we use a kprobe trick:
```c
static struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
register_kprobe(&kp);
kallsyms_lookup_name_ptr = (kallsyms_lookup_name_t)kp.addr;
unregister_kprobe(&kp);
```

### pt_regs Argument Extraction

x86_64 syscall ABI maps arguments to registers:
```c
rdi = arg1
rsi = arg2  
rdx = arg3
r10 = arg4  (not rcx!)
r8  = arg5
r9  = arg6
```

---

## Example Scenarios

### Scenario 1: Forensic Analysis
Block all file deletions during incident response:
```bash
insmod syscallblocker.ko
# Analyze system while preventing evidence destruction
# Permit specific tools: echo $PID > /proc/syscallblocker/permitted
```

### Scenario 2: Education
Demonstrate syscall hooking in kernel development class:
```bash
# Show how syscalls work
strace -e unlink,unlinkat rm testfile

# Compare with module loaded (process hangs)
# Explain kernel blocking mechanisms
```

### Scenario 3: Testing
Test application behavior when filesystem operations block:
```bash
insmod syscallblocker.ko
./myapp  # Runs with blocked file operations
# Check if app handles EINTR correctly
```

---

## Files in This Directory

```
.
├── syscallblocker.c     # Main kernel module source
├── Makefile             # Build configuration
├── README.md            # This file
└── syscallblocker.ko    # Compiled kernel module (after make)
```

---

## Further Reading

- [Linux Kernel Ftrace Documentation](https://www.kernel.org/doc/Documentation/trace/ftrace.txt)
- [Syscall Table (x86_64)](https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscalls/syscall_64.tbl)
- [Kernel Module Programming Guide](https://sysprog21.github.io/lkmpg/)
- [pt_regs Structure](https://elixir.bootlin.com/linux/latest/source/arch/x86/include/asm/ptrace.h)

---

## License

This is a **Proof of Concept** for educational purposes only.  
Use at your own risk. No warranty provided.

---

## Author Notes

**Created:** December 2025  
**Kernel Version:** 5.14.0 (RHEL 9.7)  
**Purpose:** Educational demonstration of kernel syscall hooking

**Disclaimer:** This code demonstrates kernel internals and should only be used for learning purposes in isolated environments. Improper use of kernel hooks can crash systems or create security vulnerabilities.

---

## Quick Reference Card

| Action | Command |
|--------|---------|
| Compile | `make clean && make` |
| Load module | `insmod syscallblocker.ko` |
| Check status | `cat /proc/syscallblocker/permitted` |
| Permit PID | `echo 1234 > /proc/syscallblocker/permitted` |
| Permit all | `echo '*' > /proc/syscallblocker/permitted` |
| Block all | `echo '-' > /proc/syscallblocker/permitted` |
| Monitor logs | `journalctl --dmesg -f` |
| Unload module | `rmmod syscallblocker` |

---

**Happy Kernel Hacking!**
