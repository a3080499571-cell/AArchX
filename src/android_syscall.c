/*
 * Minimal guest syscall layer for the Android build.
 *
 * The macOS build has src/syscall.c, which maps XNU's BSD and Mach traps onto
 * the host.  Android has neither: here a guest that makes an x86_64 syscall
 * gets the small set a freestanding program needs to start, print, read and
 * exit (Darwin's BSD numbers: exit 1, read 3, write 4, close 6, lseek 199,
 * mmap 197, munmap 73, exit 1).  Everything else is answered ENOSYS, so a
 * program that asks for more fails visibly instead of silently succeeding.
 *
 * The return convention matches the macOS build: success leaves the value in
 * rax, rdx = 0 and the arithmetic flags PF|AF; an error leaves the errno in
 * rax and sets CF|ZF|PF - Darwin's libSystem stubs branch on CF.
 */
#include "ocerz/types.h"
#include "ocerz/vm.h"
#include "ocerz/cpu.h"
#include "ocerz/interp.h"
#include "ocerz/mem.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "ocerz/jit.h"

#define SYSRET_FLAGS_OK   (OCERZ_PF | OCERZ_AF)
#define SYSRET_FLAGS_ERR  (OCERZ_CF | OCERZ_ZF | OCERZ_PF)
#define SYSRET_ARITH_FLAGS (OCERZ_CF | OCERZ_PF | OCERZ_AF | OCERZ_ZF | OCERZ_SF | OCERZ_OF)

static void sysret_flags(OcerzCPU *cpu, uint64_t pattern)
{
    cpu->rflags = (cpu->rflags & ~(uint64_t)SYSRET_ARITH_FLAGS) | pattern;
}

static void ret_ok(OcerzCPU *cpu, uint64_t v)
{
    sysret_flags(cpu, SYSRET_FLAGS_OK);
    cpu->gpr[OCERZ_RAX] = v;
    cpu->gpr[OCERZ_RDX] = 0;
}

static void ret_err(OcerzCPU *cpu, int e)
{
    sysret_flags(cpu, SYSRET_FLAGS_ERR);
    cpu->gpr[OCERZ_RAX] = (uint64_t)(unsigned)e;
    cpu->gpr[OCERZ_RDX] = 0;
}

/* Copy a guest buffer to a host one, / from one.  The guest runs in the arena
   mapped by ocerz_mem_init, so ocerz_g2h turns an address into a pointer the
   host can read. */
static void *guest_ptr(uint64_t gaddr)
{
    return ocerz_g2h(gaddr);
}

int ocerz_android_bridge_call(int number, OcerzCPU *cpu);

static int android_bsdthread_create(OcerzVM *vm, OcerzCPU *cpu, const uint64_t a[6]);
static int android_bsdthread_register(OcerzCPU *cpu, const uint64_t a[6]);
static int android_bsdthread_terminate(OcerzVM *vm, OcerzCPU *cpu, const uint64_t a[6]);

/* ---- memory-mapping syscalls -------------------------------------------
 * Darwin's mmap(197) / munmap(73) / mprotect(74) / madvise(75), in the guest's
 * address space (ocerz_mem's arena), not the host's.  The flags are Darwin's,
 * which differ from Linux's: MAP_ANON is 0x1000 (Linux 0x20), MAP_FIXED is
 * 0x10 (same), MAP_SHARED is 0x1 (same), MAP_PRIVATE is 0x2 (same).
 *
 * Only anonymous mappings are handled: a file mapping (fd >= 0, no MAP_ANON)
 * reads the file into the guest arena, which is what a game's data files need
 * but which is not implemented yet -- such a call returns ENOSYS rather than
 * lying with a zeroed map.  */
#define DARWIN_MAP_SHARED 0x0001
#define DARWIN_MAP_PRIVATE 0x0002
#define DARWIN_MAP_FIXED 0x0010
#define DARWIN_MAP_ANON 0x1000
#define DARWIN_MAP_NORESERVE 0x0040

static int guest_mmap(OcerzVM *vm, OcerzCPU *cpu, const uint64_t a[6], uint64_t *out)
{
    uint64_t addr = a[0], len = a[1];
    int prot = (int)a[2], flags = (int)a[3];
    int fd = (int)(int64_t)a[4];
    uint64_t off = a[5];
    (void)off;
    if (len == 0)
        return EINVAL;
    const int anon = (flags & DARWIN_MAP_ANON) != 0 || fd < 0;
    const int fixed = (flags & DARWIN_MAP_FIXED) != 0;
    if (!anon) {
        /* A file mapping: read it in.  Not done yet, and a zeroed mapping would be a lie. */
        fprintf(stderr, "ocerz: mmap(file) fd=%d len=%llu not supported yet\n", fd, (unsigned long long)len);
        return ENOSYS;
    }
    if ((flags & DARWIN_MAP_SHARED) && (prot & PROT_WRITE))
        ocerz_jit_require_ordered(vm);
    if (fixed) {
        if (addr == 0 || (addr & 0xfff))
            return EINVAL;
        int rc = ocerz_map_fixed(addr, len, prot);
        if (rc != OCERZ_OK && ocerz_mem_register_range(addr, addr + len) == OCERZ_OK)
            rc = ocerz_map_fixed(addr, len, prot);
        if (rc != OCERZ_OK)
            return ENOMEM;
        *out = addr;
        return 0;
    }
    uint64_t g = 0;
    if (addr != 0 && ocerz_map_hint(addr, len, prot) == OCERZ_OK)
        g = addr & ~0x3fffull;
    if (g == 0)
        g = ocerz_map_anywhere(len, prot);
    if (g == 0)
        return ENOMEM;
    *out = g;
    return 0;
}

int ocerz_handle_syscall(struct OcerzVM *vm, OcerzCPU *cpu)
{
    uint64_t rax = cpu->gpr[OCERZ_RAX];
    int class = (int)((rax >> 24) & 0xff);
    int num = (int)(rax & 0xffffff);
    uint64_t a[6] = { cpu->gpr[OCERZ_RDI], cpu->gpr[OCERZ_RSI], cpu->gpr[OCERZ_RDX],
                      cpu->gpr[OCERZ_R10], cpu->gpr[OCERZ_R8],  cpu->gpr[OCERZ_R9] };

    if (class == 2) {          /* BSD */
        switch (num) {
        case 1:                /* exit */
            ocerz_vm_request_exit(vm, (int)(uint32_t)a[0] & 0xff);
            return OCERZ_STEP_EXIT;
        case 3: {              /* read(fd, buf, n) */
            ssize_t r = (ssize_t)syscall(SYS_read, (int)(int64_t)a[0], guest_ptr(a[1]), (size_t)a[2]);
            if (r < 0) { ret_err(cpu, errno); break; }
            ret_ok(cpu, (uint64_t)r);
            break;
        }
        case 4: {              /* write(fd, buf, n) */
            ssize_t r = (ssize_t)syscall(SYS_write, (int)(int64_t)a[0], guest_ptr(a[1]), (size_t)a[2]);
            if (r < 0) { ret_err(cpu, errno); break; }
            ret_ok(cpu, (uint64_t)r);
            break;
        }
        case 6: {              /* close(fd) */
            int r = (int)syscall(SYS_close, (int)(int64_t)a[0]);
            if (r < 0) { ret_err(cpu, errno); break; }
            ret_ok(cpu, (uint64_t)r);
            break;
        }
        case 199: {            /* lseek(fd, off, whence) */
            off_t r = (off_t)syscall(SYS_lseek, (int)(int64_t)a[0], (off_t)a[1], (int)a[2]);
            if (r < 0 && r != (off_t)-1) { ret_err(cpu, errno); break; }
            if (r == (off_t)-1) { ret_err(cpu, errno); break; }
            ret_ok(cpu, (uint64_t)r);
            break;
        }
        case 197: {            /* mmap(addr, len, prot, flags, fd, off) */
            uint64_t g = 0;
            int e = guest_mmap(vm, cpu, a, &g);
            if (e) { ret_err(cpu, e); break; }
            ret_ok(cpu, g);
            break;
        }
        case 73: {             /* munmap(addr, len) */
            ocerz_unmap(a[0], a[1]);
            ret_ok(cpu, 0);
            break;
        }
        case 74: {             /* mprotect(addr, len, prot) */
            int rc = ocerz_protect(a[0], a[1], (int)a[2]);
            if (rc != OCERZ_OK) { ret_err(cpu, EINVAL); break; }
            ret_ok(cpu, 0);
            break;
        }
        case 75:               /* madvise(addr, len, advice) */
            ret_ok(cpu, 0);
            break;
        case 360:              /* bsdthread_create(func, funarg, stack, pth, flags) */
            return android_bsdthread_create(vm, cpu, a);
        case 366:              /* bsdthread_register(pthread_start, ...) */
            return android_bsdthread_register(cpu, a);
        case 361:              /* bsdthread_terminate */
            return android_bsdthread_terminate(vm, cpu, a);
        default:
            ret_err(cpu, ENOSYS);
            break;
        }
        return OCERZ_STEP_OK;
    }

    if (class == 1) {          /* Mach traps: not on Android */
        cpu->gpr[OCERZ_RAX] = (uint64_t)(int64_t)-1;
        sysret_flags(cpu, OCERZ_AF);
        return OCERZ_STEP_OK;
    }

    if (class == 3) {          /* the ABI bridge: call a native arm64 function */
        int rc = ocerz_android_bridge_call(num, cpu);
        if (rc == OCERZ_EUNSUP) {
            ret_err(cpu, ENOSYS);
            return OCERZ_STEP_OK;
        }
        return rc;
    }

    ret_err(cpu, ENOSYS);
    return OCERZ_STEP_OK;
}

/* ---- threads -------------------------------------------------------------- *
 * Darwin's threads start through bsdthread_create(360) after the program has
 * called bsdthread_register(366) with the address of its pthread start
 * routine.  A freestanding x86 program that makes raw syscalls does not call
 * either: it can use the same two calls, or clone(2) - which Android has but
 * the guest's Darwin ABI does not.  So the two Darwin calls are what we
 * implement, and a program that follows the Darwin convention gets threads.
 *
 * The new host thread runs ocerz_vm_run_cpu with a fresh guest CPU: its rip is
 * the pthread start routine the program registered, and the Darwin argument
 * registers are laid out the way libSystem's _pthread_start expects:
 *   rdi = the pthread_t block, rsi = 0, rdx = func, rcx = funarg,
 *   r8  = stack, r9 = flags.
 * That is what src/syscall.c does on macOS (sys_bsdthread_create); this is the
 * same thing without the workqueue side.
 */

static uint64_t g_android_pthread_start;
static int g_android_thread_seq;

struct android_worker {
    OcerzVM *vm;
    OcerzCPU cpu;
};

static void *android_worker_entry(void *p)
{
    struct android_worker *w = (struct android_worker *)p;
    ocerz_jit_thread_appears(w->vm);
    ocerz_vm_run_cpu(w->vm, &w->cpu);
    free(w);
    return NULL;
}

static void android_fresh_thread_state(OcerzCPU *c)
{
    c->suspend_count = 0;
    c->susp_parked = 0;
    c->susp_host = 0;
    c->susp_have_gpr = 0;
    c->block_since_ns = 0;
    c->block_started_ns = 0;
    c->block_nokick = 0;
    c->unix_gs_base = 0;
}

static int android_bsdthread_register(OcerzCPU *cpu, const uint64_t a[6])
{
    __atomic_store_n(&g_android_pthread_start, a[0], __ATOMIC_RELEASE);
    /* the feature word libSystem expects; no workqueue here */
    ret_ok(cpu, 0x4000005full);
    return OCERZ_STEP_OK;
}

static int android_bsdthread_create(OcerzVM *vm, OcerzCPU *cpu, const uint64_t a[6])
{
    uint64_t func = a[0], funarg = a[1], stack = a[2], pth = a[3], flags = a[4];
    uint64_t start = __atomic_load_n(&g_android_pthread_start, __ATOMIC_ACQUIRE);
    if (!start) {
        ret_err(cpu, ENOSYS);   /* program never called bsdthread_register */
        return OCERZ_STEP_OK;
    }
    struct android_worker *w = (struct android_worker *)calloc(1, sizeof *w);
    if (!w) {
        ret_err(cpu, ENOMEM);
        return OCERZ_STEP_OK;
    }
    w->vm = vm;
    w->cpu = *cpu;
    android_fresh_thread_state(&w->cpu);
    w->cpu.ras_top = 0;
    memset(w->cpu.ras, 0, sizeof w->cpu.ras);
    w->cpu.terminated = 0;
    w->cpu.cpu_number = 1 + (__atomic_fetch_add((int *)&g_android_thread_seq, 1, __ATOMIC_SEQ_CST) & 0xff);
    w->cpu.rip = start;
    w->cpu.gpr[OCERZ_RSP] = stack;
    w->cpu.gpr[OCERZ_RDI] = pth;
    w->cpu.gpr[OCERZ_RSI] = 0;
    w->cpu.gpr[OCERZ_RDX] = func;
    w->cpu.gpr[OCERZ_RCX] = funarg;
    w->cpu.gpr[OCERZ_R8] = stack;
    w->cpu.gpr[OCERZ_R9] = flags | 0x10000000ull;
    w->cpu.gs_base = pth + 0xe0;
    w->cpu.sig_altstack_sp = 0;
    w->cpu.sig_altstack_size = 0;
    w->cpu.sig_pending = 0;
    w->cpu.sig_stop_n = 0;
    w->cpu.sig_on_stack = 0;
    w->cpu.sig_last_fault = 0;
    w->cpu.sig_repeat = 0;
    ocerz_st(pth + 0xe0, 8, pth);   /* the thread's self pointer in its TSD */

    ocerz_jit_thread_appears(vm);   /* a second guest thread: adaptive goes ordered */

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 16ull * 1024 * 1024);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    int rc = pthread_create(&th, &attr, android_worker_entry, w);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        free(w);
        ret_err(cpu, ENOMEM);
        return OCERZ_STEP_OK;
    }
    ret_ok(cpu, pth);
    return OCERZ_STEP_OK;
}

static int android_bsdthread_terminate(OcerzVM *vm, OcerzCPU *cpu, const uint64_t a[6])
{
    (void)vm; (void)a;
    /* Only this thread ends: the run loop leaves when cpu->terminated is set,
       and the host thread returns from ocerz_vm_run_cpu.  (OCERZ_STEP_EXIT
       would end the whole VM, which is what a process exit does.) */
    cpu->terminated = 1;
    return OCERZ_STEP_OK;
}
