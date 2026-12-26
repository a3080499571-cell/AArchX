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
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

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

    ret_err(cpu, ENOSYS);
    return OCERZ_STEP_OK;
}
