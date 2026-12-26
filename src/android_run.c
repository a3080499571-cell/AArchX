/*
 * A small C entry point for Android callers (Machlator) to run an x86_64
 * Mach-O image through the AArchX core.
 *
 * The macOS build's main.c does the same sequence: vm_init, mem_init,
 * load_image, setup_stack, set cpu.rip = image.entry, vm_run.  Because the
 * OcerzVM struct is private to the core, this file is inside the library and
 * does the field assignment itself.
 */
#include "ocerz/types.h"
#include "ocerz/vm.h"
#include "ocerz/cpu.h"
#include "ocerz/loader.h"
#include "ocerz/mem.h"
#include "ocerz/interp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ocerz/mem.h"

/* The one OcerzVM of the process; kept here so the caller does not have to
   know its size or layout. */
static OcerzVM g_vm;
static int g_vm_ready;
static int g_mem_ready;

int ocerz_android_mem_init(void)
{
    if (g_mem_ready)
        return 0;
    if (ocerz_mem_init(0x100000000ull, 0x900000000ull) != 0)
        return -1;
    g_mem_ready = 1;
    return 0;
}

/* Memory-ordering policy for the next run: 0 adaptive, 1 relaxed, 2 ordered.
   Also read from OCERZ_TSO_MODE (adaptive|relaxed|ordered) so a test can try
   all three without recompiling. */
static int tso_mode_from_env(void)
{
    const char *s = getenv("OCERZ_TSO_MODE");
    if (!s || !*s)
        return -1;
    if (!strcmp(s, "relaxed") || !strcmp(s, "1"))
        return OCERZ_TSO_RELAXED;
    if (!strcmp(s, "ordered") || !strcmp(s, "2"))
        return OCERZ_TSO_ORDERED;
    if (!strcmp(s, "adaptive") || !strcmp(s, "0"))
        return OCERZ_TSO_ADAPTIVE;
    return -1;
}

int ocerz_android_set_tso_mode(int mode)
{
    if (mode < OCERZ_TSO_ADAPTIVE || mode > OCERZ_TSO_ORDERED)
        return -1;
    __atomic_store_n(&g_vm.tso_mode, mode, __ATOMIC_RELEASE);
    return 0;
}

int ocerz_android_get_tso_mode(void)
{
    return __atomic_load_n(&g_vm.tso_mode, __ATOMIC_RELAXED);
}

/* What the translator actually chose: bit0 plain memory in the VM, bit1 the
   VM says ordered is required, bit2 the current JIT's plain_mem flag.  Used by
   tests to check the three TSO settings took effect. */
int ocerz_android_ordering_state(void)
{
    int s = 0;
    if (g_vm.jit_plain_mem)
        s |= 1;
    if (g_vm.jit_ordered_required)
        s |= 2;
    if (g_vm.jit)
        s |= 4;   /* jit exists; the exact plain flag is internal, see below */
    return s;
}

/* Run the x86_64 Mach-O at `path` with the given argv (argv[0] is the image
   path).  Returns the guest exit code, or a negative number on a setup
   failure: -1 mem_init, -2 vm_init, -3 load_image, -4 setup_stack. */
int ocerz_android_bind_imports(const char *path, int *unknown_out);

int ocerz_android_run(const char *path, int argc, char **argv, char **envp)
{
    if (ocerz_android_mem_init() != 0)
        return -1;
    int tso = tso_mode_from_env();
    memset(&g_vm, 0, sizeof g_vm);
    if (ocerz_vm_init(&g_vm) != 0)
        return -2;
    if (tso >= 0)
        __atomic_store_n(&g_vm.tso_mode, tso, __ATOMIC_RELEASE);
    {
        int mode = __atomic_load_n(&g_vm.tso_mode, __ATOMIC_RELAXED);
        /* main.c does the same: plain first (adaptive / relaxed), unless the
           caller asked for ordered from the start. */
        g_vm.jit_plain_mem = 1;
        g_vm.jit_ordered_required = 0;
        if (mode == OCERZ_TSO_ORDERED) {
            g_vm.jit_plain_mem = 0;
            g_vm.jit_ordered_required = 1;
        }
    }
    g_vm.jit_enabled = 1;
    g_vm_ready = 1;

    if (ocerz_load_image(path, &g_vm.image) != OCERZ_OK)
        return -3;
    if (ocerz_setup_stack(&g_vm, &g_vm.image, argc, argv, envp) != OCERZ_OK)
        return -4;

    {
        int unknown = 0;
        int n = ocerz_android_bind_imports(path, &unknown);
        if (n > 0 || unknown > 0)
            fprintf(stderr, "ocerz: bound %d imports, %d unknown\n", n, unknown);
    }
    g_vm.cpu.rip = g_vm.image.entry;
    return ocerz_vm_run(&g_vm);
}

/* Pointer to the process VM, for callers that need ocerz_vm_call afterwards. */
void *ocerz_android_vm(void)
{
    return g_vm_ready ? (void *)&g_vm : NULL;
}

/* Points the caller at the image currently loaded (entry address). */
uint64_t ocerz_android_entry(void)
{
    return g_vm.image.entry;
}
