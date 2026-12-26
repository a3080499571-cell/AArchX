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

/* Run the x86_64 Mach-O at `path` with the given argv (argv[0] is the image
   path).  Returns the guest exit code, or a negative number on a setup
   failure: -1 mem_init, -2 vm_init, -3 load_image, -4 setup_stack. */
int ocerz_android_run(const char *path, int argc, char **argv, char **envp)
{
    if (ocerz_android_mem_init() != 0)
        return -1;
    memset(&g_vm, 0, sizeof g_vm);
    if (ocerz_vm_init(&g_vm) != 0)
        return -2;
    g_vm.jit_enabled = 1;
    g_vm_ready = 1;

    if (ocerz_load_image(path, &g_vm.image) != OCERZ_OK)
        return -3;
    if (ocerz_setup_stack(&g_vm, &g_vm.image, argc, argv, envp) != OCERZ_OK)
        return -4;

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
