/*
 * Minimal x86_64 execution smoke test for Android.
 *
 * Loads a tiny x86_64 Mach-O image (x86_add3: `long add3(long a, long b, long c)`)
 * through the AArchX loader, maps guest memory, and calls the function through
 * ocerz_vm_call.  The call goes through the JIT: a block of x86 is translated
 * to arm64 and run.  The result is checked, so a translated block that is wrong
 * prints a mismatch instead of passing.
 *
 * The syscall layer is a weak stub on Android, so this avoids syscalls and
 * exercises only load + translate + call + return.
 */
#include <stdio.h>
#include <stdint.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

#define IMAGE_PATH "/data/local/tmp/x86_add3"

typedef struct OcerzImage {
    uint64_t entry;
    int entry_is_unixthread;
    uint64_t mh_gaddr;
    uint64_t vmaddr_lo;
    uint64_t vmaddr_hi;
    uint64_t slide;
    int is_pie;
    char path[1024];
} OcerzImage;

static unsigned char vmbuf[1 << 20] __attribute__((aligned(64)));

/* the guest stack: the call pushes a return address, so leave room below the top */
static unsigned char guest_stack[1 << 20] __attribute__((aligned(64)));

int main(void) {
    setenv("OCERZ_JIT_CODE_KB", "65536", 1);
    setenv("OCERZ_TCACHE", "off", 1);
    void *h = dlopen("/data/local/tmp/libocerz.so", RTLD_NOW | RTLD_LOCAL);
    if (!h) { printf("dlopen FAIL: %s\n", dlerror()); return 1; }

    int (*vm_init)(void *) = dlsym(h, "ocerz_vm_init");
    int (*mem_init)(uint64_t, uint64_t) = dlsym(h, "ocerz_mem_init");
    int (*load_image)(const char *, void *) = dlsym(h, "ocerz_load_image");
    uint64_t (*vm_call)(void *, uint64_t, const uint64_t *, int, uint64_t) = dlsym(h, "ocerz_vm_call");
    uint64_t (*vm_sentinel)(void) = dlsym(h, "ocerz_vm_call_sentinel");
    void (*install_handlers)(void *) = dlsym(h, "ocerz_vm_install_handlers");
    (void)vm_sentinel;
    printf("vm_init=%p mem_init=%p load_image=%p vm_call=%p sentinel=%p\n",
           vm_init, mem_init, load_image, vm_call, vm_sentinel);
    if (!vm_init || !mem_init || !load_image || !vm_call) { printf("missing symbol\n"); return 2; }

    if (mem_init(0x100000000ull, 0x900000000ull) != 0) { printf("mem_init FAIL\n"); return 3; }
    if (vm_init(vmbuf) != 0) { printf("vm_init FAIL\n"); return 4; }

    static OcerzImage img;
    if (load_image(IMAGE_PATH, &img) != 0) { printf("load_image FAIL\n"); return 5; }
    printf("loaded: entry=%#llx vmaddr=%#llx..%#llx pie=%d\n",
           (unsigned long long)img.entry, (unsigned long long)img.vmaddr_lo,
           (unsigned long long)img.vmaddr_hi, img.is_pie);

    if (install_handlers) install_handlers(vmbuf);

    /* add3's address is the image entry we linked at (_add3 as -e). */
    uint64_t args[3] = { 1, 2, 3 };
    uint64_t top = (uint64_t)(uintptr_t)(guest_stack + sizeof guest_stack - 64);
    uint64_t r = vm_call(vmbuf, img.entry, args, 3, top);
    printf("add3(1,2,3) -> %llu (want 6)\n", (unsigned long long)r);
    if (r != 6) { printf("MISMATCH\n"); return 9; }
    printf("exec OK\n");
    return 0;
}
