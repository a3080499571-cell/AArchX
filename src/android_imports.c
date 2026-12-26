/*
 * Binding a loaded x86_64 Mach-O image's imports to the host functions the
 * Android bridge has registered.
 *
 * A Darwin x86_64 image calls an external symbol through its own __stubs:
 *
 *     __stubs:   ff 25 <disp32>     jmp qword ptr [rip + disp32]
 *     __got / __la_symbol_ptr:      the pointer the stub reads
 *
 * The loader (src/loader.c) maps the segments and leaves those slots as the
 * file has them; dyld would fill them in.  We have no dyld, so this file walks
 * the image once more: it reads LC_SYMTAB and LC_DYSYMTAB, finds every
 * external symbol (n_type has N_UNDF and N_EXT set, n_value == 0), looks the
 * name up in the Android bridge, and points the symbol's slots at an x86 stub
 * of our own, written into a page mapped for the image:
 *
 *     __android_stub:  mov eax, (3 << 24) | entry   ; b8 .. .. .. ..
 *                      syscall                     ; 0f 05
 *                      ret                         ; c3
 *
 * That is the custom syscall the test bridge already drives (class 3, entry
 * index): the guest's registers are converted to the arm64 calling convention
 * by src/abi.c, the host function is called, and the result comes back in
 * rax.  A name the bridge does not know is left alone and counted.
 *
 * The slots come from the section types: __la_symbol_ptr (lazy), __got (non
 * lazy), __stubs.  A slot in a data section holds a pointer; a slot in __stubs
 * is a 6-byte "jmp [rip+disp32]", so the same stub pointer is not written
 * there -- the __stubs bytes are replaced with a direct "jmp rel32" to the stub
 * (5 bytes + nop).  The slot's own section says which.
 */
#include "ocerz/types.h"
#include "ocerz/mem.h"
#include "ocerz/android_compat.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ANDROID_STUB_BYTES 16

/* The bridge API (src/android_bridge.c). */
int ocerz_android_bridge_lookup(const char *name);

struct android_import_stats {
    int bound;
    int unknown;
};

/* One page of stubs for one image: 16 bytes each, up to 4096 of them. */
static uint64_t g_stub_page;
static int g_stub_next;

static uint64_t stub_for(int entry_no)
{
    if (!g_stub_page) {
        g_stub_page = ocerz_map_anywhere(0x1000, 7 /* RWX */);
        if (!g_stub_page)
            return 0;
        g_stub_next = 0;
        fprintf(stderr, "ocerz: import stub page at %#llx\n", (unsigned long long)g_stub_page);
    }
    if (g_stub_next >= 256)
        return 0;
    uint8_t *p = (uint8_t *)ocerz_g2h(g_stub_page) + (size_t)g_stub_next * ANDROID_STUB_BYTES;
    memset(p, 0x90, ANDROID_STUB_BYTES);
    p[0] = 0xb8;                                  /* mov eax, imm32 */
    uint32_t v = (uint32_t)((3u << 24) | (uint32_t)entry_no);
    memcpy(p + 1, &v, 4);
    p[5] = 0x0f;                                  /* syscall */
    p[6] = 0x05;
    p[7] = 0xc3;                                  /* ret */
    return g_stub_page + (uint64_t)g_stub_next++ * ANDROID_STUB_BYTES;
}

/* Write a 5-byte relative jmp from `at` (guest) to `to` (guest), plus a nop,
   over a 6-byte __stubs entry. */
static void patch_stub_jmp(uint64_t at, uint64_t to)
{
    uint8_t *p = (uint8_t *)ocerz_g2h(at);
    int64_t rel = (int64_t)to - (int64_t)(at + 5);
    p[0] = 0xe9;
    memcpy(p + 1, &rel, 4);
    p[5] = 0x90;
}

/* Bind every import of the image at `path` that the bridge knows.
   Returns the number of imports bound; *unknown_out gets the count of names
   the bridge does not know (may be NULL). */
int ocerz_android_bind_imports(const char *path, int *unknown_out)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    struct mach_header_64 mh;
    if (read(fd, &mh, sizeof mh) != (ssize_t)sizeof mh || mh.magic != 0xfeedfacfu ||
        mh.cputype != 0x01000007u) {
        close(fd);
        return 0;
    }
    uint8_t *cmds = (uint8_t *)malloc(mh.sizeofcmds);
    if (!cmds) { close(fd); return -1; }
    if (pread(fd, cmds, mh.sizeofcmds, (off_t)sizeof mh) != (ssize_t)mh.sizeofcmds) {
        free(cmds); close(fd); return -1;
    }

    uint64_t text_base = 0;       /* the __TEXT segment's vmaddr: file off 0 */
    int have_base = 0;
    struct symtab_command *symt = NULL;
    struct dysymtab_command *dsymt = NULL;
    uint32_t at = 0;
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        if (at + 8 > mh.sizeofcmds)
            break;
        uint32_t cmd, cmdsize;
        memcpy(&cmd, cmds + at, 4);
        memcpy(&cmdsize, cmds + at + 4, 4);
        if (cmdsize < 8 || at + cmdsize > mh.sizeofcmds)
            break;
        if (cmd == 0x19u /* LC_SEGMENT_64 */ && cmdsize >= sizeof(struct segment_command_64)) {
            struct segment_command_64 sc;
            memcpy(&sc, cmds + at, sizeof sc);
            if (sc.fileoff == 0 && sc.filesize > 0 && !have_base) {
                text_base = sc.vmaddr;
                have_base = 1;
            }
        } else if (cmd == 0x02u /* LC_SYMTAB */ && cmdsize >= sizeof(struct symtab_command)) {
            symt = (struct symtab_command *)calloc(1, sizeof *symt);
            memcpy(symt, cmds + at, sizeof *symt);
        } else if (cmd == 0x0bu /* LC_DYSYMTAB */ && cmdsize >= sizeof(struct dysymtab_command)) {
            dsymt = (struct dysymtab_command *)calloc(1, sizeof *dsymt);
            memcpy(dsymt, cmds + at, sizeof *dsymt);
        }
        at += cmdsize;
    }
    free(cmds);
    if (!have_base || !symt || !dsymt || symt->nsyms == 0) {
        free(symt); free(dsymt); close(fd);
        return 0;
    }
    /* the sections: which one holds the stub pointers, the lazy pointers, the got */
    uint64_t stubs_addr = 0, stubs_size = 0;
    uint64_t lazy_addr = 0, lazy_size = 0;
    uint64_t got_addr = 0, got_size = 0;
    uint8_t *cmds2 = (uint8_t *)malloc(mh.sizeofcmds);
    if (cmds2 && pread(fd, cmds2, mh.sizeofcmds, (off_t)sizeof mh) == (ssize_t)mh.sizeofcmds) {
        uint32_t a2 = 0;
        for (uint32_t i = 0; i < mh.ncmds; i++) {
            if (a2 + 8 > mh.sizeofcmds) break;
            uint32_t cmd, cmdsize;
            memcpy(&cmd, cmds2 + a2, 4); memcpy(&cmdsize, cmds2 + a2 + 4, 4);
            if (cmdsize < 8 || a2 + cmdsize > mh.sizeofcmds) break;
            if (cmd == 0x19u && cmdsize >= sizeof(struct segment_command_64)) {
                struct segment_command_64 sc;
                memcpy(&sc, cmds2 + a2, sizeof sc);
                uint32_t so = a2 + (uint32_t)sizeof(struct segment_command_64);
                for (uint32_t k = 0; k < sc.nsects && so + sizeof(struct section_64) <= a2 + cmdsize; k++, so += sizeof(struct section_64)) {
                    struct section_64 s;
                    memcpy(&s, cmds2 + so, sizeof s);
                    uint32_t type = s.flags & 0xffu;
                    if (type == 8u /* S_SYMBOL_STUBS */) { stubs_addr = s.addr; stubs_size = s.size; }
                    else if (type == 7u /* S_LAZY_SYMBOL_POINTERS */) { lazy_addr = s.addr; lazy_size = s.size; }
                    else if (type == 6u /* S_NON_LAZY_SYMBOL_POINTERS */) { got_addr = s.addr; got_size = s.size; }
                }
            }
            a2 += cmdsize;
        }
    }
    free(cmds2);

    /* the symbol table and strings */
    struct nlist_64 *syms = (struct nlist_64 *)malloc((size_t)symt->nsyms * sizeof *syms);
    char *strs = (char *)malloc(symt->strsize);
    if (!syms || !strs ||
        pread(fd, syms, (size_t)symt->nsyms * sizeof *syms, symt->symoff) !=
            (ssize_t)((size_t)symt->nsyms * sizeof *syms) ||
        pread(fd, strs, symt->strsize, symt->stroff) != (ssize_t)symt->strsize) {
        free(syms); free(strs); free(symt); free(dsymt); close(fd);
        return -1;
    }
    close(fd);

    int bound = 0, unknown = 0;
    for (uint32_t i = 0; i < symt->nsyms; i++) {
        struct nlist_64 n = syms[i];
        /* an undefined, external symbol: N_TYPE is N_UNDF (0), N_EXT set */
        if ((n.n_type & 0x0eu) != 0 || !(n.n_type & 1) || n.n_value != 0)
            continue;
        if (n.n_strx == 0 || n.n_strx >= symt->strsize)
            continue;
        const char *name = strs + n.n_strx;
        if (!name[0])
            continue;
        int entry_no = ocerz_android_bridge_lookup(name);
        if (entry_no < 0) {
            unknown++;
            continue;
        }
        uint64_t stub = stub_for(entry_no);
        if (!stub)
            break;
        /* The pointers and the stubs are indexed in the same order as the
           undefined symbols appear among all symbols: the first external
           undefined symbol is entry 0 of both pointer sections. */
        int ord = 0;
        for (uint32_t j = 0; j < i; j++) {
            struct nlist_64 m = syms[j];
            if ((m.n_type & 0x0eu) == 0 && (m.n_type & 1) && m.n_value == 0)
                ord++;
        }
        if (lazy_addr && (uint64_t)(ord * 8) < lazy_size)
            ocerz_st(lazy_addr + (uint64_t)ord * 8, 8, stub);
        if (got_addr && (uint64_t)(ord * 8) < got_size)
            ocerz_st(got_addr + (uint64_t)ord * 8, 8, stub);
        /* __stubs entries are "jmp qword ptr [rip+disp32]" through those slots,
           so writing the slot is enough.  Do not patch the stub itself: it is in
           __TEXT, kilometres below the stub page, and a rel32 jump cannot
           reach that far. */
        (void)stubs_addr; (void)stubs_size;
        bound++;
    }
    free(syms); free(strs); free(symt); free(dsymt);
    if (unknown_out)
        *unknown_out = unknown;
    return bound;
}
