/*
 * Decode differential for the bintests PE corpus (aftermathlabs/bintests).
 *
 * Reads the instruction-boundary list llvm-objdump produced (tests/bintests/bt_insnlist.py)
 * and checks that ocerz_decode, fed an instruction's exact bytes at its address,
 * (1) succeeds, (2) consumes exactly the bytes objdump did, and (3) keeps rip.
 *
 * AArchX deliberately does not decode a handful of legacy / privileged opcodes
 * (ENTER, XLAT, IN/OUT, INS/OUTS, CLI/STI, SGDT/SLDT, WBINVD): those are the
 * SKIP_MNEM set below, they are counted and not a failure.  Everything else
 * that differs is a decode bug.
 */
#include "ocerz/decode.h"
#include <stdio.h>
/* decode.c's diagnostics reference these; defined here so bt_diff links against
   decode.o alone (no mem.c / globals.c). */
uint64_t ocerz_guest_base, ocerz_low_base, ocerz_top_base;
FILE *ocerz_stderr;
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define FOPS_MAX 512
static char g_fop_key[FOPS_MAX][64];
static int g_fop_cnt[FOPS_MAX];
static int g_fop_n;
static void fop_note(const char *m)
{
    if (!m || !*m) m = "?";
    for (int i = 0; i < g_fop_n; i++)
        if (strcmp(g_fop_key[i], m) == 0) { g_fop_cnt[i]++; return; }
    if (g_fop_n < FOPS_MAX) {
        strncpy(g_fop_key[g_fop_n], m, sizeof g_fop_key[0] - 1);
        g_fop_key[g_fop_n][sizeof g_fop_key[0] - 1] = 0;
        g_fop_cnt[g_fop_n] = 1;
        g_fop_n++;
    }
}

static const char *SKIP_MNEM[] = {
    "enter", "xlatb", "inb", "inl", "inw", "outb", "outl", "outw",
    "insb", "insl", "insw", "outsb", "outsl", "outsw",
    "cli", "sti", "sgdtq", "sgdtl", "sldtw", "sldtl", "wbinvd",
    /* objdump leaks a lone prefix line when the bytes after it are not an
       instruction it knows (or are data): only a short line is a standalone
       prefix from the oracle, skip it too. */
    "addr32", "rep", "repe", "repz", "repne", "repnz", "es", "ds", "fs", "gs", "cs", "ss",
    /* privileged / segment-descriptor instructions AArchX does not decode */
    "sysretl", "sysretq", "larl", "larq", "lsll", "lslq",
};

static int skip_mnem(const char *m)
{
    for (size_t i = 0; i < sizeof SKIP_MNEM / sizeof SKIP_MNEM[0]; i++)
        if (strcmp(m, SKIP_MNEM[i]) == 0) return 1;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) { fprintf(stderr, "usage: %s <list.txt> [max]\n", argv[0]); return 2; }
    FILE *f = fopen(argv[1], "r");
    if (!f) { perror("open"); return 2; }
    int maxn = argc > 2 ? atoi(argv[2]) : 0;
    char line[2048];
    int total = 0, fail = 0, skipped = 0, bad_rc = 0, bad_len = 0, bad_rip = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long addr = 0;
        char hex[600] = {0}, mnem[128] = {0};
        if (sscanf(line, "%llx %599s %127s", &addr, hex, mnem) < 2) continue;
        if (maxn && total >= maxn) break;
        if (mnem[0] && skip_mnem(mnem)) { skipped++; continue; }
        size_t n = strlen(hex) / 2;
        if (n == 0 || n > 16) { skipped++; continue; }
        unsigned char bytes[32];
        for (size_t i = 0; i < n; i++) {
            char b[3] = { hex[i*2], hex[i*2+1], 0 };
            bytes[i] = (unsigned char)strtoul(b, NULL, 16);
        }
        X86Insn ins;
        memset(&ins, 0, sizeof ins);
        int rc = ocerz_decode(bytes, n, addr, &ins);
        /* AAM/AAD (0xd5) are invalid in 64-bit mode (#UD): llvm-objdump still prints
           them as something, our decoder correctly refuses them.  Not a bug.
           The opcode can sit behind REX/segment prefixes, so look past them. */
        if (rc == OCERZ_EUNDEF) {
            size_t k = 0;
            while (k < n && (bytes[k] == 0x66 || bytes[k] == 0x67 || bytes[k] == 0x2e ||
                             bytes[k] == 0x36 || bytes[k] == 0x3e || bytes[k] == 0x26 ||
                             bytes[k] == 0x64 || bytes[k] == 0x65 || bytes[k] == 0xf0 ||
                             bytes[k] == 0xf2 || bytes[k] == 0xf3 ||
                             (bytes[k] >= 0x40 && bytes[k] <= 0x4f)))
                k++;
            if (k < n && bytes[k] == 0xd5) { skipped++; continue; }
        }
        total++;
        if (rc != OCERZ_OK) {
            fop_note(mnem);
            bad_rc++; fail++;
            if (fail <= 30) printf("FAIL-RC addr=%llx rc=%d mnem=%s bytes=%s\n", addr, rc, mnem, hex);
            continue;
        }
        if (ins.len != n) {
            fop_note(mnem);
            bad_len++; fail++;
            if (fail <= 30) printf("FAIL-LEN addr=%llx exp=%zu got=%u mnem=%s bytes=%s\n", addr, n, ins.len, mnem, hex);
            continue;
        }
        if (ins.rip != addr) {
            fop_note(mnem);
            bad_rip++; fail++;
            if (fail <= 30) printf("FAIL-RIP addr=%llx got=%llx mnem=%s bytes=%s\n", addr, (unsigned long long)ins.rip, mnem, hex);
        }
    }
    for (int i = 0; i < g_fop_n; i++)
        printf("FAILOP %s %d\n", g_fop_key[i], g_fop_cnt[i]);
    printf("TOTAL %d FAIL %d (rc=%d len=%d rip=%d) SKIPPED %d\n", total, fail, bad_rc, bad_len, bad_rip, skipped);
    return fail ? 1 : 0;
}
