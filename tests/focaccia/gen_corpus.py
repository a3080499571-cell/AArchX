#!/usr/bin/env python3
"""Emit fxstep input lines for a low-address x86_64 instruction corpus.

Each line: <id> <ophex> <rflags-hex> <mem0-value-hex> <16 GPRs hex>
Registers default to 0 except the operand base (RBX) set to MEM0_ADDR so
memory-operand forms stay in the low mapped window (Focaccia/miasm cannot
disassemble above 4 GB).

Usage: gen_corpus.py [out.txt]
"""
import sys

MEM0_ADDR = 0x01000100
RBX = 1  # RBX is index 1 in the 16-GPR order

# (name, bytes hex, rflags, mem0, extra register overrides {index: value})
CASES = []

def add(name, hexbytes, flags=0x202, mem0=0, regs=None):
    CASES.append((name, hexbytes, flags, mem0, dict(regs or {})))

# ALU register forms, 8/16/32/64
for op, mn in [(0x01, 'add'), (0x09, 'or'), (0x21, 'and'), (0x29, 'sub'),
               (0x31, 'xor'), (0x39, 'cmp'), (0x11, 'adc'), (0x19, 'sbb')]:
    for rex, w in [('', '8'), ('66', '16'), ('', '32'), ('48', '64')]:
        pass
# explicit encodings (REX.W for 64-bit, 66 for 16-bit, none for 32-bit)
def rr(op, r1, r2, bits):
    """op r/m, r : modrm = 11 r2 r1"""
    if bits == 64: pre = '48'
    elif bits == 16: pre = '66'
    else: pre = ''
    modrm = 0xC0 | (r2 << 3) | r1
    return pre + '%02x%02x' % (op, modrm)

ALUOPS = [(0x01,'add'),(0x09,'or'),(0x21,'and'),(0x29,'sub'),(0x31,'xor'),
          (0x39,'cmp'),(0x11,'adc'),(0x19,'sbb'),(0x85,'test')]
for op, mn in ALUOPS:
    for bits in (16, 32, 64):
        add('%s.%d' % (mn, bits), rr(op, 0, 3, bits), flags=0x202 | (1 << 0), regs={RBX: 0x1122334455667788})
        add('%s.%d.sf' % (mn, bits), rr(op, 0, 3, bits), flags=0x202 | (1 << 7), regs={RBX: 0x8000000080000000})
        add('%s.%d.of' % (mn, bits), rr(op, 0, 3, bits), flags=0x202 | (1 << 11), regs={RBX: 0x7fffffff7fffffff})
# 8-bit forms
for op, mn in ALUOPS:
    add('%s.8' % mn, '00%02x' % (0xC0 | (3 << 3) | 0), flags=0x202, regs={0: 0xF0, RBX: 0x0F})
    add('%s.8b' % mn, '00%02x' % (0xC0 | (3 << 3) | 0), flags=0x202, regs={0: 0x80, RBX: 0x01})
# shifts by cl and immediate
for op, mn in [(0xD1,'r_1'), (0xD3,'r_cl'), (0xC1,'r_imm')]:
    for bits, pre in [(16,'66'), (32,''), (64,'48')]:
        if op == 0xC1:
            for c in (1, 7, 13):
                add('%s.%d.%d' % (mn, bits, c), pre + '%02x%02x%02x' % (0xC1, 0xC0 | (4 << 3) | 0, c),
                    flags=0x202, regs={0: 0x8000000080000001, 1: 0})
        else:
            add('%s.%d' % (mn, bits), pre + '%02x%02x' % (op, 0xC0 | (4 << 3) | 0),
                flags=0x202 | (1 << 0), regs={0: 0x8000000080000001, 1: 5})
# imul / mul / div / idiv
for bits, pre in [(16,'66'), (32,''), (64,'48')]:
    add('imul.%d' % bits, pre + '0faf%02x' % (0xC0 | (3 << 3) | 0), flags=0x202, regs={0: 0x7fffffff7fffffff, RBX: 0x12345})
    if bits != 16:
        add('imul3.%d' % bits, pre + '69%02x12345678' % (0xC0 | (0 << 3) | 0), flags=0x202, regs={0: 3})
    add('mul.%d' % bits, pre + 'f7%02x' % (0xC0 | (4 << 3) | 1), flags=0x202, regs={0: 0xffffffffffffffff, 1: 0xffffffffffffffff})
    # div: RDX:RAX / RBX  -- keep the quotient in range so no #DE is raised
    add('div.%d' % bits, pre + 'f7%02x' % (0xC0 | (6 << 3) | 3), flags=0x202,
        regs={0: 1000, 1: 7, 3: 0, 2: 0})
    add('neg.%d' % bits, pre + 'f7%02x' % (0xC0 | (3 << 3) | 0), flags=0x202, regs={0: 0x8000000080000000})
    add('not.%d' % bits, pre + 'f7%02x' % (0xC0 | (2 << 3) | 0), flags=0x202, regs={0: 0xdeadbeefdeadbeef})
    add('inc.%d' % bits, pre + 'ff%02x' % (0xC0 | (0 << 3) | 0), flags=0x202 | (1 << 0), regs={0: 0xffffffffffffffff})
    add('dec.%d' % bits, pre + 'ff%02x' % (0xC0 | (1 << 3) | 0), flags=0x202 | (1 << 0), regs={0: 0x8000000080000000})
# bswap / movzx / movsx / lea / xchg / bt / bts / btr / btc / popcnt / lzcnt / tzcnt
add('bswap64', '480fc8', regs={0: 0x0123456789abcdef})
add('bswap32', '0fc8', regs={0: 0x89abcdef})
add('movzx8', '0fb6c3', regs={0: 0, RBX: 0x80})
add('movzx16', '0fb7c3', regs={0: 0, RBX: 0x8000})
add('movsx8', '0fbec3', regs={0: 0, RBX: 0x80})
add('movsx16', '0fbfc3', regs={0: 0, RBX: 0x8000})
add('movsxd', '4863c3', regs={0: 0, RBX: 0x80000000})
add('lea', '488d4305', regs={0: 0, RBX: 0x1000})
add('xchg', '480fc1d8', regs={0: 1, RBX: 2})
for op, mn in [(0xA3,'bt'), (0xAB,'bts'), (0xB3,'btr'), (0xBB,'btc')]:
    add('%s_r' % mn, '480f%02x%02x' % (op, 0xC0 | (3 << 3) | 0), flags=0x202, regs={0: 0x8000000000000001, RBX: 63})
    # 0F BA /4 ib = bt, /5 = bts, /6 = btr, /7 = btc  (ModRM.reg selects the op)
    grp = {0xA3: 4, 0xAB: 5, 0xB3: 6, 0xBB: 7}[op]
    add('%s_imm' % mn, '480fba%02x07' % (0xC0 | (grp << 3) | 0), flags=0x202, regs={0: 0x1})
add('popcnt', 'f3480fb8c3', regs={0: 0, RBX: 0x1234567890abcdef})
add('lzcnt', 'f3480fbdc3', regs={0: 0, RBX: 0x0010000000000000})
add('tzcnt', 'f3480fbcc3', regs={0: 0, RBX: 0x0010000000000000})
# cmov / setcc
for cc in range(16):
    add('cmov%d' % cc, '480f4%xc3' % (cc & 7) if cc < 8 else '480f4%xc3' % (cc & 7), flags=0x202 | (1 << 0) | (1 << 6),
        regs={0: 0xAAAAAAAAAAAAAAAA, RBX: 0x5555555555555555})
    add('set%d' % cc, '0f9%x%02x' % (cc & 7, 0xC0) if cc < 8 else '0f9%x%02x' % (cc & 7, 0xC0), flags=0x202 | (1 << 0), regs={0: 0xFFFFFFFFFFFFFFFF})
# memory forms (rbx = MEM0_ADDR, mem0 value set below)
MEMM = 0x123456789ABCDEF0
add('add_mem64', '480103', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0x1111111111111111})
add('add_mem32', '0103', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0x11111111})
add('sub_mem16', '66012b', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0x2222})
add('cmp_mem8', '3803', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0xF0})
add('xor_mem64', '483103', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0xFFFFFFFFFFFFFFFF})
add('adc_mem64', '481113', flags=0x202 | (1 << 0), mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0x1111111111111111})
add('sbb_mem64', '48111b', flags=0x202 | (1 << 0), mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0x1111111111111111})
add('shl_mem64', '48c12307', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR})
add('sar_mem32', 'c12b05', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR})
add('not_mem64', '48f713', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR})
add('neg_mem64', '48f71b', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR})
add('inc_mem16', '66ff03', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR})
add('xchg_mem64', '488713', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0xCAFEBABECAFEBABE})
add('cmpxchg_mem32', '0fb103', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0x12345678, 2: 0x11111111})
add('cmpxchg_mem64_ne', '480fb10b', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0x123456789abcdef0, 2: 0x1111111111111111})
add('xadd_mem64', '480fc103', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 7})
add('bt_mem64', '480fa30b', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 2: 5})
add('bts_mem64', '480fab0b', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 2: 5})
add('btr_mem64', '480fb30b', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 2: 5})
add('btc_mem64', '480fbb0b', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 2: 5})
add('mov_mem64', '488903', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 0x0102030405060708})
add('movzx_mem8', '0fb603', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR})
add('movsx_mem16', '0fbf03', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR})
add('imul_mem64', '480faf03', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR, 0: 3})
add('lea_mem', '488d4307', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR})
add('popcnt_mem', 'f3480fb803', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR})
add('movdqu_xmm', 'f30f6f03', flags=0x202, mem0=MEMM, regs={RBX: MEM0_ADDR})

def main():
    out = sys.argv[1] if len(sys.argv) > 1 else '/tmp/fx_corpus.txt'
    regs16 = ['RAX','RBX','RCX','RDX','RSI','RDI','RBP','RSP',
              'R8','R9','R10','R11','R12','R13','R14','R15']
    with open(out, 'w') as f:
        for i, (name, hb, flags, mem0, regs) in enumerate(CASES, 1):
            g = [regs.get(k, 0) for k in range(16)]
            f.write('%d %s %x %x %s\n' % (i, hb, flags, mem0, ' '.join('%x' % v for v in g)))
    print('wrote %d cases' % len(CASES))

if __name__ == '__main__':
    main()
