#!/usr/bin/env python3
"""List the instruction boundaries of a PE file from llvm-objdump.

Output: one line per instruction, "<addr> <hexbytes> <mnemonic>".
Standalone prefix lines (lock / rep / rex ...) are merged with the instruction
they prefix.  Lines objdump could not decode ("<unknown>") are dropped: they are
data bytes a linear sweep walked into, not instructions of the program.
"""
import sys, subprocess, re, os

PREFIX_MNEM = {
    'lock', 'rep', 'repz', 'repnz', 'repne', 'data16', 'data32', 'bnd', 'notrack',
    'addr32', 'rex', 'rex.w', 'rex.wb', 'rex.r', 'rex.rx', 'rex.rxb', 'rex.x',
    'rex.xb', 'rex.b', 'xacquire', 'xrelease', 'cs', 'ds', 'es', 'fs', 'gs', 'ss',
}

def main():
    if len(sys.argv) < 3:
        sys.exit('usage: bt_insnlist.py <pe.exe> <out.txt>')
    exe, out = sys.argv[1], sys.argv[2]
    cand = [os.environ.get('OBJDUMP')] if os.environ.get('OBJDUMP') else []
    cand += ['/opt/tools/llvm-18/bin/llvm-objdump', 'llvm-objdump', 'llvm-objdump-18',
             '/usr/lib/llvm-18/bin/llvm-objdump', '/usr/bin/llvm-objdump']
    objdump = next((c for c in cand if c and os.path.exists(c)), None) or next((c for c in cand if c), 'llvm-objdump')
    r = subprocess.run([objdump, '-d', exe], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit('llvm-objdump failed: ' + r.stderr[:200])
    rows = []
    pend = None
    for line in r.stdout.splitlines():
        m = re.match(r'\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s)+)\s*(.*)$', line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        bs = m.group(2).replace(' ', '')
        mnem = (m.group(3) or '').strip()
        word = mnem.split()[0].lower() if mnem else ''
        if '<unknown>' in mnem:
            pend = None
            continue
        if word in PREFIX_MNEM and len(bs) <= 2:
            if pend is None:
                pend = [addr, bs]
            else:
                pend[1] += bs
            continue
        if pend is not None:
            rows.append((pend[0], pend[1] + bs, mnem))
            pend = None
        else:
            rows.append((addr, bs, mnem))
    if pend is not None:
        rows.append((pend[0], pend[1], ''))
    with open(out, 'w') as f:
        for addr, bs, mnem in rows:
            f.write('%x %s %s\n' % (addr, bs, mnem.split()[0] if mnem else ''))
    print('rows %d -> %s' % (len(rows), out))

if __name__ == '__main__':
    main()
