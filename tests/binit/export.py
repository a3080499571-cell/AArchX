#!/usr/bin/env python3
"""Export BiNit (binit.wazab.in) single-instruction test cases for the AArchX harness.

Usage: export.py <data_dir> <out> [--state N | --all] [--shard K/N]

Output lines (space separated):
  tcid ophex undef regs8(initial) flags(mem:present memv) expected8 flags(mem:present memv) exc

`undef` is a bit mask of CF/PF/AF/ZF/SF/OF that the dataset marks undefined.
`exc` is '-' for a normal outcome, else the dataset's exception_kind
(Division Error, Invalid Opcode, General Protection Fault, Breakpoint, Debug,
Segment Not Present).  Expected fields are '-' when the outcome is an exception.

With --all every test_result row is exported (1,718,948 rows over the dataset);
--state N exports only the rows with state_index == N (the old behaviour);
--shard K/N keeps rows whose row number modulo N is K, so a job can take a slice.

Skips only what is not a property of the x86 semantics:
  * cmpxchg16b: the dataset stores only 8 bytes of the 16-byte memory operand
  * shld/shrd on a 16-bit operand with count >= 16 (SDM: undefined)
"""
import json, sys, duckdb

def parse_args(argv):
    data_dir = argv[1] if len(argv) > 1 else '/tmp/binit'
    out = argv[2] if len(argv) > 2 else '/tmp/binit/cases.txt'
    mode = ('state', 0)
    shard = (0, 1)
    i = 3
    while i < len(argv):
        a = argv[i]
        if a == '--all':
            mode = ('all', None)
        elif a == '--state':
            i += 1; mode = ('state', int(argv[i]))
        elif a == '--shard':
            i += 1; k, n = argv[i].split('/'); shard = (int(k), int(n))
        elif a == '--limit':
            i += 1; mode = mode + (int(argv[i]),)
        i += 1
    return data_dir, out, mode, shard

data_dir, out, mode, shard = parse_args(sys.argv)

con = duckdb.connect()
for t in ('instructions', 'test_cases', 'test_results'):
    con.execute(f"create view {t} as select * from '{data_dir}/{t}.parquet'")

FL = {'CF': 0, 'PF': 1, 'AF': 2, 'ZF': 3, 'SF': 4, 'OF': 5}
regs = ['rax', 'rbx', 'rcx', 'rdx', 'r8', 'r9', 'rbp', 'rsp']

where = ''
if mode[0] == 'state':
    where = f'where tr.state_index = {mode[1]}'
rows = con.execute(f"""
  select tc.test_case_id, tc.opcode, tc.instruction, i.undefined_flags, tc.initial_states,
         tr.state_index, tr.final_state, tr.exception_kind
  from test_cases tc join instructions i using(instruction_id)
  join test_results tr using(test_case_id)
  {where}
  order by tc.test_case_id, tr.state_index
""").fetchall()

def skip(instruction: str) -> bool:
    s = instruction.strip().lower()
    if 'cmpxchg16b' in s:
        return True
    if s.startswith(('shld ', 'shrd ')):
        parts = s.split(',')
        if len(parts) == 3 and 'word ptr' in parts[0]:
            try:
                c = int(parts[2].strip(), 0) & 31
            except ValueError:
                return False
            if c >= 16:
                return True
    return False

n = 0
out_lines = []
with open(out, 'w') as f:
    for idx, (tcid, opcode, instr, undef, init_json, sidx, fin_json, exc) in enumerate(rows):
        if shard[1] > 1 and idx % shard[1] != shard[0]:
            continue
        if skip(instr):
            continue
        st = json.loads(init_json)[sidx]
        um = 0
        for u in (undef or []):
            um |= 1 << FL.get(u, 31)
        def v(d, k):
            return str(d[k]) if d is not None and k in d else '-'
        init_parts = [str(st.get(r, 0)) for r in regs] + [str(st.get('flag', 0)),
                    ('1' if 'mem0_value' in st else '0'), str(st.get('mem0_value', 0))]
        if exc:
            # exception outcome: the expected state is not recorded
            fin_parts = ['-'] * 8 + ['-', '0', '-']
            ex = str(exc).replace(' ', '_')
        else:
            fin = json.loads(fin_json) if fin_json else {}
            fin_parts = [v(fin, r) for r in regs] + [v(fin, 'flag'),
                        ('1' if 'mem0_value' in fin else '0'), v(fin, 'mem0_value')]
            ex = '-'
        f.write('%d %s %d %s %s %s\n' % (tcid, opcode, um, ' '.join(init_parts),
                                          ' '.join(fin_parts), ex))
        n += 1
print('wrote', n, 'to', out)
