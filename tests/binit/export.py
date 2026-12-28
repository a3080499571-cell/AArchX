#!/usr/bin/env python3
"""Export BiNit (binit.wazab.in) single-instruction test cases for the AArchX harness.

Skips:
  * exception outcomes (the harness does not deliver faults)
  * cmpxchg16b: the dataset stores only 8 bytes of the 16-byte memory operand (mem0_value),
    the oracle's high half is not recorded (0xC000000000000000 in the published results)
  * shld/shrd on a 16-bit operand with count >= 16: undefined behaviour per the Intel SDM
    (the oracle records the i7-1165G7's unspecified result)
"""
import json, sys, duckdb

data_dir = sys.argv[1] if len(sys.argv) > 1 else '/tmp/binit'
out = sys.argv[2] if len(sys.argv) > 2 else '/tmp/binit/cases.txt'
state_idx = int(sys.argv[3]) if len(sys.argv) > 3 else 0

con = duckdb.connect()
for t in ('instructions', 'test_cases', 'test_results'):
    con.execute(f"create view {t} as select * from '{data_dir}/{t}.parquet'")

FL = {'CF': 0, 'PF': 1, 'AF': 2, 'ZF': 3, 'SF': 4, 'OF': 5}
regs = ['rax', 'rbx', 'rcx', 'rdx', 'r8', 'r9', 'rbp', 'rsp']

rows = con.execute("""
  select tc.test_case_id, tc.opcode, i.undefined_flags, tc.initial_states,
         tr.state_index, tr.final_state
  from test_cases tc join instructions i using(instruction_id)
  join test_results tr using(test_case_id)
  where tr.exception_kind is null and tr.state_index = ?
  order by tc.test_case_id, tr.state_index
""", [state_idx]).fetchall()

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
with open(out, 'w') as f:
    for tcid, opcode, undef, init_json, sidx, fin_json in rows:
        instr = con.execute("select instruction from test_cases where test_case_id=?", [tcid]).fetchone()[0]
        if skip(instr):
            continue
        st = json.loads(init_json)[sidx]
        fin = json.loads(fin_json) if fin_json else {}
        um = 0
        for u in (undef or []):
            um |= 1 << FL.get(u, 31)
        def v(d, k):
            return str(d[k]) if k in d else '-'
        init_parts = [str(st.get(r, 0)) for r in regs] + [str(st.get('flag', 0)),
                    ('1' if 'mem0_value' in st else '0'), str(st.get('mem0_value', 0))]
        fin_parts = [v(fin, r) for r in regs] + [v(fin, 'flag'),
                    ('1' if 'mem0_value' in fin else '0'), v(fin, 'mem0_value')]
        f.write('%d %s %d %s %s\n' % (tcid, opcode, um, ' '.join(init_parts), ' '.join(fin_parts)))
        n += 1
print('wrote', n, 'to', out)
