#!/usr/bin/env python3
"""Stream BiNit (binit.wazab.in) single-instruction test cases for the AArchX harness.

Usage: export.py <data_dir> <out> [--state N | --all] [--shard K/N] [--limit M]

The dataset has 1,718,948 test_result rows; loading them all with a join in
DuckDB needs >12 GB and OOMs a 16 GB CI runner, so this streams:
test_cases (11,557 rows) is loaded once into a dict, then test_results is read
with fetchmany() in 50k-row batches and written out as it goes.

Output lines (space separated):
  tcid ophex undef <8 initial gprs> <flags> <mem-present> <mem0> <8 expected gprs> <flags> <mem-present> <mem0> <exc>

`exc` is '-' for a normal outcome, else the dataset's exception_kind with spaces
turned into underscores (Division_Error, Invalid_Opcode, General_Protection_Fault,
Breakpoint, Debug, Segment_Not_Present).  Expected fields are '-' for an exception.

Sharding: --shard K/N keeps test cases whose test_case_id % N == K, so the 4 CI
matrix jobs partition the dataset without overlap.

Skips only what is not a property of x86 semantics:
  * cmpxchg16b (the dataset stores only 8 bytes of the 16-byte memory operand)
  * shld/shrd on a 16-bit operand with count >= 16 (SDM: undefined)
"""
import json, sys, duckdb

def parse_args(argv):
    if len(argv) < 3:
        sys.exit('usage: export.py <data_dir> <out> [--state N | --all] [--shard K/N] [--limit M]')
    data_dir, out = argv[1], argv[2]
    mode, state_idx, shard, limit = 'state', 0, (0, 1), 0
    i = 3
    while i < len(argv):
        a = argv[i]
        if a == '--all': mode = 'all'
        elif a == '--state': i += 1; mode, state_idx = 'state', int(argv[i])
        elif a == '--shard': i += 1; k, n = argv[i].split('/'); shard = (int(k), int(n))
        elif a == '--limit': i += 1; limit = int(argv[i])
        else: sys.exit('unknown option ' + a)
        i += 1
    return data_dir, out, mode, state_idx, shard, limit

data_dir, out, mode, state_idx, shard, limit = parse_args(sys.argv)

con = duckdb.connect()
con.execute("SET threads TO 2")
con.execute("SET memory_limit='2GB'")
con.execute("SET preserve_insertion_order=false")
for t in ('instructions', 'test_cases', 'test_results'):
    con.execute(f"create view {t} as select * from '{data_dir}/{t}.parquet'")

FL = {'CF': 0, 'PF': 1, 'AF': 2, 'ZF': 3, 'SF': 4, 'OF': 5}
regs = ['rax', 'rbx', 'rcx', 'rdx', 'r8', 'r9', 'rbp', 'rsp']

def skip(instruction: str) -> bool:
    """Rows whose oracle value is not a property of the x86 semantics."""
    s = instruction.strip().lower()
    if 'cmpxchg16b' in s:
        return True
    if s.startswith(('shld ', 'shrd ')):
        parts = s.split(',')
        if len(parts) == 3 and 'word ptr' in parts[0] and parts[2].strip() != 'cl':
            # 16-bit shld/shrd with a count >= the operand width is undefined
            # (SDM).  The dataset also carries CL counts: those are filtered
            # per state below, where CL is known.
            try:
                c = int(parts[2].strip(), 0) & 31
            except ValueError:
                return False
            if c >= 16:
                return True
    return False

# test_cases + instructions is small enough to hold in a dict (11.5k rows)
cases = {}
for tcid, opcode, instr, undef, states in con.execute("""
    select tc.test_case_id, tc.opcode, tc.instruction, i.undefined_flags, tc.initial_states
    from test_cases tc join instructions i using(instruction_id)
""").fetchall():
    if skip(instr):
        continue
    if shard[1] > 1 and tcid % shard[1] != shard[0]:
        continue
    um = 0
    for u in (undef or []):
        um |= 1 << FL.get(u, 31)
    cases[tcid] = (opcode, um, json.loads(states), instr)

where = f"where tr.state_index = {state_idx}" if mode == 'state' else ''
if shard[1] > 1:
    where = (where + ' and ' if where else 'where ') + f'tr.test_case_id % {shard[1]} = {shard[0]}'

res = con.execute(f"""
    select tr.test_case_id, tr.state_index, tr.final_state, tr.exception_kind
    from test_results tr {where}
    order by tr.test_case_id, tr.state_index
""")

def is_word_shift_cl(instruction: str) -> bool:
    """16-bit shld/shrd whose count comes from CL (SDM: undefined when CL >= 16).

    Seen through the mnemonic text, not the opcode bytes: the opcode can carry a
    REX prefix (0x43 before 0f) that a prefix-based match misses.
    """
    s = instruction.strip().lower()
    return s.startswith(('shld ', 'shrd ')) and 'word ptr' in s and s.endswith(', cl')

def v(d, k):
    return str(d[k]) if d is not None and k in d else '-'

n = 0
with open(out, 'w') as f:
    while True:
        batch = res.fetchmany(50000)
        if not batch:
            break
        buf = []
        for tcid, sidx, fin_json, exc in batch:
            case = cases.get(tcid)
            if case is None:
                continue
            opcode, um, states, instr = case
            if sidx >= len(states):
                continue
            st = states[sidx]
            if is_word_shift_cl(instr):
                # 16-bit shld/shrd with CL >= 16: undefined per the SDM
                if (st.get('rcx', 0) & 31) >= 16:
                    continue
            init = [str(st.get(r, 0)) for r in regs] + [str(st.get('flag', 0)),
                    ('1' if 'mem0_value' in st else '0'), str(st.get('mem0_value', 0))]
            if exc:
                fin = ['-'] * 8 + ['-', '0', '-']
                ex = str(exc).replace(' ', '_')
            else:
                d = json.loads(fin_json) if fin_json else {}
                fin = [v(d, r) for r in regs] + [v(d, 'flag'),
                       ('1' if 'mem0_value' in d else '0'), v(d, 'mem0_value')]
                ex = '-'
            buf.append('%d %s %d %s %s %s' % (tcid, opcode, um, ' '.join(init), ' '.join(fin), ex))
            n += 1
            if limit and n >= limit:
                break
        f.write('\n'.join(buf) + ('\n' if buf else ''))
        if limit and n >= limit:
            break
print('wrote', n, 'to', out)
