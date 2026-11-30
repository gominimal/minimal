# Cost recorded in run-3

From run-3's own Verus output (each copy's `--output-json`, `times-ms.smt.smt-run-module-times[].function-breakdown`,
field `rlimit`), Verus at `--rlimit 0.3`, default seed. The `cost` column of run-3.tsv lists every cost entry of the
run; these are all of them, eight copies of 609:

- answer:Z-2: `theorem_ta5_a_new_admission_passed_the_check` (answer.rs) 900,000.
- ag-cPL2-DA9: `theorem_da3_addresses_come_from_the_chain` (dnsa.rs) 670,306.
- flow:L-8: `theorem_g6c_reset_lingers` (flow.rs) 900,000.
- flow:O-17: `lemma_at_port_key` (flow.rs) 900,000.
- review2:5: `judge_row` (judge.rs) 1,042,553.
- pins:F11: `theorem_gd_b_first_owner_keeps` 184,282 and `lemma_resolve_base` 277,379 (pins.rs).
- pins:F15': `theorem_gd_b_first_owner_keeps` 178,705 and `lemma_resolve_base` 548,818 (pins.rs).
- resolve:R14: `theorem_gd_f_expired_comes_back_fresh` (pins.rs) 566,242.

Each is a function Verus reported "rlimit exceeded" in, in a copy whose edit is elsewhere or makes the function's own
proof harder; each of these copies is also rejected at a place within its control's fail_in. An rlimit error is
cost, not a place: it does not count against `fail_in`. Where the JSON's per-function rlimit is below the ceiling
(900,000 for one query at 0.3), it is the function's total over its queries, not the failing query's count.
