"""Measure a permissive eligibility heuristic on native Hex-Rays output.

Run with D810 disabled on a fresh database in a disposable directory.
RESULT=rows.jsonl GROUP=fixture idat -A -S/path/to/ctree_eligibility.py input
GROUP=library samples up to 220 functions with seed 810. A negative result
does not establish that D810 would leave the function unchanged.
"""

import json
import os
import random
import time

import ida_auto
import ida_funcs
import ida_hexrays as h
import ida_pro
import idautils
import idc


class Scan(h.ctree_visitor_t):
    def __init__(self):
        super().__init__(h.CV_FAST)
        self.ops = set()

    def visit_expr(self, e):
        self.ops.add(e.op)
        return 0

    def visit_insn(self, i):
        self.ops.add(i.op)
        return 0


bits = {h.cot_band, h.cot_bor, h.cot_xor, h.cot_bnot}
math = {h.cot_add, h.cot_sub, h.cot_mul, h.cot_neg, h.cot_shl}
loops = {h.cit_while, h.cit_for, h.cit_do, h.cit_goto}
branch = {h.cit_if, h.cit_switch}


def check(c):
    v = Scan()
    v.apply_to(c.body, None)
    return bool(bits & v.ops and math & v.ops), bool(loops & v.ops and branch & v.ops)


def measure(e):
    result = dict(ea=e, name=idc.get_func_name(e), size=ida_funcs.get_func(e).size())
    try:
        start = time.perf_counter_ns()
        c = h.decompile(e)
        result["native_us"] = (time.perf_counter_ns() - start) / 1000
        if not c:
            raise ValueError("no ctree")
        start = time.perf_counter_ns()
        result["expr"], result["flow"] = check(c)
        result["scan_us"] = (time.perf_counter_ns() - start) / 1000
    except Exception as exc:
        result["error"] = str(exc)[:140]
    return result


def main():
    ida_auto.auto_wait()
    if not h.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays unavailable")
    entries = [
        e
        for e in idautils.Functions()
        if not ida_funcs.get_func(e).flags & ida_funcs.FUNC_THUNK
    ]
    if os.environ["GROUP"] == "library":
        entries = sorted(random.Random(810).sample(entries, min(len(entries), 220)))
    with open(os.environ["RESULT"], "x", encoding="utf-8") as output:
        for e in entries:
            print(json.dumps(measure(e)), file=output, flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback

        traceback.print_exc()
        ida_pro.qexit(1)
    else:
        ida_pro.qexit(0)
