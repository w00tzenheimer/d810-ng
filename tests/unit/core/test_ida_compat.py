"""The helpers must return the same records from old and new IDA functions."""

from types import SimpleNamespace

import pytest

from d810.core import ida_compat

FUNC = SimpleNamespace(
    start_ea=0x10, end_ea=0x20, flags=5, frsize=8, frregs=4, argsize=2, fpd=1
)
SEGMENT = SimpleNamespace(start_ea=0, end_ea=0x100, perm=5, type=2, sel=3, bitness=2)


class _Info:
    """A 9.4 value object: addresses are fields, everything else is a getter."""

    def fill(self, source):
        self.start_ea, self.end_ea = source.start_ea, source.end_ea
        for name in set(vars(source)) - {"start_ea", "end_ea"}:
            setattr(self, f"get_{name}", lambda name=name: getattr(source, name))
        return True


class _Tails:
    def __init__(self, chunks):
        self._chunks, self._at = chunks, 0

    def main(self):
        return True

    def __next__(self):
        self._at += 1
        return self._at < len(self._chunks)

    def chunk(self, out):
        out.start_ea, out.end_ea = self._chunks[self._at]


CHUNKS = [(0x10, 0x20), (0x40, 0x48)]


def _inside(ea):
    return FUNC.start_ea <= ea < FUNC.end_ea


OLD = SimpleNamespace(
    get_func=lambda ea: FUNC if _inside(ea) else None,
    get_next_func=lambda ea: FUNC if ea < FUNC.start_ea else None,
    get_func_bits=lambda func: 64 if func is FUNC else 0,
    func_contains=lambda func, ea: func is FUNC and _inside(ea),
    func_tail_iterator_t=lambda func: [
        SimpleNamespace(start_ea=start, end_ea=end) for start, end in CHUNKS
    ],
    getseg=lambda ea: SEGMENT if ea < 0x100 else None,
    getnseg=lambda number: SEGMENT if number == 0 else None,
    get_spd=lambda func, ea: -ea if func is FUNC else 1,
)


def _deprecated(*_args):
    raise AssertionError("called a function that IDA 9.4 deprecates")


NEW = SimpleNamespace(
    **{name: _deprecated for name in vars(OLD)},
    func_entry_info_t=_Info,
    segment_info_t=_Info,
    range_t=SimpleNamespace,
    get_func_entry_info=lambda out, ea: _inside(ea) and out.fill(FUNC),
    get_next_func_ea=lambda ea: 0x10 if ea < 0x10 else 0xFFFF,
    get_func_bits_ea=lambda ea: 64 if ea == 0x10 else 0,
    function_contains=lambda func_ea, ea: func_ea == 0x10 and _inside(ea),
    function_tail_iterator_t=lambda ea: _Tails(CHUNKS),
    get_segment_info=lambda out, ea: ea < 0x100 and out.fill(SEGMENT),
    get_segment_info_by_num=lambda out, number: number == 0 and out.fill(SEGMENT),
    get_func_spd=lambda func_ea, ea: -ea if func_ea == 0x10 else 1,
)


@pytest.mark.parametrize("ida", [OLD, NEW], ids=["ida-9.0", "ida-9.4"])
def test_old_and_new_ida_give_the_same_answers(ida):
    func = ida_compat.get_func(ida, 0x18)
    for name, value in vars(FUNC).items():
        assert getattr(func, name) == value
    assert ida_compat.get_func(ida, 0x30) is None
    assert ida_compat.get_next_func(ida, 0).start_ea == 0x10
    assert ida_compat.get_next_func(ida, 0x10) is None
    assert ida_compat.get_func_bits(ida, func) == 64
    assert ida_compat.func_contains(ida, func, 0x1F)
    assert not ida_compat.func_contains(ida, func, 0x20)
    assert list(ida_compat.func_chunks(ida, ida, func)) == CHUNKS
    assert ida_compat.get_spd(ida, func, 0x12) == -0x12

    for segment in (
        ida_compat.get_segment(ida, 0x18),
        ida_compat.get_segment_by_num(ida, 0),
    ):
        assert segment
        for name, value in vars(SEGMENT).items():
            assert getattr(segment, name) == value
    assert ida_compat.get_segment(ida, 0x200) is None
    assert ida_compat.get_segment_by_num(ida, 1) is None


def test_flow_charts_get_the_pointer_without_the_warning():
    def warns(_ea):
        raise AssertionError("went through the warning")

    warns.__wrapped__ = OLD.get_func
    assert ida_compat.get_func_pointer(SimpleNamespace(get_func=warns), 0x18) is FUNC
    assert ida_compat.get_func_pointer(OLD, 0x18) is FUNC
