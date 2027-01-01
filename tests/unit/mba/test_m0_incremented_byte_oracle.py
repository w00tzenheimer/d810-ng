"""Portable M0 semantic oracle tests for incremented-byte modulo and PACKUSWB."""

from __future__ import annotations

from types import SimpleNamespace

from d810.mba.rules.catalogue import MBA_RULE_FAMILIES
from d810.mba.rules.division import (
    MAX_VALID_UNSIGNED_MOD7_DIVIDEND,
    UnsignedMagicModSpec,
    UnsignedMagicModulo3Rule,
    UnsignedMagicModulo7Rule,
    make_unsigned_magic_mod_rule,
)


def _magic_remainder_u32(x: int, *, divisor: int, magic: int, shift: int) -> int:
    q = ((x * magic) >> (32 + shift)) & 0xFFFFFFFF
    return (x - divisor * q) & 0xFFFFFFFF


def _clamp_packuswb(word_s16: int) -> int:
    if word_s16 < 0:
        return 0
    if word_s16 > 255:
        return 255
    return word_s16


def test_incremented_byte_magic_modulo_matches_all_256_inputs_including_255() -> None:
    specs = (
        UnsignedMagicModSpec(divisor=3, magic=0xAAAAAAAB, shift=1),
        UnsignedMagicModSpec(divisor=5, magic=0xCCCCCCCD, shift=2),
        UnsignedMagicModSpec(divisor=7, magic=0x92492493, shift=2),
    )
    for spec in specs:
        for byte_val in range(256):
            dividend = byte_val + 1
            expected = dividend % spec.divisor
            observed = _magic_remainder_u32(
                dividend, divisor=spec.divisor, magic=spec.magic, shift=spec.shift
            )
            assert observed == expected, (
                f"divisor={spec.divisor} byte={byte_val} dividend={dividend}: "
                f"observed={observed} != expected={expected}"
            )
        # Explicit boundary check: byte 255 yields dividend 256, never wrapped 0.
        assert _magic_remainder_u32(
            256, divisor=spec.divisor, magic=spec.magic, shift=spec.shift
        ) == (256 % spec.divisor)
        assert (256 % spec.divisor) != 0


def test_generalized_magic_mod_factory_builds_and_checks_multiple_divisors() -> None:
    assert MBA_RULE_FAMILIES["division"] == (
        UnsignedMagicModulo3Rule,
        UnsignedMagicModulo7Rule,
    )

    from d810.mba.rules import VerifiableRule

    saved_registry = dict(VerifiableRule.registry)
    try:
        for divisor, magic, shift in (
            (3, 0xAAAAAAAB, 1),
            (5, 0xCCCCCCCD, 2),
            (7, 0x92492493, 2),
        ):
            rule_cls = (
                UnsignedMagicModulo3Rule
                if divisor == 3
                else make_unsigned_magic_mod_rule(
                    UnsignedMagicModSpec(divisor=divisor, magic=magic, shift=shift)
                )
            )
            rule = rule_cls()
            rule._runtime_constant_evaluator = lambda _mop, *, bits, m=magic: m

            x_leaf = SimpleNamespace(size=4, mop=SimpleNamespace(size=4))
            magic_leaf = SimpleNamespace(size=8, mop=SimpleNamespace(size=8))
            zext = SimpleNamespace(size=8, dest_size=8, left=x_leaf)
            product = SimpleNamespace(size=8, dest_size=8, left=zext, right=magic_leaf)
            high = SimpleNamespace(size=4, dest_size=4, left=product)
            shift_node = SimpleNamespace(
                size=4,
                dest_size=4,
                left=high,
                right=SimpleNamespace(size=1, value=shift),
            )
            divisor_mul = SimpleNamespace(
                size=4,
                dest_size=4,
                left=SimpleNamespace(size=4, value=divisor),
                right=shift_node,
            )

            class _Cand(SimpleNamespace):
                def __getitem__(self, key: str):
                    return {"x_0": x_leaf, "magic": magic_leaf}[key]

            cand = _Cand(
                size=4,
                dest_size=4,
                left=x_leaf,
                right=divisor_mul,
                dst_mop=SimpleNamespace(size=4),
            )
            assert rule.check_candidate(cand)
    finally:
        VerifiableRule.registry.clear()
        VerifiableRule.registry.update(saved_registry)


def test_packuswb_saturation_differs_from_truncation_at_boundaries() -> None:
    cases = (
        (-32768, 0),
        (-1, 0),
        (0, 0),
        (1, 1),
        (255, 255),
        (256, 255),
        (32767, 255),
    )
    for word, expected in cases:
        assert _clamp_packuswb(word) == expected
    # Truncation fails on negative and >255 values.
    assert (-1 & 0xFF) == 255 != _clamp_packuswb(-1)
    assert (256 & 0xFF) == 0 != _clamp_packuswb(256)


def _make_mod7_candidate(
    x_leaf: SimpleNamespace,
    *,
    commute_mul: bool = False,
    divisor: int = 7,
    shift: int = 2,
) -> SimpleNamespace:
    magic_leaf = SimpleNamespace(size=8, mop=SimpleNamespace(size=8))
    zext = SimpleNamespace(size=8, dest_size=8, left=x_leaf)
    product = (
        SimpleNamespace(size=8, dest_size=8, left=magic_leaf, right=zext)
        if commute_mul
        else SimpleNamespace(size=8, dest_size=8, left=zext, right=magic_leaf)
    )
    high = SimpleNamespace(size=4, dest_size=4, left=product)
    shift_node = SimpleNamespace(
        size=4,
        dest_size=4,
        left=high,
        right=SimpleNamespace(size=1, value=shift),
    )
    divisor_leaf = SimpleNamespace(size=4, value=divisor)
    divisor_mul = (
        SimpleNamespace(size=4, dest_size=4, left=shift_node, right=divisor_leaf)
        if commute_mul
        else SimpleNamespace(size=4, dest_size=4, left=divisor_leaf, right=shift_node)
    )

    class _Cand(SimpleNamespace):
        def __getitem__(self, key: str):
            return {"x_0": x_leaf, "magic": magic_leaf}[key]

    return _Cand(
        size=4,
        dest_size=4,
        left=x_leaf,
        right=divisor_mul,
        dst_mop=SimpleNamespace(size=4),
    )


def test_unsigned_magic_mod7_exact_threshold_and_domain_guards() -> None:
    # Exact algebraic threshold: 3435973840 (0xCCCCCCD0) is exact; 3435973841 fails.
    assert MAX_VALID_UNSIGNED_MOD7_DIVIDEND == 3435973840
    assert (
        _magic_remainder_u32(
            MAX_VALID_UNSIGNED_MOD7_DIVIDEND, divisor=7, magic=0x92492493, shift=2
        )
        == MAX_VALID_UNSIGNED_MOD7_DIVIDEND % 7
    )
    assert (
        _magic_remainder_u32(
            MAX_VALID_UNSIGNED_MOD7_DIVIDEND + 1, divisor=7, magic=0x92492493, shift=2
        )
        != (MAX_VALID_UNSIGNED_MOD7_DIVIDEND + 1) % 7
    )

    rule = UnsignedMagicModulo7Rule()
    rule._runtime_constant_evaluator = lambda _mop, *, bits: 0x92492493

    # Accepts bounded zext(u8) + 1 (max 256) in both standard and commuted forms.
    byte_zext = SimpleNamespace(
        size=4, op="xdu", left=SimpleNamespace(size=1), mop=SimpleNamespace(size=4)
    )
    inc_byte = SimpleNamespace(
        size=4,
        op="add",
        left=byte_zext,
        right=SimpleNamespace(size=4, value=1),
        mop=SimpleNamespace(size=4),
    )
    assert rule.check_candidate(_make_mod7_candidate(inc_byte, commute_mul=False))
    assert rule.check_candidate(_make_mod7_candidate(inc_byte, commute_mul=True))

    # Accepts exact upper bound via runtime bound hook.
    unbounded_x = SimpleNamespace(size=4, mop=SimpleNamespace(size=4))
    rule._runtime_unsigned_upper_bound = lambda _mop: MAX_VALID_UNSIGNED_MOD7_DIVIDEND
    assert rule.check_candidate(_make_mod7_candidate(unbounded_x))

    # Rejects one past exact upper bound.
    rule._runtime_unsigned_upper_bound = (
        lambda _mop: MAX_VALID_UNSIGNED_MOD7_DIVIDEND + 1
    )
    assert not rule.check_candidate(_make_mod7_candidate(unbounded_x))

    # Rejects unbounded 32-bit dividend when runtime bound returns None.
    rule._runtime_unsigned_upper_bound = lambda _mop: None
    assert not rule.check_candidate(_make_mod7_candidate(unbounded_x))

    # Rejects wrapping 32-bit addition (u32 + 1 has full 32-bit range).
    wrapping_u32 = SimpleNamespace(
        size=4,
        op="add",
        left=SimpleNamespace(size=4),
        right=SimpleNamespace(size=4, value=1),
        mop=SimpleNamespace(size=4),
    )
    assert not rule.check_candidate(_make_mod7_candidate(wrapping_u32))

    # Rejects wrong magic constant even when dividend is bounded.
    rule._runtime_constant_evaluator = lambda _mop, *, bits: 0x92492492
    assert not rule.check_candidate(_make_mod7_candidate(inc_byte))
