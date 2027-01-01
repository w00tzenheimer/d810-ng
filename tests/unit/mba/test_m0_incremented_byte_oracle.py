"""Portable M0 semantic oracle tests for incremented-byte modulo and PACKUSWB."""

from __future__ import annotations

from types import SimpleNamespace

from d810.mba.rules.catalogue import MBA_RULE_FAMILIES
from d810.mba.rules.division import (
    UnsignedMagicModSpec,
    UnsignedMagicModulo3Rule,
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
    # Current catalogue registers only divisor=3; factory generalizes cleanly.
    assert MBA_RULE_FAMILIES["division"] == (UnsignedMagicModulo3Rule,)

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
