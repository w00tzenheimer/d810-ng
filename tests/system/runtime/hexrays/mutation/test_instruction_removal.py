"""Removing instructions must not use up the references SWIG needs."""

from __future__ import annotations

import gc
import platform
import sys

import pytest

import ida_hexrays

from d810.hexrays.mutation.cfg_mutations import (
    _swig_runtime_capsule,
    remove_instruction,
)
from tests.system.runtime.conftest import gen_microcode_at_maturity, get_func_ea


@pytest.mark.ida_required
class TestInstructionRemoval:
    binary_name = (
        "libobfuscated.dylib"
        if platform.system() == "Darwin"
        else "libobfuscated.dll"
    )

    def test_removed_instructions_leave_the_capsule_intact(
        self, libobfuscated_setup
    ) -> None:
        capsule = _swig_runtime_capsule()
        assert capsule is not None
        mba = gen_microcode_at_maturity(
            get_func_ea("test_cst_simplification"), ida_hexrays.MMAT_PREOPTIMIZED
        )
        assert mba is not None
        block = next(
            block
            for block in map(mba.get_mblock, range(mba.qty))
            if block.head is not None and block.head.next is not None
        )
        gc.collect()
        before = sys.getrefcount(capsule)

        # A handful is enough to see the count fall. Using up every reference
        # would crash this process instead of failing the test.
        removed = 0
        while block.head is not None and removed < 5:
            expected = block.head.next
            following = remove_instruction(block, block.head)
            assert (following is None) == (expected is None)
            if following is not None:
                assert following.ea == expected.ea
            removed += 1
        gc.collect()

        assert removed >= 2
        assert sys.getrefcount(capsule) == before
