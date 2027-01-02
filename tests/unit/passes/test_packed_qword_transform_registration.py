"""Unit tests for M1 packed-qword config-v2 registration and portable receipts."""

from __future__ import annotations

import sys

from d810.mba.emission_receipt import (
    NativeMbaEmissionReceipt,
    make_committer_strict_proof_validator,
    validate_native_mba_emission_receipt,
)
from d810.mba.native_callback_lease import (
    active_native_mba_lease,
    bind_active_native_mba_epoch,
    native_mba_callback_scope,
)
from d810.passes.execution_stages import ExecutionPipeline
from d810.passes.mba_simplify import MBA_SIMPLIFY_PASS_ID, build_mba_simplify_pass
from d810.passes.mba_transform_catalog import (
    MBA_TRANSFORM_SPECS,
    mba_transform_editor_spec,
)
from d810.passes.mba_transform_options import mba_transform_stages
from d810.passes.pass_pipeline import PipelineConfig


def test_packed_qword_transform_is_registered_and_opt_in() -> None:
    stages = {stage.stage_id: stage for stage in mba_transform_stages()}
    specs = {spec.transform_id: spec for spec in MBA_TRANSFORM_SPECS}
    defaults = set(mba_transform_editor_spec().default_options().get("transforms", ()))

    expected_opt_in = (
        (
            "packed-qword-scalar-projection",
            "PackedQwordScalarProjectionRule",
            ExecutionPipeline.INSTRUCTION,
        ),
        (
            "packed-store-packuswb",
            "PackedStorePackuswbRule",
            ExecutionPipeline.INSTRUCTION,
        ),
        (
            "paired-return-callsite",
            "PairedReturnCallSiteBlockRule",
            ExecutionPipeline.FLOW,
        ),
        (
            "unsigned-magic-modulo-7",
            "UnsignedMagicModulo7Rule",
            ExecutionPipeline.INSTRUCTION,
        ),
        (
            "add-scaled-hackers-delight-1",
            "Add_ScaledHackersDelightRule_1",
            ExecutionPipeline.INSTRUCTION,
        ),
        (
            "sub-common-factor-1",
            "Sub_CommonFactorRule_1",
            ExecutionPipeline.INSTRUCTION,
        ),
        (
            "two-block-sign-implication",
            "TwoBlockSignImplicationRule",
            ExecutionPipeline.FLOW,
        ),
    )

    for transform_id, impl_name, expected_pipeline in expected_opt_in:
        assert transform_id in stages
        assert stages[transform_id].implementation_name == impl_name
        assert stages[transform_id].pipeline is expected_pipeline
        assert transform_id in specs
        assert specs[transform_id].default_selected is False
        assert transform_id not in defaults

        compiled = build_mba_simplify_pass(
            PipelineConfig(
                pass_id=MBA_SIMPLIFY_PASS_ID,
                options={"transforms": [transform_id]},
            )
        )
        assert compiled.transform_ids == (transform_id,)
        assert compiled.implementation_names == (impl_name,)


def test_emission_receipt_module_stays_ida_free_and_lease_binds_epoch() -> None:
    assert "idaapi" not in sys.modules
    assert "ida_hexrays" not in sys.modules
    assert callable(make_committer_strict_proof_validator)
    assert callable(validate_native_mba_emission_receipt)

    # Binding outside a callback scope is a safe no-op.
    assert bind_active_native_mba_epoch(("epoch", 1)) is None

    with native_mba_callback_scope():
        lease = active_native_mba_lease()
        assert lease.epoch is None
        prev = bind_active_native_mba_epoch(("epoch", 0x401000, 1))
        assert prev is None
        assert lease.epoch == ("epoch", 0x401000, 1)

        nested_prev = bind_active_native_mba_epoch(("epoch", 0x401000, 2))
        assert nested_prev == ("epoch", 0x401000, 1)
        assert lease.epoch == ("epoch", 0x401000, 2)

        bind_active_native_mba_epoch(nested_prev)
        assert lease.epoch == ("epoch", 0x401000, 1)

    assert lease.active is False
    assert lease.epoch is None
    assert NativeMbaEmissionReceipt is not None
