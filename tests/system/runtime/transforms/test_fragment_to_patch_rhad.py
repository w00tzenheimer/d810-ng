"""Fragment lowering of the generated RHAD reference plan."""

from __future__ import annotations

from d810.transforms.fragment_to_patch import _operation_fallthrough_helper_id
from d810.manager.rhad_generated_checksum import INPUT_SHA256 as RHAD_INPUT_SHA256, build_rhad_generated_reference_plan
from tests.native_preanalysis import make_native_key


def test_setcc_table_lowering_uses_typed_physical_fallthrough() -> None:
    plan = build_rhad_generated_reference_plan(
        native_key=make_native_key(
            input_identity=f"sha256:{RHAD_INPUT_SHA256}",
            function_rva=0xA560,
        ),
        evidence_generation=1,
    )
    selected = plan.operation("rhad:route@0x40A77C")
    planned = plan.operation("rhad:route@0x40AE3C")
    accepted = plan.operation("rhad:route@0x40A605")

    assert _operation_fallthrough_helper_id(selected) is None
    assert _operation_fallthrough_helper_id(planned) == (
        "fallthrough-helper:rhad:route@0x40AE3C"
    )
    assert _operation_fallthrough_helper_id(accepted) == (
        "fallthrough-helper:rhad:route@0x40A605"
    )
