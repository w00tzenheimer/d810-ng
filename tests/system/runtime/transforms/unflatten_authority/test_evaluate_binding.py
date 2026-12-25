"""Authority evaluation checks that bind a plan through the Hex-Rays mutation layer."""

from __future__ import annotations

from d810.transforms.unflatten_authority import model
from d810.transforms.unflatten_authority import gates
from tests.unit.transforms.unflatten_authority.helpers import (
    observed_patch_binding_for_test,
)


def test_observed_topology_is_rejected_against_prepared_projected_reference() -> None:
    """Observed source topology cannot replace the prepared projection."""
    from d810.hexrays.ir.mba_identity_index import MbaBlockIdentityIndex
    from d810.hexrays.mutation.patch_binding import bind_patch_plan
    from d810.transforms.cfg_transaction import CfgProjection
    from d810.transforms.unflatten_authority import transaction_api
    from tests.unit.transforms.unflatten_authority.test_transaction_api import (
        _c1_direct_preparation_case,
        _observed_gates,
    )

    fixture, source, plan, projected, gates = _c1_direct_preparation_case()
    preparation = transaction_api.prepare_unflatten_authority(
        source=source,
        projection=CfgProjection(plan.plan_id, plan.snapshot_id, projected),
        plan=plan,
        attempt_id=fixture.attempt_id,
        generic_gates=gates,
    )
    assert preparation.prepared is not None
    refs = tuple(plan.source_coordinates)
    index = MbaBlockIdentityIndex.from_bindings(
        generation=fixture.attempt_id.generation,
        maturity=None,
        native_key=refs[0][0].identity.native_key,
        snapshot_id=plan.snapshot_id,
        session_id=fixture.attempt_id.session_id,
        bindings=tuple((ref.identity, serial) for ref, serial in refs),
    )
    index.begin_transaction(fixture.attempt_id, quantity=len(source.blocks))
    binding = transaction_api.bind_prepared_unflatten_authority(
        prepared=preparation.prepared,
        patch_binding=bind_patch_plan(plan, index, fixture.attempt_id).bound_plan,
    )
    assert binding.authority is not None
    # Source topology is deliberately different from the prepared projection.
    observed = transaction_api.revalidate_observed_unflatten_authority(
        authority=binding.authority,
        observed=source,
        observed_generation=fixture.attempt_id.generation,
        generic_gates=_observed_gates(source, source),
        observed_patch_binding=observed_patch_binding_for_test(binding.authority),
    )
    assert not observed.accepted
    assert observed.safety_case is not None
    assert any(
        cell.state is model.ObligationState.VIOLATED
        for cell in observed.safety_case.obligation_index.cells
        if cell.key.dimension is model.SafetyDimension.TOPOLOGY_INTEGRITY
    )
