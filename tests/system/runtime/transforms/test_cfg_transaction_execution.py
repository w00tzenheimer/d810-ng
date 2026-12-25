"""CFG transaction checks that use the Hex-Rays patch transaction."""

from __future__ import annotations

import inspect


def test_patch_transaction_delegates_detached_authority_to_canonical_stage3_route() -> None:
    """The generic participant must not grow a detached replay side channel."""

    from d810.hexrays.mutation import patch_transaction

    source = inspect.getsource(patch_transaction)
    assert "detached" not in source.lower()
    assert "metadata" not in source.lower()
    assert "replay" not in source.lower()
