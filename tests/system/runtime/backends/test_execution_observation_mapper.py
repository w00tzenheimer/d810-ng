"""IDA runtime tests for the T0 execution-observation binary mapper."""

from __future__ import annotations

import pytest

idaapi = pytest.importorskip("idaapi")
ida_bytes = pytest.importorskip("ida_bytes")
ida_funcs = pytest.importorskip("ida_funcs")

from d810.analyses.execution_observations import (  # noqa: E402
    ManualModuleMapping,
    MappingStatus,
    parse_observation_event,
)
from d810.backends.hexrays.evidence.execution_observation_mapper import (  # noqa: E402
    capture_current_binary_mapping_target,
    map_observation_in_current_idb,
)


@pytest.mark.ida_required
@pytest.mark.usefixtures("libobfuscated_setup")
class TestExecutionObservationMapper:
    binary_name = "libobfuscated.dll"

    def _first_mapped_code_site(self) -> tuple[int, int, bytes]:
        imagebase = int(idaapi.get_imagebase())
        get_by_num = getattr(ida_funcs, "get_func_ea_by_num", None)
        if callable(get_by_num):
            ea = int(get_by_num(0))
        else:
            func = ida_funcs.getn_func(0)
            assert func is not None
            ea = int(func.start_ea)
        assert ea >= imagebase
        raw = ida_bytes.get_bytes(ea, 4)
        assert raw is not None and len(raw) == 4
        return imagebase, ea - imagebase, bytes(raw)

    def test_auto_mapping_rebase_mismatch_stale_and_manual(self) -> None:
        imagebase, offset, actual_bytes = self._first_mapped_code_site()
        target = capture_current_binary_mapping_target(database_generation=3)
        assert target.imagebase == imagebase
        assert target.module_sha256 is not None

        # 1. Rebased runtime VA resolves cleanly by module offset + bytes.
        event = parse_observation_event(
            {
                "schema_version": 1,
                "recording_id": "rec-ida-1",
                "event_index": 0,
                "context_id": "pid1:tid1",
                "module_instance_id": "mod-live-1",
                "module_name": target.module_name,
                "module_sha256": target.module_sha256,
                "module_offset": offset,
                "runtime_va": 0x7FF900000000 + offset,
                "instruction_bytes_hex": actual_bytes.hex(),
                "completion_status": "completed",
            }
        )
        auto = map_observation_in_current_idb(
            event, database_generation=3, expected_generation=3
        )
        assert auto.status is MappingStatus.MAPPED_AUTO
        assert auto.target_ea == imagebase + offset
        assert auto.is_attached is True
        assert auto.is_manual is False

        # 2. Self-modified / mismatched bytes refuse attachment.
        flipped = bytes([actual_bytes[0] ^ 0xFF, *actual_bytes[1:]])
        mismatch_event = parse_observation_event(
            {
                "schema_version": 1,
                "recording_id": "rec-ida-2",
                "event_index": 0,
                "context_id": "pid1:tid1",
                "module_instance_id": "mod-live-1",
                "module_name": target.module_name,
                "module_sha256": target.module_sha256,
                "module_offset": offset,
                "instruction_bytes_hex": flipped.hex(),
                "completion_status": "completed",
            }
        )
        mismatch = map_observation_in_current_idb(
            mismatch_event, database_generation=3, expected_generation=3
        )
        assert mismatch.status is MappingStatus.UNMAPPED_BYTE_MISMATCH
        assert mismatch.target_ea is None
        assert mismatch.is_attached is False

        # 3. Stale database generation refuses attachment.
        stale = map_observation_in_current_idb(
            event, database_generation=4, expected_generation=3
        )
        assert stale.status is MappingStatus.STALE_GENERATION
        assert stale.target_ea is None

        # 4. Manual override stays visibly manual even if sha256 differs.
        wrong_sha = "0" * 64 if target.module_sha256 != "0" * 64 else "f" * 64
        manual_event = parse_observation_event(
            {
                "schema_version": 1,
                "recording_id": "rec-ida-3",
                "event_index": 0,
                "context_id": "pid1:tid1",
                "module_instance_id": "mod-manual-1",
                "module_name": "other.dll",
                "module_sha256": wrong_sha,
                "module_offset": offset,
                "instruction_bytes_hex": actual_bytes.hex(),
                "completion_status": "completed",
            }
        )
        manual = map_observation_in_current_idb(
            manual_event,
            database_generation=3,
            expected_generation=3,
            manual_mappings={
                "mod-manual-1": ManualModuleMapping(
                    "mod-manual-1", imagebase, "verified_by_analyst"
                )
            },
        )
        assert manual.status is MappingStatus.MAPPED_MANUAL
        assert manual.is_manual is True
        assert manual.target_ea == imagebase + offset
