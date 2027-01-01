"""IDA backend adapter mapping imported execution observations to the live IDB.

This adapter reads binary identity, segment extents, and raw bytes from the
currently loaded IDA database without mutating IDB state, microcode, or
transition-trust authority.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

import ida_bytes
import ida_nalt
import ida_segment
import idaapi

from d810.analyses.execution_observations.model import (
    BinaryMappingTarget,
    ExecutionObservationEvent,
    ManualModuleMapping,
    MappedObservation,
)
from d810.analyses.execution_observations.reader import map_observation_to_binary
from d810.backends.hexrays.input_identity_attestation import (
    input_file_path,
    loader_sha256,
)
from d810.core import ida_compat


def _segment_ranges() -> tuple[tuple[int, int], ...]:
    ranges: list[tuple[int, int]] = []
    qty = int(ida_segment.get_segm_qty())
    for idx in range(qty):
        seg = ida_compat.get_segment_by_num(ida_segment, idx)
        if seg is None:
            continue
        start = int(seg.start_ea)
        end = int(seg.end_ea)
        if end > start:
            ranges.append((start, end))
    return tuple(ranges)


def _read_idb_bytes(ea: int, size: int) -> bytes | None:
    if size <= 0:
        return b""
    raw = ida_bytes.get_bytes(int(ea), int(size))
    if raw is None:
        return None
    return bytes(raw)


def capture_current_binary_mapping_target(
    *,
    database_generation: int,
    module_name: str | None = None,
) -> BinaryMappingTarget:
    """Capture a read-only mapping target snapshot from the active IDA database."""

    digest = loader_sha256(ida_nalt)
    path = input_file_path(ida_nalt)
    resolved_name = (
        module_name
        if module_name is not None and module_name.strip()
        else (path.name if isinstance(path, Path) and path.name else "unknown_module")
    )
    imagebase = int(idaapi.get_imagebase())
    input_identity = (
        f"sha256:{digest}"
        if digest is not None
        else f"idb:{resolved_name}:base=0x{imagebase:x}"
    )
    return BinaryMappingTarget(
        input_identity=input_identity,
        module_name=resolved_name,
        imagebase=imagebase,
        database_generation=int(database_generation),
        segment_ranges=_segment_ranges(),
        read_bytes=_read_idb_bytes,
        module_sha256=digest,
    )


def map_observation_in_current_idb(
    event: ExecutionObservationEvent,
    *,
    database_generation: int,
    expected_generation: int | None = None,
    manual_mappings: Mapping[str, ManualModuleMapping] | None = None,
    candidate_targets: Sequence[BinaryMappingTarget] = (),
    module_name: str | None = None,
) -> MappedObservation:
    """Resolve one imported observation against the currently open IDA database."""

    target = capture_current_binary_mapping_target(
        database_generation=database_generation,
        module_name=module_name,
    )
    return map_observation_to_binary(
        event,
        target,
        expected_generation=expected_generation,
        manual_mappings=manual_mappings,
        candidate_targets=candidate_targets,
    )


__all__ = [
    "capture_current_binary_mapping_target",
    "map_observation_in_current_idb",
]
