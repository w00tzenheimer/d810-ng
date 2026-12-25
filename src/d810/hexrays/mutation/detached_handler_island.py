"""Materialize a proven detached handler as a verifier-valid microcode island."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import json

import ida_bytes
import ida_frame
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idaapi
import ida_idp
import ida_range
import ida_ua
import idautils

from d810.core import ida_compat
from d810.core.typing import Callable, Collection, Mapping, Sequence

from d810.analyses.control_flow.detached_handler_island import (
    AppliedDetachedSnippetConditionalBoundaryPort,
    AppliedDetachedSnippetDirectBoundaryPort,
    DetachedHandlerIslandPlan,
    DetachedSnippetBoundaryPortOwner,
    DetachedSnippetBoundaryPorts,
    DetachedSnippetConditionalBoundaryPort,
    DetachedSnippetDirectBoundaryPort,
    DetachedSnippetReplacementEvidence,
    make_resolver_cut_boundary_port,
    normalize_detached_snippet_boundary_ports,
    select_unique_block_native_ea,
)
from d810.analyses.control_flow.materialized_indirect_transfer import (
    TerminalReturnCarrierRequest,
)
from d810.analyses.control_flow.native_preanalysis_session import CallResultCarrier
from d810.analyses.control_flow.terminal_return_carrier_evidence import (
    TerminalReturnCarrierEvidence,
    TerminalReturnCarrierEvidenceRejected,
    TerminalReturnCarrierSource,
    TerminalReturnCarrierSourceKind,
)
from d810.core.logging import getLogger
from d810.core.semantic_route_oracle import SemanticTransferKind
from d810.hexrays.mutation.deferred_modifier import (
    DeferredGraphModifier,
)
from d810.hexrays.mutation.mba_mutation_events import MbaMutationGateway
from d810.hexrays.opcode_lift import (
    set_predicate_from_opcode,
    value_op_from_opcode,
)
from d810.hexrays.mutation.semantic_fragment_backend import (
    SemanticFragmentBackendRejected,
)
from d810.hexrays.mutation.semantic_fragment_preparation import (
    PreparedNativeBodyPreparation,
    build_prepared_native_body,
)
from d810.hexrays.mutation.semantic_fragment_origins import (
    IMPORTED_INSTRUCTION_ORIGINS as _IMPORTED_INSTRUCTION_ORIGINS,
    LAST_IMPORTED_INSTRUCTION_ORIGINS as _LAST_IMPORTED_INSTRUCTION_ORIGINS,
)
from d810.hexrays.mutation.cfg_verify import (
    clear_owned_fake_block_registrations,
    clear_resolver_proven_live_predicates,
    register_owned_fake_block,
    safe_verify,
)
from d810.transforms.graph_modification import (
    PreserveLivePredicateCondition,
    SyntheticStackValueEqualsCondition,
)
from d810.transforms.fragment_plan import (
    FragmentComputedBranchNormalization,
    FragmentDirectTransferRewrite,
    FragmentImportedConditionalSelectEnvelope,
    FragmentNativeBody,
    FragmentOperation,
    FragmentPlan,
    FragmentReferencedImportedConditionalSelectEnvelope,
    FragmentSetccExplicitShiftScaling,
    FragmentSetccIndexedTableNormalization,
    FragmentSetccScaledLookupScaling,
    FragmentStoragePredicateMaterialization,
    FragmentTerminalReturn,
    superseded_direct_transfer_carrier_block_ids,
    superseded_referenced_conditional_carrier_block_ids,
)
from d810.transforms.prepared_native_body import (
    PreparedNativeBodyFact,
    PreparedNativeEdgeFact,
)
from d810.ir.block_identity import (
    BlockHandleProvenance,
    CurrentMbaIdentityBindingSnapshot,
    NativeEaInterval,
    StableBlockIdentity,
)
from d810.ir.semantic_edge import SemanticEdgeRole
from d810.ir.flowgraph import InsnKind
from d810.ir.semantics import PredicateKind, inverted_predicate_kind
from d810.ir.expressions import ValueOpKind
from d810.ir.storage_identity import StorageIdentity, StorageIdentityKind

logger = getLogger("d810.mutation.detached_handler_island")
_MISSING_BOUNDARY_PORT_SERIAL = object()


@dataclass(frozen=True, slots=True)
class _ComputedBranchNormalizationPlan:
    """Backend realization of one proof-owned computed branch."""

    operation: FragmentOperation
    cut_index: int
    result_instruction_index: int | None
    branch_opcode: int
    branch_condition_template: object | None = None


@dataclass(frozen=True, slots=True)
class _ComputedBranchSourceProof:
    """One raw computed branch retained after its final route is selected."""

    operation: FragmentOperation
    normalization: FragmentComputedBranchNormalization
    predicate_anchor_ea: int


@dataclass(frozen=True, slots=True)
class _StoragePredicateNormalizationPlan:
    """Backend realization of one proof-owned stable-storage predicate."""

    operation: FragmentOperation
    cut_index: int
    predicate: FragmentStoragePredicateMaterialization


@dataclass(frozen=True, slots=True)
class _DirectTransferRewritePlan:
    """Detached realization of one proof-owned direct transfer."""

    operation: FragmentOperation
    rewrite: FragmentDirectTransferRewrite
    cut_index: int
    relocated_instructions: tuple[object, ...] = ()


def _diagnostic_operand_shape(operand: object, *, depth: int = 2) -> tuple:
    """Return a serial-free operand shape suitable for diagnostic receipts."""
    operand_type = int(operand.t)
    detail: object | None = None
    if operand_type == int(ida_hexrays.mop_r):
        detail = ("reg", int(operand.r))
    elif operand_type == int(ida_hexrays.mop_n):
        detail = ("number", int(operand.nnn.value))
    elif operand_type == int(ida_hexrays.mop_d) and depth > 0:
        detail = (
            "nested",
            int(operand.d.opcode),
            _diagnostic_operand_shape(operand.d.l, depth=depth - 1),
            _diagnostic_operand_shape(operand.d.r, depth=depth - 1),
            _diagnostic_operand_shape(operand.d.d, depth=depth - 1),
        )
    return (operand_type, int(operand.size), detail)


def _nested_mcode_instructions(
    operand: object,
    *,
    depth: int = 8,
) -> tuple[object, ...]:
    """Return the exact finite instruction tree owned by one nested operand."""
    if depth <= 0 or int(operand.t) != int(ida_hexrays.mop_d):
        return ()
    nested = operand.d
    descendants = tuple(
        descendant
        for child in (nested.l, nested.r, nested.d)
        for descendant in _nested_mcode_instructions(child, depth=depth - 1)
    )
    return (nested, *descendants)


def stable_mba_identity(mba: object) -> int:
    """Return the underlying mba_t address, stable across SWIG proxy wrappers."""
    try:
        return int(mba.this)
    except (AttributeError, TypeError, ValueError):
        return id(mba)


def _normalize_template_ida_stkoff(
    function_ea: int,
    mba: object,
    ida_stkoff: int,
) -> int:
    """Convert a fragment-local negative stack offset to function identity."""
    value = int(ida_stkoff)
    if value >= 0:
        return value
    function = ida_compat.get_func(ida_funcs, int(function_ea))
    persistent_frame_size = (
        int(function.frsize) + int(function.frregs)
        if function is not None
        else int(mba.frsize) + int(mba.frregs)
    )
    normalized = value + persistent_frame_size
    return normalized if persistent_frame_size > 0 and normalized >= 0 else value


def _native_instruction_stack_frame_offsets(
    function_ea: int,
    instruction_ea: int,
) -> tuple[int, ...]:
    """Return IDA-frame identities proven by one native instruction.

    A detached explicit-range MBA can choose a different ``tmpstk_size`` from
    the owning function.  Its ``mop_S`` VD offset is therefore not a stable
    identity.  IDA's native stack-variable annotation is authoritative when
    present.  Resolver-owned detached tails are often not annotated, so an
    ESP/RSP displacement is projected through IDA's native SP delta and the
    owning function frame size as an equally stable fallback.
    """
    function = ida_compat.get_func(ida_funcs, int(function_ea))
    if function is None:
        return ()
    instruction = ida_ua.insn_t()
    native_ea = int(instruction_ea)
    if ida_ua.decode_insn(instruction, native_ea) <= 0:
        return ()
    flags = ida_bytes.get_flags(native_ea)
    offsets: list[int] = []
    pointer_size = 8 if ida_ida.inf_is_64bit() else 4
    displacement_bits = pointer_size * 8
    displacement_mask = (1 << displacement_bits) - 1
    displacement_sign = 1 << (displacement_bits - 1)
    persistent_frame_size = int(function.frsize) + int(function.frregs)
    for operand_index, operand in enumerate(instruction.ops):
        if int(operand.type) == int(ida_ua.o_void):
            break
        annotated_frame_offset: int | None = None
        if ida_bytes.is_stkvar(flags, operand_index):
            frame_offset = int(
                ida_compat.calc_stkvar_struc_offset(
                    ida_frame,
                    function,
                    instruction,
                    operand_index,
                )
            )
            if frame_offset != int(ida_idaapi.BADADDR):
                annotated_frame_offset = frame_offset
        if int(operand.type) not in {
            int(ida_ua.o_displ),
            int(ida_ua.o_phrase),
        }:
            if annotated_frame_offset is not None:
                offsets.append(annotated_frame_offset)
            continue
        register_name = ida_idp.get_reg_name(int(operand.reg), pointer_size)
        if str(register_name or "").lower() not in {"sp", "esp", "rsp"}:
            if annotated_frame_offset is not None:
                offsets.append(annotated_frame_offset)
            continue
        raw_displacement = (
            int(operand.addr) & displacement_mask
            if int(operand.type) == int(ida_ua.o_displ)
            else 0
        )
        displacement = (
            raw_displacement - (1 << displacement_bits)
            if raw_displacement & displacement_sign
            else raw_displacement
        )
        try:
            stack_pointer_delta = int(
                ida_compat.get_spd(ida_frame, function, native_ea)
            )
        except Exception:
            if annotated_frame_offset is not None:
                offsets.append(annotated_frame_offset)
            continue
        frame_offset = persistent_frame_size + stack_pointer_delta + displacement
        if frame_offset >= 0:
            offsets.append(frame_offset)
        elif annotated_frame_offset is not None:
            offsets.append(annotated_frame_offset)
    return tuple(dict.fromkeys(offsets))


def native_stack_frame_offsets_for_ranges(
    function_ea: int,
    ranges: Collection[tuple[int, int]],
) -> dict[int, tuple[int, ...]]:
    """Capture native stack identities before explicit-range generation.

    Hex-Rays may transiently annotate a detached range as a standalone
    function while generating its MBA.  Snapshot the owning function's SP
    coordinate first so those temporary annotations cannot replace it.
    """
    result: dict[int, tuple[int, ...]] = {}
    for start_ea, end_ea in ranges:
        for instruction_ea in idautils.Heads(int(start_ea), int(end_ea)):
            if not ida_bytes.is_code(ida_bytes.get_flags(int(instruction_ea))):
                continue
            offsets = _native_instruction_stack_frame_offsets(
                int(function_ea),
                int(instruction_ea),
            )
            if offsets:
                result[int(instruction_ea)] = offsets
    return result


def _instructions(block: object) -> tuple[object, ...]:
    result: list[object] = []
    instruction = block.head
    while instruction is not None:
        result.append(instruction)
        if instruction is block.tail:
            break
        instruction = instruction.next
    return tuple(result)


def _instruction_ea_for_native_origin(
    block: object,
    native_ea: int,
    *,
    mba_identity: int,
    pending_instruction_origins: Mapping[tuple[int, int], int],
) -> int | None:
    """Return the first live instruction generated from one native address."""
    for instruction in _instructions(block):
        instruction_ea = int(instruction.ea)
        if (
            instruction_ea == int(native_ea)
            or pending_instruction_origins.get((mba_identity, instruction_ea))
            == int(native_ea)
            or _IMPORTED_INSTRUCTION_ORIGINS.get((mba_identity, instruction_ea))
            == int(native_ea)
        ):
            return instruction_ea
    return None


def _remove_all_instructions(
    modifier: DeferredGraphModifier,
    block: object,
) -> None:
    modifier.remove_all_instructions_now(block)


def _remove_nops(modifier: DeferredGraphModifier, block: object) -> None:
    modifier.remove_nops_now(block)


def _blocks_containing_ea(mba: object, ea: int) -> tuple[object, ...]:
    matches: list[object] = []
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        if int(block.start) == int(ea) or any(
            int(instruction.ea) == int(ea) for instruction in _instructions(block)
        ):
            matches.append(block)
    return tuple(matches)


def _relocate_imported_owner(mba: object, owner: object) -> object | None:
    serial_hint = int(owner.serial_hint)
    if 0 <= serial_hint < int(mba.qty):
        hinted = mba.get_mblock(serial_hint)
        if any(
            int(instruction.ea) in owner.anchor_eas
            for instruction in _instructions(hinted)
        ):
            return hinted
    for anchor_ea in owner.anchor_eas:
        relocated = _blocks_containing_ea(mba, int(anchor_ea))
        if len(relocated) == 1:
            owner.serial_hint = int(relocated[0].serial)
            return relocated[0]
    identity = stable_mba_identity(mba)
    surviving_origins: list[tuple[int, int, object]] = []
    for imported_ea in owner.owned_instruction_eas:
        native_ea = _IMPORTED_INSTRUCTION_ORIGINS.get((identity, int(imported_ea)))
        if native_ea is None:
            continue
        relocated = _blocks_containing_ea(mba, int(imported_ea))
        if len(relocated) == 1:
            surviving_origins.append((int(native_ea), int(imported_ea), relocated[0]))
    if not surviving_origins:
        return None
    first_native_ea = min(row[0] for row in surviving_origins)
    first_blocks = {
        int(block.serial): block
        for native_ea, _imported_ea, block in surviving_origins
        if int(native_ea) == int(first_native_ea)
    }
    if len(first_blocks) != 1:
        return None
    relocated = next(iter(first_blocks.values()))
    owner.serial_hint = int(relocated.serial)
    return relocated


def _blocks_containing_native_ea(mba: object, native_ea: int) -> tuple[object, ...]:
    """Resolve a native owner through live and imported instruction identity."""
    matches = {
        int(block.serial): block for block in _blocks_containing_ea(mba, int(native_ea))
    }
    mba_identity = stable_mba_identity(mba)
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        if any(
            _IMPORTED_INSTRUCTION_ORIGINS.get((mba_identity, int(instruction.ea)))
            == int(native_ea)
            for instruction in _instructions(block)
        ):
            matches[int(block.serial)] = block
    imported_root = find_unique_live_block_by_ea(mba, int(native_ea))
    if imported_root is not None:
        matches[int(imported_root.serial)] = imported_root
    for (
        owner_identity,
        start_ea,
        end_ea,
    ), owner in _IMPORTED_NATIVE_BLOCK_RANGES.items():
        if int(owner_identity) != int(mba_identity) or not int(start_ea) <= int(
            native_ea
        ) < int(end_ea):
            continue
        relocated = _relocate_imported_owner(mba, owner)
        if relocated is not None:
            matches[int(relocated.serial)] = relocated
    return tuple(matches[serial] for serial in sorted(matches))


def find_unique_live_block_by_ea(
    mba: object,
    ea: int,
    *,
    exact_instruction_ea: int | None = None,
) -> object | None:
    if exact_instruction_ea is not None:
        matches = tuple(
            block
            for serial in range(int(mba.qty))
            for block in (mba.get_mblock(serial),)
            if any(
                int(instruction.ea) == int(exact_instruction_ea)
                for instruction in _instructions(block)
            )
        )
        return matches[0] if len(matches) == 1 else None
    imported_root = _IMPORTED_SNIPPET_ROOTS.get((stable_mba_identity(mba), int(ea)))
    if imported_root is not None:
        return _relocate_imported_owner(mba, imported_root)
    matches = _blocks_containing_ea(mba, int(ea))
    return matches[0] if len(matches) == 1 else None


def find_unique_live_block_by_native_ea(
    mba: object,
    native_ea: int,
) -> object | None:
    """Resolve one current MBA block through native or imported provenance."""
    matches = _blocks_containing_native_ea(mba, int(native_ea))
    if len(matches) == 1:
        return matches[0]
    mba_identity = stable_mba_identity(mba)
    exact_imported_matches = tuple(
        block
        for block in matches
        if any(
            _IMPORTED_INSTRUCTION_ORIGINS.get((mba_identity, int(instruction.ea)))
            == int(native_ea)
            for instruction in _instructions(block)
        )
    )
    range_imported_matches = {
        int(block.serial): block
        for (owner_identity, start_ea, end_ea), owner in (
            _IMPORTED_NATIVE_BLOCK_RANGES.items()
        )
        if int(owner_identity) == int(mba_identity)
        and int(start_ea) <= int(native_ea) < int(end_ea)
        for block in (_relocate_imported_owner(mba, owner),)
        if block is not None
    }
    imported_matches = exact_imported_matches
    if not imported_matches and len(range_imported_matches) == 1:
        imported_matches = tuple(range_imported_matches.values())
    if len(imported_matches) != 1:
        logger.info(
            "native block lookup ambiguous: native_ea=0x%X candidates=%s "
            "exact_imported=%s range_imported=%s",
            int(native_ea),
            tuple(
                "blk%d@0x%X(insns=%d,type=%d)"
                % (
                    int(block.serial),
                    int(_unique_block_native_ea(block) or int(block.start)),
                    len(_instructions(block)),
                    int(block.type),
                )
                for block in matches
            ),
            tuple(
                "blk%d@0x%X"
                % (
                    int(block.serial),
                    int(_unique_block_native_ea(block) or int(block.start)),
                )
                for block in exact_imported_matches
            ),
            tuple(
                "blk%d@0x%X"
                % (
                    int(block.serial),
                    int(_unique_block_native_ea(block) or int(block.start)),
                )
                for block in range_imported_matches.values()
            ),
        )
        return None
    exact_owner = imported_matches[0]
    competing_blocks = tuple(
        block for block in matches if int(block.serial) != int(exact_owner.serial)
    )
    if not competing_blocks or not all(
        not _instructions(block) and int(block.type) == int(ida_hexrays.BLT_XTRN)
        for block in competing_blocks
    ):
        logger.info(
            "native block lookup has competing live owners: native_ea=0x%X "
            "exact=blk%d@0x%X competitors=%s",
            int(native_ea),
            int(exact_owner.serial),
            int(_unique_block_native_ea(exact_owner) or int(exact_owner.start)),
            tuple(
                "blk%d@0x%X(insns=%d,type=%d)"
                % (
                    int(block.serial),
                    int(_unique_block_native_ea(block) or int(block.start)),
                    len(_instructions(block)),
                    int(block.type),
                )
                for block in competing_blocks
            ),
        )
        return None
    return exact_owner


def _block_exactly_owns_native_ea(
    mba: object,
    block: object,
    native_ea: int,
) -> bool:
    """Return whether a block has exact, rather than range-only, ownership."""
    target_ea = int(native_ea)
    if int(block.start) == target_ea:
        return True
    instructions = _instructions(block)
    if any(int(instruction.ea) == target_ea for instruction in instructions):
        return True
    mba_identity = stable_mba_identity(mba)
    return any(
        _IMPORTED_INSTRUCTION_ORIGINS.get((mba_identity, int(instruction.ea)))
        == target_ea
        for instruction in instructions
    )


def find_materialized_handler_block_by_native_ea(
    mba: object,
    native_ea: int,
    *,
    required_native_eas: Sequence[int] = (),
) -> object | None:
    """Resolve duplicate translations of one proven materialized handler.

    A PREOPT union can retain the original live handler while also importing an
    instruction-exact clone for the same resolver target.  An imported-root or
    exact-start native-range receipt remains exact authority when optimization
    eliminated the entry instruction but preserved the rest of the fragment.
    Prefer that unique imported owner only when it retains a required atomic
    instruction and every competitor independently owns the exact same native
    entry.  Without such a requirement, a range-only clone yields to the
    surviving native owner.  A containing range whose start differs from the
    target remains ambiguous and must abstain.
    """
    target_ea = int(native_ea)
    matches = _blocks_containing_native_ea(mba, target_ea)
    if len(matches) == 1:
        return matches[0]
    mba_identity = stable_mba_identity(mba)
    required_eas = frozenset(
        int(required_ea) for required_ea in required_native_eas if int(required_ea) > 0
    )
    imported_root = _IMPORTED_SNIPPET_ROOTS.get((mba_identity, target_ea))
    relocated_imported_root = (
        None if imported_root is None else _relocate_imported_owner(mba, imported_root)
    )
    exact_imported_matches_by_serial = {
        int(block.serial): block
        for block in matches
        if any(
            _IMPORTED_INSTRUCTION_ORIGINS.get((mba_identity, int(instruction.ea)))
            == target_ea
            for instruction in _instructions(block)
        )
    }
    if (
        relocated_imported_root is not None
        and any(
            int(block.serial) == int(relocated_imported_root.serial)
            for block in matches
        )
        and any(
            _block_exactly_owns_native_ea(mba, relocated_imported_root, required_ea)
            for required_ea in required_eas
        )
    ):
        exact_imported_matches_by_serial[int(relocated_imported_root.serial)] = (
            relocated_imported_root
        )
    for (
        owner_identity,
        start_ea,
        _end_ea,
    ), owner in _IMPORTED_NATIVE_BLOCK_RANGES.items():
        if int(owner_identity) != int(mba_identity) or int(start_ea) != target_ea:
            continue
        relocated_range_owner = _relocate_imported_owner(mba, owner)
        required_range_eas = tuple(
            required_ea
            for required_ea in required_eas
            if int(start_ea) <= required_ea < int(_end_ea)
        )
        if (
            relocated_range_owner is None
            or not required_range_eas
            or not all(
                _block_exactly_owns_native_ea(
                    mba,
                    relocated_range_owner,
                    required_ea,
                )
                for required_ea in required_range_eas
            )
            or not any(
                int(block.serial) == int(relocated_range_owner.serial)
                for block in matches
            )
        ):
            continue
        exact_imported_matches_by_serial[int(relocated_range_owner.serial)] = (
            relocated_range_owner
        )
    exact_imported_matches = tuple(exact_imported_matches_by_serial.values())
    if not exact_imported_matches:
        exact_native_matches = tuple(
            block
            for block in matches
            if _block_exactly_owns_native_ea(mba, block, target_ea)
        )
        if len(exact_native_matches) == 1:
            return exact_native_matches[0]
        logger.info(
            "materialized handler native ownership ambiguous: target_ea=0x%X "
            "candidates=%s exact_native=%s",
            target_ea,
            tuple(
                "blk%d@0x%X"
                % (
                    int(block.serial),
                    int(_unique_block_native_ea(block) or int(block.start)),
                )
                for block in matches
            ),
            tuple(
                "blk%d@0x%X"
                % (
                    int(block.serial),
                    int(_unique_block_native_ea(block) or int(block.start)),
                )
                for block in exact_native_matches
            ),
        )
        return None
    if len(exact_imported_matches) != 1:
        logger.info(
            "materialized handler ownership ambiguous: target_ea=0x%X "
            "exact_imported=%s",
            target_ea,
            tuple(
                "blk%d@0x%X"
                % (
                    int(block.serial),
                    int(_unique_block_native_ea(block) or int(block.start)),
                )
                for block in exact_imported_matches
            ),
        )
        return None
    imported_owner = exact_imported_matches[0]
    competitors = tuple(
        block for block in matches if int(block.serial) != int(imported_owner.serial)
    )
    if not all(
        _block_exactly_owns_native_ea(mba, block, target_ea) for block in competitors
    ):
        logger.info(
            "materialized handler ownership has range-only competitor: "
            "target_ea=0x%X imported=blk%d@0x%X competitors=%s",
            target_ea,
            int(imported_owner.serial),
            int(_unique_block_native_ea(imported_owner) or int(imported_owner.start)),
            tuple(
                "blk%d@0x%X"
                % (
                    int(block.serial),
                    int(_unique_block_native_ea(block) or int(block.start)),
                )
                for block in competitors
            ),
        )
        return None
    return imported_owner


def has_instruction_backed_native_block(
    mba: object,
    native_ea: int,
) -> bool:
    """Return whether any live instruction-backed block represents a native EA."""
    return any(
        bool(_instructions(block))
        for block in _blocks_containing_native_ea(mba, int(native_ea))
    )


def imported_detached_snippet_target_eas(mba: object) -> tuple[int, ...]:
    """Return imported root EAs owned by the current underlying mba_t."""
    identity = stable_mba_identity(mba)
    return tuple(
        sorted(
            int(target_ea)
            for (mba_identity, target_ea) in _IMPORTED_SNIPPET_ROOTS
            if int(mba_identity) == int(identity)
        )
    )


def _boundary_evidence_instruction_anchors(
    mba: object,
    block: object,
    owner: DetachedSnippetBoundaryPortOwner,
) -> tuple[int, ...]:
    """Return stable instruction anchors for one applied boundary binding."""
    anchors = tuple(
        dict.fromkeys(
            int(instruction.ea)
            for instruction in _instructions(block)
            if int(instruction.ea) > 0
        )
    )
    if owner != DetachedSnippetBoundaryPortOwner.IMPORTED:
        return anchors
    identity = stable_mba_identity(mba)
    return tuple(
        anchor
        for anchor in anchors
        if (int(identity), int(anchor)) in _IMPORTED_INSTRUCTION_ORIGINS
    )


def imported_detached_snippet_conditional_boundary_evidence(
    mba: object,
) -> tuple[AppliedDetachedSnippetConditionalBoundaryPort, ...]:
    """Return exact conditional ports successfully applied to this MBA.

    Template capture alone is not evidence that a port reached the live graph.
    The registry is populated only after the complete boundary-port batch has
    applied and the imported roots have passed their anchor checks.
    """
    evidence_rows = _IMPORTED_CONDITIONAL_BOUNDARY_EVIDENCE.get(
        stable_mba_identity(mba),
        (),
    )

    def live_anchors(
        target_ea: int,
        owner: DetachedSnippetBoundaryPortOwner,
        fallback: tuple[int, ...],
    ) -> tuple[int, ...]:
        target = find_unique_live_block_by_native_ea(mba, int(target_ea))
        if target is None:
            return fallback
        anchors = _boundary_evidence_instruction_anchors(
            mba,
            target,
            owner,
        )
        return anchors or fallback

    return tuple(
        replace(
            evidence,
            taken_target_anchor_eas=live_anchors(
                evidence.port.taken_target_ea,
                evidence.port.taken_target_owner,
                evidence.taken_target_anchor_eas,
            ),
            fallthrough_target_anchor_eas=live_anchors(
                evidence.port.fallthrough_target_ea,
                evidence.port.fallthrough_target_owner,
                evidence.fallthrough_target_anchor_eas,
            ),
        )
        for evidence in evidence_rows
    )


def imported_detached_snippet_direct_boundary_evidence(
    mba: object,
) -> tuple[AppliedDetachedSnippetDirectBoundaryPort, ...]:
    """Return exact direct ports successfully applied to this MBA.

    A surviving imported instruction anchor is preferred over native-EA
    lookup because PREOPT import reanchors instructions to fictitious EAs.
    Target-root lineage is the fallback when CALLS merged the original target
    block but retained another instruction owned by that imported root.
    """
    evidence_rows = _IMPORTED_DIRECT_BOUNDARY_EVIDENCE.get(
        stable_mba_identity(mba),
        (),
    )

    def live_anchors(
        native_ea: int,
        owner: DetachedSnippetBoundaryPortOwner,
        fallback: tuple[int, ...],
        *,
        allow_native_fallback: bool,
    ) -> tuple[int, ...]:
        anchor_blocks = {
            int(block.serial): block
            for anchor_ea in fallback
            for block in _blocks_containing_ea(mba, int(anchor_ea))
        }
        block = next(iter(anchor_blocks.values())) if len(anchor_blocks) == 1 else None
        if block is None and allow_native_fallback:
            block = find_unique_live_block_by_native_ea(mba, int(native_ea))
        if block is None:
            return fallback
        anchors = _boundary_evidence_instruction_anchors(
            mba,
            block,
            owner,
        )
        return anchors or fallback

    return tuple(
        replace(
            evidence,
            endpoint_anchor_eas=live_anchors(
                evidence.port.endpoint_block_ea,
                evidence.port.endpoint_owner,
                evidence.endpoint_anchor_eas,
                allow_native_fallback=False,
            ),
            target_anchor_eas=live_anchors(
                evidence.port.target_ea,
                evidence.port.target_owner,
                evidence.target_anchor_eas,
                allow_native_fallback=True,
            ),
        )
        for evidence in evidence_rows
    )


@dataclass(frozen=True, slots=True)
class _CallTemplate:
    instruction: object
    argument_size: int


@dataclass(frozen=True, slots=True)
class _AnalyzedCallReplacement:
    instruction: object
    call_opcode: int


@dataclass(frozen=True, slots=True)
class _AnalyzedCallResultDefinition:
    call_ea: int
    call_opcode: int
    callee_ea: int | None
    result_mreg: int
    result_size: int


@dataclass(frozen=True, slots=True)
class _TerminalReturnCarrierTemplate:
    request: TerminalReturnCarrierRequest
    instruction: object
    source_stack_ida_offset: int | None = None


@dataclass(frozen=True, slots=True)
class DetachedSnippetBlockTemplate:
    """Owned microcode body and CFG topology for one explicit-range block."""

    source_serial: int
    native_entry_ea: int
    native_end_ea: int
    instructions: tuple[object, ...]
    block_type: int
    block_flags: int
    successor_serials: tuple[int, ...]
    external_successor_eas: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class DetachedSnippetTemplateDirectBoundaryPort:
    """A direct port bound to template-local serials at capture time."""

    port: DetachedSnippetDirectBoundaryPort
    source_serial: int | None
    endpoint_serial: int | None
    target_serial: int | None
    old_successor_serials: tuple[int | None, ...] = ()


@dataclass(frozen=True, slots=True)
class DetachedSnippetTemplateConditionalBoundaryPort:
    """A conditional port bound to template-local serials at capture time."""

    port: DetachedSnippetConditionalBoundaryPort
    source_serial: int | None
    logical_source_serial: int | None
    taken_target_serial: int | None
    fallthrough_target_serial: int | None
    old_taken_target_serial: int | None = None
    old_fallthrough_target_serial: int | None = None


@dataclass(frozen=True, slots=True)
class DetachedSnippetTemplateBoundaryPorts:
    """Validated boundary ports retained with one detached template."""

    direct: tuple[DetachedSnippetTemplateDirectBoundaryPort, ...]
    conditional: tuple[DetachedSnippetTemplateConditionalBoundaryPort, ...]


@dataclass(frozen=True, slots=True)
class DetachedSnippetBoundaryPortResult:
    """One applied or abstained port, identified only by stable native EAs."""

    source_block_ea: int
    source_instruction_ea: int
    endpoint_block_ea: int
    target_eas: tuple[int, ...]
    reason: str | None = None


@dataclass(frozen=True, slots=True, eq=False)
class DetachedSnippetImportResult(Mapping[int, int]):
    """Imported roots plus EA-anchored boundary-port outcomes."""

    roots: tuple[tuple[int, int], ...]
    applied_boundary_ports: tuple[DetachedSnippetBoundaryPortResult, ...] = ()
    abstained_boundary_ports: tuple[DetachedSnippetBoundaryPortResult, ...] = ()

    def __getitem__(self, target_ea: int) -> int:
        for candidate_ea, serial in self.roots:
            if int(candidate_ea) == int(target_ea):
                return int(serial)
        raise KeyError(target_ea)

    def __iter__(self):
        return (int(target_ea) for target_ea, _serial in self.roots)

    def __len__(self) -> int:
        return len(self.roots)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Mapping):
            return False
        return dict(self.items()) == dict(other.items())


@dataclass(frozen=True, slots=True)
class DetachedSnippetTemplate:
    """Function-frame-normalized microcode for one detached native target."""

    function_ea: int
    target_ea: int
    maturity: int
    root_source_serial: int
    blocks: tuple[DetachedSnippetBlockTemplate, ...]
    stack_vd_to_ida: tuple[tuple[int, int], ...]
    owned_ranges: tuple[tuple[int, int], ...]
    call_result_carriers: tuple[CallResultCarrier, ...] = ()
    stable_stack_vd_to_ida: tuple[tuple[int, int], ...] = ()
    boundary_ports: DetachedSnippetTemplateBoundaryPorts = (
        DetachedSnippetTemplateBoundaryPorts((), ())
    )
    instruction_stack_vd_to_ida: tuple[tuple[int, int, int], ...] = ()
    direct_call_stack_pointer_deltas: tuple[tuple[int, int], ...] = ()


def _template_block_stable_identity(
    block: DetachedSnippetBlockTemplate,
    *,
    native_key,
) -> StableBlockIdentity | None:
    """Return portable native identity only for a positive owned interval."""
    start_ea = int(block.native_entry_ea)
    end_ea = int(block.native_end_ea)
    if start_ea <= 0 or end_ea <= start_ea:
        return None
    return StableBlockIdentity.from_intervals(
        (NativeEaInterval(start_ea, end_ea),),
        native_key=native_key,
    )


def _template_block_covers_identity(
    block: DetachedSnippetBlockTemplate,
    identity: StableBlockIdentity,
) -> bool:
    """Whether one cached microblock contains every exact portable anchor."""
    instruction_eas = {int(instruction.ea) for instruction in block.instructions}
    template_coordinates = {
        int(block.native_entry_ea),
        *instruction_eas,
    }
    return bool(
        identity.exact_instruction_eas <= template_coordinates
        and all(identity.native_ranges.contains(ea) for ea in instruction_eas)
    )


def _computed_branch_source_proof(
    operation: FragmentOperation | None,
) -> _ComputedBranchSourceProof | None:
    """Return the exact raw computed branch consumed by one final operation."""
    if operation is None:
        return None
    normalization = operation.computed_branch_normalization
    predicate_anchor_ea = operation.predicate_anchor_ea
    if normalization is not None:
        if (
            predicate_anchor_ea is None
            or len(operation.edges) != 2
            or {edge.role for edge in operation.edges}
            != {
                SemanticEdgeRole.CONDITIONAL_TAKEN,
                SemanticEdgeRole.CONDITIONAL_FALLTHROUGH,
            }
        ):
            return None
        return _ComputedBranchSourceProof(
            operation,
            normalization,
            int(predicate_anchor_ea),
        )
    rewrite = operation.direct_transfer_rewrite
    if (
        rewrite is None
        or rewrite.source_computed_branch_normalization is None
        or rewrite.source_predicate_anchor_ea is None
        or len(operation.edges) != 1
        or operation.edges[0].role is not SemanticEdgeRole.DIRECT
    ):
        return None
    return _ComputedBranchSourceProof(
        operation,
        rewrite.source_computed_branch_normalization,
        int(rewrite.source_predicate_anchor_ea),
    )


def _template_block_anchors_split_normalization(
    block: DetachedSnippetBlockTemplate,
    identity: StableBlockIdentity,
    *,
    semantic_anchor_ea: int,
    source_proof: _ComputedBranchSourceProof | None,
) -> bool:
    """Admit one explicit normalization whose native block split in PREOPT."""
    if source_proof is None or not block.instructions:
        return False
    normalization = source_proof.normalization
    predicate_anchor_ea = int(source_proof.predicate_anchor_ea)
    envelope = normalization.conditional_select_envelope
    source_coordinates = {
        int(block.native_entry_ea),
        *(int(instruction.ea) for instruction in block.instructions),
    }
    proof_anchors = {
        int(semantic_anchor_ea),
        int(normalization.condition_producer_ea),
        predicate_anchor_ea,
    }
    tail = block.instructions[-1]
    if isinstance(envelope, FragmentImportedConditionalSelectEnvelope):
        return bool(
            int(semantic_anchor_ea) in source_coordinates
            and proof_anchors <= identity.exact_instruction_eas
            and identity.native_ranges.contains(envelope.source_branch_ea)
            and all(
                identity.native_ranges.contains(int(instruction.ea))
                for instruction in block.instructions[:-1]
            )
            and ida_hexrays.is_mcode_jcond(int(tail.opcode))
            and int(tail.ea) != predicate_anchor_ea
        )
    return bool(
        int(semantic_anchor_ea) in source_coordinates
        and proof_anchors <= identity.exact_instruction_eas
        and identity.native_ranges.contains(int(normalization.unresolved_transfer_ea))
        and all(
            identity.native_ranges.contains(int(instruction.ea))
            for instruction in block.instructions
        )
        and ida_hexrays.is_mcode_jcond(int(tail.opcode))
        and int(tail.ea) != predicate_anchor_ea
    )


@dataclass(slots=True)
class _ImportedSnippetRoot:
    """Renumbering-stable identity for one imported snippet root."""

    serial_hint: int
    anchor_eas: tuple[int, ...]
    owned_instruction_eas: tuple[int, ...]


_ANALYZED_CALL_TEMPLATES: dict[tuple[int, int], _CallTemplate] = {}
_ANALYZED_CALL_RESULT_DEFINITIONS: dict[
    tuple[int, int],
    _AnalyzedCallResultDefinition,
] = {}
_ANALYZED_CALL_RESULT_DEFINITION_CONFLICTS: set[tuple[int, int]] = set()
_DETACHED_SNIPPET_TEMPLATES: dict[
    tuple[int, int],
    DetachedSnippetTemplate,
] = {}
_PREOPT_UNION_SNIPPET_TEMPLATES: dict[
    tuple[int, int],
    DetachedSnippetTemplate,
] = {}
_GENERATED_REFERENCE_SNIPPET_TEMPLATES: dict[
    tuple[int, int],
    DetachedSnippetTemplate,
] = {}


def _generated_reference_template_components(
    *,
    function_ea: int,
    entry_anchors: set[int],
) -> tuple[tuple[int, DetachedSnippetTemplate], ...]:
    """Select capture roots without requiring one root per split entry."""
    return tuple(
        (int(target_ea), template)
        for (owner_ea, target_ea), template in sorted(
            _GENERATED_REFERENCE_SNIPPET_TEMPLATES.items()
        )
        if int(owner_ea) == int(function_ea) and int(target_ea) in entry_anchors
    )


def _generated_superseded_transfer_carrier_block_ids(
    *,
    plan: FragmentPlan,
    native_body: FragmentNativeBody,
) -> set[str]:
    """Return the exact plan-owned imported carriers replaced at publication."""
    return (
        superseded_direct_transfer_carrier_block_ids(plan)
        | superseded_referenced_conditional_carrier_block_ids(plan)
    ) & set(native_body.block_ids)


_ACTIVE_PREOPT_UNION_IMPORT_MBA_IDS: set[int] = set()
_DETACHED_REPLACEMENT_SNIPPET_TEMPLATES: dict[
    tuple[int, int],
    DetachedSnippetTemplate,
] = {}
_DETACHED_CALLINFO_TEMPLATES: dict[tuple[int, int], object] = {}
_DETACHED_CALLINFO_CONFLICTS: set[tuple[int, int]] = set()
_DETACHED_SNIPPET_GENERATIONS: dict[int, int] = {}
_IMPORTED_SNIPPET_ROOTS: dict[tuple[int, int], _ImportedSnippetRoot] = {}
_IMPORTED_NATIVE_BLOCK_RANGES: dict[
    tuple[int, int, int],
    _ImportedSnippetRoot,
] = {}


@dataclass(slots=True)
class PreoptUnionSemanticNativeBodyMaterializer:
    """Populate one unpublished FragmentPlan body from a cached PREOPT union.

    The template authority is PREOPT-owned.  Its destination may be the PREOPT
    publication boundary or GLBOPT1 canonical lowering; both paths rebind the
    same immutable template through the shared fragment backend.
    """

    mba: object
    function_ea: int
    prepared_fact_observer: (
        Callable[[FragmentPlan, FragmentNativeBody, PreparedNativeBodyFact], None]
        | None
    ) = None
    current_identity_index: object | None = None
    current_mba_identity_binding: CurrentMbaIdentityBindingSnapshot | None = None

    @staticmethod
    def _oriented_predicate_producers(
        *,
        instructions: tuple[object, ...],
        normalization: FragmentComputedBranchNormalization,
    ) -> tuple[tuple[int, object, int], ...]:
        """Return only exact same- or opposite-polarity boolean producers."""
        oriented: list[tuple[int, object, int]] = []
        for index, instruction in enumerate(instructions):
            if int(instruction.ea) != int(normalization.condition_producer_ea):
                continue
            producer_predicate = set_predicate_from_opcode(int(instruction.opcode))
            if producer_predicate is normalization.predicate_kind:
                branch_opcode = int(ida_hexrays.m_jnz)
            elif (
                producer_predicate is not None
                and inverted_predicate_kind(producer_predicate)
                is normalization.predicate_kind
            ):
                branch_opcode = int(ida_hexrays.m_jz)
            else:
                continue
            oriented.append((int(index), instruction, branch_opcode))
        return tuple(oriented)

    def _select_template_blocks(
        self,
        plan: FragmentPlan,
        native_body: FragmentNativeBody,
    ) -> tuple[DetachedSnippetTemplate, dict[str, DetachedSnippetBlockTemplate]]:
        entry_anchors = {
            int(plan.block(block_id).semantic_anchor_ea)
            for block_id in native_body.entry_block_ids
        }
        required_ranges = tuple(
            (int(native_range.start_ea), int(native_range.end_ea))
            for native_range in native_body.native_ranges
        )
        candidates: list[
            tuple[DetachedSnippetTemplate, dict[str, DetachedSnippetBlockTemplate]]
        ] = []
        candidate_diagnostics: list[tuple[int, int, str]] = []
        generated_composition_failure: str | None = None
        generated_composite_mismatch: str | None = None
        for (owner_ea, target_ea), template in _PREOPT_UNION_SNIPPET_TEMPLATES.items():
            if int(owner_ea) != int(self.function_ea):
                continue
            matched, mismatch = self._match_template_blocks(
                plan=plan,
                native_body=native_body,
                template=template,
                required_ranges=required_ranges,
            )
            if matched is None:
                candidate_diagnostics.append(
                    (
                        int(target_ea),
                        int(template.maturity),
                        str(mismatch),
                    )
                )
                continue
            candidates.append((template, matched))
        if not candidates:
            try:
                composite = self._compose_generated_reference_templates(entry_anchors)
            except SemanticFragmentBackendRejected as exc:
                generated_composition_failure = str(exc)
                candidate_diagnostics.append(
                    (-1, int(ida_hexrays.MMAT_PREOPTIMIZED), str(exc))
                )
            else:
                matched, mismatch = self._match_template_blocks(
                    plan=plan,
                    native_body=native_body,
                    template=composite,
                    required_ranges=required_ranges,
                )
                if matched is None:
                    generated_composite_mismatch = str(mismatch)
                    candidate_diagnostics.append(
                        (
                            int(composite.target_ea),
                            int(composite.maturity),
                            f"generated_composite:{mismatch}",
                        )
                    )
                else:
                    candidates.append((composite, matched))
        if len(candidates) != 1:
            raise SemanticFragmentBackendRejected(
                f"native body {native_body.body_id!r} requires exactly one "
                f"PREOPT union template, observed {len(candidates)}; "
                f"generated_composition_failure={generated_composition_failure!r} "
                f"generated_composite_mismatch={generated_composite_mismatch!r} "
                f"entry_anchors={tuple(hex(ea) for ea in sorted(entry_anchors))!r} "
                f"required_ranges={tuple((hex(start), hex(end)) for start, end in required_ranges)!r} "
                f"candidates={tuple(candidate_diagnostics)!r}"
            )
        return candidates[0]

    @staticmethod
    def _match_template_blocks(
        *,
        plan: FragmentPlan,
        native_body: FragmentNativeBody,
        template: DetachedSnippetTemplate,
        required_ranges: tuple[tuple[int, int], ...],
    ) -> tuple[
        dict[str, DetachedSnippetBlockTemplate] | None,
        str | None,
    ]:
        if int(template.maturity) != int(ida_hexrays.MMAT_PREOPTIMIZED):
            return None, "maturity_mismatch"
        missing_ranges = tuple(
            (required_start, required_end)
            for required_start, required_end in required_ranges
            if not any(
                int(owned_start) <= required_start and required_end <= int(owned_end)
                for owned_start, owned_end in template.owned_ranges
            )
        )
        if missing_ranges:
            return (
                None,
                "range_not_owned:"
                f"missing={tuple((hex(start), hex(end)) for start, end in missing_ranges)!r}:"
                f"owned={tuple((hex(int(start)), hex(int(end))) for start, end in template.owned_ranges)!r}",
            )
        matched: dict[str, DetachedSnippetBlockTemplate] = {}
        for block_id in native_body.block_ids:
            plan_block = plan.block(block_id)
            identity = plan_block.stable_identity
            source_operations = tuple(
                operation
                for operation in plan.operations
                if operation.source_block_id == block_id
            )
            source_operation = (
                source_operations[0] if len(source_operations) == 1 else None
            )
            source_proof = _computed_branch_source_proof(source_operation)
            matches = (
                ()
                if identity is None or identity.native_key != plan.native_key
                else tuple(
                    template_block
                    for template_block in template.blocks
                    if (
                        _template_block_covers_identity(template_block, identity)
                        or _template_block_anchors_split_normalization(
                            template_block,
                            identity,
                            semantic_anchor_ea=int(plan_block.semantic_anchor_ea),
                            source_proof=source_proof,
                        )
                    )
                )
            )
            substantive_matches = tuple(
                template_block
                for template_block in matches
                if template_block.instructions
            )
            if substantive_matches:
                matches = substantive_matches
            exact_entry_matches = tuple(
                template_block
                for template_block in matches
                if int(template_block.native_entry_ea)
                == int(plan_block.semantic_anchor_ea)
            )
            if exact_entry_matches:
                matches = exact_entry_matches
            if len(matches) != 1:
                nearby_template_blocks = tuple(
                    template_block
                    for template_block in template.blocks
                    if abs(
                        int(template_block.native_entry_ea)
                        - int(plan_block.semantic_anchor_ea)
                    )
                    <= 0x40
                )
                return (
                    None,
                    (
                        f"block@0x{int(plan_block.semantic_anchor_ea):X}:"
                        f"matches={len(matches)}:identity="
                        f"{None if identity is None else (identity.native_ranges.diagnostic_label(), tuple(hex(ea) for ea in sorted(identity.exact_instruction_eas)))!r}:"
                        f"nearby_template_entries="
                        f"{tuple((hex(int(block.native_entry_ea)), hex(int(block.native_end_ea)), tuple(hex(int(instruction.ea)) for instruction in block.instructions)) for block in nearby_template_blocks)!r}"
                    ),
                )
            matched[str(block_id)] = matches[0]
        return matched, None

    @classmethod
    def _rebase_generated_reference_operand(
        cls,
        operand: object,
        *,
        rebased_serials: Mapping[int, int],
        external_native_eas: Mapping[int, int],
    ) -> None:
        if int(operand.t) == int(ida_hexrays.mop_b):
            old_serial = int(operand.b)
            new_serial = rebased_serials.get(old_serial)
            if new_serial is not None:
                operand.make_blkref(int(new_serial))
                return
            external_ea = external_native_eas.get(old_serial)
            if external_ea is None:
                raise SemanticFragmentBackendRejected(
                    f"GENERATED reference template lost block reference {old_serial}"
                )
            operand.make_gvar(int(external_ea))
            return
        if int(operand.t) == int(ida_hexrays.mop_d):
            instruction = operand.d
            for nested in (instruction.l, instruction.r, instruction.d):
                cls._rebase_generated_reference_operand(
                    nested,
                    rebased_serials=rebased_serials,
                    external_native_eas=external_native_eas,
                )

    @staticmethod
    def _merge_generated_reference_rows(
        templates: tuple[DetachedSnippetTemplate, ...],
        attribute: str,
        *,
        key_width: int,
    ) -> tuple[tuple[int, ...], ...]:
        merged: dict[tuple[int, ...], tuple[int, ...]] = {}
        for template in templates:
            for raw_row in getattr(template, attribute):
                row = tuple(int(value) for value in raw_row)
                key = row[:key_width]
                previous = merged.get(key)
                if previous is not None and previous != row:
                    raise SemanticFragmentBackendRejected(
                        "GENERATED reference templates disagree on "
                        f"{attribute} key {key!r}"
                    )
                merged[key] = row
        return tuple(merged[key] for key in sorted(merged))

    @staticmethod
    def _merge_generated_reference_stack_rows(
        templates: tuple[DetachedSnippetTemplate, ...],
        attribute: str,
    ) -> tuple[tuple[int, ...], ...]:
        """Merge template-wide stack identities without conflating local VDs.

        A detached component may reuse the same source VD for a different IDA
        frame slot.  Such an alias has no valid composite-wide identity and is
        omitted only when every concrete stack use is covered by exact
        ``(instruction EA, source VD, IDA offset)`` evidence.  Otherwise the
        composition still rejects before mutation.
        """
        if attribute not in {"stack_vd_to_ida", "stable_stack_vd_to_ida"}:
            raise ValueError("GENERATED stack merge requires a typed stack map")
        grouped: dict[
            tuple[int, ...],
            list[tuple[DetachedSnippetTemplate, tuple[int, ...]]],
        ] = {}
        for template in templates:
            for raw_row in getattr(template, attribute):
                row = tuple(int(value) for value in raw_row)
                grouped.setdefault(row[:1], []).append((template, row))

        merged: list[tuple[int, ...]] = []
        for key in sorted(grouped):
            records = grouped[key]
            rows = {row for _template, row in records}
            if len(rows) == 1:
                merged.append(next(iter(rows)))
                continue
            source_vd = int(key[0])
            for template, row in records:
                ida_offset = int(row[1])
                use_eas = {
                    int(instruction.ea)
                    for block in template.blocks
                    for instruction in block.instructions
                    if any(
                        int(operand.t) == int(ida_hexrays.mop_S)
                        and int(operand.s.off) == source_vd
                        for operand in _instruction_operands(instruction)
                    )
                }
                scoped_eas = {
                    int(instruction_ea)
                    for instruction_ea, scoped_vd, scoped_ida_offset in (
                        template.instruction_stack_vd_to_ida
                    )
                    if int(scoped_vd) == source_vd
                    and int(scoped_ida_offset) == ida_offset
                }
                if not use_eas or not use_eas.issubset(scoped_eas):
                    raise SemanticFragmentBackendRejected(
                        "GENERATED reference templates disagree on "
                        f"{attribute} key {key!r} without complete "
                        "instruction-scoped stack identity"
                    )
        return tuple(merged)

    def _compose_generated_reference_templates(
        self,
        entry_anchors: set[int],
    ) -> DetachedSnippetTemplate:
        """Compose exact target-rooted PREOPT authority for graph-free staging."""
        if not entry_anchors:
            raise SemanticFragmentBackendRejected(
                "GENERATED reference native body has no entry anchors"
            )
        keyed_templates = _generated_reference_template_components(
            function_ea=int(self.function_ea),
            entry_anchors=entry_anchors,
        )
        if not keyed_templates:
            raise SemanticFragmentBackendRejected(
                "GENERATED reference native body lacks a target-rooted template "
                f"for entry anchors {tuple(hex(ea) for ea in sorted(entry_anchors))!r}"
            )
        templates: list[DetachedSnippetTemplate] = []
        for anchor_ea, template in keyed_templates:
            if int(template.target_ea) != int(anchor_ea):
                raise SemanticFragmentBackendRejected(
                    "GENERATED reference template target identity changed"
                )
            if template.boundary_ports.direct or template.boundary_ports.conditional:
                raise SemanticFragmentBackendRejected(
                    "GENERATED reference composition does not admit boundary ports"
                )
            templates.append(template)
        components = tuple(templates)
        root_target_ea = min(int(template.target_ea) for template in components)
        owned_blocks_by_component = tuple(
            tuple(
                block
                for block in template.blocks
                if block.instructions
                and _ea_in_ranges(
                    int(block.native_entry_ea),
                    template.owned_ranges,
                )
                and all(
                    _ea_in_ranges(int(instruction.ea), template.owned_ranges)
                    for instruction in block.instructions
                )
            )
            for template in components
        )
        if any(not blocks for blocks in owned_blocks_by_component):
            raise SemanticFragmentBackendRejected(
                "GENERATED reference template has no block owned by its "
                "typed native ranges"
            )

        rebased_serial_by_component: list[dict[int, int]] = []
        owned_serial_by_interval: dict[tuple[int, int], int] = {}
        owned_serial_by_entry: dict[int, int] = {}
        next_serial = 0
        for template, owned_blocks in zip(components, owned_blocks_by_component):
            rebased_serials: dict[int, int] = {}
            for block in owned_blocks:
                old_serial = int(block.source_serial)
                if old_serial in rebased_serials:
                    raise SemanticFragmentBackendRejected(
                        "GENERATED reference template contains duplicate owned serials"
                    )
                interval = (
                    int(block.native_entry_ea),
                    int(block.native_end_ea),
                )
                if interval in owned_serial_by_interval:
                    raise SemanticFragmentBackendRejected(
                        "GENERATED reference templates overlap one typed owned "
                        f"block interval {tuple(hex(ea) for ea in interval)!r}"
                    )
                rebased_serials[old_serial] = next_serial
                owned_serial_by_interval[interval] = next_serial
                previous_entry_serial = owned_serial_by_entry.setdefault(
                    int(block.native_entry_ea), next_serial
                )
                if int(previous_entry_serial) != next_serial:
                    raise SemanticFragmentBackendRejected(
                        "GENERATED reference templates contain duplicate typed "
                        f"owned entry 0x{int(block.native_entry_ea):X}"
                    )
                next_serial += 1
            if int(template.root_source_serial) not in rebased_serials:
                raise SemanticFragmentBackendRejected(
                    "GENERATED reference template root is not owned by its "
                    "typed native ranges"
                )
            rebased_serial_by_component.append(rebased_serials)

        rebased_blocks: list[DetachedSnippetBlockTemplate] = []
        root_serial: int | None = None
        for component_index, (template, owned_blocks) in enumerate(
            zip(components, owned_blocks_by_component)
        ):
            rebased_serials = rebased_serial_by_component[component_index]
            block_by_serial = {
                int(block.source_serial): block for block in template.blocks
            }
            if len(block_by_serial) != len(template.blocks):
                raise SemanticFragmentBackendRejected(
                    "GENERATED reference template contains duplicate serials"
                )
            for old_serial, block in block_by_serial.items():
                if old_serial in rebased_serials:
                    continue
                owned_serial = owned_serial_by_interval.get(
                    (int(block.native_entry_ea), int(block.native_end_ea))
                )
                if owned_serial is not None:
                    rebased_serials[old_serial] = int(owned_serial)
            external_native_eas: dict[int, int] = {}
            for block in template.blocks:
                for successor_serial, external_ea in zip(
                    block.successor_serials,
                    block.external_successor_eas,
                ):
                    if int(external_ea) > 0:
                        previous = external_native_eas.setdefault(
                            int(successor_serial), int(external_ea)
                        )
                        if int(previous) != int(external_ea):
                            raise SemanticFragmentBackendRejected(
                                "GENERATED reference template has ambiguous "
                                f"external serial {int(successor_serial)}"
                            )
            for old_serial, block in block_by_serial.items():
                if old_serial not in rebased_serials:
                    external_native_eas[old_serial] = int(block.native_entry_ea)
            for block in owned_blocks:
                instructions = tuple(
                    ida_hexrays.minsn_t(instruction)
                    for instruction in block.instructions
                )
                for instruction in instructions:
                    for operand in (instruction.l, instruction.r, instruction.d):
                        self._rebase_generated_reference_operand(
                            operand,
                            rebased_serials=rebased_serials,
                            external_native_eas=external_native_eas,
                        )
                internal_successors: list[int] = []
                external_successors: list[int] = []
                tail = None if not instructions else instructions[-1]
                unresolved_multi_exit_carrier = bool(
                    tail is not None
                    and int(tail.opcode) == int(ida_hexrays.m_ret)
                    and int(tail.ea) == int(block.native_entry_ea)
                    and int(block.block_type) == int(ida_hexrays.BLT_STOP)
                    and bool(int(block.block_flags) & int(ida_hexrays.MBL_FAKE))
                    and len(
                        tuple(
                            int(ea)
                            for ea in block.external_successor_eas
                            if int(ea) > 0
                        )
                    )
                    > 1
                )
                for index, successor in enumerate(block.successor_serials):
                    old_successor = int(successor)
                    external_ea = (
                        int(block.external_successor_eas[index])
                        if index < len(block.external_successor_eas)
                        else 0
                    )
                    rebased_successor = rebased_serials.get(old_successor)
                    if rebased_successor is not None:
                        if external_ea > 0:
                            raise SemanticFragmentBackendRejected(
                                "GENERATED reference successor is both owned and "
                                "external"
                            )
                        internal_successors.append(int(rebased_successor))
                        continue
                    boundary_ea = external_ea or external_native_eas.get(
                        old_successor,
                        0,
                    )
                    if int(boundary_ea) <= 0:
                        raise SemanticFragmentBackendRejected(
                            "GENERATED reference successor lost its typed native "
                            f"boundary: serial={old_successor}"
                        )
                    external_successors.append(int(boundary_ea))
                for external_ea in block.external_successor_eas[
                    len(block.successor_serials) :
                ]:
                    external_ea = int(external_ea)
                    if external_ea <= 0:
                        continue
                    imported_successor = owned_serial_by_entry.get(external_ea)
                    if (
                        imported_successor is not None
                        and not unresolved_multi_exit_carrier
                    ):
                        internal_successors.append(int(imported_successor))
                    else:
                        external_successors.append(external_ea)
                rebased_blocks.append(
                    replace(
                        block,
                        source_serial=rebased_serials[int(block.source_serial)],
                        instructions=instructions,
                        successor_serials=tuple(dict.fromkeys(internal_successors)),
                        external_successor_eas=tuple(
                            dict.fromkeys(external_successors)
                        ),
                    )
                )
            if int(template.target_ea) == root_target_ea:
                root_serial = rebased_serials[int(template.root_source_serial)]
        if root_serial is None:
            raise SemanticFragmentBackendRejected(
                "GENERATED reference composite lost its root"
            )

        owned_ranges: list[list[int]] = []
        for start_ea, end_ea in sorted(
            row for template in components for row in template.owned_ranges
        ):
            if owned_ranges and int(start_ea) <= owned_ranges[-1][1]:
                owned_ranges[-1][1] = max(owned_ranges[-1][1], int(end_ea))
            else:
                owned_ranges.append([int(start_ea), int(end_ea)])
        carriers: list[CallResultCarrier] = []
        for template in components:
            for carrier in template.call_result_carriers:
                if carrier not in carriers:
                    carriers.append(carrier)
        return DetachedSnippetTemplate(
            function_ea=int(self.function_ea),
            target_ea=root_target_ea,
            maturity=int(ida_hexrays.MMAT_PREOPTIMIZED),
            root_source_serial=int(root_serial),
            blocks=tuple(rebased_blocks),
            stack_vd_to_ida=self._merge_generated_reference_stack_rows(
                components, "stack_vd_to_ida"
            ),
            owned_ranges=tuple((start, end) for start, end in owned_ranges),
            call_result_carriers=tuple(carriers),
            stable_stack_vd_to_ida=self._merge_generated_reference_stack_rows(
                components, "stable_stack_vd_to_ida"
            ),
            instruction_stack_vd_to_ida=self._merge_generated_reference_rows(
                components, "instruction_stack_vd_to_ida", key_width=2
            ),
            direct_call_stack_pointer_deltas=self._merge_generated_reference_rows(
                components, "direct_call_stack_pointer_deltas", key_width=1
            ),
        )

    @staticmethod
    def _preflight_direct_transfer_rewrite(
        *,
        matched: Mapping[str, DetachedSnippetBlockTemplate],
        native_body: FragmentNativeBody,
        block_id: str,
        template_block: DetachedSnippetBlockTemplate,
        operation: FragmentOperation,
        rewrite: FragmentDirectTransferRewrite,
    ) -> _DirectTransferRewritePlan:
        """Prove one direct rewrite against the complete detached body."""
        anchor_ea = int(rewrite.rewrite_anchor_ea)
        label = (
            f"operation={operation.operation_id!r} "
            f"source={block_id!r}@0x{int(template_block.native_entry_ea):X} "
            f"rewrite=0x{anchor_ea:X}"
        )
        if (
            operation.operation_id not in native_body.proof_ids
            or operation.operation_id != f"route:{rewrite.route_proof_id}"
            or len(operation.edges) != 1
            or operation.edges[0].role is not SemanticEdgeRole.DIRECT
        ):
            raise SemanticFragmentBackendRejected(
                f"PREOPT direct transfer lacks native-body proof ownership; {label}",
                reason_code="detached_direct_transfer_proof_unowned",
                anchor_ea=anchor_ea,
                payload={"operation_id": operation.operation_id},
            )
        if not all(
            any(
                int(native_range.start_ea)
                <= int(corridor_ea)
                < int(native_range.end_ea)
                for native_range in native_body.native_ranges
            )
            for corridor_ea in rewrite.proof_corridor_instruction_eas
        ):
            raise SemanticFragmentBackendRejected(
                f"PREOPT direct transfer corridor escapes native-body ranges; {label}",
                reason_code="detached_direct_transfer_corridor_unowned",
                anchor_ea=anchor_ea,
                payload={
                    "operation_id": operation.operation_id,
                    "proof_corridor_instruction_eas": tuple(
                        hex(int(ea)) for ea in rewrite.proof_corridor_instruction_eas
                    ),
                },
            )
        instruction_owners: dict[int, set[str]] = {}
        for candidate_block_id, candidate in matched.items():
            for instruction in candidate.instructions:
                instruction_owners.setdefault(int(instruction.ea), set()).add(
                    str(candidate_block_id)
                )
        missing_corridor_eas = tuple(
            int(ea)
            for ea in rewrite.proof_corridor_instruction_eas
            if int(ea) not in instruction_owners
        )

        def is_owned_source_transfer(instruction: object) -> bool:
            opcode = int(instruction.opcode)
            if rewrite.source_transfer_kind is SemanticTransferKind.INDIRECT:
                return opcode in {
                    int(ida_hexrays.m_ijmp),
                    int(ida_hexrays.m_icall),
                }
            return ida_hexrays.is_mcode_jcond(opcode)

        superseded_owner_ids = {
            str(candidate_block_id)
            for candidate_block_id, candidate in matched.items()
            if any(
                int(instruction.ea) in rewrite.superseded_instruction_eas
                and (
                    rewrite.source_transfer_kind is SemanticTransferKind.CONDITIONAL
                    or is_owned_source_transfer(instruction)
                )
                for instruction in candidate.instructions
            )
        }
        source_inventory = tuple(
            (int(instruction.ea), int(instruction.opcode))
            for instruction in template_block.instructions
        )
        cut_indexes = tuple(
            index
            for index, instruction in enumerate(template_block.instructions)
            if int(instruction.ea) == anchor_ea
        )
        cut_index = cut_indexes[0] if len(cut_indexes) == 1 else None
        delivery_region = rewrite.delivery_region
        delivery_suffix = (
            () if cut_index is None else template_block.instructions[int(cut_index) :]
        )
        suffix_escapes_delivery_region = any(
            not (
                int(delivery_region.start_ea)
                <= int(instruction.ea)
                < int(delivery_region.end_ea)
            )
            for instruction in delivery_suffix
        )
        tail = template_block.instructions[-1] if template_block.instructions else None
        failed_obligations = tuple(
            name
            for name, passed in (
                ("proof_corridor_present", not missing_corridor_eas),
                (
                    "superseded_instruction_uniquely_owned",
                    superseded_owner_ids == {str(block_id)},
                ),
                ("cut_unique", cut_index is not None),
                ("delivery_suffix_owned", not suffix_escapes_delivery_region),
                ("tail_present", tail is not None),
                (
                    "tail_is_indirect_transfer",
                    tail is not None and is_owned_source_transfer(tail),
                ),
            )
            if not passed
        )
        if failed_obligations:
            raise SemanticFragmentBackendRejected(
                "PREOPT direct transfer does not own its exact detached cut; "
                f"{label} failed_obligations={failed_obligations!r} "
                f"superseded_owner_ids={tuple(sorted(superseded_owner_ids))!r} "
                f"source_inventory={tuple((hex(ea), opcode) for ea, opcode in source_inventory)!r}",
                reason_code="detached_direct_transfer_cut_mismatch",
                anchor_ea=anchor_ea,
                payload={
                    "operation_id": operation.operation_id,
                    "missing_corridor_instruction_eas": tuple(
                        hex(ea) for ea in missing_corridor_eas
                    ),
                    "superseded_owner_ids": tuple(sorted(superseded_owner_ids)),
                    "delivery_region": (
                        hex(int(delivery_region.start_ea)),
                        hex(int(delivery_region.end_ea)),
                    ),
                    "cut_indexes": cut_indexes,
                    "delivery_suffix": tuple(
                        (hex(int(instruction.ea)), int(instruction.opcode))
                        for instruction in delivery_suffix
                    ),
                    "suffix_escapes_delivery_region": (suffix_escapes_delivery_region),
                    "source_instruction_inventory": tuple(
                        (hex(ea), opcode) for ea, opcode in source_inventory
                    ),
                    "tail_ea": None if tail is None else hex(int(tail.ea)),
                    "tail_opcode": None if tail is None else int(tail.opcode),
                    "failed_obligations": failed_obligations,
                    "reference_ledger_identity": (
                        None
                        if operation.reference_route_authority is None
                        else operation.reference_route_authority.reference_route.reference_ledger_identity
                    ),
                },
            )
        return _DirectTransferRewritePlan(
            operation=operation,
            rewrite=rewrite,
            cut_index=int(cut_index),
        )

    def _preflight_split_normalized_direct_transfer_rewrite(
        self,
        *,
        template: DetachedSnippetTemplate,
        native_body: FragmentNativeBody,
        block_id: str,
        template_block: DetachedSnippetBlockTemplate,
        source_proof: _ComputedBranchSourceProof | None,
        operation: FragmentOperation,
        rewrite: FragmentDirectTransferRewrite,
    ) -> _DirectTransferRewritePlan:
        """Prove one direct route over a split, relocated computed branch."""
        normalization = rewrite.source_computed_branch_normalization
        predicate_anchor_ea = rewrite.source_predicate_anchor_ea
        label = (
            f"operation={operation.operation_id!r} "
            f"source={block_id!r}@0x{int(template_block.native_entry_ea):X} "
            f"rewrite=0x{int(rewrite.rewrite_anchor_ea):X}"
        )
        delivery_region = rewrite.delivery_region
        predicate_cut = (
            bool(
                int(delivery_region.start_ea)
                == int(normalization.normalization_start_ea)
                <= int(predicate_anchor_ea)
                == int(rewrite.rewrite_anchor_ea)
            )
            if normalization is not None and predicate_anchor_ea is not None
            else False
        )
        delivery_prefix_cut = (
            bool(
                int(delivery_region.start_ea)
                == int(rewrite.rewrite_anchor_ea)
                < int(normalization.normalization_start_ea)
                <= int(predicate_anchor_ea)
            )
            if normalization is not None and predicate_anchor_ea is not None
            else False
        )
        if (
            source_proof is None
            or normalization is None
            or predicate_anchor_ea is None
            or source_proof.operation is not operation
            or source_proof.normalization != normalization
            or int(source_proof.predicate_anchor_ea) != int(predicate_anchor_ea)
            or not (predicate_cut or delivery_prefix_cut)
            or operation.operation_id not in native_body.proof_ids
            or operation.operation_id != f"route:{rewrite.route_proof_id}"
            or len(operation.edges) != 1
            or operation.edges[0].role is not SemanticEdgeRole.DIRECT
        ):
            raise SemanticFragmentBackendRejected(
                f"PREOPT split-normalized direct transfer lacks one complete "
                f"source proof; {label}",
                reason_code="detached_split_direct_source_proof_incomplete",
                anchor_ea=int(rewrite.rewrite_anchor_ea),
                payload={"operation_id": operation.operation_id},
            )
        split_plan = self._preflight_split_conditional_select_normalization(
            template,
            template_block,
            native_body,
            source_proof,
        )
        corridor_coordinates = {
            int(instruction.ea)
            for block in template.blocks
            for instruction in block.instructions
        }
        missing_corridor_eas = tuple(
            int(ea)
            for ea in rewrite.proof_corridor_instruction_eas
            if int(ea) != int(rewrite.rewrite_anchor_ea)
            and int(ea) not in corridor_coordinates
        )
        if delivery_prefix_cut:
            rewrite_anchor_ea = int(rewrite.rewrite_anchor_ea)
            cut_indexes = tuple(
                index
                for index, instruction in enumerate(template_block.instructions)
                if int(instruction.ea) == rewrite_anchor_ea
            )
            cut_index = cut_indexes[0] if len(cut_indexes) == 1 else None
            delivery_suffix = (
                ()
                if cut_index is None
                else template_block.instructions[int(cut_index) :]
            )
            relocated_eas = tuple(
                int(ea) for ea in normalization.relocated_instruction_eas
            )
            checks = (
                ("source_normalization_validated", split_plan.cut_index >= 0),
                ("delivery_cut_unique", cut_index is not None),
                (
                    "delivery_cut_precedes_normalization",
                    cut_index is not None
                    and int(cut_index) < int(split_plan.cut_index),
                ),
                ("proof_corridor_present", not missing_corridor_eas),
                (
                    "synthetic_cut_owned",
                    rewrite.superseded_instruction_eas == (rewrite_anchor_ea,),
                ),
                (
                    "delivery_suffix_owned",
                    bool(delivery_suffix)
                    and all(
                        int(delivery_region.start_ea)
                        <= int(instruction.ea)
                        < int(delivery_region.end_ea)
                        for instruction in delivery_suffix
                    ),
                ),
                (
                    "normalization_extent_owned",
                    int(delivery_region.start_ea)
                    == rewrite_anchor_ea
                    < int(normalization.normalization_start_ea)
                    <= int(predicate_anchor_ea)
                    < int(normalization.unresolved_transfer_ea)
                    < int(delivery_region.end_ea)
                    and all(
                        int(delivery_region.start_ea)
                        <= ea
                        < int(delivery_region.end_ea)
                        for ea in relocated_eas
                    ),
                ),
            )
            failed_obligations = tuple(name for name, passed in checks if not passed)
            if failed_obligations:
                raise SemanticFragmentBackendRejected(
                    "PREOPT prefixed normalized direct transfer does not own "
                    f"its delivery cut; {label} "
                    f"failed_obligations={failed_obligations!r}",
                    reason_code="detached_prefixed_direct_corridor_mismatch",
                    anchor_ea=rewrite_anchor_ea,
                    payload={
                        "operation_id": operation.operation_id,
                        "failed_obligations": failed_obligations,
                        "cut_indexes": cut_indexes,
                        "normalization_cut_index": int(split_plan.cut_index),
                        "missing_corridor_instruction_eas": tuple(
                            hex(ea) for ea in missing_corridor_eas
                        ),
                    },
                )
            assert cut_index is not None
            return _DirectTransferRewritePlan(
                operation=operation,
                rewrite=rewrite,
                cut_index=int(cut_index),
            )
        envelope = normalization.conditional_select_envelope
        relocated_eas = tuple(int(ea) for ea in normalization.relocated_instruction_eas)
        raw_tail_size = int(normalization.unresolved_transfer_ea) - (
            relocated_eas[0]
            if relocated_eas
            else int(normalization.unresolved_transfer_ea)
        )
        relocated_size = int(predicate_anchor_ea) - int(
            normalization.normalization_start_ea
        )
        join_matches = (
            ()
            if not isinstance(envelope, FragmentImportedConditionalSelectEnvelope)
            else tuple(
                block
                for block in template.blocks
                if _template_block_covers_identity(block, envelope.join_identity)
            )
        )
        join = join_matches[0] if len(join_matches) == 1 else None
        join_instruction_eas = (
            () if join is None else tuple(int(insn.ea) for insn in join.instructions)
        )
        transfer_indexes = tuple(
            index
            for index, ea in enumerate(join_instruction_eas)
            if ea == int(normalization.unresolved_transfer_ea)
        )
        transfer_index = transfer_indexes[0] if len(transfer_indexes) == 1 else None
        relocated_indexes = tuple(
            index
            for ea in relocated_eas
            for index, candidate_ea in enumerate(join_instruction_eas)
            if candidate_ea == ea
        )
        relocated_instructions = (
            ()
            if join is None or len(relocated_indexes) != len(relocated_eas)
            else tuple(join.instructions[index] for index in relocated_indexes)
        )
        expected_relocated_indexes = (
            ()
            if transfer_index is None or not relocated_eas
            else tuple(
                range(
                    int(transfer_index) - len(relocated_eas),
                    int(transfer_index),
                )
            )
        )
        relocated_operands_portable = all(
            all(
                int(operand.t)
                not in {
                    int(ida_hexrays.mop_l),
                    int(ida_hexrays.mop_b),
                }
                for operand in _instruction_operands(instruction)
            )
            for instruction in relocated_instructions
        )
        checks = (
            ("source_split_validated", split_plan.cut_index >= 0),
            (
                "imported_envelope_owned",
                not relocated_eas or len(join_matches) == 1,
            ),
            ("relocated_size_exact", raw_tail_size == relocated_size),
            (
                "relocated_inventory_complete",
                bool(relocated_eas) == bool(relocated_size)
                and len(relocated_instructions) == len(relocated_eas),
            ),
            (
                "relocated_tail_contiguous",
                relocated_indexes == expected_relocated_indexes,
            ),
            ("relocated_operands_portable", relocated_operands_portable),
            ("proof_corridor_present", not missing_corridor_eas),
            (
                "synthetic_cut_owned",
                rewrite.superseded_instruction_eas == (int(predicate_anchor_ea),),
            ),
            (
                "delivery_extent_exact",
                int(delivery_region.start_ea)
                == int(normalization.normalization_start_ea)
                and int(normalization.unresolved_transfer_ea)
                < int(delivery_region.end_ea)
                and all(
                    int(delivery_region.start_ea) <= ea < int(delivery_region.end_ea)
                    for ea in relocated_eas
                ),
            ),
        )
        failed_obligations = tuple(name for name, passed in checks if not passed)
        if failed_obligations:
            raise SemanticFragmentBackendRejected(
                "PREOPT split-normalized direct transfer does not own its "
                f"relocated delivery corridor; {label} "
                f"relocated_eas={tuple(hex(ea) for ea in relocated_eas)!r} "
                f"join_matches={len(join_matches)} "
                f"join_instruction_eas={tuple(hex(ea) for ea in join_instruction_eas)!r} "
                f"relocated_indexes={relocated_indexes!r} "
                f"transfer_indexes={transfer_indexes!r} "
                f"missing_corridor_eas={tuple(hex(ea) for ea in missing_corridor_eas)!r} "
                f"failed_obligations={failed_obligations!r}",
                reason_code="detached_split_direct_corridor_mismatch",
                anchor_ea=int(rewrite.rewrite_anchor_ea),
                payload={
                    "operation_id": operation.operation_id,
                    "failed_obligations": failed_obligations,
                    "relocated_instruction_eas": tuple(hex(ea) for ea in relocated_eas),
                },
            )
        return _DirectTransferRewritePlan(
            operation=operation,
            rewrite=rewrite,
            cut_index=int(split_plan.cut_index),
            relocated_instructions=relocated_instructions,
        )

    def _preflight_stack_rebase(
        self,
        template: DetachedSnippetTemplate,
        matched: Mapping[str, DetachedSnippetBlockTemplate],
        native_body: FragmentNativeBody,
        plan: object,
        *,
        allow_unplanned_transfers: bool = False,
    ) -> tuple[
        dict[int, int],
        dict[
            str,
            _ComputedBranchNormalizationPlan | _StoragePredicateNormalizationPlan,
        ],
        dict[str, _DirectTransferRewritePlan],
    ]:
        stack_map = _stack_map_with_positive_identity_overrides(
            _destination_stack_map(self.mba, template),
            _stable_destination_stack_map(self.mba, template),
        )
        computed_normalizations: dict[
            str,
            _ComputedBranchNormalizationPlan | _StoragePredicateNormalizationPlan,
        ] = {}
        direct_transfer_rewrites: dict[str, _DirectTransferRewritePlan] = {}
        terminal_block_ids = set(native_body.terminal_block_ids)
        preserved_native_transfer_block_ids = set(
            native_body.preserved_native_transfer_block_ids
        )
        planned_direct_transfer_block_ids = {
            str(operation.source_block_id)
            for operation in plan.operations
            if operation.direct_transfer_rewrite is not None
            and operation.source_block_id in native_body.block_ids
        }
        planned_referenced_conditional_block_ids = {
            str(block_id)
            for operation in plan.operations
            for normalization in (operation.computed_branch_normalization,)
            if normalization is not None
            for envelope in (normalization.conditional_select_envelope,)
            if isinstance(
                envelope,
                FragmentReferencedImportedConditionalSelectEnvelope,
            )
            for block_id in (
                operation.source_block_id,
                envelope.selected_value_block_id,
                envelope.join_block_id,
            )
            if block_id in native_body.block_ids
        }
        planned_setcc_operation_source_block_ids = {
            str(operation.source_block_id)
            for operation in plan.operations
            if isinstance(
                operation.computed_branch_normalization,
                FragmentSetccIndexedTableNormalization,
            )
            and operation.source_block_id in native_body.block_ids
        }
        planned_operation_source_block_ids = (
            planned_direct_transfer_block_ids
            | planned_setcc_operation_source_block_ids
            | {
                str(operation.source_block_id)
                for operation in plan.operations
                if operation.source_block_id in planned_referenced_conditional_block_ids
            }
        )
        superseded_transfer_carrier_block_ids = (
            _generated_superseded_transfer_carrier_block_ids(
                plan=plan,
                native_body=native_body,
            )
        )
        if allow_unplanned_transfers:
            body_block_ids = set(native_body.block_ids)
            if (
                preserved_native_transfer_block_ids & planned_direct_transfer_block_ids
                or preserved_native_transfer_block_ids
                & planned_referenced_conditional_block_ids
                or preserved_native_transfer_block_ids
                & planned_setcc_operation_source_block_ids
                or planned_direct_transfer_block_ids
                & planned_referenced_conditional_block_ids
                or planned_direct_transfer_block_ids
                & planned_setcc_operation_source_block_ids
                or planned_referenced_conditional_block_ids
                & planned_setcc_operation_source_block_ids
                or preserved_native_transfer_block_ids
                | planned_direct_transfer_block_ids
                | planned_referenced_conditional_block_ids
                | planned_setcc_operation_source_block_ids
                != body_block_ids
            ):
                raise SemanticFragmentBackendRejected(
                    "GENERATED reference native body must explicitly own every "
                    "native transfer as preserved or directly rewritten"
                )
        elif preserved_native_transfer_block_ids:
            residual_transfers = tuple(
                (
                    block_id,
                    int(plan.block(block_id).semantic_anchor_ea),
                )
                for block_id in native_body.block_ids
                if block_id in preserved_native_transfer_block_ids
            )
            first_block_id, first_anchor_ea = residual_transfers[0]
            raise SemanticFragmentBackendRejected(
                "preserved native transfers require graph-free GENERATED publication; "
                f"first={first_block_id}@0x{first_anchor_ea:X} "
                f"count={len(residual_transfers)}"
            )
        for block_id, template_block in matched.items():
            return_indexes = tuple(
                index
                for index, instruction in enumerate(template_block.instructions)
                if int(instruction.opcode) == int(ida_hexrays.m_ret)
            )
            has_terminal_return = return_indexes == (
                len(template_block.instructions) - 1,
            )
            if allow_unplanned_transfers:
                external_targets = tuple(
                    int(ea)
                    for ea in template_block.external_successor_eas
                    if int(ea) > 0
                )
                terminal_return_is_bound = bool(
                    self._generated_terminal_return_is_bound(
                        block_id=block_id,
                        template_block=template_block,
                        has_terminal_return=has_terminal_return,
                        superseded_transfer_carrier_block_ids=(
                            superseded_transfer_carrier_block_ids
                        ),
                        preserved_native_transfer_block_ids=(
                            preserved_native_transfer_block_ids
                        ),
                    )
                )
                if terminal_block_ids or not terminal_return_is_bound:
                    raise SemanticFragmentBackendRejected(
                        "GENERATED reference native body contains an unbound "
                        f"terminal return; block={block_id!r} "
                        f"external_targets={tuple(hex(ea) for ea in external_targets)!r}"
                    )
            elif (block_id in terminal_block_ids) != has_terminal_return:
                raise SemanticFragmentBackendRejected(
                    "PREOPT native body terminal return ownership differs from the plan"
                )
            call_indexes = tuple(
                index
                for index, instruction in enumerate(template_block.instructions)
                if int(instruction.opcode)
                in {
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                }
            )
            has_call_fallthrough = call_indexes == (
                len(template_block.instructions) - 1,
            )
            if call_indexes and not has_call_fallthrough:
                raise SemanticFragmentBackendRejected(
                    "PREOPT native body call must be the unique block-closing tail"
                )
            for captured in template_block.instructions:
                instruction_stack_map = _stack_map_with_positive_identity_overrides(
                    stack_map,
                    _instruction_destination_stack_map(
                        self.mba,
                        template,
                        int(captured.ea),
                    ),
                )
                operands = _instruction_operands(captured)
                if any(
                    int(operand.t) == int(ida_hexrays.mop_l) for operand in operands
                ):
                    raise SemanticFragmentBackendRejected(
                        "PREOPT native body contains an unportable local variable"
                    )
                missing_stack_offset = next(
                    (
                        int(operand.s.off)
                        for operand in operands
                        if int(operand.t) == int(ida_hexrays.mop_S)
                        and int(operand.s.off) not in instruction_stack_map
                    ),
                    None,
                )
                if missing_stack_offset is not None:
                    raise SemanticFragmentBackendRejected(
                        "PREOPT native body stack identity cannot be rebound"
                    )
                block_ref_count = sum(
                    int(operand.t) == int(ida_hexrays.mop_b) for operand in operands
                )
                allowed_top_level_block_ref = bool(
                    (
                        ida_hexrays.is_mcode_jcond(int(captured.opcode))
                        and int(captured.d.t) == int(ida_hexrays.mop_b)
                    )
                    or (
                        int(captured.opcode) == int(ida_hexrays.m_goto)
                        and int(captured.l.t) == int(ida_hexrays.mop_b)
                    )
                )
                if block_ref_count > int(allowed_top_level_block_ref):
                    raise SemanticFragmentBackendRejected(
                        "PREOPT native body contains a non-control block reference"
                    )
            operations = tuple(
                operation
                for operation in plan.operations
                if operation.source_block_id == block_id
            )
            expected_operations = (
                1
                if allow_unplanned_transfers
                and block_id in planned_operation_source_block_ids
                else (
                    0
                    if allow_unplanned_transfers or block_id in terminal_block_ids
                    else 1
                )
            )
            conditional_tail = bool(
                template_block.instructions
                and ida_hexrays.is_mcode_jcond(
                    int(template_block.instructions[-1].opcode)
                )
            )
            computed_normalization = (
                None
                if len(operations) != 1
                else operations[0].computed_branch_normalization
            )
            storage_predicate_materialization = (
                None
                if len(operations) != 1
                else operations[0].storage_predicate_materialization
            )
            direct_transfer_rewrite = (
                None if len(operations) != 1 else operations[0].direct_transfer_rewrite
            )
            source_proof = _computed_branch_source_proof(
                operations[0] if len(operations) == 1 else None
            )
            if direct_transfer_rewrite is not None:
                direct_transfer_rewrites[str(block_id)] = (
                    self._preflight_split_normalized_direct_transfer_rewrite(
                        template=template,
                        native_body=native_body,
                        block_id=str(block_id),
                        template_block=template_block,
                        source_proof=source_proof,
                        operation=operations[0],
                        rewrite=direct_transfer_rewrite,
                    )
                    if direct_transfer_rewrite.source_computed_branch_normalization
                    is not None
                    else self._preflight_direct_transfer_rewrite(
                        matched=matched,
                        native_body=native_body,
                        block_id=str(block_id),
                        template_block=template_block,
                        operation=operations[0],
                        rewrite=direct_transfer_rewrite,
                    )
                )
            if len(operations) == 1 and len(operations[0].edges) == 2:
                if storage_predicate_materialization is not None:
                    computed_normalizations[str(block_id)] = (
                        self._preflight_storage_predicate_materialization(
                            template_block,
                            native_body,
                            operations[0],
                            storage_predicate_materialization,
                        )
                    )
                elif computed_normalization is not None:
                    if not conditional_tail:
                        computed_normalizations[str(block_id)] = (
                            self._preflight_setcc_indexed_table_normalization(
                                template_block,
                                native_body,
                                operations[0],
                                computed_normalization,
                            )
                            if isinstance(
                                computed_normalization,
                                FragmentSetccIndexedTableNormalization,
                            )
                            else self._preflight_computed_branch_normalization(
                                template_block,
                                native_body,
                                operations[0],
                                computed_normalization,
                            )
                        )
                    elif int(template_block.instructions[-1].ea) != int(
                        operations[0].predicate_anchor_ea
                    ):
                        if source_proof is None:
                            raise SemanticFragmentBackendRejected(
                                "PREOPT split conditional lost its source proof"
                            )
                        computed_normalizations[str(block_id)] = (
                            self._preflight_split_conditional_select_normalization(
                                template,
                                template_block,
                                native_body,
                                source_proof,
                            )
                        )
            compatible_conditional = bool(
                (conditional_tail and str(block_id) not in direct_transfer_rewrites)
                or str(block_id) in computed_normalizations
            )
            operation_has_call_fallthrough = bool(
                len(operations) == 1
                and len(operations[0].edges) == 1
                and operations[0].edges[0].role is SemanticEdgeRole.CALL_FALLTHROUGH
            )
            if (
                len(operations) != expected_operations
                or (
                    not allow_unplanned_transfers
                    and operations
                    and (len(operations[0].edges) == 2) != compatible_conditional
                )
                or (
                    not allow_unplanned_transfers
                    and has_call_fallthrough != operation_has_call_fallthrough
                )
            ):
                semantic_anchor_ea = int(plan.block(block_id).semantic_anchor_ea)
                raise SemanticFragmentBackendRejected(
                    "PREOPT native body topology is not owned by exactly one "
                    "compatible FragmentPlan operation; "
                    f"block={block_id!r}@0x{semantic_anchor_ea:X} "
                    f"operations={len(operations)} "
                    f"operation_ids={tuple(operation.operation_id for operation in operations)!r} "
                    f"edge_counts={tuple(len(operation.edges) for operation in operations)!r} "
                    f"expected_operations={expected_operations} "
                    f"conditional_tail={conditional_tail} "
                    f"template_call_fallthrough={has_call_fallthrough} "
                    f"plan_call_fallthrough={operation_has_call_fallthrough}"
                )
        return stack_map, computed_normalizations, direct_transfer_rewrites

    @staticmethod
    def _generated_terminal_return_is_bound(
        *,
        block_id: str,
        template_block: DetachedSnippetBlockTemplate,
        has_terminal_return: bool,
        superseded_transfer_carrier_block_ids: set[str],
        preserved_native_transfer_block_ids: set[str],
    ) -> bool:
        """Accept exact external or internally stitched GENERATED carriers."""
        external_targets = tuple(
            int(ea) for ea in template_block.external_successor_eas if int(ea) > 0
        )
        return bool(
            not has_terminal_return
            or (
                block_id in superseded_transfer_carrier_block_ids
                and not external_targets
            )
            or (
                block_id in preserved_native_transfer_block_ids
                and bool(external_targets or template_block.successor_serials)
            )
        )

    @staticmethod
    def _preflight_split_conditional_select_normalization(
        template: DetachedSnippetTemplate,
        template_block: DetachedSnippetBlockTemplate,
        native_body: FragmentNativeBody,
        source_proof: _ComputedBranchSourceProof,
    ) -> _ComputedBranchNormalizationPlan:
        """Collapse one exact PREOPT CMOV split into its portable semantic branch."""
        operation = source_proof.operation
        normalization = source_proof.normalization
        predicate_anchor_ea = int(source_proof.predicate_anchor_ea)
        label = (
            f"operation={operation.operation_id!r} "
            f"source=0x{int(template_block.native_entry_ea):X} "
            f"producer=0x{int(normalization.condition_producer_ea):X} "
            f"normalization_start=0x{int(normalization.normalization_start_ea):X} "
            f"predicate=0x{predicate_anchor_ea:X} "
            f"transfer=0x{int(normalization.unresolved_transfer_ea):X} "
            f"predicate_kind={normalization.predicate_kind.value}"
        )
        if operation.operation_id not in native_body.proof_ids:
            raise SemanticFragmentBackendRejected(
                "PREOPT split conditional-select normalization lacks native-body "
                f"proof ownership; {label}"
            )
        instructions = tuple(template_block.instructions)
        predicate_indexes = tuple(
            index
            for index, instruction in enumerate(instructions)
            if int(instruction.ea) == predicate_anchor_ea
        )
        normalization_start_indexes = tuple(
            index
            for index, instruction in enumerate(instructions)
            if int(instruction.ea) == int(normalization.normalization_start_ea)
        )
        oriented_producers = (
            PreoptUnionSemanticNativeBodyMaterializer._oriented_predicate_producers(
                instructions=instructions,
                normalization=normalization,
            )
        )
        tail = None if not instructions else instructions[-1]
        block_by_serial = {int(block.source_serial): block for block in template.blocks}
        join_serial = (
            None
            if tail is None or int(tail.d.t) != int(ida_hexrays.mop_b)
            else int(tail.d.b)
        )
        selected_serials = tuple(
            int(serial)
            for serial in template_block.successor_serials
            if join_serial is not None and int(serial) != join_serial
        )
        selected = (
            None
            if len(selected_serials) != 1
            else block_by_serial.get(selected_serials[0])
        )
        join = None if join_serial is None else block_by_serial.get(join_serial)
        join_predecessors = (
            ()
            if join_serial is None
            else tuple(
                int(block.source_serial)
                for block in template.blocks
                if join_serial in {int(serial) for serial in block.successor_serials}
            )
        )
        join_tail = (
            None if join is None or not join.instructions else join.instructions[-1]
        )
        join_successor_labels = tuple(
            (
                (f"blk{int(successor_serial)}@0x{int(successor.native_entry_ea):X}")
                if (successor := block_by_serial.get(int(successor_serial))) is not None
                else (
                    f"native@0x{int(join.external_successor_eas[index]):X}"
                    if index < len(join.external_successor_eas)
                    and int(join.external_successor_eas[index]) > 0
                    else "unanchored-successor"
                )
            )
            for index, successor_serial in enumerate(
                () if join is None else join.successor_serials
            )
        )
        join_successor_shapes = tuple(
            (
                join_successor_labels[index],
                None if successor is None else int(successor.block_type),
                None if successor is None else f"0x{int(successor.block_flags):X}",
                (
                    None
                    if successor is None
                    else tuple(
                        (f"0x{int(instruction.ea):X}", int(instruction.opcode))
                        for instruction in successor.instructions
                    )
                ),
            )
            for index, successor_serial in enumerate(
                () if join is None else join.successor_serials
            )
            for successor in (block_by_serial.get(int(successor_serial)),)
        )
        join_tail_operands = (
            None
            if join_tail is None
            else tuple(
                (
                    name,
                    int(operand.t),
                    int(operand.size),
                )
                for name, operand in (
                    ("l", join_tail.l),
                    ("r", join_tail.r),
                    ("d", join_tail.d),
                )
            )
        )
        join_callinfo = (
            None
            if join_tail is None or int(join_tail.d.t) != int(ida_hexrays.mop_f)
            else join_tail.d.f
        )
        join_callinfo_flags = (
            None if join_callinfo is None else int(getattr(join_callinfo, "flags", 0))
        )
        join_callinfo_callee = (
            None
            if join_callinfo is None
            else int(getattr(join_callinfo, "callee", ida_idaapi.BADADDR))
        )
        join_callinfo_args = (
            None if join_callinfo is None else len(getattr(join_callinfo, "args", ()))
        )
        join_callinfo_retregs = (
            None
            if join_callinfo is None
            else len(getattr(join_callinfo, "retregs", ()))
        )
        join_successor = (
            None
            if join is None or len(join.successor_serials) != 1
            else block_by_serial.get(int(join.successor_serials[0]))
        )
        direct_unresolved_transfer = bool(
            join is not None
            and int(join.block_type) == int(ida_hexrays.BLT_0WAY)
            and not join.successor_serials
            and join_tail is not None
            and int(join_tail.opcode) == int(ida_hexrays.m_ijmp)
            and int(join_tail.ea) == int(normalization.unresolved_transfer_ea)
        )
        artificial_tail_call_transfer = bool(
            join is not None
            and int(join.block_type) == int(ida_hexrays.BLT_1WAY)
            and bool(int(join.block_flags) & int(ida_hexrays.MBL_TCAL))
            and not bool(
                int(join.block_flags)
                & (int(ida_hexrays.MBL_CALL) | int(ida_hexrays.MBL_NORET))
            )
            and join_tail is not None
            and int(join_tail.opcode) == int(ida_hexrays.m_icall)
            and int(join_tail.ea) == int(normalization.unresolved_transfer_ea)
            and int(join_tail.l.t) == int(ida_hexrays.mop_r)
            and int(join_tail.r.t) == int(ida_hexrays.mop_r)
            and int(join_tail.d.t) == int(ida_hexrays.mop_z)
            and join_callinfo is None
            and join_successor is not None
            and int(join_successor.native_entry_ea)
            == int(normalization.unresolved_transfer_ea)
            and int(join_successor.block_type) == int(ida_hexrays.BLT_STOP)
            and bool(int(join_successor.block_flags) & int(ida_hexrays.MBL_FAKE))
            and not bool(
                int(join_successor.block_flags)
                & (
                    int(ida_hexrays.MBL_TCAL)
                    | int(ida_hexrays.MBL_CALL)
                    | int(ida_hexrays.MBL_NORET)
                )
            )
            and not join_successor.successor_serials
            and not any(int(ea) > 0 for ea in join_successor.external_successor_eas)
            and len(join_successor.instructions) == 1
            and int(join_successor.instructions[0].opcode) == int(ida_hexrays.m_ret)
            and int(join_successor.instructions[0].ea)
            == int(normalization.unresolved_transfer_ea)
        )
        selected_instruction = (
            None
            if selected is None or len(selected.instructions) != 1
            else selected.instructions[0]
        )
        imported_envelope = (
            normalization.conditional_select_envelope
            if isinstance(
                normalization.conditional_select_envelope,
                FragmentImportedConditionalSelectEnvelope,
            )
            else None
        )
        selected_owner_exact = bool(
            imported_envelope is None
            or (
                selected is not None
                and int(selected.native_entry_ea)
                == int(imported_envelope.selected_value_ea)
                and imported_envelope.selected_value_identity.native_ranges.contains(
                    int(selected.native_entry_ea)
                )
                and int(imported_envelope.selected_value_ea)
                in imported_envelope.selected_value_identity.exact_instruction_eas
            )
        )
        join_owner_exact = bool(
            imported_envelope is None
            or (
                join is not None
                and imported_envelope.join_identity.native_ranges.contains(
                    int(join.native_entry_ea)
                )
                and int(normalization.unresolved_transfer_ea)
                in imported_envelope.join_identity.exact_instruction_eas
            )
        )
        producer_row = None if len(oriented_producers) != 1 else oriented_producers[0]
        producer_index = None if producer_row is None else int(producer_row[0])
        producer = None if producer_row is None else producer_row[1]
        branch_opcode = None if producer_row is None else int(producer_row[2])
        signed_split_plan = (
            PreoptUnionSemanticNativeBodyMaterializer._preflight_split_signed_flag_xor(
                instructions=instructions,
                predicate_indexes=predicate_indexes,
                normalization_start_indexes=normalization_start_indexes,
                tail=tail,
                operation=operation,
                normalization=normalization,
            )
        )
        normalization_plan_count = len(oriented_producers) + int(
            signed_split_plan is not None
        )
        tail_skips_semantic_true = signed_split_plan is not None
        if (
            tail is not None
            and producer is not None
            and int(tail.opcode) == int(ida_hexrays.m_jcnd)
        ):
            if (
                branch_opcode == int(ida_hexrays.m_jnz)
                and int(tail.l.t) == int(ida_hexrays.mop_d)
                and int(tail.l.d.opcode) == int(ida_hexrays.m_lnot)
                and int(tail.l.d.r.t) == int(ida_hexrays.mop_z)
                and tail.l.d.l.equal_mops(
                    producer.d,
                    int(ida_hexrays.EQ_IGNSIZE),
                )
            ):
                tail_skips_semantic_true = True
            elif branch_opcode == int(ida_hexrays.m_jz) and tail.l.equal_mops(
                producer.d,
                int(ida_hexrays.EQ_IGNSIZE),
            ):
                tail_skips_semantic_true = True
        source_successors = {int(serial) for serial in template_block.successor_serials}
        expected_source_successors = (
            None
            if join_serial is None or len(selected_serials) != 1
            else {int(selected_serials[0]), int(join_serial)}
        )
        checks = (
            (
                "normalization_start_unique",
                len(normalization_start_indexes) == 1,
            ),
            (
                "predicate_anchor_bound_or_synthetic",
                len(predicate_indexes) == 1
                or (not predicate_indexes and signed_split_plan is not None),
            ),
            ("oriented_producer_unique", normalization_plan_count == 1),
            (
                "producer_has_result",
                signed_split_plan is not None
                or (
                    producer is not None
                    and PreoptUnionSemanticNativeBodyMaterializer._has_result_operand(
                        producer
                    )
                ),
            ),
            (
                "producer_precedes_predicate",
                signed_split_plan is not None
                or (
                    producer_index is not None
                    and len(predicate_indexes) == 1
                    and len(normalization_start_indexes) == 1
                    and producer_index < int(normalization_start_indexes[0])
                ),
            ),
            (
                "source_is_two_way",
                int(template_block.block_type) == int(ida_hexrays.BLT_2WAY),
            ),
            (
                "source_tail_is_jcnd",
                tail is not None and int(tail.opcode) == int(ida_hexrays.m_jcnd),
            ),
            ("join_target_unique", join_serial is not None),
            ("selected_target_unique", len(selected_serials) == 1),
            (
                "source_successors_exact",
                expected_source_successors is not None
                and source_successors == expected_source_successors,
            ),
            (
                "selected_is_one_way",
                selected is not None
                and int(selected.block_type) == int(ida_hexrays.BLT_1WAY),
            ),
            (
                "selected_targets_join",
                selected is not None
                and join_serial is not None
                and tuple(int(serial) for serial in selected.successor_serials)
                == (int(join_serial),),
            ),
            (
                "selected_is_one_move",
                selected_instruction is not None
                and int(selected_instruction.opcode) == int(ida_hexrays.m_mov),
            ),
            (
                "selected_matches_source_tail",
                selected_instruction is not None
                and tail is not None
                and int(selected_instruction.ea) == int(tail.ea),
            ),
            ("selected_owner_exact", selected_owner_exact),
            ("join_owner_exact", join_owner_exact),
            (
                "join_transfer_topology_supported",
                direct_unresolved_transfer or artificial_tail_call_transfer,
            ),
            (
                "join_predecessors_exact",
                selected is not None
                and set(join_predecessors)
                == {
                    int(template_block.source_serial),
                    int(selected.source_serial),
                },
            ),
            (
                "join_tail_is_unresolved_transfer",
                direct_unresolved_transfer or artificial_tail_call_transfer,
            ),
            ("tail_skips_semantic_true", tail_skips_semantic_true),
        )
        failed_obligations = tuple(name for name, passed in checks if not passed)
        if failed_obligations:
            source_instruction_shapes = tuple(
                (
                    f"0x{int(instruction.ea):X}",
                    int(instruction.opcode),
                    _diagnostic_operand_shape(instruction.l),
                    _diagnostic_operand_shape(instruction.r),
                    _diagnostic_operand_shape(instruction.d),
                )
                for instruction in instructions
            )
            source_label = (
                f"blk{int(template_block.source_serial)}"
                f"@0x{int(template_block.native_entry_ea):X}"
            )
            selected_label = (
                "none"
                if selected is None
                else (
                    f"blk{int(selected.source_serial)}"
                    f"@0x{int(selected.native_entry_ea):X}"
                )
            )
            join_label = (
                "none"
                if join is None
                else (f"blk{int(join.source_serial)}@0x{int(join.native_entry_ea):X}")
            )
            raise SemanticFragmentBackendRejected(
                "PREOPT split conditional-select envelope does not match its "
                f"portable proof; {label} source_block={source_label} "
                f"selected_block={selected_label} join_block={join_label} "
                f"predicate_indexes={predicate_indexes!r} "
                f"normalization_start_indexes={normalization_start_indexes!r} "
                f"oriented_producers={len(oriented_producers)} "
                f"signed_split_normalization={signed_split_plan is not None} "
                f"source_successors={tuple(int(serial) for serial in template_block.successor_serials)!r} "
                f"join_predecessors={join_predecessors!r} "
                f"join_type={None if join is None else int(join.block_type)} "
                f"join_successors={join_successor_labels!r} "
                f"join_successor_shapes={join_successor_shapes!r} "
                f"join_flags={None if join is None else f'0x{int(join.block_flags):X}'} "
                f"join_is_tail_call={join is not None and bool(int(join.block_flags) & int(ida_hexrays.MBL_TCAL))} "
                f"join_block_is_noret={join is not None and bool(int(join.block_flags) & int(ida_hexrays.MBL_NORET))} "
                f"join_tail_operands={join_tail_operands!r} "
                f"join_is_unknown_call={join_tail is not None and int(join_tail.opcode) in {int(ida_hexrays.m_call), int(ida_hexrays.m_icall)} and int(join_tail.d.t) == int(ida_hexrays.mop_z)} "
                f"join_has_callinfo={join_callinfo is not None} "
                f"join_callinfo_flags={None if join_callinfo_flags is None else f'0x{join_callinfo_flags:X}'} "
                f"join_callinfo_callee={None if join_callinfo_callee is None else f'0x{join_callinfo_callee:X}'} "
                f"join_callinfo_args={join_callinfo_args} "
                f"join_callinfo_retregs={join_callinfo_retregs} "
                f"join_callinfo_is_noret={join_callinfo_flags is not None and bool(join_callinfo_flags & int(ida_hexrays.FCI_NORET))} "
                f"direct_unresolved_transfer={direct_unresolved_transfer} "
                f"artificial_tail_call_transfer={artificial_tail_call_transfer} "
                f"source_instruction_shapes={source_instruction_shapes!r} "
                f"join_instructions={None if join is None else tuple((f'0x{int(instruction.ea):X}', int(instruction.opcode)) for instruction in join.instructions)!r} "
                f"failed_obligations={failed_obligations!r}"
            )
        if signed_split_plan is not None:
            return signed_split_plan
        if producer_index is None or branch_opcode is None:
            raise SemanticFragmentBackendRejected(
                "PREOPT split conditional-select normalization lost its "
                f"validated condition plan; {label}"
            )
        return _ComputedBranchNormalizationPlan(
            operation=operation,
            cut_index=int(normalization_start_indexes[0]),
            result_instruction_index=int(producer_index),
            branch_opcode=int(branch_opcode),
        )

    @staticmethod
    def _preflight_storage_predicate_materialization(
        template_block: DetachedSnippetBlockTemplate,
        native_body: FragmentNativeBody,
        operation: FragmentOperation,
        predicate: FragmentStoragePredicateMaterialization,
    ) -> _StoragePredicateNormalizationPlan:
        """Prove one dispatcher suffix can be replaced while still detached."""
        label = (
            f"operation={operation.operation_id!r} "
            f"source=blk{int(template_block.source_serial)}"
            f"@0x{int(template_block.native_entry_ea):X} "
            f"predicate=0x{int(operation.predicate_anchor_ea):X} "
            f"cut_after=0x{int(predicate.cut_after_ea):X} "
            f"storage={predicate.storage_identity.key} "
            f"width={int(predicate.width)} "
            f"constant=0x{int(predicate.compare_constant):X}"
        )
        if operation.operation_id not in native_body.proof_ids:
            raise SemanticFragmentBackendRejected(
                "PREOPT storage predicate materialization lacks native-body "
                f"proof ownership; {label}"
            )
        instructions = tuple(template_block.instructions)
        cut_indexes = tuple(
            index
            for index, instruction in enumerate(instructions)
            if int(instruction.ea) == int(predicate.cut_after_ea)
        )
        if not cut_indexes:
            raise SemanticFragmentBackendRejected(
                "PREOPT storage predicate cut anchor is absent from its "
                f"physical source; {label}"
            )
        first_cut_index = int(cut_indexes[0])
        last_cut_index = int(cut_indexes[-1])
        if cut_indexes != tuple(range(first_cut_index, last_cut_index + 1)):
            raise SemanticFragmentBackendRejected(
                "PREOPT storage predicate cut anchor is not one contiguous "
                f"instruction group; {label} indexes={cut_indexes!r}"
            )
        cut_index = last_cut_index + 1
        suffix = instructions[cut_index:]
        if not suffix:
            raise SemanticFragmentBackendRejected(
                "PREOPT storage predicate has no dispatcher suffix to "
                f"supersede; {label}"
            )
        terminal = suffix[-1]
        terminal_is_transfer = bool(
            ida_hexrays.is_mcode_jcond(int(terminal.opcode))
            or int(terminal.opcode)
            in {
                int(ida_hexrays.m_goto),
                int(ida_hexrays.m_ijmp),
            }
        )
        unsafe_suffix_rows = tuple(
            (
                int(index + cut_index),
                int(instruction.ea),
                int(instruction.opcode),
                int(instruction.d.t),
            )
            for index, instruction in enumerate(suffix)
            if (
                int(instruction.opcode)
                in {
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                    int(ida_hexrays.m_ret),
                }
                or (
                    index != len(suffix) - 1
                    and (
                        ida_hexrays.is_mcode_jcond(int(instruction.opcode))
                        or int(instruction.opcode)
                        in {
                            int(ida_hexrays.m_goto),
                            int(ida_hexrays.m_ijmp),
                        }
                    )
                )
                or (
                    index != len(suffix) - 1
                    and int(instruction.d.t)
                    not in {
                        int(ida_hexrays.mop_z),
                        int(ida_hexrays.mop_r),
                    }
                )
            )
        )
        if not terminal_is_transfer or unsafe_suffix_rows:
            raise SemanticFragmentBackendRejected(
                "PREOPT storage predicate dispatcher suffix has unowned "
                f"effects; {label} terminal_transfer={terminal_is_transfer} "
                f"unsafe_rows={unsafe_suffix_rows!r}"
            )
        return _StoragePredicateNormalizationPlan(
            operation=operation,
            cut_index=cut_index,
            predicate=predicate,
        )

    @staticmethod
    def _preflight_setcc_indexed_table_normalization(
        template_block: DetachedSnippetBlockTemplate,
        native_body: FragmentNativeBody,
        operation: FragmentOperation,
        normalization: FragmentSetccIndexedTableNormalization,
    ) -> _ComputedBranchNormalizationPlan:
        """Prove one typed setcc/table suffix before replacing it with a branch."""
        evidence = normalization.table_evidence
        scaling = evidence.index_scaling
        instructions = tuple(template_block.instructions)
        indexes_by_ea = {
            ea: tuple(
                index
                for index, instruction in enumerate(instructions)
                if int(instruction.ea) == int(ea)
            )
            for ea in (
                normalization.condition_producer_ea,
                evidence.setcc_ea,
                evidence.lookup_ea,
                evidence.decode_ea,
                normalization.unresolved_transfer_ea,
            )
        }
        producer_indexes = indexes_by_ea[normalization.condition_producer_ea]
        predicate_indexes = indexes_by_ea[evidence.setcc_ea]
        lookup_indexes = indexes_by_ea[evidence.lookup_ea]
        decode_indexes = indexes_by_ea[evidence.decode_ea]
        transfer_indexes = indexes_by_ea[normalization.unresolved_transfer_ea]
        predicate_plan = (
            PreoptUnionSemanticNativeBodyMaterializer._preflight_equality_setcc(
                instructions=instructions,
                predicate_indexes=predicate_indexes,
                operation=operation,
                normalization=normalization,
            )
            or PreoptUnionSemanticNativeBodyMaterializer._preflight_signed_flag_xor(
                instructions=instructions,
                predicate_indexes=predicate_indexes,
                operation=operation,
                normalization=normalization,
                predicate_anchor_ea=int(operation.predicate_anchor_ea),
            )
        )
        explicit_scaling_indexes = (
            tuple(
                index
                for index, instruction in enumerate(instructions)
                if int(instruction.ea) == int(scaling.shift_ea)
            )
            if isinstance(scaling, FragmentSetccExplicitShiftScaling)
            else ()
        )
        load_indexes = tuple(
            index
            for index in lookup_indexes
            if int(instructions[index].opcode) == int(ida_hexrays.m_ldx)
        )
        lookup = None if len(load_indexes) != 1 else instructions[load_indexes[0]]
        nested_scaling_instructions = (
            ()
            if not isinstance(scaling, FragmentSetccScaledLookupScaling)
            or lookup is None
            else tuple(
                nested
                for operand in (lookup.l, lookup.r, lookup.d)
                for nested in _nested_mcode_instructions(operand)
                if int(nested.opcode) == int(ida_hexrays.m_mul)
            )
        )
        scaling_instruction = (
            instructions[explicit_scaling_indexes[0]]
            if len(explicit_scaling_indexes) == 1
            else (
                nested_scaling_instructions[0]
                if len(nested_scaling_instructions) == 1
                else None
            )
        )
        scaling_constants = (
            ()
            if scaling_instruction is None
            else tuple(
                int(operand.nnn.value)
                for operand in (scaling_instruction.l, scaling_instruction.r)
                if int(operand.t) == int(ida_hexrays.mop_n)
            )
        )
        transfer = (
            None
            if transfer_indexes != (len(instructions) - 1,)
            else instructions[transfer_indexes[0]]
        )
        expected_decode_opcodes = (
            int(ida_hexrays.m_cfadd),
            int(ida_hexrays.m_ofadd),
            int(ida_hexrays.m_setz),
            int(ida_hexrays.m_setp),
            int(ida_hexrays.m_sets),
            int(ida_hexrays.m_add),
        )
        predicate_true_opcode = (
            int(ida_hexrays.m_jnz)
            if normalization.predicate_kind in {PredicateKind.EQ, PredicateKind.SLT}
            else int(ida_hexrays.m_jz)
        )
        expected_branch_opcode = (
            predicate_true_opcode
            if int(evidence.true_index) == 1
            else (
                int(ida_hexrays.m_jz)
                if predicate_true_opcode == int(ida_hexrays.m_jnz)
                else int(ida_hexrays.m_jnz)
            )
        )
        predicate_end_index = (
            None if not predicate_indexes else int(predicate_indexes[-1])
        )
        exact_predicate_partition = bool(
            predicate_plan is not None
            and (
                (
                    normalization.predicate_kind in {PredicateKind.EQ, PredicateKind.NE}
                    and producer_indexes == (0,)
                    and predicate_indexes == (1,)
                    and int(predicate_plan.cut_index) == 1
                )
                or (
                    normalization.predicate_kind
                    in {PredicateKind.SLT, PredicateKind.SGE}
                    and producer_indexes == (0, 1)
                    and predicate_indexes in {(2,), (2, 3)}
                    and int(predicate_plan.cut_index) == 2
                )
            )
        )
        exact_scaling_partition = bool(
            (
                isinstance(scaling, FragmentSetccExplicitShiftScaling)
                and predicate_end_index is not None
                and explicit_scaling_indexes == (predicate_end_index + 1,)
                and lookup_indexes == (predicate_end_index + 2,)
                and load_indexes == lookup_indexes
            )
            or (
                isinstance(scaling, FragmentSetccScaledLookupScaling)
                and predicate_end_index is not None
                and lookup_indexes == (predicate_end_index + 1,)
                and load_indexes == lookup_indexes
                and len(nested_scaling_instructions) == 1
            )
        )
        lookup_index = None if len(load_indexes) != 1 else int(load_indexes[0])
        expected_decode_indexes = (
            ()
            if lookup_index is None
            else tuple(range(lookup_index + 1, lookup_index + 7))
        )
        exact_index_partition = bool(
            exact_predicate_partition
            and exact_scaling_partition
            and decode_indexes == expected_decode_indexes
            and transfer_indexes == (len(instructions) - 1,)
            and expected_decode_indexes
            and transfer_indexes == (expected_decode_indexes[-1] + 1,)
            and len(instructions) == transfer_indexes[0] + 1
        )
        checks = (
            (
                "native_body_operation_proof",
                operation.operation_id in native_body.proof_ids,
            ),
            (
                "typed_predicate_anchor",
                int(operation.predicate_anchor_ea)
                == int(evidence.setcc_ea)
                == int(normalization.normalization_start_ea),
            ),
            ("exact_typed_suffix_partition", exact_index_partition),
            ("typed_predicate_exact", predicate_plan is not None),
            (
                "predicate_orientation_exact",
                predicate_plan is not None
                and int(predicate_plan.branch_opcode) == expected_branch_opcode,
            ),
            (
                "scaling_stride_exact",
                scaling_instruction is not None
                and int(scaling_instruction.opcode) == int(ida_hexrays.m_mul)
                and scaling_constants == (int(evidence.stride_bytes),),
            ),
            (
                "lookup_opcode_exact",
                lookup is not None and int(lookup.opcode) == int(ida_hexrays.m_ldx),
            ),
            (
                "decode_opcode_sequence_exact",
                tuple(int(instructions[index].opcode) for index in decode_indexes)
                == expected_decode_opcodes,
            ),
            (
                "artificial_transfer_exact",
                transfer is not None
                and int(transfer.opcode) == int(ida_hexrays.m_icall)
                and int(transfer.l.t) == int(ida_hexrays.mop_r)
                and int(transfer.r.t) == int(ida_hexrays.mop_r)
                and int(transfer.d.t) == int(ida_hexrays.mop_z)
                and int(template_block.block_type) == int(ida_hexrays.BLT_1WAY)
                and bool(int(template_block.block_flags) & int(ida_hexrays.MBL_TCAL))
                and len(template_block.successor_serials) == 1,
            ),
        )
        failed_obligations = tuple(name for name, passed in checks if not passed)
        if failed_obligations:
            raise SemanticFragmentBackendRejected(
                "PREOPT setcc indexed-table suffix failed typed immutable "
                "preflight; "
                f"operation={operation.operation_id!r} "
                f"source=0x{int(template_block.native_entry_ea):X} "
                f"failed_obligations={failed_obligations!r} "
                f"instruction_shapes={tuple((f'0x{int(instruction.ea):X}', int(instruction.opcode), _diagnostic_operand_shape(instruction.l), _diagnostic_operand_shape(instruction.r), _diagnostic_operand_shape(instruction.d)) for instruction in instructions)!r}"
            )
        assert predicate_plan is not None
        return predicate_plan

    @staticmethod
    def _preflight_computed_branch_normalization(
        template_block: DetachedSnippetBlockTemplate,
        native_body: FragmentNativeBody,
        operation: FragmentOperation,
        normalization: FragmentComputedBranchNormalization,
    ) -> _ComputedBranchNormalizationPlan:
        """Validate one proof-owned unresolved suffix and choose its branch sense."""
        label = (
            f"operation={operation.operation_id!r} "
            f"source=0x{int(template_block.native_entry_ea):X} "
            f"producer=0x{int(normalization.condition_producer_ea):X} "
            f"predicate=0x{int(operation.predicate_anchor_ea):X} "
            f"transfer=0x{int(normalization.unresolved_transfer_ea):X} "
            f"predicate_kind={normalization.predicate_kind.value}"
        )
        if operation.operation_id not in native_body.proof_ids:
            raise SemanticFragmentBackendRejected(
                "PREOPT computed branch normalization lacks native-body proof "
                f"ownership; {label}"
            )
        instructions = tuple(template_block.instructions)
        predicate_indexes = tuple(
            index
            for index, instruction in enumerate(instructions)
            if int(instruction.ea) == int(operation.predicate_anchor_ea)
        )
        transfer_indexes = tuple(
            index
            for index, instruction in enumerate(instructions)
            if int(instruction.ea) == int(normalization.unresolved_transfer_ea)
            and int(instruction.opcode) == int(ida_hexrays.m_ijmp)
        )
        if (
            not predicate_indexes
            or transfer_indexes != (len(instructions) - 1,)
            or int(predicate_indexes[0]) > int(transfer_indexes[0])
        ):
            raise SemanticFragmentBackendRejected(
                "PREOPT computed branch suffix does not match its predicate "
                f"and unresolved-transfer anchors; {label} "
                f"instructions={tuple((f'0x{int(instruction.ea):X}', int(instruction.opcode)) for instruction in instructions)!r}"
            )
        producer_candidates = (
            PreoptUnionSemanticNativeBodyMaterializer._oriented_predicate_producers(
                instructions=instructions,
                normalization=normalization,
            )
        )
        if len(producer_candidates) == 1:
            producer_index, producer, branch_opcode = producer_candidates[0]
            if not PreoptUnionSemanticNativeBodyMaterializer._has_result_operand(
                producer
            ) or not int(producer_index) < int(predicate_indexes[0]):
                raise SemanticFragmentBackendRejected(
                    "PREOPT computed branch condition producer has no portable "
                    f"boolean result before its predicate anchor; {label} "
                    f"destination_type={int(producer.d.t)} "
                    f"destination_size={int(producer.d.size)}"
                )
            return _ComputedBranchNormalizationPlan(
                operation=operation,
                cut_index=int(predicate_indexes[0]),
                result_instruction_index=int(producer_index),
                branch_opcode=branch_opcode,
            )

        signed_plan = (
            PreoptUnionSemanticNativeBodyMaterializer._preflight_signed_flag_xor(
                instructions=instructions,
                predicate_indexes=predicate_indexes,
                operation=operation,
                normalization=normalization,
                predicate_anchor_ea=int(operation.predicate_anchor_ea),
            )
        )
        if signed_plan is not None:
            return signed_plan

        observed_producers = tuple(
            (
                f"0x{int(instruction.ea):X}",
                int(instruction.opcode),
                (
                    None
                    if value_op_from_opcode(int(instruction.opcode)) is None
                    else value_op_from_opcode(int(instruction.opcode)).value
                ),
            )
            for instruction in instructions
            if int(instruction.ea) == int(normalization.condition_producer_ea)
        )
        observed_predicates = tuple(
            (
                f"0x{int(instructions[index].ea):X}",
                int(instructions[index].opcode),
                (
                    None
                    if value_op_from_opcode(int(instructions[index].opcode)) is None
                    else value_op_from_opcode(int(instructions[index].opcode)).value
                ),
            )
            for index in predicate_indexes
        )
        observed_producer_shapes = tuple(
            (
                f"0x{int(instruction.ea):X}",
                int(instruction.opcode),
                _diagnostic_operand_shape(instruction.l),
                _diagnostic_operand_shape(instruction.r),
                _diagnostic_operand_shape(instruction.d),
            )
            for instruction in instructions
            if int(instruction.ea) == int(normalization.condition_producer_ea)
        )
        observed_predicate_shapes = tuple(
            (
                f"0x{int(instructions[index].ea):X}",
                int(instructions[index].opcode),
                _diagnostic_operand_shape(instructions[index].l),
                _diagnostic_operand_shape(instructions[index].r),
                _diagnostic_operand_shape(instructions[index].d),
            )
            for index in predicate_indexes
        )
        raise SemanticFragmentBackendRejected(
            "PREOPT computed branch condition producer does not match its "
            f"portable predicate; {label} "
            f"observed_producers={observed_producers!r} "
            f"observed_predicates={observed_predicates!r} "
            f"observed_producer_shapes={observed_producer_shapes!r} "
            f"observed_predicate_shapes={observed_predicate_shapes!r}"
        )

    @staticmethod
    def _has_result_operand(instruction: object) -> bool:
        return bool(
            int(instruction.d.t)
            not in {
                int(ida_hexrays.mop_z),
                int(ida_hexrays.mop_b),
                int(ida_hexrays.mop_l),
            }
            and int(instruction.d.size) > 0
        )

    @staticmethod
    def _preflight_split_signed_flag_xor(
        *,
        instructions: tuple[object, ...],
        predicate_indexes: tuple[int, ...],
        normalization_start_indexes: tuple[int, ...],
        tail: object | None,
        operation: FragmentOperation,
        normalization: FragmentComputedBranchNormalization,
    ) -> _ComputedBranchNormalizationPlan | None:
        """Recognize one exact split ``SLT`` select encoded as ``SF XOR OF``."""
        if (
            normalization.predicate_kind is not PredicateKind.SLT
            or len(predicate_indexes) not in {0, 1}
            or len(normalization_start_indexes) != 1
            or tail is None
            or int(tail.opcode) != int(ida_hexrays.m_jcnd)
        ):
            return None
        cut_index = int(normalization_start_indexes[0])
        if predicate_indexes and int(predicate_indexes[0]) != cut_index:
            return None
        producer_rows = tuple(
            (index, instruction)
            for index, instruction in enumerate(instructions)
            if int(instruction.ea) == int(normalization.condition_producer_ea)
        )
        expected_flag_opcodes = (
            int(ida_hexrays.m_setb),
            int(ida_hexrays.m_seto),
            int(ida_hexrays.m_setz),
            int(ida_hexrays.m_setp),
            int(ida_hexrays.m_sets),
        )
        if (
            tuple(int(instruction.opcode) for _, instruction in producer_rows)
            != expected_flag_opcodes
            or tuple(index for index, _ in producer_rows)
            != tuple(
                range(
                    cut_index - len(expected_flag_opcodes),
                    cut_index,
                )
            )
            or not all(
                PreoptUnionSemanticNativeBodyMaterializer._has_result_operand(
                    instruction
                )
                for _, instruction in producer_rows
            )
        ):
            return None
        overflow = next(
            instruction
            for _, instruction in producer_rows
            if int(instruction.opcode) == int(ida_hexrays.m_seto)
        )
        sign = next(
            instruction
            for _, instruction in producer_rows
            if int(instruction.opcode) == int(ida_hexrays.m_sets)
        )
        if (
            int(tail.l.t) != int(ida_hexrays.mop_d)
            or int(tail.l.d.opcode) != int(ida_hexrays.m_lnot)
            or int(tail.l.d.r.t) != int(ida_hexrays.mop_z)
            or int(tail.l.d.l.t) != int(ida_hexrays.mop_d)
            or int(tail.l.d.l.d.opcode) != int(ida_hexrays.m_xor)
            or int(tail.l.d.l.d.d.t) != int(ida_hexrays.mop_z)
            or int(tail.l.d.l.size) <= 0
        ):
            return None
        xor = tail.l.d.l.d
        compare_flags = int(ida_hexrays.EQ_IGNSIZE)
        if not (
            (
                xor.l.equal_mops(sign.d, compare_flags)
                and xor.r.equal_mops(overflow.d, compare_flags)
            )
            or (
                xor.l.equal_mops(overflow.d, compare_flags)
                and xor.r.equal_mops(sign.d, compare_flags)
            )
        ):
            return None
        return _ComputedBranchNormalizationPlan(
            operation=operation,
            cut_index=cut_index,
            result_instruction_index=None,
            branch_opcode=int(ida_hexrays.m_jnz),
            branch_condition_template=tail.l.d.l,
        )

    @staticmethod
    def _preflight_equality_setcc(
        *,
        instructions: tuple[object, ...],
        predicate_indexes: tuple[int, ...],
        operation: FragmentOperation,
        normalization: FragmentComputedBranchNormalization,
    ) -> _ComputedBranchNormalizationPlan | None:
        """Recognize exact equality materialization and its typed complement."""
        if normalization.predicate_kind not in {
            PredicateKind.EQ,
            PredicateKind.NE,
        } or predicate_indexes != (1,):
            return None
        producers = (
            PreoptUnionSemanticNativeBodyMaterializer._oriented_predicate_producers(
                instructions=instructions,
                normalization=normalization,
            )
        )
        if len(producers) != 1:
            return None
        producer_index, producer, branch_opcode = producers[0]
        predicate = instructions[predicate_indexes[0]]
        compare_flags = int(ida_hexrays.EQ_IGNSIZE)
        direct_equality = bool(
            normalization.predicate_kind is PredicateKind.EQ
            and predicate.l.equal_mops(producer.d, compare_flags)
        )
        complemented_equality = bool(
            normalization.predicate_kind is PredicateKind.NE
            and int(predicate.l.t) == int(ida_hexrays.mop_d)
            and value_op_from_opcode(int(predicate.l.d.opcode)) is ValueOpKind.LNOT
            and int(predicate.l.d.r.t) == int(ida_hexrays.mop_z)
            and int(predicate.l.d.d.t) == int(ida_hexrays.mop_z)
            and int(predicate.l.d.l.size) == int(producer.d.size)
            and int(predicate.l.d.d.size) == int(producer.d.size)
            and predicate.l.d.l.equal_mops(producer.d, compare_flags)
        )
        expected_branch_opcode = (
            int(ida_hexrays.m_jnz)
            if normalization.predicate_kind is PredicateKind.EQ
            else int(ida_hexrays.m_jz)
        )
        if (
            int(producer_index) != 0
            or int(branch_opcode) != expected_branch_opcode
            or value_op_from_opcode(int(predicate.opcode)) is not ValueOpKind.ZEXT
            or int(predicate.r.t) != int(ida_hexrays.mop_z)
            or not PreoptUnionSemanticNativeBodyMaterializer._has_result_operand(
                producer
            )
            or not PreoptUnionSemanticNativeBodyMaterializer._has_result_operand(
                predicate
            )
            or not (direct_equality or complemented_equality)
            or int(predicate.d.size) <= int(predicate.l.size)
        ):
            return None
        return _ComputedBranchNormalizationPlan(
            operation=operation,
            cut_index=1,
            result_instruction_index=0,
            branch_opcode=int(branch_opcode),
        )

    @staticmethod
    def _preflight_signed_flag_xor(
        *,
        instructions: tuple[object, ...],
        predicate_indexes: tuple[int, ...],
        operation: FragmentOperation,
        normalization: FragmentComputedBranchNormalization,
        predicate_anchor_ea: int,
    ) -> _ComputedBranchNormalizationPlan | None:
        """Recognize one exact ``SF XOR OF`` signed predicate materialization."""
        if normalization.predicate_kind not in {
            PredicateKind.SLT,
            PredicateKind.SGE,
        } or len(predicate_indexes) not in {1, 2}:
            return None
        cut_index: int
        branch_condition_template: object
        if len(predicate_indexes) == 1:
            predicate_index = int(predicate_indexes[0])
            predicate = instructions[predicate_index]
            if (
                value_op_from_opcode(int(predicate.opcode)) is not ValueOpKind.ZEXT
                or int(predicate.l.t) != int(ida_hexrays.mop_d)
                or value_op_from_opcode(int(predicate.l.d.opcode))
                is not ValueOpKind.XOR
                or not PreoptUnionSemanticNativeBodyMaterializer._has_result_operand(
                    predicate
                )
            ):
                return None
            xor = predicate.l.d
            cut_index = predicate_index
            branch_condition_template = predicate.l
        else:
            xor_index, predicate_index = (int(index) for index in predicate_indexes)
            xor = instructions[xor_index]
            predicate = instructions[predicate_index]
            compare_flags = int(ida_hexrays.EQ_IGNSIZE)
            if (
                predicate_index != xor_index + 1
                or value_op_from_opcode(int(xor.opcode)) is not ValueOpKind.XOR
                or value_op_from_opcode(int(predicate.opcode)) is not ValueOpKind.ZEXT
                or not PreoptUnionSemanticNativeBodyMaterializer._has_result_operand(
                    xor
                )
                or not PreoptUnionSemanticNativeBodyMaterializer._has_result_operand(
                    predicate
                )
                or int(xor.d.size) <= 0
                or int(predicate.l.size) != int(xor.d.size)
            ):
                return None
            if normalization.predicate_kind is PredicateKind.SLT:
                predicate_consumes_xor = int(predicate.l.t) != int(
                    ida_hexrays.mop_d
                ) and predicate.l.equal_mops(xor.d, compare_flags)
            else:
                predicate_consumes_xor = (
                    int(predicate.l.t) == int(ida_hexrays.mop_d)
                    and int(predicate.l.d.ea) == int(predicate_anchor_ea)
                    and value_op_from_opcode(int(predicate.l.d.opcode))
                    is ValueOpKind.LNOT
                    and int(predicate.l.d.r.t) == int(ida_hexrays.mop_z)
                    and int(predicate.l.d.d.t) == int(ida_hexrays.mop_z)
                    and int(predicate.l.d.l.size) == int(xor.d.size)
                    and int(predicate.l.d.d.size) == int(xor.d.size)
                    and predicate.l.d.l.equal_mops(xor.d, compare_flags)
                )
            if not predicate_consumes_xor:
                return None
            branch_condition_template = ida_hexrays.mop_t()
            branch_condition_template.create_from_insn(xor)
            branch_condition_template.size = int(xor.d.size)
            cut_index = xor_index
        producer_rows = tuple(
            (index, instruction, value_op_from_opcode(int(instruction.opcode)))
            for index, instruction in enumerate(instructions)
            if int(instruction.ea) == int(normalization.condition_producer_ea)
        )
        producer_kinds = {row[2] for row in producer_rows}
        if (
            len(producer_rows) != 2
            or producer_kinds != {ValueOpKind.OVERFLOW_FLAG, ValueOpKind.SIGN_BIT}
            or tuple(row[0] for row in producer_rows) != (cut_index - 2, cut_index - 1)
            or not all(
                PreoptUnionSemanticNativeBodyMaterializer._has_result_operand(row[1])
                for row in producer_rows
            )
        ):
            return None
        overflow = next(
            row[1] for row in producer_rows if row[2] is ValueOpKind.OVERFLOW_FLAG
        )
        sign = next(row[1] for row in producer_rows if row[2] is ValueOpKind.SIGN_BIT)
        compare_flags = int(ida_hexrays.EQ_IGNSIZE)
        if not (
            (
                xor.l.equal_mops(sign.d, compare_flags)
                and xor.r.equal_mops(overflow.d, compare_flags)
            )
            or (
                xor.l.equal_mops(overflow.d, compare_flags)
                and xor.r.equal_mops(sign.d, compare_flags)
            )
        ):
            return None
        branch_opcode = (
            int(ida_hexrays.m_jnz)
            if normalization.predicate_kind is PredicateKind.SLT
            else int(ida_hexrays.m_jz)
        )
        return _ComputedBranchNormalizationPlan(
            operation=operation,
            cut_index=cut_index,
            result_instruction_index=None,
            branch_opcode=branch_opcode,
            branch_condition_template=branch_condition_template,
        )

    def _prepare_native_body_instructions(
        self,
        *,
        template: DetachedSnippetTemplate,
        matched: Mapping[str, DetachedSnippetBlockTemplate],
        stack_map: Mapping[int, int],
        computed_normalizations: Mapping[
            str,
            _ComputedBranchNormalizationPlan | _StoragePredicateNormalizationPlan,
        ],
        direct_transfer_rewrites: Mapping[
            str,
            _DirectTransferRewritePlan,
        ],
    ) -> dict[str, tuple[tuple[int, object], ...]]:
        """Clone, rebase, and normalize every body before staging any block."""
        prepared: dict[str, tuple[tuple[int, object], ...]] = {}
        for block_id, template_block in matched.items():
            normalization_entry = computed_normalizations.get(str(block_id))
            direct_rewrite_entry = direct_transfer_rewrites.get(str(block_id))
            captured_instructions = (
                (
                    *template_block.instructions[: direct_rewrite_entry.cut_index],
                    *direct_rewrite_entry.relocated_instructions,
                )
                if direct_rewrite_entry is not None
                else (
                    template_block.instructions
                    if normalization_entry is None
                    else template_block.instructions[: normalization_entry.cut_index]
                )
            )
            instructions: list[tuple[int, object]] = []
            for captured in captured_instructions:
                instruction = ida_hexrays.minsn_t(captured)
                instruction_stack_map = _stack_map_with_positive_identity_overrides(
                    dict(stack_map),
                    _instruction_destination_stack_map(
                        self.mba,
                        template,
                        int(captured.ea),
                    ),
                )
                if not all(
                    _rebase_template_operand(
                        self.mba,
                        root,
                        instruction_stack_map,
                    )
                    for root in (instruction.l, instruction.r, instruction.d)
                ):
                    raise SemanticFragmentBackendRejected(
                        "PREOPT native body stack rebase failed after preflight"
                    )
                instructions.append((int(captured.ea), instruction))
            if normalization_entry is not None:
                operation = normalization_entry.operation
                predicate_ea = int(operation.predicate_anchor_ea)
                branch = ida_hexrays.minsn_t(predicate_ea)
                branch.l = ida_hexrays.mop_t()
                if isinstance(
                    normalization_entry,
                    _StoragePredicateNormalizationPlan,
                ):
                    predicate = normalization_entry.predicate
                    if operation.storage_predicate_materialization != predicate:
                        raise SemanticFragmentBackendRejected(
                            "PREOPT storage predicate materialization changed "
                            "during preparation"
                        )
                    predicate_vd = int(
                        self.mba.stkoff_ida2vd(int(predicate.storage_identity.offset))
                    )
                    if predicate_vd < 0:
                        raise SemanticFragmentBackendRejected(
                            "PREOPT storage predicate cannot bind its live "
                            "stack coordinate"
                        )
                    branch.opcode = int(ida_hexrays.m_jz)
                    branch.l.make_stkvar(self.mba, predicate_vd)
                    branch.l.size = int(predicate.width)
                    compare_constant = int(predicate.compare_constant)
                else:
                    normalization = operation.computed_branch_normalization
                    if normalization is None:
                        raise SemanticFragmentBackendRejected(
                            "PREOPT computed branch normalization disappeared "
                            "during preparation"
                        )
                    branch.opcode = normalization_entry.branch_opcode
                    branch_condition_template = (
                        normalization_entry.branch_condition_template
                    )
                    if branch_condition_template is None:
                        result_index = normalization_entry.result_instruction_index
                        if (
                            result_index is None
                            or not 0 <= int(result_index) < len(instructions)
                            or not self._has_result_operand(
                                instructions[int(result_index)][1]
                            )
                        ):
                            raise SemanticFragmentBackendRejected(
                                "PREOPT computed branch result changed during rebase"
                            )
                        result = instructions[int(result_index)][1]
                        branch.l.assign(result.d)
                    else:
                        branch.l.assign(branch_condition_template)
                        predicate_stack_map = (
                            _stack_map_with_positive_identity_overrides(
                                dict(stack_map),
                                _instruction_destination_stack_map(
                                    self.mba,
                                    template,
                                    predicate_ea,
                                ),
                            )
                        )
                        if not _rebase_template_operand(
                            self.mba,
                            branch.l,
                            predicate_stack_map,
                        ):
                            raise SemanticFragmentBackendRejected(
                                "PREOPT computed branch template changed during rebase"
                            )
                    compare_constant = 0
                if int(branch.l.size) <= 0:
                    raise SemanticFragmentBackendRejected(
                        "PREOPT branch condition has no portable width"
                    )
                branch.r = ida_hexrays.mop_t()
                branch.r.make_number(
                    compare_constant,
                    int(branch.l.size),
                    predicate_ea,
                )
                branch.d = ida_hexrays.mop_t()
                instructions.append((predicate_ea, branch))
            if direct_rewrite_entry is not None:
                rewrite_anchor_ea = int(direct_rewrite_entry.rewrite.rewrite_anchor_ea)
                direct = ida_hexrays.minsn_t(rewrite_anchor_ea)
                direct.opcode = int(ida_hexrays.m_goto)
                direct.l = ida_hexrays.mop_t()
                direct.r = ida_hexrays.mop_t()
                direct.d = ida_hexrays.mop_t()
                instructions.append((rewrite_anchor_ea, direct))
            prepared[str(block_id)] = tuple(instructions)
        return prepared

    def _prepare_native_body(
        self,
        *,
        plan: FragmentPlan,
        native_body: FragmentNativeBody,
        allow_unplanned_transfers: bool = False,
    ) -> tuple[
        DetachedSnippetTemplate,
        dict[str, DetachedSnippetBlockTemplate],
        dict[str, tuple[tuple[int, object], ...]],
        tuple[str, ...],
    ]:
        template, matched = self._select_template_blocks(plan, native_body)
        (
            stack_map,
            computed_normalizations,
            direct_transfer_rewrites,
        ) = self._preflight_stack_rebase(
            template,
            matched,
            native_body,
            plan,
            allow_unplanned_transfers=allow_unplanned_transfers,
        )
        prepared = self._prepare_native_body_instructions(
            template=template,
            matched=matched,
            stack_map=stack_map,
            computed_normalizations=computed_normalizations,
            direct_transfer_rewrites=direct_transfer_rewrites,
        )
        return (
            template,
            matched,
            prepared,
            tuple(
                entry.operation.operation_id
                for entry in direct_transfer_rewrites.values()
            ),
        )

    @staticmethod
    def _prepared_native_body(
        *,
        plan: FragmentPlan,
        native_body: FragmentNativeBody,
        matched: Mapping[str, DetachedSnippetBlockTemplate],
        prepared: Mapping[str, tuple[tuple[int, object], ...]],
        direct_transfer_operation_ids: tuple[str, ...],
        preserved_boundary_exits_by_block_id: Mapping[str, tuple[int, ...]],
        preserved_successors_by_block_id: (
            Mapping[str, tuple[PreparedNativeEdgeFact, ...]] | None
        ) = None,
        preserved_terminators_by_block_id: (
            Mapping[str, tuple[int, InsnKind]] | None
        ) = None,
    ) -> PreparedNativeBodyPreparation:
        return build_prepared_native_body(
            plan=plan,
            native_body=native_body,
            rows=tuple(
                (
                    block_id,
                    int(matched[block_id].block_flags),
                    tuple(prepared[block_id]),
                )
                for block_id in native_body.block_ids
            ),
            preserved_boundary_exits_by_block_id=(
                preserved_boundary_exits_by_block_id
            ),
            direct_transfer_operation_ids=direct_transfer_operation_ids,
            preserved_successors_by_block_id=(preserved_successors_by_block_id),
            preserved_terminators_by_block_id=(preserved_terminators_by_block_id),
        )

    def _prepare_current_materialized_direct_body(
        self,
        *,
        plan: FragmentPlan,
        native_body: FragmentNativeBody,
    ) -> PreparedNativeBodyPreparation | None:
        """Reuse an optimized, provenance-mapped normalization body at GLBOPT1.

        Frontend normalization may already have published a simple handler
        chain from the same PREOPT union.  Re-importing the raw template after
        GLBOPT1 would reintroduce flag plumbing after Hex-Rays' normal local
        simplification window.  For a closed direct chain only, clone the
        current materialized instructions before any live mutation.  Every
        retained instruction must still carry its exact native origin; all
        conditional, call, rewrite, and unowned shapes fall back to the
        immutable PREOPT preparation path.
        """
        if (
            int(self.mba.maturity) != int(ida_hexrays.MMAT_GLBOPT1)
            or getattr(plan, "normalization_authority", None) is None
        ):
            return None
        terminal_block_ids = set(native_body.terminal_block_ids)
        operations_by_source = {
            block_id: tuple(
                operation
                for operation in plan.operations
                if operation.source_block_id == block_id
            )
            for block_id in native_body.block_ids
        }
        for block_id, operations in operations_by_source.items():
            if block_id in terminal_block_ids:
                if operations:
                    return None
                continue
            if (
                len(operations) != 1
                or len(operations[0].edges) != 1
                or operations[0].edges[0].role is not SemanticEdgeRole.DIRECT
                or operations[0].direct_transfer_rewrite is not None
                or operations[0].computed_branch_normalization is not None
                or operations[0].storage_predicate_materialization is not None
            ):
                return None

        (
            _template,
            _immutable_matched,
            immutable_prepared,
            direct_transfer_operation_ids,
        ) = self._prepare_native_body(plan=plan, native_body=native_body)
        mba_identity = stable_mba_identity(self.mba)
        receipt_origins = (
            {}
            if self.current_mba_identity_binding is None
            else dict(self.current_mba_identity_binding.instruction_origins)
        )
        prepared_rows: list[tuple[str, int, tuple[tuple[int, object], ...]]] = []
        for block_id in native_body.block_ids:
            plan_block = plan.block(block_id)
            identity = plan_block.stable_identity
            if identity is None:
                return None
            source = None
            if (
                self.current_identity_index is not None
                and self.current_mba_identity_binding is not None
                and getattr(self.current_identity_index, "native_key", None)
                == identity.native_key
            ):
                rebound = self.current_identity_index.rebind_region_entry(identity)
                if rebound.block is not None:
                    source = self.mba.get_mblock(int(rebound.block.serial))
            if source is None:
                source = find_materialized_handler_block_by_native_ea(
                    self.mba,
                    int(plan_block.semantic_anchor_ea),
                )
            if source is None:
                return None
            source_instructions = tuple(_instructions(source))
            operations = operations_by_source[block_id]
            if (
                operations
                and source_instructions
                and int(source_instructions[-1].opcode) == int(ida_hexrays.m_goto)
            ):
                source_instructions = source_instructions[:-1]
            if not source_instructions:
                return None
            block_rows: list[tuple[int, object]] = []
            for source_instruction in source_instructions:
                live_ea = int(source_instruction.ea)
                native_ea = receipt_origins.get(
                    live_ea,
                    _IMPORTED_INSTRUCTION_ORIGINS.get((mba_identity, live_ea)),
                )
                if (
                    native_ea is None
                    or not identity.native_ranges.contains(int(native_ea))
                ):
                    return None
                block_rows.append(
                    (int(native_ea), ida_hexrays.minsn_t(source_instruction))
                )
            if (
                block_id in terminal_block_ids
                and len(block_rows) == 1
                and int(block_rows[0][1].opcode) == int(ida_hexrays.m_ret)
            ):
                immutable_value_rows = tuple(
                    (int(native_ea), ida_hexrays.minsn_t(instruction))
                    for native_ea, instruction in immutable_prepared[block_id]
                    if int(instruction.opcode)
                    not in {int(ida_hexrays.m_pop), int(ida_hexrays.m_ret)}
                )
                if not immutable_value_rows:
                    return None
                block_rows = [*immutable_value_rows, *block_rows]
            prepared_rows.append(
                (block_id, int(source.flags), tuple(block_rows))
            )
        preparation = build_prepared_native_body(
            plan=plan,
            native_body=native_body,
            rows=tuple(prepared_rows),
            preserved_boundary_exits_by_block_id={},
            direct_transfer_operation_ids=direct_transfer_operation_ids,
        )
        logger.info(
            "GLBOPT1 native body uses receipt-bound materialized instructions: "
            "body=%s blocks=%d rows=%d",
            native_body.body_id,
            len(prepared_rows),
            sum(len(rows) for _block_id, _flags, rows in prepared_rows),
        )
        return preparation

    @staticmethod
    def _generated_preserved_transfer_authority(
        *,
        matched: Mapping[str, DetachedSnippetBlockTemplate],
        native_body: FragmentNativeBody,
        superseded_transfer_carrier_block_ids: Collection[str],
    ) -> tuple[
        dict[str, tuple[PreparedNativeEdgeFact, ...]],
        dict[str, tuple[int, InsnKind]],
        dict[str, tuple[int, ...]],
    ]:
        """Project cached native transfers into serial-free immutable facts."""
        block_id_by_serial = {
            int(template_block.source_serial): str(block_id)
            for block_id, template_block in matched.items()
        }
        if len(block_id_by_serial) != len(matched):
            raise SemanticFragmentBackendRejected(
                "GENERATED preserved transfers contain duplicate template serials"
            )
        successors_by_id: dict[str, tuple[PreparedNativeEdgeFact, ...]] = {}
        terminators_by_id: dict[str, tuple[int, InsnKind]] = {}
        boundary_exits_by_id: dict[str, tuple[int, ...]] = {}
        superseded_carriers = {
            str(block_id) for block_id in superseded_transfer_carrier_block_ids
        }
        for block_id in native_body.preserved_native_transfer_block_ids:
            if block_id in superseded_carriers:
                successors_by_id[str(block_id)] = ()
                boundary_exits_by_id[str(block_id)] = ()
                continue
            template_block = matched[block_id]
            internal_targets = tuple(
                dict.fromkeys(
                    block_id_by_serial[int(serial)]
                    for serial in template_block.successor_serials
                    if int(serial) in block_id_by_serial
                )
            )
            tail = (
                None
                if not template_block.instructions
                else template_block.instructions[-1]
            )
            unresolved_transfer_carrier = bool(
                tail is not None
                and int(tail.opcode) == int(ida_hexrays.m_ret)
                and int(tail.ea) == int(template_block.native_entry_ea)
                and int(template_block.block_type) == int(ida_hexrays.BLT_STOP)
                and bool(int(template_block.block_flags) & int(ida_hexrays.MBL_FAKE))
            )
            if unresolved_transfer_carrier and len(internal_targets) <= 1:
                successors = tuple(
                    PreparedNativeEdgeFact(SemanticEdgeRole.DIRECT, target_id)
                    for target_id in internal_targets
                )
            elif (
                tail is not None
                and ida_hexrays.is_mcode_jcond(int(tail.opcode))
                and len(internal_targets) == 2
                and int(tail.d.t) == int(ida_hexrays.mop_b)
            ):
                taken_id = block_id_by_serial.get(int(tail.d.b))
                fallthrough_ids = tuple(
                    target_id for target_id in internal_targets if target_id != taken_id
                )
                if taken_id is None or len(fallthrough_ids) != 1:
                    raise SemanticFragmentBackendRejected(
                        "GENERATED preserved conditional lacks exact arm authority; "
                        f"block={block_id!r}"
                    )
                successors = (
                    PreparedNativeEdgeFact(
                        SemanticEdgeRole.CONDITIONAL_FALLTHROUGH,
                        fallthrough_ids[0],
                    ),
                    PreparedNativeEdgeFact(
                        SemanticEdgeRole.CONDITIONAL_TAKEN,
                        taken_id,
                    ),
                )
            elif len(internal_targets) <= 1:
                successors = tuple(
                    PreparedNativeEdgeFact(SemanticEdgeRole.DIRECT, target_id)
                    for target_id in internal_targets
                )
            else:
                raise SemanticFragmentBackendRejected(
                    "GENERATED preserved transfer has ambiguous native topology; "
                    f"block={block_id!r} targets={internal_targets!r}"
                )
            successors_by_id[str(block_id)] = successors
            external_targets = tuple(
                int(ea) for ea in template_block.external_successor_eas if int(ea) > 0
            )
            boundary_exits_by_id[str(block_id)] = external_targets
            if unresolved_transfer_carrier:
                terminators_by_id[str(block_id)] = (
                    int(tail.ea),
                    InsnKind.INDIRECT_JUMP,
                )
            elif external_targets:
                if len(external_targets) != 1 or tail is None:
                    raise SemanticFragmentBackendRejected(
                        "GENERATED preserved boundary transfer is ambiguous; "
                        f"block={block_id!r}"
                    )
                else:
                    terminators_by_id[str(block_id)] = (
                        int(tail.ea),
                        InsnKind.GOTO,
                    )
        return successors_by_id, terminators_by_id, boundary_exits_by_id

    def prepare_native_body(
        self,
        *,
        plan: FragmentPlan,
        native_body: FragmentNativeBody,
    ) -> PreparedNativeBodyPreparation:
        """Prepare one PREOPT body without changing the destination MBA."""
        # Hex-Rays invokes hxe_preoptimized after PREOPT has completed but
        # before advancing mba.maturity from GENERATED to PREOPTIMIZED.  The
        # canonical semantic pass may later consume the same captured PREOPT
        # authority at GLBOPT1.
        if int(self.mba.maturity) not in {
            int(ida_hexrays.MMAT_GENERATED),
            int(ida_hexrays.MMAT_PREOPTIMIZED),
            int(ida_hexrays.MMAT_GLBOPT1),
        }:
            raise SemanticFragmentBackendRejected(
                "PREOPT native body requires a PREOPT or GLBOPT1 destination MBA"
            )
        current_materialized = self._prepare_current_materialized_direct_body(
            plan=plan,
            native_body=native_body,
        )
        if current_materialized is not None:
            observer = self.prepared_fact_observer
            if observer is not None:
                observer(plan, native_body, current_materialized.fact)
            return current_materialized
        (
            _template,
            matched,
            prepared,
            direct_transfer_operation_ids,
        ) = self._prepare_native_body(
            plan=plan,
            native_body=native_body,
        )
        preparation = self._prepared_native_body(
            plan=plan,
            native_body=native_body,
            matched=matched,
            prepared=prepared,
            preserved_boundary_exits_by_block_id={},
            direct_transfer_operation_ids=direct_transfer_operation_ids,
        )
        observer = self.prepared_fact_observer
        if observer is not None:
            observer(plan, native_body, preparation.fact)
        return preparation

    def prepare_generated_native_body(
        self,
        *,
        plan: FragmentPlan,
        native_body: FragmentNativeBody,
    ) -> PreparedNativeBodyPreparation:
        """Prepare target-rooted native transfers for graph-free publication."""
        if int(self.mba.maturity) != int(ida_hexrays.MMAT_GENERATED):
            raise SemanticFragmentBackendRejected(
                "GENERATED native body requires the actual MMAT_GENERATED boundary"
            )
        (
            _template,
            matched,
            prepared,
            direct_transfer_operation_ids,
        ) = self._prepare_native_body(
            plan=plan,
            native_body=native_body,
            allow_unplanned_transfers=True,
        )
        (
            preserved_successors,
            preserved_terminators,
            preserved_boundary_exits,
        ) = self._generated_preserved_transfer_authority(
            matched=matched,
            native_body=native_body,
            superseded_transfer_carrier_block_ids=(
                _generated_superseded_transfer_carrier_block_ids(
                    plan=plan,
                    native_body=native_body,
                )
            ),
        )
        preparation = self._prepared_native_body(
            plan=plan,
            native_body=native_body,
            matched=matched,
            prepared=prepared,
            preserved_boundary_exits_by_block_id=preserved_boundary_exits,
            direct_transfer_operation_ids=direct_transfer_operation_ids,
            preserved_successors_by_block_id=preserved_successors,
            preserved_terminators_by_block_id=preserved_terminators,
        )
        observer = self.prepared_fact_observer
        if observer is not None:
            observer(plan, native_body, preparation.fact)
        return preparation

    def stage_native_body(
        self,
        *,
        context: object,
        native_body: FragmentNativeBody,
        preparation: PreparedNativeBodyPreparation,
    ) -> None:
        """Populate one body from an already complete preparation."""
        if not isinstance(preparation, PreparedNativeBodyPreparation):
            raise SemanticFragmentBackendRejected(
                "prepared native body does not match the staging context"
            )
        try:
            preparation.assert_authority(
                plan=context.plan,
                native_body=native_body,
            )
        except (TypeError, ValueError) as exc:
            raise SemanticFragmentBackendRejected(
                "prepared native body does not match the staging context"
            ) from exc
        for block_id in native_body.block_ids:
            context.stage_block(block_id)
        for block_id, block_flags, instructions in preparation.payload.rows:
            context.populate_block(
                block_id=block_id,
                instructions=instructions,
                block_flags=block_flags,
            )
        for operation_id in preparation.fact.direct_transfer_operation_ids:
            context.materialize_direct_transfer(operation_id=operation_id)
        for operation in context.plan.operations:
            if (
                operation.source_block_id in native_body.block_ids
                and operation.storage_predicate_materialization is not None
            ):
                context.bind_operation_predicate(
                    operation_id=operation.operation_id,
                )

    @classmethod
    def _bind_generated_template_operand(
        cls,
        operand: object,
        *,
        live_serial_by_template_serial: Mapping[int, int],
        native_ea_by_template_serial: Mapping[int, int],
    ) -> None:
        """Bind one cached-template operand without constructing a live graph."""
        if int(operand.t) == int(ida_hexrays.mop_b):
            template_serial = int(operand.b)
            live_serial = live_serial_by_template_serial.get(template_serial)
            if live_serial is not None:
                operand.make_blkref(int(live_serial))
                return
            native_ea = native_ea_by_template_serial.get(template_serial)
            if native_ea is None:
                raise SemanticFragmentBackendRejected(
                    f"GENERATED template block reference {template_serial} "
                    "has no closed or boundary binding"
                )
            operand.make_gvar(int(native_ea))
            return
        if int(operand.t) == int(ida_hexrays.mop_d):
            instruction = operand.d
            for nested in (instruction.l, instruction.r, instruction.d):
                cls._bind_generated_template_operand(
                    nested,
                    live_serial_by_template_serial=(live_serial_by_template_serial),
                    native_ea_by_template_serial=native_ea_by_template_serial,
                )

    def stage_generated_native_body(
        self,
        *,
        context: object,
        native_body: FragmentNativeBody,
        preparation: PreparedNativeBodyPreparation,
    ) -> None:
        """Populate GENERATED blocks with serial-free cached-template bindings."""
        try:
            preparation.assert_authority(
                plan=context.plan,
                native_body=native_body,
            )
        except (TypeError, ValueError) as exc:
            raise SemanticFragmentBackendRejected(
                "prepared GENERATED native body changed before staging"
            ) from exc
        template, matched = self._select_template_blocks(
            context.plan,
            native_body,
        )
        for block_id in native_body.block_ids:
            context.stage_block(block_id)
        live_serial_by_template_serial: dict[int, int] = {}
        for block_id in native_body.block_ids:
            template_serial = int(matched[block_id].source_serial)
            if template_serial in live_serial_by_template_serial:
                raise SemanticFragmentBackendRejected(
                    "GENERATED native body matched one template block more than once"
                )
            live_serial_by_template_serial[template_serial] = (
                context.generated_live_serial(block_id)
            )
        native_ea_by_template_serial = {
            int(block.source_serial): int(block.native_entry_ea)
            for block in template.blocks
        }
        row_by_id = {row[0]: row for row in preparation.payload.rows}
        fact_by_id = {block.block_id: block for block in preparation.fact.blocks}
        superseded_transfer_carrier_block_ids = (
            _generated_superseded_transfer_carrier_block_ids(
                plan=context.plan,
                native_body=native_body,
            )
        )
        for block_id in native_body.block_ids:
            _row_id, block_flags, instruction_rows = row_by_id[block_id]
            clones: list[tuple[int, object]] = []
            for native_ea, instruction in instruction_rows:
                clone = ida_hexrays.minsn_t(instruction)
                for operand in (clone.l, clone.r, clone.d):
                    self._bind_generated_template_operand(
                        operand,
                        live_serial_by_template_serial=(live_serial_by_template_serial),
                        native_ea_by_template_serial=(native_ea_by_template_serial),
                    )
                clones.append((int(native_ea), clone))
            template_block = matched[block_id]
            external_targets = tuple(
                int(ea) for ea in template_block.external_successor_eas if int(ea) > 0
            )
            if (
                external_targets
                and block_id not in superseded_transfer_carrier_block_ids
            ):
                prepared_block = fact_by_id[block_id]
                if prepared_block.terminator_kind is InsnKind.INDIRECT_JUMP:
                    if not clones:
                        raise SemanticFragmentBackendRejected(
                            f"GENERATED unresolved boundary block {block_id!r} "
                            "has no preserved carrier"
                        )
                elif len(external_targets) != 1 or not clones:
                    raise SemanticFragmentBackendRejected(
                        f"GENERATED boundary block {block_id!r} is ambiguous"
                    )
                else:
                    native_ea, _old_tail = clones[-1]
                    boundary = ida_hexrays.minsn_t(int(native_ea))
                    boundary.opcode = int(ida_hexrays.m_goto)
                    boundary.l.make_gvar(external_targets[0])
                    clones[-1] = (native_ea, boundary)
            context.populate_block(
                block_id=block_id,
                instructions=tuple(clones),
                block_flags=int(block_flags),
            )
        for operation_id in preparation.fact.direct_transfer_operation_ids:
            context.materialize_direct_transfer(operation_id=operation_id)


@dataclass(slots=True)
class CallsSemanticNativeBodyMaterializer(PreoptUnionSemanticNativeBodyMaterializer):
    """Populate one canonical CALLS body from PREOPT plus analyzed companions."""

    request_call_companions: Callable[[tuple[tuple[int, int], ...]], bool] | None = None

    @staticmethod
    def _instruction_tree(instruction: object) -> tuple[object, ...]:
        pending = [instruction]
        result: list[object] = []
        while pending:
            current = pending.pop()
            result.append(current)
            pending.extend(
                reversed(
                    tuple(
                        operand.d
                        for operand in _instruction_operands(current)
                        if int(operand.t) == int(ida_hexrays.mop_d)
                    )
                )
            )
        return tuple(result)

    @classmethod
    def _require_analyzed_calls_without_returns(
        cls,
        *,
        rows: Mapping[str, tuple[tuple[int, object], ...]],
        expected_call_eas: Collection[int],
    ) -> None:
        observed_call_eas: list[int] = []
        for block_id, instructions in rows.items():
            for native_ea, instruction in instructions:
                for nested in cls._instruction_tree(instruction):
                    opcode = int(nested.opcode)
                    if opcode == int(ida_hexrays.m_ret):
                        raise SemanticFragmentBackendRejected(
                            "CALLS native body cannot contain a return; "
                            f"block={block_id!r}@0x{int(native_ea):X}"
                        )
                    if opcode not in {
                        int(ida_hexrays.m_call),
                        int(ida_hexrays.m_icall),
                    }:
                        continue
                    if int(nested.d.t) != int(ida_hexrays.mop_f):
                        raise SemanticFragmentBackendRejected(
                            "CALLS native body contains a call without analyzed "
                            f"authority; block={block_id!r}@0x{int(native_ea):X} "
                            f"call=0x{int(nested.ea):X}"
                        )
                    observed_call_eas.append(int(nested.ea))
        if len(observed_call_eas) != len(set(observed_call_eas)) or frozenset(
            observed_call_eas
        ) != frozenset(int(ea) for ea in expected_call_eas):
            raise SemanticFragmentBackendRejected(
                "CALLS native body analyzed call inventory changed; "
                f"expected={tuple(hex(int(ea)) for ea in sorted(expected_call_eas))!r} "
                f"observed={tuple(hex(int(ea)) for ea in sorted(observed_call_eas))!r}"
            )

    @classmethod
    def _without_planned_terminal_returns(
        cls,
        *,
        plan: FragmentPlan,
        native_body: FragmentNativeBody,
        rows: Mapping[str, tuple[tuple[int, object], ...]],
    ) -> dict[str, tuple[tuple[int, object], ...]]:
        body_block_ids = frozenset(str(block_id) for block_id in native_body.block_ids)
        planned_returns = tuple(
            terminal_return
            for terminal_return in plan.terminal_returns
            if terminal_return.block_id in body_block_ids
        )
        if not planned_returns:
            return {
                str(block_id): tuple(block_rows)
                for block_id, block_rows in rows.items()
            }

        planned_by_block = {
            terminal_return.block_id: terminal_return
            for terminal_return in planned_returns
        }
        expected_terminal_block_ids = frozenset(
            str(block_id) for block_id in native_body.terminal_block_ids
        )

        def reject(
            message: str,
            *,
            terminal_return: FragmentTerminalReturn | None = None,
        ) -> None:
            anchor_ea = (
                None if terminal_return is None else int(terminal_return.instruction_ea)
            )
            raise SemanticFragmentBackendRejected(
                message,
                reason_code="calls_terminal_return_projection_mismatch",
                anchor_ea=anchor_ea,
                payload={
                    "native_body_id": native_body.body_id,
                    "terminal_block_ids": tuple(native_body.terminal_block_ids),
                    "planned_returns": tuple(
                        {
                            "return_id": candidate.return_id,
                            "block_id": candidate.block_id,
                            "instruction_ea": hex(int(candidate.instruction_ea)),
                            "return_width": int(candidate.return_width),
                        }
                        for candidate in planned_returns
                    ),
                    "instruction_inventory": tuple(
                        (
                            str(block_id),
                            hex(int(native_ea)),
                            int(instruction.opcode),
                        )
                        for block_id, block_rows in rows.items()
                        for native_ea, instruction in block_rows
                    ),
                },
            )

        if frozenset(planned_by_block) != expected_terminal_block_ids:
            reject(
                "CALLS planned terminal returns do not exactly own the native "
                f"body terminals; body={native_body.body_id!r}"
            )

        deferred = {
            str(block_id): tuple(block_rows) for block_id, block_rows in rows.items()
        }
        for block_id, terminal_return in planned_by_block.items():
            block_rows = deferred.get(str(block_id), ())
            candidates = tuple(
                index
                for index, (native_ea, _instruction) in enumerate(block_rows)
                if int(native_ea) == int(terminal_return.instruction_ea)
            )
            if len(candidates) != 1:
                reject(
                    "CALLS planned terminal return does not resolve uniquely; "
                    f"return={terminal_return.return_id!r}",
                    terminal_return=terminal_return,
                )
            return_index = candidates[0]
            return_instruction = block_rows[return_index][1]
            if (
                int(return_instruction.opcode) != int(ida_hexrays.m_ret)
                or return_index != len(block_rows) - 1
            ):
                reject(
                    "CALLS planned terminal return is not the exact top-level "
                    f"terminal instruction; return={terminal_return.return_id!r}",
                    terminal_return=terminal_return,
                )
            deferred[str(block_id)] = block_rows[:return_index]
        return deferred

    @classmethod
    def _raw_calls_by_ea(
        cls,
        matched: Mapping[str, DetachedSnippetBlockTemplate],
    ) -> dict[int, tuple[str, object]]:
        calls: dict[int, tuple[str, object]] = {}
        for block_id, template_block in matched.items():
            for instruction in template_block.instructions:
                nested_calls = tuple(
                    nested
                    for nested in cls._instruction_tree(instruction)
                    if int(nested.opcode)
                    in {
                        int(ida_hexrays.m_call),
                        int(ida_hexrays.m_icall),
                    }
                )
                if not nested_calls:
                    continue
                if (
                    len(nested_calls) != 1
                    or nested_calls[0] is not instruction
                    or int(nested_calls[0].ea) != int(instruction.ea)
                ):
                    raise SemanticFragmentBackendRejected(
                        "PREOPT native body call ownership is not one top-level "
                        f"instruction; block={block_id!r}@0x{int(instruction.ea):X}"
                    )
                call_ea = int(instruction.ea)
                if call_ea in calls:
                    raise SemanticFragmentBackendRejected(
                        "PREOPT native body contains duplicate native call "
                        f"identity 0x{call_ea:X}"
                    )
                calls[call_ea] = (str(block_id), instruction)
        return calls

    def _call_companion(
        self,
        *,
        call_ea: int,
        raw_call: object,
    ) -> tuple[DetachedSnippetTemplate, _AnalyzedCallReplacement] | None:
        candidates: list[tuple[DetachedSnippetTemplate, _AnalyzedCallReplacement]] = []
        for (
            owner_ea,
            target_ea,
        ), template in _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES.items():
            if (
                int(owner_ea) != int(self.function_ea)
                or int(template.maturity) != int(ida_hexrays.MMAT_CALLS)
                or not _ea_in_ranges(int(call_ea), template.owned_ranges)
            ):
                continue
            replacement = _analyzed_replacement_calls_by_ea(
                int(self.function_ea),
                int(target_ea),
            ).get(int(call_ea))
            if replacement is None:
                continue
            analyzed_calls = tuple(
                nested
                for nested in self._instruction_tree(replacement.instruction)
                if int(nested.opcode)
                in {
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                }
                and int(nested.ea) == int(call_ea)
            )
            if (
                len(analyzed_calls) != 1
                or int(replacement.call_opcode) != int(raw_call.opcode)
                or int(analyzed_calls[0].d.t) != int(ida_hexrays.mop_f)
                or not raw_call.l.equal_mops(
                    analyzed_calls[0].l,
                    int(ida_hexrays.EQ_IGNSIZE),
                )
            ):
                continue
            candidates.append((template, replacement))
        if len(candidates) > 1:
            raise SemanticFragmentBackendRejected(
                "CALLS native body requires exactly one analyzed companion; "
                f"call=0x{int(call_ea):X} candidates={len(candidates)}"
            )
        return candidates[0] if candidates else None

    @staticmethod
    def _requested_ranges_for_calls(
        native_body: FragmentNativeBody,
        call_eas: Collection[int],
    ) -> tuple[tuple[int, int], ...]:
        requested: set[tuple[int, int]] = set()
        for call_ea in call_eas:
            matches = tuple(
                native_range
                for native_range in native_body.native_ranges
                if int(native_range.start_ea) <= int(call_ea) < int(native_range.end_ea)
            )
            if len(matches) != 1:
                raise SemanticFragmentBackendRejected(
                    "CALLS native call lacks one owned native range; "
                    f"call=0x{int(call_ea):X} matches={len(matches)}"
                )
            requested.add((int(matches[0].start_ea), int(matches[0].end_ea)))
        return tuple(sorted(requested))

    def _prepare_analyzed_replacement(
        self,
        *,
        raw_template: DetachedSnippetTemplate,
        companion_template: DetachedSnippetTemplate,
        call_ea: int,
        replacement: _AnalyzedCallReplacement,
    ) -> object:
        instruction = ida_hexrays.minsn_t(replacement.instruction)
        if any(
            int(operand.t) == int(ida_hexrays.mop_l)
            for operand in _instruction_operands(instruction)
        ):
            raise SemanticFragmentBackendRejected(
                "CALLS companion contains an unportable local variable; "
                f"call=0x{int(call_ea):X}"
            )
        stack_map = _stack_map_with_positive_identity_overrides(
            _analyzed_destination_stack_map(
                self.mba,
                raw_template,
                companion_template,
            ),
            _stable_destination_stack_map(self.mba, companion_template),
        )
        stack_map = _stack_map_with_positive_identity_overrides(
            stack_map,
            _instruction_destination_stack_map(
                self.mba,
                companion_template,
                int(call_ea),
            ),
        )
        if not all(
            _rebase_template_operand(self.mba, root, stack_map)
            for root in (instruction.l, instruction.r, instruction.d)
        ):
            raise SemanticFragmentBackendRejected(
                "CALLS companion stack identity cannot be rebound; "
                f"call=0x{int(call_ea):X}"
            )
        analyzed_calls = tuple(
            nested
            for nested in self._instruction_tree(instruction)
            if int(nested.opcode)
            in {
                int(ida_hexrays.m_call),
                int(ida_hexrays.m_icall),
            }
        )
        if (
            len(analyzed_calls) != 1
            or int(analyzed_calls[0].ea) != int(call_ea)
            or int(analyzed_calls[0].d.t) != int(ida_hexrays.mop_f)
        ):
            raise SemanticFragmentBackendRejected(
                "CALLS companion call owner changed during preparation; "
                f"call=0x{int(call_ea):X}"
            )
        callinfo = analyzed_calls[0].d.f
        source_call_spd = int(callinfo.call_spd)
        source_stkargs_top = int(callinfo.stkargs_top)
        stack_span = _callinfo_stack_span(callinfo)
        destination_top = int(self.mba.stkoff_ida2vd(0))

        def destination_coordinate(name: str) -> int | None:
            value = getattr(self.mba, name, None)
            try:
                return None if value is None else int(value)
            except (TypeError, ValueError):
                return None

        diagnostic_payload = {
            "argument_count": len(callinfo.args),
            "destination_frregs": destination_coordinate("frregs"),
            "destination_frsize": destination_coordinate("frsize"),
            "destination_fullsize": destination_coordinate("fullsize"),
            "destination_minstkref": destination_coordinate("minstkref"),
            "destination_stack_zero_vd": destination_top,
            "destination_stacksize": destination_coordinate("stacksize"),
            "destination_tmpstk_size": destination_coordinate("tmpstk_size"),
            "source_call_spd": source_call_spd,
            "source_stack_span": stack_span,
            "source_stkargs_top": source_stkargs_top,
        }
        if stack_span is None:
            raise SemanticFragmentBackendRejected(
                "CALLS companion stack window cannot be rebound; "
                f"call=0x{int(call_ea):X} top={destination_top} span={stack_span}",
                reason_code="calls_companion_source_stack_window_invalid",
                anchor_ea=int(call_ea),
                payload={
                    **diagnostic_payload,
                    "failed_invariant": ("source_stkargs_top >= source_call_spd"),
                    "required_stack_growth": None,
                },
            )
        if destination_top < int(stack_span):
            raise SemanticFragmentBackendRejected(
                "CALLS companion stack window cannot be rebound; "
                f"call=0x{int(call_ea):X} top={destination_top} span={stack_span}",
                reason_code=("calls_companion_destination_stack_window_insufficient"),
                anchor_ea=int(call_ea),
                payload={
                    **diagnostic_payload,
                    "failed_invariant": (
                        "destination_stack_zero_vd >= source_stack_span"
                    ),
                    "required_stack_growth": int(stack_span) - destination_top,
                },
            )
        callinfo.stkargs_top = destination_top
        callinfo.call_spd = destination_top - int(stack_span)
        return instruction

    def prepare_native_body(
        self,
        *,
        plan: FragmentPlan,
        native_body: FragmentNativeBody,
    ) -> PreparedNativeBodyPreparation:
        """Prepare one analyzed CALLS body without changing the live graph."""
        if int(self.mba.maturity) != int(ida_hexrays.MMAT_CALLS):
            raise SemanticFragmentBackendRejected(
                "CALLS native body requires an MMAT_CALLS destination MBA"
            )
        template, matched = self._select_template_blocks(plan, native_body)
        raw_calls = self._raw_calls_by_ea(matched)
        companions: dict[
            int,
            tuple[DetachedSnippetTemplate, _AnalyzedCallReplacement],
        ] = {}
        missing_call_eas: list[int] = []
        for call_ea, (_block_id, raw_call) in raw_calls.items():
            companion = self._call_companion(
                call_ea=int(call_ea),
                raw_call=raw_call,
            )
            if companion is None:
                missing_call_eas.append(int(call_ea))
            else:
                companions[int(call_ea)] = companion
        if missing_call_eas:
            requested_ranges = self._requested_ranges_for_calls(
                native_body,
                missing_call_eas,
            )
            requested = bool(
                self.request_call_companions is not None
                and self.request_call_companions(requested_ranges)
            )
            raise SemanticFragmentBackendRejected(
                (
                    "CALLS companion preparation requested"
                    if requested
                    else "CALLS native body lacks analyzed companion authority"
                )
                + "; "
                f"calls={tuple(hex(ea) for ea in sorted(missing_call_eas))!r} "
                f"ranges={tuple((hex(start), hex(end)) for start, end in requested_ranges)!r}"
            )
        (
            stack_map,
            computed_normalizations,
            direct_transfer_rewrites,
        ) = self._preflight_stack_rebase(
            template,
            matched,
            native_body,
            plan,
        )
        prepared = self._prepare_native_body_instructions(
            template=template,
            matched=matched,
            stack_map=stack_map,
            computed_normalizations=computed_normalizations,
            direct_transfer_rewrites=direct_transfer_rewrites,
        )
        subsumed_setup_eas: set[int] = set()
        for companion_template in {
            id(template): template for template, _replacement in companions.values()
        }.values():
            companion_calls = {
                call_ea: replacement
                for call_ea, (candidate, replacement) in companions.items()
                if candidate is companion_template
            }
            subsumed_setup_eas.update(
                _subsumed_raw_call_setup_instruction_eas(
                    template,
                    companion_template,
                    companion_calls,
                )
            )
        transformed: dict[str, tuple[tuple[int, object], ...]] = {}
        block_flags: dict[str, int] = {}
        for block_id, rows in prepared.items():
            transformed_rows: list[tuple[int, object]] = []
            removed_setup = False
            for native_ea, instruction in rows:
                if int(native_ea) in subsumed_setup_eas:
                    removed_setup = True
                    continue
                companion = companions.get(int(native_ea))
                if companion is None:
                    transformed_rows.append((int(native_ea), instruction))
                    continue
                companion_template, replacement = companion
                transformed_rows.append(
                    (
                        int(native_ea),
                        self._prepare_analyzed_replacement(
                            raw_template=template,
                            companion_template=companion_template,
                            call_ea=int(native_ea),
                            replacement=replacement,
                        ),
                    )
                )
            transformed[str(block_id)] = tuple(transformed_rows)
            flags = int(matched[str(block_id)].block_flags)
            if removed_setup:
                flags &= ~int(ida_hexrays.MBL_PUSH)
            block_flags[str(block_id)] = flags
        transformed_without_terminal_returns = self._without_planned_terminal_returns(
            plan=plan,
            native_body=native_body,
            rows=transformed,
        )
        self._require_analyzed_calls_without_returns(
            rows=transformed_without_terminal_returns,
            expected_call_eas=raw_calls,
        )
        return build_prepared_native_body(
            plan=plan,
            native_body=native_body,
            rows=tuple(
                (
                    block_id,
                    block_flags[block_id],
                    transformed_without_terminal_returns[block_id],
                )
                for block_id in native_body.block_ids
            ),
            preserved_boundary_exits_by_block_id={},
            direct_transfer_operation_ids=tuple(
                entry.operation.operation_id
                for entry in direct_transfer_rewrites.values()
            ),
        )


_IMPORTED_DIRECT_BOUNDARY_EVIDENCE: dict[
    int,
    tuple[AppliedDetachedSnippetDirectBoundaryPort, ...],
] = {}
_IMPORTED_CONDITIONAL_BOUNDARY_EVIDENCE: dict[
    int,
    tuple[AppliedDetachedSnippetConditionalBoundaryPort, ...],
] = {}
_TERMINAL_RETURN_CARRIER_TEMPLATES: dict[
    tuple[int, int, int],
    _TerminalReturnCarrierTemplate,
] = {}


def imported_detached_snippet_instruction_origins(
    mba: object,
) -> tuple[tuple[int, int], ...]:
    """Return live ``(imported fict EA, native EA)`` instruction provenance."""
    identity = stable_mba_identity(mba)
    live_eas = {
        int(instruction.ea)
        for serial in range(int(mba.qty))
        for instruction in _instructions(mba.get_mblock(serial))
    }
    return tuple(
        sorted(
            (int(imported_ea), int(native_ea))
            for (mba_identity, imported_ea), native_ea in (
                _IMPORTED_INSTRUCTION_ORIGINS.items()
            )
            if int(mba_identity) == int(identity) and int(imported_ea) in live_eas
        )
    )


def last_imported_detached_snippet_instruction_origins(
    function_ea: int,
) -> tuple[tuple[int, int], ...]:
    """Return provenance published by the last successful PREOPT import.

    ``hxe_stkpnts`` runs before the current MBA reaches ``hxe_preoptimized``,
    so that callback cannot inspect imports which have not happened yet.  The
    importer assigns deterministic fictitious EAs; retain the preceding
    successful import's native ownership so the next transient stack-point
    table can be populated before the same semantic closure is imported.
    """
    return _LAST_IMPORTED_INSTRUCTION_ORIGINS.get(int(function_ea), ())


def imported_detached_snippet_terminal_origins(
    mba: object,
) -> tuple[tuple[int, int], ...]:
    """Return ``(imported fict EA, native EA)`` for live zero-way m_ijmps."""
    identity = stable_mba_identity(mba)
    result: list[tuple[int, int]] = []
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        tail = block.tail
        if (
            int(block.nsucc()) != 0
            or tail is None
            or int(tail.opcode) != int(ida_hexrays.m_ijmp)
        ):
            continue
        imported_ea = int(tail.ea)
        native_ea = _IMPORTED_INSTRUCTION_ORIGINS.get((identity, imported_ea))
        if native_ea is not None:
            result.append((imported_ea, int(native_ea)))
    return tuple(sorted(result))


def reconcile_imported_callinfo_with_live_native_calls(mba: object) -> int:
    """Replace isolated imported callinfo with unique live-MBA authority.

    Detached snippets are analyzed in isolation so their calls satisfy the
    Hex-Rays ``mop_f`` invariant.  When the full-function MBA still owns the
    same native call EA, its analyzed argument list has strictly better frame
    and use-def context.  Reuse it only when native provenance, opcode, and
    callee all agree uniquely; otherwise abstain.
    """
    origins = dict(imported_detached_snippet_instruction_origins(mba))
    if not origins:
        return 0

    call_opcodes = {
        int(ida_hexrays.m_call),
        int(ida_hexrays.m_icall),
    }
    native_by_ea: dict[int, list[tuple[object, object]]] = {}
    imported: list[tuple[object, object, int]] = []
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        for instruction in _instructions(block):
            if int(instruction.opcode) not in call_opcodes or int(
                instruction.d.t
            ) != int(ida_hexrays.mop_f):
                continue
            instruction_ea = int(instruction.ea)
            native_ea = origins.get(instruction_ea)
            if native_ea is None:
                native_by_ea.setdefault(instruction_ea, []).append((block, instruction))
            else:
                imported.append((block, instruction, int(native_ea)))

    changed_blocks: list[object] = []
    for block, instruction, native_ea in imported:
        candidates = tuple(
            candidate
            for _candidate_block, candidate in native_by_ea.get(native_ea, ())
            if int(candidate.opcode) == int(instruction.opcode)
            and candidate.l.equal_mops(
                instruction.l,
                int(ida_hexrays.EQ_IGNSIZE),
            )
        )
        if len(candidates) != 1:
            continue
        authority = candidates[0]
        if instruction.d.equal_mops(
            authority.d,
            int(ida_hexrays.EQ_IGNSIZE),
        ):
            continue
        instruction.d.assign(authority.d)
        changed_blocks.append(block)
        logger.info(
            "detached imported callinfo reconciled: native_call=0x%X "
            "imported_call=0x%X",
            native_ea,
            int(instruction.ea),
        )

    if not changed_blocks:
        return 0
    modifier = DeferredGraphModifier(mba)
    modifier.mark_blocks_dirty_now(*(dict.fromkeys(changed_blocks)))
    mba.verify(True)
    return len(changed_blocks)


def _operand_children(operand: object) -> tuple[object, ...]:
    operand_type = int(operand.t)
    if operand_type == int(ida_hexrays.mop_d):
        nested = operand.d
        return (nested.l, nested.r, nested.d)
    if operand_type == int(ida_hexrays.mop_a):
        return (operand.a,)
    if operand_type == int(ida_hexrays.mop_f):
        return tuple(operand.f.args)
    if operand_type == int(ida_hexrays.mop_p):
        return (operand.pair.lop, operand.pair.hop)
    return ()


def _walk_operand_tree(operand: object) -> tuple[object, ...]:
    pending = [operand]
    result: list[object] = []
    while pending:
        current = pending.pop()
        result.append(current)
        pending.extend(reversed(_operand_children(current)))
    return tuple(result)


def _instruction_operands(instruction: object) -> tuple[object, ...]:
    result: list[object] = []
    for root in (instruction.l, instruction.r, instruction.d):
        result.extend(_walk_operand_tree(root))
    return tuple(result)


def _block_native_eas(block: object) -> tuple[int, ...]:
    return tuple(
        sorted(
            {
                int(instruction.ea)
                for instruction in _instructions(block)
                if int(instruction.ea) > 0
            }
        )
    )


def _ea_in_ranges(ea: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(int(start) <= int(ea) < int(end) for start, end in ranges)


def _unique_block_native_ea(block: object) -> int | None:
    return select_unique_block_native_ea(
        int(block.start),
        _block_native_eas(block),
    )


def _capture_block_native_entry_ea(
    block: object,
    exact_owned_entry_eas: Collection[int],
    ranges: tuple[tuple[int, int], ...],
) -> int | None:
    """Keep an exact owned entry even when PREOPT elides its first instruction."""
    block_start = int(block.start)
    if block_start in exact_owned_entry_eas and _ea_in_ranges(block_start, ranges):
        return block_start
    return _unique_block_native_ea(block)


def _anchored_template_root_serial(
    included: dict[int, object],
    root_serial: int,
) -> int | None:
    """Skip a unique transparent entry chain to the first anchored block."""
    cursor = int(root_serial)
    visited: set[int] = set()
    while cursor not in visited:
        visited.add(cursor)
        block = included.get(cursor)
        if block is None:
            return None
        if block.head is not None:
            return cursor
        successors = tuple(
            dict.fromkeys(
                int(successor_serial)
                for successor_serial in block.succset
                if int(successor_serial) in included
            )
        )
        if len(successors) != 1 or int(block.nsucc()) != 1:
            return None
        cursor = successors[0]
    return None


def _resolve_template_root_aliases(
    included: dict[int, object],
    roots: tuple[int, ...],
) -> tuple[int, tuple[int, ...]] | None:
    anchored_by_root = {
        int(root_serial): _anchored_template_root_serial(
            included,
            int(root_serial),
        )
        for root_serial in roots
    }
    anchored_roots = {
        int(serial) for serial in anchored_by_root.values() if serial is not None
    }
    if len(anchored_roots) != 1:
        return None
    anchored_root = next(iter(anchored_roots))
    if any(
        serial is None or int(serial) != anchored_root
        for serial in anchored_by_root.values()
    ):
        return None

    aliases = tuple(
        int(root_serial) for root_serial in roots if int(root_serial) != anchored_root
    )
    if anchored_root not in roots:
        return (anchored_root, ()) if len(roots) == 1 else None
    alias_set = set(aliases)
    predecessors: dict[int, set[int]] = {int(serial): set() for serial in included}
    for source_serial, block in included.items():
        for successor_serial in block.succset:
            successor = int(successor_serial)
            if successor in predecessors:
                predecessors[successor].add(int(source_serial))
    if any(
        included[alias].head is not None or not predecessors[alias].issubset(alias_set)
        for alias in aliases
    ):
        return None
    return anchored_root, aliases


def _transparent_successor_to_included(
    mba: object,
    successor_serial: int,
    included_serials: Collection[int],
) -> int | None:
    """Follow a unique empty split to a block owned by this template."""
    included = {int(serial) for serial in included_serials}
    cursor = int(successor_serial)
    visited: set[int] = set()
    while cursor not in visited:
        visited.add(cursor)
        if cursor in included:
            return cursor
        block = mba.get_mblock(cursor)
        if block is None or block.head is not None or int(block.nsucc()) != 1:
            return None
        cursor = int(block.succ(0))
    return None


def _backfill_owned_native_entries(
    blocks: tuple[DetachedSnippetBlockTemplate, ...],
    *,
    owned_entries: Collection[int],
    owned_ranges: tuple[tuple[int, int], ...],
) -> tuple[DetachedSnippetBlockTemplate, ...]:
    """Attach microcode-silent native entries to the next represented block."""
    result = list(blocks)
    entries = tuple(sorted({int(entry_ea) for entry_ea in owned_entries}))
    for entry_ea in entries:
        if any(
            int(block.native_entry_ea) <= entry_ea < int(block.native_end_ea)
            for block in result
        ):
            continue
        containing_ranges = tuple(
            (int(start_ea), int(end_ea))
            for start_ea, end_ea in owned_ranges
            if int(start_ea) <= entry_ea < int(end_ea)
        )
        if len(containing_ranges) != 1:
            continue
        range_start_ea, range_end_ea = containing_ranges[0]
        candidate_entry_eas = tuple(
            sorted(
                {
                    int(block.native_entry_ea)
                    for block in result
                    if entry_ea < int(block.native_entry_ea) < range_end_ea
                    and range_start_ea <= int(block.native_entry_ea)
                }
            )
        )
        if not candidate_entry_eas:
            continue
        candidate_entry_ea = candidate_entry_eas[0]
        if any(
            entry_ea < other_entry_ea < candidate_entry_ea for other_entry_ea in entries
        ):
            continue
        candidate_indexes = tuple(
            index
            for index, block in enumerate(result)
            if int(block.native_entry_ea) == candidate_entry_ea
        )
        if len(candidate_indexes) != 1:
            continue
        candidate_index = candidate_indexes[0]
        result[candidate_index] = replace(
            result[candidate_index],
            native_entry_ea=entry_ea,
        )
    return tuple(result)


def _split_nonterminal_raw_call_blocks(
    blocks: tuple[DetachedSnippetBlockTemplate, ...],
) -> tuple[DetachedSnippetBlockTemplate, ...] | None:
    """Give every nonterminal raw call its own verifier-valid block."""
    next_serial = (
        max(
            (int(block.source_serial) for block in blocks),
            default=-1,
        )
        + 1
    )
    result: list[DetachedSnippetBlockTemplate] = []
    for block in blocks:
        split_after = tuple(
            index
            for index, instruction in enumerate(block.instructions[:-1])
            if int(instruction.opcode)
            in {int(ida_hexrays.m_call), int(ida_hexrays.m_icall)}
        )
        if not split_after:
            result.append(block)
            continue
        starts = (0, *(index + 1 for index in split_after))
        ends = (*(index + 1 for index in split_after), len(block.instructions))
        chunks = tuple(
            block.instructions[start:end] for start, end in zip(starts, ends)
        )
        chunk_serials = [int(block.source_serial)]
        for _chunk in chunks[1:]:
            chunk_serials.append(next_serial)
            next_serial += 1
        for index, chunk in enumerate(chunks):
            if not chunk:
                return None
            if index == 0:
                native_entry_ea = int(block.native_entry_ea)
            else:
                native_entry_ea = next(
                    (
                        int(instruction.ea)
                        for instruction in chunk
                        if int(instruction.ea) > 0
                    ),
                    0,
                )
                if native_entry_ea <= 0:
                    return None
            if index + 1 == len(chunks):
                native_end_ea = int(block.native_end_ea)
                block_type = int(block.block_type)
                successor_serials = block.successor_serials
                external_successor_eas = block.external_successor_eas
            else:
                native_end_ea = next(
                    int(instruction.ea)
                    for instruction in chunks[index + 1]
                    if int(instruction.ea) > 0
                )
                block_type = int(ida_hexrays.BLT_1WAY)
                successor_serials = (int(chunk_serials[index + 1]),)
                external_successor_eas = (0,)
            result.append(
                DetachedSnippetBlockTemplate(
                    source_serial=int(chunk_serials[index]),
                    native_entry_ea=native_entry_ea,
                    native_end_ea=native_end_ea,
                    instructions=chunk,
                    block_type=block_type,
                    block_flags=int(block.block_flags),
                    successor_serials=successor_serials,
                    external_successor_eas=external_successor_eas,
                )
            )
    return tuple(result)


def _split_semantic_target_entry_blocks(
    blocks: tuple[DetachedSnippetBlockTemplate, ...],
    boundary_ports: DetachedSnippetBoundaryPorts,
    resolver_internal_successor_eas: Mapping[int, int],
) -> tuple[DetachedSnippetBlockTemplate, ...] | None:
    """Make every imported semantic target an exact template entry.

    Hex-Rays can place an unreferenced native handler immediately after the
    dispatcher tail in one microcode block.  A semantic edge that merely
    selects that containing block lands before the handler and can execute the
    resolver tail again.  Split at the first instruction carrying each exact
    imported target EA so native semantic identity also becomes CFG identity.
    Existing predecessors continue to enter the prefix; only the exact
    semantic edge is rebound to the new suffix.
    """
    target_eas = {
        int(port.target_ea)
        for port in boundary_ports.direct
        if port.target_owner is DetachedSnippetBoundaryPortOwner.IMPORTED
    }
    target_eas.update(
        int(target_ea)
        for port in boundary_ports.conditional
        for target_ea, owner in (
            (port.taken_target_ea, port.taken_target_owner),
            (port.fallthrough_target_ea, port.fallthrough_target_owner),
            (port.old_taken_target_ea, port.old_taken_target_owner),
            (port.old_fallthrough_target_ea, port.old_fallthrough_target_owner),
        )
        if target_ea is not None and owner is DetachedSnippetBoundaryPortOwner.IMPORTED
    )
    target_eas.update(
        int(target_ea) for target_ea in resolver_internal_successor_eas.values()
    )
    if not target_eas:
        return blocks

    raw_internal_routes: dict[int, tuple[int, int, int]] = {}
    for resolver_ea, target_ea in sorted(
        (
            (int(resolver_ea), int(target_ea))
            for resolver_ea, target_ea in resolver_internal_successor_eas.items()
        )
    ):
        source_matches = tuple(
            block
            for block in blocks
            if any(
                int(instruction.ea) == resolver_ea for instruction in block.instructions
            )
        )
        target_matches = tuple(
            block
            for block in blocks
            if (
                int(block.native_entry_ea) == target_ea
                or any(
                    int(instruction.ea) == target_ea
                    for instruction in block.instructions
                )
            )
        )
        if len(source_matches) != 1 or len(target_matches) != 1:
            logger.info(
                "detached snippet semantic-target split abstained: "
                "resolver_ea=0x%X target=0x%X sources=%s targets=%s "
                "reason=non_unique_exact_internal_route",
                resolver_ea,
                target_ea,
                tuple(
                    "blk%d@0x%X"
                    % (int(block.source_serial), int(block.native_entry_ea))
                    for block in source_matches
                ),
                tuple(
                    "blk%d@0x%X"
                    % (int(block.source_serial), int(block.native_entry_ea))
                    for block in target_matches
                ),
            )
            return None
        raw_internal_routes[resolver_ea] = (
            target_ea,
            int(target_matches[0].source_serial),
            int(target_matches[0].native_entry_ea),
        )

    split_indexes_by_serial: dict[int, set[int]] = {}
    for target_ea in sorted(target_eas):
        matches = tuple(
            (block, indexes[0])
            for block in blocks
            for indexes in (
                tuple(
                    index
                    for index, instruction in enumerate(block.instructions)
                    if int(instruction.ea) == int(target_ea)
                ),
            )
            if indexes
        )
        if len(matches) > 1:
            logger.info(
                "detached snippet target-entry split abstained: "
                "target=0x%X matches=%s reason=ambiguous_exact_instruction",
                int(target_ea),
                tuple(
                    "blk%d@0x%X[index=%d]"
                    % (
                        int(block.source_serial),
                        int(block.native_entry_ea),
                        int(index),
                    )
                    for block, index in matches
                ),
            )
            return None
        if len(matches) == 1 and int(matches[0][1]) > 0:
            split_indexes_by_serial.setdefault(
                int(matches[0][0].source_serial),
                set(),
            ).add(int(matches[0][1]))
    if not split_indexes_by_serial:
        return blocks

    next_serial = (
        max(
            (int(block.source_serial) for block in blocks),
            default=-1,
        )
        + 1
    )
    result: list[DetachedSnippetBlockTemplate] = []
    for block in blocks:
        split_indexes = tuple(
            sorted(split_indexes_by_serial.get(int(block.source_serial), ()))
        )
        if not split_indexes:
            result.append(block)
            continue
        starts = (0, *split_indexes)
        ends = (*split_indexes, len(block.instructions))
        chunks = tuple(
            block.instructions[start:end] for start, end in zip(starts, ends)
        )
        if any(not chunk for chunk in chunks):
            return None
        chunk_serials = [int(block.source_serial)]
        for _chunk in chunks[1:]:
            chunk_serials.append(next_serial)
            next_serial += 1
        chunk_entry_eas = [int(block.native_entry_ea)]
        chunk_entry_eas.extend(int(chunk[0].ea) for chunk in chunks[1:])
        for index, chunk in enumerate(chunks):
            is_last = index + 1 == len(chunks)
            result.append(
                DetachedSnippetBlockTemplate(
                    source_serial=int(chunk_serials[index]),
                    native_entry_ea=int(chunk_entry_eas[index]),
                    native_end_ea=(
                        int(block.native_end_ea)
                        if is_last
                        else int(chunk_entry_eas[index + 1])
                    ),
                    instructions=chunk,
                    block_type=(
                        int(block.block_type) if is_last else int(ida_hexrays.BLT_1WAY)
                    ),
                    block_flags=int(block.block_flags),
                    successor_serials=(
                        block.successor_serials
                        if is_last
                        else (int(chunk_serials[index + 1]),)
                    ),
                    external_successor_eas=(
                        block.external_successor_eas if is_last else (0,)
                    ),
                )
            )
    for resolver_ea, (
        target_ea,
        previous_target_serial,
        previous_target_entry_ea,
    ) in raw_internal_routes.items():
        source_matches = tuple(
            (index, block)
            for index, block in enumerate(result)
            if any(
                int(instruction.ea) == resolver_ea for instruction in block.instructions
            )
        )
        target_matches = tuple(
            block for block in result if int(block.native_entry_ea) == target_ea
        )
        if len(source_matches) != 1 or len(target_matches) != 1:
            logger.info(
                "detached snippet semantic-target rebind abstained: "
                "resolver_ea=0x%X target=0x%X sources=%s targets=%s "
                "reason=non_unique_split_internal_route",
                resolver_ea,
                target_ea,
                tuple(
                    "blk%d@0x%X"
                    % (int(block.source_serial), int(block.native_entry_ea))
                    for _index, block in source_matches
                ),
                tuple(
                    "blk%d@0x%X"
                    % (int(block.source_serial), int(block.native_entry_ea))
                    for block in target_matches
                ),
            )
            return None
        source_index, source = source_matches[0]
        target_serial = int(target_matches[0].source_serial)
        if target_serial == previous_target_serial:
            continue
        replacements = sum(
            int(successor) == previous_target_serial
            for successor in source.successor_serials
        )
        if replacements != 1:
            logger.info(
                "detached snippet semantic-target rebind abstained: "
                "source=blk%d@0x%X resolver_ea=0x%X target=0x%X "
                "old_target=blk%d@0x%X new_target=blk%d@0x%X replacements=%d "
                "reason=non_unique_internal_successor",
                int(source.source_serial),
                int(source.native_entry_ea),
                resolver_ea,
                target_ea,
                previous_target_serial,
                previous_target_entry_ea,
                target_serial,
                target_ea,
                replacements,
            )
            return None
        successor_serials = tuple(
            (
                target_serial
                if int(successor) == previous_target_serial
                else int(successor)
            )
            for successor in source.successor_serials
        )
        tail = source.instructions[-1] if source.instructions else None
        if (
            tail is not None
            and int(tail.opcode) == int(ida_hexrays.m_goto)
            and int(tail.l.t) == int(ida_hexrays.mop_b)
            and int(tail.l.b) == previous_target_serial
        ):
            tail.l.b = target_serial
        elif (
            tail is not None
            and ida_hexrays.is_mcode_jcond(int(tail.opcode))
            and int(tail.d.t) == int(ida_hexrays.mop_b)
            and int(tail.d.b) == previous_target_serial
        ):
            tail.d.b = target_serial
        result[source_index] = replace(
            source,
            successor_serials=successor_serials,
        )
    return tuple(result)


def _select_template_block_serial_by_native_ea(
    blocks: tuple[DetachedSnippetBlockTemplate, ...],
    owned_ranges: tuple[tuple[int, int], ...],
    native_ea: int,
    *,
    exact_instruction_ea: int | None = None,
    exact_instruction_opcodes: Collection[int] | None = None,
) -> int | None:
    """Resolve a stable native EA to one current template block."""
    if exact_instruction_ea is not None:
        instruction_matches = tuple(
            int(block.source_serial)
            for block in blocks
            if any(
                int(instruction.ea) == int(exact_instruction_ea)
                and (
                    exact_instruction_opcodes is None
                    or int(instruction.opcode)
                    in {int(opcode) for opcode in exact_instruction_opcodes}
                )
                for instruction in block.instructions
            )
        )
        if len(instruction_matches) == 1:
            return int(instruction_matches[0])
    entry_matches = tuple(
        int(block.source_serial)
        for block in blocks
        if int(block.native_entry_ea) == int(native_ea)
    )
    if len(entry_matches) == 1:
        return int(entry_matches[0])
    represented_matches = tuple(
        int(block.source_serial)
        for block in blocks
        if int(block.native_entry_ea) <= int(native_ea) < int(block.native_end_ea)
    )
    if len(represented_matches) == 1:
        return int(represented_matches[0])
    owning_ranges = tuple(
        (int(start_ea), int(end_ea))
        for start_ea, end_ea in owned_ranges
        if int(start_ea) <= int(native_ea) < int(end_ea)
    )
    if len(owning_ranges) != 1:
        return None
    _range_start_ea, range_end_ea = owning_ranges[0]
    surviving_entries = tuple(
        int(block.native_entry_ea)
        for block in blocks
        if int(native_ea) < int(block.native_entry_ea) < int(range_end_ea)
    )
    if not surviving_entries:
        return None
    first_surviving_entry_ea = min(surviving_entries)
    first_matches = tuple(
        int(block.source_serial)
        for block in blocks
        if int(block.native_entry_ea) == first_surviving_entry_ea
    )
    return int(first_matches[0]) if len(first_matches) == 1 else None


def _capture_template_boundary_ports(
    blocks: tuple[DetachedSnippetBlockTemplate, ...],
    boundary_ports: DetachedSnippetBoundaryPorts,
    owned_ranges: tuple[tuple[int, int], ...],
) -> DetachedSnippetTemplateBoundaryPorts | None:
    blocks_by_serial = {int(block.source_serial): block for block in blocks}
    serials_by_ea: dict[int, list[int]] = {}
    for block in blocks:
        serial = int(block.source_serial)
        serials_by_ea.setdefault(int(block.native_entry_ea), []).append(serial)

    def bound_serial(
        owner: DetachedSnippetBoundaryPortOwner,
        ea: int,
        *,
        exact_instruction_ea: int | None = None,
        exact_instruction_opcodes: Collection[int] | None = None,
    ) -> int | None | object:
        if owner == DetachedSnippetBoundaryPortOwner.LIVE:
            return None
        selected = _select_template_block_serial_by_native_ea(
            blocks,
            owned_ranges,
            int(ea),
            exact_instruction_ea=exact_instruction_ea,
            exact_instruction_opcodes=exact_instruction_opcodes,
        )
        return _MISSING_BOUNDARY_PORT_SERIAL if selected is None else int(selected)

    direct: list[DetachedSnippetTemplateDirectBoundaryPort] = []
    for port in boundary_ports.direct:
        source_serial = bound_serial(
            port.source_owner,
            port.source_block_ea,
            exact_instruction_ea=port.source_instruction_ea,
        )
        endpoint_serial = bound_serial(
            port.endpoint_owner,
            port.endpoint_block_ea,
            exact_instruction_ea=(
                port.source_instruction_ea
                if port.delivery_mode == "terminal_goto"
                and int(port.endpoint_block_ea) == int(port.source_block_ea)
                else None
            ),
        )
        target_serial = bound_serial(
            port.target_owner,
            port.target_ea,
            exact_instruction_ea=port.target_ea,
        )
        if _MISSING_BOUNDARY_PORT_SERIAL in {
            source_serial,
            endpoint_serial,
            target_serial,
        }:
            logger.info(
                "detached snippet capture boundary port abstained: "
                "kind=direct source=0x%X instruction=0x%X "
                "endpoint=0x%X target=0x%X "
                "source_bound=%s endpoint_bound=%s target_bound=%s "
                "template_blocks=%s reason=imported_owner_missing",
                int(port.source_block_ea),
                int(port.source_instruction_ea),
                int(port.endpoint_block_ea),
                int(port.target_ea),
                source_serial is not _MISSING_BOUNDARY_PORT_SERIAL,
                endpoint_serial is not _MISSING_BOUNDARY_PORT_SERIAL,
                target_serial is not _MISSING_BOUNDARY_PORT_SERIAL,
                [
                    (
                        int(block.source_serial),
                        f"0x{int(block.native_entry_ea):X}",
                        f"0x{int(block.native_end_ea):X}",
                        [
                            f"0x{int(instruction.ea):X}"
                            for instruction in block.instructions
                        ],
                    )
                    for block in blocks
                ],
            )
            return None
        endpoint_successor_serials = (
            set()
            if endpoint_serial is None
            else {
                int(serial)
                for serial in blocks_by_serial[int(endpoint_serial)].successor_serials
            }
        )
        old_successor_serials: list[int | None] = []
        explicit_old_owners = (
            port.old_successor_owners
            if len(port.old_successor_owners) == len(port.old_successor_eas)
            else (None,) * len(port.old_successor_eas)
        )
        for old_successor_ea, old_owner in zip(
            port.old_successor_eas,
            explicit_old_owners,
        ):
            if old_owner == DetachedSnippetBoundaryPortOwner.LIVE:
                old_successor_serials.append(None)
                continue
            matches = tuple(
                int(serial)
                for serial in serials_by_ea.get(int(old_successor_ea), ())
                if int(serial) in endpoint_successor_serials
            )
            old_successor_serials.append(int(matches[0]) if len(matches) == 1 else None)
        direct.append(
            DetachedSnippetTemplateDirectBoundaryPort(
                port=port,
                source_serial=source_serial,
                endpoint_serial=endpoint_serial,
                target_serial=target_serial,
                old_successor_serials=tuple(old_successor_serials),
            )
        )

    conditional: list[DetachedSnippetTemplateConditionalBoundaryPort] = []
    for port in boundary_ports.conditional:
        resolver_cut_opcodes = (
            {
                int(ida_hexrays.m_mov),
                int(ida_hexrays.m_call),
                int(ida_hexrays.m_icall),
                int(ida_hexrays.m_ijmp),
            }
            if port.predicate_register is not None
            and port.predicate_constant is not None
            and port.old_taken_target_ea is None
            and port.old_fallthrough_target_ea is None
            else None
        )
        source_serial = bound_serial(
            port.source_owner,
            port.source_block_ea,
            exact_instruction_ea=port.predicate_ea,
            exact_instruction_opcodes=resolver_cut_opcodes,
        )
        logical_source_serial = (
            None
            if port.logical_source_anchor_ea is None
            or port.logical_source_owner is None
            else bound_serial(
                port.logical_source_owner,
                int(port.logical_source_anchor_ea),
                exact_instruction_ea=int(port.logical_source_anchor_ea),
            )
        )
        taken_target_serial = bound_serial(
            port.taken_target_owner,
            port.taken_target_ea,
            exact_instruction_ea=port.taken_target_ea,
        )
        fallthrough_target_serial = bound_serial(
            port.fallthrough_target_owner,
            port.fallthrough_target_ea,
            exact_instruction_ea=port.fallthrough_target_ea,
        )
        old_taken_target_serial = (
            None
            if port.old_taken_target_ea is None or port.old_taken_target_owner is None
            else bound_serial(
                port.old_taken_target_owner,
                port.old_taken_target_ea,
                exact_instruction_ea=port.old_taken_target_ea,
            )
        )
        old_fallthrough_target_serial = (
            None
            if port.old_fallthrough_target_ea is None
            or port.old_fallthrough_target_owner is None
            else bound_serial(
                port.old_fallthrough_target_owner,
                port.old_fallthrough_target_ea,
                exact_instruction_ea=port.old_fallthrough_target_ea,
            )
        )
        if _MISSING_BOUNDARY_PORT_SERIAL in {
            source_serial,
            logical_source_serial,
            taken_target_serial,
            fallthrough_target_serial,
            old_taken_target_serial,
            old_fallthrough_target_serial,
        }:
            logger.info(
                "detached snippet capture boundary port abstained: "
                "kind=conditional source=0x%X predicate=0x%X "
                "taken=0x%X fallthrough=0x%X "
                "reason=imported_owner_missing",
                int(port.source_block_ea),
                int(port.predicate_ea),
                int(port.taken_target_ea),
                int(port.fallthrough_target_ea),
            )
            return None
        conditional.append(
            DetachedSnippetTemplateConditionalBoundaryPort(
                port=port,
                source_serial=source_serial,
                logical_source_serial=logical_source_serial,
                taken_target_serial=taken_target_serial,
                fallthrough_target_serial=fallthrough_target_serial,
                old_taken_target_serial=old_taken_target_serial,
                old_fallthrough_target_serial=old_fallthrough_target_serial,
            )
        )
    return DetachedSnippetTemplateBoundaryPorts(
        direct=tuple(direct),
        conditional=tuple(conditional),
    )


def _normalize_capture_boundary_ports(
    boundary_ports: (
        DetachedSnippetBoundaryPorts
        | tuple[
            DetachedSnippetDirectBoundaryPort | DetachedSnippetConditionalBoundaryPort,
            ...,
        ]
    ),
) -> DetachedSnippetBoundaryPorts | None:
    if isinstance(boundary_ports, DetachedSnippetBoundaryPorts):
        direct = boundary_ports.direct
        conditional = boundary_ports.conditional
    else:
        direct = tuple(
            port
            for port in boundary_ports
            if isinstance(port, DetachedSnippetDirectBoundaryPort)
        )
        conditional = tuple(
            port
            for port in boundary_ports
            if isinstance(port, DetachedSnippetConditionalBoundaryPort)
        )
        if len(direct) + len(conditional) != len(boundary_ports):
            return None
    try:
        return normalize_detached_snippet_boundary_ports(direct, conditional)
    except ValueError as error:
        logger.info(
            "detached snippet capture boundary ports abstained: reason=%s",
            str(error),
        )
        return None


def _resolver_cut_target_for_synthetic_successor(
    boundary_ports: (
        DetachedSnippetBoundaryPorts
        | tuple[
            DetachedSnippetDirectBoundaryPort | DetachedSnippetConditionalBoundaryPort,
            ...,
        ]
    ),
    source_instruction_ea: int,
) -> int | None:
    """Resolve one synthetic snippet exit from an explicit resolver cut."""
    direct = (
        boundary_ports.direct
        if isinstance(boundary_ports, DetachedSnippetBoundaryPorts)
        else tuple(
            port
            for port in boundary_ports
            if isinstance(port, DetachedSnippetDirectBoundaryPort)
        )
    )
    targets = {
        int(port.target_ea)
        for port in direct
        if port.delivery_mode == "terminal_goto"
        and port.source_owner == DetachedSnippetBoundaryPortOwner.IMPORTED
        and port.target_owner == DetachedSnippetBoundaryPortOwner.LIVE
        and int(port.source_instruction_ea) == int(source_instruction_ea)
    }
    return next(iter(targets)) if len(targets) == 1 else None


def _capture_detached_snippet_template(
    function_ea: int,
    target_ea: int,
    mba: object,
    ranges: tuple[tuple[int, int], ...],
    template_cache: dict[tuple[int, int], DetachedSnippetTemplate],
    boundary_ports: DetachedSnippetBoundaryPorts,
    owned_block_entry_eas: Collection[int] | None,
    additional_owned_block_entry_eas: Collection[int] | None,
    terminal_return_entry_eas: Collection[int],
    resolver_proven_internal_successor_eas: Mapping[int, int],
    native_stack_frame_offsets_by_ea: Mapping[int, tuple[int, ...]],
    authoritative_stack_frame_offsets_by_ea: Mapping[int, tuple[int, ...]],
    preserved_unresolved_transfer_eas: Collection[int],
) -> bool:
    """Cache one explicit-range MBA and its optional stable frame identities."""
    normalized_ranges = tuple(
        sorted((int(start), int(end)) for start, end in ranges if start < end)
    )
    owned_entries = (
        None
        if owned_block_entry_eas is None
        else {int(ea) for ea in owned_block_entry_eas}
    )
    additional_owned_entries = {
        int(ea) for ea in additional_owned_block_entry_eas or ()
    }
    exact_owned_entries = {
        *(owned_entries or ()),
        *additional_owned_entries,
    }
    preserved_unresolved_transfers = {
        int(ea) for ea in preserved_unresolved_transfer_eas
    }
    terminal_return_entries = {
        *(int(ea) for ea in terminal_return_entry_eas),
        *preserved_unresolved_transfers,
    }
    observed_preserved_unresolved_transfers: set[int] = set()
    preserved_synthetic_entry_by_serial: dict[int, int] = {}
    synthesized_preserved_carrier_by_source_serial: dict[int, tuple[int, int]] = {}
    included: dict[int, object] = {}
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        native_entry = _capture_block_native_entry_ea(
            block,
            exact_owned_entries,
            normalized_ranges,
        )
        if (
            (
                native_entry is not None
                and owned_entries is not None
                and int(native_entry) in owned_entries | additional_owned_entries
            )
            or (
                owned_entries is None
                and (
                    (
                        native_entry is not None
                        and int(native_entry) in additional_owned_entries
                    )
                    or any(
                        _ea_in_ranges(native_ea, normalized_ranges)
                        for native_ea in _block_native_eas(block)
                    )
                )
            )
            or (
                block.head is None
                and int(block.start) in terminal_return_entries
                and (
                    owned_entries is None
                    or int(block.start) in owned_entries | additional_owned_entries
                )
                and _ea_in_ranges(int(block.start), normalized_ranges)
            )
        ):
            included[int(block.serial)] = block
    for source in tuple(included.values()):
        tail = source.tail
        if tail is None or int(tail.ea) not in preserved_unresolved_transfers:
            continue
        if int(tail.opcode) == int(ida_hexrays.m_ijmp) and int(source.nsucc()) == 0:
            synthetic_serial = int(mba.qty) + len(
                synthesized_preserved_carrier_by_source_serial
            )
            synthesized_preserved_carrier_by_source_serial[int(source.serial)] = (
                synthetic_serial,
                int(tail.ea),
            )
            observed_preserved_unresolved_transfers.add(int(tail.ea))
            continue
        if int(tail.opcode) != int(ida_hexrays.m_icall) or int(source.nsucc()) != 1:
            continue
        successor_serial = int(tuple(source.succset)[0])
        successor = mba.get_mblock(successor_serial)
        if not (
            successor is None
            or successor.head is not None
            or int(successor.nsucc()) != 0
        ):
            included[successor_serial] = successor
            preserved_synthetic_entry_by_serial[successor_serial] = int(tail.ea)
            observed_preserved_unresolved_transfers.add(int(tail.ea))
            continue
        if successor_serial in included:
            successor_native_entry = _capture_block_native_entry_ea(
                successor,
                exact_owned_entries,
                normalized_ranges,
            )
            if successor_native_entry == int(tail.ea):
                included_predecessors = tuple(
                    int(candidate.serial)
                    for candidate in included.values()
                    if successor_serial in candidate.succset
                )
                if included_predecessors != (int(source.serial),):
                    logger.info(
                        "detached snippet capture abstained: target=0x%X "
                        "transfer=0x%X successor=blk%d@0x%X predecessors=%s "
                        "reason=preserved_live_fallthrough_shared",
                        int(target_ea),
                        int(tail.ea),
                        int(successor.serial),
                        int(successor.start),
                        included_predecessors,
                    )
                    return False
                del included[successor_serial]
        synthetic_serial = int(mba.qty) + len(
            synthesized_preserved_carrier_by_source_serial
        )
        synthesized_preserved_carrier_by_source_serial[int(source.serial)] = (
            synthetic_serial,
            int(tail.ea),
        )
        observed_preserved_unresolved_transfers.add(int(tail.ea))
    roots = tuple(
        serial
        for serial, block in included.items()
        if int(target_ea) in _block_native_eas(block)
        or int(block.start) == int(target_ea)
    )
    empty_terminal_roots = tuple(
        int(serial)
        for serial in roots
        if included[int(serial)].head is None
        and int(included[int(serial)].start) in terminal_return_entries
        and int(included[int(serial)].nsucc()) == 0
    )
    resolved_root = (
        (empty_terminal_roots[0], ())
        if len(roots) == 1 and len(empty_terminal_roots) == 1
        else _resolve_template_root_aliases(included, roots)
    )
    if resolved_root is None:
        logger.info(
            "detached snippet capture abstained: target=0x%X "
            "reason=non_unique_root roots=%s root_topology=%s",
            int(target_ea),
            tuple(
                "blk%d@0x%X" % (int(serial), int(included[serial].start))
                for serial in roots
            ),
            tuple(
                (
                    "blk%d@0x%X" % (int(serial), int(included[serial].start)),
                    included[serial].head is not None,
                    tuple(hex(int(ea)) for ea in _block_native_eas(included[serial])),
                    tuple(
                        (
                            "blk%d@0x%X"
                            % (
                                int(successor_serial),
                                int(mba.get_mblock(int(successor_serial)).start),
                            ),
                            int(successor_serial) in included,
                            mba.get_mblock(int(successor_serial)).head is not None,
                        )
                        for successor_serial in included[serial].succset
                    ),
                )
                for serial in roots
            ),
        )
        return False
    root_source_serial, transparent_root_aliases = resolved_root
    for alias_serial in transparent_root_aliases:
        del included[int(alias_serial)]

    stack_map: dict[int, int] = {}
    instruction_stack_map: dict[tuple[int, int], int] = {}
    stable_identities_by_vd: dict[int, set[int]] = {}
    captured_resolver_internal_successor_eas: dict[int, int] = {}
    templates: list[DetachedSnippetBlockTemplate] = []
    for serial, block in sorted(included.items()):
        instructions = tuple(
            ida_hexrays.minsn_t(instruction) for instruction in _instructions(block)
        )
        for instruction in instructions:
            if int(instruction.opcode) in (
                int(ida_hexrays.m_call),
                int(ida_hexrays.m_icall),
            ):
                logger.info(
                    "detached snippet capture call: target=0x%X "
                    "blk%d@0x%X call_ea=0x%X l=%d r=%d d=%d args=%d",
                    int(target_ea),
                    int(block.serial),
                    int(block.start),
                    int(instruction.ea),
                    int(instruction.l.t),
                    int(instruction.r.t),
                    int(instruction.d.t),
                    (
                        len(instruction.d.f.args)
                        if int(instruction.d.t) == int(ida_hexrays.mop_f)
                        else -1
                    ),
                )
        for instruction in instructions:
            stack_operands = tuple(
                operand
                for operand in _instruction_operands(instruction)
                if int(operand.t) == int(ida_hexrays.mop_S)
            )
            source_vd_offsets = tuple(
                dict.fromkeys(int(operand.s.off) for operand in stack_operands)
            )
            native_frame_offsets = native_stack_frame_offsets_by_ea.get(
                int(instruction.ea),
            )
            if native_frame_offsets is None:
                native_frame_offsets = _native_instruction_stack_frame_offsets(
                    int(function_ea),
                    int(instruction.ea),
                )
            native_frame_identity = (
                int(native_frame_offsets[0])
                if len(source_vd_offsets) == 1 and len(native_frame_offsets) == 1
                else None
            )
            authoritative_frame_offsets = authoritative_stack_frame_offsets_by_ea.get(
                int(instruction.ea),
                (),
            )
            authoritative_frame_identity = (
                int(authoritative_frame_offsets[0])
                if len(source_vd_offsets) == 1 and len(authoritative_frame_offsets) == 1
                else None
            )
            for operand in stack_operands:
                vd_offset = int(operand.s.off)
                ida_offset = int(mba.stkoff_vd2ida(vd_offset))
                # A nonnegative ``stkoff_vd2ida`` result is already expressed
                # in the owning function's frame coordinates.  Keep it over a
                # native SP projection: disconnected handler tails can carry a
                # stale zero SPD, which adds the whole persistent frame size a
                # second time.  Native evidence remains the recovery path for
                # fragment-local negative identities.  A resolver-proven
                # store/load carrier identity is stronger than either transient
                # basis and therefore wins even when the fragment result is
                # nonnegative.
                stable_ida_offset = (
                    authoritative_frame_identity
                    if authoritative_frame_identity is not None
                    else (
                        ida_offset
                        if ida_offset >= 0
                        else (
                            native_frame_identity
                            if native_frame_identity is not None
                            else _normalize_template_ida_stkoff(
                                int(function_ea),
                                mba,
                                ida_offset,
                            )
                        )
                    )
                )
                previous = stack_map.setdefault(vd_offset, ida_offset)
                if previous != ida_offset:
                    logger.info(
                        "detached snippet capture abstained: target=0x%X "
                        "blk%d@0x%X reason=unstable_stack_mapping "
                        "vd=%d previous=%d current=%d",
                        int(target_ea),
                        int(block.serial),
                        int(block.start),
                        vd_offset,
                        previous,
                        ida_offset,
                    )
                    return False
                if stable_ida_offset >= 0:
                    instruction_stack_key = (
                        int(instruction.ea),
                        vd_offset,
                    )
                    previous_stable = instruction_stack_map.setdefault(
                        instruction_stack_key,
                        stable_ida_offset,
                    )
                    if previous_stable != stable_ida_offset:
                        logger.info(
                            "detached snippet capture abstained: target=0x%X "
                            "blk%d@0x%X instruction_ea=0x%X "
                            "reason=unstable_instruction_stack_mapping "
                            "vd=%d previous=%d current=%d",
                            int(target_ea),
                            int(block.serial),
                            int(block.start),
                            int(instruction.ea),
                            vd_offset,
                            previous_stable,
                            stable_ida_offset,
                        )
                        return False
                    stable_identities_by_vd.setdefault(
                        vd_offset,
                        set(),
                    ).add(stable_ida_offset)

        internal_successors: list[int] = []
        external_successors: list[int] = []
        lower_synthetic_exit_to_return = False
        append_native_exit_return = False
        proven_internal_target_ea = (
            None
            if block.tail is None
            else resolver_proven_internal_successor_eas.get(int(block.tail.ea))
        )
        proven_internal_target_serial: int | None = None
        if proven_internal_target_ea is not None:
            target_serials = tuple(
                int(candidate_serial)
                for candidate_serial, candidate in included.items()
                if (
                    _capture_block_native_entry_ea(
                        candidate,
                        exact_owned_entries,
                        normalized_ranges,
                    )
                    == int(proven_internal_target_ea)
                    or int(proven_internal_target_ea) in _block_native_eas(candidate)
                )
            )
            if len(target_serials) != 1:
                logger.info(
                    "detached snippet capture abstained: target=0x%X "
                    "source=blk%d@0x%X resolver_ea=0x%X "
                    "proven_target=0x%X matches=%s "
                    "reason=non_unique_resolver_proven_internal_successor",
                    int(target_ea),
                    int(block.serial),
                    int(block.start),
                    int(block.tail.ea),
                    int(proven_internal_target_ea),
                    tuple(
                        "blk%d@0x%X"
                        % (
                            int(candidate_serial),
                            int(included[int(candidate_serial)].start),
                        )
                        for candidate_serial in target_serials
                    ),
                )
                return False
            proven_internal_target_serial = int(target_serials[0])
            captured_resolver_internal_successor_eas[int(block.tail.ea)] = int(
                proven_internal_target_ea
            )
        native_entry = _capture_block_native_entry_ea(
            block,
            exact_owned_entries,
            normalized_ranges,
        )
        if native_entry is None and block.head is None and int(block.nsucc()) == 0:
            synthetic_entry = preserved_synthetic_entry_by_serial.get(int(serial))
            if synthetic_entry is not None:
                native_entry = int(synthetic_entry)
            elif int(block.start) in terminal_return_entries:
                native_entry = int(block.start)
        if native_entry is None:
            logger.info(
                "detached snippet capture abstained: target=0x%X "
                "blk%d@0x%X reason=block_without_unique_native_entry",
                int(target_ea),
                int(block.serial),
                int(block.start),
            )
            return False
        synthesized_carrier = synthesized_preserved_carrier_by_source_serial.get(
            int(serial)
        )
        if synthesized_carrier is not None:
            internal_successors.append(int(synthesized_carrier[0]))
            external_successors.append(0)
        for successor_serial in (
            () if synthesized_carrier is not None else block.succset
        ):
            successor = int(successor_serial)
            if successor in included:
                internal_successors.append(successor)
                external_successors.append(0)
                continue
            owned_successor = _transparent_successor_to_included(
                mba,
                successor,
                included,
            )
            if owned_successor is not None:
                internal_successors.append(int(owned_successor))
                external_successors.append(0)
                continue
            successor_block = mba.get_mblock(successor)
            if successor_block is not None and successor_block.head is None:
                if (
                    block.tail is not None
                    and int(block.tail.opcode) == int(ida_hexrays.m_ijmp)
                    and int(block.tail.ea) in preserved_unresolved_transfers
                ):
                    observed_preserved_unresolved_transfers.add(int(block.tail.ea))
                    continue
                successor_native_ea = _unique_block_native_ea(successor_block)
                if (
                    successor_native_ea is None
                    and block.tail is not None
                    and int(block.tail.opcode) == int(ida_hexrays.m_ret)
                ):
                    continue
                if (
                    successor_native_ea is None
                    and block.tail is not None
                    and int(block.tail.opcode) == int(ida_hexrays.m_goto)
                    and int(block.tail.l.t) == int(ida_hexrays.mop_b)
                    and int(block.tail.l.b) == successor
                    and successor == int(mba.qty) - 1
                    and int(block.nsucc()) == 1
                ):
                    lower_synthetic_exit_to_return = True
                    continue
                if (
                    successor_native_ea is None
                    and block.tail is not None
                    and int(native_entry) in terminal_return_entries
                    and int(block.nsucc()) == 1
                ):
                    append_native_exit_return = True
                    continue
            successor_ea = (
                _unique_block_native_ea(successor_block)
                if successor_block is not None
                else None
            )
            if successor_ea is None and block.tail is not None:
                if proven_internal_target_ea is not None:
                    assert proven_internal_target_serial is not None
                    internal_successors.append(proven_internal_target_serial)
                    external_successors.append(0)
                    continue
                successor_ea = _resolver_cut_target_for_synthetic_successor(
                    boundary_ports,
                    int(block.tail.ea),
                )
            if successor_ea is None:
                logger.info(
                    "detached snippet capture abstained: target=0x%X "
                    "source=blk%d@0x%X successor=%s "
                    "source_type=%d tail_opcode=%s tail_ea=%s "
                    "successor_empty=%s "
                    "reason=external_successor_without_unique_native_ea",
                    int(target_ea),
                    int(block.serial),
                    int(block.start),
                    (
                        "missing"
                        if successor_block is None
                        else "blk%d@0x%X"
                        % (
                            int(successor_block.serial),
                            int(successor_block.start),
                        )
                    ),
                    int(block.type),
                    ("missing" if block.tail is None else str(int(block.tail.opcode))),
                    ("missing" if block.tail is None else "0x%X" % int(block.tail.ea)),
                    successor_block is not None and successor_block.head is None,
                )
                logger.info(
                    "detached snippet external-successor source instructions: "
                    "target=0x%X source=blk%d@0x%X instructions=%s",
                    int(target_ea),
                    int(block.serial),
                    int(block.start),
                    [
                        (int(instruction.ea), int(instruction.opcode), str(instruction))
                        for instruction in _instructions(block)
                    ],
                )
                return False
            internal_successors.append(successor)
            external_successors.append(int(successor_ea))

        template_block_type = int(block.type)
        template_block_flags = int(block.flags)
        if synthesized_carrier is not None:
            template_block_type = int(ida_hexrays.BLT_1WAY)
        if proven_internal_target_serial is not None:
            tail = instructions[-1] if instructions else None
            explicit_resolver_fallthrough_indexes = (
                tuple(
                    index
                    for index, (successor, external_ea) in enumerate(
                        zip(internal_successors, external_successors)
                    )
                    if int(external_ea) == int(block.end)
                    and int(external_ea) > 0
                    and int(successor) != int(tail.d.b)
                )
                if tail is not None
                and block.tail is not None
                and int(tail.ea) == int(block.tail.ea)
                and ida_hexrays.is_mcode_jcond(int(tail.opcode))
                and int(tail.d.t) == int(ida_hexrays.mop_b)
                and int(block.nsucc()) == 2
                and len(internal_successors) == 2
                and len(external_successors) == 2
                and int(tail.d.b) in internal_successors
                and int(proven_internal_target_serial) not in internal_successors
                else ()
            )
            if len(explicit_resolver_fallthrough_indexes) == 1:
                fallthrough_index = explicit_resolver_fallthrough_indexes[0]
                replaced_serial = int(internal_successors[fallthrough_index])
                replaced_ea = int(external_successors[fallthrough_index])
                internal_successors[fallthrough_index] = int(
                    proven_internal_target_serial
                )
                external_successors[fallthrough_index] = 0
                logger.info(
                    "detached snippet replaced proven resolver fallthrough: "
                    "target=0x%X source=blk%d@0x%X predicate=0x%X "
                    "resolver_fallthrough=blk%d@0x%X "
                    "semantic_target=blk%d@0x%X",
                    int(target_ea),
                    int(block.serial),
                    int(block.start),
                    int(block.tail.ea),
                    replaced_serial,
                    replaced_ea,
                    int(proven_internal_target_serial),
                    int(proven_internal_target_ea or 0),
                )
            conditional_route_closed = bool(
                tail is not None
                and block.tail is not None
                and int(tail.ea) == int(block.tail.ea)
                and ida_hexrays.is_mcode_jcond(int(tail.opcode))
                and int(tail.d.t) == int(ida_hexrays.mop_b)
                and int(block.nsucc()) == 2
                and len(internal_successors) == 2
                and len(external_successors) == 2
                and len(set(zip(internal_successors, external_successors))) == 2
                and int(proven_internal_target_serial) in internal_successors
                and int(tail.d.b) in internal_successors
            )
            if conditional_route_closed:
                logger.info(
                    "detached snippet preserved proven conditional route: "
                    "target=0x%X source=blk%d@0x%X predicate=0x%X "
                    "proven_target=0x%X successors=%s external=%s",
                    int(target_ea),
                    int(block.serial),
                    int(block.start),
                    int(block.tail.ea),
                    int(proven_internal_target_ea or 0),
                    tuple(
                        "blk%d@0x%X"
                        % (
                            int(successor),
                            int(
                                _unique_block_native_ea(mba.get_mblock(int(successor)))
                                or int(mba.get_mblock(int(successor)).start)
                            ),
                        )
                        for successor in internal_successors
                    ),
                    tuple(external_successors),
                )
            else:
                incompatible_internal_successors = tuple(
                    successor
                    for successor in internal_successors
                    if int(successor) != int(proven_internal_target_serial)
                )
                incompatible_external_successors = tuple(
                    external_ea
                    for external_ea in external_successors
                    if int(external_ea) > 0
                )
                supported_tail = bool(
                    tail is not None
                    and block.tail is not None
                    and int(tail.ea) == int(block.tail.ea)
                    and int(tail.opcode)
                    in {
                        int(ida_hexrays.m_goto),
                        int(ida_hexrays.m_icall),
                        int(ida_hexrays.m_ijmp),
                    }
                )
                if (
                    incompatible_internal_successors
                    or incompatible_external_successors
                    or int(block.nsucc()) > 1
                    or not supported_tail
                ):
                    logger.info(
                        "detached snippet capture abstained: target=0x%X "
                        "source=blk%d@0x%X resolver_ea=0x%X "
                        "proven_target=0x%X internal=%s external=%s "
                        "nsucc=%d opcode=%s reason=resolver_route_shape_conflict",
                        int(target_ea),
                        int(block.serial),
                        int(block.start),
                        int(block.tail.ea),
                        int(proven_internal_target_ea or 0),
                        tuple(
                            "blk%d@0x%X"
                            % (
                                int(successor),
                                int(
                                    _unique_block_native_ea(
                                        mba.get_mblock(int(successor))
                                    )
                                    or int(mba.get_mblock(int(successor)).start)
                                ),
                            )
                            for successor in internal_successors
                        ),
                        tuple(external_successors),
                        int(block.nsucc()),
                        None if tail is None else int(tail.opcode),
                    )
                    return False
                assert tail is not None
                tail.opcode = int(ida_hexrays.m_goto)
                tail.l.make_blkref(int(proven_internal_target_serial))
                tail.r.erase()
                tail.d.erase()
                internal_successors = [int(proven_internal_target_serial)]
                external_successors = [0]
                template_block_type = int(ida_hexrays.BLT_1WAY)
                template_block_flags |= int(ida_hexrays.MBL_GOTO)
        if (
            int(native_entry) in terminal_return_entries
            and not instructions
            and not internal_successors
            and not external_successors
        ):
            terminal_return = ida_hexrays.minsn_t(int(native_entry))
            terminal_return.opcode = int(ida_hexrays.m_ret)
            instructions = (terminal_return,)
            template_block_type = int(ida_hexrays.BLT_STOP)
            logger.info(
                "detached snippet materialized proven empty native return: "
                "target=0x%X source=blk%d@0x%X",
                int(target_ea),
                int(block.serial),
                int(native_entry),
            )
        elif lower_synthetic_exit_to_return:
            terminal_return = ida_hexrays.minsn_t(int(block.tail.ea))
            terminal_return.opcode = int(ida_hexrays.m_ret)
            instructions = (*instructions[:-1], terminal_return)
            template_block_type = int(ida_hexrays.BLT_STOP)
        elif append_native_exit_return:
            terminal_return = ida_hexrays.minsn_t(int(block.tail.ea))
            terminal_return.opcode = int(ida_hexrays.m_ret)
            instructions = (*instructions, terminal_return)
            template_block_type = int(ida_hexrays.BLT_STOP)
            logger.info(
                "detached snippet normalized proven native return: "
                "target=0x%X source=blk%d@0x%X",
                int(target_ea),
                int(block.serial),
                int(native_entry),
            )
        elif (
            block.tail is not None
            and int(block.tail.opcode) == int(ida_hexrays.m_ret)
            and not internal_successors
            and not external_successors
        ):
            # Snippet generation can retain a synthetic exit edge and report
            # the native epilogue as BLT_1WAY even though the block already
            # ends in m_ret.  The edge was discarded above because it has no
            # native owner; keep the real epilogue instructions and normalize
            # only the stale topology label.
            template_block_type = int(ida_hexrays.BLT_STOP)
            logger.info(
                "detached snippet normalized native m_ret block: "
                "target=0x%X source=blk%d@0x%X",
                int(target_ea),
                int(block.serial),
                int(native_entry),
            )
        templates.append(
            DetachedSnippetBlockTemplate(
                source_serial=int(serial),
                native_entry_ea=int(native_entry),
                native_end_ea=int(block.end),
                instructions=instructions,
                block_type=template_block_type,
                block_flags=template_block_flags,
                successor_serials=tuple(internal_successors),
                external_successor_eas=tuple(external_successors),
            )
        )

    for source_serial, (carrier_serial, transfer_ea) in sorted(
        synthesized_preserved_carrier_by_source_serial.items()
    ):
        source = included[source_serial]
        terminal_return = ida_hexrays.minsn_t(int(transfer_ea))
        terminal_return.opcode = int(ida_hexrays.m_ret)
        templates.append(
            DetachedSnippetBlockTemplate(
                source_serial=int(carrier_serial),
                native_entry_ea=int(transfer_ea),
                native_end_ea=int(source.end),
                instructions=(terminal_return,),
                block_type=int(ida_hexrays.BLT_STOP),
                block_flags=int(ida_hexrays.MBL_FAKE),
                successor_serials=(),
                external_successor_eas=(),
            )
        )
        logger.info(
            "detached snippet synthesized preserved native-jump carrier: "
            "target=0x%X source=blk%d@0x%X carrier=blk%d@0x%X",
            int(target_ea),
            int(source.serial),
            int(source.start),
            int(carrier_serial),
            int(transfer_ea),
        )

    owned_instruction_eas = {
        int(instruction.ea)
        for block in included.values()
        for instruction in _instructions(block)
    }
    call_result_carriers = tuple(
        replace(
            fact,
            carrier_ida_stkoff=_normalize_template_ida_stkoff(
                int(function_ea),
                mba,
                int(fact.carrier_ida_stkoff),
            ),
        )
        for fact in capture_call_result_carriers(mba)
        if {
            int(fact.call_ea),
            int(fact.carrier_ea),
            int(fact.branch_ea),
        }.issubset(owned_instruction_eas)
    )
    captured_templates = tuple(templates)
    if (
        int(mba.maturity) == int(ida_hexrays.MMAT_PREOPTIMIZED)
        and owned_entries is not None
    ):
        captured_templates = _backfill_owned_native_entries(
            captured_templates,
            owned_entries=owned_entries,
            owned_ranges=normalized_ranges,
        )
    boundary_split_templates = _split_semantic_target_entry_blocks(
        captured_templates,
        boundary_ports,
        captured_resolver_internal_successor_eas,
    )
    if boundary_split_templates is None:
        logger.info(
            "detached snippet capture abstained: target=0x%X "
            "reason=boundary_target_entry_split_conflict",
            int(target_ea),
        )
        return False
    normalized_templates = (
        _split_nonterminal_raw_call_blocks(boundary_split_templates)
        if int(mba.maturity) == int(ida_hexrays.MMAT_PREOPTIMIZED)
        else boundary_split_templates
    )
    if normalized_templates is None:
        logger.info(
            "detached snippet capture abstained: target=0x%X "
            "reason=raw_call_split_without_native_anchor",
            int(target_ea),
        )
        return False
    if stack_map:
        logger.info(
            "detached snippet capture stack identities: target=0x%X "
            "raw=%s stable=%s instruction=%s",
            int(target_ea),
            sorted(stack_map.items()),
            sorted(
                (source_vd, sorted(ida_offsets))
                for source_vd, ida_offsets in stable_identities_by_vd.items()
            ),
            sorted(
                (instruction_ea, source_vd, ida_offset)
                for (
                    instruction_ea,
                    source_vd,
                ), ida_offset in instruction_stack_map.items()
            ),
        )
    template_boundary_ports = _capture_template_boundary_ports(
        normalized_templates,
        boundary_ports,
        normalized_ranges,
    )
    if template_boundary_ports is None:
        return False
    exact_root_instruction_serials = tuple(
        int(block.source_serial)
        for block in normalized_templates
        if any(
            int(instruction.ea) == int(target_ea) for instruction in block.instructions
        )
    )
    normalized_serials = {int(block.source_serial) for block in normalized_templates}
    normalized_root_source_serial = (
        int(exact_root_instruction_serials[0])
        if len(exact_root_instruction_serials) == 1
        else (
            int(root_source_serial)
            if int(root_source_serial) in normalized_serials
            else None
        )
    )
    if normalized_root_source_serial is None:
        logger.info(
            "detached snippet capture abstained: target=0x%X "
            "reason=normalized_root_missing",
            int(target_ea),
        )
        return False
    if observed_preserved_unresolved_transfers != preserved_unresolved_transfers:
        logger.info(
            "detached snippet capture abstained: target=0x%X "
            "reason=preserved_unresolved_transfer_mismatch expected=%s observed=%s",
            int(target_ea),
            tuple(hex(ea) for ea in sorted(preserved_unresolved_transfers)),
            tuple(hex(ea) for ea in sorted(observed_preserved_unresolved_transfers)),
        )
        return False
    template_cache[(int(function_ea), int(target_ea))] = DetachedSnippetTemplate(
        function_ea=int(function_ea),
        target_ea=int(target_ea),
        maturity=int(mba.maturity),
        root_source_serial=int(normalized_root_source_serial),
        blocks=normalized_templates,
        stack_vd_to_ida=tuple(sorted(stack_map.items())),
        owned_ranges=normalized_ranges,
        call_result_carriers=call_result_carriers,
        stable_stack_vd_to_ida=tuple(
            sorted(
                (source_vd, next(iter(ida_offsets)))
                for source_vd, ida_offsets in stable_identities_by_vd.items()
                if len(ida_offsets) == 1
            )
        ),
        boundary_ports=template_boundary_ports,
        instruction_stack_vd_to_ida=tuple(
            sorted(
                (instruction_ea, source_vd, ida_offset)
                for (
                    instruction_ea,
                    source_vd,
                ), ida_offset in instruction_stack_map.items()
            )
        ),
        direct_call_stack_pointer_deltas=_direct_call_relative_stack_points(
            normalized_templates
        ),
    )
    key = int(function_ea)
    _DETACHED_SNIPPET_GENERATIONS[key] = _DETACHED_SNIPPET_GENERATIONS.get(key, 0) + 1
    return True


def capture_detached_snippet_template(
    function_ea: int,
    target_ea: int,
    mba: object,
    ranges: tuple[tuple[int, int], ...],
    *,
    boundary_ports: (
        DetachedSnippetBoundaryPorts
        | tuple[
            DetachedSnippetDirectBoundaryPort | DetachedSnippetConditionalBoundaryPort,
            ...,
        ]
    ) = (),
    owned_block_entry_eas: Collection[int] | None = None,
    additional_owned_block_entry_eas: Collection[int] | None = None,
    terminal_return_entry_eas: Collection[int] = (),
    native_stack_frame_offsets_by_ea: Mapping[int, tuple[int, ...]] | None = None,
    authoritative_stack_frame_offsets_by_ea: (
        Mapping[int, tuple[int, ...]] | None
    ) = None,
) -> bool:
    """Cache one LOCOPT template used for missing detached handlers."""
    normalized_boundary_ports = _normalize_capture_boundary_ports(boundary_ports)
    if normalized_boundary_ports is None:
        return False
    return _capture_detached_snippet_template(
        function_ea,
        target_ea,
        mba,
        ranges,
        _DETACHED_SNIPPET_TEMPLATES,
        normalized_boundary_ports,
        owned_block_entry_eas,
        additional_owned_block_entry_eas,
        terminal_return_entry_eas,
        {},
        (
            {}
            if native_stack_frame_offsets_by_ea is None
            else native_stack_frame_offsets_by_ea
        ),
        (
            {}
            if authoritative_stack_frame_offsets_by_ea is None
            else authoritative_stack_frame_offsets_by_ea
        ),
        (),
    )


def capture_preopt_union_snippet_template(
    function_ea: int,
    target_ea: int,
    mba: object,
    ranges: tuple[tuple[int, int], ...],
    *,
    boundary_ports: (
        DetachedSnippetBoundaryPorts
        | tuple[
            DetachedSnippetDirectBoundaryPort | DetachedSnippetConditionalBoundaryPort,
            ...,
        ]
    ) = (),
    owned_block_entry_eas: Collection[int] | None = None,
    additional_owned_block_entry_eas: Collection[int] | None = None,
    terminal_return_entry_eas: Collection[int] = (),
    resolver_proven_internal_successor_eas: Mapping[int, int] | None = None,
    native_stack_frame_offsets_by_ea: Mapping[int, tuple[int, ...]] | None = None,
    authoritative_stack_frame_offsets_by_ea: (
        Mapping[int, tuple[int, ...]] | None
    ) = None,
) -> bool:
    """Cache one PREOPT union without replacing the legacy fallback."""
    if int(mba.maturity) != int(ida_hexrays.MMAT_PREOPTIMIZED):
        return False
    normalized_boundary_ports = _normalize_capture_boundary_ports(boundary_ports)
    if normalized_boundary_ports is None:
        return False
    normalized_ranges = tuple(
        (int(start_ea), int(end_ea))
        for start_ea, end_ea in ranges
        if int(start_ea) < int(end_ea)
    )
    range_split_entries = {
        int(native_entry)
        for serial in range(int(mba.qty))
        for block in (mba.get_mblock(serial),)
        for native_eas in (_block_native_eas(block),)
        for native_entry in (_unique_block_native_ea(block),)
        if native_entry is not None
        and native_eas
        and all(_ea_in_ranges(ea, normalized_ranges) for ea in native_eas)
    }
    range_split_entries.update(
        int(entry_ea) for entry_ea in additional_owned_block_entry_eas or ()
    )
    return _capture_detached_snippet_template(
        function_ea,
        target_ea,
        mba,
        ranges,
        _PREOPT_UNION_SNIPPET_TEMPLATES,
        normalized_boundary_ports,
        owned_block_entry_eas,
        range_split_entries,
        terminal_return_entry_eas,
        (
            {}
            if resolver_proven_internal_successor_eas is None
            else resolver_proven_internal_successor_eas
        ),
        (
            {}
            if native_stack_frame_offsets_by_ea is None
            else native_stack_frame_offsets_by_ea
        ),
        (
            {}
            if authoritative_stack_frame_offsets_by_ea is None
            else authoritative_stack_frame_offsets_by_ea
        ),
        (),
    )


def capture_generated_reference_snippet_template(
    function_ea: int,
    target_ea: int,
    mba: object,
    ranges: tuple[tuple[int, int], ...],
    *,
    boundary_ranges: tuple[tuple[int, int], ...] = (),
    boundary_exit_eas: Collection[int] = (),
    owned_block_entry_eas: Collection[int],
    direct_boundary_routes: Collection[tuple[int, int, int]],
    preserved_unresolved_transfer_exits: Mapping[int, Collection[int]],
) -> bool:
    """Cache one target-rooted PREOPT body for GENERATED publication.

    This authority is intentionally separate from the broad PREOPT-union
    cache.  A bounded GENERATED reference plan can require multiple
    target-rooted translations of overlapping native bytes; replacing the
    broad cache would make the older publication path depend on checksum-local
    evidence.
    """
    if int(mba.maturity) != int(ida_hexrays.MMAT_PREOPTIMIZED):
        return False
    normalized_ranges = tuple(
        (int(start_ea), int(end_ea))
        for start_ea, end_ea in ranges
        if int(start_ea) < int(end_ea)
    )
    normalized_boundary_ranges = tuple(
        (int(start_ea), int(end_ea))
        for start_ea, end_ea in boundary_ranges
        if int(start_ea) < int(end_ea)
    )
    capture_ranges = (*normalized_ranges, *normalized_boundary_ranges)
    range_split_entries = {
        int(native_entry)
        for serial in range(int(mba.qty))
        for block in (mba.get_mblock(serial),)
        for native_eas in (_block_native_eas(block),)
        for native_entry in (_unique_block_native_ea(block),)
        if native_entry is not None
        and native_eas
        and all(_ea_in_ranges(ea, capture_ranges) for ea in native_eas)
    }
    direct_ports = tuple(
        make_resolver_cut_boundary_port(
            source_block_ea=int(source_block_ea),
            source_instruction_ea=int(source_instruction_ea),
            target_ea=int(route_target_ea),
            source_owner=DetachedSnippetBoundaryPortOwner.IMPORTED,
            target_owner=DetachedSnippetBoundaryPortOwner.LIVE,
            provenance="generated_reference_typed_boundary",
        )
        for source_block_ea, source_instruction_ea, route_target_ea in direct_boundary_routes
    )
    boundary_ports = normalize_detached_snippet_boundary_ports(direct_ports, ())
    normalized_preserved_transfer_exits = {
        int(transfer_ea): tuple(
            sorted({int(exit_ea) for exit_ea in exit_eas if int(exit_ea) > 0})
        )
        for transfer_ea, exit_eas in preserved_unresolved_transfer_exits.items()
        if int(transfer_ea) > 0
    }
    if len(normalized_preserved_transfer_exits) != len(
        preserved_unresolved_transfer_exits
    ):
        return False
    captured = _capture_detached_snippet_template(
        int(function_ea),
        int(target_ea),
        mba,
        capture_ranges,
        _GENERATED_REFERENCE_SNIPPET_TEMPLATES,
        boundary_ports,
        tuple(int(ea) for ea in owned_block_entry_eas),
        range_split_entries,
        (),
        {},
        {},
        {},
        normalized_preserved_transfer_exits,
    )
    if not captured:
        return False
    key = (int(function_ea), int(target_ea))
    template = _GENERATED_REFERENCE_SNIPPET_TEMPLATES[key]
    normalized_boundary_exit_eas = tuple(
        sorted({int(ea) for ea in boundary_exit_eas if int(ea) > 0})
    )
    preserved_transfer_eas = set(normalized_preserved_transfer_exits)
    normalized_blocks: list[DetachedSnippetBlockTemplate] = []
    for block in template.blocks:
        tail = block.instructions[-1] if block.instructions else None
        if tail is None or int(tail.opcode) != int(ida_hexrays.m_ret):
            normalized_blocks.append(block)
            continue
        if int(block.native_entry_ea) in preserved_transfer_eas:
            transfer_exits = normalized_preserved_transfer_exits.get(
                int(block.native_entry_ea)
            )
            if transfer_exits is None:
                return False
            normalized_blocks.append(
                replace(
                    block,
                    external_successor_eas=transfer_exits,
                )
            )
            continue
        matches = tuple(
            ea
            for ea in normalized_boundary_exit_eas
            if int(block.native_end_ea) == int(ea)
        )
        if not matches and len(normalized_boundary_exit_eas) == 1:
            matches = normalized_boundary_exit_eas
        if len(matches) != 1:
            return False
        normalized_blocks.append(
            replace(block, external_successor_eas=(int(matches[0]),))
        )
    _GENERATED_REFERENCE_SNIPPET_TEMPLATES[key] = replace(
        template,
        blocks=tuple(normalized_blocks),
        owned_ranges=normalized_ranges,
        boundary_ports=DetachedSnippetBoundaryPorts((), ()),
    )
    return True


def bind_preopt_union_snippet_boundary_ports(
    function_ea: int,
    target_ea: int,
    boundary_ports: (
        DetachedSnippetBoundaryPorts
        | tuple[
            DetachedSnippetDirectBoundaryPort | DetachedSnippetConditionalBoundaryPort,
            ...,
        ]
    ),
) -> bool:
    """Bind live boundary evidence to an already captured PREOPT source.

    Resolver byte delivery can make detached native bodies disappear from a
    later isolated MBA.  The source template is therefore allowed to be
    captured before byte delivery, while live/imported ownership is bound only
    after the first top-level MBA supplies the current boundary evidence.
    """
    key = (int(function_ea), int(target_ea))
    template = _PREOPT_UNION_SNIPPET_TEMPLATES.get(key)
    if template is None:
        return False
    normalized = _normalize_capture_boundary_ports(boundary_ports)
    if normalized is None:
        return False
    logger.info(
        "PREOPT union boundary bind topology: target=0x%X rows=%s",
        int(target_ea),
        [
            (
                f"0x{int(port.source_block_ea):X}",
                f"0x{int(port.predicate_ea):X}",
                [
                    (
                        int(block.source_serial),
                        f"0x{int(block.native_entry_ea):X}",
                        tuple(
                            (f"0x{int(instruction.ea):X}", int(instruction.opcode))
                            for instruction in block.instructions
                            if int(instruction.ea) == int(port.predicate_ea)
                        ),
                    )
                    for block in template.blocks
                    if int(block.native_entry_ea) == int(port.source_block_ea)
                    or any(
                        int(instruction.ea) == int(port.predicate_ea)
                        for instruction in block.instructions
                    )
                ],
            )
            for port in normalized.conditional
        ],
    )
    bound = _capture_template_boundary_ports(
        template.blocks,
        normalized,
        template.owned_ranges,
    )
    if bound is None:
        return False
    if bound == template.boundary_ports:
        return True
    _PREOPT_UNION_SNIPPET_TEMPLATES[key] = replace(
        template,
        boundary_ports=bound,
    )
    generation_key = int(function_ea)
    _DETACHED_SNIPPET_GENERATIONS[generation_key] = (
        _DETACHED_SNIPPET_GENERATIONS.get(generation_key, 0) + 1
    )
    return True


def capture_detached_replacement_snippet_template(
    function_ea: int,
    target_ea: int,
    mba: object,
    ranges: tuple[tuple[int, int], ...],
    *,
    boundary_ports: (
        DetachedSnippetBoundaryPorts
        | tuple[
            DetachedSnippetDirectBoundaryPort | DetachedSnippetConditionalBoundaryPort,
            ...,
        ]
    ) = (),
    owned_block_entry_eas: Collection[int] | None = None,
    additional_owned_block_entry_eas: Collection[int] | None = None,
    terminal_return_entry_eas: Collection[int] = (),
    native_stack_frame_offsets_by_ea: Mapping[int, tuple[int, ...]] | None = None,
    authoritative_stack_frame_offsets_by_ea: (
        Mapping[int, tuple[int, ...]] | None
    ) = None,
) -> bool:
    """Cache one CALLS template whose detached conditional arm must survive."""
    normalized_boundary_ports = _normalize_capture_boundary_ports(boundary_ports)
    if normalized_boundary_ports is None:
        return False
    return _capture_detached_snippet_template(
        function_ea,
        target_ea,
        mba,
        ranges,
        _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES,
        normalized_boundary_ports,
        owned_block_entry_eas,
        additional_owned_block_entry_eas,
        terminal_return_entry_eas,
        {},
        (
            {}
            if native_stack_frame_offsets_by_ea is None
            else native_stack_frame_offsets_by_ea
        ),
        (
            {}
            if authoritative_stack_frame_offsets_by_ea is None
            else authoritative_stack_frame_offsets_by_ea
        ),
        (),
    )


def detached_snippet_template_generation(function_ea: int) -> int:
    """Return the cache epoch used to retry a fresh top-level LOCOPT MBA."""
    return int(_DETACHED_SNIPPET_GENERATIONS.get(int(function_ea), 0))


def has_detached_snippet_template(function_ea: int, target_ea: int) -> bool:
    """Return whether one exact native target already owns a cached template."""
    return (int(function_ea), int(target_ea)) in _DETACHED_SNIPPET_TEMPLATES


def has_preopt_union_snippet_template(function_ea: int, target_ea: int) -> bool:
    """Return whether the dedicated PREOPT union cache owns this key."""
    return (
        int(function_ea),
        int(target_ea),
    ) in _PREOPT_UNION_SNIPPET_TEMPLATES


def has_detached_replacement_snippet_template(
    function_ea: int,
    target_ea: int,
) -> bool:
    """Return whether one CALLS replacement template is cached."""
    return (
        int(function_ea),
        int(target_ea),
    ) in _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES


def detached_snippet_template_block_eas(
    function_ea: int,
    target_ea: int,
) -> tuple[int, ...]:
    """Return stable native anchors for every owned block in one template."""
    template = _DETACHED_SNIPPET_TEMPLATES.get((int(function_ea), int(target_ea)))
    if template is None:
        return ()
    return tuple(sorted({int(block.native_entry_ea) for block in template.blocks}))


def detached_snippet_template_stack_map(
    function_ea: int,
    target_ea: int,
) -> tuple[tuple[int, int], ...]:
    """Return snippet VD -> stable IDA-frame stack identities for diagnostics."""
    template = _DETACHED_SNIPPET_TEMPLATES.get((int(function_ea), int(target_ea)))
    return () if template is None else template.stack_vd_to_ida


def detached_callinfo_template_eas(function_ea: int) -> tuple[int, ...]:
    """Return native call EAs with unique route-scoped CALLS authority."""
    function_key = int(function_ea)
    return tuple(
        sorted(
            call_ea
            for profile_ea, call_ea in _DETACHED_CALLINFO_TEMPLATES
            if int(profile_ea) == function_key
            and (function_key, int(call_ea)) not in _DETACHED_CALLINFO_CONFLICTS
        )
    )


def _direct_call_relative_stack_points(
    blocks: Collection[DetachedSnippetBlockTemplate],
) -> tuple[tuple[int, int], ...]:
    """Recover route-local SP deltas for direct calls with raw pushes.

    A detached range has no proven function-entry path, so IDA can report a
    stale zero function SPD at the call.  The raw PREOPT block still preserves
    its outgoing ``m_push`` operations.  Their total width is the exact stack
    depth call analysis needs relative to the detached route entry.
    """
    deltas_by_call: dict[int, set[int]] = {}
    for block in blocks:
        pushed_bytes = 0
        for instruction in block.instructions:
            opcode = int(instruction.opcode)
            if opcode == int(ida_hexrays.m_push):
                width = int(instruction.l.size)
                if width <= 0:
                    pushed_bytes = 0
                    continue
                pushed_bytes += width
                continue
            if opcode not in {
                int(ida_hexrays.m_call),
                int(ida_hexrays.m_icall),
            }:
                continue
            if (
                opcode == int(ida_hexrays.m_call)
                and int(instruction.l.t) == int(ida_hexrays.mop_v)
                and pushed_bytes > 0
            ):
                deltas_by_call.setdefault(int(instruction.ea), set()).add(-pushed_bytes)
            pushed_bytes = 0
    return tuple(
        sorted(
            (call_ea, next(iter(deltas)))
            for call_ea, deltas in deltas_by_call.items()
            if len(deltas) == 1
        )
    )


def detached_preopt_call_stack_points(
    function_ea: int,
) -> tuple[tuple[int, int], ...]:
    """Return unambiguous native call EAs and detached-route SP deltas."""
    deltas_by_call: dict[int, set[int]] = {}
    for (owner_ea, _target_ea), template in _PREOPT_UNION_SNIPPET_TEMPLATES.items():
        if int(owner_ea) != int(function_ea):
            continue
        for call_ea, stack_pointer_delta in template.direct_call_stack_pointer_deltas:
            deltas_by_call.setdefault(int(call_ea), set()).add(int(stack_pointer_delta))
    return tuple(
        sorted(
            (call_ea, next(iter(deltas)))
            for call_ea, deltas in deltas_by_call.items()
            if len(deltas) == 1
        )
    )


def _instruction_tree(instruction: object) -> tuple[object, ...]:
    """Return one instruction and every nested ``mop_d`` instruction."""
    pending = [instruction]
    result: list[object] = []
    while pending:
        current = pending.pop()
        result.append(current)
        for operand in _instruction_operands(current):
            if int(operand.t) == int(ida_hexrays.mop_d):
                pending.append(operand.d)
    return tuple(result)


_MBA_INDEPENDENT_CALLINFO_OPERAND_TYPES = frozenset(
    {
        int(ida_hexrays.mop_z),
        int(ida_hexrays.mop_n),
        int(ida_hexrays.mop_v),
        int(ida_hexrays.mop_d),
    }
)


def _callinfo_argument_is_mba_independent(argument: object) -> bool:
    """Accept only expressions whose copied operands own no source MBA state."""
    return all(
        int(operand.t) in _MBA_INDEPENDENT_CALLINFO_OPERAND_TYPES
        for operand in _walk_operand_tree(argument)
    )


def _callinfo_stack_span(callinfo: object) -> int | None:
    span = int(callinfo.stkargs_top) - int(callinfo.call_spd)
    return span if span >= 0 else None


def _callinfo_templates_equivalent(first: object, second: object) -> bool:
    if int(first.opcode) != int(second.opcode):
        return False
    if not first.l.equal_mops(second.l, int(ida_hexrays.EQ_IGNSIZE)):
        return False
    if not first.d.equal_mops(second.d, int(ida_hexrays.EQ_IGNSIZE)):
        return False
    return _callinfo_stack_span(first.d.f) == _callinfo_stack_span(second.d.f)


def capture_detached_callinfo_templates(
    function_ea: int,
    calls_mba: object,
) -> tuple[int, ...]:
    """Merge route-scoped CALLS authority by exact native call EA.

    No CALLS topology is imported.  Each retained instruction is a deep clone
    whose arguments are composed only from constants, globals, and nested pure
    expressions.  Source-MBA stack/local/register operands abstain because
    their storage identity is not portable across an isolated snippet MBA.
    Conflicting observations permanently suppress that call EA for the cache
    epoch instead of selecting one route arbitrarily.
    """
    if int(calls_mba.maturity) != int(ida_hexrays.MMAT_CALLS):
        return ()
    function_key = int(function_ea)
    captured: set[int] = set()
    observed: set[int] = set()
    call_opcodes = {
        int(ida_hexrays.m_call),
        int(ida_hexrays.m_icall),
    }
    for serial in range(int(calls_mba.qty)):
        block = calls_mba.get_mblock(serial)
        for owner in _instructions(block):
            for instruction in _instruction_tree(owner):
                if (
                    int(instruction.opcode) not in call_opcodes
                    or int(instruction.d.t) != int(ida_hexrays.mop_f)
                    or _callinfo_stack_span(instruction.d.f) is None
                    or not all(
                        _callinfo_argument_is_mba_independent(argument)
                        for argument in instruction.d.f.args
                    )
                ):
                    continue
                call_ea = int(instruction.ea)
                key = (function_key, call_ea)
                if call_ea in observed:
                    _DETACHED_CALLINFO_TEMPLATES.pop(key, None)
                    _DETACHED_CALLINFO_CONFLICTS.add(key)
                    captured.discard(call_ea)
                    continue
                observed.add(call_ea)
                if key in _DETACHED_CALLINFO_CONFLICTS:
                    continue
                candidate = ida_hexrays.minsn_t(instruction)
                existing = _DETACHED_CALLINFO_TEMPLATES.get(key)
                if existing is not None and not _callinfo_templates_equivalent(
                    existing,
                    candidate,
                ):
                    _DETACHED_CALLINFO_TEMPLATES.pop(key, None)
                    _DETACHED_CALLINFO_CONFLICTS.add(key)
                    captured.discard(call_ea)
                    logger.info(
                        "detached callinfo template abstained: func=0x%X "
                        "call=0x%X reason=conflicting_route_templates",
                        function_key,
                        call_ea,
                    )
                    continue
                if existing is None:
                    _DETACHED_CALLINFO_TEMPLATES[key] = candidate
                captured.add(call_ea)
    return tuple(sorted(captured))


def prepare_detached_callinfo_template(
    function_ea: int,
    native_call_ea: int,
    raw_call: object,
    destination_mba: object,
    *,
    copy_callinfo: Callable[[object, object], bool],
) -> object | None:
    """Clone one exact route CALLS template into the destination stack space."""
    key = (int(function_ea), int(native_call_ea))
    if key in _DETACHED_CALLINFO_CONFLICTS:
        return None
    template = _DETACHED_CALLINFO_TEMPLATES.get(key)
    if template is None:
        return None
    if int(raw_call.opcode) != int(template.opcode) or not raw_call.l.equal_mops(
        template.l,
        int(ida_hexrays.EQ_IGNSIZE),
    ):
        return None
    source_callinfo = template.d.f
    stack_span = _callinfo_stack_span(source_callinfo)
    if stack_span is None:
        return None
    prepared = ida_hexrays.mcallinfo_t()
    try:
        copied = bool(copy_callinfo(prepared, source_callinfo))
    except Exception:
        logger.debug(
            "detached callinfo copy failed: func=0x%X call=0x%X",
            int(function_ea),
            int(native_call_ea),
            exc_info=True,
        )
        return None
    if not copied or len(prepared.args) != len(source_callinfo.args):
        return None
    # Hex-Rays stack coordinates are nonnegative VD offsets.  Native IDA
    # stack offset zero maps to ``tmpstk_size`` in that coordinate system;
    # preserve the analyzed outgoing-argument span relative to that top.
    destination_top = int(destination_mba.stkoff_ida2vd(0))
    prepared.stkargs_top = destination_top
    prepared.call_spd = destination_top - int(stack_span)
    return prepared


@dataclass(frozen=True, slots=True)
class DetachedCallCompanionValidation:
    """Native-EA proof that PREOPT and CALLS call sites correspond exactly."""

    accepted: bool
    call_eas: tuple[int, ...] = ()
    reason: str | None = None
    mismatch_ea: int | None = None


@dataclass(frozen=True, slots=True)
class DetachedSnippetCompanionCaptureResult:
    """Atomic publication result for one PREOPT/CALLS template pair."""

    captured: bool
    replacement_required: bool
    call_eas: tuple[int, ...] = ()
    observed_call_eas: tuple[int, ...] = ()
    reason: str | None = None
    mismatch_ea: int | None = None


@dataclass(frozen=True, slots=True)
class _DetachedCallSignature:
    opcode: int
    direct_callee_ea: int | None
    has_arglist: bool


def _detached_call_signatures(
    mba: object,
) -> tuple[dict[int, _DetachedCallSignature], int | None]:
    signatures: dict[int, _DetachedCallSignature] = {}
    call_opcodes = {
        int(ida_hexrays.m_call),
        int(ida_hexrays.m_icall),
    }
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        for owner in _instructions(block):
            for instruction in _instruction_tree(owner):
                opcode = int(instruction.opcode)
                if opcode not in call_opcodes:
                    continue
                call_ea = int(instruction.ea)
                if call_ea in signatures:
                    return signatures, call_ea
                signatures[call_ea] = _DetachedCallSignature(
                    opcode=opcode,
                    direct_callee_ea=(
                        int(instruction.l.g)
                        if opcode == int(ida_hexrays.m_call)
                        and int(instruction.l.t) == int(ida_hexrays.mop_v)
                        else None
                    ),
                    has_arglist=(int(instruction.d.t) == int(ida_hexrays.mop_f)),
                )
    return signatures, None


def detached_snippet_mba_has_calls(mba: object) -> bool:
    """Return whether any top-level or nested microinstruction is a call."""
    signatures, duplicate_ea = _detached_call_signatures(mba)
    return bool(signatures) or duplicate_ea is not None


def validate_detached_call_companion(
    preopt_mba: object,
    calls_mba: object,
) -> DetachedCallCompanionValidation:
    """Match complete CALLS authority to raw PREOPT calls by native EA."""
    if int(preopt_mba.maturity) != int(ida_hexrays.MMAT_PREOPTIMIZED):
        return DetachedCallCompanionValidation(
            accepted=False,
            reason="preopt_maturity_mismatch",
        )
    if int(calls_mba.maturity) != int(ida_hexrays.MMAT_CALLS):
        return DetachedCallCompanionValidation(
            accepted=False,
            reason="calls_maturity_mismatch",
        )

    preopt, duplicate_ea = _detached_call_signatures(preopt_mba)
    if duplicate_ea is not None:
        return DetachedCallCompanionValidation(
            accepted=False,
            call_eas=tuple(sorted(preopt)),
            reason="preopt_duplicate_call_ea",
            mismatch_ea=int(duplicate_ea),
        )
    calls, duplicate_ea = _detached_call_signatures(calls_mba)
    if duplicate_ea is not None:
        return DetachedCallCompanionValidation(
            accepted=False,
            call_eas=tuple(sorted(preopt)),
            reason="calls_duplicate_call_ea",
            mismatch_ea=int(duplicate_ea),
        )

    preopt_eas = frozenset(preopt)
    calls_eas = frozenset(calls)
    if preopt_eas != calls_eas:
        return DetachedCallCompanionValidation(
            accepted=False,
            call_eas=tuple(sorted(preopt_eas)),
            reason="call_ea_set_mismatch",
            mismatch_ea=min(preopt_eas.symmetric_difference(calls_eas)),
        )

    for call_ea in sorted(preopt_eas):
        raw = preopt[call_ea]
        analyzed = calls[call_ea]
        if raw.opcode != analyzed.opcode:
            return DetachedCallCompanionValidation(
                accepted=False,
                call_eas=tuple(sorted(preopt_eas)),
                reason="call_opcode_mismatch",
                mismatch_ea=int(call_ea),
            )
        if raw.direct_callee_ea != analyzed.direct_callee_ea:
            return DetachedCallCompanionValidation(
                accepted=False,
                call_eas=tuple(sorted(preopt_eas)),
                reason="direct_callee_mismatch",
                mismatch_ea=int(call_ea),
            )
        if not analyzed.has_arglist:
            return DetachedCallCompanionValidation(
                accepted=False,
                call_eas=tuple(sorted(preopt_eas)),
                reason="analyzed_arglist_missing",
                mismatch_ea=int(call_ea),
            )
    return DetachedCallCompanionValidation(
        accepted=True,
        call_eas=tuple(sorted(preopt_eas)),
    )


def _template_call_signatures_in_range(
    template: DetachedSnippetTemplate,
    native_range: tuple[int, int],
) -> tuple[dict[int, _DetachedCallSignature], int | None]:
    """Return exact calls owned by one PREOPT-union native component."""
    start_ea, end_ea = map(int, native_range)
    signatures: dict[int, _DetachedCallSignature] = {}
    for block in template.blocks:
        for owner in block.instructions:
            for instruction in _instruction_tree(owner):
                opcode = int(instruction.opcode)
                call_ea = int(instruction.ea)
                if (
                    opcode
                    not in {
                        int(ida_hexrays.m_call),
                        int(ida_hexrays.m_icall),
                    }
                    or not start_ea <= call_ea < end_ea
                ):
                    continue
                if call_ea in signatures:
                    return signatures, call_ea
                signatures[call_ea] = _DetachedCallSignature(
                    opcode=opcode,
                    direct_callee_ea=(
                        int(instruction.l.g)
                        if opcode == int(ida_hexrays.m_call)
                        and int(instruction.l.t) == int(ida_hexrays.mop_v)
                        else None
                    ),
                    has_arglist=(int(instruction.d.t) == int(ida_hexrays.mop_f)),
                )
    return signatures, None


def _mba_call_signatures_in_range(
    mba: object,
    native_range: tuple[int, int],
) -> tuple[dict[int, _DetachedCallSignature], int | None]:
    """Return analyzed calls whose stable native EAs belong to one component."""
    start_ea, end_ea = map(int, native_range)
    signatures: dict[int, _DetachedCallSignature] = {}
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        for owner in _instructions(block):
            for instruction in _instruction_tree(owner):
                opcode = int(instruction.opcode)
                call_ea = int(instruction.ea)
                if (
                    opcode
                    not in {
                        int(ida_hexrays.m_call),
                        int(ida_hexrays.m_icall),
                    }
                    or not start_ea <= call_ea < end_ea
                ):
                    continue
                if call_ea in signatures:
                    return signatures, call_ea
                signatures[call_ea] = _DetachedCallSignature(
                    opcode=opcode,
                    direct_callee_ea=(
                        int(instruction.l.g)
                        if opcode == int(ida_hexrays.m_call)
                        and int(instruction.l.t) == int(ida_hexrays.mop_v)
                        else None
                    ),
                    has_arglist=(int(instruction.d.t) == int(ida_hexrays.mop_f)),
                )
    return signatures, None


def capture_preopt_union_call_companion_template(
    function_ea: int,
    union_target_ea: int,
    component_target_ea: int,
    calls_mba: object,
    native_range: tuple[int, int],
    *,
    calls_native_ranges: tuple[tuple[int, int], ...],
    owned_block_entry_eas: Collection[int] | None = None,
    native_stack_frame_offsets_by_ea: Mapping[int, tuple[int, ...]] | None = None,
) -> DetachedSnippetCompanionCaptureResult:
    """Cache CALLS authority only when it matches the pristine union exactly.

    Regenerating the same component at PREOPT is not an authority check:
    isolated generation can classify a resolver exit as a tail call.  The
    pristine union is the frontend-normalization source, so its exact native
    call-EA inventory is matched against the detached CALLS component instead.
    """
    function_key = int(function_ea)
    union_key = (function_key, int(union_target_ea))
    raw_template = _PREOPT_UNION_SNIPPET_TEMPLATES.get(union_key)
    if raw_template is None:
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            reason="preopt_union_template_missing",
        )
    if int(calls_mba.maturity) != int(ida_hexrays.MMAT_CALLS):
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            reason="calls_maturity_mismatch",
        )
    normalized_range = (int(native_range[0]), int(native_range[1]))
    if (
        normalized_range[0] <= 0
        or normalized_range[1] <= normalized_range[0]
        or not normalized_range[0] <= int(component_target_ea) < normalized_range[1]
    ):
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            reason="component_range_invalid",
        )
    normalized_calls_ranges = tuple(
        sorted((int(start_ea), int(end_ea)) for start_ea, end_ea in calls_native_ranges)
    )
    if (
        not normalized_calls_ranges
        or any(
            start_ea < normalized_range[0]
            or end_ea > normalized_range[1]
            or end_ea <= start_ea
            for start_ea, end_ea in normalized_calls_ranges
        )
        or any(
            previous_end_ea > next_start_ea
            for (_, previous_end_ea), (next_start_ea, _) in zip(
                normalized_calls_ranges,
                normalized_calls_ranges[1:],
            )
        )
        or not _ea_in_ranges(
            int(component_target_ea),
            normalized_calls_ranges,
        )
    ):
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            reason="calls_component_ranges_invalid",
        )

    raw_calls, raw_duplicate = _template_call_signatures_in_range(
        raw_template,
        normalized_range,
    )
    call_eas = tuple(sorted(raw_calls))
    if raw_duplicate is not None:
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            call_eas=call_eas,
            reason="preopt_union_duplicate_call_ea",
            mismatch_ea=int(raw_duplicate),
        )
    if not raw_calls:
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=False,
            reason="preopt_union_call_inventory_empty",
        )
    analyzed_calls, analyzed_duplicate = _mba_call_signatures_in_range(
        calls_mba,
        normalized_range,
    )
    observed_call_eas = tuple(sorted(analyzed_calls))
    if analyzed_duplicate is not None:
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            call_eas=call_eas,
            observed_call_eas=observed_call_eas,
            reason="calls_duplicate_call_ea",
            mismatch_ea=int(analyzed_duplicate),
        )
    if frozenset(raw_calls) != frozenset(analyzed_calls):
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            call_eas=call_eas,
            observed_call_eas=observed_call_eas,
            reason="call_ea_set_mismatch",
            mismatch_ea=min(frozenset(raw_calls).symmetric_difference(analyzed_calls)),
        )
    for call_ea in call_eas:
        raw = raw_calls[call_ea]
        analyzed = analyzed_calls[call_ea]
        if raw.opcode != analyzed.opcode:
            return DetachedSnippetCompanionCaptureResult(
                captured=False,
                replacement_required=True,
                call_eas=call_eas,
                observed_call_eas=observed_call_eas,
                reason="call_opcode_mismatch",
                mismatch_ea=int(call_ea),
            )
        if raw.direct_callee_ea != analyzed.direct_callee_ea:
            return DetachedSnippetCompanionCaptureResult(
                captured=False,
                replacement_required=True,
                call_eas=call_eas,
                observed_call_eas=observed_call_eas,
                reason="direct_callee_mismatch",
                mismatch_ea=int(call_ea),
            )
        if not analyzed.has_arglist:
            return DetachedSnippetCompanionCaptureResult(
                captured=False,
                replacement_required=True,
                call_eas=call_eas,
                observed_call_eas=observed_call_eas,
                reason="analyzed_arglist_missing",
                mismatch_ea=int(call_ea),
            )

    replacement_key = (function_key, int(component_target_ea))
    missing = object()
    previous = _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES.get(
        replacement_key,
        missing,
    )
    if not capture_detached_replacement_snippet_template(
        function_key,
        int(component_target_ea),
        calls_mba,
        normalized_calls_ranges,
        owned_block_entry_eas=owned_block_entry_eas,
        native_stack_frame_offsets_by_ea=native_stack_frame_offsets_by_ea,
    ):
        if previous is missing:
            _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES.pop(replacement_key, None)
        else:
            _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES[replacement_key] = previous
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            call_eas=call_eas,
            observed_call_eas=observed_call_eas,
            reason="replacement_capture_failed",
        )
    replacements = _analyzed_replacement_calls_by_ea(
        function_key,
        int(component_target_ea),
    )
    if frozenset(replacements) != frozenset(raw_calls):
        if previous is missing:
            _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES.pop(replacement_key, None)
        else:
            _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES[replacement_key] = previous
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            call_eas=call_eas,
            observed_call_eas=observed_call_eas,
            reason="replacement_call_inventory_mismatch",
            mismatch_ea=min(frozenset(replacements).symmetric_difference(raw_calls)),
        )
    return DetachedSnippetCompanionCaptureResult(
        captured=True,
        replacement_required=True,
        call_eas=call_eas,
        observed_call_eas=observed_call_eas,
    )


def capture_detached_snippet_companion_templates(
    function_ea: int,
    target_ea: int,
    preopt_mba: object,
    calls_mba: object | None,
    ranges: tuple[tuple[int, int], ...],
    *,
    boundary_ports: (
        DetachedSnippetBoundaryPorts
        | tuple[
            DetachedSnippetDirectBoundaryPort | DetachedSnippetConditionalBoundaryPort,
            ...,
        ]
    ) = (),
    owned_block_entry_eas: Collection[int] | None = None,
    additional_owned_block_entry_eas: Collection[int] | None = None,
    terminal_return_entry_eas: Collection[int] = (),
) -> DetachedSnippetCompanionCaptureResult:
    """Publish a PREOPT template and its exact analyzed-call companion."""
    preopt_calls, duplicate_ea = _detached_call_signatures(preopt_mba)
    call_eas = tuple(sorted(preopt_calls))
    if int(preopt_mba.maturity) != int(ida_hexrays.MMAT_PREOPTIMIZED):
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=bool(call_eas),
            call_eas=call_eas,
            reason="preopt_maturity_mismatch",
        )
    if duplicate_ea is not None:
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            call_eas=call_eas,
            reason="preopt_duplicate_call_ea",
            mismatch_ea=int(duplicate_ea),
        )
    if calls_mba is None and call_eas:
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=True,
            call_eas=call_eas,
            reason="calls_companion_missing",
            mismatch_ea=int(call_eas[0]),
        )
    if calls_mba is not None:
        validation = validate_detached_call_companion(preopt_mba, calls_mba)
        if not validation.accepted:
            logger.info(
                "detached call companion capture abstained: func=0x%X "
                "target=0x%X calls=%s mismatch=%s reason=%s",
                int(function_ea),
                int(target_ea),
                [hex(ea) for ea in validation.call_eas],
                (
                    None
                    if validation.mismatch_ea is None
                    else hex(int(validation.mismatch_ea))
                ),
                validation.reason,
            )
            return DetachedSnippetCompanionCaptureResult(
                captured=False,
                replacement_required=bool(call_eas),
                call_eas=validation.call_eas,
                reason=validation.reason,
                mismatch_ea=validation.mismatch_ea,
            )

    key = (int(function_ea), int(target_ea))
    missing = object()
    old_primary = _DETACHED_SNIPPET_TEMPLATES.get(key, missing)
    old_replacement = _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES.get(key, missing)
    old_generation = _DETACHED_SNIPPET_GENERATIONS.get(
        int(function_ea),
        missing,
    )

    def restore() -> None:
        for cache, previous in (
            (_DETACHED_SNIPPET_TEMPLATES, old_primary),
            (_DETACHED_REPLACEMENT_SNIPPET_TEMPLATES, old_replacement),
        ):
            if previous is missing:
                cache.pop(key, None)
            else:
                cache[key] = previous
        if old_generation is missing:
            _DETACHED_SNIPPET_GENERATIONS.pop(int(function_ea), None)
        else:
            _DETACHED_SNIPPET_GENERATIONS[int(function_ea)] = int(old_generation)

    replacement_required = bool(call_eas)
    try:
        if replacement_required:
            assert calls_mba is not None
            if not capture_detached_replacement_snippet_template(
                int(function_ea),
                int(target_ea),
                calls_mba,
                ranges,
                boundary_ports=boundary_ports,
                owned_block_entry_eas=owned_block_entry_eas,
                additional_owned_block_entry_eas=additional_owned_block_entry_eas,
                terminal_return_entry_eas=terminal_return_entry_eas,
            ):
                restore()
                return DetachedSnippetCompanionCaptureResult(
                    captured=False,
                    replacement_required=True,
                    call_eas=call_eas,
                    reason="replacement_capture_failed",
                )
        if not capture_detached_snippet_template(
            int(function_ea),
            int(target_ea),
            preopt_mba,
            ranges,
            boundary_ports=boundary_ports,
            owned_block_entry_eas=owned_block_entry_eas,
            additional_owned_block_entry_eas=additional_owned_block_entry_eas,
            terminal_return_entry_eas=terminal_return_entry_eas,
        ):
            restore()
            return DetachedSnippetCompanionCaptureResult(
                captured=False,
                replacement_required=replacement_required,
                call_eas=call_eas,
                reason="primary_capture_failed",
            )
    except Exception:
        restore()
        logger.warning(
            "detached call companion capture failed and rolled back: "
            "func=0x%X target=0x%X",
            int(function_ea),
            int(target_ea),
            exc_info=True,
        )
        return DetachedSnippetCompanionCaptureResult(
            captured=False,
            replacement_required=replacement_required,
            call_eas=call_eas,
            reason="capture_exception",
        )

    previous_generation = 0 if old_generation is missing else int(old_generation)
    _DETACHED_SNIPPET_GENERATIONS[int(function_ea)] = previous_generation + 1
    logger.info(
        "detached call companion captured: func=0x%X target=0x%X "
        "calls=%s replacement=%s",
        int(function_ea),
        int(target_ea),
        [hex(ea) for ea in call_eas],
        replacement_required,
    )
    return DetachedSnippetCompanionCaptureResult(
        captured=True,
        replacement_required=replacement_required,
        call_eas=call_eas,
    )


def _analyzed_replacement_calls_by_ea(
    function_ea: int,
    target_ea: int,
) -> dict[int, _AnalyzedCallReplacement]:
    """Return exact analyzed call-bearing replacements keyed by call EA.

    The native call EA is the stable identity across the pre-CALLS and
    analyzed template maturities.  ``MBA2_NO_DUP_CALLS`` makes that identity
    unique inside one MBA.  Preserve a direct ``m_mov(call) -> carrier`` owner
    instead of returning only its nested call; dropping that owner loses the
    analyzed return-value destination when the raw detached call is imported.
    """
    template = _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES.get(
        (int(function_ea), int(target_ea))
    )
    if template is None:
        return {}
    calls: dict[int, _AnalyzedCallReplacement] = {}
    for block in template.blocks:
        for instruction in block.instructions:
            for nested in _instruction_tree(instruction):
                if int(nested.opcode) not in (
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                ) or int(nested.d.t) != int(ida_hexrays.mop_f):
                    continue
                replacement = nested
                if (
                    int(instruction.opcode) == int(ida_hexrays.m_mov)
                    and int(instruction.l.t) == int(ida_hexrays.mop_d)
                    and int(instruction.l.d.opcode) == int(nested.opcode)
                    and int(instruction.l.d.ea) == int(nested.ea)
                    and int(instruction.d.t) != int(ida_hexrays.mop_z)
                ):
                    replacement = instruction
                calls.setdefault(
                    int(nested.ea),
                    _AnalyzedCallReplacement(
                        instruction=replacement,
                        call_opcode=int(nested.opcode),
                    ),
                )
    return calls


def _subsumed_raw_call_setup_instruction_eas(
    raw_template: DetachedSnippetTemplate,
    analyzed_template: DetachedSnippetTemplate | None,
    analyzed_calls: dict[int, _AnalyzedCallReplacement],
) -> frozenset[int]:
    """Return raw outgoing-argument setup represented by analyzed call args.

    PREOPT retains explicit ``m_push`` operations and outgoing stack stores.
    CALLS owns those values in its complete ``mop_f`` argument list.  Every
    same-block push since the preceding call is transient call setup.  A stack
    store is eligible only with a negative raw IDA stack identity; positive
    identities are persistent function locals and must survive import.
    """
    if analyzed_template is None or not analyzed_calls:
        return frozenset()
    analyzed_instruction_eas = {
        int(instruction.ea)
        for block in analyzed_template.blocks
        for instruction in block.instructions
    }
    raw_ida_by_vd = {
        int(source_vd): int(ida_stkoff)
        for source_vd, ida_stkoff in raw_template.stack_vd_to_ida
    }
    subsumed: set[int] = set()
    for block in raw_template.blocks:
        instructions = tuple(block.instructions)
        previous_call_index = -1
        for call_index, call in enumerate(instructions):
            if int(call.opcode) not in {
                int(ida_hexrays.m_call),
                int(ida_hexrays.m_icall),
            }:
                continue
            if int(call.ea) not in analyzed_calls:
                previous_call_index = call_index
                continue
            for candidate in instructions[previous_call_index + 1 : call_index]:
                candidate_ea = int(candidate.ea)
                if candidate_ea in analyzed_instruction_eas:
                    continue
                if int(candidate.opcode) == int(ida_hexrays.m_push):
                    subsumed.add(candidate_ea)
                    continue
                if int(candidate.d.t) != int(ida_hexrays.mop_S):
                    continue
                source_vd = int(candidate.d.s.off)
                ida_stkoff = raw_ida_by_vd.get(source_vd)
                if ida_stkoff is not None and int(ida_stkoff) < 0:
                    subsumed.add(candidate_ea)
            previous_call_index = call_index
    return frozenset(subsumed)


def detached_snippet_requires_analyzed_calls(
    function_ea: int,
    target_ea: int,
) -> bool:
    """Whether a cached pre-CALLS template owns an untyped call.

    Such a template needs an exact CALLS-maturity authority before it can be
    imported safely.  Hex-Rays may later set ``MBL_CALL`` on the destination
    block, at which point verify.cpp requires every call destination to be a
    real ``mop_f`` argument list (INTERR 50824).
    """
    template = _DETACHED_SNIPPET_TEMPLATES.get((int(function_ea), int(target_ea)))
    if template is None:
        return False
    for block in template.blocks:
        for instruction in block.instructions:
            for nested in _instruction_tree(instruction):
                if int(nested.opcode) in (
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                ) and int(nested.d.t) != int(ida_hexrays.mop_f):
                    return True
    return False


def _detached_snippet_conditional_evidence_from_template(
    function_ea: int,
    target_ea: int,
    template: DetachedSnippetTemplate,
    *,
    template_kind: str,
) -> DetachedSnippetReplacementEvidence | None:
    """Summarize one exact two-arm template without exposing Hex-Rays objects."""
    native_entry_by_serial = {
        int(block.source_serial): int(block.native_entry_ea)
        for block in template.blocks
    }
    conditional_rows: list[tuple[int, int, tuple[int, int]]] = []
    conditional_debug_rows: list[tuple[object, ...]] = []
    terminal_exit_eas: set[int] = set()
    calls_verify_safe = True
    contains_calls = False
    detached_ranges = tuple(
        (int(start), int(end))
        for start, end in template.owned_ranges
        if not int(start) <= int(target_ea) < int(end)
    )
    for block in template.blocks:
        for instruction in block.instructions:
            for nested in _instruction_tree(instruction):
                if int(nested.opcode) in (
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                ):
                    contains_calls = True
                    if int(nested.d.t) != int(ida_hexrays.mop_f):
                        calls_verify_safe = False
            if int(instruction.opcode) == int(ida_hexrays.m_ijmp):
                terminal_exit_eas.add(int(instruction.ea))

        if (
            int(block.block_type) != int(ida_hexrays.BLT_2WAY)
            or len(block.successor_serials) != 2
            or len(block.external_successor_eas) != 2
            or not block.instructions
        ):
            continue
        tail = block.instructions[-1]
        conditional_debug_rows.append(
            (
                f"blk{int(block.source_serial)}@0x{int(block.native_entry_ea):X}",
                int(block.block_type),
                tuple(int(serial) for serial in block.successor_serials),
                tuple(hex(int(ea)) for ea in block.external_successor_eas),
                hex(int(tail.ea)),
                int(tail.opcode),
                int(tail.d.t),
                (int(tail.d.b) if int(tail.d.t) == int(ida_hexrays.mop_b) else None),
            )
        )
        if (
            not ida_hexrays.is_mcode_jcond(int(tail.opcode))
            or int(tail.d.t) != int(ida_hexrays.mop_b)
            or int(tail.d.b) != int(block.successor_serials[1])
        ):
            continue
        successor_eas: list[int] = []
        for successor_serial, external_ea in zip(
            block.successor_serials,
            block.external_successor_eas,
        ):
            successor_ea = (
                int(external_ea)
                if int(external_ea) > 0
                else native_entry_by_serial.get(int(successor_serial))
            )
            if successor_ea is None or int(successor_ea) <= 0:
                successor_eas = []
                break
            successor_eas.append(int(successor_ea))
        if (
            len(successor_eas) == 2
            and sum(_ea_in_ranges(ea, detached_ranges) for ea in successor_eas) == 1
        ):
            conditional_rows.append(
                (
                    int(block.source_serial),
                    int(tail.ea),
                    (successor_eas[0], successor_eas[1]),
                )
            )

    distance_by_serial = {int(template.root_source_serial): 0}
    pending_serials = [int(template.root_source_serial)]
    successors_by_serial = {
        int(block.source_serial): tuple(int(ea) for ea in block.successor_serials)
        for block in template.blocks
    }
    while pending_serials:
        source_serial = pending_serials.pop(0)
        next_distance = int(distance_by_serial[source_serial]) + 1
        for successor_serial in successors_by_serial.get(source_serial, ()):
            if (
                successor_serial not in native_entry_by_serial
                or successor_serial in distance_by_serial
            ):
                continue
            distance_by_serial[successor_serial] = next_distance
            pending_serials.append(successor_serial)
    candidate_distances = tuple(
        (
            int(distance_by_serial[source_serial]),
            int(source_serial),
            int(branch_ea),
            targets,
        )
        for source_serial, branch_ea, targets in conditional_rows
        if source_serial in distance_by_serial
    )
    nearest_distance = (
        min(row[0] for row in candidate_distances) if candidate_distances else None
    )
    nearest_rows = tuple(
        row
        for row in candidate_distances
        if nearest_distance is not None and int(row[0]) == int(nearest_distance)
    )
    if len(nearest_rows) != 1:
        logger.info(
            "detached %s evidence abstained: func=0x%X target=0x%X "
            "owned_ranges=%s detached_ranges=%s conditional_rows=%s "
            "conditional_debug=%s terminal_exits=%s contains_calls=%s "
            "calls_verify_safe=%s",
            template_kind,
            int(function_ea),
            int(target_ea),
            template.owned_ranges,
            tuple((hex(start), hex(end)) for start, end in detached_ranges),
            [
                (
                    f"blk{source_serial}@0x{native_entry_by_serial[source_serial]:X}",
                    hex(branch_ea),
                    [hex(ea) for ea in targets],
                    distance_by_serial.get(source_serial),
                )
                for source_serial, branch_ea, targets in conditional_rows
            ],
            conditional_debug_rows,
            [hex(ea) for ea in sorted(terminal_exit_eas)],
            bool(contains_calls),
            bool(calls_verify_safe),
        )
        return None
    _distance, _source_serial, branch_ea, branch_targets = nearest_rows[0]
    return DetachedSnippetReplacementEvidence(
        target_ea=int(target_ea),
        conditional_branch_ea=int(branch_ea),
        conditional_target_eas=branch_targets,
        terminal_exit_eas=tuple(sorted(terminal_exit_eas)),
        calls_verify_safe=bool(calls_verify_safe),
        contains_calls=bool(contains_calls),
    )


def detached_snippet_replacement_evidence(
    function_ea: int,
    target_ea: int,
) -> DetachedSnippetReplacementEvidence | None:
    """Summarize one analyzed CALLS replacement template."""
    template = _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES.get(
        (int(function_ea), int(target_ea))
    )
    if template is None:
        return None
    return _detached_snippet_conditional_evidence_from_template(
        function_ea,
        target_ea,
        template,
        template_kind="replacement",
    )


def detached_snippet_conditional_evidence(
    function_ea: int,
    target_ea: int,
) -> DetachedSnippetReplacementEvidence | None:
    """Summarize one regular LOCOPT template's exact conditional topology."""
    template = _DETACHED_SNIPPET_TEMPLATES.get((int(function_ea), int(target_ea)))
    if template is None:
        return None
    return _detached_snippet_conditional_evidence_from_template(
        function_ea,
        target_ea,
        template,
        template_kind="conditional",
    )


def _template_last_immediate_state_write(
    instructions: tuple[object, ...],
    *,
    state_register: int,
    inherited_state: int | None,
) -> int | None:
    state = inherited_state
    for instruction in instructions:
        if int(instruction.d.t) != int(ida_hexrays.mop_r) or int(
            instruction.d.r
        ) != int(state_register):
            continue
        if int(instruction.opcode) != int(ida_hexrays.m_mov) or int(
            instruction.l.t
        ) != int(ida_hexrays.mop_n):
            return None
        state = int(instruction.l.nnn.value) & 0xFFFFFFFF
    return state


def _template_writes_state_register(
    instructions: tuple[object, ...],
    *,
    state_register: int,
) -> bool:
    return any(
        int(instruction.d.t) == int(ida_hexrays.mop_r)
        and int(instruction.d.r) == int(state_register)
        for instruction in instructions
    )


def _template_inherited_state_at_block(
    template: DetachedSnippetTemplate,
    block: DetachedSnippetBlockTemplate,
    instructions: tuple[object, ...],
    *,
    state_register: int,
) -> int | None:
    """Find an exact state along the block's unique predecessor corridor."""
    state = _template_last_immediate_state_write(
        instructions,
        state_register=int(state_register),
        inherited_state=None,
    )
    if state is not None:
        return int(state)
    if _template_writes_state_register(
        instructions,
        state_register=int(state_register),
    ):
        return None

    blocks_by_serial = {
        int(candidate.source_serial): candidate for candidate in template.blocks
    }
    predecessors: dict[int, list[int]] = {}
    for candidate in template.blocks:
        for successor_serial in candidate.successor_serials:
            predecessors.setdefault(int(successor_serial), []).append(
                int(candidate.source_serial)
            )

    current_serial = int(block.source_serial)
    visited = {current_serial}
    while True:
        predecessor_serials = predecessors.get(current_serial, [])
        if len(predecessor_serials) != 1:
            return None
        predecessor_serial = int(predecessor_serials[0])
        if predecessor_serial in visited:
            return None
        visited.add(predecessor_serial)
        predecessor = blocks_by_serial.get(predecessor_serial)
        if predecessor is None:
            return None
        state = _template_last_immediate_state_write(
            predecessor.instructions,
            state_register=int(state_register),
            inherited_state=None,
        )
        if state is not None:
            return int(state)
        if _template_writes_state_register(
            predecessor.instructions,
            state_register=int(state_register),
        ):
            return None
        current_serial = predecessor_serial


def _template_owned_range_for_ea(
    template: DetachedSnippetTemplate,
    ea: int,
) -> tuple[int, int] | None:
    matches = tuple(
        (int(start), int(end))
        for start, end in template.owned_ranges
        if int(start) <= int(ea) < int(end)
    )
    return matches[0] if len(matches) == 1 else None


def _template_range_instructions(
    template: DetachedSnippetTemplate,
    owned_range: tuple[int, int],
    *,
    before_ea: int | None = None,
) -> tuple[object, ...]:
    start_ea, end_ea = owned_range
    instructions: list[object] = []
    for block in sorted(
        template.blocks,
        key=lambda candidate: (
            int(candidate.native_entry_ea),
            int(candidate.source_serial),
        ),
    ):
        for instruction in block.instructions:
            instruction_ea = int(instruction.ea)
            if not int(start_ea) <= instruction_ea < int(end_ea):
                continue
            if before_ea is not None and instruction_ea >= int(before_ea):
                continue
            instructions.append(instruction)
    return tuple(instructions)


def _template_cross_maturity_arm_states(
    template: DetachedSnippetTemplate,
    *,
    state_register: int,
    conditional_branch_ea: int,
    conditional_target_eas: tuple[int, int],
) -> tuple[int, int] | None:
    """Join a suppressed predicate to LOCOPT arm-local state writes."""
    if len(conditional_target_eas) != 2 or int(conditional_target_eas[0]) == int(
        conditional_target_eas[1]
    ):
        return None
    branch_range = _template_owned_range_for_ea(
        template,
        int(conditional_branch_ea),
    )
    arm_ranges = tuple(
        _template_owned_range_for_ea(template, int(target_ea))
        for target_ea in conditional_target_eas
    )
    if (
        branch_range is None
        or any(owned_range is None for owned_range in arm_ranges)
        or arm_ranges[0] == arm_ranges[1]
    ):
        return None
    inherited_instructions = _template_range_instructions(
        template,
        branch_range,
        before_ea=int(conditional_branch_ea),
    )
    inherited_state = _template_last_immediate_state_write(
        inherited_instructions,
        state_register=int(state_register),
        inherited_state=None,
    )
    if inherited_state is None:
        return None
    arm_states: list[int] = []
    for owned_range in arm_ranges:
        if owned_range is None:
            return None
        instructions = _template_range_instructions(template, owned_range)
        state = _template_last_immediate_state_write(
            instructions,
            state_register=int(state_register),
            inherited_state=int(inherited_state),
        )
        if state is None:
            return None
        arm_states.append(int(state))
    if len(arm_states) != 2 or arm_states[0] == arm_states[1]:
        return None
    return arm_states[0], arm_states[1]


def detached_snippet_replacement_arm_states(
    function_ea: int,
    target_ea: int,
    *,
    state_register: int,
    conditional_branch_ea: int,
    conditional_target_eas: tuple[int, int],
) -> tuple[int, int] | None:
    """Recover ``(fallthrough, taken)`` states from the LOCOPT template.

    CALLS may fold an arm-local state write after resolving the shared
    dispatcher corridor.  The earlier LOCOPT template retains that write.  The
    branch identity and successor ordering must still be exact and unambiguous.
    """
    template = _DETACHED_SNIPPET_TEMPLATES.get((int(function_ea), int(target_ea)))
    if template is None:
        return None
    candidates = tuple(
        block
        for block in template.blocks
        if len(block.successor_serials) == 2
        and block.instructions
        and int(block.instructions[-1].ea) == int(conditional_branch_ea)
        and ida_hexrays.is_mcode_jcond(int(block.instructions[-1].opcode))
        and int(block.instructions[-1].d.t) == int(ida_hexrays.mop_b)
        and int(block.instructions[-1].d.b)
        in {int(serial) for serial in block.successor_serials}
    )
    if not candidates:
        cross_maturity_states = _template_cross_maturity_arm_states(
            template,
            state_register=int(state_register),
            conditional_branch_ea=int(conditional_branch_ea),
            conditional_target_eas=conditional_target_eas,
        )
        if cross_maturity_states is not None:
            return cross_maturity_states
    if len(candidates) != 1:
        logger.info(
            "detached replacement arm-state abstained: func=0x%X target=0x%X "
            "predicate=0x%X reason=predicate_candidates count=%d topology=%s",
            int(function_ea),
            int(target_ea),
            int(conditional_branch_ea),
            len(candidates),
            [
                (
                    "blk%d@0x%X"
                    % (int(candidate.source_serial), int(candidate.native_entry_ea)),
                    tuple(int(serial) for serial in candidate.successor_serials),
                    tuple(
                        (
                            hex(int(instruction.ea)),
                            int(instruction.opcode),
                            int(instruction.d.t),
                            (
                                int(instruction.d.b)
                                if int(instruction.d.t) == int(ida_hexrays.mop_b)
                                else None
                            ),
                        )
                        for instruction in candidate.instructions
                    ),
                )
                for candidate in template.blocks
            ],
        )
        return None
    branch_block = candidates[0]
    inherited_state = _template_inherited_state_at_block(
        template,
        branch_block,
        branch_block.instructions[:-1],
        state_register=int(state_register),
    )
    if inherited_state is None:
        logger.info(
            "detached replacement arm-state abstained: func=0x%X target=0x%X "
            "predicate=0x%X reason=inherited_state topology=%s",
            int(function_ea),
            int(target_ea),
            int(conditional_branch_ea),
            [
                (
                    "blk%d@0x%X"
                    % (int(candidate.source_serial), int(candidate.native_entry_ea)),
                    tuple(int(serial) for serial in candidate.successor_serials),
                    tuple(
                        hex(int(instruction.ea))
                        for instruction in candidate.instructions
                    ),
                )
                for candidate in template.blocks
            ],
        )
        return None
    blocks_by_serial = {int(block.source_serial): block for block in template.blocks}
    taken_serial = int(branch_block.instructions[-1].d.b)
    fallthrough_serials = tuple(
        int(serial)
        for serial in branch_block.successor_serials
        if int(serial) != taken_serial
    )
    if len(fallthrough_serials) != 1:
        return None
    arm_states: list[int] = []
    for successor_serial in (int(fallthrough_serials[0]), taken_serial):
        successor = blocks_by_serial.get(int(successor_serial))
        if successor is None:
            logger.info(
                "detached replacement arm-state abstained: func=0x%X target=0x%X "
                "predicate=0x%X reason=missing_successor serial=%d",
                int(function_ea),
                int(target_ea),
                int(conditional_branch_ea),
                int(successor_serial),
            )
            return None
        state = _template_last_immediate_state_write(
            successor.instructions,
            state_register=int(state_register),
            inherited_state=int(inherited_state),
        )
        if state is None:
            logger.info(
                "detached replacement arm-state abstained: func=0x%X target=0x%X "
                "predicate=0x%X reason=arm_state successor=blk%d@0x%X",
                int(function_ea),
                int(target_ea),
                int(conditional_branch_ea),
                int(successor.source_serial),
                int(successor.native_entry_ea),
            )
            return None
        arm_states.append(int(state))
    if len(arm_states) != 2 or arm_states[0] == arm_states[1]:
        logger.info(
            "detached replacement arm-state abstained: func=0x%X target=0x%X "
            "predicate=0x%X reason=non_distinct states=%s",
            int(function_ea),
            int(target_ea),
            int(conditional_branch_ea),
            [hex(int(state)) for state in arm_states],
        )
        return None
    return arm_states[0], arm_states[1]


def _rebase_template_operand(
    mba: object,
    operand: object,
    main_vd_by_source_vd: dict[int, int],
) -> bool:
    for current in _walk_operand_tree(operand):
        if int(current.t) != int(ida_hexrays.mop_S):
            continue
        source_vd = int(current.s.off)
        main_vd = main_vd_by_source_vd.get(source_vd)
        if main_vd is None:
            return False
        size = int(current.size)
        current.make_stkvar(mba, int(main_vd))
        current.size = size
    return True


def _prepare_terminal_return_carrier_instruction(
    mba: object,
    template: _TerminalReturnCarrierTemplate,
) -> object | None:
    """Clone one carrier into the destination MBA's stack coordinates."""
    assignment = ida_hexrays.minsn_t(template.instruction)
    source_stack_ida_offset = template.source_stack_ida_offset
    if source_stack_ida_offset is None:
        return assignment
    if int(assignment.l.t) != int(ida_hexrays.mop_S):
        return None
    source_vd_offset = int(assignment.l.s.off)
    destination_vd_offset = int(mba.stkoff_ida2vd(int(source_stack_ida_offset)))
    if destination_vd_offset <= 0:
        return None
    if not _rebase_template_operand(
        mba,
        assignment.l,
        {source_vd_offset: destination_vd_offset},
    ):
        return None
    return assignment


def _preflight_native_terminal_return_carriers(
    mba: object,
    function_ea: int,
    selected_templates: tuple[DetachedSnippetTemplate, ...],
) -> dict[int, object] | None:
    """Bind exact captured carrier writes already owned by an imported body.

    A terminal carrier can be part of the ordinary native body even when the
    frontend plan has no boundary port.  Protect that existing assignment at
    copy time, before Hex-Rays can discard it as an apparently dead ABI write.
    Native EA plus full instruction equality is the authority; duplicate or
    drifting captures make the import abstain rather than persist a guess.
    """
    captured_by_ea: dict[int, list[object]] = {}
    for selected in selected_templates:
        for block in selected.blocks:
            for instruction in block.instructions:
                captured_by_ea.setdefault(int(instruction.ea), []).append(instruction)

    candidates_by_ea: dict[int, list[_TerminalReturnCarrierTemplate]] = {}
    for (
        owner_ea,
        _source_ea,
        _state,
    ), carrier_template in _TERMINAL_RETURN_CARRIER_TEMPLATES.items():
        native_ea = int(carrier_template.instruction.ea)
        if int(owner_ea) != int(function_ea) or native_ea not in captured_by_ea:
            continue
        candidates_by_ea.setdefault(native_ea, []).append(carrier_template)

    prepared_by_ea: dict[int, object] = {}
    for native_ea, candidates in candidates_by_ea.items():
        captured = captured_by_ea[native_ea]
        matching = tuple(
            candidate
            for candidate in candidates
            if all(
                _same_terminal_carrier_write(
                    instruction,
                    candidate.instruction,
                )
                for instruction in captured
            )
        )
        if len(matching) != 1:
            logger.info(
                "detached snippet import abstained: carrier=0x%X "
                "captures=%d templates=%d matches=%d "
                "reason=native_terminal_carrier_identity",
                native_ea,
                len(captured),
                len(candidates),
                len(matching),
            )
            return None
        prepared = _prepare_terminal_return_carrier_instruction(mba, matching[0])
        if prepared is None or not _is_stable_terminal_carrier_write(prepared):
            logger.info(
                "detached snippet import abstained: carrier=0x%X "
                "reason=native_terminal_carrier_drift",
                native_ea,
            )
            return None
        prepared_by_ea[native_ea] = prepared
    return prepared_by_ea


def _destination_stack_map(
    mba: object,
    template: DetachedSnippetTemplate,
) -> dict[int, int]:
    """Map raw template VD offsets into the live MBA's positive VD space."""
    live_vd_base = int(mba.stkoff_ida2vd(0))
    return {
        int(source_vd): int(source_vd) + live_vd_base
        for source_vd, _ida_offset in template.stack_vd_to_ida
    }


def _stable_destination_stack_map(
    mba: object,
    template: DetachedSnippetTemplate,
) -> dict[int, int]:
    """Map template VD offsets through exact IDA frame identities."""
    return {
        int(source_vd): int(mba.stkoff_ida2vd(int(ida_offset)))
        for source_vd, ida_offset in template.stable_stack_vd_to_ida
    }


def _instruction_destination_stack_map(
    mba: object,
    template: DetachedSnippetTemplate | None,
    instruction_ea: int,
) -> dict[int, int]:
    """Map one native instruction's stack operands by owning-frame identity.

    Detached explicit-range MBAs can reuse one VD offset before and after a
    native stack-pointer adjustment.  The native instruction EA therefore
    participates in the identity; a template-wide ``VD -> IDA`` map is only a
    valid fallback when every occurrence agrees.
    """
    if template is None:
        return {}
    return {
        int(source_vd): int(mba.stkoff_ida2vd(int(ida_offset)))
        for native_ea, source_vd, ida_offset in template.instruction_stack_vd_to_ida
        if int(native_ea) == int(instruction_ea)
    }


def _stack_map_with_positive_identity_overrides(
    fallback: dict[int, int],
    preferred: dict[int, int],
) -> dict[int, int]:
    """Overlay verifier-valid persistent identities onto the legacy map."""
    result = dict(fallback)
    result.update(
        {
            int(source_vd): int(destination_vd)
            for source_vd, destination_vd in preferred.items()
            if int(destination_vd) > 0
        }
    )
    return result


def _template_vd_to_ida_delta(
    template: DetachedSnippetTemplate,
) -> int | None:
    deltas = {
        int(ida_offset) - int(source_vd)
        for source_vd, ida_offset in template.stack_vd_to_ida
    }
    if len(deltas) != 1:
        return None
    return next(iter(deltas))


def _analyzed_destination_stack_map(
    mba: object,
    raw_template: DetachedSnippetTemplate,
    analyzed_template: DetachedSnippetTemplate | None,
) -> dict[int, int]:
    """Translate CALLS VD offsets through the raw template's frame identity."""
    if analyzed_template is None:
        return {}
    raw_destination = _destination_stack_map(mba, raw_template)
    destination_by_ida = {
        int(ida_offset): raw_destination[int(source_vd)]
        for source_vd, ida_offset in raw_template.stack_vd_to_ida
    }
    raw_delta = _template_vd_to_ida_delta(raw_template)
    analyzed_delta = _template_vd_to_ida_delta(analyzed_template)
    live_vd_base = int(mba.stkoff_ida2vd(0))
    result: dict[int, int] = {}
    for source_vd, ida_offset in analyzed_template.stack_vd_to_ida:
        destination_vd = destination_by_ida.get(int(ida_offset))
        if destination_vd is None:
            if raw_delta is None or analyzed_delta is None:
                continue
            equivalent_raw_vd = int(source_vd) + int(analyzed_delta) - int(raw_delta)
            destination_vd = equivalent_raw_vd + live_vd_base
        result[int(source_vd)] = int(destination_vd)
    return result


def _remap_template_block_refs(
    instruction: object,
    *,
    created: Mapping[tuple[int, int], object],
    target_ea: int,
    external_map: dict[int, int],
) -> bool:
    for operand in _instruction_operands(instruction):
        if int(operand.t) != int(ida_hexrays.mop_b):
            continue
        source_serial = int(operand.b)
        created_block = created.get((int(target_ea), source_serial))
        target_serial = None if created_block is None else int(created_block.serial)
        if target_serial is None:
            target_serial = external_map.get(source_serial)
        if target_serial is None:
            return False
        operand.make_blkref(int(target_serial))
    return True


@dataclass(frozen=True, slots=True)
class _BoundaryPortBlockBinding:
    native_ea: int
    imported_key: tuple[int, int] | None = None
    live_block: object | None = None
    exact_instruction_opcode: int | None = None


def _boundary_port_binding_identity(
    binding: _BoundaryPortBlockBinding,
) -> tuple[tuple[int, int] | None, int | None]:
    """Return an identity stable across fresh SWIG block proxies."""
    return (
        binding.imported_key,
        (None if binding.live_block is None else int(binding.live_block.serial)),
    )


def exact_live_predicate_true_is_taken(
    block: object,
    *,
    predicate_ea: int,
    condition_code: int,
    predicate_register: int | None,
    predicate_size: int | None,
    predicate_constant: int | None,
) -> bool | None:
    """Orient a resolver predicate against an exact surviving live jcc.

    ``True`` means the native condition's true arm is the live taken edge;
    ``False`` means Hex-Rays emitted the inverse condition as a skip edge.
    Operand identity is checked as well as opcode polarity, so an unrelated
    conditional sharing an EA range cannot authorize a bridge.
    """
    condition_opcodes = {
        2: (int(ida_hexrays.m_jb), int(ida_hexrays.m_jae)),
        3: (int(ida_hexrays.m_jae), int(ida_hexrays.m_jb)),
        4: (int(ida_hexrays.m_jz), int(ida_hexrays.m_jnz)),
        5: (int(ida_hexrays.m_jnz), int(ida_hexrays.m_jz)),
        6: (int(ida_hexrays.m_jbe), int(ida_hexrays.m_ja)),
        7: (int(ida_hexrays.m_ja), int(ida_hexrays.m_jbe)),
        12: (int(ida_hexrays.m_jl), int(ida_hexrays.m_jge)),
        13: (int(ida_hexrays.m_jge), int(ida_hexrays.m_jl)),
        14: (int(ida_hexrays.m_jle), int(ida_hexrays.m_jg)),
        15: (int(ida_hexrays.m_jg), int(ida_hexrays.m_jle)),
    }
    predicate = block.tail
    if (
        predicate is not None
        and int(predicate.ea) == int(predicate_ea)
        and int(predicate.opcode) == int(ida_hexrays.m_jcnd)
        and int(predicate.d.t) == int(ida_hexrays.mop_b)
        and int(block.nsucc()) == 2
    ):
        taken_serial = int(predicate.d.b)
        successor_serials = tuple(int(serial) for serial in block.succset)
        copy_candidates: list[int] = []
        for successor_serial in successor_serials:
            copy_block = block.mba.get_mblock(successor_serial)
            if copy_block is None:
                continue
            copy_instructions = _instructions(copy_block)
            other_successors = tuple(
                serial for serial in successor_serials if serial != successor_serial
            )
            if (
                len(copy_instructions) == 1
                and int(copy_instructions[0].ea) == int(predicate_ea)
                and int(copy_instructions[0].opcode) == int(ida_hexrays.m_mov)
                and len(other_successors) == 1
                and int(copy_block.nsucc()) == 1
                and int(copy_block.succ(0)) == int(other_successors[0])
            ):
                copy_candidates.append(successor_serial)
        if len(copy_candidates) == 1:
            # Native CMOV condition true means the copy executes.  Hex-Rays may
            # branch either to that copy or around it to the join.
            return taken_serial == copy_candidates[0]

    return _exact_jcc_predicate_true_is_taken(
        predicate,
        successor_count=int(block.nsucc()),
        predicate_ea=predicate_ea,
        condition_code=condition_code,
        predicate_register=predicate_register,
        predicate_size=predicate_size,
        predicate_constant=predicate_constant,
        condition_opcodes=condition_opcodes,
    )


def _exact_jcc_predicate_true_is_taken(
    predicate: object | None,
    *,
    successor_count: int,
    predicate_ea: int,
    condition_code: int,
    predicate_register: int | None,
    predicate_size: int | None,
    predicate_constant: int | None,
    condition_opcodes: dict[int, tuple[int, int]] | None = None,
    allow_imported_derived_left: bool = False,
) -> bool | None:
    """Orient an exact two-way jcc without depending on block ownership."""
    if condition_opcodes is None:
        condition_opcodes = {
            2: (int(ida_hexrays.m_jb), int(ida_hexrays.m_jae)),
            3: (int(ida_hexrays.m_jae), int(ida_hexrays.m_jb)),
            4: (int(ida_hexrays.m_jz), int(ida_hexrays.m_jnz)),
            5: (int(ida_hexrays.m_jnz), int(ida_hexrays.m_jz)),
            6: (int(ida_hexrays.m_jbe), int(ida_hexrays.m_ja)),
            7: (int(ida_hexrays.m_ja), int(ida_hexrays.m_jbe)),
            12: (int(ida_hexrays.m_jl), int(ida_hexrays.m_jge)),
            13: (int(ida_hexrays.m_jge), int(ida_hexrays.m_jl)),
            14: (int(ida_hexrays.m_jle), int(ida_hexrays.m_jg)),
            15: (int(ida_hexrays.m_jg), int(ida_hexrays.m_jle)),
        }
    opcodes = condition_opcodes.get(int(condition_code))
    set_condition_opcodes = {
        2: (int(ida_hexrays.m_setb), int(ida_hexrays.m_setae)),
        3: (int(ida_hexrays.m_setae), int(ida_hexrays.m_setb)),
        4: (int(ida_hexrays.m_setz), int(ida_hexrays.m_setnz)),
        5: (int(ida_hexrays.m_setnz), int(ida_hexrays.m_setz)),
        6: (int(ida_hexrays.m_setbe), int(ida_hexrays.m_seta)),
        7: (int(ida_hexrays.m_seta), int(ida_hexrays.m_setbe)),
        12: (int(ida_hexrays.m_setl), int(ida_hexrays.m_setge)),
        13: (int(ida_hexrays.m_setge), int(ida_hexrays.m_setl)),
        14: (int(ida_hexrays.m_setle), int(ida_hexrays.m_setg)),
        15: (int(ida_hexrays.m_setg), int(ida_hexrays.m_setle)),
    }.get(int(condition_code))
    compared_predicate = predicate
    orientation_opcodes = opcodes
    if (
        predicate is not None
        and int(predicate.opcode) == int(ida_hexrays.m_jcnd)
        and int(predicate.l.t) == int(ida_hexrays.mop_d)
    ):
        explicit_comparison_metadata = (
            predicate_register,
            predicate_size,
            predicate_constant,
        )
        explicit_comparison_complete = (
            all(value is not None for value in explicit_comparison_metadata)
            and int(predicate_size or 0) > 0
        )

        def expression_orientation(expression: object) -> bool | None:
            if int(expression.ea) != int(predicate_ea):
                return None
            if (
                set_condition_opcodes is not None
                and int(expression.opcode) in set_condition_opcodes
            ):
                return int(expression.opcode) == set_condition_opcodes[0]
            if (
                int(expression.opcode) == int(ida_hexrays.m_xor)
                and int(expression.l.t) == int(ida_hexrays.mop_r)
                and int(expression.l.size) == 1
                and int(expression.r.t) == int(ida_hexrays.mop_r)
                and int(expression.r.size) == 1
                and int(condition_code) in (12, 13)
            ):
                # Signed less-than is ``SF xor OF``; signed greater-or-equal
                # is its logical inverse.  GENERATED represents the two flag
                # bits as one-byte registers at the exact native predicate EA.
                return int(condition_code) == 12
            if int(expression.opcode) != int(ida_hexrays.m_lnot):
                return None
            if int(expression.l.t) == int(ida_hexrays.mop_d):
                nested_orientation = expression_orientation(expression.l.d)
                return None if nested_orientation is None else not nested_orientation
            if (
                int(expression.l.t) == int(ida_hexrays.mop_r)
                and int(expression.l.size) == 1
                and int(expression.r.t) == int(ida_hexrays.mop_z)
                and int(condition_code) in (4, 5)
            ):
                # GENERATED equality branches use the one-byte zero-flag
                # carrier directly. ``lnot(zf)`` matches native ``jnz`` and
                # inverts native ``jz``.
                return int(condition_code) == 5
            return None

        if (
            int(successor_count) != 2
            or int(predicate.ea) != int(predicate_ea)
            or not (
                all(value is None for value in explicit_comparison_metadata)
                or explicit_comparison_complete
            )
        ):
            return None
        return expression_orientation(predicate.l.d)
    if (
        orientation_opcodes is None
        or compared_predicate is None
        or predicate is None
        or int(successor_count) != 2
        or int(predicate.ea) != int(predicate_ea)
        or int(compared_predicate.ea) != int(predicate_ea)
        or int(compared_predicate.opcode) not in orientation_opcodes
    ):
        return None
    if (
        predicate_register is None
        and predicate_size is None
        and predicate_constant is None
    ):
        return int(compared_predicate.opcode) == orientation_opcodes[0]
    if (
        predicate_register is None
        or predicate_size is None
        or int(predicate_size) <= 0
        or predicate_constant is None
        or int(compared_predicate.l.size) != int(predicate_size)
        or int(compared_predicate.r.t) != int(ida_hexrays.mop_n)
        or int(compared_predicate.r.size) != int(predicate_size)
    ):
        return None
    register_matches = int(compared_predicate.l.t) == int(ida_hexrays.mop_r) and int(
        compared_predicate.l.r
    ) == int(predicate_register)
    imported_derived_left = allow_imported_derived_left and int(
        compared_predicate.l.t
    ) == int(ida_hexrays.mop_d)
    if not register_matches and not imported_derived_left:
        return None
    mask = (1 << (8 * int(predicate_size))) - 1
    if int(compared_predicate.r.nnn.value) & mask != int(predicate_constant) & mask:
        return None
    return int(compared_predicate.opcode) == orientation_opcodes[0]


def _exact_live_predicate_true_is_taken(
    port: DetachedSnippetConditionalBoundaryPort,
    source: _BoundaryPortBlockBinding | None,
) -> bool | None:
    if (
        source is None
        or source.imported_key is not None
        or source.live_block is None
        or port.source_owner != DetachedSnippetBoundaryPortOwner.LIVE
        or port.condition_code is None
    ):
        return None
    return exact_live_predicate_true_is_taken(
        source.live_block,
        predicate_ea=int(port.predicate_ea),
        condition_code=int(port.condition_code),
        predicate_register=port.predicate_register,
        predicate_size=port.predicate_size,
        predicate_constant=port.predicate_constant,
    )


def _exact_imported_predicate_true_is_taken(
    port: DetachedSnippetConditionalBoundaryPort,
    source: _BoundaryPortBlockBinding | None,
    *,
    templates_by_target: dict[int, DetachedSnippetTemplate],
) -> bool | None:
    """Orient an exact jcc retained in an imported PREOPT template."""
    if (
        source is None
        or source.imported_key is None
        or source.live_block is not None
        or port.source_owner != DetachedSnippetBoundaryPortOwner.IMPORTED
        or port.condition_code is None
    ):
        return None
    template_target_ea, source_serial = source.imported_key
    template = templates_by_target.get(int(template_target_ea))
    block = (
        None
        if template is None
        else _template_block_by_serial(template, int(source_serial))
    )
    predicate = (
        None if block is None or not block.instructions else block.instructions[-1]
    )
    return _exact_jcc_predicate_true_is_taken(
        predicate,
        successor_count=(0 if block is None else len(block.successor_serials)),
        predicate_ea=int(port.predicate_ea),
        condition_code=int(port.condition_code),
        predicate_register=port.predicate_register,
        predicate_size=port.predicate_size,
        predicate_constant=port.predicate_constant,
        allow_imported_derived_left=True,
    )


@dataclass(frozen=True, slots=True)
class _DirectBoundaryPortMutation:
    records: tuple[DetachedSnippetTemplateDirectBoundaryPort, ...]
    endpoint: _BoundaryPortBlockBinding
    old_targets: tuple[_BoundaryPortBlockBinding, ...]
    target: _BoundaryPortBlockBinding


@dataclass(frozen=True, slots=True)
class _ConditionalBoundaryPortMutation:
    record: DetachedSnippetTemplateConditionalBoundaryPort
    source: _BoundaryPortBlockBinding
    old_taken_target: _BoundaryPortBlockBinding | None
    old_fallthrough_target: _BoundaryPortBlockBinding | None
    taken_target: _BoundaryPortBlockBinding
    fallthrough_target: _BoundaryPortBlockBinding
    restore_pruned_source: bool = False
    preserve_live_predicate: bool = False
    preserved_predicate_true_is_taken: bool | None = None
    materialize_logical_source: bool = False
    materialize_resolver_cut: bool = False


@dataclass(frozen=True, slots=True)
class _BoundaryPortMutationBatch:
    direct: tuple[_DirectBoundaryPortMutation, ...]
    conditional: tuple[_ConditionalBoundaryPortMutation, ...]


@dataclass(frozen=True, slots=True)
class _ImportedTerminalReturnCarrierInsertion:
    """One carrier bound to the exact imported terminal arm it protects."""

    template: _TerminalReturnCarrierTemplate
    target: _BoundaryPortBlockBinding
    target_block: object
    owner_target_ea: int
    prepared_instruction: object = field(compare=False)
    already_present: bool = False


def _preflight_terminal_return_templates(
    mba: object,
    function_ea: int,
    batch: _BoundaryPortMutationBatch,
    selected_templates: tuple[DetachedSnippetTemplate, ...],
) -> bool:
    """Reject incomplete terminal fragments before allocating live blocks."""
    carrier_templates_by_identity: dict[
        tuple[int, int, int],
        list[_TerminalReturnCarrierTemplate],
    ] = {}
    for (
        owner_ea,
        _source_ea,
        _state,
    ), carrier_template in _TERMINAL_RETURN_CARRIER_TEMPLATES.items():
        if int(owner_ea) != int(function_ea):
            continue
        request = carrier_template.request
        identity = (
            int(request.terminal_target_ea),
            int(request.state_var_reg),
            int(request.state_constant) & 0xFFFFFFFF,
        )
        carrier_templates_by_identity.setdefault(identity, []).append(carrier_template)
    snippet_templates_by_target = {
        int(template.target_ea): template for template in selected_templates
    }
    closing_opcodes = {
        int(ida_hexrays.m_call),
        int(ida_hexrays.m_icall),
        int(ida_hexrays.m_ext),
        int(ida_hexrays.m_goto),
        int(ida_hexrays.m_ijmp),
        int(ida_hexrays.m_jtbl),
        int(ida_hexrays.m_ret),
    }
    for mutation in batch.conditional:
        port = mutation.record.port
        if port.resolver_kind != "preopt_terminal_return_boundary":
            continue
        if port.state_register is None:
            return False
        terminal_arms = tuple(
            (int(target_ea), int(state) & 0xFFFFFFFF, owner, binding)
            for target_ea, state, owner, binding in (
                (
                    port.taken_target_ea,
                    port.taken_state,
                    port.taken_target_owner,
                    mutation.taken_target,
                ),
                (
                    port.fallthrough_target_ea,
                    port.fallthrough_state,
                    port.fallthrough_target_owner,
                    mutation.fallthrough_target,
                ),
            )
            if state is not None
        )
        if len(terminal_arms) != 1:
            return False
        terminal_target_ea, state_constant, owner, target_binding = terminal_arms[0]
        if (
            owner is not DetachedSnippetBoundaryPortOwner.IMPORTED
            or target_binding.imported_key is None
        ):
            return False
        identity = (
            terminal_target_ea,
            int(port.state_register),
            state_constant,
        )
        carrier_templates = carrier_templates_by_identity.get(identity, ())
        if len(carrier_templates) != 1:
            logger.info(
                "detached snippet terminal fragment preflight abstained: "
                "predicate=0x%X target=0x%X state=0x%X templates=%d "
                "reason=carrier_identity",
                int(port.predicate_ea),
                terminal_target_ea,
                state_constant,
                len(carrier_templates),
            )
            return False
        carrier = _prepare_terminal_return_carrier_instruction(
            mba,
            carrier_templates[0],
        )
        if carrier is None or not _is_stable_terminal_carrier_write(carrier):
            return False
        owner_target_ea, source_serial = target_binding.imported_key
        snippet_template = snippet_templates_by_target.get(int(owner_target_ea))
        terminal_block = (
            None
            if snippet_template is None
            else _template_block_by_serial(snippet_template, int(source_serial))
        )
        instructions = () if terminal_block is None else terminal_block.instructions
        returns = tuple(
            instruction
            for instruction in instructions
            if int(instruction.opcode) == int(ida_hexrays.m_ret)
        )
        if (
            terminal_block is None
            or int(terminal_block.block_type) != int(ida_hexrays.BLT_STOP)
            or terminal_block.successor_serials
            or terminal_block.external_successor_eas
            or len(returns) != 1
            or not instructions
            or int(instructions[-1].opcode) != int(ida_hexrays.m_ret)
            or any(
                int(instruction.opcode) in closing_opcodes
                or ida_hexrays.is_mcode_jcond(int(instruction.opcode))
                for instruction in instructions[:-1]
            )
        ):
            logger.info(
                "detached snippet terminal fragment preflight abstained: "
                "predicate=0x%X target=0x%X reason=terminal_template_shape",
                int(port.predicate_ea),
                terminal_target_ea,
            )
            return False
        return_writes = tuple(
            instruction
            for instruction in instructions
            if int(instruction.d.t) == int(ida_hexrays.mop_r)
            and int(instruction.d.r) == _return_mreg()
        )
        if return_writes and not (
            len(return_writes) == 1
            and _same_terminal_carrier_write(return_writes[0], carrier)
        ):
            return False
    return True


def _boundary_port_result(
    record: (
        DetachedSnippetTemplateDirectBoundaryPort
        | DetachedSnippetTemplateConditionalBoundaryPort
    ),
    *,
    reason: str | None = None,
) -> DetachedSnippetBoundaryPortResult:
    port = record.port
    if isinstance(record, DetachedSnippetTemplateDirectBoundaryPort):
        return DetachedSnippetBoundaryPortResult(
            source_block_ea=int(port.source_block_ea),
            source_instruction_ea=int(port.source_instruction_ea),
            endpoint_block_ea=int(port.endpoint_block_ea),
            target_eas=(int(port.target_ea),),
            reason=reason,
        )
    return DetachedSnippetBoundaryPortResult(
        source_block_ea=int(port.source_block_ea),
        source_instruction_ea=int(port.predicate_ea),
        endpoint_block_ea=int(port.source_block_ea),
        target_eas=(
            int(port.taken_target_ea),
            int(port.fallthrough_target_ea),
        ),
        reason=reason,
    )


def _all_template_boundary_port_records(
    selected: tuple[DetachedSnippetTemplate, ...],
) -> tuple[
    DetachedSnippetTemplateDirectBoundaryPort
    | DetachedSnippetTemplateConditionalBoundaryPort,
    ...,
]:
    return tuple(
        record
        for template in selected
        for record in (
            *template.boundary_ports.direct,
            *template.boundary_ports.conditional,
        )
    )


def _empty_import_result_for_boundary_ports(
    selected: tuple[DetachedSnippetTemplate, ...],
    reason: str,
) -> DetachedSnippetImportResult | dict[int, int]:
    return DetachedSnippetImportResult(
        roots=(),
        abstained_boundary_ports=tuple(
            _boundary_port_result(record, reason=reason)
            for record in _all_template_boundary_port_records(selected)
        ),
    )


def _template_block_by_serial(
    template: DetachedSnippetTemplate,
    source_serial: int,
) -> DetachedSnippetBlockTemplate | None:
    matches = tuple(
        block
        for block in template.blocks
        if int(block.source_serial) == int(source_serial)
    )
    return matches[0] if len(matches) == 1 else None


def _template_successor_eas(
    template: DetachedSnippetTemplate,
    block: DetachedSnippetBlockTemplate,
) -> tuple[int, ...] | None:
    result: list[int] = []
    for successor_serial, external_ea in zip(
        block.successor_serials,
        block.external_successor_eas,
    ):
        if int(external_ea) > 0:
            result.append(int(external_ea))
            continue
        successor = _template_block_by_serial(template, int(successor_serial))
        if successor is None:
            return None
        result.append(int(successor.native_entry_ea))
    return tuple(result)


def _template_conditional_taken_ea(
    template: DetachedSnippetTemplate,
    block: DetachedSnippetBlockTemplate,
) -> int | None:
    if not block.instructions:
        return None
    tail = block.instructions[-1]
    if not ida_hexrays.is_mcode_jcond(int(tail.opcode)) or int(tail.d.t) != int(
        ida_hexrays.mop_b
    ):
        return None
    target_serial = int(tail.d.b)
    target = _template_block_by_serial(template, target_serial)
    if target is not None:
        return int(target.native_entry_ea)
    external_targets = {
        int(external_ea)
        for successor_serial, external_ea in zip(
            block.successor_serials,
            block.external_successor_eas,
        )
        if int(successor_serial) == target_serial and int(external_ea) > 0
    }
    return next(iter(external_targets)) if len(external_targets) == 1 else None


def _live_successor_eas(mba: object, block: object) -> tuple[int, ...] | None:
    result: list[int] = []
    for successor_serial in block.succset:
        successor = mba.get_mblock(int(successor_serial))
        successor_ea = None if successor is None else _unique_block_native_ea(successor)
        if successor_ea is None:
            return None
        result.append(int(successor_ea))
    return tuple(result)


def _live_conditional_taken_ea(mba: object, block: object) -> int | None:
    tail = block.tail
    if (
        tail is None
        or not ida_hexrays.is_mcode_jcond(int(tail.opcode))
        or int(tail.d.t) != int(ida_hexrays.mop_b)
    ):
        return None
    target = mba.get_mblock(int(tail.d.b))
    return None if target is None else _unique_block_native_ea(target)


def _conditional_fallthrough_serial(block: object) -> int | None:
    tail = block.tail
    if (
        tail is None
        or int(block.nsucc()) != 2
        or not ida_hexrays.is_mcode_jcond(int(tail.opcode))
        or int(tail.d.t) != int(ida_hexrays.mop_b)
    ):
        return None
    conditional_target = int(tail.d.b)
    fallthroughs = tuple(
        int(successor)
        for successor in block.succset
        if int(successor) != conditional_target
    )
    return fallthroughs[0] if len(fallthroughs) == 1 else None


def _preflight_boundary_port_batch(
    mba: object,
    selected: tuple[DetachedSnippetTemplate, ...],
    *,
    mutation_gateway: MbaMutationGateway | None = None,
) -> _BoundaryPortMutationBatch | None:
    imported_by_ea: dict[int, list[tuple[int, int]]] = {}
    template_by_target = {int(template.target_ea): template for template in selected}
    for template in selected:
        for block in template.blocks:
            imported_by_ea.setdefault(int(block.native_entry_ea), []).append(
                (int(template.target_ea), int(block.source_serial))
            )

    def resolve_binding(
        owner: DetachedSnippetBoundaryPortOwner,
        native_ea: int,
        *,
        template: DetachedSnippetTemplate,
        template_serial: int | None,
        exact_instruction_ea: int | None = None,
        exact_instruction_opcodes: Collection[int] | None = None,
    ) -> _BoundaryPortBlockBinding | None:
        if owner == DetachedSnippetBoundaryPortOwner.IMPORTED:
            if template_serial is None:
                return None
            block = _template_block_by_serial(template, int(template_serial))
            selected_serial = _select_template_block_serial_by_native_ea(
                template.blocks,
                template.owned_ranges,
                int(native_ea),
                exact_instruction_ea=exact_instruction_ea,
                exact_instruction_opcodes=exact_instruction_opcodes,
            )
            if block is None or selected_serial != int(template_serial):
                return None
            exact_opcodes = tuple(
                int(instruction.opcode)
                for instruction in block.instructions
                if exact_instruction_ea is not None
                and int(instruction.ea) == int(exact_instruction_ea)
                and (
                    exact_instruction_opcodes is None
                    or int(instruction.opcode) in exact_instruction_opcodes
                )
            )
            if exact_instruction_opcodes is not None and len(exact_opcodes) != 1:
                return None
            return _BoundaryPortBlockBinding(
                native_ea=int(native_ea),
                imported_key=(int(template.target_ea), int(template_serial)),
                exact_instruction_opcode=(
                    None if not exact_opcodes else int(exact_opcodes[0])
                ),
            )
        live = find_unique_live_block_by_ea(
            mba, int(native_ea), exact_instruction_ea=exact_instruction_ea
        )
        if live is not None and exact_instruction_opcodes is not None:
            exact_matches = tuple(
                instruction
                for instruction in _instructions(live)
                if exact_instruction_ea is not None
                and int(instruction.ea) == int(exact_instruction_ea)
                and int(instruction.opcode) in exact_instruction_opcodes
            )
            if len(exact_matches) != 1:
                live = None
        if live is None and exact_instruction_opcodes is not None:
            opcode_matches = tuple(
                block
                for serial in range(int(mba.qty))
                for block in (mba.get_mblock(serial),)
                if sum(
                    1
                    for instruction in _instructions(block)
                    if exact_instruction_ea is not None
                    and int(instruction.ea) == int(exact_instruction_ea)
                    and int(instruction.opcode) in exact_instruction_opcodes
                )
                == 1
            )
            live = opcode_matches[0] if len(opcode_matches) == 1 else None
        if live is None:
            return None
        return _BoundaryPortBlockBinding(
            native_ea=int(native_ea),
            live_block=live,
        )

    def bind(
        owner: DetachedSnippetBoundaryPortOwner,
        native_ea: int,
        *,
        template: DetachedSnippetTemplate,
        template_serial: int | None,
        exact_instruction_ea: int | None = None,
        exact_instruction_opcodes: Collection[int] | None = None,
    ) -> _BoundaryPortBlockBinding | None:
        binding = resolve_binding(
            owner,
            native_ea,
            template=template,
            template_serial=template_serial,
            exact_instruction_ea=exact_instruction_ea,
            exact_instruction_opcodes=exact_instruction_opcodes,
        )
        if mutation_gateway is not None:
            try:
                from d810.core.maturity_labels import mmat_label
                from d810.core.observability import emit as emit_diagnostic
                from d810.core.observability_events import IdentityDecisionObserved

                live_serial = (
                    None
                    if binding is None or binding.live_block is None
                    else int(binding.live_block.serial)
                )
                candidate = (
                    None
                    if binding is None
                    else {
                        "anchor_ea": f"0x{int(binding.native_ea):X}",
                        "imported_key": binding.imported_key,
                        "serial": live_serial,
                    }
                )
                emit_diagnostic(
                    IdentityDecisionObserved(
                        session_id=mutation_gateway.session_id,
                        func_ea=int(mutation_gateway.function_ea),
                        decision_kind="boundary_port_bind",
                        consumer="detached_snippet_import",
                        identity_role=owner.value,
                        native_key_json=mutation_gateway.native_key.to_json(),
                        exact_eas_json=json.dumps([int(native_ea)]),
                        native_ranges_json=json.dumps(
                            [
                                {
                                    "start_ea": int(native_ea),
                                    "end_ea": int(native_ea) + 1,
                                }
                            ],
                            sort_keys=True,
                        ),
                        primary_anchor_ea=int(native_ea),
                        current_serial=live_serial,
                        mba_generation=int(mutation_gateway.identity_index.generation),
                        evidence_generation=int(
                            mutation_gateway.identity_index.evidence_generation
                        ),
                        maturity=mmat_label(int(mutation_gateway.maturity)),
                        outcome="bound" if binding is not None else "unbound",
                        candidates_json=json.dumps(
                            [] if candidate is None else [candidate],
                            sort_keys=True,
                        ),
                        reason=(
                            "exact boundary-port ownership bind"
                            if binding is not None
                            else "boundary-port ownership bind rejected"
                        ),
                    )
                )
            except Exception:
                logger.debug(
                    "boundary-port identity observation failed",
                    exc_info=True,
                )
        return binding

    def bind_existing(native_ea: int) -> _BoundaryPortBlockBinding | None:
        imported = imported_by_ea.get(int(native_ea), ())
        if len(imported) > 1:
            return None
        if len(imported) == 1:
            return _BoundaryPortBlockBinding(
                native_ea=int(native_ea),
                imported_key=imported[0],
            )
        live = find_unique_live_block_by_ea(mba, int(native_ea))
        if live is None:
            return None
        return _BoundaryPortBlockBinding(
            native_ea=int(native_ea),
            live_block=live,
        )

    def exact_predicate_orientation(
        port: DetachedSnippetConditionalBoundaryPort,
        source: _BoundaryPortBlockBinding | None,
    ) -> bool | None:
        orientation = _exact_live_predicate_true_is_taken(port, source)
        proof_kind = "live"
        if orientation is None:
            orientation = _exact_imported_predicate_true_is_taken(
                port,
                source,
                templates_by_target=template_by_target,
            )
            proof_kind = "imported"
        proven = port.predicate_true_is_taken in (True, False) and orientation in (
            True,
            False,
        )
        relation = (
            None
            if not proven
            else (
                "matching"
                if orientation is bool(port.predicate_true_is_taken)
                else "inverted"
            )
        )
        preserved_target_is_current_taken = relation == "matching" if proven else None
        predicate_shape: dict[str, object] = {}
        if source is not None and source.imported_key is not None:
            template_target_ea, template_serial = source.imported_key
            proof_template = template_by_target.get(int(template_target_ea))
            proof_block = (
                None
                if proof_template is None
                else _template_block_by_serial(proof_template, int(template_serial))
            )
            proof_predicate = (
                None
                if proof_block is None or not proof_block.instructions
                else proof_block.instructions[-1]
            )
            if proof_block is not None:
                predicate_shape["template_block"] = (
                    f"blk{int(proof_block.source_serial)}"
                    f"@0x{int(proof_block.native_entry_ea):X}"
                )
                predicate_shape["successor_count"] = len(proof_block.successor_serials)
            if proof_predicate is not None:
                diagnostic_condition_opcodes = {
                    2: (int(ida_hexrays.m_jb), int(ida_hexrays.m_jae)),
                    3: (int(ida_hexrays.m_jae), int(ida_hexrays.m_jb)),
                    4: (int(ida_hexrays.m_jz), int(ida_hexrays.m_jnz)),
                    5: (int(ida_hexrays.m_jnz), int(ida_hexrays.m_jz)),
                    6: (int(ida_hexrays.m_jbe), int(ida_hexrays.m_ja)),
                    7: (int(ida_hexrays.m_ja), int(ida_hexrays.m_jbe)),
                    12: (int(ida_hexrays.m_jl), int(ida_hexrays.m_jge)),
                    13: (int(ida_hexrays.m_jge), int(ida_hexrays.m_jl)),
                    14: (int(ida_hexrays.m_jle), int(ida_hexrays.m_jg)),
                    15: (int(ida_hexrays.m_jg), int(ida_hexrays.m_jle)),
                }.get(int(port.condition_code or -1))
                predicate_shape.update(
                    {
                        "predicate_ea": int(proof_predicate.ea),
                        "predicate_opcode": int(proof_predicate.opcode),
                        "left_type": int(proof_predicate.l.t),
                        "left_size": int(proof_predicate.l.size),
                        "right_type": int(proof_predicate.r.t),
                        "right_size": int(proof_predicate.r.size),
                        "dest_type": int(proof_predicate.d.t),
                        "dest_block": (
                            int(proof_predicate.d.b)
                            if int(proof_predicate.d.t) == int(ida_hexrays.mop_b)
                            else None
                        ),
                        "expected_condition_opcodes": diagnostic_condition_opcodes,
                    }
                )
                if int(proof_predicate.l.t) == int(ida_hexrays.mop_d):
                    nested_predicate = proof_predicate.l.d

                    def diagnostic_expression(
                        expression: object,
                        depth: int = 0,
                    ) -> dict[str, object]:
                        row: dict[str, object] = {
                            "ea": int(expression.ea),
                            "opcode": int(expression.opcode),
                            "left_type": int(expression.l.t),
                            "left_size": int(expression.l.size),
                            "right_type": int(expression.r.t),
                            "right_size": int(expression.r.size),
                        }
                        if depth < 4 and int(expression.l.t) == int(ida_hexrays.mop_d):
                            row["left_expression"] = diagnostic_expression(
                                expression.l.d,
                                depth + 1,
                            )
                        return row

                    predicate_shape.update(
                        {
                            "nested_predicate_ea": int(nested_predicate.ea),
                            "nested_predicate_opcode": int(nested_predicate.opcode),
                            "nested_left_type": int(nested_predicate.l.t),
                            "nested_left_size": int(nested_predicate.l.size),
                            "nested_right_type": int(nested_predicate.r.t),
                            "nested_right_size": int(nested_predicate.r.size),
                            "predicate_expression": diagnostic_expression(
                                nested_predicate
                            ),
                        }
                    )
        if mutation_gateway is not None:
            try:
                from d810.core.maturity_labels import mmat_label
                from d810.core.observability import emit as emit_diagnostic
                from d810.core.observability_events import IdentityDecisionObserved

                emit_diagnostic(
                    IdentityDecisionObserved(
                        session_id=mutation_gateway.session_id,
                        func_ea=int(mutation_gateway.function_ea),
                        decision_kind="conditional_predicate_orientation",
                        consumer="detached_snippet_import",
                        identity_role=port.source_owner.value,
                        native_key_json=mutation_gateway.native_key.to_json(),
                        exact_eas_json=json.dumps(
                            [int(port.source_block_ea), int(port.predicate_ea)]
                        ),
                        native_ranges_json=json.dumps(
                            [
                                {
                                    "start_ea": int(port.source_block_ea),
                                    "end_ea": int(port.predicate_ea) + 1,
                                }
                            ],
                            sort_keys=True,
                        ),
                        primary_anchor_ea=int(port.predicate_ea),
                        current_serial=(
                            None
                            if source is None or source.live_block is None
                            else int(source.live_block.serial)
                        ),
                        mba_generation=int(mutation_gateway.identity_index.generation),
                        evidence_generation=int(
                            mutation_gateway.identity_index.evidence_generation
                        ),
                        maturity=mmat_label(int(mutation_gateway.maturity)),
                        outcome="matched" if proven else "rejected",
                        candidates_json=json.dumps(
                            [
                                {
                                    "condition_code": port.condition_code,
                                    "expected_true_is_taken": port.predicate_true_is_taken,
                                    "observed_true_is_taken": orientation,
                                    "predicate_constant": port.predicate_constant,
                                    "predicate_register": port.predicate_register,
                                    "predicate_size": port.predicate_size,
                                    "proof_kind": proof_kind,
                                    "relation": relation,
                                    **predicate_shape,
                                }
                            ],
                            sort_keys=True,
                        ),
                        reason=(
                            f"exact {proof_kind} predicate orientation proven ({relation})"
                            if proven
                            else f"exact {proof_kind} predicate orientation rejected"
                        ),
                    )
                )
            except Exception:
                logger.debug(
                    "conditional predicate orientation observation failed",
                    exc_info=True,
                )
        return preserved_target_is_current_taken

    def bind_conditional_source(
        record: DetachedSnippetTemplateConditionalBoundaryPort,
        template: DetachedSnippetTemplate,
    ) -> tuple[_BoundaryPortBlockBinding | None, bool, bool, bool | None]:
        port = record.port
        resolver_cut_opcodes = (
            (
                {
                    int(ida_hexrays.m_jcnd),
                    int(ida_hexrays.m_jz),
                    int(ida_hexrays.m_jnz),
                    int(ida_hexrays.m_jae),
                    int(ida_hexrays.m_jb),
                    int(ida_hexrays.m_ja),
                    int(ida_hexrays.m_jbe),
                    int(ida_hexrays.m_jg),
                    int(ida_hexrays.m_jge),
                    int(ida_hexrays.m_jl),
                    int(ida_hexrays.m_jle),
                }
                if port.source_owner == DetachedSnippetBoundaryPortOwner.LIVE
                else {
                    int(ida_hexrays.m_mov),
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                    int(ida_hexrays.m_ijmp),
                    int(ida_hexrays.m_jcnd),
                    int(ida_hexrays.m_jz),
                    int(ida_hexrays.m_jnz),
                    int(ida_hexrays.m_jae),
                    int(ida_hexrays.m_jb),
                    int(ida_hexrays.m_ja),
                    int(ida_hexrays.m_jbe),
                    int(ida_hexrays.m_jg),
                    int(ida_hexrays.m_jge),
                    int(ida_hexrays.m_jl),
                    int(ida_hexrays.m_jle),
                }
            )
            if port.predicate_register is not None
            and port.predicate_constant is not None
            and port.old_taken_target_ea is None
            and port.old_fallthrough_target_ea is None
            else None
        )
        source_serial = record.source_serial
        if port.source_owner == DetachedSnippetBoundaryPortOwner.IMPORTED:
            exact_source_serial = _select_template_block_serial_by_native_ea(
                template.blocks,
                template.owned_ranges,
                int(port.source_block_ea),
                exact_instruction_ea=int(port.predicate_ea),
                exact_instruction_opcodes=resolver_cut_opcodes,
            )
            if exact_source_serial is not None:
                source_serial = int(exact_source_serial)
        source = bind(
            port.source_owner,
            int(port.source_block_ea),
            template=template,
            template_serial=source_serial,
            exact_instruction_ea=port.predicate_ea,
            exact_instruction_opcodes=resolver_cut_opcodes,
        )
        logical_source_complete = (
            port.logical_source_anchor_ea is not None
            and int(port.logical_source_anchor_ea) > 0
            and port.predicate_ida_stkoff is not None
            and port.predicate_size is not None
            and int(port.predicate_size) > 0
            and (
                port.predicate_stack_value is not None or port.condition_code in (4, 5)
            )
        )
        resolver_cut_complete = (
            port.source_owner == DetachedSnippetBoundaryPortOwner.IMPORTED
            and port.old_taken_target_ea is None
            and port.old_fallthrough_target_ea is None
            and port.predicate_register is not None
            and port.predicate_size is not None
            and int(port.predicate_size) > 0
            and port.predicate_constant is not None
            and port.condition_code in {2, 3, 4, 5, 6, 7, 12, 13, 14, 15}
        )
        materialize_logical_source = False
        if logical_source_complete:
            assert port.logical_source_anchor_ea is not None
            logical_source_owner = port.logical_source_owner or port.source_owner
            source = bind(
                logical_source_owner,
                int(port.logical_source_anchor_ea),
                template=template,
                template_serial=(
                    record.logical_source_serial
                    if port.logical_source_owner is not None
                    else record.source_serial
                ),
                exact_instruction_ea=int(port.logical_source_anchor_ea),
            )
            materialize_logical_source = source is not None
        preserved_orientation = exact_predicate_orientation(port, source)
        return (
            source,
            materialize_logical_source,
            source is not None
            and resolver_cut_complete
            and preserved_orientation is None,
            preserved_orientation,
        )

    conditional_source_resolutions: dict[
        tuple[int, int],
        tuple[_BoundaryPortBlockBinding | None, bool, bool, bool | None],
    ] = {}
    boundary_sources: dict[
        tuple[int, DetachedSnippetBoundaryPortOwner],
        dict[
            tuple[tuple[int, int] | None, int | None],
            _BoundaryPortBlockBinding,
        ],
    ] = {}
    for template in selected:
        for record in template.boundary_ports.conditional:
            resolution = bind_conditional_source(record, template)
            conditional_source_resolutions[(id(template), id(record))] = resolution
            source = resolution[0]
            if source is None:
                continue
            key = (int(record.port.predicate_ea), record.port.source_owner)
            boundary_sources.setdefault(key, {})[
                _boundary_port_binding_identity(source)
            ] = source

    def bind_conditional_target(
        *,
        owner: DetachedSnippetBoundaryPortOwner,
        native_ea: int,
        is_boundary_source: bool,
        template: DetachedSnippetTemplate,
        template_serial: int | None,
    ) -> _BoundaryPortBlockBinding | None:
        if is_boundary_source:
            candidates = boundary_sources.get((int(native_ea), owner), {})
            return next(iter(candidates.values())) if len(candidates) == 1 else None
        return bind(
            owner,
            int(native_ea),
            template=template,
            template_serial=template_serial,
            exact_instruction_ea=int(native_ea),
        )

    direct_candidates: dict[
        tuple[str, int, int],
        list[
            tuple[
                DetachedSnippetTemplateDirectBoundaryPort,
                DetachedSnippetTemplate,
                _BoundaryPortBlockBinding,
                _BoundaryPortBlockBinding,
                tuple[_BoundaryPortBlockBinding, ...],
            ]
        ],
    ] = {}
    conditional: list[_ConditionalBoundaryPortMutation] = []
    conditional_source_eas: set[int] = set()
    for template in selected:
        for record in template.boundary_ports.direct:
            port = record.port
            source = (
                bind(
                    port.source_owner,
                    int(port.source_block_ea),
                    template=template,
                    template_serial=record.source_serial,
                    exact_instruction_ea=port.source_instruction_ea,
                )
                if port.source_owner == DetachedSnippetBoundaryPortOwner.IMPORTED
                else (
                    _BoundaryPortBlockBinding(
                        native_ea=int(port.source_block_ea),
                        live_block=source_block,
                    )
                    if (
                        source_block := find_unique_live_block_by_ea(
                            mba,
                            int(port.source_instruction_ea),
                        )
                    )
                    is not None
                    else None
                )
            )
            endpoint = bind(
                port.endpoint_owner,
                int(port.endpoint_block_ea),
                template=template,
                template_serial=record.endpoint_serial,
                exact_instruction_ea=(
                    port.source_instruction_ea
                    if port.delivery_mode == "terminal_goto"
                    and int(port.endpoint_block_ea) == int(port.source_block_ea)
                    else None
                ),
            )
            target = bind(
                port.target_owner,
                int(port.target_ea),
                template=template,
                template_serial=record.target_serial,
                exact_instruction_ea=int(port.target_ea),
            )
            old_successor_serials = (
                record.old_successor_serials
                if len(record.old_successor_serials) == len(port.old_successor_eas)
                else (None,) * len(port.old_successor_eas)
            )
            explicit_old_owners = (
                port.old_successor_owners
                if len(port.old_successor_owners) == len(port.old_successor_eas)
                else (None,) * len(port.old_successor_eas)
            )
            old_target_rows = tuple(
                (
                    int(old_ea),
                    (
                        bind(
                            old_owner,
                            int(old_ea),
                            template=template,
                            template_serial=(
                                int(old_serial) if old_serial is not None else None
                            ),
                        )
                        if old_owner is not None
                        else (
                            bind(
                                DetachedSnippetBoundaryPortOwner.IMPORTED,
                                int(old_ea),
                                template=template,
                                template_serial=int(old_serial),
                            )
                            if old_serial is not None
                            else bind_existing(int(old_ea))
                        )
                    ),
                )
                for old_ea, old_serial, old_owner in zip(
                    port.old_successor_eas,
                    old_successor_serials,
                    explicit_old_owners,
                )
            )
            old_targets = tuple(
                binding for _, binding in old_target_rows if binding is not None
            )
            if source is None or endpoint is None or target is None:
                logger.info(
                    "detached snippet boundary-port preflight abstained: "
                    "kind=direct source=0x%X instruction=0x%X "
                    "endpoint=0x%X target=0x%X source_bound=%s "
                    "endpoint_bound=%s target_bound=%s missing_old=%s "
                    "reason=direct_binding",
                    int(port.source_block_ea),
                    int(port.source_instruction_ea),
                    int(port.endpoint_block_ea),
                    int(port.target_ea),
                    source is not None,
                    endpoint is not None,
                    target is not None,
                    [
                        f"0x{int(old_ea):X}"
                        for old_ea, binding in old_target_rows
                        if binding is None
                    ],
                )
                return None
            if endpoint.imported_key is not None:
                endpoint_template = template_by_target[int(endpoint.imported_key[0])]
                endpoint_block = _template_block_by_serial(
                    endpoint_template,
                    int(endpoint.imported_key[1]),
                )
                successor_eas = (
                    None
                    if endpoint_block is None
                    else _template_successor_eas(
                        endpoint_template,
                        endpoint_block,
                    )
                )
                endpoint_tail_is_call = bool(
                    endpoint_block is not None
                    and endpoint_block.instructions
                    and int(endpoint_block.instructions[-1].opcode)
                    in {
                        int(ida_hexrays.m_call),
                        int(ida_hexrays.m_icall),
                    }
                )
            else:
                successor_eas = _live_successor_eas(mba, endpoint.live_block)
                endpoint_tail_is_call = bool(
                    endpoint.live_block is not None
                    and endpoint.live_block.tail is not None
                    and int(endpoint.live_block.tail.opcode)
                    in {
                        int(ida_hexrays.m_call),
                        int(ida_hexrays.m_icall),
                    }
                )
            old_successors = {int(ea) for ea in port.old_successor_eas}
            pruned_live_frontier = (
                endpoint.imported_key is None
                and successor_eas == ()
                and bool(old_successors)
                and port.delivery_mode == "redirect_edge"
            )
            if not pruned_live_frontier and len(old_targets) != len(
                port.old_successor_eas
            ):
                logger.info(
                    "detached snippet boundary-port preflight abstained: "
                    "kind=direct source=0x%X instruction=0x%X "
                    "endpoint=0x%X target=0x%X missing_old=%s "
                    "reason=direct_binding",
                    int(port.source_block_ea),
                    int(port.source_instruction_ea),
                    int(port.endpoint_block_ea),
                    int(port.target_ea),
                    [
                        f"0x{int(old_ea):X}"
                        for old_ea, binding in old_target_rows
                        if binding is None
                    ],
                )
                return None
            if (
                successor_eas is None
                or (
                    old_successors
                    and not old_successors.issubset({int(ea) for ea in successor_eas})
                    and not pruned_live_frontier
                )
                or (
                    not old_successors
                    and port.delivery_mode not in {"terminal_goto", "preserve_call"}
                )
                or (port.delivery_mode == "preserve_call" and not endpoint_tail_is_call)
            ):
                logger.info(
                    "detached snippet boundary-port preflight abstained: "
                    "kind=direct source=0x%X instruction=0x%X "
                    "endpoint=0x%X expected_old=%s actual=%s "
                    "delivery=%s reason=direct_topology",
                    int(port.source_block_ea),
                    int(port.source_instruction_ea),
                    int(port.endpoint_block_ea),
                    [f"0x{ea:X}" for ea in sorted(old_successors)],
                    (
                        None
                        if successor_eas is None
                        else [f"0x{int(ea):X}" for ea in successor_eas]
                    ),
                    port.delivery_mode,
                )
                return None
            endpoint_key = (
                "imported" if endpoint.imported_key is not None else "live",
                (
                    int(endpoint.imported_key[0])
                    if endpoint.imported_key is not None
                    else int(endpoint.live_block.serial)
                ),
                (
                    int(endpoint.imported_key[1])
                    if endpoint.imported_key is not None
                    else 0
                ),
            )
            direct_candidates.setdefault(endpoint_key, []).append(
                (record, template, endpoint, target, old_targets)
            )

        for record in template.boundary_ports.conditional:
            port = record.port
            (
                source,
                materialize_logical_source,
                materialize_resolver_cut,
                preserved_predicate_true_is_taken,
            ) = conditional_source_resolutions[(id(template), id(record))]
            preserve_live_predicate = preserved_predicate_true_is_taken in (
                True,
                False,
            )
            taken_target = bind_conditional_target(
                owner=port.taken_target_owner,
                native_ea=int(port.taken_target_ea),
                is_boundary_source=port.taken_target_is_boundary_source,
                template=template,
                template_serial=record.taken_target_serial,
            )
            fallthrough_target = bind_conditional_target(
                owner=port.fallthrough_target_owner,
                native_ea=int(port.fallthrough_target_ea),
                is_boundary_source=port.fallthrough_target_is_boundary_source,
                template=template,
                template_serial=record.fallthrough_target_serial,
            )
            old_taken_target = (
                None
                if port.old_taken_target_ea is None
                else (
                    bind(
                        port.old_taken_target_owner,
                        int(port.old_taken_target_ea),
                        template=template,
                        template_serial=record.old_taken_target_serial,
                        exact_instruction_ea=int(port.old_taken_target_ea),
                    )
                    if port.old_taken_target_owner is not None
                    else bind_existing(int(port.old_taken_target_ea))
                )
            )
            old_fallthrough_target = (
                None
                if port.old_fallthrough_target_ea is None
                else (
                    bind(
                        port.old_fallthrough_target_owner,
                        int(port.old_fallthrough_target_ea),
                        template=template,
                        template_serial=record.old_fallthrough_target_serial,
                        exact_instruction_ea=int(port.old_fallthrough_target_ea),
                    )
                    if port.old_fallthrough_target_owner is not None
                    else bind_existing(int(port.old_fallthrough_target_ea))
                )
            )
            distinct_bindings = (
                source is not None
                and taken_target is not None
                and fallthrough_target is not None
                and _boundary_port_binding_identity(source)
                not in {
                    _boundary_port_binding_identity(taken_target),
                    _boundary_port_binding_identity(fallthrough_target),
                }
                and _boundary_port_binding_identity(taken_target)
                != _boundary_port_binding_identity(fallthrough_target)
            )
            if (
                source is None
                or taken_target is None
                or fallthrough_target is None
                or int(port.taken_target_ea) == int(port.fallthrough_target_ea)
                or not distinct_bindings
            ):
                logger.info(
                    "detached snippet boundary-port preflight abstained: "
                    "kind=conditional source=0x%X predicate=0x%X "
                    "old_taken=%s old_fallthrough=%s "
                    "taken=0x%X fallthrough=0x%X source_bound=%s "
                    "old_taken_bound=%s old_fallthrough_bound=%s "
                    "taken_bound=%s fallthrough_bound=%s "
                    "logical_anchor=%s logical_bound=%s "
                    "reason=conditional_binding",
                    int(port.source_block_ea),
                    int(port.predicate_ea),
                    (
                        None
                        if port.old_taken_target_ea is None
                        else f"0x{int(port.old_taken_target_ea):X}"
                    ),
                    (
                        None
                        if port.old_fallthrough_target_ea is None
                        else f"0x{int(port.old_fallthrough_target_ea):X}"
                    ),
                    int(port.taken_target_ea),
                    int(port.fallthrough_target_ea),
                    source is not None,
                    old_taken_target is not None,
                    old_fallthrough_target is not None,
                    taken_target is not None,
                    fallthrough_target is not None,
                    (
                        None
                        if port.logical_source_anchor_ea is None
                        else f"0x{int(port.logical_source_anchor_ea):X}"
                    ),
                    materialize_logical_source,
                )
                return None
            logical_source_shape = True
            logical_source_nsucc = None
            if materialize_logical_source and source.imported_key is not None:
                logical_template = template_by_target[int(source.imported_key[0])]
                logical_block = _template_block_by_serial(
                    logical_template,
                    int(source.imported_key[1]),
                )
                logical_source_nsucc = (
                    None
                    if logical_block is None
                    else len(logical_block.successor_serials)
                )
                logical_source_shape = bool(
                    logical_block is not None
                    and logical_block.instructions
                    and (
                        logical_source_nsucc in (0, 1)
                        or (
                            logical_source_nsucc == 2
                            and port.logical_source_replaces_dispatcher_envelope
                        )
                    )
                )
            elif materialize_logical_source:
                logical_source_nsucc = (
                    None
                    if source.live_block is None
                    else int(source.live_block.nsucc())
                )
                logical_source_shape = bool(
                    source.live_block is not None
                    and source.live_block.head is not None
                    and logical_source_nsucc in (0, 1)
                )
            if materialize_logical_source and not logical_source_shape:
                logger.info(
                    "detached snippet boundary-port preflight abstained: "
                    "kind=conditional source=0x%X predicate=0x%X "
                    "logical_anchor=0x%X nsucc=%s "
                    "reason=logical_source_shape",
                    int(port.source_block_ea),
                    int(port.predicate_ea),
                    int(port.logical_source_anchor_ea),
                    logical_source_nsucc,
                )
                return None
            if source.imported_key is not None:
                source_template = template_by_target[int(source.imported_key[0])]
                source_block = _template_block_by_serial(
                    source_template,
                    int(source.imported_key[1]),
                )
                successor_eas = (
                    None
                    if source_block is None
                    else _template_successor_eas(source_template, source_block)
                )
                taken_ea = (
                    None
                    if source_block is None
                    else _template_conditional_taken_ea(
                        source_template,
                        source_block,
                    )
                )
                tail_ea = (
                    None
                    if source_block is None or not source_block.instructions
                    else int(source_block.instructions[-1].ea)
                )
                tail_opcode = (
                    None
                    if source_block is None or not source_block.instructions
                    else int(source_block.instructions[-1].opcode)
                )
            else:
                successor_eas = _live_successor_eas(mba, source.live_block)
                taken_ea = _live_conditional_taken_ea(mba, source.live_block)
                tail_ea = (
                    None
                    if source.live_block.tail is None
                    else int(source.live_block.tail.ea)
                )
                tail_opcode = (
                    None
                    if source.live_block.tail is None
                    else int(source.live_block.tail.opcode)
                )
            resolver_return_envelope = False
            if (
                materialize_resolver_cut
                and source.imported_key is not None
                and source_block is not None
                and len(source_block.successor_serials) == 1
            ):
                return_block = _template_block_by_serial(
                    source_template,
                    int(source_block.successor_serials[0]),
                )
                resolver_return_envelope = bool(
                    return_block is not None
                    and len(return_block.instructions) == 1
                    and int(return_block.instructions[0].ea) == int(port.predicate_ea)
                    and int(return_block.instructions[0].opcode)
                    == int(ida_hexrays.m_ret)
                    and not return_block.successor_serials
                )
            resolver_cut_source_shape = (
                materialize_resolver_cut
                and source.imported_key is not None
                and (successor_eas == () or resolver_return_envelope)
                and tail_ea == int(port.predicate_ea)
                and tail_opcode
                in {
                    int(ida_hexrays.m_mov),
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                    int(ida_hexrays.m_ijmp),
                }
            )
            if materialize_resolver_cut and not resolver_cut_source_shape:
                logger.info(
                    "detached snippet boundary-port preflight abstained: "
                    "kind=conditional source=0x%X predicate=0x%X "
                    "successors=%s tail=%s opcode=%s "
                    "template_key=%s template_block=%s instructions=%s "
                    "reason=resolver_cut_source_shape",
                    int(port.source_block_ea),
                    int(port.predicate_ea),
                    successor_eas,
                    None if tail_ea is None else f"0x{tail_ea:X}",
                    tail_opcode,
                    source.imported_key,
                    (
                        None
                        if source_block is None
                        else (
                            int(source_block.source_serial),
                            f"0x{int(source_block.native_entry_ea):X}",
                        )
                    ),
                    (
                        ()
                        if source_block is None
                        else tuple(
                            (f"0x{int(instruction.ea):X}", int(instruction.opcode))
                            for instruction in source_block.instructions
                        )
                    ),
                )
                return None
            pruned_live_conditional = (
                source.imported_key is None
                and source.live_block is not None
                and successor_eas == ()
                and source.live_block.tail is not None
                and ida_hexrays.is_mcode_jcond(int(source.live_block.tail.opcode))
                and tail_ea == int(port.predicate_ea)
            )
            if (
                not materialize_logical_source
                and not materialize_resolver_cut
                and not preserve_live_predicate
                and not pruned_live_conditional
                and (
                    port.old_taken_target_ea is None
                    or port.old_fallthrough_target_ea is None
                    or old_taken_target is None
                    or old_fallthrough_target is None
                )
            ):
                logger.info(
                    "detached snippet boundary-port preflight abstained: "
                    "kind=conditional source=0x%X predicate=0x%X "
                    "old_taken=%s old_fallthrough=%s "
                    "source_bound=%s preserve_exact=%s "
                    "materialize_logical=%s materialize_cut=%s "
                    "reason=conditional_binding",
                    int(port.source_block_ea),
                    int(port.predicate_ea),
                    (
                        None
                        if port.old_taken_target_ea is None
                        else f"0x{int(port.old_taken_target_ea):X}"
                    ),
                    (
                        None
                        if port.old_fallthrough_target_ea is None
                        else f"0x{int(port.old_fallthrough_target_ea):X}"
                    ),
                    source is not None,
                    preserve_live_predicate,
                    materialize_logical_source,
                    materialize_resolver_cut,
                )
                return None
            if (
                not materialize_logical_source
                and not materialize_resolver_cut
                and not preserve_live_predicate
                and not pruned_live_conditional
                and (
                    port.old_taken_target_ea is None
                    or port.old_fallthrough_target_ea is None
                    or successor_eas is None
                    or len(successor_eas) != 2
                    or {int(ea) for ea in successor_eas}
                    != {
                        int(port.old_taken_target_ea),
                        int(port.old_fallthrough_target_ea),
                    }
                    or taken_ea != int(port.old_taken_target_ea)
                    or tail_ea != int(port.predicate_ea)
                )
            ):
                logger.info(
                    "detached snippet boundary-port preflight abstained: "
                    "kind=conditional source=0x%X predicate=0x%X "
                    "expected_old=[%s,%s] actual=%s taken=%s "
                    "tail=%s reason=conditional_topology",
                    int(port.source_block_ea),
                    int(port.predicate_ea),
                    (
                        None
                        if port.old_taken_target_ea is None
                        else f"0x{int(port.old_taken_target_ea):X}"
                    ),
                    (
                        None
                        if port.old_fallthrough_target_ea is None
                        else f"0x{int(port.old_fallthrough_target_ea):X}"
                    ),
                    (
                        None
                        if successor_eas is None
                        else [f"0x{int(ea):X}" for ea in successor_eas]
                    ),
                    None if taken_ea is None else f"0x{int(taken_ea):X}",
                    None if tail_ea is None else f"0x{int(tail_ea):X}",
                )
                return None
            conditional_source_eas.add(int(source.native_ea))
            conditional.append(
                _ConditionalBoundaryPortMutation(
                    record=record,
                    source=source,
                    old_taken_target=old_taken_target,
                    old_fallthrough_target=old_fallthrough_target,
                    taken_target=taken_target,
                    fallthrough_target=fallthrough_target,
                    restore_pruned_source=pruned_live_conditional,
                    preserve_live_predicate=preserve_live_predicate,
                    preserved_predicate_true_is_taken=(
                        preserved_predicate_true_is_taken
                    ),
                    materialize_logical_source=materialize_logical_source,
                    materialize_resolver_cut=materialize_resolver_cut,
                )
            )

    direct: list[_DirectBoundaryPortMutation] = []
    for rows in direct_candidates.values():
        target_keys = {
            _boundary_port_binding_identity(target)
            for _record, _template, _endpoint, target, _old_targets in rows
        }
        if len(target_keys) != 1:
            logger.info(
                "detached snippet boundary-port preflight abstained: "
                "kind=direct endpoint=0x%X targets=%s "
                "bindings=%s "
                "reason=direct_target_conflict",
                int(rows[0][2].native_ea),
                [f"0x{int(row[3].native_ea):X}" for row in rows],
                [
                    (
                        f"0x{int(row[0].port.source_block_ea):X}",
                        f"0x{int(row[0].port.source_instruction_ea):X}",
                        row[0].port.target_owner.value,
                        row[3].imported_key,
                        (
                            None
                            if row[3].live_block is None
                            else (
                                f"blk{int(row[3].live_block.serial)}"
                                f"@0x{int(row[3].native_ea):X}"
                            )
                        ),
                    )
                    for row in rows
                ],
            )
            return None
        records = tuple(row[0] for row in rows)
        endpoint = rows[0][2]
        target = rows[0][3]
        old_by_ea: dict[int, _BoundaryPortBlockBinding] = {}
        for _record, _template, _endpoint, _target, old_targets in rows:
            for old_target in old_targets:
                old_by_ea[int(old_target.native_ea)] = old_target
        if int(endpoint.native_ea) in conditional_source_eas:
            logger.info(
                "detached snippet boundary-port preflight abstained: "
                "kind=direct endpoint=0x%X reason=source_kind_conflict",
                int(endpoint.native_ea),
            )
            return None
        direct.append(
            _DirectBoundaryPortMutation(
                records=records,
                endpoint=endpoint,
                old_targets=tuple(old_by_ea[ea] for ea in sorted(old_by_ea)),
                target=target,
            )
        )
    return _BoundaryPortMutationBatch(
        direct=tuple(sorted(direct, key=lambda row: int(row.endpoint.native_ea))),
        conditional=tuple(
            sorted(
                conditional,
                key=lambda row: int(row.source.native_ea),
            )
        ),
    )


def _resolve_boundary_port_block(
    binding: _BoundaryPortBlockBinding,
    created: Mapping[tuple[int, int], object],
) -> object | None:
    if binding.imported_key is not None:
        return created.get(binding.imported_key)
    return binding.live_block


def _rebind_boundary_port_block(
    mba: object,
    binding: _BoundaryPortBlockBinding,
    created: Mapping[tuple[int, int], object],
    *,
    exact_instruction_ea: int | None = None,
    exact_instruction_opcodes: Collection[int] | None = None,
    instruction_origins: Mapping[tuple[int, int], int] | None = None,
    templates_by_target: Mapping[int, DetachedSnippetTemplate] | None = None,
) -> object | None:
    """Resolve a port after earlier mutations may have renumbered the MBA.

    Inserting a helper block can invalidate both stored serials and SWIG block
    proxies.  Stable native instruction identity is therefore authoritative;
    the originally-created object is only a fallback for the first mutation,
    before any insertion has occurred.
    """
    pending_origins = {} if instruction_origins is None else instruction_origins
    current = None
    if binding.imported_key is not None and templates_by_target is not None:
        template_target_ea, source_serial = binding.imported_key
        template = templates_by_target.get(int(template_target_ea))
        if template is not None:
            current = _rebind_imported_template_block(
                mba,
                template,
                int(source_serial),
                pending_origins,
            )
    elif binding.imported_key is None:
        current = find_unique_live_block_by_ea(mba, int(binding.native_ea))
    if exact_instruction_ea is not None:
        mba_identity = stable_mba_identity(mba)
        accepted_opcodes = (
            {int(opcode) for opcode in exact_instruction_opcodes}
            if exact_instruction_opcodes is not None
            else (
                None
                if binding.exact_instruction_opcode is None
                else {int(binding.exact_instruction_opcode)}
            )
        )
        exact_matches = tuple(
            block
            for serial in range(int(mba.qty))
            for block in (mba.get_mblock(serial),)
            if any(
                int(instruction.ea) == int(exact_instruction_ea)
                or pending_origins.get((mba_identity, int(instruction.ea)))
                == int(exact_instruction_ea)
                or _IMPORTED_INSTRUCTION_ORIGINS.get(
                    (mba_identity, int(instruction.ea))
                )
                == int(exact_instruction_ea)
                for instruction in _instructions(block)
                if accepted_opcodes is None
                or int(instruction.opcode) in accepted_opcodes
            )
        )
        imported_origin_matches = tuple(
            block
            for serial in range(int(mba.qty))
            for block in (mba.get_mblock(serial),)
            if any(
                pending_origins.get((mba_identity, int(instruction.ea)))
                == int(exact_instruction_ea)
                or _IMPORTED_INSTRUCTION_ORIGINS.get(
                    (mba_identity, int(instruction.ea))
                )
                == int(exact_instruction_ea)
                for instruction in _instructions(block)
                if accepted_opcodes is None
                or int(instruction.opcode) in accepted_opcodes
            )
        )
        if binding.imported_key is not None and len(imported_origin_matches) == 1:
            current = imported_origin_matches[0]
        else:
            current = exact_matches[0] if len(exact_matches) == 1 else None
    if current is not None:
        return current
    if binding.imported_key is not None:
        return _resolve_boundary_port_block(binding, created)
    matches = _blocks_containing_ea(mba, int(binding.native_ea))
    instruction_backed = tuple(block for block in matches if _instructions(block))
    if len(instruction_backed) == 1:
        return instruction_backed[0]
    return _resolve_boundary_port_block(binding, created)


def _rebind_direct_boundary_evidence_blocks(
    mba: object,
    mutation: _DirectBoundaryPortMutation,
    created: Mapping[tuple[int, int], object],
    *,
    instruction_origins: Mapping[tuple[int, int], int],
    templates_by_target: Mapping[int, DetachedSnippetTemplate],
) -> tuple[object, object] | None:
    """Rebind one applied direct port after all structural insertions.

    The apply phase may split the exact resolver instruction away from the
    template block that originally owned it.  Capturing a receipt from the
    cached SWIG proxy can then attach the receipt to a neighboring block after
    serial renumbering.  Re-resolve the lowered instruction by native origin;
    ``m_goto`` is accepted because a successful terminal cut has already
    replaced the original indirect transfer at this point.
    """
    source_instruction_eas = {
        int(record.port.source_instruction_ea) for record in mutation.records
    }
    endpoint_instruction_ea = (
        next(iter(source_instruction_eas))
        if len(source_instruction_eas) == 1
        and all(
            record.port.delivery_mode == "terminal_goto"
            and int(record.port.endpoint_block_ea) == int(record.port.source_block_ea)
            for record in mutation.records
        )
        else None
    )
    receipt_opcodes = {
        int(ida_hexrays.m_mov),
        int(ida_hexrays.m_call),
        int(ida_hexrays.m_icall),
        int(ida_hexrays.m_ijmp),
        int(ida_hexrays.m_goto),
    }
    endpoint = _rebind_boundary_port_block(
        mba,
        mutation.endpoint,
        created,
        exact_instruction_ea=endpoint_instruction_ea,
        exact_instruction_opcodes=(
            receipt_opcodes if endpoint_instruction_ea is not None else None
        ),
        instruction_origins=instruction_origins,
        templates_by_target=templates_by_target,
    )
    target = _rebind_boundary_port_block(
        mba,
        mutation.target,
        created,
        instruction_origins=instruction_origins,
        templates_by_target=templates_by_target,
    )
    if endpoint is None or target is None:
        return None
    mba_identity = stable_mba_identity(mba)
    if endpoint_instruction_ea is not None and not any(
        (
            int(instruction.ea) == int(endpoint_instruction_ea)
            or instruction_origins.get((mba_identity, int(instruction.ea)))
            == int(endpoint_instruction_ea)
            or _IMPORTED_INSTRUCTION_ORIGINS.get((mba_identity, int(instruction.ea)))
            == int(endpoint_instruction_ea)
        )
        and int(instruction.opcode) in receipt_opcodes
        for instruction in _instructions(endpoint)
    ):
        logger.info(
            "direct boundary receipt abstained: source=0x%X instruction=0x%X "
            "reason=exact_source_pruned",
            int(mutation.records[0].port.source_block_ea),
            int(endpoint_instruction_ea),
        )
        return None
    first_port = mutation.records[0].port
    logger.info(
        "direct boundary receipt rebind: source=0x%X instruction=0x%X "
        "endpoint=blk%d@0x%X target=blk%d@0x%X endpoint_ops=%s",
        int(first_port.source_block_ea),
        int(first_port.source_instruction_ea),
        int(endpoint.serial),
        int(_unique_block_native_ea(endpoint) or int(endpoint.start)),
        int(target.serial),
        int(_unique_block_native_ea(target) or int(target.start)),
        tuple(
            (
                int(instruction.opcode),
                int(instruction.ea),
                instruction_origins.get((mba_identity, int(instruction.ea)))
                or _IMPORTED_INSTRUCTION_ORIGINS.get(
                    (mba_identity, int(instruction.ea))
                ),
            )
            for instruction in _instructions(endpoint)
        ),
    )
    return endpoint, target


def _rebind_imported_template_block(
    mba: object,
    template: DetachedSnippetTemplate,
    source_serial: int,
    instruction_origins: Mapping[tuple[int, int], int],
) -> object | None:
    """Resolve one imported template block through its pending provenance."""
    template_block = _template_block_by_serial(template, int(source_serial))
    if template_block is None:
        return None
    mba_identity = stable_mba_identity(mba)
    conditional_predicate_eas = tuple(
        int(binding.port.predicate_ea)
        for binding in template.boundary_ports.conditional
        if binding.source_serial is not None
        and int(binding.source_serial) == int(source_serial)
    )
    for predicate_ea in conditional_predicate_eas:
        matches = tuple(
            block
            for serial in range(int(mba.qty))
            for block in (mba.get_mblock(serial),)
            if any(
                bool(ida_hexrays.is_mcode_jcond(int(instruction.opcode)))
                and (
                    int(instruction.ea) == int(predicate_ea)
                    or instruction_origins.get((mba_identity, int(instruction.ea)))
                    == int(predicate_ea)
                    or _IMPORTED_INSTRUCTION_ORIGINS.get(
                        (mba_identity, int(instruction.ea))
                    )
                    == int(predicate_ea)
                )
                for instruction in _instructions(block)
            )
        )
        if len(matches) == 1:
            return matches[0]
    for captured in template_block.instructions:
        matches = tuple(
            block
            for serial in range(int(mba.qty))
            for block in (mba.get_mblock(serial),)
            if any(
                instruction_origins.get((mba_identity, int(instruction.ea)))
                == int(captured.ea)
                and int(instruction.opcode) == int(captured.opcode)
                for instruction in _instructions(block)
            )
        )
        if len(matches) == 1:
            return matches[0]
    return None


def _same_terminal_carrier_write(
    left: object,
    right: object,
) -> bool:
    return (
        int(left.opcode) == int(right.opcode)
        and left.l.equal_mops(right.l, int(ida_hexrays.EQ_IGNSIZE))
        and left.r.equal_mops(right.r, int(ida_hexrays.EQ_IGNSIZE))
        and left.d.equal_mops(right.d, int(ida_hexrays.EQ_IGNSIZE))
    )


def _preflight_imported_terminal_return_carriers(
    mba: object,
    function_ea: int,
    batch: _BoundaryPortMutationBatch,
    created: Mapping[tuple[int, int], object],
    pending_instruction_origins: Mapping[tuple[int, int], int],
) -> tuple[_ImportedTerminalReturnCarrierInsertion, ...] | None:
    """Bind each terminal port to one private imported return block.

    The conditional port and its captured ABI return assignment are one
    semantic transaction.  The carrier is selected by terminal identity, not
    by predicate EA: multiple native state writers can prove the same terminal
    route, while only one may still retain the early-maturity return write.
    """
    templates_by_identity: dict[
        tuple[int, int, int],
        list[_TerminalReturnCarrierTemplate],
    ] = {}
    for (
        owner_ea,
        _source_ea,
        _state,
    ), template in _TERMINAL_RETURN_CARRIER_TEMPLATES.items():
        if int(owner_ea) != int(function_ea):
            continue
        request = template.request
        identity = (
            int(request.terminal_target_ea),
            int(request.state_var_reg),
            int(request.state_constant) & 0xFFFFFFFF,
        )
        templates_by_identity.setdefault(identity, []).append(template)

    mba_identity = stable_mba_identity(mba)
    planned_by_target: dict[
        tuple[int, int],
        _ImportedTerminalReturnCarrierInsertion,
    ] = {}
    closing_opcodes = {
        int(ida_hexrays.m_call),
        int(ida_hexrays.m_icall),
        int(ida_hexrays.m_ext),
        int(ida_hexrays.m_goto),
        int(ida_hexrays.m_ijmp),
        int(ida_hexrays.m_jtbl),
        int(ida_hexrays.m_ret),
    }
    for mutation in batch.conditional:
        port = mutation.record.port
        if port.resolver_kind != "preopt_terminal_return_boundary":
            continue
        if port.state_register is None:
            logger.info(
                "detached snippet terminal carrier preflight abstained: "
                "predicate=0x%X reason=state_register_missing",
                int(port.predicate_ea),
            )
            return None
        terminal_arms = tuple(
            (target_ea, state, owner, binding)
            for target_ea, state, owner, binding in (
                (
                    port.taken_target_ea,
                    port.taken_state,
                    port.taken_target_owner,
                    mutation.taken_target,
                ),
                (
                    port.fallthrough_target_ea,
                    port.fallthrough_state,
                    port.fallthrough_target_owner,
                    mutation.fallthrough_target,
                ),
            )
            if state is not None
        )
        if len(terminal_arms) != 1:
            logger.info(
                "detached snippet terminal carrier preflight abstained: "
                "predicate=0x%X terminal_arms=%d reason=terminal_arm_identity",
                int(port.predicate_ea),
                len(terminal_arms),
            )
            return None
        terminal_target_ea, state_constant, owner, target_binding = terminal_arms[0]
        if (
            owner != DetachedSnippetBoundaryPortOwner.IMPORTED
            or target_binding.imported_key is None
        ):
            logger.info(
                "detached snippet terminal carrier preflight abstained: "
                "predicate=0x%X target=0x%X reason=terminal_arm_not_imported",
                int(port.predicate_ea),
                int(terminal_target_ea),
            )
            return None
        identity = (
            int(terminal_target_ea),
            int(port.state_register),
            int(state_constant) & 0xFFFFFFFF,
        )
        carrier_templates = templates_by_identity.get(identity, ())
        if len(carrier_templates) != 1:
            logger.info(
                "detached snippet terminal carrier preflight abstained: "
                "predicate=0x%X target=0x%X state=0x%X templates=%d "
                "reason=carrier_identity",
                int(port.predicate_ea),
                int(terminal_target_ea),
                int(state_constant) & 0xFFFFFFFF,
                len(carrier_templates),
            )
            return None
        template = carrier_templates[0]
        prepared_instruction = _prepare_terminal_return_carrier_instruction(
            mba,
            template,
        )
        if prepared_instruction is None or not _is_stable_terminal_carrier_write(
            prepared_instruction
        ):
            logger.info(
                "detached snippet terminal carrier preflight abstained: "
                "predicate=0x%X target=0x%X reason=carrier_drift",
                int(port.predicate_ea),
                int(terminal_target_ea),
            )
            return None
        target_block = _resolve_boundary_port_block(target_binding, created)
        if target_block is None:
            return None
        target_instructions = _instructions(target_block)
        target_native_origins = {
            int(native_ea)
            for instruction in target_instructions
            if (
                native_ea := pending_instruction_origins.get(
                    (mba_identity, int(instruction.ea))
                )
            )
            is not None
        }
        return_instructions = tuple(
            instruction
            for instruction in target_instructions
            if int(instruction.opcode) == int(ida_hexrays.m_ret)
        )
        source_block = _resolve_boundary_port_block(mutation.source, created)
        predecessor_serials = {int(serial) for serial in target_block.predset}
        allowed_predecessors = (
            set() if source_block is None else {int(source_block.serial)}
        )
        if (
            int(terminal_target_ea) not in target_native_origins
            or int(target_block.type) != int(ida_hexrays.BLT_0WAY)
            or int(target_block.nsucc()) != 0
            or len(return_instructions) != 1
            or not target_instructions
            or target_block.tail is None
            or int(target_instructions[-1].opcode) != int(ida_hexrays.m_ret)
            or int(target_block.tail.opcode) != int(ida_hexrays.m_ret)
            or any(
                int(instruction.opcode) in closing_opcodes
                or ida_hexrays.is_mcode_jcond(int(instruction.opcode))
                for instruction in target_instructions[:-1]
            )
            or not predecessor_serials.issubset(allowed_predecessors)
        ):
            logger.info(
                "detached snippet terminal carrier preflight abstained: "
                "predicate=0x%X target=blk%d@0x%X origins=%s preds=%s "
                "type=%d nsucc=%d returns=%d tail=%s reason=terminal_block_shape",
                int(port.predicate_ea),
                int(target_block.serial),
                int(terminal_target_ea),
                [f"0x{ea:X}" for ea in sorted(target_native_origins)],
                sorted(predecessor_serials),
                int(target_block.type),
                int(target_block.nsucc()),
                len(return_instructions),
                (None if target_block.tail is None else int(target_block.tail.opcode)),
            )
            return None
        return_writes = tuple(
            instruction
            for instruction in target_instructions
            if int(instruction.d.t) == int(ida_hexrays.mop_r)
            and int(instruction.d.r) == _return_mreg()
        )
        already_present = len(return_writes) == 1 and _same_terminal_carrier_write(
            return_writes[0],
            prepared_instruction,
        )
        if return_writes and not already_present:
            logger.info(
                "detached snippet terminal carrier preflight abstained: "
                "predicate=0x%X target=blk%d@0x%X "
                "reason=return_register_conflict",
                int(port.predicate_ea),
                int(target_block.serial),
                int(terminal_target_ea),
            )
            return None
        target_key = target_binding.imported_key
        insertion = _ImportedTerminalReturnCarrierInsertion(
            template=template,
            target=target_binding,
            target_block=target_block,
            owner_target_ea=int(target_key[0]),
            prepared_instruction=prepared_instruction,
            already_present=already_present,
        )
        previous = planned_by_target.setdefault(target_key, insertion)
        if previous != insertion:
            logger.info(
                "detached snippet terminal carrier preflight abstained: "
                "target=blk%d@0x%X reason=conflicting_terminal_carrier",
                int(target_block.serial),
                int(terminal_target_ea),
            )
            return None
    return tuple(planned_by_target[key] for key in sorted(planned_by_target))


def _apply_imported_terminal_return_carriers(
    mba: object,
    insertions: tuple[_ImportedTerminalReturnCarrierInsertion, ...],
    modifier: DeferredGraphModifier,
    pending_instruction_origins: dict[tuple[int, int], int],
    pending_owned_instruction_eas: dict[int, list[int]],
) -> int:
    mba_identity = stable_mba_identity(mba)
    changed = 0
    for insertion in insertions:
        if insertion.already_present:
            return_writes = tuple(
                instruction
                for instruction in _instructions(insertion.target_block)
                if int(instruction.d.t) == int(ida_hexrays.mop_r)
                and int(instruction.d.r) == _return_mreg()
            )
            if len(return_writes) != 1:
                raise RuntimeError(
                    "preflighted terminal return carrier disappeared before apply"
                )
            return_writes[0].set_persistent()
            continue
        assignment = ida_hexrays.minsn_t(insertion.prepared_instruction)
        assignment.set_persistent()
        native_carrier_ea = int(assignment.ea)
        imported_carrier_ea = int(mba.alloc_fict_ea(int(mba.entry_ea) + 1))
        assignment.setaddr(imported_carrier_ea)
        target_instructions = _instructions(insertion.target_block)
        previous = target_instructions[-2] if len(target_instructions) > 1 else None
        modifier.insert_instruction_now(
            insertion.target_block,
            assignment,
            previous,
            mark_dirty=True,
        )
        pending_instruction_origins[(mba_identity, imported_carrier_ea)] = (
            native_carrier_ea
        )
        pending_owned_instruction_eas[insertion.owner_target_ea].append(
            imported_carrier_ea
        )
        request = insertion.template.request
        logger.info(
            "imported terminal return carrier restored: "
            "target=blk%d@0x%X carrier=0x%X imported_ea=0x%X state=0x%X",
            int(insertion.target_block.serial),
            int(request.terminal_target_ea),
            native_carrier_ea,
            imported_carrier_ea,
            int(request.state_constant) & 0xFFFFFFFF,
        )
        changed += 1
    return changed


def _apply_boundary_port_batch(
    mba: object,
    batch: _BoundaryPortMutationBatch,
    created: Mapping[tuple[int, int], object],
    *,
    transparent_helpers: Collection[object] = (),
    pending_instruction_origins: Mapping[tuple[int, int], int] | None = None,
    selected_templates: tuple[DetachedSnippetTemplate, ...] = (),
    mutation_gateway: MbaMutationGateway,
) -> tuple[DetachedSnippetBoundaryPortResult, ...] | None:
    applied: list[DetachedSnippetBoundaryPortResult] = []
    instruction_origins = (
        {} if pending_instruction_origins is None else pending_instruction_origins
    )
    mba_identity = stable_mba_identity(mba)
    templates_by_target = {
        int(template.target_ea): template for template in selected_templates
    }
    transparent_helper_serials = {int(block.serial) for block in transparent_helpers}
    for mutation in batch.direct:
        first_record = mutation.records[0]
        logger.info(
            "boundary-port direct apply: source=0x%X instruction=0x%X "
            "target=0x%X delivery=%s records=%d",
            int(first_record.port.source_block_ea),
            int(first_record.port.source_instruction_ea),
            int(first_record.port.target_ea),
            first_record.port.delivery_mode,
            len(mutation.records),
        )
        delivery_modes = {record.port.delivery_mode for record in mutation.records}
        if len(delivery_modes) != 1:
            return None
        delivery_mode = next(iter(delivery_modes))
        source_instruction_eas = {
            int(record.port.source_instruction_ea) for record in mutation.records
        }
        endpoint_instruction_ea = (
            next(iter(source_instruction_eas))
            if delivery_mode == "terminal_goto"
            and len(source_instruction_eas) == 1
            and all(
                int(record.port.endpoint_block_ea) == int(record.port.source_block_ea)
                for record in mutation.records
            )
            else None
        )
        resolver_transfer_opcodes = {
            int(ida_hexrays.m_mov),
            int(ida_hexrays.m_call),
            int(ida_hexrays.m_icall),
            int(ida_hexrays.m_ijmp),
        }
        endpoint = _rebind_boundary_port_block(
            mba,
            mutation.endpoint,
            created,
            exact_instruction_ea=endpoint_instruction_ea,
            exact_instruction_opcodes=(
                resolver_transfer_opcodes
                if endpoint_instruction_ea is not None
                else None
            ),
            instruction_origins=instruction_origins,
            templates_by_target=templates_by_target,
        )
        target = _rebind_boundary_port_block(
            mba,
            mutation.target,
            created,
            instruction_origins=instruction_origins,
            templates_by_target=templates_by_target,
        )
        old_targets = tuple(
            _rebind_boundary_port_block(
                mba,
                binding,
                created,
                instruction_origins=instruction_origins,
                templates_by_target=templates_by_target,
            )
            for binding in mutation.old_targets
        )
        if (
            endpoint is None
            or target is None
            or any(old_target is None for old_target in old_targets)
        ):
            return None
        logger.info(
            "boundary-port direct binding: source=0x%X endpoint=blk%d@0x%X "
            "target=blk%d@0x%X",
            int(first_record.port.source_block_ea),
            int(endpoint.serial),
            int(mutation.endpoint.native_ea),
            int(target.serial),
            int(mutation.target.native_ea),
        )
        current_successors = {int(serial) for serial in endpoint.succset}
        old_successors = {
            int(old_target.serial)
            for old_target in old_targets
            if old_target is not None
        }
        edge_source_by_semantic_successor: dict[int, object] = {}
        for current_successor in current_successors:
            semantic_successor = int(current_successor)
            edge_source = endpoint
            if int(current_successor) in transparent_helper_serials:
                candidate = mba.get_mblock(int(current_successor))
                if (
                    candidate is not None
                    and int(candidate.type) == int(ida_hexrays.BLT_1WAY)
                    and int(candidate.nsucc()) == 1
                    and candidate.tail is not None
                    and int(candidate.tail.opcode) == int(ida_hexrays.m_goto)
                ):
                    semantic_successor = int(candidate.succset[0])
                    edge_source = candidate
            previous = edge_source_by_semantic_successor.setdefault(
                semantic_successor,
                edge_source,
            )
            if previous is not edge_source:
                return None
        semantic_successors = set(edge_source_by_semantic_successor)
        modifier = DeferredGraphModifier(
            mba,
            mutation_gateway=mutation_gateway.new_transaction(),
        )
        if delivery_mode == "terminal_goto" and not old_successors:
            if len(source_instruction_eas) != 1:
                return None
            source_instruction_ea = next(iter(source_instruction_eas))
            cut_instructions = tuple(
                instruction
                for instruction in _instructions(endpoint)
                if (
                    int(instruction.ea) == source_instruction_ea
                    or instruction_origins.get((mba_identity, int(instruction.ea)))
                    == source_instruction_ea
                )
                and int(instruction.opcode) in resolver_transfer_opcodes
            )
            logger.info(
                "resolver-cut call lowering preflight: "
                "endpoint=blk%d@0x%X instruction=0x%X "
                "ops=%s exact_calls=%d successors=%s target=blk%d@0x%X",
                int(endpoint.serial),
                int(mutation.endpoint.native_ea),
                source_instruction_ea,
                [
                    (
                        int(instruction.opcode),
                        int(instruction.ea),
                        instruction_origins.get((mba_identity, int(instruction.ea))),
                    )
                    for instruction in _instructions(endpoint)
                ],
                len(cut_instructions),
                sorted(current_successors),
                int(target.serial),
                int(mutation.target.native_ea),
            )
            logger.info(
                "resolver-cut successor shapes: semantic=%s transparent=%s shapes=%s",
                sorted(semantic_successors),
                sorted(transparent_helper_serials.intersection(current_successors)),
                tuple(
                    (
                        int(successor.serial),
                        int(successor.start),
                        int(successor.type),
                        tuple(int(serial) for serial in successor.succset),
                        tuple(
                            (
                                int(instruction.opcode),
                                int(instruction.ea),
                                instruction_origins.get(
                                    (mba_identity, int(instruction.ea))
                                ),
                            )
                            for instruction in _instructions(successor)
                        ),
                    )
                    for successor_serial in sorted(current_successors)
                    for successor in (mba.get_mblock(int(successor_serial)),)
                    if successor is not None
                ),
            )
            if cut_instructions:
                lowering_target = target
                semantic_edge_source = edge_source_by_semantic_successor.get(
                    int(target.serial)
                )
                if (
                    semantic_edge_source is not None
                    and semantic_edge_source is not endpoint
                ):
                    if (
                        len(current_successors) != 1
                        or int(semantic_edge_source.serial) not in current_successors
                    ):
                        return None
                    lowering_target = semantic_edge_source
                if len(
                    cut_instructions
                ) != 1 or not modifier.lower_proven_indirect_transfer_to_goto_now(
                    endpoint,
                    lowering_target,
                    int(cut_instructions[0].ea),
                ):
                    return None
                applied.extend(
                    _boundary_port_result(record) for record in mutation.records
                )
                continue
        if not current_successors:
            restored = (
                modifier.restore_pruned_call_continuation_now(endpoint, target)
                if delivery_mode == "preserve_call"
                else modifier.restore_pruned_direct_now(endpoint, target)
            )
            if not restored:
                return None
            expected = 0
        elif not old_successors:
            if semantic_successors == {int(target.serial)}:
                expected = 0
            elif (
                first_record.port.source_replaces_dispatcher_envelope
                and len(current_successors) in {1, 2}
                and len(semantic_successors) in {1, 2}
            ):
                if not modifier.collapse_proven_dispatcher_envelope_now(
                    endpoint,
                    target,
                ):
                    return None
                expected = 0
            else:
                return None
        elif old_successors == semantic_successors:
            if len(semantic_successors) == 1:
                redirect_endpoint = edge_source_by_semantic_successor[
                    next(iter(semantic_successors))
                ]
                if not modifier.redirect_one_way_now(
                    int(redirect_endpoint.serial),
                    int(target.serial),
                    verify=False,
                ):
                    return None
                expected = 0
            elif len(current_successors) == 2:
                modifier.queue_convert_to_goto(
                    block_serial=int(endpoint.serial),
                    goto_target=int(target.serial),
                    description="collapse resolver routing predicate",
                )
                expected = 1
            else:
                return None
        elif len(semantic_successors) == 2 and old_successors.issubset(
            semantic_successors
        ):
            for old_target in old_targets:
                edge_source = edge_source_by_semantic_successor[int(old_target.serial)]
                if edge_source is endpoint:
                    modifier.queue_conditional_target_change(
                        block_serial=int(endpoint.serial),
                        old_target=int(old_target.serial),
                        new_target=int(target.serial),
                        description="redirect resolver routing arm",
                    )
                else:
                    modifier.queue_goto_change(
                        block_serial=int(edge_source.serial),
                        new_target=int(target.serial),
                        description=("redirect resolver routing fallthrough bridge"),
                    )
            expected = len(old_targets)
        else:
            logger.info(
                "boundary-port direct apply abstained: source=0x%X "
                "target=0x%X current=%s old=%s reason=successor_shape",
                int(first_record.port.source_block_ea),
                int(first_record.port.target_ea),
                sorted(semantic_successors),
                sorted(old_successors),
            )
            return None
        if expected:
            direct_applied = int(modifier.apply(defer_post_apply_maintenance=True))
            if direct_applied != expected:
                logger.info(
                    "boundary-port direct apply abstained: source=0x%X "
                    "target=0x%X expected=%d applied=%d reason=modifier_apply",
                    int(first_record.port.source_block_ea),
                    int(first_record.port.target_ea),
                    expected,
                    direct_applied,
                )
                return None
        modifier.commit_immediate_mutations()
        applied.extend(_boundary_port_result(record) for record in mutation.records)

    for mutation in batch.conditional:
        conditional_port = mutation.record.port
        logger.info(
            "boundary-port conditional apply: source=0x%X predicate=0x%X "
            "anchor=%s taken=0x%X fallthrough=0x%X "
            "resolver_cut=%s preserve_live=%s logical=%s restore=%s",
            int(conditional_port.source_block_ea),
            int(conditional_port.predicate_ea),
            (
                None
                if conditional_port.logical_source_anchor_ea is None
                else f"0x{int(conditional_port.logical_source_anchor_ea):X}"
            ),
            int(conditional_port.taken_target_ea),
            int(conditional_port.fallthrough_target_ea),
            mutation.materialize_resolver_cut,
            mutation.preserve_live_predicate,
            mutation.materialize_logical_source,
            mutation.restore_pruned_source,
        )
        source = _rebind_boundary_port_block(
            mba,
            mutation.source,
            created,
            exact_instruction_ea=(
                int(mutation.record.port.logical_source_anchor_ea)
                if mutation.materialize_logical_source
                and mutation.record.port.logical_source_anchor_ea is not None
                else int(mutation.record.port.predicate_ea)
            ),
            instruction_origins=instruction_origins,
            templates_by_target=templates_by_target,
        )
        old_taken = (
            None
            if mutation.old_taken_target is None
            else _rebind_boundary_port_block(
                mba,
                mutation.old_taken_target,
                created,
                templates_by_target=templates_by_target,
            )
        )
        old_fallthrough = (
            None
            if mutation.old_fallthrough_target is None
            else _rebind_boundary_port_block(
                mba,
                mutation.old_fallthrough_target,
                created,
                templates_by_target=templates_by_target,
            )
        )
        taken = _rebind_boundary_port_block(
            mba,
            mutation.taken_target,
            created,
            instruction_origins=instruction_origins,
            templates_by_target=templates_by_target,
        )
        fallthrough = _rebind_boundary_port_block(
            mba,
            mutation.fallthrough_target,
            created,
            instruction_origins=instruction_origins,
            templates_by_target=templates_by_target,
        )
        if any(
            block is None
            for block in (
                source,
                taken,
                fallthrough,
            )
        ):
            logger.info(
                "boundary-port conditional apply abstained: source=0x%X "
                "predicate=0x%X source_bound=%s taken_bound=%s "
                "fallthrough_bound=%s reason=rebind",
                int(conditional_port.source_block_ea),
                int(conditional_port.predicate_ea),
                source is not None,
                taken is not None,
                fallthrough is not None,
            )
            return None
        modifier = DeferredGraphModifier(
            mba,
            mutation_gateway=mutation_gateway.new_transaction(),
        )
        if mutation.materialize_resolver_cut:
            port = mutation.record.port
            mba_identity = stable_mba_identity(mba)
            cut_instructions = tuple(
                instruction
                for instruction in _instructions(source)
                if (
                    int(instruction.ea) == int(port.predicate_ea)
                    or instruction_origins.get((mba_identity, int(instruction.ea)))
                    == int(port.predicate_ea)
                    or _IMPORTED_INSTRUCTION_ORIGINS.get(
                        (mba_identity, int(instruction.ea))
                    )
                    == int(port.predicate_ea)
                )
                and int(instruction.opcode)
                in {
                    int(ida_hexrays.m_mov),
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                    int(ida_hexrays.m_ijmp),
                }
            )
            logger.info(
                "resolver conditional cut lowering: "
                "source=blk%d@0x%X instruction=0x%X live=%s "
                "taken=blk%d@0x%X fallthrough=blk%d@0x%X "
                "successors=%s flags=0x%X",
                int(source.serial),
                int(mutation.source.native_ea),
                int(port.predicate_ea),
                tuple(int(instruction.ea) for instruction in cut_instructions),
                int(taken.serial),
                int(mutation.taken_target.native_ea),
                int(fallthrough.serial),
                int(mutation.fallthrough_target.native_ea),
                tuple(int(serial) for serial in source.succset),
                int(source.flags),
            )
            if (
                port.predicate_register is None
                or port.predicate_size is None
                or port.predicate_constant is None
                or port.condition_code is None
                or len(cut_instructions) != 1
                or not modifier.lower_proven_indirect_transfer_to_conditional_now(
                    source,
                    taken,
                    fallthrough,
                    indirect_instruction_ea=int(cut_instructions[0].ea),
                    predicate_register=int(port.predicate_register),
                    predicate_size=int(port.predicate_size),
                    predicate_constant=int(port.predicate_constant),
                    condition_code=int(port.condition_code),
                )
            ):
                logger.info(
                    "resolver conditional cut lowering abstained: "
                    "source=blk%d@0x%X instruction=0x%X",
                    int(source.serial),
                    int(mutation.source.native_ea),
                    int(port.predicate_ea),
                )
                return None
            applied.append(_boundary_port_result(mutation.record))
            continue
        if mutation.preserve_live_predicate:
            port = mutation.record.port
            live_predicate_ea = None if source.tail is None else int(source.tail.ea)
            predicate_origin_matches = live_predicate_ea is not None and (
                live_predicate_ea == int(port.predicate_ea)
                or instruction_origins.get((mba_identity, live_predicate_ea))
                == int(port.predicate_ea)
                or _IMPORTED_INSTRUCTION_ORIGINS.get((mba_identity, live_predicate_ea))
                == int(port.predicate_ea)
            )
            validation_ok = not (
                mutation.preserved_predicate_true_is_taken not in (True, False)
                or source.tail is None
                or not predicate_origin_matches
                or int(source.nsucc()) != 2
                or int(source.tail.d.t) != int(ida_hexrays.mop_b)
            )
            try:
                from d810.core.maturity_labels import mmat_label
                from d810.core.observability import emit as emit_diagnostic
                from d810.core.observability_events import IdentityDecisionObserved

                tail = source.tail
                emit_diagnostic(
                    IdentityDecisionObserved(
                        session_id=mutation_gateway.session_id,
                        func_ea=int(mutation_gateway.function_ea),
                        decision_kind="conditional_predicate_apply_validation",
                        consumer="detached_snippet_import",
                        identity_role=port.source_owner.value,
                        native_key_json=mutation_gateway.native_key.to_json(),
                        exact_eas_json=json.dumps(
                            [int(port.source_block_ea), int(port.predicate_ea)]
                        ),
                        native_ranges_json=json.dumps(
                            [
                                {
                                    "start_ea": int(port.source_block_ea),
                                    "end_ea": int(port.predicate_ea) + 1,
                                }
                            ],
                            sort_keys=True,
                        ),
                        primary_anchor_ea=int(port.predicate_ea),
                        current_serial=int(source.serial),
                        mba_generation=int(mutation_gateway.identity_index.generation),
                        evidence_generation=int(
                            mutation_gateway.identity_index.evidence_generation
                        ),
                        maturity=mmat_label(int(mutation_gateway.maturity)),
                        outcome="matched" if validation_ok else "rejected",
                        candidates_json=json.dumps(
                            [
                                {
                                    "source_anchor_ea": int(
                                        _unique_block_native_ea(source)
                                        or int(source.start)
                                    ),
                                    "successors": [
                                        int(serial) for serial in source.succset
                                    ],
                                    "tail_ea": (None if tail is None else int(tail.ea)),
                                    "tail_opcode": (
                                        None if tail is None else int(tail.opcode)
                                    ),
                                    "tail_dest_type": (
                                        None if tail is None else int(tail.d.t)
                                    ),
                                    "true_is_taken": (
                                        mutation.preserved_predicate_true_is_taken
                                    ),
                                }
                            ],
                            sort_keys=True,
                        ),
                        reason=(
                            "exact predicate survived apply-time rebinding"
                            if validation_ok
                            else "exact predicate failed apply-time rebinding"
                        ),
                    )
                )
            except Exception:
                logger.debug(
                    "conditional predicate apply validation observation failed",
                    exc_info=True,
                )
            if not validation_ok:
                logger.info(
                    "boundary-port conditional apply validation rejected: "
                    "source=blk%d@0x%X predicate=0x%X successors=%s "
                    "tail_ea=%s tail_opcode=%s tail_dest_type=%s",
                    int(source.serial),
                    int(_unique_block_native_ea(source) or int(source.start)),
                    int(port.predicate_ea),
                    tuple(int(serial) for serial in source.succset),
                    None if source.tail is None else f"0x{int(source.tail.ea):X}",
                    None if source.tail is None else int(source.tail.opcode),
                    None if source.tail is None else int(source.tail.d.t),
                )
                return None
            assert live_predicate_ea is not None
            modifier.queue_lower_conditional_state_transition(
                source_serial=int(source.serial),
                old_dispatcher_serial=int(source.tail.d.b),
                rewrite_from_ea=live_predicate_ea,
                condition_operand=PreserveLivePredicateCondition(
                    predicate_ea=live_predicate_ea,
                    true_is_taken=bool(mutation.preserved_predicate_true_is_taken),
                ),
                false_target_serial=int(fallthrough.serial),
                true_target_serial=int(taken.serial),
                proof_id=(f"resolver_live_entry_bridge:0x{int(port.predicate_ea):X}"),
                description=(
                    "preserve resolver-proven live entry predicate "
                    f"source=0x{int(port.source_block_ea):X} "
                    f"predicate=0x{int(port.predicate_ea):X}"
                ),
                rule_priority=1000,
            )
            if int(modifier.apply(defer_post_apply_maintenance=True)) != 1:
                return None
            applied.append(_boundary_port_result(mutation.record))
            continue
        if mutation.materialize_logical_source:
            port = mutation.record.port
            if (
                port.predicate_ida_stkoff is None
                or port.predicate_size is None
                or int(port.predicate_size) <= 0
                or (
                    port.predicate_stack_value is None
                    and port.condition_code not in (4, 5)
                )
                or source.head is None
                or (
                    int(source.nsucc()) not in (0, 1)
                    and not (
                        int(source.nsucc()) == 2
                        and port.logical_source_replaces_dispatcher_envelope
                        and port.logical_source_owner
                        is DetachedSnippetBoundaryPortOwner.IMPORTED
                    )
                )
            ):
                return None
            predicate_vd_stkoff = int(mba.stkoff_ida2vd(int(port.predicate_ida_stkoff)))
            if port.predicate_stack_value is not None:
                condition = SyntheticStackValueEqualsCondition(
                    stack_stkoff=predicate_vd_stkoff,
                    stack_size=int(port.predicate_size),
                    value=int(port.predicate_stack_value),
                )
                condition_true = taken
                condition_false = fallthrough
            else:
                condition = ida_hexrays.mop_t()
                condition.make_stkvar(mba, predicate_vd_stkoff)
                condition.size = int(port.predicate_size)
                condition_true = taken if int(port.condition_code) == 5 else fallthrough
                condition_false = (
                    fallthrough if int(port.condition_code) == 5 else taken
                )
            expected = 1
            if int(source.nsucc()) == 0:
                modifier.queue_terminal_goto_change(
                    block_serial=int(source.serial),
                    goto_target=int(condition_true.serial),
                    description="seed logical resolver conditional source",
                    priority=5,
                )
                old_dispatcher_serial = int(condition_true.serial)
                expected += 1
            else:
                old_dispatcher_serial = int(source.succset[0])
            rewrite_from_ea = _instruction_ea_for_native_origin(
                source,
                int(port.logical_source_anchor_ea),
                mba_identity=mba_identity,
                pending_instruction_origins=instruction_origins,
            )
            if rewrite_from_ea is None:
                logger.info(
                    "logical resolver entry bridge abstained: "
                    "source=blk%d@0x%X predicate=0x%X anchor=0x%X "
                    "reason=rewrite_origin",
                    int(source.serial),
                    int(mutation.source.native_ea),
                    int(port.predicate_ea),
                    int(port.logical_source_anchor_ea),
                )
                return None
            modifier.queue_lower_conditional_state_transition(
                source_serial=int(source.serial),
                old_dispatcher_serial=old_dispatcher_serial,
                rewrite_from_ea=int(rewrite_from_ea),
                condition_operand=condition,
                false_target_serial=int(condition_false.serial),
                true_target_serial=int(condition_true.serial),
                proof_id=(
                    f"resolver_logical_entry_bridge:0x{int(port.predicate_ea):X}"
                ),
                description=(
                    "materialize resolver-proven logical entry bridge "
                    f"source=0x{int(port.source_block_ea):X} "
                    f"predicate=0x{int(port.predicate_ea):X} "
                    f"anchor=0x{int(mutation.source.native_ea):X}"
                ),
                rule_priority=1000,
            )
            applied_count = int(modifier.apply(defer_post_apply_maintenance=True))
            try:
                old_dispatcher = mba.get_mblock(old_dispatcher_serial)
            except (IndexError, RuntimeError):
                old_dispatcher = None
            logger.info(
                "logical resolver entry bridge apply: "
                "source=blk%d@0x%X predicate=0x%X anchor=0x%X "
                "old_dispatcher=blk%d@0x%X taken=blk%d@0x%X "
                "fallthrough=blk%d@0x%X expected=%d applied=%d",
                int(source.serial),
                int(mutation.source.native_ea),
                int(port.predicate_ea),
                int(port.logical_source_anchor_ea or 0),
                old_dispatcher_serial,
                int(
                    0
                    if old_dispatcher is None
                    else (_unique_block_native_ea(old_dispatcher) or 0)
                ),
                int(taken.serial),
                int(mutation.taken_target.native_ea),
                int(fallthrough.serial),
                int(mutation.fallthrough_target.native_ea),
                expected,
                applied_count,
            )
            if applied_count != expected:
                return None
            applied.append(_boundary_port_result(mutation.record))
            continue
        if mutation.restore_pruned_source:
            restored_pruned = modifier.restore_pruned_conditional_now(
                source,
                taken_target=taken,
                fallthrough_target=fallthrough,
            )
            logger.info(
                "pruned resolver conditional restore: "
                "source=blk%d@0x%X predicate=0x%X taken=blk%d@0x%X "
                "fallthrough=blk%d@0x%X restored=%s",
                int(source.serial),
                int(mutation.source.native_ea),
                int(conditional_port.predicate_ea),
                int(taken.serial),
                int(mutation.taken_target.native_ea),
                int(fallthrough.serial),
                int(mutation.fallthrough_target.native_ea),
                restored_pruned,
            )
            if not restored_pruned:
                return None
            applied.append(_boundary_port_result(mutation.record))
            continue
        if old_taken is None or old_fallthrough is None:
            return None
        direct_fallthrough = _conditional_fallthrough_serial(source)
        if direct_fallthrough is None:
            return None
        fallthrough_bridge = None
        if int(direct_fallthrough) != int(old_fallthrough.serial):
            candidate = mba.get_mblock(int(direct_fallthrough))
            if (
                candidate is None
                or int(candidate.serial) not in transparent_helper_serials
                or int(candidate.type) != int(ida_hexrays.BLT_1WAY)
                or int(candidate.nsucc()) != 1
                or int(candidate.succset[0]) != int(old_fallthrough.serial)
                or candidate.tail is None
                or int(candidate.tail.opcode) != int(ida_hexrays.m_goto)
            ):
                return None
            fallthrough_bridge = candidate
        expected = 0
        if int(old_taken.serial) != int(taken.serial):
            modifier.queue_conditional_target_change(
                block_serial=int(source.serial),
                old_target=int(old_taken.serial),
                new_target=int(taken.serial),
                description="retarget resolver conditional taken arm",
            )
            expected += 1
        if int(old_fallthrough.serial) != int(fallthrough.serial):
            if fallthrough_bridge is None:
                modifier.queue_conditional_target_change(
                    block_serial=int(source.serial),
                    old_target=int(old_fallthrough.serial),
                    new_target=int(fallthrough.serial),
                    description="retarget resolver conditional fallthrough",
                )
            else:
                modifier.queue_goto_change(
                    block_serial=int(fallthrough_bridge.serial),
                    new_target=int(fallthrough.serial),
                    description=("retarget resolver conditional fallthrough bridge"),
                )
            expected += 1
        if (
            expected
            and int(modifier.apply(defer_post_apply_maintenance=True)) != expected
        ):
            return None
        modifier.commit_immediate_mutations()
        applied.append(_boundary_port_result(mutation.record))
    return tuple(applied)


def apply_live_conditional_boundary_ports(
    mba: object,
    function_ea: int,
    ports: tuple[DetachedSnippetConditionalBoundaryPort, ...],
    *,
    mutation_gateway: MbaMutationGateway,
) -> tuple[DetachedSnippetBoundaryPortResult, ...] | None:
    """Apply an all-live conditional fragment through the mutation gateway."""
    if not ports:
        return ()
    if any(
        port.source_owner is not DetachedSnippetBoundaryPortOwner.LIVE
        or port.taken_target_owner is not DetachedSnippetBoundaryPortOwner.LIVE
        or port.fallthrough_target_owner is not DetachedSnippetBoundaryPortOwner.LIVE
        or port.logical_source_owner
        not in (None, DetachedSnippetBoundaryPortOwner.LIVE)
        for port in ports
    ):
        return None
    try:
        normalized = normalize_detached_snippet_boundary_ports((), ports)
    except ValueError:
        return None
    records = tuple(
        DetachedSnippetTemplateConditionalBoundaryPort(
            port=port,
            source_serial=None,
            logical_source_serial=None,
            taken_target_serial=None,
            fallthrough_target_serial=None,
        )
        for port in normalized.conditional
    )
    template = DetachedSnippetTemplate(
        function_ea=int(function_ea),
        target_ea=int(function_ea),
        maturity=int(getattr(mba, "maturity", -1)),
        root_source_serial=-1,
        blocks=(),
        stack_vd_to_ida=(),
        owned_ranges=(),
        boundary_ports=DetachedSnippetTemplateBoundaryPorts(
            direct=(),
            conditional=records,
        ),
    )
    selected = (template,)
    batch = _preflight_boundary_port_batch(
        mba,
        selected,
        mutation_gateway=mutation_gateway,
    )
    if batch is None:
        return None
    return _apply_boundary_port_batch(
        mba,
        batch,
        {},
        selected_templates=selected,
        mutation_gateway=mutation_gateway,
    )


def _materialize_detached_snippet_templates(
    mba: object,
    function_ea: int,
    target_eas: tuple[int, ...],
    template_cache: dict[tuple[int, int], DetachedSnippetTemplate],
    *,
    expected_template_maturity: int | None = None,
    allow_raw_preopt_calls: bool = False,
    import_native_preopt_ranges: bool = False,
    mutation_gateway: MbaMutationGateway,
) -> DetachedSnippetImportResult | dict[int, int]:
    """Import cached snippets and return target EA -> root serial."""
    templates = tuple(
        template_cache.get((int(function_ea), int(target_ea)))
        for target_ea in sorted(set(int(ea) for ea in target_eas))
    )
    if not templates or any(template is None for template in templates):
        logger.info(
            "detached snippet import abstained: func=0x%X targets=%s "
            "reason=template_missing",
            int(function_ea),
            [hex(int(target_ea)) for target_ea in target_eas],
        )
        return {}
    selected = tuple(template for template in templates if template is not None)
    logger.info(
        "detached snippet template native ranges: func=0x%X targets=%s ranges=%s",
        int(function_ea),
        tuple(hex(int(template.target_ea)) for template in selected),
        tuple(
            "blk%d@0x%X-0x%X"
            % (
                int(block.source_serial),
                int(block.native_entry_ea),
                int(block.native_end_ea),
            )
            for template in selected
            for block in template.blocks
        ),
    )
    required_maturity = (
        int(mba.maturity)
        if expected_template_maturity is None
        else int(expected_template_maturity)
    )
    if any(int(template.maturity) != required_maturity for template in selected):
        logger.info(
            "detached snippet import abstained: destination_maturity=%d "
            "required_template_maturity=%d "
            "template_maturities=%s reason=maturity_mismatch",
            int(mba.maturity),
            required_maturity,
            sorted({int(template.maturity) for template in selected}),
        )
        return {}
    preserve_raw_calls = bool(allow_raw_preopt_calls)
    preserve_native_call_eas = bool(import_native_preopt_ranges)
    if preserve_raw_calls and (
        int(mba.maturity)
        not in {
            int(ida_hexrays.MMAT_GENERATED),
            int(ida_hexrays.MMAT_PREOPTIMIZED),
        }
        or required_maturity != int(ida_hexrays.MMAT_PREOPTIMIZED)
    ):
        logger.info(
            "detached snippet import abstained: destination_maturity=%d "
            "required_template_maturity=%d reason=raw_calls_require_preopt",
            int(mba.maturity),
            required_maturity,
        )
        return {}
    if preserve_native_call_eas and not preserve_raw_calls:
        logger.info(
            "detached snippet import abstained: reason="
            "native_preopt_ranges_require_raw_calls"
        )
        return {}

    native_terminal_carriers = _preflight_native_terminal_return_carriers(
        mba,
        function_ea,
        selected,
    )
    if native_terminal_carriers is None:
        return {}
    raw_preopt_import = preserve_raw_calls and required_maturity == int(
        ida_hexrays.MMAT_PREOPTIMIZED
    )

    imported_block_types: dict[tuple[int, int], int] = {}
    for template in selected:
        for block in template.blocks:
            block_type = int(block.block_type)
            if block_type == int(ida_hexrays.BLT_STOP):
                if not block.instructions or int(block.instructions[-1].opcode) != int(
                    ida_hexrays.m_ret
                ):
                    logger.info(
                        "detached snippet import abstained: target=0x%X "
                        "block_ea=0x%X reason=nonreturn_stop_template",
                        int(template.target_ea),
                        int(block.native_entry_ea),
                    )
                    return {}
                block_type = int(ida_hexrays.BLT_0WAY)
            imported_block_types[
                (int(template.target_ea), int(block.source_serial))
            ] = block_type

    if preserve_native_call_eas:
        native_call_eas = [
            int(instruction.ea)
            for template in selected
            for block in template.blocks
            for instruction in block.instructions
            if int(instruction.opcode)
            in (int(ida_hexrays.m_call), int(ida_hexrays.m_icall))
        ]
        if len(native_call_eas) != len(set(native_call_eas)):
            logger.info(
                "detached snippet import abstained: duplicate_call_eas=%s "
                "reason=native_preopt_call_ea_collision",
                [hex(ea) for ea in native_call_eas],
            )
            return {}

    stack_maps_by_target: dict[int, dict[int, int]] = {}
    stable_stack_maps_by_target: dict[int, dict[int, int]] = {}
    analyzed_stack_maps_by_target: dict[int, dict[int, int]] = {}
    stable_analyzed_stack_maps_by_target: dict[int, dict[int, int]] = {}
    for template in selected:
        stack_map = _destination_stack_map(mba, template)
        stack_maps_by_target[int(template.target_ea)] = stack_map
        stable_stack_maps_by_target[int(template.target_ea)] = (
            _stable_destination_stack_map(mba, template)
        )
        replacement_template = _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES.get(
            (int(function_ea), int(template.target_ea))
        )
        analyzed_stack_maps_by_target[int(template.target_ea)] = (
            _analyzed_destination_stack_map(
                mba,
                template,
                replacement_template,
            )
        )
        stable_analyzed_stack_maps_by_target[int(template.target_ea)] = (
            {}
            if replacement_template is None
            else _stable_destination_stack_map(mba, replacement_template)
        )
        for source_vd, destination_vd in (
            stack_map | analyzed_stack_maps_by_target[int(template.target_ea)]
        ).items():
            if int(destination_vd) < 0:
                logger.info(
                    "detached snippet import abstained: target=0x%X "
                    "source_vd=%d destination_vd=%d "
                    "reason=negative_main_vd",
                    int(template.target_ea),
                    int(source_vd),
                    int(destination_vd),
                )
                return {}

    analyzed_calls_by_target: dict[
        int,
        dict[int, _AnalyzedCallReplacement],
    ] = {}
    subsumed_call_setup_eas_by_target: dict[int, frozenset[int]] = {}
    for template in selected:
        analyzed_calls = (
            {}
            if preserve_raw_calls
            else _analyzed_replacement_calls_by_ea(
                int(function_ea),
                int(template.target_ea),
            )
        )
        analyzed_calls_by_target[int(template.target_ea)] = analyzed_calls
        replacement_template = _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES.get(
            (int(function_ea), int(template.target_ea))
        )
        subsumed_call_setup_eas_by_target[int(template.target_ea)] = (
            frozenset()
            if preserve_raw_calls
            else _subsumed_raw_call_setup_instruction_eas(
                template,
                replacement_template,
                analyzed_calls,
            )
        )
        for block in template.blocks:
            for captured in block.instructions:
                captured_opcode = int(captured.opcode)
                if (
                    captured_opcode
                    not in (
                        int(ida_hexrays.m_call),
                        int(ida_hexrays.m_icall),
                    )
                    or int(captured.d.t) == int(ida_hexrays.mop_f)
                    or preserve_raw_calls
                ):
                    continue
                analyzed_call = analyzed_calls.get(int(captured.ea))
                if (
                    analyzed_call is not None
                    and int(analyzed_call.call_opcode) == captured_opcode
                ):
                    continue
                logger.info(
                    "detached snippet import abstained: target=0x%X "
                    "block_ea=0x%X call_ea=0x%X "
                    "reason=analyzed_call_missing",
                    int(template.target_ea),
                    int(block.native_entry_ea),
                    int(captured.ea),
                )
                return {}

    # Rebase validation must finish before create_standalone_block allocates
    # anything.  In particular, analyzed CALLS replacements use the CALLS
    # template's VD coordinate system, not the raw PREOPT template's map.
    for template in selected:
        raw_stack_map = _stack_map_with_positive_identity_overrides(
            stack_maps_by_target[int(template.target_ea)],
            stable_stack_maps_by_target[int(template.target_ea)],
        )
        analyzed_stack_map = _stack_map_with_positive_identity_overrides(
            analyzed_stack_maps_by_target[int(template.target_ea)],
            stable_analyzed_stack_maps_by_target[int(template.target_ea)],
        )
        analyzed_calls = analyzed_calls_by_target[int(template.target_ea)]
        subsumed_setup_eas = subsumed_call_setup_eas_by_target[int(template.target_ea)]
        for block in template.blocks:
            for captured in block.instructions:
                if int(captured.ea) in subsumed_setup_eas:
                    continue
                instruction = captured
                instruction_stack_map = raw_stack_map
                instruction_template: DetachedSnippetTemplate | None = template
                captured_opcode = int(captured.opcode)
                if (
                    captured_opcode
                    in (int(ida_hexrays.m_call), int(ida_hexrays.m_icall))
                    and int(captured.d.t) != int(ida_hexrays.mop_f)
                    and not preserve_raw_calls
                ):
                    instruction = analyzed_calls[int(captured.ea)].instruction
                    instruction_stack_map = analyzed_stack_map
                    instruction_template = replacement_template
                instruction_stack_map = _stack_map_with_positive_identity_overrides(
                    instruction_stack_map,
                    _instruction_destination_stack_map(
                        mba,
                        instruction_template,
                        int(captured.ea),
                    ),
                )
                source_lvar = next(
                    (
                        operand
                        for operand in _instruction_operands(instruction)
                        if int(operand.t) == int(ida_hexrays.mop_l)
                    ),
                    None,
                )
                if source_lvar is not None:
                    logger.info(
                        "detached snippet import abstained: target=0x%X "
                        "block_ea=0x%X lvar_idx=%d lvar_off=%d "
                        "reason=lvar_rebind_unproven",
                        int(template.target_ea),
                        int(block.native_entry_ea),
                        int(source_lvar.l.idx),
                        int(source_lvar.l.off),
                    )
                    return {}
                missing_source_vd = next(
                    (
                        int(operand.s.off)
                        for operand in _instruction_operands(instruction)
                        if int(operand.t) == int(ida_hexrays.mop_S)
                        and int(operand.s.off) not in instruction_stack_map
                    ),
                    None,
                )
                if missing_source_vd is not None:
                    logger.info(
                        "detached snippet import abstained: target=0x%X "
                        "block_ea=0x%X source_vd=%d "
                        "reason=stack_rebase_preflight",
                        int(template.target_ea),
                        int(block.native_entry_ea),
                        int(missing_source_vd),
                    )
                    return {}

    root_source_by_ea = {
        int(template.target_ea): (
            int(template.target_ea),
            int(template.root_source_serial),
        )
        for template in selected
    }
    live_target_serials: dict[int, int] = {}
    for template in selected:
        for block in template.blocks:
            for external_ea in block.external_successor_eas:
                if int(external_ea) <= 0 or int(external_ea) in root_source_by_ea:
                    continue
                live = find_unique_live_block_by_ea(mba, int(external_ea))
                if live is None:
                    logger.info(
                        "detached snippet import abstained: target=0x%X "
                        "external_ea=0x%X reason=external_successor_missing "
                        "template_blocks=%s",
                        int(template.target_ea),
                        int(external_ea),
                        [
                            (
                                "blk%d@0x%X"
                                % (
                                    int(candidate.source_serial),
                                    int(candidate.native_entry_ea),
                                ),
                                tuple(
                                    int(serial)
                                    for serial in candidate.successor_serials
                                ),
                                tuple(
                                    hex(int(ea))
                                    for ea in candidate.external_successor_eas
                                ),
                            )
                            for candidate in template.blocks
                        ],
                    )
                    return {}
                live_target_serials[int(external_ea)] = int(live.serial)

    boundary_port_batch = _preflight_boundary_port_batch(
        mba,
        selected,
        mutation_gateway=mutation_gateway,
    )
    if boundary_port_batch is None:
        logger.info(
            "detached snippet import abstained: reason=boundary_port_batch_preflight"
        )
        return _empty_import_result_for_boundary_ports(
            selected,
            "boundary_port_batch_preflight",
        )
    if not _preflight_terminal_return_templates(
        mba,
        function_ea,
        boundary_port_batch,
        selected,
    ):
        logger.info(
            "detached snippet import abstained: reason="
            "terminal_return_fragment_preflight"
        )
        return _empty_import_result_for_boundary_ports(
            selected,
            "terminal_return_fragment_preflight",
        )
    needs_conditional_fallthrough_helpers = raw_preopt_import or bool(
        boundary_port_batch.conditional
    )

    modifier = DeferredGraphModifier(
        mba,
        mutation_gateway=mutation_gateway.new_transaction(),
    )
    mba_identity = stable_mba_identity(mba)
    pending_instruction_origins: dict[tuple[int, int], int] = {}
    pending_owned_instruction_eas: dict[int, list[int]] = {
        int(template.target_ea): [] for template in selected
    }
    occupied_instruction_eas = {
        int(instruction.ea)
        for serial in range(int(mba.qty))
        for block in (mba.get_mblock(serial),)
        if block is not None
        for instruction in _instructions(block)
        if int(instruction.ea) > 0
    }
    created: dict[tuple[int, int], object] = {}
    imported_fallthrough_helpers: list[object] = []
    for template in selected:
        for block in template.blocks:
            created_serial = modifier.create_standalone_block(
                ref_serial=0,
                is_0_way=True,
                verify=False,
                stable_identity=_template_block_stable_identity(
                    block,
                    native_key=mutation_gateway.identity_index.native_key,
                ),
                handle_provenance=BlockHandleProvenance.IMPORTED_NATIVE,
            )
            if created_serial is None:
                return {}
            created_block = mba.get_mblock(int(created_serial))
            if created_block is None:
                return {}
            # A copied standalone block inherits the reference block's range.
            # Publish verifier-safe synthetic metadata before allocating the
            # next block: copy_block may validate every block already present,
            # and delaying this until instruction population can raise Hex-Rays
            # INTERR 50870 inside that next allocation.
            modifier.configure_block_now(
                created_block,
                block_type=int(ida_hexrays.BLT_0WAY),
                flags=int(ida_hexrays.MBL_KEEP) | int(ida_hexrays.MBL_FAKE),
                start_ea=int(mba.entry_ea),
                end_ea=int(mba.entry_ea) + 1,
            )
            created[(int(template.target_ea), int(block.source_serial))] = created_block

    roots = {
        int(template.target_ea): int(
            created[(int(template.target_ea), int(template.root_source_serial))].serial
        )
        for template in selected
    }
    if preserve_native_call_eas:
        native_ranges = sorted(
            {
                (int(start_ea), int(end_ea))
                for template in selected
                for start_ea, end_ea in template.owned_ranges
            }
        )
        combined_ranges = [
            (
                int(mba.mbr.ranges[index].start_ea),
                int(mba.mbr.ranges[index].end_ea),
            )
            for index in range(int(mba.mbr.ranges.size()))
        ]
        combined_ranges.extend(native_ranges)
        merged_ranges: list[tuple[int, int]] = []
        for start_ea, end_ea in sorted(combined_ranges):
            if not merged_ranges or start_ea > merged_ranges[-1][1]:
                merged_ranges.append((start_ea, end_ea))
                continue
            previous_start, previous_end = merged_ranges[-1]
            merged_ranges[-1] = (
                previous_start,
                max(previous_end, end_ea),
            )
        mba.mbr.ranges.clear()
        for start_ea, end_ea in merged_ranges:
            mba.mbr.ranges.push_back(ida_range.range_t(start_ea, end_ea))
        mba.set_mba_flags2(int(ida_hexrays.MBA2_HAS_OUTLINES))
    for template in selected:
        stack_map = _stack_map_with_positive_identity_overrides(
            stack_maps_by_target[int(template.target_ea)],
            stable_stack_maps_by_target[int(template.target_ea)],
        )
        analyzed_stack_map = _stack_map_with_positive_identity_overrides(
            analyzed_stack_maps_by_target[int(template.target_ea)],
            stable_analyzed_stack_maps_by_target[int(template.target_ea)],
        )
        analyzed_calls = analyzed_calls_by_target[int(template.target_ea)]
        subsumed_setup_eas = subsumed_call_setup_eas_by_target[int(template.target_ea)]
        external_map: dict[int, int] = {}
        for block in template.blocks:
            for source_successor, external_ea in zip(
                block.successor_serials,
                block.external_successor_eas,
            ):
                if int(external_ea) <= 0:
                    continue
                target_serial = roots.get(int(external_ea))
                if target_serial is None:
                    target_serial = live_target_serials.get(int(external_ea))
                if target_serial is None:
                    logger.info(
                        "detached snippet import abstained: target=0x%X "
                        "external_ea=0x%X reason=external_target_unresolved",
                        int(template.target_ea),
                        int(external_ea),
                    )
                    return {}
                external_map[int(source_successor)] = int(target_serial)

        for block in template.blocks:
            destination = created[(int(template.target_ea), int(block.source_serial))]
            _remove_all_instructions(modifier, destination)
            for captured in block.instructions:
                if int(captured.ea) in subsumed_setup_eas:
                    continue
                captured_opcode = int(captured.opcode)
                if (
                    captured_opcode
                    in (
                        int(ida_hexrays.m_call),
                        int(ida_hexrays.m_icall),
                    )
                    and int(captured.d.t) != int(ida_hexrays.mop_f)
                    and not preserve_raw_calls
                ):
                    analyzed_call = analyzed_calls.get(int(captured.ea))
                    if (
                        analyzed_call is None
                        or int(analyzed_call.call_opcode) != captured_opcode
                    ):
                        logger.info(
                            "detached snippet import abstained: target=0x%X "
                            "block_ea=0x%X call_ea=0x%X "
                            "reason=analyzed_call_missing",
                            int(template.target_ea),
                            int(block.native_entry_ea),
                            int(captured.ea),
                        )
                        return {}
                    instruction = ida_hexrays.minsn_t(analyzed_call.instruction)
                    instruction_stack_map = analyzed_stack_map
                    instruction_template: DetachedSnippetTemplate | None = (
                        replacement_template
                    )
                else:
                    instruction = ida_hexrays.minsn_t(captured)
                    instruction_stack_map = stack_map
                    instruction_template = template
                instruction_stack_map = _stack_map_with_positive_identity_overrides(
                    instruction_stack_map,
                    _instruction_destination_stack_map(
                        mba,
                        instruction_template,
                        int(captured.ea),
                    ),
                )
                native_instruction_ea = int(captured.ea)
                if not all(
                    _rebase_template_operand(
                        mba,
                        root,
                        instruction_stack_map,
                    )
                    for root in (instruction.l, instruction.r, instruction.d)
                ):
                    logger.info(
                        "detached snippet import abstained: target=0x%X "
                        "block_ea=0x%X reason=stack_rebase_failed",
                        int(template.target_ea),
                        int(block.native_entry_ea),
                    )
                    return {}
                if not _remap_template_block_refs(
                    instruction,
                    created=created,
                    target_ea=int(template.target_ea),
                    external_map=external_map,
                ):
                    logger.info(
                        "detached snippet import abstained: target=0x%X "
                        "block_ea=0x%X reason=block_ref_remap_failed",
                        int(template.target_ea),
                        int(block.native_entry_ea),
                    )
                    return {}
                native_terminal_carrier = native_terminal_carriers.get(
                    native_instruction_ea
                )
                if native_terminal_carrier is not None:
                    if not _same_terminal_carrier_write(
                        instruction,
                        native_terminal_carrier,
                    ):
                        logger.info(
                            "detached snippet import abstained: target=0x%X "
                            "carrier=0x%X reason=native_terminal_carrier_rebase",
                            int(template.target_ea),
                            native_instruction_ea,
                        )
                        return {}
                    instruction.set_persistent()
                # Multiple reachable definitions at one address are
                # indistinguishable to Hex-Rays value numbering (INTERR 50342).
                # Detached native EAs may also lie outside the destination MBA
                # ranges (INTERR 50863/50870), so ordinary imported instructions
                # receive unique fictitious EAs mapped to the live function
                # entry.  PREOPT raw calls retain their native EA only when the
                # destination does not already own it.  A colliding call is
                # assigned a unique fictitious EA mapped back to its native call
                # site, preserving call-analysis location without aliasing the
                # reachable live instruction.
                # Native provenance is retained separately for resolver and
                # diagnostics consumers.
                is_raw_preopt_call = bool(
                    preserve_native_call_eas
                    and captured_opcode
                    in (int(ida_hexrays.m_call), int(ida_hexrays.m_icall))
                )
                native_call_ea_available = bool(
                    is_raw_preopt_call
                    and native_instruction_ea not in occupied_instruction_eas
                )
                if native_call_ea_available:
                    imported_instruction_ea = native_instruction_ea
                    occupied_instruction_eas.add(native_instruction_ea)
                elif is_raw_preopt_call:
                    imported_instruction_ea = int(
                        mba.alloc_fict_ea(native_instruction_ea)
                    )
                else:
                    imported_instruction_ea = int(
                        mba.alloc_fict_ea(int(mba.entry_ea) + 1)
                    )
                instruction.setaddr(imported_instruction_ea)
                if is_raw_preopt_call and mutation_gateway is not None:
                    try:
                        from d810.core.maturity_labels import mmat_label
                        from d810.core.observability import emit as emit_diagnostic
                        from d810.core.observability_events import (
                            IdentityDecisionObserved,
                        )

                        emit_diagnostic(
                            IdentityDecisionObserved(
                                session_id=mutation_gateway.session_id,
                                func_ea=int(mutation_gateway.function_ea),
                                decision_kind="imported_call_ea_allocation",
                                consumer="detached_snippet_import",
                                identity_role="instruction_origin",
                                native_key_json=mutation_gateway.native_key.to_json(),
                                exact_eas_json=json.dumps([int(native_instruction_ea)]),
                                native_ranges_json=json.dumps(
                                    [
                                        {
                                            "start_ea": int(native_instruction_ea),
                                            "end_ea": int(native_instruction_ea) + 1,
                                        }
                                    ],
                                    sort_keys=True,
                                ),
                                primary_anchor_ea=int(native_instruction_ea),
                                current_serial=int(destination.serial),
                                mba_generation=int(
                                    mutation_gateway.identity_index.generation
                                ),
                                evidence_generation=int(
                                    mutation_gateway.identity_index.evidence_generation
                                ),
                                maturity=mmat_label(int(mutation_gateway.maturity)),
                                outcome=(
                                    "preserved"
                                    if native_call_ea_available
                                    else "relocated"
                                ),
                                candidates_json=json.dumps(
                                    [
                                        {
                                            "imported_ea": int(imported_instruction_ea),
                                            "native_ea_collision": bool(
                                                not native_call_ea_available
                                            ),
                                        }
                                    ],
                                    sort_keys=True,
                                ),
                                reason=(
                                    "native call EA is unoccupied"
                                    if native_call_ea_available
                                    else "native call EA is already owned by the live MBA"
                                ),
                            )
                        )
                    except Exception:
                        logger.debug(
                            "failed to emit imported call EA decision",
                            exc_info=True,
                        )
                if native_instruction_ea > 0:
                    pending_instruction_origins[
                        (mba_identity, imported_instruction_ea)
                    ] = native_instruction_ea
                    pending_owned_instruction_eas[int(template.target_ea)].append(
                        imported_instruction_ea
                    )
                if int(instruction.opcode) in (
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                ):
                    logger.info(
                        "detached snippet import call: target=0x%X "
                        "blk%d@0x%X call_ea=0x%X imported_ea=0x%X "
                        "l=%d r=%d d=%d args=%d",
                        int(template.target_ea),
                        int(destination.serial),
                        int(block.native_entry_ea),
                        native_instruction_ea,
                        imported_instruction_ea,
                        int(instruction.l.t),
                        int(instruction.r.t),
                        int(instruction.d.t),
                        (
                            len(instruction.d.f.args)
                            if int(instruction.d.t) == int(ida_hexrays.mop_f)
                            else -1
                        ),
                    )
                modifier.insert_instruction_now(
                    destination,
                    instruction,
                    destination.tail,
                )
            modifier.configure_block_now(
                destination,
                block_type=imported_block_types[
                    (int(template.target_ea), int(block.source_serial))
                ],
                flags=(
                    (
                        int(block.block_flags)
                        & (
                            int(ida_hexrays.MBL_GOTO)
                            | (int(ida_hexrays.MBL_PUSH) if preserve_raw_calls else 0)
                        )
                    )
                    | int(ida_hexrays.MBL_KEEP)
                    | int(ida_hexrays.MBL_FAKE)
                ),
                start_ea=int(mba.entry_ea),
                end_ea=int(mba.entry_ea) + 1,
            )

        for block in template.blocks:
            source = created[(int(template.target_ea), int(block.source_serial))]
            for source_successor, external_ea in zip(
                block.successor_serials,
                block.external_successor_eas,
            ):
                if int(external_ea) <= 0:
                    target_serial = int(
                        created[(int(template.target_ea), int(source_successor))].serial
                    )
                else:
                    target_serial = roots.get(int(external_ea))
                    if target_serial is None:
                        target_serial = live_target_serials[int(external_ea)]
                target = mba.get_mblock(int(target_serial))
                modifier.connect_blocks_now(source, target)

    # BLT_2WAY encodes its fallthrough structurally as the physically-adjacent
    # block.  Importing a semantic subset can separate a conditional from that
    # successor even though the captured edge remains valid.  Reify only those
    # displaced fallthroughs as adjacent one-way helpers before any deferred
    # mutation verifies the destination MBA.
    if needs_conditional_fallthrough_helpers:
        for destination in tuple(created.values()):
            fallthrough_serial = _conditional_fallthrough_serial(destination)
            if (
                fallthrough_serial is None
                or int(fallthrough_serial) == int(destination.serial) + 1
            ):
                continue
            helper_serial = modifier.insert_nop_block_now(int(destination.serial))
            helper = mba.get_mblock(int(helper_serial))
            if helper is None:
                logger.info(
                    "detached snippet import abstained: "
                    "source=blk%d@0x%X "
                    "reason=conditional_fallthrough_helper",
                    int(destination.serial),
                    int(_unique_block_native_ea(destination) or 0),
                )
                return {}
            imported_fallthrough_helpers.append(helper)

    # Calls are closing instructions too, but their continuation remains an
    # implicit physical fallthrough.  When partial ownership places that
    # successor elsewhere, insert an adjacent one-way bridge; never append a
    # goto after the call itself.
    if raw_preopt_import:
        for destination in tuple(created.values()):
            if (
                int(destination.type) != int(ida_hexrays.BLT_1WAY)
                or int(destination.nsucc()) != 1
                or int(destination.succset[0]) == int(destination.serial) + 1
                or destination.tail is None
                or int(destination.tail.opcode)
                not in {int(ida_hexrays.m_call), int(ida_hexrays.m_icall)}
            ):
                continue
            helper_serial = modifier.insert_nop_block_now(
                int(destination.serial),
                force_adjacent=True,
            )
            helper = mba.get_mblock(int(helper_serial))
            if helper is None:
                logger.info(
                    "detached snippet import abstained: "
                    "source=blk%d@0x%X reason=call_fallthrough_helper",
                    int(destination.serial),
                    int(_unique_block_native_ea(destination) or 0),
                )
                return {}
            imported_fallthrough_helpers.append(helper)

    # Block creation and adjacency helpers form one append/insert transaction.
    # Publish their bindings before any boundary-port modifier starts its own
    # transaction over the same live identity index.
    modifier.commit_immediate_mutations()

    # A source MBA may encode a one-way edge as ordinary fallthrough.  Once
    # its block is appended to another MBA, that edge is still implicit only
    # when the remapped successor is the imported block's new ``serial+1``.
    # Otherwise verifier.cpp derives ``serial+1`` from the non-closing tail
    # and rejects the explicit non-adjacent succset with INTERR 50860.  Preserve
    # the source edge by making precisely those displaced fallthroughs explicit.
    for destination in created.values():
        tail = destination.tail
        if (
            int(destination.type) != int(ida_hexrays.BLT_1WAY)
            or int(destination.nsucc()) != 1
            or int(destination.succset[0]) == int(destination.serial) + 1
            or (
                tail is not None
                and (
                    bool(ida_hexrays.is_mcode_jcond(int(tail.opcode)))
                    or int(tail.opcode)
                    in {
                        int(ida_hexrays.m_goto),
                        int(ida_hexrays.m_ext),
                        int(ida_hexrays.m_ijmp),
                        int(ida_hexrays.m_jtbl),
                        int(ida_hexrays.m_ret),
                    }
                    or (
                        raw_preopt_import
                        and int(tail.opcode)
                        in {
                            int(ida_hexrays.m_call),
                            int(ida_hexrays.m_icall),
                        }
                    )
                )
            )
        ):
            continue
        modifier.make_displaced_fallthrough_explicit_now(destination)

    terminal_carrier_insertions = _preflight_imported_terminal_return_carriers(
        mba,
        function_ea,
        boundary_port_batch,
        created,
        pending_instruction_origins,
    )
    if terminal_carrier_insertions is None:
        logger.info(
            "detached snippet import abstained: reason="
            "terminal_return_carrier_preflight"
        )
        return _empty_import_result_for_boundary_ports(
            selected,
            "terminal_return_carrier_preflight",
        )

    applied_boundary_ports = _apply_boundary_port_batch(
        mba,
        boundary_port_batch,
        created,
        transparent_helpers=tuple(imported_fallthrough_helpers),
        pending_instruction_origins=pending_instruction_origins,
        selected_templates=selected,
        mutation_gateway=mutation_gateway,
    )
    if applied_boundary_ports is None:
        logger.error(
            "detached snippet import failed after boundary-port preflight: "
            "reason=boundary_port_apply"
        )
        return _empty_import_result_for_boundary_ports(
            selected,
            "boundary_port_apply",
        )

    _apply_imported_terminal_return_carriers(
        mba,
        terminal_carrier_insertions,
        modifier,
        pending_instruction_origins,
        pending_owned_instruction_eas,
    )

    root_blocks: dict[int, object | None] = {}
    for template in selected:
        root = _rebind_imported_template_block(
            mba,
            template,
            int(template.root_source_serial),
            pending_instruction_origins,
        )
        if root is None:
            created_root = created[
                (int(template.target_ea), int(template.root_source_serial))
            ]
            current_root = mba.get_mblock(int(created_root.serial))
            if current_root is not None and current_root.head is not None:
                root = current_root
        root_blocks[int(template.target_ea)] = root
    if any(block is None for block in root_blocks.values()):
        logger.info("detached snippet import abstained: reason=root_relocation_failed")
        return _empty_import_result_for_boundary_ports(
            selected,
            "root_relocation_failed",
        )
    roots = {
        int(target_ea): int(block.serial)
        for target_ea, block in root_blocks.items()
        if block is not None
    }

    for destination in (
        *created.values(),
        *imported_fallthrough_helpers,
    ):
        register_owned_fake_block(mba, destination)
    modifier.mark_blocks_dirty_now(*created.values())
    safe_verify(
        mba,
        "detached snippet import",
        logger_func=logger.error,
    )
    for target_ea, root_serial in roots.items():
        root_block = mba.get_mblock(int(root_serial))
        if root_block is None or root_block.head is None:
            logger.info(
                "detached snippet import abstained: target=0x%X "
                "reason=root_anchor_missing",
                int(target_ea),
            )
            return {}
        _IMPORTED_SNIPPET_ROOTS[(stable_mba_identity(mba), int(target_ea))] = (
            _ImportedSnippetRoot(
                serial_hint=int(root_serial),
                anchor_eas=tuple(
                    int(instruction.ea) for instruction in _instructions(root_block)
                ),
                owned_instruction_eas=tuple(
                    pending_owned_instruction_eas[int(target_ea)]
                ),
            )
        )
    _IMPORTED_INSTRUCTION_ORIGINS.update(pending_instruction_origins)
    identity = stable_mba_identity(mba)
    for template in selected:
        for block in template.blocks:
            native_start_ea = int(block.native_entry_ea)
            native_end_ea = int(block.native_end_ea)
            if native_start_ea <= 0 or native_end_ea <= native_start_ea:
                continue
            destination = _rebind_imported_template_block(
                mba,
                template,
                int(block.source_serial),
                pending_instruction_origins,
            )
            if destination is None:
                logger.info(
                    "native range publication skipped: template=blk%d@0x%X "
                    "reason=live_block_rebind",
                    int(block.source_serial),
                    native_start_ea,
                )
                continue
            anchor_eas = tuple(
                int(instruction.ea) for instruction in _instructions(destination)
            )
            owned_instruction_eas = tuple(
                imported_ea
                for imported_ea in anchor_eas
                if (int(identity), int(imported_ea)) in _IMPORTED_INSTRUCTION_ORIGINS
            )
            if not anchor_eas or not owned_instruction_eas:
                logger.info(
                    "native range publication skipped: template=blk%d@0x%X "
                    "live=blk%d@0x%X anchors=%d owned=%d",
                    int(block.source_serial),
                    native_start_ea,
                    int(destination.serial),
                    int(_unique_block_native_ea(destination) or int(destination.start)),
                    len(anchor_eas),
                    len(owned_instruction_eas),
                )
                continue
            _IMPORTED_NATIVE_BLOCK_RANGES[
                (int(identity), native_start_ea, native_end_ea)
            ] = _ImportedSnippetRoot(
                serial_hint=int(destination.serial),
                anchor_eas=anchor_eas,
                owned_instruction_eas=owned_instruction_eas,
            )
    _LAST_IMPORTED_INSTRUCTION_ORIGINS[int(function_ea)] = tuple(
        sorted(
            (int(imported_ea), int(native_ea))
            for (mba_identity, imported_ea), native_ea in (
                _IMPORTED_INSTRUCTION_ORIGINS.items()
            )
            if int(mba_identity) == int(identity)
        )
    )
    direct_evidence: list[AppliedDetachedSnippetDirectBoundaryPort] = []
    templates_by_target = {int(template.target_ea): template for template in selected}
    for mutation in boundary_port_batch.direct:
        rebound = _rebind_direct_boundary_evidence_blocks(
            mba,
            mutation,
            created,
            instruction_origins=pending_instruction_origins,
            templates_by_target=templates_by_target,
        )
        if rebound is None:
            continue
        endpoint, target = rebound
        for record in mutation.records:
            endpoint_anchors = _boundary_evidence_instruction_anchors(
                mba,
                endpoint,
                record.port.endpoint_owner,
            )
            target_anchors = _boundary_evidence_instruction_anchors(
                mba,
                target,
                record.port.target_owner,
            )
            if not endpoint_anchors or not target_anchors:
                continue
            direct_evidence.append(
                AppliedDetachedSnippetDirectBoundaryPort(
                    port=record.port,
                    endpoint_anchor_eas=endpoint_anchors,
                    target_anchor_eas=target_anchors,
                )
            )
    if direct_evidence:
        identity = stable_mba_identity(mba)
        _IMPORTED_DIRECT_BOUNDARY_EVIDENCE[identity] = tuple(
            dict.fromkeys(
                (
                    *_IMPORTED_DIRECT_BOUNDARY_EVIDENCE.get(identity, ()),
                    *direct_evidence,
                )
            )
        )
    conditional_evidence: list[AppliedDetachedSnippetConditionalBoundaryPort] = []
    for mutation in boundary_port_batch.conditional:
        taken_target = _rebind_boundary_port_block(
            mba,
            mutation.taken_target,
            created,
            instruction_origins=pending_instruction_origins,
            templates_by_target=templates_by_target,
        )
        fallthrough_target = _rebind_boundary_port_block(
            mba,
            mutation.fallthrough_target,
            created,
            instruction_origins=pending_instruction_origins,
            templates_by_target=templates_by_target,
        )
        if taken_target is None or fallthrough_target is None:
            continue
        taken_anchors = _boundary_evidence_instruction_anchors(
            mba,
            taken_target,
            mutation.record.port.taken_target_owner,
        )
        fallthrough_anchors = _boundary_evidence_instruction_anchors(
            mba,
            fallthrough_target,
            mutation.record.port.fallthrough_target_owner,
        )
        if not taken_anchors or not fallthrough_anchors:
            continue
        conditional_evidence.append(
            AppliedDetachedSnippetConditionalBoundaryPort(
                port=mutation.record.port,
                taken_target_anchor_eas=taken_anchors,
                fallthrough_target_anchor_eas=fallthrough_anchors,
            )
        )
    if conditional_evidence:
        identity = stable_mba_identity(mba)
        _IMPORTED_CONDITIONAL_BOUNDARY_EVIDENCE[identity] = tuple(
            dict.fromkeys(
                (
                    *_IMPORTED_CONDITIONAL_BOUNDARY_EVIDENCE.get(identity, ()),
                    *conditional_evidence,
                )
            )
        )
    return DetachedSnippetImportResult(
        roots=tuple(sorted(roots.items())),
        applied_boundary_ports=applied_boundary_ports,
    )


def materialize_detached_snippet_templates(
    mba: object,
    function_ea: int,
    target_eas: tuple[int, ...],
    *,
    mutation_gateway: MbaMutationGateway,
    expected_template_maturity: int | None = None,
    allow_raw_preopt_calls: bool = False,
    import_native_preopt_ranges: bool = False,
) -> DetachedSnippetImportResult | dict[int, int]:
    """Import cached snippets for missing detached handlers.

    ``allow_raw_preopt_calls`` is valid only for a PREOPTIMIZED template at
    the ``hxe_preoptimized`` boundary.  Hex-Rays invokes that callback before
    advancing ``mba.maturity`` from GENERATED, so both observed destination
    values are accepted.  The mode preserves raw call setup so the live
    destination MBA, rather than an isolated snippet, owns later call analysis.

    ``import_native_preopt_ranges`` additionally imports the template-owned
    native ranges and preserves native call EAs.  This gives Hex-Rays the
    address-domain evidence required for destination-side call analysis.  It
    is an experimental PREOPT-only mode and therefore requires
    ``allow_raw_preopt_calls``.
    """
    return _materialize_detached_snippet_templates(
        mba,
        function_ea,
        target_eas,
        _DETACHED_SNIPPET_TEMPLATES,
        expected_template_maturity=expected_template_maturity,
        allow_raw_preopt_calls=allow_raw_preopt_calls,
        import_native_preopt_ranges=import_native_preopt_ranges,
        mutation_gateway=mutation_gateway,
    )


def materialize_preopt_union_snippet_templates(
    mba: object,
    function_ea: int,
    target_eas: tuple[int, ...],
    *,
    mutation_gateway: MbaMutationGateway,
) -> DetachedSnippetImportResult | dict[int, int]:
    """Import a dedicated PREOPT union and defer call analysis to Hex-Rays."""
    mba_identity = stable_mba_identity(mba)
    if mba_identity in _ACTIVE_PREOPT_UNION_IMPORT_MBA_IDS:
        logger.debug(
            "PREOPT union import abstained: func=0x%X reason=reentrant_import",
            int(function_ea),
        )
        return {}
    _ACTIVE_PREOPT_UNION_IMPORT_MBA_IDS.add(mba_identity)
    try:
        return _materialize_detached_snippet_templates(
            mba,
            function_ea,
            target_eas,
            _PREOPT_UNION_SNIPPET_TEMPLATES,
            expected_template_maturity=int(ida_hexrays.MMAT_PREOPTIMIZED),
            allow_raw_preopt_calls=True,
            import_native_preopt_ranges=True,
            mutation_gateway=mutation_gateway,
        )
    finally:
        _ACTIVE_PREOPT_UNION_IMPORT_MBA_IDS.discard(mba_identity)


def preopt_union_import_in_progress(mba: object) -> bool:
    """Return whether this MBA is inside the temporary re-entrancy barrier."""
    return stable_mba_identity(mba) in _ACTIVE_PREOPT_UNION_IMPORT_MBA_IDS


def materialize_detached_replacement_snippet_templates(
    mba: object,
    function_ea: int,
    target_eas: tuple[int, ...],
    *,
    mutation_gateway: MbaMutationGateway,
) -> DetachedSnippetImportResult:
    """Import CALLS templates selected to restore lost conditional arms."""
    return _materialize_detached_snippet_templates(
        mba,
        function_ea,
        target_eas,
        _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES,
        expected_template_maturity=int(ida_hexrays.MMAT_CALLS),
        mutation_gateway=mutation_gateway,
    )


def redirect_live_target_predecessors(
    mba: object,
    replacement_roots_by_old_serial: Mapping[int, int],
    *,
    mutation_gateway: MbaMutationGateway,
) -> int:
    """Atomically retarget one-way incoming edges to imported roots.

    Append-only snippet import is not replacement by itself.  This operation
    completes the replacement only when every predecessor is a non-entry
    one-way block whose sole edge still targets the old live handler.
    """
    rows: list[tuple[object, int]] = []
    seen_predecessors: dict[int, int] = {}
    for old_serial, new_serial in sorted(replacement_roots_by_old_serial.items()):
        old_target = mba.get_mblock(int(old_serial))
        new_target = mba.get_mblock(int(new_serial))
        if (
            old_target is None
            or new_target is None
            or int(old_serial) == int(new_serial)
        ):
            return 0
        predecessor_serials = tuple(int(serial) for serial in old_target.predset)
        if not predecessor_serials:
            return 0
        for predecessor_serial in predecessor_serials:
            predecessor = mba.get_mblock(int(predecessor_serial))
            if (
                predecessor is None
                or int(predecessor.serial) == 0
                or int(predecessor.nsucc()) != 1
                or int(predecessor.succset[0]) != int(old_serial)
            ):
                return 0
            previous_target = seen_predecessors.setdefault(
                int(predecessor_serial),
                int(new_serial),
            )
            if int(previous_target) != int(new_serial):
                return 0
            rows.append((predecessor, int(new_serial)))

    modifier = DeferredGraphModifier(
        mba,
        mutation_gateway=mutation_gateway.new_transaction(),
    )
    for predecessor, new_serial in rows:
        if not modifier.redirect_one_way_now(
            int(predecessor.serial),
            int(new_serial),
            verify=False,
        ):
            raise RuntimeError(
                "preflighted detached replacement predecessor redirect failed"
            )
    modifier.mark_blocks_dirty_now(*(predecessor for predecessor, _new_serial in rows))
    mba.verify(True)
    modifier.commit_immediate_mutations()
    return len(rows)


def _return_mreg() -> int:
    return int(ida_hexrays.reg2mreg(0))


def clear_terminal_return_carrier_templates() -> None:
    """Drop cross-maturity terminal return-carrier templates."""
    _TERMINAL_RETURN_CARRIER_TEMPLATES.clear()


def has_terminal_return_carrier_template(
    function_ea: int,
    request: TerminalReturnCarrierRequest,
) -> bool:
    key = (
        int(function_ea),
        int(request.source_handler_ea),
        int(request.state_constant) & 0xFFFFFFFF,
    )
    return key in _TERMINAL_RETURN_CARRIER_TEMPLATES


def _exact_register_state_write(
    instruction: object,
    request: TerminalReturnCarrierRequest,
) -> bool:
    return (
        int(instruction.opcode) == int(ida_hexrays.m_mov)
        and int(instruction.l.t) == int(ida_hexrays.mop_n)
        and (int(instruction.l.nnn.value) & 0xFFFFFFFF)
        == (int(request.state_constant) & 0xFFFFFFFF)
        and int(instruction.d.t) == int(ida_hexrays.mop_r)
        and int(instruction.d.r) == int(request.state_var_reg)
    )


def _is_stable_terminal_carrier_write(instruction: object) -> bool:
    return (
        int(instruction.opcode)
        in {
            int(ida_hexrays.m_mov),
            int(ida_hexrays.m_xdu),
            int(ida_hexrays.m_xds),
        }
        and int(instruction.l.t)
        in {
            int(ida_hexrays.mop_a),
            int(ida_hexrays.mop_v),
            int(ida_hexrays.mop_n),
            int(ida_hexrays.mop_S),
        }
        and int(instruction.d.t) == int(ida_hexrays.mop_r)
        and int(instruction.d.r) == _return_mreg()
        and int(instruction.d.size) > 0
    )


def _unique_terminal_return_carrier_candidate(
    request: TerminalReturnCarrierRequest,
    mba: object,
) -> tuple[object, object, tuple[object, ...]] | None:
    """Return one exact state write, carrier, and proven route corridor.

    A handler may materialize the ABI return value after it writes the
    terminal state, or the routed terminal block may materialize that value
    immediately before its epilogue.  Both are the same semantic route.  The
    capture remains fail-closed: it requires one state writer and one carrier
    across the source and terminal identities.
    """
    source_rows: list[tuple[object, object, tuple[object, ...]]] = []
    for block in _blocks_containing_ea(mba, int(request.source_handler_ea)):
        instructions = _instructions(block)
        state_writes = tuple(
            instruction
            for instruction in instructions
            if _exact_register_state_write(instruction, request)
        )
        if len(state_writes) != 1:
            continue
        source_rows.append((block, state_writes[0], instructions))
    if len(source_rows) != 1:
        return None

    source_block, state_write, source_instructions = source_rows[0]
    state_index = source_instructions.index(state_write)
    candidates: list[tuple[object, object, tuple[object, ...]]] = []
    source_carriers = tuple(
        instruction
        for instruction in source_instructions[state_index + 1 :]
        if _is_stable_terminal_carrier_write(instruction)
    )
    for carrier in source_carriers:
        carrier_index = source_instructions.index(carrier)
        candidates.append(
            (
                state_write,
                carrier,
                tuple(source_instructions[state_index : carrier_index + 1]),
            )
        )

    for terminal_block in _blocks_containing_ea(
        mba,
        int(request.terminal_target_ea),
    ):
        terminal_instructions = _instructions(terminal_block)
        block_carriers = tuple(
            instruction
            for instruction in terminal_instructions
            if _is_stable_terminal_carrier_write(instruction)
        )
        for carrier in block_carriers:
            if terminal_block is source_block and carrier in source_carriers:
                continue
            candidates.append((state_write, carrier, (state_write, carrier)))
    return candidates[0] if len(candidates) == 1 else None


def _terminal_return_carrier_source(
    function_ea: int,
    carrier: object,
) -> TerminalReturnCarrierSource | None:
    """Lift one supported live carrier source into stable value coordinates."""
    operand = carrier.l
    operand_type = int(operand.t)
    width = int(operand.size)
    if operand_type == int(ida_hexrays.mop_n):
        return TerminalReturnCarrierSource(
            kind=TerminalReturnCarrierSourceKind.CONSTANT,
            width=width,
            constant=int(operand.nnn.value),
        )
    if operand_type == int(ida_hexrays.mop_v):
        return TerminalReturnCarrierSource(
            kind=TerminalReturnCarrierSourceKind.STORAGE_VALUE,
            width=width,
            storage_identity=StorageIdentity(
                StorageIdentityKind.GLOBAL,
                int(operand.g),
            ),
        )
    if operand_type == int(ida_hexrays.mop_S):
        native_frame_offsets = _native_instruction_stack_frame_offsets(
            int(function_ea),
            int(carrier.ea),
        )
        if len(native_frame_offsets) != 1 or int(native_frame_offsets[0]) < 0:
            return None
        return TerminalReturnCarrierSource(
            kind=TerminalReturnCarrierSourceKind.STORAGE_VALUE,
            width=width,
            storage_identity=StorageIdentity(
                StorageIdentityKind.STACK,
                int(native_frame_offsets[0]),
            ),
        )
    if operand_type != int(ida_hexrays.mop_a):
        return None
    address = getattr(operand, "a", None)
    addressed = getattr(address, "v", None)
    if addressed is None:
        addressed = address
    addressed_type = int(getattr(addressed, "t", -1))
    if addressed_type == int(ida_hexrays.mop_v):
        storage = StorageIdentity(
            StorageIdentityKind.GLOBAL,
            int(addressed.g),
        )
    elif addressed_type == int(ida_hexrays.mop_S):
        native_frame_offsets = _native_instruction_stack_frame_offsets(
            int(function_ea),
            int(carrier.ea),
        )
        if len(native_frame_offsets) != 1 or int(native_frame_offsets[0]) < 0:
            return None
        storage = StorageIdentity(
            StorageIdentityKind.STACK,
            int(native_frame_offsets[0]),
        )
    else:
        return None
    return TerminalReturnCarrierSource(
        kind=TerminalReturnCarrierSourceKind.ADDRESS_OF_STORAGE,
        width=width,
        storage_identity=storage,
    )


def _terminal_carrier_capture_identity(
    route_identity: StableBlockIdentity,
    corridor: tuple[object, ...],
) -> StableBlockIdentity | None:
    """Own only the exact carrier corridor proven by this early capture."""
    corridor_eas = tuple(int(instruction.ea) for instruction in corridor)
    if any(not 0 < ea < int(ida_idaapi.BADADDR) for ea in corridor_eas):
        return None
    exact_instruction_eas = frozenset(
        (*route_identity.exact_instruction_eas, *corridor_eas)
    )
    return StableBlockIdentity.from_intervals(
        (
            *route_identity.native_ranges.intervals,
            *(NativeEaInterval(ea, ea + 1) for ea in corridor_eas),
        ),
        native_key=route_identity.native_key,
        exact_instruction_eas=exact_instruction_eas,
    )


def capture_terminal_return_carrier_evidence(
    function_ea: int,
    request: TerminalReturnCarrierRequest,
    mba: object,
    *,
    capture_identity: StableBlockIdentity,
    terminal_identity: StableBlockIdentity,
    terminal_return_ea: int,
) -> TerminalReturnCarrierEvidence | None:
    """Capture one early terminal carrier without retaining live SDK objects."""
    candidate = _unique_terminal_return_carrier_candidate(request, mba)
    if candidate is None:
        return None
    state_write, carrier, corridor = candidate
    operation = {
        int(ida_hexrays.m_mov): ValueOpKind.MOVE,
        int(ida_hexrays.m_xdu): ValueOpKind.ZEXT,
        int(ida_hexrays.m_xds): ValueOpKind.SEXT,
    }.get(int(carrier.opcode))
    if operation is None:
        return None
    try:
        source = _terminal_return_carrier_source(int(function_ea), carrier)
        if source is None:
            return None
        exact_capture_identity = _terminal_carrier_capture_identity(
            capture_identity,
            corridor,
        )
        if exact_capture_identity is None:
            return None
        return TerminalReturnCarrierEvidence(
            request=request,
            capture_identity=exact_capture_identity,
            terminal_identity=terminal_identity,
            state_write_ea=int(state_write.ea),
            carrier_ea=int(carrier.ea),
            terminal_return_ea=int(terminal_return_ea),
            operation=operation,
            source=source,
            return_width=int(carrier.d.size),
            corridor_instruction_eas=tuple(
                int(instruction.ea) for instruction in corridor
            ),
        )
    except TerminalReturnCarrierEvidenceRejected:
        logger.info(
            "terminal return-carrier portable capture abstained: "
            "source=0x%X target=0x%X state=0x%X",
            int(request.source_handler_ea),
            int(request.terminal_target_ea),
            int(request.state_constant) & 0xFFFFFFFF,
            exc_info=True,
        )
        return None


def capture_terminal_return_carrier_template(
    function_ea: int,
    request: TerminalReturnCarrierRequest,
    mba: object,
) -> bool:
    """Cache one exact early-maturity return-register assignment.

    The request is produced only after CALLS proves a terminal state route.
    Capture additionally requires the matching state write and one stable
    pure assignment to the ABI return register in the same bounded microcode
    block. Stack sources additionally require one stable native frame identity;
    ambiguity abstains.
    """
    candidate_row = _unique_terminal_return_carrier_candidate(request, mba)
    if candidate_row is None:
        return False
    key = (
        int(function_ea),
        int(request.source_handler_ea),
        int(request.state_constant) & 0xFFFFFFFF,
    )
    _state_write, candidate, _corridor = candidate_row
    if int(candidate.ea) <= 0:
        return False
    source_stack_ida_offset: int | None = None
    if int(candidate.l.t) == int(ida_hexrays.mop_S):
        native_frame_offsets = _native_instruction_stack_frame_offsets(
            int(function_ea),
            int(candidate.ea),
        )
        if len(native_frame_offsets) != 1 or int(native_frame_offsets[0]) < 0:
            return False
        source_stack_ida_offset = int(native_frame_offsets[0])
    _TERMINAL_RETURN_CARRIER_TEMPLATES[key] = _TerminalReturnCarrierTemplate(
        request=request,
        instruction=ida_hexrays.minsn_t(candidate),
        source_stack_ida_offset=source_stack_ida_offset,
    )
    return True


def restore_terminal_return_carriers(mba: object, function_ea: int) -> int:
    """Replay exact terminal carriers into matching live handler blocks."""
    modifier = DeferredGraphModifier(mba)
    templates = tuple(
        template
        for (owner_ea, _source_ea, _state), template in (
            _TERMINAL_RETURN_CARRIER_TEMPLATES.items()
        )
        if int(owner_ea) == int(function_ea)
    )
    by_source: dict[int, list[_TerminalReturnCarrierTemplate]] = {}
    for template in templates:
        by_source.setdefault(
            int(template.request.source_handler_ea),
            [],
        ).append(template)

    changed = 0
    for source_ea, source_templates in sorted(by_source.items()):
        if len(source_templates) != 1:
            continue
        template = source_templates[0]
        blocks = _blocks_containing_native_ea(mba, int(source_ea))
        if len(blocks) != 1:
            continue
        block = blocks[0]
        instructions = _instructions(block)
        state_writes = tuple(
            instruction
            for instruction in instructions
            if _exact_register_state_write(instruction, template.request)
        )
        if len(state_writes) != 1:
            continue
        carrier_ea = int(template.instruction.ea)
        existing_at_ea = tuple(
            instruction
            for instruction in instructions
            if int(instruction.ea) == carrier_ea
        )
        if existing_at_ea:
            continue
        if any(
            int(instruction.d.t) == int(ida_hexrays.mop_r)
            and int(instruction.d.r) == _return_mreg()
            for instruction in instructions
        ):
            continue
        assignment = _prepare_terminal_return_carrier_instruction(mba, template)
        if assignment is None:
            continue
        modifier.insert_instruction_now(
            block,
            assignment,
            state_writes[0],
            mark_dirty=True,
        )
        logger.info(
            "terminal return carrier restored: source=0x%X carrier=0x%X "
            "epilogue=0x%X state=0x%X",
            int(source_ea),
            carrier_ea,
            int(template.request.terminal_target_ea),
            int(template.request.state_constant) & 0xFFFFFFFF,
        )
        changed += 1

    by_terminal_identity: dict[
        tuple[int, int, int],
        list[_TerminalReturnCarrierTemplate],
    ] = {}
    for template in templates:
        request = template.request
        identity = (
            int(request.terminal_target_ea),
            int(request.state_var_reg),
            int(request.state_constant) & 0xFFFFFFFF,
        )
        by_terminal_identity.setdefault(identity, []).append(template)

    for _identity, terminal_templates in sorted(by_terminal_identity.items()):
        if len(terminal_templates) != 1:
            continue
        template = terminal_templates[0]
        request = template.request
        carrier_ea = int(template.instruction.ea)
        for serial in range(int(mba.qty)):
            block = mba.get_mblock(serial)
            if int(block.type) != int(ida_hexrays.BLT_1WAY) or int(block.nsucc()) != 1:
                continue
            instructions = _instructions(block)
            state_register_writes = tuple(
                instruction
                for instruction in instructions
                if int(instruction.opcode) == int(ida_hexrays.m_mov)
                and int(instruction.d.t) == int(ida_hexrays.mop_r)
                and int(instruction.d.r) == int(request.state_var_reg)
            )
            if (
                len(state_register_writes) != 1
                or not _exact_register_state_write(
                    state_register_writes[0],
                    request,
                )
                or any(
                    int(instruction.d.t) == int(ida_hexrays.mop_r)
                    and int(instruction.d.r) == _return_mreg()
                    for instruction in instructions
                )
            ):
                continue
            assignment = _prepare_terminal_return_carrier_instruction(mba, template)
            if assignment is None:
                continue
            modifier.insert_instruction_now(
                block,
                assignment,
                state_register_writes[0],
                mark_dirty=True,
            )
            logger.info(
                "terminal return carrier restored to equivalent state writer: "
                "writer=blk%d@0x%X carrier=0x%X epilogue=0x%X state=0x%X",
                int(block.serial),
                int(block.start),
                carrier_ea,
                int(request.terminal_target_ea),
                int(request.state_constant) & 0xFFFFFFFF,
            )
            changed += 1
    if changed:
        modifier.mark_blocks_dirty_now()
        mba.verify(True)
    return changed


def _is_zero_operand(operand: object) -> bool:
    return int(operand.t) == int(ida_hexrays.mop_n) and int(operand.nnn.value) == 0


def _call_predecessors(mba: object, block_serial: int) -> tuple[object, ...]:
    result: list[object] = []
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        if (
            int(block.nsucc()) == 1
            and int(block.succset[0]) == int(block_serial)
            and block.tail is not None
            and int(block.tail.opcode) == int(ida_hexrays.m_call)
            and int(block.tail.l.t) == int(ida_hexrays.mop_v)
        ):
            result.append(block)
    return tuple(result)


def _carrier_write_before_branch(
    block: object,
    branch: object,
    return_mreg: int,
) -> object | None:
    candidate = None
    instruction = block.head
    while instruction is not None and instruction is not branch:
        if candidate is not None:
            if int(instruction.opcode) in (
                int(ida_hexrays.m_call),
                int(ida_hexrays.m_icall),
            ):
                return None
            destination = instruction.d
            if int(destination.t) == int(ida_hexrays.mop_r) and int(
                destination.r
            ) == int(return_mreg):
                return None
            if int(destination.t) == int(ida_hexrays.mop_S) and int(
                destination.s.off
            ) == int(candidate.d.s.off):
                return None
        if (
            int(instruction.opcode) == int(ida_hexrays.m_mov)
            and int(instruction.l.t) == int(ida_hexrays.mop_r)
            and int(instruction.l.r) == int(return_mreg)
            and int(instruction.d.t) == int(ida_hexrays.mop_S)
            and int(instruction.l.size) == int(instruction.d.size)
        ):
            candidate = instruction
        instruction = instruction.next
    return candidate


def capture_call_result_carriers(mba: object) -> tuple[CallResultCarrier, ...]:
    """Capture exact raw call-result stack carriers before LOCOPT can fold them."""
    return_mreg = _return_mreg()
    facts: list[CallResultCarrier] = []
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        branch = block.tail
        if (
            branch is None
            or int(branch.opcode) not in (int(ida_hexrays.m_jz), int(ida_hexrays.m_jnz))
            or int(branch.l.t) != int(ida_hexrays.mop_r)
            or int(branch.l.r) != int(return_mreg)
            or not _is_zero_operand(branch.r)
        ):
            continue
        call_blocks = _call_predecessors(mba, int(block.serial))
        if len(call_blocks) != 1:
            continue
        carrier_write = _carrier_write_before_branch(block, branch, return_mreg)
        if carrier_write is None:
            continue
        call = call_blocks[0].tail
        carrier = carrier_write.d
        facts.append(
            CallResultCarrier(
                call_ea=int(call.ea),
                carrier_ea=int(carrier_write.ea),
                branch_ea=int(branch.ea),
                callee_ea=int(call.l.g),
                carrier_ida_stkoff=int(mba.stkoff_vd2ida(int(carrier.s.off))),
                value_size=int(carrier.size),
                branch_opcode=int(branch.opcode),
            )
        )
    return tuple(facts)


def _find_instruction(
    mba: object,
    instruction_ea: int,
    opcode: int,
) -> tuple[object, object, object | None] | None:
    matches: list[tuple[object, object, object | None]] = []
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        previous = None
        instruction = block.head
        while instruction is not None:
            if int(instruction.ea) == int(instruction_ea) and int(
                instruction.opcode
            ) == int(opcode):
                matches.append((block, instruction, previous))
            previous = instruction
            instruction = instruction.next
    return matches[0] if len(matches) == 1 else None


def _operand_reads_stack(operand: object, stack_offset: int) -> bool:
    operand_type = int(operand.t)
    if operand_type == int(ida_hexrays.mop_S):
        return int(operand.s.off) == int(stack_offset)
    if operand_type == int(ida_hexrays.mop_d):
        nested = operand.d
        return (
            _operand_reads_stack(nested.l, stack_offset)
            or _operand_reads_stack(nested.r, stack_offset)
            or (
                int(nested.d.t) == int(ida_hexrays.mop_f)
                and any(
                    _operand_reads_stack(argument, stack_offset)
                    for argument in nested.d.f.args
                )
            )
        )
    if operand_type == int(ida_hexrays.mop_f):
        return any(
            _operand_reads_stack(argument, stack_offset) for argument in operand.f.args
        )
    return False


def _has_nonpredicate_carrier_consumer(
    mba: object,
    stack_offset: int,
    branch_ea: int,
) -> bool:
    for serial in range(int(mba.qty)):
        instruction = mba.get_mblock(serial).head
        while instruction is not None:
            if int(instruction.ea) != int(branch_ea) and (
                _operand_reads_stack(instruction.l, stack_offset)
                or _operand_reads_stack(instruction.r, stack_offset)
                or (
                    int(instruction.d.t) == int(ida_hexrays.mop_f)
                    and _operand_reads_stack(instruction.d, stack_offset)
                )
            ):
                return True
            instruction = instruction.next
    return False


def restore_call_result_carriers(
    mba: object,
    facts: tuple[CallResultCarrier, ...],
) -> int:
    """Restore cached call-result assignments after CALLS unflattening reconnects uses."""
    modifier = DeferredGraphModifier(mba)
    changed = 0
    for fact in facts:
        match = _find_instruction(mba, fact.branch_ea, fact.branch_opcode)
        if match is None:
            logger.info(
                "call-result carrier restore abstained: branch=0x%X reason=branch_missing",
                int(fact.branch_ea),
            )
            continue
        block, branch, previous = match
        if (
            int(branch.l.t) != int(ida_hexrays.mop_d)
            or int(branch.l.d.opcode) != int(ida_hexrays.m_call)
            or int(branch.l.d.l.t) != int(ida_hexrays.mop_v)
            or int(branch.l.d.l.g) != int(fact.callee_ea)
            or not _is_zero_operand(branch.r)
        ):
            logger.info(
                "call-result carrier restore abstained: branch=0x%X "
                "reason=fused_call_mismatch",
                int(fact.branch_ea),
            )
            continue
        carrier_stkoff = int(mba.stkoff_ida2vd(fact.carrier_ida_stkoff))
        if not _has_nonpredicate_carrier_consumer(
            mba,
            carrier_stkoff,
            fact.branch_ea,
        ):
            logger.info(
                "call-result carrier restore abstained: branch=0x%X carrier=0x%X "
                "reason=no_live_consumer",
                int(fact.branch_ea),
                int(fact.carrier_ea),
            )
            continue
        call_expression = ida_hexrays.minsn_t(branch.l.d)
        assignment = ida_hexrays.minsn_t(int(fact.carrier_ea))
        assignment.opcode = ida_hexrays.m_mov
        assignment.l.make_insn(call_expression)
        assignment.l.size = int(fact.value_size)
        assignment.d.make_stkvar(mba, carrier_stkoff)
        assignment.d.size = int(fact.value_size)
        branch.l.erase()
        branch.l.make_stkvar(mba, carrier_stkoff)
        branch.l.size = int(fact.value_size)
        modifier.insert_instruction_now(
            block,
            assignment,
            previous,
            mark_dirty=True,
        )
        logger.info(
            "call-result carrier restored: call=0x%X carrier=0x%X branch=0x%X",
            int(fact.call_ea),
            int(fact.carrier_ea),
            int(fact.branch_ea),
        )
        changed += 1
    if changed:
        modifier.mark_blocks_dirty_now()
    return changed


def _analyzed_call_templates(mba: object) -> tuple[tuple[int, _CallTemplate], ...]:
    matches: list[tuple[int, _CallTemplate]] = []
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        for instruction in _instructions(block):
            if (
                int(instruction.opcode) == int(ida_hexrays.m_call)
                and int(instruction.l.t) == int(ida_hexrays.mop_v)
                and int(instruction.d.t) == int(ida_hexrays.mop_f)
                and len(instruction.d.f.args) == 1
            ):
                argument = instruction.d.f.args[0]
                matches.append(
                    (
                        int(instruction.l.g),
                        _CallTemplate(
                            instruction=instruction,
                            argument_size=(
                                int(argument.size) if int(argument.size) > 0 else 4
                            ),
                        ),
                    )
                )
    return tuple(matches)


def _analyzed_call_result_definitions(
    mba: object,
) -> tuple[_AnalyzedCallResultDefinition, ...]:
    origins = dict(imported_detached_snippet_instruction_origins(mba))
    call_opcodes = (int(ida_hexrays.m_call), int(ida_hexrays.m_icall))
    definitions: list[_AnalyzedCallResultDefinition] = []
    for serial in range(int(mba.qty)):
        block = mba.get_mblock(serial)
        for instruction in _instructions(block):
            if (
                int(instruction.opcode) != int(ida_hexrays.m_mov)
                or int(instruction.l.t) != int(ida_hexrays.mop_d)
                or int(instruction.d.t) != int(ida_hexrays.mop_r)
            ):
                continue
            call = instruction.l.d
            if int(call.opcode) not in call_opcodes or int(call.d.t) != int(
                ida_hexrays.mop_f
            ):
                continue
            call_opcode = int(call.opcode)
            if call_opcode == int(ida_hexrays.m_call):
                if int(call.l.t) != int(ida_hexrays.mop_v):
                    continue
                callee_ea: int | None = int(call.l.g)
            else:
                callee_ea = None
            result_size = int(instruction.d.size)
            if result_size <= 0:
                continue
            call_ea = int(
                origins.get(
                    int(call.ea),
                    origins.get(int(instruction.ea), int(call.ea)),
                )
            )
            definitions.append(
                _AnalyzedCallResultDefinition(
                    call_ea=call_ea,
                    call_opcode=call_opcode,
                    callee_ea=callee_ea,
                    result_mreg=int(instruction.d.r),
                    result_size=result_size,
                )
            )
    return tuple(definitions)


def _call_matches_result_definition(
    instruction: object,
    definition: _AnalyzedCallResultDefinition,
) -> bool:
    if int(instruction.opcode) != int(definition.call_opcode) or int(
        instruction.d.t
    ) != int(ida_hexrays.mop_f):
        return False
    if definition.callee_ea is None:
        return int(instruction.opcode) == int(ida_hexrays.m_icall)
    return int(instruction.l.t) == int(ida_hexrays.mop_v) and int(
        instruction.l.g
    ) == int(definition.callee_ea)


def _owner_matches_result_definition(
    instruction: object,
    definition: _AnalyzedCallResultDefinition,
) -> bool:
    return (
        int(instruction.opcode) == int(ida_hexrays.m_mov)
        and int(instruction.l.t) == int(ida_hexrays.mop_d)
        and _call_matches_result_definition(instruction.l.d, definition)
        and int(instruction.d.t) == int(ida_hexrays.mop_r)
        and int(instruction.d.r) == int(definition.result_mreg)
        and int(instruction.d.size) == int(definition.result_size)
    )


def restore_detached_call_result_definitions(
    mba: object,
    function_ea: int,
) -> int:
    """Restore CALLS-analyzed result owners lost while replaying snippets.

    The cache retains only native identity and the result location.  The live
    replayed ``m_call``/``m_icall`` supplies its own ``mop_f`` callinfo, so no
    MBA-owned callinfo object crosses a decompilation boundary.
    """
    owner_ea = int(function_ea)
    origins = dict(imported_detached_snippet_instruction_origins(mba))
    definitions = tuple(
        definition
        for (profile_ea, call_ea), definition in sorted(
            _ANALYZED_CALL_RESULT_DEFINITIONS.items()
        )
        if int(profile_ea) == owner_ea
        and (owner_ea, int(call_ea)) not in _ANALYZED_CALL_RESULT_DEFINITION_CONFLICTS
    )
    changed_blocks: list[object] = []
    changed = 0
    for definition in definitions:
        raw_matches: list[tuple[object, object]] = []
        preserved_matches: list[tuple[object, object]] = []
        conflicting_call_owner = False
        for serial in range(int(mba.qty)):
            block = mba.get_mblock(serial)
            for instruction in _instructions(block):
                native_ea = int(origins.get(int(instruction.ea), int(instruction.ea)))
                if native_ea != int(definition.call_ea):
                    continue
                if _call_matches_result_definition(instruction, definition):
                    raw_matches.append((block, instruction))
                    continue
                if int(instruction.opcode) == int(ida_hexrays.m_mov) and int(
                    instruction.l.t
                ) == int(ida_hexrays.mop_d):
                    nested = instruction.l.d
                    if _call_matches_result_definition(nested, definition):
                        if _owner_matches_result_definition(instruction, definition):
                            preserved_matches.append((block, instruction))
                        else:
                            conflicting_call_owner = True
                elif int(instruction.opcode) in (
                    int(ida_hexrays.m_call),
                    int(ida_hexrays.m_icall),
                ):
                    conflicting_call_owner = True

        if preserved_matches:
            if len(preserved_matches) != 1 or raw_matches or conflicting_call_owner:
                logger.info(
                    "call-result definition restore abstained: call=0x%X "
                    "reason=ambiguous_preserved_owner preserved=%d raw=%d",
                    int(definition.call_ea),
                    len(preserved_matches),
                    len(raw_matches),
                )
            continue
        if len(raw_matches) != 1 or conflicting_call_owner:
            if raw_matches or conflicting_call_owner:
                logger.info(
                    "call-result definition restore abstained: call=0x%X "
                    "reason=ambiguous_raw_owner raw=%d conflict=%s",
                    int(definition.call_ea),
                    len(raw_matches),
                    conflicting_call_owner,
                )
            continue

        block, instruction = raw_matches[0]
        call_expression = ida_hexrays.minsn_t(instruction)
        call_expression.d.size = int(definition.result_size)
        instruction.opcode = ida_hexrays.m_mov
        instruction.l.erase()
        instruction.l.make_insn(call_expression)
        instruction.l.size = int(definition.result_size)
        instruction.r.erase()
        instruction.d.erase()
        instruction.d.make_reg(
            int(definition.result_mreg),
            int(definition.result_size),
        )
        changed_blocks.append(block)
        changed += 1
        logger.info(
            "call-result definition restored: call=0x%X "
            "owner=blk%d@0x%X result_mreg=%d size=%d",
            int(definition.call_ea),
            int(block.serial),
            int(block.start),
            int(definition.result_mreg),
            int(definition.result_size),
        )
    if changed:
        DeferredGraphModifier(mba).mark_blocks_dirty_now(
            *tuple(dict.fromkeys(changed_blocks))
        )
        mba.verify(True)
    return changed


def capture_detached_handler_call_templates(function_ea: int, mba: object) -> None:
    """Retain analyzed CALLS templates and result owners for later replay."""
    key = int(function_ea)
    for callee_ea, template in _analyzed_call_templates(mba):
        _ANALYZED_CALL_TEMPLATES[(key, int(callee_ea))] = _CallTemplate(
            instruction=ida_hexrays.minsn_t(template.instruction),
            argument_size=int(template.argument_size),
        )
    for definition in _analyzed_call_result_definitions(mba):
        definition_key = (key, int(definition.call_ea))
        previous = _ANALYZED_CALL_RESULT_DEFINITIONS.get(definition_key)
        if previous is None:
            _ANALYZED_CALL_RESULT_DEFINITIONS[definition_key] = definition
        elif previous != definition:
            _ANALYZED_CALL_RESULT_DEFINITION_CONFLICTS.add(definition_key)


def clear_detached_handler_call_templates() -> None:
    """Clear CALLS templates at resolver teardown or project reload."""
    _ANALYZED_CALL_TEMPLATES.clear()
    _ANALYZED_CALL_RESULT_DEFINITIONS.clear()
    _ANALYZED_CALL_RESULT_DEFINITION_CONFLICTS.clear()
    _DETACHED_SNIPPET_TEMPLATES.clear()
    _PREOPT_UNION_SNIPPET_TEMPLATES.clear()
    _GENERATED_REFERENCE_SNIPPET_TEMPLATES.clear()
    _ACTIVE_PREOPT_UNION_IMPORT_MBA_IDS.clear()
    _DETACHED_REPLACEMENT_SNIPPET_TEMPLATES.clear()
    _DETACHED_CALLINFO_TEMPLATES.clear()
    _DETACHED_CALLINFO_CONFLICTS.clear()
    _DETACHED_SNIPPET_GENERATIONS.clear()
    _IMPORTED_SNIPPET_ROOTS.clear()
    _IMPORTED_NATIVE_BLOCK_RANGES.clear()
    _IMPORTED_INSTRUCTION_ORIGINS.clear()
    _LAST_IMPORTED_INSTRUCTION_ORIGINS.clear()
    _IMPORTED_DIRECT_BOUNDARY_EVIDENCE.clear()
    _IMPORTED_CONDITIONAL_BOUNDARY_EVIDENCE.clear()
    clear_owned_fake_block_registrations()
    clear_resolver_proven_live_predicates()


def clear_imported_detached_snippet_roots() -> None:
    """Forget live-MBA identities while retaining cross-decompile evidence."""
    _IMPORTED_SNIPPET_ROOTS.clear()
    _IMPORTED_NATIVE_BLOCK_RANGES.clear()
    _IMPORTED_INSTRUCTION_ORIGINS.clear()
    _IMPORTED_DIRECT_BOUNDARY_EVIDENCE.clear()
    _IMPORTED_CONDITIONAL_BOUNDARY_EVIDENCE.clear()
    clear_resolver_proven_live_predicates()


def _unique_call_template(
    mba: object,
    function_ea: int,
    callee_ea: int,
) -> _CallTemplate | None:
    live = tuple(
        template
        for target_ea, template in _analyzed_call_templates(mba)
        if int(target_ea) == int(callee_ea)
    )
    if live:
        return live[0]
    return _ANALYZED_CALL_TEMPLATES.get((int(function_ea), int(callee_ea)))


def _state_write(ea: int, state_register: int, state: int) -> object:
    instruction = ida_hexrays.minsn_t(int(ea))
    instruction.opcode = ida_hexrays.m_mov
    instruction.l.make_number(int(state) & 0xFFFFFFFF, 4, int(ea))
    instruction.d.make_reg(int(state_register), 4)
    return instruction


def materialize_detached_handler_island(
    mba: object,
    plan: DetachedHandlerIslandPlan,
    *,
    mutation_gateway: MbaMutationGateway,
) -> bool:
    """Apply one call + conditional-state island atomically or abstain."""
    source = find_unique_live_block_by_ea(mba, int(plan.source_predicate_ea))
    true_handler = find_unique_live_block_by_ea(mba, int(plan.true_target_ea))
    false_handler = find_unique_live_block_by_ea(mba, int(plan.false_target_ea))
    call_template = _unique_call_template(
        mba,
        int(mba.entry_ea),
        int(plan.call_target_ea),
    )
    if (
        source is None
        or int(source.nsucc()) != 2
        or true_handler is None
        or false_handler is None
        or call_template is None
    ):
        return False

    anchor_ea = int(plan.source_predicate_ea)
    call = ida_hexrays.minsn_t(call_template.instruction)
    call.setaddr(anchor_ea)
    source_argument_stkoff = int(mba.stkoff_ida2vd(int(plan.call_argument_ida_stkoff)))
    argument = call.d.f.args[0]
    argument.erase()
    argument.make_stkvar(mba, source_argument_stkoff)
    argument.size = int(call_template.argument_size)
    call_instructions = (call,)

    predicate_stkoff = int(mba.stkoff_ida2vd(int(plan.predicate_ida_stkoff)))
    default_state_write = _state_write(
        anchor_ea,
        int(plan.state_register),
        int(plan.false_state),
    )
    true_state_write = _state_write(
        anchor_ea,
        int(plan.state_register),
        int(plan.true_state),
    )

    modifier = DeferredGraphModifier(
        mba,
        mutation_gateway=mutation_gateway.new_transaction(),
    )
    free_block = mba.get_mblock(modifier.insert_nop_block_now(int(source.serial)))
    true_handler = find_unique_live_block_by_ea(mba, int(plan.true_target_ea))
    false_handler = find_unique_live_block_by_ea(mba, int(plan.false_target_ea))
    if true_handler is None or false_handler is None:
        return False
    true_block_serial = modifier.create_standalone_block(
        ref_serial=int(source.serial),
        blk_ins=[true_state_write],
        target_serial=int(true_handler.serial),
        verify=False,
    )
    true_block = (
        mba.get_mblock(int(true_block_serial))
        if true_block_serial is not None
        else None
    )
    predicate_block_serial = modifier.create_standalone_block(
        ref_serial=int(source.serial),
        blk_ins=[default_state_write],
        is_0_way=True,
        verify=False,
    )
    predicate_block = (
        mba.get_mblock(int(predicate_block_serial))
        if predicate_block_serial is not None
        else None
    )
    false_block_serial = modifier.create_standalone_block(
        ref_serial=int(source.serial),
        target_serial=int(false_handler.serial),
        verify=False,
    )
    false_block = (
        mba.get_mblock(int(false_block_serial))
        if false_block_serial is not None
        else None
    )
    if (
        free_block is None
        or true_block_serial is None
        or predicate_block_serial is None
        or false_block_serial is None
    ):
        return False
    if true_block is None or predicate_block is None or false_block is None:
        return False

    branch = ida_hexrays.minsn_t(anchor_ea)
    branch.opcode = ida_hexrays.m_jnz
    branch.l.make_stkvar(mba, predicate_stkoff)
    branch.l.size = 4
    branch.r.make_number(0, 4, anchor_ea)
    branch.d.make_blkref(int(true_block.serial))
    modifier.insert_instruction_now(predicate_block, branch, predicate_block.tail)
    _remove_nops(modifier, predicate_block)
    modifier.configure_block_now(
        predicate_block,
        block_type=int(ida_hexrays.BLT_2WAY),
        flags=int(predicate_block.flags) & ~int(ida_hexrays.MBL_GOTO),
    )
    modifier.connect_blocks_now(predicate_block, false_block)
    modifier.connect_blocks_now(predicate_block, true_block)

    _remove_all_instructions(modifier, free_block)
    placeholder = ida_hexrays.minsn_t(anchor_ea)
    placeholder.opcode = ida_hexrays.m_nop
    modifier.insert_instruction_now(free_block, placeholder, free_block.head)
    for instruction in call_instructions:
        modifier.insert_instruction_now(free_block, instruction, free_block.tail)
    _remove_nops(modifier, free_block)
    modifier.configure_block_now(
        free_block,
        flags=int(free_block.flags) & ~int(ida_hexrays.MBL_GOTO),
    )
    if not modifier.redirect_one_way_now(
        int(free_block.serial),
        int(predicate_block.serial),
        verify=False,
    ):
        return False

    for block in (free_block, predicate_block, false_block, true_block):
        modifier.reanchor_block_instructions_now(block, anchor_ea)
    modifier.mark_blocks_dirty_now(
        free_block,
        predicate_block,
        false_block,
        true_block,
    )
    mba.verify(True)
    modifier.commit_immediate_mutations()
    return True


__all__ = [
    "capture_detached_callinfo_templates",
    "CallResultCarrier",
    "DetachedCallCompanionValidation",
    "DetachedSnippetCompanionCaptureResult",
    "DetachedSnippetBlockTemplate",
    "DetachedSnippetTemplate",
    "CallsSemanticNativeBodyMaterializer",
    "PreoptUnionSemanticNativeBodyMaterializer",
    "capture_call_result_carriers",
    "capture_terminal_return_carrier_template",
    "capture_detached_handler_call_templates",
    "capture_detached_replacement_snippet_template",
    "capture_detached_snippet_companion_templates",
    "capture_detached_snippet_template",
    "capture_preopt_union_call_companion_template",
    "capture_preopt_union_snippet_template",
    "apply_live_conditional_boundary_ports",
    "bind_preopt_union_snippet_boundary_ports",
    "clear_detached_handler_call_templates",
    "prepare_detached_callinfo_template",
    "clear_terminal_return_carrier_templates",
    "clear_imported_detached_snippet_roots",
    "detached_snippet_template_generation",
    "detached_callinfo_template_eas",
    "detached_preopt_call_stack_points",
    "detached_snippet_conditional_evidence",
    "detached_snippet_mba_has_calls",
    "detached_snippet_replacement_evidence",
    "detached_snippet_replacement_arm_states",
    "detached_snippet_requires_analyzed_calls",
    "detached_snippet_template_block_eas",
    "detached_snippet_template_stack_map",
    "find_materialized_handler_block_by_native_ea",
    "find_unique_live_block_by_ea",
    "find_unique_live_block_by_native_ea",
    "imported_detached_snippet_instruction_origins",
    "last_imported_detached_snippet_instruction_origins",
    "imported_detached_snippet_direct_boundary_evidence",
    "imported_detached_snippet_conditional_boundary_evidence",
    "imported_detached_snippet_terminal_origins",
    "has_detached_snippet_template",
    "has_preopt_union_snippet_template",
    "has_detached_replacement_snippet_template",
    "has_terminal_return_carrier_template",
    "imported_detached_snippet_target_eas",
    "materialize_detached_handler_island",
    "materialize_detached_replacement_snippet_templates",
    "materialize_detached_snippet_templates",
    "materialize_preopt_union_snippet_templates",
    "native_stack_frame_offsets_for_ranges",
    "reconcile_imported_callinfo_with_live_native_calls",
    "redirect_live_target_predecessors",
    "restore_call_result_carriers",
    "restore_detached_call_result_definitions",
    "restore_terminal_return_carriers",
    "stable_mba_identity",
    "validate_detached_call_companion",
]
