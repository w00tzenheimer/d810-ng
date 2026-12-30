"""Backend-agnostic IR for CFG snapshots (pure model layer)."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType

from d810.core.logging import getLogger
from d810.ir.directed_graph import (
    AcyclicView,
    acyclic_view as _acyclic_view,
    back_edges as _back_edges,
    has_cycles as _has_cycles,
    sccs as _sccs,
)
from d810.ir.maturity import SnapshotForm
from d810.ir.expressions import ValueOpKind
from d810.ir.semantics import (
    CallKind,
    ControlTransferKind,
    PredicateKind,  # re-exported; BranchPredicate retired (llr-lxas)
)

logger = getLogger(__name__)


class BlockKind(Enum):
    """Backend-neutral block topology semantics."""

    UNKNOWN = "unknown"
    NONE = "none"
    STOP = "stop"
    EXTERNAL = "external"
    ZERO_WAY = "zero_way"
    ONE_WAY = "one_way"
    TWO_WAY = "two_way"
    N_WAY = "n_way"


class InsnKind(Enum):
    """Backend-neutral instruction semantics used by CFG planning."""

    UNKNOWN = "unknown"
    NOP = "nop"
    MOV = "mov"
    LOAD = "load"
    XDU = "xdu"
    XDS = "xds"
    ADD = "add"
    SUB = "sub"
    AND = "and"
    MUL = "mul"
    STORE = "store"
    # Closed structural classes for retained Hex-Rays value/set operations whose
    # exact semantics live in ``InsnSnapshot.value_op_kind`` or
    # ``InsnSnapshot.predicate_kind``.
    VALUE = "value"
    SET = "set"
    GOTO = "goto"
    COND_JUMP = "cond_jump"
    EQUALITY_JUMP = "equality_jump"
    # E3-prep: portable kind for multi-target jump-table tails
    # (Hex-Rays ``m_jtbl``).  Dispatcher analyses key off this to
    # detect switch-table-style dispatchers without reaching for
    # vendor opcode constants.
    TABLE_JUMP = "table_jump"
    # Single-target indirect jump (Hex-Rays ``m_ijmp``).  Distinct from
    # ``TABLE_JUMP`` (multi-target) and the conditional-jump kinds:
    # corridor analyses treat it as pure control flow, not a carrier.
    INDIRECT_JUMP = "indirect_jump"
    CALL = "call"
    RET = "ret"
    TRAP = "trap"


# ``BranchPredicate`` retired here (llr-lxas): the single portable predicate
# vocabulary is the LLVM-named ``PredicateKind`` in ``d810.ir.semantics`` (a
# (str, Enum) carrying the same "eq"/"ne"/... values).  Re-exported above so
# existing ``from d810.ir.flowgraph import PredicateKind`` imports resolve.


# Retired name: the coarse metadata vocabulary is now ``SnapshotForm``.
# Keep this import alias narrow so older imports resolve while new code stops
# teaching "stage" as the pass-gating concept.
SnapshotStage = SnapshotForm


class OperandKind(Enum):
    """Backend-neutral operand semantics used by CFG planning."""

    UNKNOWN = "unknown"
    EMPTY = "empty"
    REGISTER = "register"
    NUMBER = "number"
    STRING = "string"
    SUBINSN = "subinsn"
    STACK = "stack"
    GLOBAL = "global"
    BLOCK = "block"
    ARG_LIST = "arg_list"
    LVAR = "lvar"
    ADDRESS = "address"
    HELPER = "helper"
    CASE_LIST = "case_list"
    FP_CONST = "fp_const"
    PAIR = "pair"
    SCATTERED = "scattered"


@dataclass(frozen=True, slots=True)
class MopSnapshot:
    """Frozen, backend-agnostic snapshot of an operand (pure model layer).

    This is a lightweight value type that lives in ``d810.ir`` and carries
    no IDA imports.  Rich Hex-Rays ``MopSnapshot`` records may still appear in
    provenance-only fields such as ``InsnSnapshot.operand_slots`` during the
    migration, but portable analyses should consume this model object from
    ``InsnSnapshot.l/r/d`` or canonical instructions.

    Capture helpers that bridge live IDA objects to this type live in
    ``d810.hexrays.mutation.ir_translator``.
    """

    t: int = -1  # raw backend operand type; diagnostic only
    size: int = 0
    value: int | None = None  # mop_n: nnn.value
    stkoff: int | None = None  # mop_S/mop_str: s.off
    reg: int | None = None  # mop_r: r
    block_ref: int | None = None  # mop_b: b (rich variant calls this ``block_num``)
    # E2a portable identity for dispatcher state-variable analysis.
    # Field names mostly match the rich
    # ``d810.hexrays.ir.mop_snapshot.MopSnapshot`` variant so the
    # structural-superset claim in the docstring above stays true. The one
    # deliberate exception is the mop_b reference: ``block_ref`` here vs
    # ``block_num`` there. The bridge (``hexrays.mutation.ir_translator``)
    # builds this type straight from the live ``mop.b``, so it never relies on
    # name parity for this field -- do NOT add a generic field-by-field copy
    # between the two variants without remapping ``block_ref`` <-> ``block_num``.
    gaddr: int | None = None  # mop_v: g (global address)
    lvar_off: int | None = None  # mop_l: l.off (offset *into* the lvar; usually 0)
    # mop_l: the lvar's FRAME stack offset (``mba.vars[idx].location.stkoff()``),
    # captured once per function at lift (ticket llr-lxas S1).  This is the real
    # state-variable identity; ``lvar_off`` is the offset *within* the lvar and
    # does not match a frame ``state_var_stkoff``.  ``None`` when the lift-time
    # ``lvar_idx -> stkoff`` map was unavailable (register-located lvars, or
    # snapshots built without threading the map) -- in that case identity falls
    # back to ``lvar_off`` and behavior is unchanged from before this slice.
    lvar_stkoff: int | None = None
    # Switch-table case rows. Each row is ``(case_values, target_block)``;
    # an empty ``case_values`` tuple represents the default target.
    switch_cases: tuple[tuple[tuple[int, ...], int], ...] = ()
    # Stack offsets referenced by this operand, including nested expression
    # operands. This lets portable analyses find state variables inside
    # expression trees without retaining backend-owned sub-instructions.
    stack_refs: tuple[int, ...] = ()
    kind: OperandKind = OperandKind.UNKNOWN
    raw_operand_type: int | None = None
    # Nested sub-operation for a mop_d (SUBINSN) operand: the portable shape of
    # the sub-instruction's operation + operands, so analyses can read the
    # compared/computed expression *structure* (e.g. ``(var & mask)``) instead
    # of the flattened ``stack_refs`` (ticket llr-lxas).  None for non-nested
    # operands; ``sub_l`` / ``sub_r`` recurse for deeper nesting.
    sub_kind: "InsnKind | None" = None
    sub_value_op_kind: "ValueOpKind | None" = None
    sub_raw_opcode: int | None = None
    sub_predicate_kind: "PredicateKind | None" = None
    sub_l: "MopSnapshot | None" = None
    sub_r: "MopSnapshot | None" = None
    # A PAIR operand keeps its low half in ``sub_l`` and its high half in ``sub_r``.
    # Function call argument lists (Hex-Rays mop_f) projected as nested
    # portable operands. The ARG_LIST operand itself remains provenance; these
    # children are the analysis surface. A SUBINSN whose ``sub_kind`` is CALL
    # carries its arguments here too; they are not repeated in ``stack_refs``.
    # A single UNKNOWN child means the arguments could not be obtained.
    args: tuple["MopSnapshot", ...] = ()
    # True for a nested call that the backend knows to write neither memory nor
    # any register except its result. Its arguments can still have effects.
    sub_call_is_pure: bool = False

    def __post_init__(self) -> None:
        if self.raw_operand_type is None and self.t >= 0:
            object.__setattr__(self, "raw_operand_type", int(self.t))
        object.__setattr__(self, "args", tuple(self.args))


@dataclass(frozen=True, slots=True)
class InsnSnapshot:
    """Snapshot of a single microcode instruction."""

    opcode: int
    ea: int
    operands: tuple[object, ...]
    operand_slots: tuple[tuple[str, object], ...] = ()
    # Human-readable backend rendering captured at lift time.  This is
    # transitional evidence for fact collectors that still parse rendered
    # microcode text while their structural operands are being ported.
    display_text: str = ""
    # Rich typed operand fields (populated by capture_insn_snapshot).
    l: MopSnapshot | None = None  # left operand
    r: MopSnapshot | None = None  # right operand
    d: MopSnapshot | None = None  # dest operand
    kind: InsnKind = InsnKind.UNKNOWN
    raw_opcode: int | None = None
    value_op_kind: ValueOpKind | None = None
    control_transfer_kind: ControlTransferKind | None = None
    call_kind: CallKind | None = None
    predicate_kind: PredicateKind | None = None
    opcode_attrs: Mapping[str, object] = field(default_factory=dict, hash=False)
    branch_predicate: PredicateKind | None = None
    compare_width: int | None = None
    is_conditional_jump: bool = False
    is_unconditional_jump: bool = False
    is_call: bool = False
    # Portable native origin for a live instruction EA. Hex-Rays may assign a
    # fictitious ``ea`` to generated microcode; adapters populate this field
    # from ``mba_t::map_fict_ea`` without replacing the live lookup coordinate.
    native_ea: int | None = None
    # Hex-Rays IPROP_ASSERT instructions state an optimizer fact; they are not
    # executable assignments and must never become transition evidence.
    is_assert: bool = False

    def __post_init__(self) -> None:
        if self.native_ea is not None:
            native_ea = int(self.native_ea)
            if not 0 <= native_ea < 0xFFFFFFFFFFFFFFFF:
                raise ValueError(
                    "InsnSnapshot: native_ea must be a valid native address"
                )
            object.__setattr__(self, "native_ea", native_ea)
        if self.opcode < 0 and self.raw_opcode is not None:
            raise ValueError(
                "InsnSnapshot: synthetic negative opcode cannot carry raw provenance"
            )
        opcode_attrs = dict(self.opcode_attrs)
        if self.is_assert:
            opcode_attrs["is_assert"] = True
        object.__setattr__(self, "opcode_attrs", MappingProxyType(opcode_attrs))
        if self.value_op_kind is None:
            kind_to_value = {
                InsnKind.MOV: ValueOpKind.MOVE,
                InsnKind.LOAD: ValueOpKind.LOAD,
                InsnKind.XDU: ValueOpKind.ZEXT,
                InsnKind.XDS: ValueOpKind.SEXT,
                InsnKind.ADD: ValueOpKind.ADD,
                InsnKind.SUB: ValueOpKind.SUB,
                InsnKind.AND: ValueOpKind.AND,
                InsnKind.STORE: ValueOpKind.STORE,
            }
            inferred = kind_to_value.get(self.kind)
            if inferred is not None:
                object.__setattr__(self, "value_op_kind", inferred)
        if self.control_transfer_kind is None:
            kind_to_transfer = {
                InsnKind.GOTO: ControlTransferKind.GOTO,
                InsnKind.COND_JUMP: ControlTransferKind.CONDITIONAL_BRANCH,
                InsnKind.EQUALITY_JUMP: ControlTransferKind.CONDITIONAL_BRANCH,
                InsnKind.TABLE_JUMP: ControlTransferKind.TABLE_BRANCH,
                InsnKind.INDIRECT_JUMP: ControlTransferKind.INDIRECT_BRANCH,
                InsnKind.RET: ControlTransferKind.RETURN,
            }
            inferred_transfer = kind_to_transfer.get(self.kind)
            if inferred_transfer is not None:
                object.__setattr__(self, "control_transfer_kind", inferred_transfer)
        if self.predicate_kind is None and self.branch_predicate is not None:
            object.__setattr__(self, "predicate_kind", self.branch_predicate)
        if (
            self.branch_predicate is not None
            or self.kind in {InsnKind.COND_JUMP, InsnKind.EQUALITY_JUMP}
        ) and not self.is_conditional_jump:
            object.__setattr__(self, "is_conditional_jump", True)
        # A predicate-identified conditional jump whose ``kind`` did not supply a
        # transfer (e.g. a semantically-recovered branch lifted with
        # ``kind=UNKNOWN`` but a known ``branch_predicate``) is still a
        # conditional branch.  Keep ``control_transfer_kind`` consistent with
        # ``is_conditional_jump`` so the canonical instruction projection
        # populates ``Instruction.control`` (and its block ``target``) for it,
        # matching the legacy ``insn.d.block_ref`` jump-target read.
        if self.control_transfer_kind is None and self.is_conditional_jump:
            object.__setattr__(
                self,
                "control_transfer_kind",
                ControlTransferKind.CONDITIONAL_BRANCH,
            )
        if self.kind is InsnKind.GOTO and not self.is_unconditional_jump:
            object.__setattr__(self, "is_unconditional_jump", True)
        if self.kind is InsnKind.CALL and not self.is_call:
            object.__setattr__(self, "is_call", True)
        if self.compare_width is None:
            operand_sizes: list[int] = []
            for operand in (self.l, self.r):
                try:
                    size = int(getattr(operand, "size", 0) or 0)
                except (TypeError, ValueError):
                    size = 0
                if size > 0:
                    operand_sizes.append(size)
            if operand_sizes:
                object.__setattr__(self, "compare_width", max(operand_sizes))
        if self.opcode < 0 and self.kind is InsnKind.UNKNOWN:
            raise ValueError(
                f"InsnSnapshot: opcode must be non-negative, got {self.opcode}"
            )
        if self.ea < 0:
            raise ValueError(f"InsnSnapshot: ea must be non-negative, got {self.ea}")
        if not isinstance(self.operands, tuple):
            raise TypeError(
                f"InsnSnapshot: operands must be tuple, got {type(self.operands)}"
            )
        if not isinstance(self.operand_slots, tuple):
            raise TypeError(
                f"InsnSnapshot: operand_slots must be tuple, got {type(self.operand_slots)}"
            )
        for slot_name, _operand in self.operand_slots:
            if slot_name not in ("l", "r", "d"):
                raise ValueError(
                    f"InsnSnapshot: operand_slots contains invalid slot {slot_name!r}"
                )

    def __repr__(self) -> str:
        op = self.raw_opcode if self.raw_opcode is not None else self.opcode
        return f"InsnSnapshot(kind={self.kind.value}, op=0x{op:x}, ea=0x{self.ea:x}, nops={len(self.operands)})"


@dataclass(frozen=True, slots=True)
class BlockSnapshot:
    """Snapshot of a single basic block topology and instructions."""

    serial: int
    block_type: int
    succs: tuple[int, ...]
    preds: tuple[int, ...]
    flags: int
    start_ea: int
    insn_snapshots: tuple[InsnSnapshot, ...]
    tail_opcode: int | None = None
    kind: BlockKind = BlockKind.UNKNOWN
    tail_kind: InsnKind | None = None
    raw_block_type: int | None = None
    raw_tail_opcode: int | None = None
    # Portable origin for ``start_ea`` when the live block coordinate is
    # fictitious. The live coordinate remains available for callback-local
    # reads while stable identity uses this native authority.
    native_start_ea: int | None = None

    def __post_init__(self) -> None:
        if self.serial < 0:
            raise ValueError(
                f"BlockSnapshot: serial must be non-negative, got {self.serial}"
            )
        if self.raw_block_type is None and self.block_type >= 0:
            object.__setattr__(self, "raw_block_type", int(self.block_type))
        if self.block_type < 0 and self.raw_block_type is not None:
            object.__setattr__(self, "block_type", int(self.raw_block_type))
        if self.block_type < 0 and self.kind is BlockKind.UNKNOWN:
            raise ValueError(
                f"BlockSnapshot: block_type must be non-negative, got {self.block_type}"
            )
        if self.start_ea < 0:
            raise ValueError(
                f"BlockSnapshot: start_ea must be non-negative, got {self.start_ea}"
            )
        if self.native_start_ea is not None:
            native_start_ea = int(self.native_start_ea)
            if not 0 <= native_start_ea < 0xFFFFFFFFFFFFFFFF:
                raise ValueError(
                    "BlockSnapshot: native_start_ea must be a valid native address"
                )
            object.__setattr__(self, "native_start_ea", native_start_ea)
        if not isinstance(self.succs, tuple):
            raise TypeError(
                f"BlockSnapshot: succs must be tuple, got {type(self.succs)}"
            )
        if not isinstance(self.preds, tuple):
            raise TypeError(
                f"BlockSnapshot: preds must be tuple, got {type(self.preds)}"
            )
        if not isinstance(self.insn_snapshots, tuple):
            raise TypeError(
                f"BlockSnapshot: insn_snapshots must be tuple, got {type(self.insn_snapshots)}"
            )
        if self.kind is BlockKind.UNKNOWN:
            if len(self.succs) == 2:
                object.__setattr__(self, "kind", BlockKind.TWO_WAY)
            elif len(self.succs) == 1:
                object.__setattr__(self, "kind", BlockKind.ONE_WAY)
            elif len(self.succs) == 0:
                object.__setattr__(self, "kind", BlockKind.ZERO_WAY)
        if (
            self.tail_kind is None
            and self.insn_snapshots
            and self.insn_snapshots[-1].kind is not InsnKind.UNKNOWN
        ):
            object.__setattr__(self, "tail_kind", self.insn_snapshots[-1].kind)

    @property
    def nsucc(self) -> int:
        return len(self.succs)

    @property
    def npred(self) -> int:
        return len(self.preds)

    def iter_insns(self) -> Iterator[InsnSnapshot]:
        """Iterate over instruction snapshots in this block."""
        return iter(self.insn_snapshots)

    @property
    def head(self) -> InsnSnapshot | None:
        """First instruction snapshot, or ``None`` if the block is empty."""
        return self.insn_snapshots[0] if self.insn_snapshots else None

    @property
    def tail(self) -> InsnSnapshot | None:
        """Last instruction snapshot, or ``None`` if the block is empty."""
        return self.insn_snapshots[-1] if self.insn_snapshots else None

    def __repr__(self) -> str:
        return (
            f"BlockSnapshot(serial={self.serial}, kind={self.kind.value}, type={self.block_type}, "
            f"succs={self.succs}, preds={self.preds}, "
            f"ninsns={len(self.insn_snapshots)})"
        )


@dataclass(frozen=True, slots=True)
class FlowGraph:
    """Complete snapshot of a control flow graph."""

    blocks: Mapping[int, BlockSnapshot]
    entry_serial: int
    func_ea: int
    metadata: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.func_ea < 0:
            raise ValueError(
                f"PortableCFG: func_ea must be non-negative, got {self.func_ea}"
            )

        object.__setattr__(self, "blocks", MappingProxyType(dict(self.blocks)))
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))

        if self.blocks and self.entry_serial not in self.blocks:
            raise ValueError(
                f"PortableCFG: entry_serial {self.entry_serial} not in blocks {list(self.blocks.keys())}"
            )

        for serial, blk in self.blocks.items():
            for succ in blk.succs:
                if succ not in self.blocks:
                    logger.warning(
                        "PortableCFG: block %s references non-existent successor %s",
                        serial,
                        succ,
                    )
            for pred in blk.preds:
                if pred not in self.blocks:
                    logger.warning(
                        "PortableCFG: block %s references non-existent predecessor %s",
                        serial,
                        pred,
                    )

    @property
    def num_blocks(self) -> int:
        return len(self.blocks)

    @property
    def block_count(self) -> int:
        """Alias for :attr:`num_blocks` (K3 compatibility with mba.qty)."""
        return len(self.blocks)

    def get_block(self, serial: int) -> BlockSnapshot | None:
        return self.blocks.get(serial)

    # -- DirectedGraph protocol (d810.ir.directed_graph) -------------------
    # FlowGraph *is* a heterogeneous directed cyclic graph: nodes are block
    # serials, edges are control-flow successors (loops preserved as real
    # back-edges).  These thin methods satisfy the structural ``DirectedGraph``
    # protocol and expose the cycle/acyclic-view ops by delegating to the
    # free functions -- composition, not inheritance.
    def node_ids(self) -> tuple[int, ...]:
        return tuple(self.blocks.keys())

    def successors(self, serial: int) -> tuple[int, ...]:
        blk = self.blocks.get(serial)
        return blk.succs if blk else ()

    def has_cycles(self) -> bool:
        """``True`` iff the CFG has back-edges (loops); see directed_graph."""
        return _has_cycles(self)

    def back_edges(self) -> frozenset[tuple[int, int]]:
        """Loop back-edges (latch -> header, self-loops)."""
        return _back_edges(self)

    def sccs(self) -> tuple[frozenset[int], ...]:
        """Strongly-connected components (reverse-topological order)."""
        return _sccs(self)

    def acyclic_view(self) -> AcyclicView | None:
        """Topo-orderable view, or ``None`` when the CFG contains loops.

        A "DAG"/topological order of this graph exists *only* when it is
        acyclic; this returns ``None`` otherwise rather than fabricating one.
        """
        return _acyclic_view(self)

    def predecessors(self, serial: int) -> tuple[int, ...]:
        blk = self.blocks.get(serial)
        return blk.preds if blk else ()

    def as_adjacency_dict(self) -> dict[int, list[int]]:
        return {s: list(b.succs) for s, b in self.blocks.items()}

    def __repr__(self) -> str:
        return (
            f"PortableCFG(nblocks={self.num_blocks}, "
            f"entry={self.entry_serial}, func_ea=0x{self.func_ea:x})"
        )


__all__ = [
    "PredicateKind",
    "BlockKind",
    "InsnKind",
    "OperandKind",
    "MopSnapshot",
    "InsnSnapshot",
    "BlockSnapshot",
    "FlowGraph",
    "AcyclicView",
]
