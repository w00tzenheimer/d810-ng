"""Typed public transform selection for the ``mba-simplify`` pass."""

from __future__ import annotations

from collections.abc import Mapping as ABCMapping
from dataclasses import dataclass
from types import MappingProxyType

from d810.core.pass_ids import PassId
from d810.core.pass_editor_spec import FieldControlKind, FieldEditorSpec
from d810.core.typing import Mapping
from d810.core.z3_proof import get_z3_proof_policy_authority
from d810.mba.rules import VerifiableRule
from d810.passes.execution_stages import (
    ExecutionPipeline,
    ExecutionStageDescriptor,
    canonical_transform_id,
)
from d810.passes.pass_pipeline import PipelineConfig, PipelineConfigError
from d810.passes.registry import PassRegistry

#: Back-reference to the shared vocabulary; see :mod:`d810.core.pass_ids`.
#: This module and ``mba_simplify`` each spelled the literal out independently,
#: which is two sources of truth for one identity.
MBA_SIMPLIFY_PASS_ID = PassId.MBA_SIMPLIFY

# These implementations still live in the Hex-Rays instruction backend and
# therefore cannot be imported into the portable pass layer. Their bindings
# are explicit strings; the public registry exposes only the derived IDs.
_LIVE_IMPLEMENTATION_NAMES = (
    "AndChain",
    "ArithmeticChain",
    "ConstantCallResultFoldRule",
    "ExampleGuessingRule",
    "OrChain",
    "PackedQwordScalarProjectionRule",
    "PackedStorePackuswbRule",
    "ReplaceMovHighContext",
    "ReplaceReadonlyAddressOfWithImmediate",
    "RotateHelperInlineRule",
    "SetGlobalVariablesToZeroIfDetectedReadOnly",
    "XorChain",
    "Z3ConstantOptimization",
    "Z3SmodRuleGeneric",
    "Z3lnotRuleGeneric",
    "Z3setnzRuleGeneric",
    "Z3setzRuleGeneric",
)

# These semantic lifts need native microcode block construction, but they are
# still selectable MBA simplification transforms.  Keep their private binding
# here as strings so the portable pass layer does not import Hex-Rays code.
_LIVE_FLOW_IMPLEMENTATION_NAMES = frozenset(
    {
        "FiniteZeroSetPredicateBlockRule",
        "ModularProductNonzeroBlockRule",
        "PairedReturnCallSiteBlockRule",
        "TwoBlockSignImplicationRule",
    }
)

# Two historically distinct XNOR rewrites normalize to the same mechanical
# spelling. Stable semantic IDs make the distinction explicit.
_TRANSFORM_ID_OVERRIDES = {
    "BnotXor_Rule_1": "bnot-xor-paired-not-1",
    "Bnot_XorRule_1": "bnot-xor-demorgan-1",
    "FiniteZeroSetPredicateBlockRule": "finite-zero-set-predicate",
    "ModularProductNonzeroBlockRule": "modular-product-nonzero",
    "PackedQwordScalarProjectionRule": "packed-qword-scalar-projection",
    "PackedStorePackuswbRule": "packed-store-packuswb",
    "PairedReturnCallSiteBlockRule": "paired-return-callsite",
    "TwoBlockSignImplicationRule": "two-block-sign-implication",
}

# The hook schedule must carry the concrete runtime class identities.  The
# previous ``Mul_MbaRule_*`` spellings were legacy config names; the migrated
# VerifiableRule catalogue registers ``Mul_MBA_*`` and activation now fails
# closed when a schedule names anything else.
_PRIVATE_BINDING_OVERRIDES = {
    "Mul_MBA_1": "Mul_MBA_1",
    "Mul_MBA_2": "Mul_MBA_2",
    "Mul_MBA_3": "Mul_MBA_3",
    "Mul_MBA_4": "Mul_MBA_4",
}


# Runtime-owned schema for the small number of MBA transforms that accept
# parameters. The pass catalog renders these fixed controls; raw JSON cannot
# introduce another transform option.
_Z3_GENERIC_TRANSFORM_IDS_ORDERED = (
    "z-3-setz-generic",
    "z-3-setnz-generic",
    "z-3-lnot-generic",
)
_Z3_GENERIC_TRANSFORM_IDS = frozenset(_Z3_GENERIC_TRANSFORM_IDS_ORDERED)


def _z3_generic_option_fields() -> tuple[FieldEditorSpec, ...]:
    authority = get_z3_proof_policy_authority()
    node_bounds = authority.max_expression_nodes
    timeout_bounds = authority.proof_timeout_ms
    return (
        FieldEditorSpec(
            field_id="max_expression_nodes",
            label="Maximum expression nodes",
            path=("max_expression_nodes",),
            control=FieldControlKind.INTEGER,
            description="Maximum expanded AST node occurrences for one proof.",
            minimum=node_bounds.minimum,
            maximum=node_bounds.maximum,
            default=node_bounds.default,
        ),
        FieldEditorSpec(
            field_id="proof_timeout_ms",
            label="Proof timeout (ms)",
            path=("proof_timeout_ms",),
            control=FieldControlKind.INTEGER,
            description="Maximum solver time for one proof in milliseconds.",
            minimum=timeout_bounds.minimum,
            maximum=timeout_bounds.maximum,
            default=timeout_bounds.default,
        ),
    )


_STATIC_MBA_TRANSFORM_OPTION_FIELDS: Mapping[
    str, tuple[FieldEditorSpec, ...]
] = {
    "z-3-constant-optimization": (
        FieldEditorSpec(
            field_id="min_nb_opcode",
            label="Minimum distinct opcodes",
            path=("min_nb_opcode",),
            control=FieldControlKind.INTEGER,
            description="Require this many distinct opcodes before invoking Z3.",
            minimum=1,
            maximum=64,
            default=4,
        ),
        FieldEditorSpec(
            field_id="min_nb_constant",
            label="Minimum constants",
            path=("min_nb_constant",),
            control=FieldControlKind.INTEGER,
            description="Require this many constants before invoking Z3.",
            minimum=1,
            maximum=64,
            default=3,
        ),
    ),
    "example-guessing": (
        FieldEditorSpec(
            field_id="write_pattern_log",
            label="Write pattern log",
            path=("write_pattern_log",),
            control=FieldControlKind.BOOLEAN,
            description=(
                "Write possible new patterns to pattern_guess.log. This is slow "
                "and does not change the decompiled output."
            ),
            default=False,
        ),
        FieldEditorSpec(
            field_id="min_nb_var",
            label="Minimum variables",
            path=("min_nb_var",),
            control=FieldControlKind.INTEGER,
            description="Minimum symbolic variables in a guessed pattern.",
            minimum=1,
            maximum=255,
            default=1,
        ),
        FieldEditorSpec(
            field_id="max_nb_var",
            label="Maximum variables",
            path=("max_nb_var",),
            control=FieldControlKind.INTEGER,
            description="Maximum symbolic variables in a guessed pattern.",
            minimum=-1,
            maximum=255,
            default=3,
        ),
        FieldEditorSpec(
            field_id="min_nb_diff_opcodes",
            label="Minimum distinct opcodes",
            path=("min_nb_diff_opcodes",),
            control=FieldControlKind.INTEGER,
            description="Minimum operation diversity required for pattern guessing.",
            minimum=1,
            maximum=255,
            default=3,
        ),
        FieldEditorSpec(
            field_id="max_nb_diff_opcodes",
            label="Maximum distinct opcodes",
            path=("max_nb_diff_opcodes",),
            control=FieldControlKind.INTEGER,
            description="Maximum operation diversity considered by pattern guessing.",
            minimum=-1,
            maximum=255,
            default=6,
        ),
    ),
}


class _MbaTransformOptionFields(ABCMapping[str, tuple[FieldEditorSpec, ...]]):
    """Resolve generic Z3 fields from the portable authority on each lookup."""

    def __getitem__(self, transform_id: str) -> tuple[FieldEditorSpec, ...]:
        if transform_id in _Z3_GENERIC_TRANSFORM_IDS:
            return _z3_generic_option_fields()
        return _STATIC_MBA_TRANSFORM_OPTION_FIELDS[transform_id]

    def __iter__(self):
        yield from _Z3_GENERIC_TRANSFORM_IDS_ORDERED
        yield from _STATIC_MBA_TRANSFORM_OPTION_FIELDS

    def __len__(self) -> int:
        return len(_Z3_GENERIC_TRANSFORM_IDS) + len(_STATIC_MBA_TRANSFORM_OPTION_FIELDS)


MBA_TRANSFORM_OPTION_FIELDS: Mapping[str, tuple[FieldEditorSpec, ...]] = (
    _MbaTransformOptionFields()
)


@dataclass(frozen=True, slots=True)
class MbaSimplifyOptions:
    transform_ids: tuple[str, ...]
    transform_options: Mapping[str, Mapping[str, object]]
    generate_commutative_permutations: bool = True

    def __post_init__(self) -> None:
        copied = {
            transform_id: MappingProxyType(dict(options))
            for transform_id, options in self.transform_options.items()
        }
        object.__setattr__(self, "transform_options", MappingProxyType(copied))


def mba_transform_id(implementation_name: str) -> str:
    """Return the stable public transform ID for a private implementation."""

    return _TRANSFORM_ID_OVERRIDES.get(
        implementation_name,
        canonical_transform_id(implementation_name),
    )


def mba_transform_stages() -> tuple[ExecutionStageDescriptor, ...]:
    """Return deterministic registered bindings without importing live IDA code."""

    portable_names = {
        _PRIVATE_BINDING_OVERRIDES.get(rule_type.__name__, rule_type.__name__)
        for rule_type in VerifiableRule.registry.values()
        if rule_type.__module__.startswith("d810.mba.rules.")
    }
    implementation_names = tuple(
        sorted(
            portable_names
            | set(_LIVE_IMPLEMENTATION_NAMES)
            | _LIVE_FLOW_IMPLEMENTATION_NAMES
        )
    )
    return tuple(
        ExecutionStageDescriptor(
            pass_id=MBA_SIMPLIFY_PASS_ID,
            stage_id=mba_transform_id(implementation_name),
            pipeline=(
                ExecutionPipeline.FLOW
                if implementation_name in _LIVE_FLOW_IMPLEMENTATION_NAMES
                else ExecutionPipeline.INSTRUCTION
            ),
            implementation_name=implementation_name,
        )
        for implementation_name in implementation_names
    )


def parse_mba_simplify_options(
    config: PipelineConfig,
    registry: PassRegistry,
) -> MbaSimplifyOptions:
    """Validate ordered public transform selection against registered bindings."""

    if config.pass_id != MBA_SIMPLIFY_PASS_ID:
        raise PipelineConfigError(
            f"expected {MBA_SIMPLIFY_PASS_ID!r}, got {config.pass_id!r}"
        )
    unknown_option_names = tuple(
        sorted(
            set(config.options)
            - {
                "transforms",
                "transform_options",
                "generate_commutative_permutations",
            }
        )
    )
    if unknown_option_names:
        raise PipelineConfigError(
            f"mba-simplify has unknown options: {list(unknown_option_names)}"
        )
    raw_transform_ids = config.options.get("transforms", [])
    generate_commutative_permutations = config.options.get(
        "generate_commutative_permutations", True
    )
    if type(generate_commutative_permutations) is not bool:
        raise PipelineConfigError(
            "mba-simplify options.generate_commutative_permutations must be boolean"
        )
    if isinstance(raw_transform_ids, str) or not isinstance(
        raw_transform_ids, (list, tuple)
    ):
        raise PipelineConfigError("mba-simplify options.transforms must be a list")
    transform_ids: list[str] = []
    seen: set[str] = set()
    for transform_id in raw_transform_ids:
        if not isinstance(transform_id, str) or not transform_id:
            raise PipelineConfigError(
                "mba-simplify options.transforms must contain non-empty strings"
            )
        if transform_id in seen:
            raise PipelineConfigError(
                f"mba-simplify options.transforms contains duplicate {transform_id!r}"
            )
        seen.add(transform_id)
        transform_ids.append(transform_id)

    known_ids = frozenset(registry.transform_ids_for(MBA_SIMPLIFY_PASS_ID))
    unknown_ids = tuple(
        transform_id for transform_id in transform_ids if transform_id not in known_ids
    )
    if unknown_ids:
        raise PipelineConfigError(
            f"mba-simplify references unknown transform IDs: {list(unknown_ids)}"
        )

    raw_options = config.options.get("transform_options", {})
    if not isinstance(raw_options, ABCMapping):
        raise PipelineConfigError(
            "mba-simplify options.transform_options must be a mapping"
        )
    transform_options: dict[str, Mapping[str, object]] = {}
    for transform_id, options in raw_options.items():
        if not isinstance(transform_id, str) or not transform_id:
            raise PipelineConfigError(
                "mba-simplify options.transform_options keys must be non-empty strings"
            )
        if transform_id not in seen:
            raise PipelineConfigError(
                "mba-simplify options.transform_options targets unselected transform "
                f"{transform_id!r}"
            )
        if not isinstance(options, ABCMapping):
            raise PipelineConfigError(
                f"mba-simplify transform options for {transform_id!r} must be a mapping"
            )
        declared_fields = MBA_TRANSFORM_OPTION_FIELDS.get(transform_id, ())
        fields_by_name = {field.path[0]: field for field in declared_fields}
        unknown_names = tuple(
            sorted(
                (name for name in options if name not in fields_by_name),
                key=str,
            )
        )
        if unknown_names:
            raise PipelineConfigError(
                "mba-simplify transform options for "
                f"{transform_id!r} have option(s) that are not editor-visible: "
                f"{list(unknown_names)}"
            )
        for field_name, value in options.items():
            field = fields_by_name[field_name]
            try:
                field.validate_value(value)
            except ValueError as exc:
                raise PipelineConfigError(
                    "mba-simplify transform options for "
                    f"{transform_id!r} field {field_name!r} is invalid: {exc}"
                ) from exc
        transform_options[transform_id] = dict(options)
    return MbaSimplifyOptions(
        tuple(transform_ids),
        transform_options,
        generate_commutative_permutations=generate_commutative_permutations,
    )


__all__ = [
    "MBA_TRANSFORM_OPTION_FIELDS",
    "MbaSimplifyOptions",
    "mba_transform_id",
    "mba_transform_stages",
    "parse_mba_simplify_options",
]
