"""Assessment plan: phases by depth and their M1 availability (assessment-lifecycle §3).

Availability in M1 is explicit and honest:

* ``implemented``    — real engine behaviour (preflight; snapshot & inventory);
* ``simulated``      — deterministic synthetic work units for engine validation; **no security
                       analysis**; results are labelled simulated everywhere;
* ``not_authorized`` / ``not_available`` — the phase is SKIPPED and reported as NOT TESTED.
"""

from __future__ import annotations

from dataclasses import dataclass

from safe_framework.config import SimulationConfig
from safe_framework.engine.states import Depth


@dataclass(frozen=True)
class PhaseSpec:
    key: str
    title: str
    ordinal: int
    depths: frozenset[Depth]
    required: bool
    kind: str  # "builtin" | "scanner" | "model" | "dynamic" | "report"
    planned_milestone: str


Q, S, D = Depth.QUICK, Depth.STANDARD, Depth.DEEP
ALL = frozenset({Q, S, D})
SD = frozenset({S, D})

PHASES: tuple[PhaseSpec, ...] = (
    PhaseSpec("preflight", "Preflight (disk, authorization, configuration)", 1, ALL, True, "builtin", "M1"),
    PhaseSpec("snapshot", "Snapshot & inventory", 2, ALL, True, "builtin", "M1"),
    PhaseSpec("architecture", "Architecture discovery", 3, SD, True, "model", "M4"),
    PhaseSpec("secrets", "Secrets", 4, ALL, True, "scanner", "M3"),
    PhaseSpec("dependencies", "Dependencies (SCA) + SBOM", 5, ALL, True, "scanner", "M3"),
    PhaseSpec("sast", "SAST", 6, ALL, True, "scanner", "M3"),
    PhaseSpec("configuration", "Configuration review", 7, ALL, True, "scanner", "M3"),
    PhaseSpec("threat_model", "Threat modeling (AI)", 8, SD, True, "model", "M4"),
    PhaseSpec("ai_review", "AI white-box review", 9, SD, True, "model", "M4"),
    PhaseSpec("requirements", "Requirement-level verification", 10, frozenset({D}), True, "model", "M2/M4"),
    PhaseSpec("dynamic", "Dynamic testing (authorized only)", 11, SD, False, "dynamic", "M5"),
    PhaseSpec("attack_chains", "Attack-chain analysis", 12, frozenset({D}), True, "model", "M4"),
    PhaseSpec("challenge", "Independent challenge pass", 13, frozenset({D}), True, "model", "M4"),
    PhaseSpec("evidence", "Evidence validation & dedupe", 14, ALL, True, "scanner", "M7"),
    PhaseSpec("gate_report", "Gate evaluation & reporting", 15, ALL, True, "report", "M7"),
)
PHASE_BY_KEY = {p.key: p for p in PHASES}


@dataclass(frozen=True)
class PlannedUnit:
    unit_key: str
    ordinal: int
    adapter: str
    simulated: bool


@dataclass(frozen=True)
class PlannedPhase:
    spec: PhaseSpec
    availability: str
    reason: str
    units: tuple[PlannedUnit, ...]


def build_plan(depth: Depth, simulation: SimulationConfig) -> list[PlannedPhase]:
    plan: list[PlannedPhase] = []
    for spec in PHASES:
        if depth not in spec.depths:
            continue
        if spec.kind == "builtin":
            plan.append(
                PlannedPhase(
                    spec, "implemented", "implemented in M1", (PlannedUnit("main", 0, f"builtin-{spec.key}", False),)
                )
            )
        elif spec.kind == "dynamic":
            plan.append(
                PlannedPhase(
                    spec, "not_available", "dynamic testing is not available until M5; reported as NOT TESTED", ()
                )
            )
        else:
            adapter = "simulated-model-phase" if spec.kind == "model" else "simulated-scanner"
            n = 1 if spec.kind == "report" else simulation.work_units_per_phase
            units = tuple(PlannedUnit(f"u{i + 1:02d}", i, adapter, True) for i in range(n))
            plan.append(
                PlannedPhase(
                    spec,
                    "simulated",
                    f"simulated in M1 (real implementation planned for {spec.planned_milestone}); no security analysis",
                    units,
                )
            )
    return plan


# ------------------------------------------------------------------------------ static (M3)

#: Scanner adapters per phase and the depths that run them (scanner-strategy §5).
STATIC_UNITS: dict[str, tuple[tuple[str, frozenset[Depth]], ...]] = {
    "secrets": (("gitleaks", ALL), ("gitleaks-history", ALL)),
    "dependencies": (("osv-scanner", ALL), ("osv-os", ALL), ("syft", SD)),
    "sast": (("semgrep", ALL), ("shellcheck", ALL), ("bandit", SD)),
    "configuration": (("safe-native", ALL), ("semgrep-iac", ALL)),
}


#: Static phase → the capability (testing discipline) it delivers (M7 per-discipline selection, UI-13).
PHASE_CAPABILITY: dict[str, str] = {
    "secrets": "secrets",
    "dependencies": "sca",
    "sast": "sast",
    "configuration": "iac_config",
}


def build_static_plan(depth: Depth, capabilities: frozenset[str] | None = None) -> list[PlannedPhase]:
    """Real deterministic scanning (M3). Depth changes only which scanners run (AC-M3-09).

    ``capabilities`` (M7): the owner's discipline selection; ``None`` selects every applicable discipline. A
    deselected scanner phase is planned without units and reported NOT TESTED (excluded by the owner)."""
    plan: list[PlannedPhase] = []
    for spec in PHASES:
        if depth not in spec.depths:
            continue
        cap = PHASE_CAPABILITY.get(spec.key)
        if capabilities is not None and cap is not None and cap not in capabilities:
            plan.append(
                PlannedPhase(
                    spec,
                    "not_authorized",
                    f"discipline {cap} excluded by the owner's selection for this assessment; NOT TESTED",
                    (),
                )
            )
            continue
        if spec.kind == "builtin":
            plan.append(
                PlannedPhase(
                    spec, "implemented", "implemented", (PlannedUnit("main", 0, f"builtin-{spec.key}", False),)
                )
            )
        elif spec.key in STATIC_UNITS:
            units = tuple(
                PlannedUnit(adapter, i, f"scan:{adapter}", False)
                for i, (adapter, depths) in enumerate(STATIC_UNITS[spec.key])
                if depth in depths
            )
            plan.append(PlannedPhase(spec, "implemented", "deterministic scanners (sandboxed)", units))
        elif spec.kind == "model":
            plan.append(
                PlannedPhase(
                    spec,
                    "not_available",
                    "AI phases are not part of the static assessment; they run afterwards in a separate AI "
                    "session (`safe ai start`, M4) whose results are recorded separately; NOT TESTED here",
                    (),
                )
            )
        elif spec.kind == "dynamic":
            plan.append(
                PlannedPhase(spec, "not_available", "dynamic testing is not available until M5; NOT TESTED", ())
            )
        else:
            plan.append(
                PlannedPhase(
                    spec,
                    "not_available",
                    (
                        "findings are deduplicated when scan results are recorded; evidence classes, the release "
                        "gate and reports are produced on demand after completion (`safe report`, `safe gate`, "
                        "console Reports page; M7), not as a phase of this run"
                    )
                    if spec.key in ("evidence", "gate_report")
                    else f"{spec.title} is not available until {spec.planned_milestone}; NOT TESTED",
                    (),
                )
            )
    return plan
