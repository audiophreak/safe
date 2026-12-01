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
