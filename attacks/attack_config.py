"""
SAR-Sec FANET - Attack Configuration
====================================

Configuration for four controlled offline attack scenarios:

1. Jamming
2. Spoofing
3. Replay
4. Denial of Service (DoS)

Final experiment:
- 300 simulated seconds
- 5 repetitions
- 10, 20, 30, 40, 50 UAVs
- Attack window: 60-120 simulated seconds

No real network attacks are performed.
"""

from __future__ import annotations

import math

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from attacks.attack_models import (
    AttackConfiguration,
    AttackSeverity,
    AttackType,
)


# ============================================================
# ACTIVE ATTACK TYPES
# ============================================================

ACTIVE_ATTACK_TYPES = frozenset({
    AttackType.JAMMING,
    AttackType.SPOOFING,
    AttackType.REPLAY,
    AttackType.DOS,
})


# ============================================================
# EXCEPTIONS
# ============================================================

class AttackConfigurationError(ValueError):
    """Raised when attack configuration is invalid."""


# ============================================================
# SIMULATION CONFIGURATION
# ============================================================

@dataclass
class AttackSimulationConfig:

    simulation_duration_seconds: int = 300
    warmup_period_seconds: int = 30
    measurement_interval_seconds: int = 1

    random_seed: int = 2000
    repetitions: int = 5

    security_enabled: bool = True
    collect_events: bool = True
    collect_metrics: bool = True

    def __post_init__(self) -> None:

        integer_fields = {
            "simulation_duration_seconds":
                self.simulation_duration_seconds,
            "warmup_period_seconds":
                self.warmup_period_seconds,
            "measurement_interval_seconds":
                self.measurement_interval_seconds,
            "random_seed":
                self.random_seed,
            "repetitions":
                self.repetitions,
        }

        for name, value in integer_fields.items():

            if (
                isinstance(value, bool)
                or not isinstance(value, int)
            ):
                raise AttackConfigurationError(
                    f"{name} must be an integer."
                )

        if self.simulation_duration_seconds <= 0:
            raise AttackConfigurationError(
                "Simulation duration must be positive."
            )

        if not (
            0 <= self.warmup_period_seconds
            < self.simulation_duration_seconds
        ):
            raise AttackConfigurationError(
                "Invalid warmup period."
            )

        if self.measurement_interval_seconds <= 0:
            raise AttackConfigurationError(
                "Measurement interval must be positive."
            )

        if self.repetitions <= 0:
            raise AttackConfigurationError(
                "Repetitions must be positive."
            )

        if self.random_seed < 0:
            raise AttackConfigurationError(
                "Random seed cannot be negative."
            )

        for name in (
            "security_enabled",
            "collect_events",
            "collect_metrics",
        ):
            if not isinstance(getattr(self, name), bool):
                raise AttackConfigurationError(
                    f"{name} must be boolean."
                )


# ============================================================
# UAV POPULATION CONFIGURATION
# ============================================================

@dataclass
class UAVPopulationConfig:

    node_counts: Tuple[int, ...] = (
        10, 20, 30, 40, 50
    )

    min_speed_mps: float = 10.0
    max_speed_mps: float = 40.0

    communication_range_m: float = 200.0

    def __post_init__(self) -> None:

        if not isinstance(self.node_counts, (tuple, list)):
            raise AttackConfigurationError(
                "node_counts must be a tuple or list."
            )

        if not self.node_counts:
            raise AttackConfigurationError(
                "At least one UAV population is required."
            )

        counts = []

        for count in self.node_counts:

            if (
                isinstance(count, bool)
                or not isinstance(count, int)
                or count <= 0
            ):
                raise AttackConfigurationError(
                    "UAV counts must be positive integers."
                )

            counts.append(count)

        if len(counts) != len(set(counts)):
            raise AttackConfigurationError(
                "Duplicate UAV counts are not allowed."
            )

        self.node_counts = tuple(counts)

        for name in (
            "min_speed_mps",
            "max_speed_mps",
            "communication_range_m",
        ):

            value = getattr(self, name)

            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
            ):
                raise AttackConfigurationError(
                    f"{name} must be finite and numeric."
                )

        if self.min_speed_mps < 0:
            raise AttackConfigurationError(
                "Minimum speed cannot be negative."
            )

        if self.max_speed_mps < self.min_speed_mps:
            raise AttackConfigurationError(
                "Maximum speed cannot be below minimum speed."
            )

        if self.communication_range_m <= 0:
            raise AttackConfigurationError(
                "Communication range must be positive."
            )


# ============================================================
# ATTACK SCENARIO CONFIGURATION
# ============================================================

@dataclass
class AttackScenarioConfig:

    scenario_id: str
    attack_type: AttackType

    severity: AttackSeverity = AttackSeverity.MEDIUM

    start_time_seconds: int = 60
    duration_seconds: int = 60

    target_count: int = 1
    enabled: bool = True

    parameters: Dict[str, Any] = field(
        default_factory=dict
    )

    def __post_init__(self) -> None:

        if (
            not isinstance(self.scenario_id, str)
            or not self.scenario_id.strip()
        ):
            raise AttackConfigurationError(
                "scenario_id must be non-empty."
            )

        self.scenario_id = self.scenario_id.strip()

        if self.attack_type not in ACTIVE_ATTACK_TYPES:
            raise AttackConfigurationError(
                "Attack type is outside the experimental scope."
            )

        if not isinstance(self.severity, AttackSeverity):
            raise AttackConfigurationError(
                "severity must be an AttackSeverity."
            )

        integer_fields = {
            "start_time_seconds":
                self.start_time_seconds,
            "duration_seconds":
                self.duration_seconds,
            "target_count":
                self.target_count,
        }

        for name, value in integer_fields.items():

            if (
                isinstance(value, bool)
                or not isinstance(value, int)
            ):
                raise AttackConfigurationError(
                    f"{name} must be an integer."
                )

        if self.start_time_seconds < 0:
            raise AttackConfigurationError(
                "Attack start time cannot be negative."
            )

        if self.duration_seconds <= 0:
            raise AttackConfigurationError(
                "Attack duration must be positive."
            )

        if self.target_count <= 0:
            raise AttackConfigurationError(
                "Target count must be positive."
            )

        if not isinstance(self.enabled, bool):
            raise AttackConfigurationError(
                "enabled must be boolean."
            )

        if not isinstance(self.parameters, dict):
            raise AttackConfigurationError(
                "parameters must be a dictionary."
            )

        self.parameters = dict(self.parameters)

    @property
    def end_time_seconds(self) -> int:

        return (
            self.start_time_seconds
            + self.duration_seconds
        )

    def to_attack_configuration(self) -> AttackConfiguration:

        return AttackConfiguration(
            scenario_id=self.scenario_id,
            attack_type=self.attack_type,
            severity=self.severity,
            duration_seconds=self.duration_seconds,
            target_count=self.target_count,
            enabled=self.enabled,
            parameters=dict(self.parameters),
        )


# ============================================================
# ATTACK SCENARIO REGISTRY
# ============================================================

class AttackScenarioRegistry:

    def __init__(self) -> None:

        self._scenarios: Dict[
            str,
            AttackScenarioConfig,
        ] = {}

    def register(
        self,
        scenario: AttackScenarioConfig,
    ) -> None:

        if not isinstance(
            scenario,
            AttackScenarioConfig,
        ):
            raise AttackConfigurationError(
                "Expected AttackScenarioConfig."
            )

        if scenario.scenario_id in self._scenarios:
            raise AttackConfigurationError(
                f"Duplicate scenario: {scenario.scenario_id}"
            )

        self._scenarios[
            scenario.scenario_id
        ] = scenario

    def get(
        self,
        scenario_id: str,
    ) -> Optional[AttackScenarioConfig]:
        return self._scenarios.get(scenario_id)

    def get_all(self) -> List[AttackScenarioConfig]:
        return list(
            self._scenarios.values()
        )

    def get_enabled(self) -> List[AttackScenarioConfig]:
        return [
            scenario
            for scenario in self._scenarios.values()
            if scenario.enabled
        ]

    def get_by_type(
        self,
        attack_type: AttackType,
    ) -> List[AttackScenarioConfig]:
        return [
            scenario
            for scenario in self._scenarios.values()
            if scenario.attack_type == attack_type
        ]

    def remove(self, scenario_id: str) -> bool:

        return (
            self._scenarios.pop(
                scenario_id,
                None,
            )
            is not None
        )

    def count(self) -> int:

        return len(
            self._scenarios
        )

    def clear(self) -> None:

        self._scenarios.clear()


# ============================================================
# DEFAULT ATTACK SCENARIOS
# ============================================================

def create_default_attack_scenarios() -> AttackScenarioRegistry:

    registry = AttackScenarioRegistry()

    scenarios = [
        AttackScenarioConfig(
            scenario_id="SAR-JAM-001",
            attack_type=AttackType.JAMMING,
            severity=AttackSeverity.HIGH,
            start_time_seconds=60,
            duration_seconds=60,
            parameters={
                "impairment_model":
                    "synthetic_delivery_degradation",
            },
        ),

        AttackScenarioConfig(
            scenario_id="SAR-SPOOF-001",
            attack_type=AttackType.SPOOFING,
            severity=AttackSeverity.HIGH,
            start_time_seconds=60,
            duration_seconds=60,
            parameters={
                "validation_model":
                    "identity_signature_validation",
            },
        ),

        AttackScenarioConfig(
            scenario_id="SAR-REPLAY-001",
            attack_type=AttackType.REPLAY,
            severity=AttackSeverity.HIGH,
            start_time_seconds=60,
            duration_seconds=60,
            parameters={
                "validation_model":
                    "message_freshness_validation",
            },
        ),

        AttackScenarioConfig(
            scenario_id="SAR-DOS-001",
            attack_type=AttackType.DOS,
            severity=AttackSeverity.HIGH,
            start_time_seconds=60,
            duration_seconds=60,
            parameters={
                "load_model":
                    "synthetic_request_load",
            },
        ),
    ]

    for scenario in scenarios:
        registry.register(scenario)

    return registry


# ============================================================
# COMPLETE DEFAULT CONFIGURATION
# ============================================================

def create_default_attack_configuration() -> Dict[str, Any]:

    return {
        "simulation": AttackSimulationConfig(),
        "uav_population": UAVPopulationConfig(),
        "scenarios": create_default_attack_scenarios(),
        "active_attack_types": ACTIVE_ATTACK_TYPES,
    }


# ============================================================
# SELF TEST
# ============================================================

def self_test() -> bool:

    configuration = create_default_attack_configuration()

    simulation = configuration["simulation"]
    registry = configuration["scenarios"]

    assert simulation.simulation_duration_seconds == 300
    assert simulation.repetitions == 5
    assert registry.count() == 4

    for scenario in registry.get_enabled():

        assert scenario.attack_type in ACTIVE_ATTACK_TYPES

        assert (
            scenario.end_time_seconds
            <= simulation.simulation_duration_seconds
        )

        assert scenario.start_time_seconds == 60
        assert scenario.duration_seconds == 60

    return True


if __name__ == "__main__":

    if self_test():
        print(
            "SAR-Sec attack configuration self-test: PASS"
        )