"""
SAR-Sec FANET - Simulation Configuration
=======================================

Central configuration for controlled SAR-Sec FANET experiments.

Final experimental design:
    5 UAV swarm sizes
    5 operating conditions
    5 independent repetitions
    300 simulated seconds per run

Total: 125 simulation runs.

All experiments are offline simulations.
"""

from __future__ import annotations

import math
import random

from dataclasses import dataclass, field
from typing import Tuple


# ============================================================
# SUPPORTED SCENARIOS
# ============================================================

ACTIVE_ATTACK_TYPES = frozenset({
    "JAMMING",
    "SPOOFING",
    "REPLAY",
    "DOS",
})

BASELINE_SCENARIO = "NORMAL"

SUPPORTED_SCENARIOS = (
    "NORMAL",
    "JAMMING",
    "REPLAY",
    "SPOOFING",
    "DOS",
)


# ============================================================
# NETWORK CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class NetworkConfig:
    """Configuration for the simulated FANET network."""

    area_width_m: float = 1500.0
    area_height_m: float = 1500.0
    area_altitude_m: float = 500.0

    minimum_speed_mps: float = 10.0
    maximum_speed_mps: float = 40.0

    communication_range_m: float = 200.0

    packet_size_bytes: int = 512
    packet_interval_seconds: float = 1.0

    propagation_model: str = "LOG_DISTANCE"
    mobility_model: str = "GAUSS_MARKOV"

    def validate(self) -> None:
        """Validate network configuration."""

        positive_fields = {
            "area_width_m": self.area_width_m,
            "area_height_m": self.area_height_m,
            "area_altitude_m": self.area_altitude_m,
            "communication_range_m": self.communication_range_m,
            "packet_interval_seconds": self.packet_interval_seconds,
        }

        for name, value in positive_fields.items():

            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError(
                    f"{name} must be a positive finite number."
                )

        speed_fields = {
            "minimum_speed_mps": self.minimum_speed_mps,
            "maximum_speed_mps": self.maximum_speed_mps,
        }

        for name, value in speed_fields.items():

            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value < 0
            ):
                raise ValueError(
                    f"{name} must be a non-negative finite number."
                )

        if self.minimum_speed_mps > self.maximum_speed_mps:
            raise ValueError(
                "Minimum speed cannot exceed maximum speed."
            )

        if (
            isinstance(self.packet_size_bytes, bool)
            or not isinstance(self.packet_size_bytes, int)
            or self.packet_size_bytes <= 0
        ):
            raise ValueError(
                "packet_size_bytes must be a positive integer."
            )

        if self.propagation_model not in {
            "LOG_DISTANCE",
            "NAKAGAMI",
        }:
            raise ValueError(
                "Unsupported propagation model."
            )

        if self.mobility_model not in {
            "GAUSS_MARKOV",
            "RANDOM_WAYPOINT",
        }:
            raise ValueError(
                "Unsupported mobility model."
            )


# ============================================================
# SIMULATION CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class SimulationConfig:
    """Global configuration for SAR-Sec experiments."""

    simulation_name: str = (
        "SAR-Sec FANET Security Evaluation"
    )

    simulation_duration_seconds: int = 300
    warmup_period_seconds: int = 30
    measurement_interval_seconds: int = 1

    repetitions: int = 5
    random_seed: int = 2000

    uav_node_counts: Tuple[int, ...] = (
        10,
        20,
        30,
        40,
        50,
    )

    active_attack_types: Tuple[str, ...] = (
        "JAMMING",
        "SPOOFING",
        "REPLAY",
        "DOS",
    )

    security_enabled: bool = True
    collect_events: bool = True
    collect_metrics: bool = True

    network: NetworkConfig = field(
        default_factory=NetworkConfig
    )

    # ========================================================
    # VALIDATION
    # ========================================================

    def validate(self) -> None:
        """Validate the complete simulation configuration."""

        if (
            not isinstance(self.simulation_name, str)
            or not self.simulation_name.strip()
        ):
            raise ValueError(
                "simulation_name cannot be empty."
            )

        integer_fields = {
            "simulation_duration_seconds":
                self.simulation_duration_seconds,

            "warmup_period_seconds":
                self.warmup_period_seconds,

            "measurement_interval_seconds":
                self.measurement_interval_seconds,

            "repetitions":
                self.repetitions,

            "random_seed":
                self.random_seed,
        }

        for name, value in integer_fields.items():

            if (
                isinstance(value, bool)
                or not isinstance(value, int)
            ):
                raise ValueError(
                    f"{name} must be an integer."
                )

        if self.simulation_duration_seconds <= 0:
            raise ValueError(
                "Simulation duration must be positive."
            )

        if not (
            0 <= self.warmup_period_seconds
            < self.simulation_duration_seconds
        ):
            raise ValueError(
                "Warmup must be shorter than simulation duration."
            )

        if self.measurement_interval_seconds <= 0:
            raise ValueError(
                "Measurement interval must be positive."
            )

        if self.repetitions <= 0:
            raise ValueError(
                "Repetitions must be positive."
            )

        if self.random_seed < 0:
            raise ValueError(
                "Random seed cannot be negative."
            )

        for name in (
            "security_enabled",
            "collect_events",
            "collect_metrics",
        ):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(
                    f"{name} must be boolean."
                )

        self._validate_node_counts()
        self._validate_attack_types()

        if not isinstance(self.network, NetworkConfig):
            raise ValueError(
                "network must be a NetworkConfig instance."
            )

        self.network.validate()

    # ========================================================
    # NODE COUNTS
    # ========================================================

    def _validate_node_counts(self) -> None:

        if (
            not isinstance(self.uav_node_counts, tuple)
            or not self.uav_node_counts
        ):
            raise ValueError(
                "uav_node_counts must be a non-empty tuple."
            )

        for count in self.uav_node_counts:

            if (
                isinstance(count, bool)
                or not isinstance(count, int)
                or count <= 0
            ):
                raise ValueError(
                    "Every UAV count must be positive."
                )

        if len(set(self.uav_node_counts)) != len(
            self.uav_node_counts
        ):
            raise ValueError(
                "Duplicate UAV counts are not allowed."
            )

        if tuple(sorted(self.uav_node_counts)) != (
            self.uav_node_counts
        ):
            raise ValueError(
                "UAV counts must be in ascending order."
            )

    # ========================================================
    # ATTACK TYPES
    # ========================================================

    def _validate_attack_types(self) -> None:

        if not isinstance(self.active_attack_types, tuple):
            raise ValueError(
                "active_attack_types must be a tuple."
            )

        if not self.active_attack_types:
            raise ValueError(
                "At least one attack type must be configured."
            )

        for attack_type in self.active_attack_types:

            if attack_type not in ACTIVE_ATTACK_TYPES:
                raise ValueError(
                    f"Unsupported attack type: {attack_type}"
                )

        if len(set(self.active_attack_types)) != len(
            self.active_attack_types
        ):
            raise ValueError(
                "Duplicate attack types are not allowed."
            )

    # ========================================================
    # SCENARIOS
    # ========================================================

    @property
    def scenarios(self) -> Tuple[str, ...]:
        """
        Return Normal plus the configured attack conditions.
        """

        return (
            BASELINE_SCENARIO,
            *self.active_attack_types,
        )

    # ========================================================
    # RANDOM GENERATORS
    # ========================================================

    def get_random_generator(
        self,
        repetition: int = 0,
        stream: int = 0,
    ) -> random.Random:
        """
        Return a reproducible random generator.

        Different streams can be assigned to:
            0 = general
            1 = UAV mobility
            2 = network
            3 = attacks

        Each repetition receives independent random streams.
        """

        if (
            isinstance(repetition, bool)
            or not isinstance(repetition, int)
            or not 0 <= repetition < self.repetitions
        ):
            raise ValueError(
                "Invalid repetition index."
            )

        if (
            isinstance(stream, bool)
            or not isinstance(stream, int)
            or stream < 0
        ):
            raise ValueError(
                "stream must be a non-negative integer."
            )

        seed = (
            self.random_seed
            + repetition * 10000
            + stream * 1000000
        )

        return random.Random(seed)

    def initialize_random_generator(
        self,
        repetition: int = 0,
    ) -> random.Random:
        """Backward-compatible random generator."""

        return self.get_random_generator(
            repetition=repetition,
            stream=0,
        )

    # ========================================================
    # EXPERIMENT COUNT
    # ========================================================

    def get_experiment_count(self) -> int:
        """Return total runs, including Normal baseline."""

        return (
            len(self.uav_node_counts)
            * len(self.scenarios)
            * self.repetitions
        )

    # ========================================================
    # SERIALIZATION
    # ========================================================

    def to_dict(self) -> dict:

        return {
            "simulation_name": self.simulation_name,
            "simulation_duration_seconds":
                self.simulation_duration_seconds,
            "warmup_period_seconds":
                self.warmup_period_seconds,
            "measurement_interval_seconds":
                self.measurement_interval_seconds,
            "repetitions": self.repetitions,
            "random_seed": self.random_seed,
            "uav_node_counts": list(self.uav_node_counts),
            "active_attack_types":
                list(self.active_attack_types),
            "scenarios": list(self.scenarios),
            "security_enabled": self.security_enabled,
            "collect_events": self.collect_events,
            "collect_metrics": self.collect_metrics,
            "network": {
                "area_width_m": self.network.area_width_m,
                "area_height_m": self.network.area_height_m,
                "area_altitude_m": self.network.area_altitude_m,
                "minimum_speed_mps":
                    self.network.minimum_speed_mps,
                "maximum_speed_mps":
                    self.network.maximum_speed_mps,
                "communication_range_m":
                    self.network.communication_range_m,
                "packet_size_bytes":
                    self.network.packet_size_bytes,
                "packet_interval_seconds":
                    self.network.packet_interval_seconds,
                "propagation_model":
                    self.network.propagation_model,
                "mobility_model":
                    self.network.mobility_model,
            },
        }


# ============================================================
# FACTORY
# ============================================================

def create_default_simulation_config() -> SimulationConfig:
    """Create and validate the default configuration."""

    configuration = SimulationConfig()
    configuration.validate()
    return configuration


# ============================================================
# SELF TEST
# ============================================================

def self_test() -> bool:

    config = create_default_simulation_config()

    assert config.simulation_duration_seconds == 300
    assert config.repetitions == 5
    assert len(config.uav_node_counts) == 5
    assert len(config.scenarios) == 5
    assert config.get_experiment_count() == 125

    # Same repetition and stream must reproduce the same values.
    a = config.get_random_generator(0, stream=1)
    b = config.get_random_generator(0, stream=1)

    assert a.random() == b.random()

    # Different streams should have different sequences.
    mobility = config.get_random_generator(0, stream=1)
    network = config.get_random_generator(0, stream=2)

    assert mobility.random() != network.random()

    return True


if __name__ == "__main__":

    if self_test():
        print(
            "SAR-Sec simulation configuration self-test: PASS"
        )
        print(
            "Total planned runs:",
            create_default_simulation_config().get_experiment_count()
        )