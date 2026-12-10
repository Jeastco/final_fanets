"""
SAR-Sec FANET - UAV Population Manager
======================================

Creates and manages virtual UAV nodes for controlled
Search and Rescue FANET simulations.

Features:
- Reproducible UAV generation
- Three-dimensional UAV positions
- Gauss-Markov mobility
- Random Waypoint mobility
- Boundary handling
- UAV activation/deactivation
- Synchronisation with SimulationContext
- Population statistics

This module does not control real UAVs.
"""

from __future__ import annotations

import math
import random

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from simulation.simulation_config import SimulationConfig
from simulation.simulation_context import (
    SimulationContext,
    SimulationStatus,
)


class UAVPopulationError(RuntimeError):
    """Base exception for UAV population operations."""


class UAVValidationError(ValueError):
    """Raised when UAV configuration or state is invalid."""


@dataclass
class UAVNode:
    """Represents one virtual UAV in the simulation."""

    node_id: str

    x: float
    y: float
    z: float

    velocity_x: float = 0.0
    velocity_y: float = 0.0
    velocity_z: float = 0.0

    communication_range_m: float = 200.0

    active: bool = True
    registered: bool = False
    authenticated: bool = False
    ticket_valid: bool = False
    session_established: bool = False

    metadata: Dict[str, Any] = field(
        default_factory=dict
    )

    def __post_init__(self) -> None:

        if not isinstance(self.node_id, str) or not self.node_id.strip():
            raise UAVValidationError(
                "node_id must be a non-empty string."
            )

        for name in (
            "x", "y", "z",
            "velocity_x", "velocity_y", "velocity_z",
            "communication_range_m",
        ):
            value = getattr(self, name)

            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
            ):
                raise UAVValidationError(
                    f"{name} must be a finite number."
                )

        if self.communication_range_m <= 0:
            raise UAVValidationError(
                "communication_range_m must be positive."
            )

    def get_position(self) -> Tuple[float, float, float]:
        return self.x, self.y, self.z

    def get_velocity(self) -> Tuple[float, float, float]:
        return (
            self.velocity_x,
            self.velocity_y,
            self.velocity_z,
        )

    def get_speed(self) -> float:
        return math.sqrt(
            self.velocity_x ** 2
            + self.velocity_y ** 2
            + self.velocity_z ** 2
        )

    def move(self, elapsed_seconds: float) -> None:
        """Move the UAV according to its current velocity."""

        if (
            isinstance(elapsed_seconds, bool)
            or not isinstance(elapsed_seconds, (int, float))
            or not math.isfinite(elapsed_seconds)
            or elapsed_seconds < 0
        ):
            raise UAVValidationError(
                "elapsed_seconds must be non-negative and finite."
            )

        self.x += self.velocity_x * elapsed_seconds
        self.y += self.velocity_y * elapsed_seconds
        self.z += self.velocity_z * elapsed_seconds

    def set_velocity(
        self,
        velocity_x: float,
        velocity_y: float,
        velocity_z: float = 0.0,
    ) -> None:

        values = (
            velocity_x,
            velocity_y,
            velocity_z,
        )

        if any(
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            for value in values
        ):
            raise UAVValidationError(
                "Velocity components must be finite numbers."
            )

        self.velocity_x = float(velocity_x)
        self.velocity_y = float(velocity_y)
        self.velocity_z = float(velocity_z)

    def to_dict(self) -> Dict[str, Any]:

        return {
            "node_id": self.node_id,
            "position": {
                "x": self.x,
                "y": self.y,
                "z": self.z,
            },
            "velocity": {
                "x": self.velocity_x,
                "y": self.velocity_y,
                "z": self.velocity_z,
            },
            "speed_mps": self.get_speed(),
            "communication_range_m":
                self.communication_range_m,
            "active": self.active,
            "registered": self.registered,
            "authenticated": self.authenticated,
            "ticket_valid": self.ticket_valid,
            "session_established":
                self.session_established,
            "metadata": dict(self.metadata),
        }


class UAVPopulation:
    """
    Creates and manages UAV nodes for one simulation run.

    Mobility models:
        GAUSS_MARKOV
        RANDOM_WAYPOINT
    """

    def __init__(
        self,
        config: SimulationConfig,
        context: SimulationContext,
        random_seed: Optional[int] = None,
    ) -> None:

        if not isinstance(config, SimulationConfig):
            raise UAVValidationError(
                "config must be a SimulationConfig."
            )

        if not isinstance(context, SimulationContext):
            raise UAVValidationError(
                "context must be a SimulationContext."
            )

        if random_seed is not None and (
            isinstance(random_seed, bool)
            or not isinstance(random_seed, int)
            or random_seed < 0
        ):
            raise UAVValidationError(
                "random_seed must be a non-negative integer."
            )

        config.validate()

        if context.uav_count not in config.uav_node_counts:
            raise UAVValidationError(
                "UAV population is not configured."
            )

        if context.status not in (
            SimulationStatus.CREATED,
            SimulationStatus.INITIALIZED,
        ):
            raise UAVPopulationError(
                "Population must be created before simulation starts."
            )

        self.config = config
        self.context = context

        self.random_seed = (
            config.random_seed
            if random_seed is None
            else random_seed
        )

        self.random = random.Random(
            self.random_seed
        )

        self.nodes: Dict[str, UAVNode] = {}

        # Gauss-Markov correlation coefficient.
        self.gauss_markov_alpha = 0.85

        # Random Waypoint destinations.
        self._waypoints: Dict[
            str,
            Tuple[float, float, float],
        ] = {}

    # ========================================================
    # INITIALISATION
    # ========================================================

    def initialize(self) -> List[UAVNode]:
        if self.nodes:
            raise UAVPopulationError(
                "UAV population already initialized."
            )

        if self.context.status == SimulationStatus.CREATED:
            self.context.initialize()

        network = self.config.network

        for node_id in self.context.nodes:

            x = self.random.uniform(
                0,
                network.area_width_m,
            )

            y = self.random.uniform(
                0,
                network.area_height_m,
            )

            z = self.random.uniform(
                0,
                network.area_altitude_m,
            )

            speed = self.random.uniform(
                network.minimum_speed_mps,
                network.maximum_speed_mps,
            )

            angle = self.random.uniform(
                0,
                2 * math.pi,
            )

            node = UAVNode(
                node_id=node_id,
                x=x,
                y=y,
                z=z,
                velocity_x=speed * math.cos(angle),
                velocity_y=speed * math.sin(angle),
                velocity_z=0.0,
                communication_range_m=(
                    network.communication_range_m
                ),
            )

            self.nodes[node_id] = node

            if network.mobility_model == "RANDOM_WAYPOINT":
                self._assign_waypoint(node)

        self.sync_to_context()

        self.context.record_event(
            event_type="UAV_POPULATION_CREATED",
            description="Virtual UAV population initialized.",
            source_id="UAVPopulation",
            metadata={
                "uav_count": len(self.nodes),
                "mobility_model": network.mobility_model,
                "random_seed": self.random_seed,
            },
        )

        return self.get_all_nodes()

    # ========================================================
    # RANDOM WAYPOINT
    # ========================================================

    def _assign_waypoint(self, node: UAVNode) -> None:
        """Assign a new random destination."""

        network = self.config.network

        target = (
            self.random.uniform(0, network.area_width_m),
            self.random.uniform(0, network.area_height_m),
            self.random.uniform(0, network.area_altitude_m),
        )

        self._waypoints[node.node_id] = target

        dx = target[0] - node.x
        dy = target[1] - node.y
        dz = target[2] - node.z

        distance = math.sqrt(
            dx * dx + dy * dy + dz * dz
        )

        if distance <= 1e-9:
            node.set_velocity(0.0, 0.0, 0.0)
            return

        speed = self.random.uniform(
            network.minimum_speed_mps,
            network.maximum_speed_mps,
        )

        node.set_velocity(
            speed * dx / distance,
            speed * dy / distance,
            speed * dz / distance,
        )

    def _move_random_waypoint(
        self,
        node: UAVNode,
        elapsed_seconds: float,
    ) -> None:

        remaining = elapsed_seconds

        while remaining > 1e-9:

            target = self._waypoints.get(
                node.node_id
            )

            if target is None:
                self._assign_waypoint(node)
                target = self._waypoints[node.node_id]

            dx = target[0] - node.x
            dy = target[1] - node.y
            dz = target[2] - node.z

            distance = math.sqrt(
                dx * dx + dy * dy + dz * dz
            )

            speed = node.get_speed()

            if distance <= 1e-9 or speed <= 1e-9:
                self._assign_waypoint(node)
                remaining = 0.0
                continue

            travel_time = distance / speed

            if travel_time <= remaining:

                node.x, node.y, node.z = target

                remaining -= travel_time

                self._assign_waypoint(node)

            else:

                node.move(remaining)
                remaining = 0.0

    # ========================================================
    # GAUSS-MARKOV
    # ========================================================

    def _move_gauss_markov(
        self,
        node: UAVNode,
        elapsed_seconds: float,
    ) -> None:
        """
        Update velocity using a correlated stochastic model.

        The alpha parameter controls how strongly the new
        velocity depends on the previous velocity.
        """

        alpha = self.gauss_markov_alpha

        network = self.config.network

        speed = node.get_speed()

        mean_speed = (
            network.minimum_speed_mps
            + network.maximum_speed_mps
        ) / 2.0

        if speed <= 1e-9:
            angle = self.random.uniform(
                0,
                2 * math.pi,
            )
        else:
            angle = math.atan2(
                node.velocity_y,
                node.velocity_x,
            )

        mean_vx = mean_speed * math.cos(angle)
        mean_vy = mean_speed * math.sin(angle)

        sigma = (
            network.maximum_speed_mps
            - network.minimum_speed_mps
        ) / 4.0

        noise_scale = math.sqrt(
            1.0 - alpha * alpha
        )

        vx = (
            alpha * node.velocity_x
            + (1 - alpha) * mean_vx
            + noise_scale * self.random.gauss(0, sigma)
        )

        vy = (
            alpha * node.velocity_y
            + (1 - alpha) * mean_vy
            + noise_scale * self.random.gauss(0, sigma)
        )

        vz = 0.0

        new_speed = math.sqrt(
            vx * vx + vy * vy
        )

        if new_speed > network.maximum_speed_mps:
            factor = network.maximum_speed_mps / new_speed
            vx *= factor
            vy *= factor

        elif (
            new_speed < network.minimum_speed_mps
            and new_speed > 1e-9
        ):
            factor = network.minimum_speed_mps / new_speed
            vx *= factor
            vy *= factor

        node.set_velocity(vx, vy, vz)

        node.move(elapsed_seconds)

    # ========================================================
    # BOUNDARIES
    # ========================================================

    @staticmethod
    def _reflect_axis(
        position: float,
        velocity: float,
        maximum: float,
    ) -> Tuple[float, float]:
        """
        Reflect a UAV at the simulation boundary.

        Unlike clamping, reflection allows the UAV to continue
        moving after reaching the edge.
        """

        if maximum <= 0:
            return 0.0, 0.0

        while position < 0 or position > maximum:

            if position < 0:
                position = -position
                velocity = -velocity

            if position > maximum:
                position = 2 * maximum - position
                velocity = -velocity

        return position, velocity

    def _enforce_boundaries(self) -> None:

        network = self.config.network

        for node in self.nodes.values():

            node.x, node.velocity_x = self._reflect_axis(
                node.x,
                node.velocity_x,
                network.area_width_m,
            )

            node.y, node.velocity_y = self._reflect_axis(
                node.y,
                node.velocity_y,
                network.area_height_m,
            )

            node.z, node.velocity_z = self._reflect_axis(
                node.z,
                node.velocity_z,
                network.area_altitude_m,
            )

    # ========================================================
    # POPULATION MOVEMENT
    # ========================================================

    def move_population(
        self,
        elapsed_seconds: float,
    ) -> None:

        if (
            isinstance(elapsed_seconds, bool)
            or not isinstance(elapsed_seconds, (int, float))
            or not math.isfinite(elapsed_seconds)
            or elapsed_seconds < 0
        ):
            raise UAVValidationError(
                "elapsed_seconds must be non-negative and finite."
            )

        if not self.nodes:
            raise UAVPopulationError(
                "Population has not been initialized."
            )

        if elapsed_seconds == 0:
            return

        mobility = self.config.network.mobility_model

        for node in self.get_active_nodes():

            if mobility == "RANDOM_WAYPOINT":

                self._move_random_waypoint(
                    node,
                    elapsed_seconds,
                )

            elif mobility == "GAUSS_MARKOV":

                self._move_gauss_markov(
                    node,
                    elapsed_seconds,
                )

            else:
                raise UAVPopulationError(
                    f"Unsupported mobility model: {mobility}"
                )

        self._enforce_boundaries()
        self.sync_to_context()

    # ========================================================
    # NODE ACCESS
    # ========================================================

    def get_node(self, node_id: str) -> UAVNode:

        try:
            return self.nodes[node_id]

        except KeyError as exc:
            raise UAVValidationError(
                f"Unknown UAV node: {node_id}"
            ) from exc

    def get_all_nodes(self) -> List[UAVNode]:
        return list(self.nodes.values())

    def get_active_nodes(self) -> List[UAVNode]:
        return [
            node
            for node in self.nodes.values()
            if node.active
        ]

    def deactivate_node(self, node_id: str) -> None:

        node = self.get_node(node_id)
        node.active = False
        self.sync_to_context()

    def activate_node(self, node_id: str) -> None:

        node = self.get_node(node_id)
        node.active = True
        self.sync_to_context()

    # ========================================================
    # CONTEXT SYNCHRONISATION
    # ========================================================

    def sync_to_context(self) -> None:

        for node_id, node in self.nodes.items():

            self.context.update_node_state(
                node_id,
                {
                    "active": node.active,
                    "registered": node.registered,
                    "authenticated": node.authenticated,
                    "ticket_valid": node.ticket_valid,
                    "session_established":
                        node.session_established,
                    "position": node.get_position(),
                    "velocity": node.get_velocity(),
                    "speed_mps": node.get_speed(),
                },
            )

    # ========================================================
    # POPULATION SUMMARY
    # ========================================================

    def get_population_summary(self) -> Dict[str, Any]:

        nodes = self.get_all_nodes()

        speeds = [
            node.get_speed()
            for node in nodes
        ]

        return {
            "total_nodes": len(nodes),
            "active_nodes": len(self.get_active_nodes()),
            "inactive_nodes":
                len(nodes) - len(self.get_active_nodes()),
            "registered_nodes":
                sum(node.registered for node in nodes),
            "authenticated_nodes":
                sum(node.authenticated for node in nodes),
            "average_speed_mps":
                sum(speeds) / len(speeds)
                if speeds else 0.0,
            "maximum_speed_mps":
                max(speeds, default=0.0),
            "minimum_speed_mps":
                min(speeds, default=0.0),
            "mobility_model":
                self.config.network.mobility_model,
            "random_seed":
                self.random_seed,
        }

    def to_dict(self) -> Dict[str, Any]:

        return {
            node_id: node.to_dict()
            for node_id, node in self.nodes.items()
        }


# ============================================================
# SELF TEST
# ============================================================

def self_test() -> bool:

    from simulation.simulation_config import (
        create_default_simulation_config,
    )

    from simulation.simulation_context import (
        create_simulation_context,
    )

    config = create_default_simulation_config()

    context = create_simulation_context(
        scenario_id="NORMAL",
        repetition=0,
        uav_count=10,
    )

    population = UAVPopulation(
        config=config,
        context=context,
        random_seed=2001,
    )

    population.initialize()

    assert len(population.nodes) == 10

    population.move_population(1.0)

    for node in population.get_all_nodes():

        assert 0 <= node.x <= config.network.area_width_m
        assert 0 <= node.y <= config.network.area_height_m
        assert 0 <= node.z <= config.network.area_altitude_m

    assert population.get_population_summary()["total_nodes"] == 10

    return True


if __name__ == "__main__":

    if self_test():
        print(
            "SAR-Sec UAV population self-test: PASS"
        )