
"""
SAR-Sec FANET — Network Model

Models communication links and packet-delivery conditions
between virtual UAV nodes.

This is an offline simulation model. It does not interact
with physical radios or operational UAV networks.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple
import math
import random

from simulation.simulation_config import SimulationConfig
from simulation.simulation_context import SimulationContext
from simulation.uav_population import UAVNode, UAVPopulation


class NetworkModelError(RuntimeError):
    """Base exception for network model operations."""


class NetworkValidationError(ValueError):
    """Raised when network parameters are invalid."""


@dataclass
class NetworkLink:
    """Represents a simulated communication link between two UAVs."""

    source_id: str
    destination_id: str
    distance_m: float
    available: bool
    propagation_loss_db: float
    delivery_probability: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_id": self.source_id,
            "destination_id": self.destination_id,
            "distance_m": self.distance_m,
            "available": self.available,
            "propagation_loss_db": self.propagation_loss_db,
            "delivery_probability": self.delivery_probability,
        }


class NetworkModel:
    """Models virtual FANET communication conditions."""

    SPEED_OF_LIGHT_MPS = 299_792_458.0

    def __init__(
        self,
        config: SimulationConfig,
        context: SimulationContext,
        population: UAVPopulation,
        random_seed: Optional[int] = None,
    ) -> None:

        if not isinstance(config, SimulationConfig):
            raise NetworkValidationError(
                "config must be a SimulationConfig instance."
            )

        if not isinstance(context, SimulationContext):
            raise NetworkValidationError(
                "context must be a SimulationContext instance."
            )

        if not isinstance(population, UAVPopulation):
            raise NetworkValidationError(
                "population must be a UAVPopulation instance."
            )

        if population.context is not context:
            raise NetworkValidationError(
                "Population and network must share the same context."
            )

        if random_seed is not None and (
            isinstance(random_seed, bool)
            or not isinstance(random_seed, int)
            or random_seed < 0
        ):
            raise NetworkValidationError(
                "random_seed must be a non-negative integer."
            )

        config.validate()

        self.config = config
        self.context = context
        self.population = population

        self.random = random.Random(
            config.random_seed if random_seed is None else random_seed
        )

        self.links: Dict[Tuple[str, str], NetworkLink] = {}

        self.statistics: Dict[str, Any] = {
            "packets_attempted": 0,
            "packets_delivered": 0,
            "packets_lost": 0,
            "bytes_transmitted": 0,
            "bytes_delivered": 0,
            "links_available": 0,
            "links_unavailable": 0,
        }

        self._validate_population()

    def _validate_population(self) -> None:
        if not self.population.nodes:
            raise NetworkValidationError(
                "UAV population must be initialized first."
            )

    @staticmethod
    def calculate_distance(
        source: UAVNode,
        destination: UAVNode,
    ) -> float:
        """Calculate three-dimensional Euclidean distance."""

        return math.sqrt(
            (source.x - destination.x) ** 2
            + (source.y - destination.y) ** 2
            + (source.z - destination.z) ** 2
        )

    def calculate_propagation_loss(
        self,
        distance_m: float,
    ) -> float:
        """
        Calculate simplified propagation loss.

        LOG_DISTANCE uses a reference-distance path-loss model.
        NAKAGAMI uses a simplified distance-dependent mean-loss
        approximation. Small-scale fading is not implemented here.
        """

        if (
            isinstance(distance_m, bool)
            or not isinstance(distance_m, (int, float))
            or not math.isfinite(distance_m)
            or distance_m <= 0
        ):
            raise NetworkValidationError(
                "distance_m must be a positive finite number."
            )

        reference_distance = 1.0
        reference_loss_db = 40.0
        path_loss_exponent = 2.7

        loss = (
            reference_loss_db
            + 10.0 * path_loss_exponent
            * math.log10(distance_m / reference_distance)
        )

        if self.config.network.propagation_model == "NAKAGAMI":
            loss += 2.0

        return max(0.0, loss)

    def evaluate_link(
        self,
        source_id: str,
        destination_id: str,
    ) -> NetworkLink:

        if source_id == destination_id:
            raise NetworkValidationError(
                "Source and destination must be different UAVs."
            )

        source = self.population.get_node(source_id)
        destination = self.population.get_node(destination_id)

        distance = self.calculate_distance(source, destination)

        maximum_range = min(
            source.communication_range_m,
            destination.communication_range_m,
        )

        available = (
            source.active
            and destination.active
            and distance <= maximum_range
        )

        if available:
            propagation_loss = self.calculate_propagation_loss(
                max(distance, 1.0)
            )

            # This is a simplified distance-based delivery model.
            # It is not a calibrated RF link-budget calculation.
            delivery_probability = math.exp(
                -propagation_loss / 120.0
            )

            delivery_probability = min(
                1.0,
                max(0.0, delivery_probability),
            )

        else:
            propagation_loss = float("inf")
            delivery_probability = 0.0

        link = NetworkLink(
            source_id=source_id,
            destination_id=destination_id,
            distance_m=distance,
            available=available,
            propagation_loss_db=propagation_loss,
            delivery_probability=delivery_probability,
        )

        self.links[(source_id, destination_id)] = link

        return link

    def evaluate_all_links(self) -> List[NetworkLink]:
        """Evaluate every directed UAV-to-UAV link."""

        nodes = self.population.get_active_nodes()
        evaluated = []

        for source in nodes:
            for destination in nodes:
                if source.node_id == destination.node_id:
                    continue

                evaluated.append(
                    self.evaluate_link(
                        source.node_id,
                        destination.node_id,
                    )
                )

        available = sum(link.available for link in evaluated)

        self.statistics["links_available"] = available
        self.statistics["links_unavailable"] = (
            len(evaluated) - available
        )

        return evaluated

    def simulate_packet_delivery(
        self,
        source_id: str,
        destination_id: str,
        packet_size_bytes: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Evaluate one synthetic packet-delivery event.

        No actual network packet is constructed or transmitted.
        """

        if packet_size_bytes is None:
            packet_size_bytes = self.config.network.packet_size_bytes

        if (
            isinstance(packet_size_bytes, bool)
            or not isinstance(packet_size_bytes, int)
            or packet_size_bytes <= 0
        ):
            raise NetworkValidationError(
                "packet_size_bytes must be a positive integer."
            )

        link = self.evaluate_link(source_id, destination_id)

        delivered = (
            link.available
            and self.random.random() < link.delivery_probability
        )

        self.statistics["packets_attempted"] += 1
        self.statistics["bytes_transmitted"] += packet_size_bytes

        if delivered:
            self.statistics["packets_delivered"] += 1
            self.statistics["bytes_delivered"] += packet_size_bytes
        else:
            self.statistics["packets_lost"] += 1

        self._update_context_network_state()

        return {
            "source_id": source_id,
            "destination_id": destination_id,
            "packet_size_bytes": packet_size_bytes,
            "delivered": delivered,
            "delivery_probability": link.delivery_probability,
            "distance_m": link.distance_m,
            "link_available": link.available,
        }

    def simulate_multiple_packets(
        self,
        source_id: str,
        destination_id: str,
        packet_count: int,
        packet_size_bytes: Optional[int] = None,
    ) -> List[Dict[str, Any]]:

        if (
            isinstance(packet_count, bool)
            or not isinstance(packet_count, int)
            or packet_count <= 0
        ):
            raise NetworkValidationError(
                "packet_count must be a positive integer."
            )

        return [
            self.simulate_packet_delivery(
                source_id,
                destination_id,
                packet_size_bytes,
            )
            for _ in range(packet_count)
        ]

    def get_packet_delivery_ratio(self) -> float:
        attempted = self.statistics["packets_attempted"]

        if attempted == 0:
            return 0.0

        return (
            self.statistics["packets_delivered"] / attempted
        )

    def get_packet_loss_ratio(self) -> float:
        attempted = self.statistics["packets_attempted"]

        if attempted == 0:
            return 0.0

        return (
            self.statistics["packets_lost"] / attempted
        )

    def get_statistics(self) -> Dict[str, Any]:
        """Return a copy of current network statistics."""

        result = dict(self.statistics)

        result["packet_delivery_ratio"] = (
            self.get_packet_delivery_ratio()
        )

        result["packet_loss_ratio"] = (
            self.get_packet_loss_ratio()
        )

        result["total_links_evaluated"] = (
            result["links_available"]
            + result["links_unavailable"]
        )

        return result

    def _update_context_network_state(self) -> None:
        """Synchronize network measurements with SimulationContext."""

        delivery_ratio = self.get_packet_delivery_ratio()
        loss_ratio = self.get_packet_loss_ratio()

        self.context.network_state.update({
            "available": True,
            "current_delivery_ratio": delivery_ratio,
            "packet_loss_ratio": loss_ratio,
            "packets_attempted": self.statistics["packets_attempted"],
            "packets_delivered": self.statistics["packets_delivered"],
            "packets_lost": self.statistics["packets_lost"],
        })

    def reset_statistics(self) -> None:
        """Reset measurements for a new measurement interval."""

        for key in self.statistics:
            self.statistics[key] = 0

        self.links.clear()

        self._update_context_network_state()

    def get_link_matrix(self) -> Dict[str, Dict[str, Any]]:
        """Return the evaluated directed link matrix."""

        matrix: Dict[str, Dict[str, Any]] = {}

        for (source_id, destination_id), link in self.links.items():
            matrix.setdefault(source_id, {})[
                destination_id
            ] = link.to_dict()

        return matrix
