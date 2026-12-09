
"""
SAR-Sec FANET — Simulation Engine

Central orchestration engine for controlled, offline
Search and Rescue FANET experiments.

Coordinates:
    - SimulationConfig
    - SimulationContext
    - UAVPopulation
    - NetworkModel
    - EventScheduler
    - AttackAdapter
    - ProtocolAdapter (optional until implemented)

The engine does not interact with operational UAV systems
or generate real attack traffic.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
import time

from simulation.simulation_config import SimulationConfig
from simulation.simulation_context import (
    SimulationContext,
    SimulationStatus,
    create_simulation_context,
)
from simulation.uav_population import UAVPopulation
from simulation.network_model import NetworkModel
from simulation.event_scheduler import EventScheduler
from simulation.attack_adapter import AttackAdapter


class SimulationEngineError(RuntimeError):
    """Raised when simulation execution fails."""


class SimulationEngineValidationError(ValueError):
    """Raised when simulation engine configuration is invalid."""


class SimulationEngine:
    """
    Coordinates one simulation experiment.

    One engine instance represents one scenario and one repetition.
    Experiment-level repetition management belongs to the
    experiment runner.
    """

    def __init__(
        self,
        config: SimulationConfig,
        scenario_id: str,
        uav_count: int,
        repetition: int = 0,
        security_enabled: Optional[bool] = None,
        attack_adapter: Optional[AttackAdapter] = None,
        protocol_adapter: Optional[Any] = None,
        context: Optional[SimulationContext] = None,
        realtime: bool = False,
    ) -> None:

        if not isinstance(config, SimulationConfig):
            raise SimulationEngineValidationError(
                "config must be a SimulationConfig instance."
            )

        if not isinstance(scenario_id, str) or not scenario_id.strip():
            raise SimulationEngineValidationError(
                "scenario_id must be a non-empty string."
            )

        if uav_count not in config.uav_node_counts:
            raise SimulationEngineValidationError(
                f"Unsupported UAV population: {uav_count}"
            )

        if (
            not isinstance(repetition, int)
            or isinstance(repetition, bool)
            or repetition < 0
            or repetition >= config.repetitions
        ):
            raise SimulationEngineValidationError(
                "repetition must be within the configured repetition range."
            )

        if security_enabled is None:
            security_enabled = config.security_enabled

        if not isinstance(security_enabled, bool):
            raise SimulationEngineValidationError(
                "security_enabled must be a boolean."
            )

        if not isinstance(realtime, bool):
            raise SimulationEngineValidationError(
                "realtime must be a boolean."
            )

        self.config = config
        self.realtime = realtime
        self.scenario_id = scenario_id
        self.uav_count = uav_count
        self.repetition = repetition
        self.security_enabled = security_enabled

        self.context = context or create_simulation_context(
            scenario_id=scenario_id,
            repetition=repetition,
            uav_count=uav_count,
            security_enabled=security_enabled,
        )

        if not isinstance(self.context, SimulationContext):
            raise SimulationEngineValidationError(
                "context must be a SimulationContext instance."
            )

        if self.context.scenario_id != scenario_id:
            raise SimulationEngineValidationError(
                "Context scenario_id does not match engine scenario_id."
            )

        if self.context.uav_count != uav_count:
            raise SimulationEngineValidationError(
                "Context UAV population does not match engine configuration."
            )

        if self.context.repetition != repetition:
            raise SimulationEngineValidationError(
                "Context repetition does not match engine repetition."
            )

        if self.context.security_enabled != security_enabled:
            raise SimulationEngineValidationError(
                "Context security_enabled does not match engine setting."
            )

        if self.context.status not in (
            SimulationStatus.CREATED,
            SimulationStatus.INITIALIZED,
        ):
            raise SimulationEngineValidationError(
                "Context must be CREATED or INITIALIZED."
            )

        self.attack_adapter = attack_adapter
        self.protocol_adapter = protocol_adapter

        if attack_adapter is not None:
            if not isinstance(attack_adapter, AttackAdapter):
                raise SimulationEngineValidationError(
                    "attack_adapter must be an AttackAdapter instance."
                )

            if attack_adapter.context is not self.context:
                raise SimulationEngineValidationError(
                    "AttackAdapter must use the engine's SimulationContext."
                )

        if protocol_adapter is not None and not callable(
            getattr(protocol_adapter, "initialize", None)
        ):
            raise SimulationEngineValidationError(
                "protocol_adapter must provide initialize()."
            )

        self.population: Optional[UAVPopulation] = None
        self.network: Optional[NetworkModel] = None
        self.scheduler: Optional[EventScheduler] = None

        self.initialized = False
        self.started_at: Optional[float] = None
        self.finished_at: Optional[float] = None

        self.execution_results: List[Dict[str, Any]] = []
        self.execution_errors: List[Dict[str, str]] = []

        self._stop_requested = False

    # ========================================================
    # 1. INITIALIZATION
    # ========================================================

    def initialize(self) -> None:
        """Initialize all simulation components."""

        if self.initialized:
            raise SimulationEngineError(
                "Simulation engine is already initialized."
            )

        if self.context.status == SimulationStatus.CREATED:
            self.context.initialize()

        try:
            self.population = UAVPopulation(
                config=self.config,
                context=self.context,
                random_seed=self.config.get_random_generator(
                    self.repetition
                ).randint(0, 2**31 - 1),
            )

            self.population.initialize()

            self.network = NetworkModel(
                config=self.config,
                context=self.context,
                population=self.population,
                random_seed=self.config.get_random_generator(
                    self.repetition
                ).randint(0, 2**31 - 1),
            )

            self.scheduler = EventScheduler(
                context=self.context,
                simulation_duration_seconds=self.config.simulation_duration_seconds,
                realtime=self.realtime,
            )

            if self.protocol_adapter is not None:
                self.protocol_adapter.initialize()

            self.initialized = True

            self.context.record_event(
                event_type="SIMULATION_INITIALIZED",
                description="SAR-Sec simulation components initialized.",
                source_id="SimulationEngine",
                metadata={
                    "scenario_id": self.scenario_id,
                    "uav_count": self.uav_count,
                    "repetition": self.repetition,
                    "security_enabled": self.security_enabled,
                },
            )

        except Exception as exc:
            self.context.fail(str(exc))
            raise SimulationEngineError(
                f"Simulation initialization failed: {exc}"
            ) from exc

    # ========================================================
    # 2. START SIMULATION
    # ========================================================

    def start(self) -> None:
        """Start the simulation lifecycle."""

        if not self.initialized:
            raise SimulationEngineError(
                "Initialize the engine before starting it."
            )

        if self.context.status != SimulationStatus.INITIALIZED:
            raise SimulationEngineError(
                "Simulation context is not ready to start."
            )

        self.context.start()
        self.started_at = time.perf_counter()

        self.context.record_event(
            event_type="SIMULATION_STARTED",
            description="Simulation execution started.",
            source_id="SimulationEngine",
            )

    # ========================================================
    # 3. NETWORK UPDATE
    # ========================================================

    def _network_update_event(self, context, event) -> Dict[str, Any]:
        """Update UAV positions and evaluate network connectivity."""

        if self.population is None or self.network is None:
            raise SimulationEngineError(
                "Population or network model is unavailable."
            )

        self.population.move_population(
            self.config.measurement_interval_seconds
        )

        self.network.evaluate_all_links()

        return {
            "event": "NETWORK_UPDATE",
            "uav_count": self.uav_count,
            "network_statistics": self.network.get_statistics(),
        }

    # ========================================================
    # 4. SCHEDULE NETWORK EVENTS
    # ========================================================

    def _schedule_network_updates(self) -> None:
        """Schedule periodic network updates."""

        if self.scheduler is None:
            raise SimulationEngineError(
                "Event scheduler is unavailable."
            )

        interval = self.config.measurement_interval_seconds
        start_time = self.config.warmup_period_seconds
        duration = self.config.simulation_duration_seconds

        repetitions = ((duration - start_time) // interval) + 1

        if repetitions <= 0:
            raise SimulationEngineValidationError(
                "No network updates fit within the simulation duration."
            )

        self.scheduler.schedule_recurring_event(
            event_type="NETWORK_UPDATE",
            start_time=start_time,
            interval_seconds=interval,
            callback=self._network_update_event,
            repetitions=repetitions,
            description="Periodic UAV movement and network evaluation.",
            priority=10,
        )

    # 5. SCHEDULE ATTACK EVENTS
    # ========================================================

    def _attack_event(self, context, event) -> Dict[str, Any]:
        """Execute a configured offline attack scenario."""

        if self.attack_adapter is None:
            return {
                "event": "ATTACK_SKIPPED",
                "reason": "No attack adapter configured.",
            }

        scenario_id = event.metadata.get("scenario_id")

        result = self.attack_adapter.execute_attack(
            scenario_id
        )

        self.execution_results.append(result)

        return result

    def _schedule_attack_events(self) -> None:
        """Schedule approved attack scenarios."""

        if self.attack_adapter is None:
            return

        if self.scheduler is None:
            raise SimulationEngineError(
                "Event scheduler is unavailable."
            )

        for scenario in self.attack_adapter.scenario_registry.get_enabled():

            if (
                scenario.start_time_seconds
                + scenario.duration_seconds
                > self.config.simulation_duration_seconds
            ):
                raise SimulationEngineValidationError(
                    f"Attack scenario exceeds simulation duration: "
                    f"{scenario.scenario_id}"
                )

            self.scheduler.schedule_event(
                event_type="ATTACK_EXECUTION",
                execution_time=scenario.start_time_seconds,
                callback=self._attack_event,
                description=(
                    f"Execute {scenario.attack_type} scenario."
                ),
                priority=5,
                metadata={
                    "scenario_id": scenario.scenario_id,
                    "attack_type": str(scenario.attack_type),
                    "configured_duration_seconds": scenario.duration_seconds,
                },
            )

    # ========================================================
    # 6. PROTOCOL EVENT
    # ========================================================

    def _protocol_event(self, context, event) -> Dict[str, Any]:
        """
        Execute a protocol operation.

        The protocol adapter must implement the corresponding
        methods before actual protocol experiments are run.
        """

        if self.protocol_adapter is None:
            return {
                "event": "PROTOCOL_SKIPPED",
                "reason": "Protocol adapter not configured.",
            }

        raise SimulationEngineError(
            "Protocol event execution has not yet been mapped to "
            "the actual SAR-Sec protocol methods."
        )

    # ========================================================
    # 7. EXECUTE SIMULATION
    # ========================================================

    def run(
        self,
        continue_on_error: bool = False,
    ) -> Dict[str, Any]:
        """Execute one complete simulation repetition."""

        if not self.initialized:
            self.initialize()

        if self.context.status != SimulationStatus.INITIALIZED:
            raise SimulationEngineError(
                "Simulation must be initialized before execution."
            )

        try:
            self.start()

            self._schedule_network_updates()
            self._schedule_attack_events()

            if self.scheduler is None:
                raise SimulationEngineError(
                    "Event scheduler is unavailable."
                )

            self.scheduler.run(
                until_seconds=self.config.simulation_duration_seconds,
                continue_on_error=continue_on_error,
            )

            if self._stop_requested:
                self.context.cancel()
            else:
                self.context.complete()

            self.finished_at = time.perf_counter()

            result = self.get_results()

            return result

        except Exception as exc:
            self.execution_errors.append({
                "error_type": type(exc).__name__,
                "error": str(exc),
            })

            if self.context.status not in (
                SimulationStatus.FAILED,
                SimulationStatus.CANCELLED,
                SimulationStatus.COMPLETED,
            ):
                self.context.fail(str(exc))

            self.finished_at = time.perf_counter()

            raise SimulationEngineError(
                f"Simulation execution failed: {exc}"
            ) from exc

    # ========================================================
    # 8. STOP SIMULATION
    # ========================================================

    def stop(self) -> None:
        """Request controlled simulation termination."""

        if self.context.status not in (
            SimulationStatus.INITIALIZED,
            SimulationStatus.RUNNING,
        ):
            raise SimulationEngineError(
                "Only an initialized or running simulation can be stopped."
            )

        self._stop_requested = True

        if self.scheduler is not None:
            self.scheduler.request_stop()

    # ========================================================
    # 9. RESULTS
    # ========================================================

    def get_results(self) -> Dict[str, Any]:
        """Collect the current simulation result snapshot."""

        duration = None

        if self.started_at is not None and self.finished_at is not None:
            duration = self.finished_at - self.started_at

        network_statistics = (
            self.network.get_statistics()
            if self.network is not None
            else {}
        )

        population_summary = (
            self.population.get_population_summary()
            if self.population is not None
            else {}
        )

        scheduler_summary = (
            self.scheduler.get_summary()
            if self.scheduler is not None
            else {}
        )

        attack_summary = (
            self.attack_adapter.get_summary()
            if self.attack_adapter is not None
            else {}
        )

        return {
            "simulation_id": self.context.simulation_id,
            "scenario_id": self.scenario_id,
            "repetition": self.repetition,
            "uav_count": self.uav_count,
            "security_enabled": self.security_enabled,
            "simulation_status": self.context.status.value,
            "simulation_duration_seconds": self.context.current_time_seconds,
            "wall_clock_execution_seconds": duration,
            "population": population_summary,
            "network": network_statistics,
            "scheduler": scheduler_summary,
            "attacks": attack_summary,
            "execution_results": list(self.execution_results),
            "execution_errors": list(self.execution_errors),
            "context": self.context.get_snapshot(),
        }


def create_simulation_engine(
    config: SimulationConfig,
    scenario_id: str,
    uav_count: int,
    repetition: int = 0,
    security_enabled: Optional[bool] = None,
    attack_adapter: Optional[AttackAdapter] = None,
    protocol_adapter: Optional[Any] = None,
) -> SimulationEngine:
    """Factory for creating a SAR-Sec simulation engine."""

    return SimulationEngine(
        config=config,
        scenario_id=scenario_id,
        uav_count=uav_count,
        repetition=repetition,
        security_enabled=security_enabled,
        attack_adapter=attack_adapter,
        protocol_adapter=protocol_adapter,
    )
