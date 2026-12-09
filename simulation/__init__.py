
"""
SAR-Sec FANET Simulation Package.

Provides the components required for controlled,
offline SAR-Sec FANET simulation and experimentation.

Modules:
    - Simulation configuration
    - Simulation context and lifecycle
    - UAV population management
    - Network modelling
    - Event scheduling
    - Protocol integration
    - Attack integration
    - Simulation execution
    - Results collection and export
"""

__version__ = "1.0.0"
__author__ = "SAR-Sec FANET Research Project"

from simulation.simulation_config import (
    SimulationConfig,
    NetworkConfig,
    create_default_simulation_config,
)

from simulation.simulation_context import (
    SimulationContext,
    SimulationStatus,
    SimulationEvent,
    create_simulation_context,
)

from simulation.uav_population import (
    UAVNode,
    UAVPopulation,
)

from simulation.network_model import (
    NetworkModel,
    NetworkLink,
)

from simulation.event_scheduler import (
    EventScheduler,
    ScheduledEvent,
    EventStatus,
)

from simulation.protocol_adapter import (
    ProtocolAdapter,
    ProtocolPhase,
    ProtocolPhaseResult,
    ProtocolExecutionStatus,
    create_protocol_adapter,
)

from simulation.attack_adapter import (
    AttackAdapter,
)

from simulation.simulation_engine import (
    SimulationEngine,
    create_simulation_engine,
)

from simulation.simulation_results import (
    SimulationResult,
    SimulationResults,
    create_simulation_results,
)

__all__ = [
    "SimulationConfig",
    "NetworkConfig",
    "create_default_simulation_config",

    "SimulationContext",
    "SimulationStatus",
    "SimulationEvent",
    "create_simulation_context",

    "UAVNode",
    "UAVPopulation",

    "NetworkModel",
    "NetworkLink",

    "EventScheduler",
    "ScheduledEvent",
    "EventStatus",

    "ProtocolAdapter",
    "ProtocolPhase",
    "ProtocolPhaseResult",
    "ProtocolExecutionStatus",
    "create_protocol_adapter",

    "AttackAdapter",

    "SimulationEngine",
    "create_simulation_engine",

    "SimulationResult",
    "SimulationResults",
    "create_simulation_results",
]
