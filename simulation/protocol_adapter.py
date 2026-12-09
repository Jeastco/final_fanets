
"""
SAR-Sec FANET — Protocol Adapter

Integrates the SAR-Sec protocol with the controlled simulation
environment.

Protocol phases:
    1. Registration
    2. Ticketing
    3. Session establishment
    4. Session termination

The adapter uses dependency injection. Existing protocol
components are supplied through phase handlers, avoiding
assumptions about their constructors and internal APIs.

This module does not implement cryptographic primitives.
Those remain the responsibility of the protocol package.
"""

from __future__ import annotations

import inspect
import math
import time
import uuid

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Mapping, Optional


class ProtocolAdapterError(RuntimeError):
    """Base exception for protocol adapter failures."""


class ProtocolAdapterValidationError(ProtocolAdapterError):
    """Raised when adapter configuration or input is invalid."""


class ProtocolExecutionError(ProtocolAdapterError):
    """Raised when a protocol phase fails."""


class ProtocolPhase(str, Enum):
    REGISTRATION = "REGISTRATION"
    TICKETING = "TICKETING"
    SESSION_ESTABLISHMENT = "SESSION_ESTABLISHMENT"
    SESSION_TERMINATION = "SESSION_TERMINATION"


class ProtocolExecutionStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


@dataclass
class ProtocolPhaseResult:
    """Result of executing one protocol phase."""

    execution_id: str
    simulation_id: str
    uav_id: str
    phase: str

    status: str = ProtocolExecutionStatus.PENDING.value

    success: bool = False
    execution_time_ms: Optional[float] = None

    error: Optional[str] = None
    output: Dict[str, Any] = field(default_factory=dict)

    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "execution_id": self.execution_id,
            "simulation_id": self.simulation_id,
            "uav_id": self.uav_id,
            "phase": self.phase,
            "status": self.status,
            "success": self.success,
            "execution_time_ms": self.execution_time_ms,
            "error": self.error,
            "output": dict(self.output),
            "timestamp": self.timestamp,
        }


@dataclass
class UAVProtocolState:
    """Tracks the protocol lifecycle of one UAV."""

    uav_id: str

    registered: bool = False
    ticket_valid: bool = False
    session_established: bool = False
    session_terminated: bool = False
    revoked: bool = False

    last_successful_phase: Optional[str] = None
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "uav_id": self.uav_id,
            "registered": self.registered,
            "ticket_valid": self.ticket_valid,
            "session_established": self.session_established,
            "session_terminated": self.session_terminated,
            "revoked": self.revoked,
            "last_successful_phase": self.last_successful_phase,
            "errors": list(self.errors),
        }


class ProtocolAdapter:
    """
    Coordinates existing SAR-Sec protocol components.

    Handler contract:

        handler(context, uav_id, **kwargs) -> Any

    Each handler must execute one protocol phase using the
    existing protocol implementation.

    A handler can return:
        True
        {"success": True, "data": {...}}
        An object exposing a boolean `success` attribute.

    A false or unsuccessful result marks the phase as failed.
    """

    PHASE_ORDER = (
        ProtocolPhase.REGISTRATION,
        ProtocolPhase.TICKETING,
        ProtocolPhase.SESSION_ESTABLISHMENT,
        ProtocolPhase.SESSION_TERMINATION,
    )

    REQUIRED_PHASES = (
        ProtocolPhase.REGISTRATION,
        ProtocolPhase.TICKETING,
        ProtocolPhase.SESSION_ESTABLISHMENT,
    )

    def __init__(
        self,
        context: Any,
        phase_handlers: Optional[
            Mapping[ProtocolPhase, Callable[..., Any]]
        ] = None,
        collect_metrics: bool = True,
        continue_on_error: bool = True,
    ) -> None:

        if context is None:
            raise ProtocolAdapterValidationError(
                "A SimulationContext instance is required."
            )

        if phase_handlers is None:
            phase_handlers = {}

        if not isinstance(phase_handlers, Mapping):
            raise ProtocolAdapterValidationError(
                "phase_handlers must be a mapping."
            )

        self.context = context
        self.collect_metrics = bool(collect_metrics)
        self.continue_on_error = bool(continue_on_error)

        self.phase_handlers: Dict[
            ProtocolPhase, Callable[..., Any]
        ] = {}

        for phase, handler in phase_handlers.items():
            try:
                normalized_phase = ProtocolPhase(phase)
            except (ValueError, TypeError) as exc:
                raise ProtocolAdapterValidationError(
                    f"Unsupported protocol phase: {phase}"
                ) from exc

            if not callable(handler):
                raise ProtocolAdapterValidationError(
                    f"Handler for {normalized_phase.value} "
                    "must be callable."
                )

            self.phase_handlers[normalized_phase] = handler

        self.initialized = False

        self.execution_results: List[ProtocolPhaseResult] = []

        self.uav_states: Dict[str, UAVProtocolState] = {}

        self.metrics: Dict[str, List[float]] = {
            "registration_execution_ms": [],
            "ticketing_execution_ms": [],
            "session_establishment_execution_ms": [],
            "session_termination_execution_ms": [],
            "total_protocol_execution_ms": [],
        }

        self.counters = {
            "total_phase_executions": 0,
            "successful_phase_executions": 0,
            "failed_phase_executions": 0,
            "skipped_phase_executions": 0,
            "registered_uavs": 0,
            "ticketed_uavs": 0,
            "established_sessions": 0,
            "terminated_sessions": 0,
            "revoked_uavs": 0,
        }

    # ========================================================
    # INITIALIZATION
    # ========================================================

    def initialize(self) -> None:
        """Initialize adapter state from the simulation context."""

        nodes = getattr(self.context, "nodes", None)

        if not isinstance(nodes, (list, tuple)):
            raise ProtocolAdapterValidationError(
                "SimulationContext.nodes must be a list or tuple."
            )

        for node_id in nodes:
            if not isinstance(node_id, str) or not node_id:
                raise ProtocolAdapterValidationError(
                    "Simulation context contains an invalid UAV ID."
                )

            self.uav_states.setdefault(
                node_id,
                UAVProtocolState(uav_id=node_id),
            )

        protocol_state = getattr(
            self.context,
            "protocol_state",
            None,
        )

        if isinstance(protocol_state, dict):
            protocol_state["initialized"] = True
            protocol_state["uav_count"] = len(self.uav_states)

        self.initialized = True

    # ========================================================
    # HANDLER REGISTRATION
    # ========================================================

    def register_handler(
        self,
        phase: ProtocolPhase,
        handler: Callable[..., Any],
    ) -> None:
        """Register or replace a handler for a protocol phase."""

        if not callable(handler):
            raise ProtocolAdapterValidationError(
                "Protocol handler must be callable."
            )

        try:
            phase = ProtocolPhase(phase)
        except (ValueError, TypeError) as exc:
            raise ProtocolAdapterValidationError(
                f"Unsupported protocol phase: {phase}"
            ) from exc

        self.phase_handlers[phase] = handler

    # ========================================================
    # VALIDATION
    # ========================================================

    def _ensure_initialized(self) -> None:
        if not self.initialized:
            raise ProtocolAdapterError(
                "Call initialize() before executing protocol phases."
            )

    def _get_uav_state(self, uav_id: str) -> UAVProtocolState:

        if not isinstance(uav_id, str) or not uav_id:
            raise ProtocolAdapterValidationError(
                "uav_id must be a non-empty string."
            )

        state = self.uav_states.get(uav_id)

        if state is None:
            raise ProtocolAdapterValidationError(
                f"Unknown UAV: {uav_id}"
            )

        if state.revoked:
            raise ProtocolAdapterError(
                f"UAV {uav_id} has been revoked."
            )

        return state

    @staticmethod
    def _normalize_output(
        handler_result: Any,
    ) -> tuple[bool, Dict[str, Any], Optional[str]]:
        """Normalize supported handler return formats."""

        if isinstance(handler_result, bool):
            return handler_result, {}, None

        if isinstance(handler_result, Mapping):
            success = handler_result.get("success")

            if not isinstance(success, bool):
                raise ProtocolExecutionError(
                    "Handler dictionary must contain a boolean "
                    "'success' field."
                )

            error = handler_result.get("error")

            return (
                success,
                dict(handler_result),
                str(error) if error is not None else None,
            )

        success = getattr(handler_result, "success", None)

        if isinstance(success, bool):
            return (
                success,
                {"result_type": type(handler_result).__name__},
                None,
            )

        raise ProtocolExecutionError(
            "Handler must return a boolean, a result dictionary, "
            "or an object exposing a boolean success attribute."
        )

    # ========================================================
    # RESULT RECORDING
    # ========================================================

    def _record_phase_result(
        self,
        result: ProtocolPhaseResult,
    ) -> None:

        self.execution_results.append(result)

        self.counters["total_phase_executions"] += 1

        if result.status == ProtocolExecutionStatus.SUCCESS.value:
            self.counters["successful_phase_executions"] += 1

        elif result.status == ProtocolExecutionStatus.FAILED.value:
            self.counters["failed_phase_executions"] += 1

        elif result.status == ProtocolExecutionStatus.SKIPPED.value:
            self.counters["skipped_phase_executions"] += 1

        if (
            self.collect_metrics
            and result.execution_time_ms is not None
        ):
            metric_name = (
                result.phase.lower() + "_execution_ms"
            )

            if metric_name in self.metrics:
                self.metrics[metric_name].append(
                    result.execution_time_ms
                )

        protocol_state = getattr(
            self.context,
            "protocol_state",
            None,
        )

        if isinstance(protocol_state, dict):
            protocol_state.setdefault("execution_results", []).append(
                result.to_dict()
            )

    # ========================================================
    # CORE PHASE EXECUTION
    # ========================================================

    def execute_phase(
        self,
        phase: ProtocolPhase,
        uav_id: str,
        **kwargs: Any,
    ) -> ProtocolPhaseResult:
        """Execute one registered protocol phase."""

        self._ensure_initialized()

        try:
            phase = ProtocolPhase(phase)
        except (ValueError, TypeError) as exc:
            raise ProtocolAdapterValidationError(
                f"Unsupported protocol phase: {phase}"
            ) from exc

        state = self._get_uav_state(uav_id)

        execution_id = str(uuid.uuid4())

        result = ProtocolPhaseResult(
            execution_id=execution_id,
            simulation_id=str(
                getattr(self.context, "simulation_id", "UNKNOWN")
            ),
            uav_id=uav_id,
            phase=phase.value,
            status=ProtocolExecutionStatus.RUNNING.value,
        )

        handler = self.phase_handlers.get(phase)

        if handler is None:
            result.status = ProtocolExecutionStatus.FAILED.value
            result.error = (
                f"No handler registered for {phase.value}."
            )

            state.errors.append(result.error)
            self._record_phase_result(result)

            return result

        # Enforce protocol dependencies.
        if (
            phase == ProtocolPhase.TICKETING
            and not state.registered
        ):
            result.status = ProtocolExecutionStatus.SKIPPED.value
            result.error = "UAV must be registered before ticketing."

            self._record_phase_result(result)
            return result

        if (
            phase == ProtocolPhase.SESSION_ESTABLISHMENT
            and not state.ticket_valid
        ):
            result.status = ProtocolExecutionStatus.SKIPPED.value
            result.error = "UAV must possess a valid ticket."

            self._record_phase_result(result)
            return result

        if (
            phase == ProtocolPhase.SESSION_TERMINATION
            and not state.session_established
        ):
            result.status = ProtocolExecutionStatus.SKIPPED.value
            result.error = "No active session exists."

            self._record_phase_result(result)
            return result

        start = time.perf_counter()

        try:
            handler_result = handler(
                context=self.context,
                uav_id=uav_id,
                **kwargs,
            )

            success, output, error = self._normalize_output(
                handler_result
            )

            result.output = output
            result.success = success
            result.error = error

            result.status = (
                ProtocolExecutionStatus.SUCCESS.value
                if success
                else ProtocolExecutionStatus.FAILED.value
            )

        except Exception as exc:
            result.success = False
            result.status = ProtocolExecutionStatus.FAILED.value
            result.error = f"{type(exc).__name__}: {exc}"

        finally:
            elapsed_ms = (
                time.perf_counter() - start
            ) * 1000.0

            if self.collect_metrics:
                result.execution_time_ms = elapsed_ms

        if result.success:
            state.last_successful_phase = phase.value

            if phase == ProtocolPhase.REGISTRATION:
                state.registered = True
                self.counters["registered_uavs"] += 1

            elif phase == ProtocolPhase.TICKETING:
                state.ticket_valid = True
                self.counters["ticketed_uavs"] += 1

            elif phase == ProtocolPhase.SESSION_ESTABLISHMENT:
                state.session_established = True
                state.session_terminated = False
                self.counters["established_sessions"] += 1

            elif phase == ProtocolPhase.SESSION_TERMINATION:
                state.session_established = False
                state.session_terminated = True
                state.ticket_valid = False
                self.counters["terminated_sessions"] += 1

        else:
            state.errors.append(
                result.error or f"{phase.value} failed."
            )

        self._record_phase_result(result)

        return result

    # ========================================================
    # PHASE-SPECIFIC METHODS
    # ========================================================

    def register_uav(
        self,
        uav_id: str,
        **kwargs: Any,
    ) -> ProtocolPhaseResult:

        return self.execute_phase(
            ProtocolPhase.REGISTRATION,
            uav_id,
            **kwargs,
        )

    def request_ticket(
        self,
        uav_id: str,
        **kwargs: Any,
    ) -> ProtocolPhaseResult:

        return self.execute_phase(
            ProtocolPhase.TICKETING,
            uav_id,
            **kwargs,
        )

    def establish_session(
        self,
        uav_id: str,
        **kwargs: Any,
    ) -> ProtocolPhaseResult:

        return self.execute_phase(
            ProtocolPhase.SESSION_ESTABLISHMENT,
            uav_id,
            **kwargs,
        )

    def terminate_session(
        self,
        uav_id: str,
        **kwargs: Any,
    ) -> ProtocolPhaseResult:

        return self.execute_phase(
            ProtocolPhase.SESSION_TERMINATION,
            uav_id,
            **kwargs,
        )

    # ========================================================
    # COMPLETE PROTOCOL CYCLE
    # ========================================================

    def execute_protocol_cycle(
        self,
        uav_id: str,
        terminate_after_session: bool = False,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """
        Execute registration, ticketing and session establishment.

        Termination is optional because an experiment may need
        to maintain sessions during its measurement interval.
        """

        self._ensure_initialized()

        if not isinstance(terminate_after_session, bool):
            raise ProtocolAdapterValidationError(
                "terminate_after_session must be boolean."
            )

        started = time.perf_counter()

        phases = [
            (
                ProtocolPhase.REGISTRATION,
                self.register_uav,
            ),
            (
                ProtocolPhase.TICKETING,
                self.request_ticket,
            ),
            (
                ProtocolPhase.SESSION_ESTABLISHMENT,
                self.establish_session,
            ),
        ]

        phase_results = []

        for phase, method in phases:
            result = method(uav_id, **kwargs)
            phase_results.append(result)

            if not result.success:
                if not self.continue_on_error:
                    raise ProtocolExecutionError(
                        result.error or f"{phase.value} failed."
                    )

                break

        state = self._get_uav_state(uav_id)

        if terminate_after_session and state.session_established:
            termination_result = self.terminate_session(uav_id)
            phase_results.append(termination_result)

        elapsed_ms = (
            time.perf_counter() - started
        ) * 1000.0

        if self.collect_metrics:
            self.metrics[
                "total_protocol_execution_ms"
            ].append(elapsed_ms)

        
        return {
            "uav_id": uav_id,
            "success": (
                len(phase_results) >= len(self.REQUIRED_PHASES)
                and all(result.success for result in phase_results)
            ),
            "execution_time_ms": elapsed_ms,
            "phases": [
                result.to_dict()
                for result in phase_results
            ],
            "state": state.to_dict(),
        }


    # ========================================================
    # REVOCATION
    # ========================================================

    def revoke_uav(
        self,
        uav_id: str,
        revocation_handler: Callable[..., Any],
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """
        Execute credential/key revocation through an injected
        revocation handler.

        The actual revocation operation remains in the protocol
        implementation.
        """

        self._ensure_initialized()

        state = self._get_uav_state(uav_id)

        if not callable(revocation_handler):
            raise ProtocolAdapterValidationError(
                "revocation_handler must be callable."
            )

        started = time.perf_counter()

        try:
            handler_result = revocation_handler(
                context=self.context,
                uav_id=uav_id,
                **kwargs,
            )

            success, output, error = self._normalize_output(
                handler_result
            )

        except Exception as exc:
            success = False
            output = {}
            error = f"{type(exc).__name__}: {exc}"

        elapsed_ms = (
            time.perf_counter() - started
        ) * 1000.0

        if success:
            state.revoked = True
            state.ticket_valid = False
            state.session_established = False
            state.session_terminated = True

            self.counters["revoked_uavs"] += 1

        else:
            state.errors.append(
                error or "Revocation failed."
            )

        return {
            "uav_id": uav_id,
            "success": success,
            "execution_time_ms": elapsed_ms,
            "error": error,
            "output": output,
        }

    # ========================================================
    # METRICS
    # ========================================================

    def get_metrics(self) -> Dict[str, Any]:
        """Return measured execution-time statistics."""

        output = {}

        for metric_name, values in self.metrics.items():
            if values:
                output[metric_name] = {
                    "sample_size": len(values),
                    "mean": sum(values) / len(values),
                    "minimum": min(values),
                    "maximum": max(values),
                    "total": sum(values),
                }
            else:
                output[metric_name] = {
                    "sample_size": 0,
                    "mean": None,
                    "minimum": None,
                    "maximum": None,
                    "total": None,
                }

        return output

    # ========================================================
    # SUMMARY
    # ========================================================

    def get_summary(self) -> Dict[str, Any]:
        """Return protocol execution statistics."""

        return {
            "initialized": self.initialized,
            "registered_handlers": [
                phase.value
                for phase in self.phase_handlers
            ],
            "registered_uav_count": sum(
                state.registered
                for state in self.uav_states.values()
            ),
            "active_session_count": sum(
                state.session_established
                for state in self.uav_states.values()
            ),
            "revoked_uav_count": sum(
                state.revoked
                for state in self.uav_states.values()
            ),
            "counters": dict(self.counters),
            "metrics": self.get_metrics(),
            "uav_states": {
                uav_id: state.to_dict()
                for uav_id, state in self.uav_states.items()
            },
            "execution_result_count": len(
                self.execution_results
            ),
        }

    def get_execution_results(
        self,
        uav_id: Optional[str] = None,
        phase: Optional[ProtocolPhase] = None,
    ) -> List[Dict[str, Any]]:
        """Return recorded phase executions with optional filters."""

        results = self.execution_results

        if uav_id is not None:
            results = [
                result for result in results
                if result.uav_id == uav_id
            ]

        if phase is not None:
            phase = ProtocolPhase(phase)

            results = [
                result for result in results
                if result.phase == phase.value
            ]

        return [
            result.to_dict()
            for result in results
        ]


def create_protocol_adapter(
    context: Any,
    phase_handlers: Optional[
        Mapping[ProtocolPhase, Callable[..., Any]]
    ] = None,
    collect_metrics: bool = True,
    continue_on_error: bool = True,
) -> ProtocolAdapter:
    """Factory for creating a SAR-Sec ProtocolAdapter."""

    return ProtocolAdapter(
        context=context,
        phase_handlers=phase_handlers,
        collect_metrics=collect_metrics,
        continue_on_error=continue_on_error,
    )
