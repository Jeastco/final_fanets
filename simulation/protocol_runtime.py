
"""
SAR-Sec FANET — Protocol Runtime Integration

Coordinates the existing registration, ticketing, session-establishment,
and session-termination implementations.

This runtime operates only within the offline simulation environment.
It does not communicate with physical UAVs or live wireless networks.

External protocol services are injected so that all simulated UAVs
share the same trust infrastructure.
"""

from __future__ import annotations

import logging
import threading
import time

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional

from protocol.phase1_registration.register_request import (
    RegistrationRequestBuilder,
)

from protocol.phase4_termination.session_termination import (
    TerminationReason,
)

from simulation.protocol_adapter import ProtocolPhase


logger = logging.getLogger(__name__)


class ProtocolRuntimeError(Exception):
    """Base exception for protocol runtime failures."""


class ProtocolRuntimeConfigurationError(ProtocolRuntimeError):
    """Raised when required runtime dependencies are missing."""


class ProtocolRuntimeExecutionError(ProtocolRuntimeError):
    """Raised when a protocol phase cannot be completed."""


@dataclass
class UAVRuntimeState:
    """Runtime state maintained for an individual simulated UAV."""

    uav_id: str

    registered: bool = False
    ticket_issued: bool = False
    session_established: bool = False
    terminated: bool = False

    certificate_data: Optional[bytes] = None
    registration_response: Any = None
    ticket: Any = None

    session_request: Any = None
    session_response: Any = None
    key_exchange_result: Any = None
    session_record: Any = None

    phase_results: Dict[str, Dict[str, Any]] = field(
        default_factory=dict
    )

    errors: list = field(default_factory=list)
    updated_at: float = field(default_factory=time.time)


class ProtocolRuntime:
    """
    Integrates the existing SAR-Sec protocol implementations.

    Required dependencies:
        authentication_server
        ticket_authority
        certificate_authority
        termination_manager
        uav_nodes
        certificate_data
        session_initiators
        session_responders

    Optional callbacks:
        ticket_factory:
            Creates an authorization ticket for a UAV.

        ticket_resolver:
            Resolves the ticket to use for a particular
            initiator/responder session.

    The runtime exposes phase handlers compatible with
    simulation.ProtocolAdapter.
    """

    def __init__(
        self,
        authentication_server: Any,
        ticket_authority: Any,
        certificate_authority: Any,
        termination_manager: Any,
        uav_nodes: Mapping[str, Any],
        certificate_data: Mapping[str, bytes],
        session_initiators: Mapping[str, Any],
        session_responders: Mapping[str, Any],
        responder_id: str = "GCS-001",
        responder_certificate: Optional[bytes] = None,
        ticket_factory: Optional[Callable[..., Any]] = None,
        ticket_resolver: Optional[Callable[..., Any]] = None,
        collect_metrics: bool = True,
    ) -> None:

        required = {
            "authentication_server": authentication_server,
            "ticket_authority": ticket_authority,
            "certificate_authority": certificate_authority,
            "termination_manager": termination_manager,
            "uav_nodes": uav_nodes,
            "certificate_data": certificate_data,
            "session_initiators": session_initiators,
            "session_responders": session_responders,
        }

        missing = [
            name
            for name, value in required.items()
            if value is None
        ]

        if missing:
            raise ProtocolRuntimeConfigurationError(
                "Missing runtime dependencies: "
                + ", ".join(missing)
            )

        if not responder_id or not responder_id.strip():
            raise ProtocolRuntimeConfigurationError(
                "A valid responder identity is required."
            )

        self.authentication_server = authentication_server
        self.ticket_authority = ticket_authority
        self.certificate_authority = certificate_authority
        self.termination_manager = termination_manager

        self.uav_nodes = dict(uav_nodes)
        self.certificate_data = dict(certificate_data)

        self.session_initiators = dict(session_initiators)
        self.session_responders = dict(session_responders)

        self.responder_id = responder_id.strip()
        self.responder_certificate = responder_certificate

        self.ticket_factory = ticket_factory
        self.ticket_resolver = ticket_resolver

        self.collect_metrics = bool(collect_metrics)

        self._states: Dict[str, UAVRuntimeState] = {}
        self._lock = threading.RLock()

        self._validate_dependencies()

        for uav_id in self.uav_nodes:
            self._states[uav_id] = UAVRuntimeState(
                uav_id=uav_id,
                certificate_data=self.certificate_data[uav_id],
            )

        logger.info(
            "ProtocolRuntime initialized for %d UAVs.",
            len(self.uav_nodes),
        )

    # ---------------------------------------------------------
    # CONFIGURATION VALIDATION
    # ---------------------------------------------------------

    def _validate_dependencies(self) -> None:

        if not self.uav_nodes:
            raise ProtocolRuntimeConfigurationError(
                "At least one UAV node is required."
            )

        if set(self.uav_nodes) != set(self.certificate_data):
            raise ProtocolRuntimeConfigurationError(
                "Every UAV must have exactly one certificate entry."
            )

        if set(self.uav_nodes) != set(self.session_initiators):
            raise ProtocolRuntimeConfigurationError(
                "Every UAV must have a SessionInitiator."
            )

        if self.responder_id not in self.session_responders:
            raise ProtocolRuntimeConfigurationError(
                f"No SessionResponder configured for "
                f"{self.responder_id}."
            )

        for uav_id, node in self.uav_nodes.items():

            if not hasattr(node, "get_identity"):
                raise ProtocolRuntimeConfigurationError(
                    f"{uav_id} does not expose get_identity()."
                )

            if node.get_identity() != uav_id:
                raise ProtocolRuntimeConfigurationError(
                    f"UAV identity mismatch for {uav_id}."
                )

            certificate = self.certificate_data[uav_id]

            if not isinstance(certificate, (bytes, str)):
                raise ProtocolRuntimeConfigurationError(
                    f"Invalid certificate data for {uav_id}."
                )

    # ---------------------------------------------------------
    # STATE MANAGEMENT
    # ---------------------------------------------------------

    def get_state(self, uav_id: str) -> UAVRuntimeState:

        with self._lock:

            if uav_id not in self._states:
                raise ProtocolRuntimeExecutionError(
                    f"Unknown UAV: {uav_id}"
                )

            return self._states[uav_id]

    def get_all_states(self) -> Dict[str, UAVRuntimeState]:

        with self._lock:
            return dict(self._states)

    def _record_phase(
        self,
        uav_id: str,
        phase: str,
        success: bool,
        output: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
        execution_time_ms: float = 0.0,
    ) -> Dict[str, Any]:

        result = {
            "success": bool(success),
            "phase": phase,
            "uav_id": uav_id,
            "execution_time_ms": execution_time_ms,
            "output": output or {},
            "error": error,
            "timestamp": time.time(),
        }

        with self._lock:

            state = self.get_state(uav_id)

            state.phase_results[phase] = result
            state.updated_at = time.time()

            if error:
                state.errors.append({
                    "phase": phase,
                    "error": error,
                    "timestamp": time.time(),
                })

        return result

    @staticmethod
    def _require_success(response: Any, operation: str) -> None:
        """
        Require an explicit approval indicator.

        The method intentionally does not interpret an arbitrary
        response object as successful.
        """

        if isinstance(response, dict):

            for field_name in (
                "approved",
                "accepted",
                "success",
            ):

                if field_name in response:

                    if response[field_name] is True:
                        return

                    raise ProtocolRuntimeExecutionError(
                        f"{operation} was rejected."
                    )

            raise ProtocolRuntimeExecutionError(
                f"{operation} returned no explicit approval field."
            )

        for field_name in (
            "approved",
            "accepted",
            "success",
        ):

            if hasattr(response, field_name):

                if getattr(response, field_name) is True:
                    return

                raise ProtocolRuntimeExecutionError(
                    f"{operation} was rejected."
                )

        raise ProtocolRuntimeExecutionError(
            f"{operation} returned an unrecognised response."
        )

    # ---------------------------------------------------------
    # PHASE 1 — REGISTRATION
    # ---------------------------------------------------------

    def register_uav(
        self,
        context: Any,
        uav_id: str,
        **kwargs: Any,
    ) -> Dict[str, Any]:

        started = time.perf_counter()

        try:

            state = self.get_state(uav_id)
            node = self.uav_nodes[uav_id]

            if state.registered:
                raise ProtocolRuntimeExecutionError(
                    f"{uav_id} is already registered."
                )

            certificate = state.certificate_data

            if not certificate:
                raise ProtocolRuntimeExecutionError(
                    f"{uav_id} has no CA-issued certificate."
                )

            builder = RegistrationRequestBuilder(node)

            request = builder.create_request()

            response = self.authentication_server.process_registration(
                request=request,
                certificate_data=certificate,
            )

            self._require_success(
                response,
                "UAV registration",
            )

            state.registration_response = response
            state.registered = True

            elapsed = (
                time.perf_counter() - started
            ) * 1000.0

            return self._record_phase(
                uav_id,
                "REGISTRATION",
                True,
                {
                    "identity_id": uav_id,
                    "request_id": getattr(
                        request,
                        "request_id",
                        None,
                    ),
                    "registration_response": (
                        response.to_dict()
                        if hasattr(response, "to_dict")
                        else str(type(response).__name__)
                    ),
                },
                execution_time_ms=elapsed,
            )

        except Exception as exc:

            elapsed = (
                time.perf_counter() - started
            ) * 1000.0

            logger.exception(
                "Registration failed for %s.",
                uav_id,
            )

            return self._record_phase(
                uav_id,
                "REGISTRATION",
                False,
                error=str(exc),
                execution_time_ms=elapsed,
            )

    # ---------------------------------------------------------
    # PHASE 2 — TICKETING
    # ---------------------------------------------------------

    def issue_ticket(
        self,
        context: Any,
        uav_id: str,
        **kwargs: Any,
    ) -> Dict[str, Any]:

        started = time.perf_counter()

        try:

            state = self.get_state(uav_id)

            if not state.registered:
                raise ProtocolRuntimeExecutionError(
                    f"{uav_id} must register before ticketing."
                )

            if state.ticket_issued:
                raise ProtocolRuntimeExecutionError(
                    f"{uav_id} already has an issued ticket."
                )

            if self.ticket_factory is not None:

                ticket = self.ticket_factory(
                    uav_id=uav_id,
                    certificate_data=state.certificate_data,
                    ticket_authority=self.ticket_authority,
                    authentication_server=self.authentication_server,
                    **kwargs,
                )

            else:

                ticket = self.ticket_authority.issue_ticket(
                    identity_id=uav_id,
                    certificate_data=state.certificate_data,
                    permissions=kwargs.get("permissions"),
                    metadata=kwargs.get("metadata"),
                )

            if not isinstance(ticket, dict) or not ticket:
                raise ProtocolRuntimeExecutionError(
                    "Ticket Authority returned an invalid ticket."
                )

            state.ticket = ticket
            state.ticket_issued = True

            elapsed = (
                time.perf_counter() - started
            ) * 1000.0

            return self._record_phase(
                uav_id,
                "TICKETING",
                True,
                {
                    "identity_id": uav_id,
                    "ticket_id": ticket.get("ticket_id"),
                    "ticket_issued": True,
                },
                execution_time_ms=elapsed,
            )

        except Exception as exc:

            elapsed = (
                time.perf_counter() - started
            ) * 1000.0

            logger.exception(
                "Ticket issuance failed for %s.",
                uav_id,
            )

            return self._record_phase(
                uav_id,
                "TICKETING",
                False,
                error=str(exc),
                execution_time_ms=elapsed,
            )

    # ---------------------------------------------------------
    # PHASE 3 — SESSION ESTABLISHMENT
    # ---------------------------------------------------------

    def establish_session(
        self,
        context: Any,
        uav_id: str,
        **kwargs: Any,
    ) -> Dict[str, Any]:

        started = time.perf_counter()

        try:

            state = self.get_state(uav_id)

            if not state.registered:
                raise ProtocolRuntimeExecutionError(
                    "Registration is required before session establishment."
                )

            if not state.ticket_issued:
                raise ProtocolRuntimeExecutionError(
                    "Ticket issuance is required before session establishment."
                )

            if state.session_established:
                raise ProtocolRuntimeExecutionError(
                    "A session is already established."
                )

            initiator = self.session_initiators[uav_id]
            responder = self.session_responders[self.responder_id]

            responder_certificate = (
                kwargs.get("responder_certificate")
                or self.responder_certificate
            )

            initiator_certificate = state.certificate_data

            if not responder_certificate:
                raise ProtocolRuntimeConfigurationError(
                    "Responder certificate is required."
                )

            if self.ticket_resolver is not None:

                ticket = self.ticket_resolver(
                    uav_id=uav_id,
                    responder_id=self.responder_id,
                    issued_ticket=state.ticket,
                    ticket_authority=self.ticket_authority,
                )

            else:

                ticket = kwargs.get("session_ticket")

                if ticket is None:
                    raise ProtocolRuntimeConfigurationError(
                        "A session ticket resolver or explicit "
                        "session_ticket is required. The ticket "
                        "must satisfy both session participants' "
                        "identity and authorization checks."
                    )

            request = initiator.initiate_session(
                responder_id=self.responder_id,
                ticket=ticket,
                responder_certificate=responder_certificate,
            )

            response, key_exchange_result = (
                responder.process_session_request(
                    request=request,
                    initiator_certificate=initiator_certificate,
                    authorization_ticket=ticket,
                )
            )

            initiator_result = initiator.process_response(
                response=response,
                responder_certificate=responder_certificate,
            )

            session_id = request.session_id

            initiator.activate_session(session_id)
            responder.activate_session(session_id)

            session_record = initiator.get_session(session_id)

            if session_record is None:
                raise ProtocolRuntimeExecutionError(
                    "Initiator did not retain the established session."
                )

            state.session_request = request
            state.session_response = response
            state.key_exchange_result = initiator_result
            state.session_record = session_record
            state.session_established = True

            elapsed = (
                time.perf_counter() - started
            ) * 1000.0

            return self._record_phase(
                uav_id,
                "SESSION_ESTABLISHMENT",
                True,
                {
                    "session_id": session_id,
                    "initiator_id": uav_id,
                    "responder_id": self.responder_id,
                    "session_established": True,
                },
                execution_time_ms=elapsed,
            )

        except Exception as exc:

            elapsed = (
                time.perf_counter() - started
            ) * 1000.0

            logger.exception(
                "Session establishment failed for %s.",
                uav_id,
            )

            return self._record_phase(
                uav_id,
                "SESSION_ESTABLISHMENT",
                False,
                error=str(exc),
                execution_time_ms=elapsed,
            )

    # ---------------------------------------------------------
    # PHASE 4 — SESSION TERMINATION
    # ---------------------------------------------------------

    def terminate_session(
        self,
        context: Any,
        uav_id: str,
        **kwargs: Any,
    ) -> Dict[str, Any]:

        started = time.perf_counter()

        try:

            state = self.get_state(uav_id)

            if not state.session_established:
                raise ProtocolRuntimeExecutionError(
                    "No established session is available for termination."
                )

            if state.terminated:
                raise ProtocolRuntimeExecutionError(
                    "Session has already been terminated."
                )

            reason = kwargs.get(
                "reason",
                TerminationReason.NORMAL,
            )

            if isinstance(reason, str):
                try:
                    reason = TerminationReason[reason.upper()]
                except KeyError as exc:
                    raise ProtocolRuntimeExecutionError(
                        f"Unsupported termination reason: {reason}"
                    ) from exc

            session_record = state.session_record

            termination_record = (
                self.termination_manager.terminate_session(
                    session=session_record,
                    reason=reason,
                    secure_channel=kwargs.get("secure_channel"),
                    session_key_id=kwargs.get("session_key_id"),
                    certificate_data=state.certificate_data,
                )
            )

            state.session_initiator_record = (
                termination_record
            )

            # Keep the responder's local session state consistent.
            responder = self.session_responders[self.responder_id]

            responder.terminate_session(
                session_record.session_id
            )

            state.session_established = False
            state.terminated = True

            elapsed = (
                time.perf_counter() - started
            ) * 1000.0

            return self._record_phase(
                uav_id,
                "SESSION_TERMINATION",
                True,
                {
                    "session_id": session_record.session_id,
                    "termination_status": getattr(
                        getattr(termination_record, "status", None),
                        "value",
                        str(getattr(termination_record, "status", None)),
                    ),
                    "terminated": True,
                },
                execution_time_ms=elapsed,
            )

        except Exception as exc:

            elapsed = (
                time.perf_counter() - started
            ) * 1000.0

            logger.exception(
                "Session termination failed for %s.",
                uav_id,
            )

            return self._record_phase(
                uav_id,
                "SESSION_TERMINATION",
                False,
                error=str(exc),
                execution_time_ms=elapsed,
            )

    # ---------------------------------------------------------
    # PROTOCOL ADAPTER INTEGRATION
    # ---------------------------------------------------------

    def get_phase_handlers(self) -> Dict[ProtocolPhase, Callable]:

        return {
            ProtocolPhase.REGISTRATION: self.register_uav,
            ProtocolPhase.TICKETING: self.issue_ticket,
            ProtocolPhase.SESSION_ESTABLISHMENT: self.establish_session,
            ProtocolPhase.SESSION_TERMINATION: self.terminate_session,
        }

    def create_protocol_adapter(
        self,
        context: Any,
        continue_on_error: bool = True,
    ):

        from simulation.protocol_adapter import ProtocolAdapter

        adapter = ProtocolAdapter(
            context=context,
            phase_handlers=self.get_phase_handlers(),
            collect_metrics=self.collect_metrics,
            continue_on_error=continue_on_error,
        )

        adapter.initialize()

        return adapter

    # ---------------------------------------------------------
    # REPORTING
    # ---------------------------------------------------------

    def get_summary(self) -> Dict[str, Any]:

        with self._lock:

            states = list(self._states.values())

            return {
                "total_uavs": len(states),
                "registered": sum(
                    state.registered for state in states
                ),
                "ticketed": sum(
                    state.ticket_issued for state in states
                ),
                "sessions_established": sum(
                    state.session_established for state in states
                ),
                "terminated": sum(
                    state.terminated for state in states
                ),
                "failed_phases": sum(
                    1
                    for state in states
                    for result in state.phase_results.values()
                    if not result["success"]
                ),
                "uavs": {
                    state.uav_id: {
                        "registered": state.registered,
                        "ticket_issued": state.ticket_issued,
                        "session_established": state.session_established,
                        "terminated": state.terminated,
                        "phase_results": state.phase_results,
                        "errors": list(state.errors),
                    }
                    for state in states
                },
            }
