"""
SAR-Sec FANET - Discrete Event Scheduler
=======================================

Deterministic discrete-event scheduler for SAR-Sec.

Features:
- Simulated-time event execution
- Deterministic event ordering
- Event priorities
- Recurring events
- Event cancellation
- Thread-safe scheduling
- Controlled stopping
- Optional real-time execution
- Optional internal event logging
- Event execution statistics

The scheduler does not:
- Generate real network traffic
- Execute real attacks
- Perform cryptographic operations
- Calculate network metrics

Those responsibilities belong to their respective modules.
"""

from __future__ import annotations

import heapq
import itertools
import math
import threading

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

from simulation.simulation_context import (
    SimulationContext,
    SimulationStatus,
)


# ============================================================
# EXCEPTIONS
# ============================================================

class EventSchedulerError(RuntimeError):
    """Base exception for scheduler operations."""


class EventValidationError(ValueError):
    """Raised when event configuration is invalid."""


# ============================================================
# EVENT STATUS
# ============================================================

class EventStatus(str, Enum):

    PENDING = "PENDING"
    EXECUTING = "EXECUTING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


# ============================================================
# SCHEDULED EVENT
# ============================================================

@dataclass(order=True)
class ScheduledEvent:
    """
    Events are ordered by:

    1. Execution time
    2. Priority
    3. Insertion sequence

    Lower priority numbers execute first.
    """

    execution_time: float
    priority: int
    sequence: int

    event_id: str = field(compare=False)
    event_type: str = field(compare=False)

    callback: Callable[..., Any] = field(
        compare=False,
        repr=False,
    )

    description: str = field(
        default="",
        compare=False,
    )

    metadata: Dict[str, Any] = field(
        default_factory=dict,
        compare=False,
    )

    status: EventStatus = field(
        default=EventStatus.PENDING,
        compare=False,
    )

    result: Any = field(
        default=None,
        compare=False,
    )

    error: Optional[str] = field(
        default=None,
        compare=False,
    )

    def to_dict(self) -> Dict[str, Any]:

        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "execution_time": self.execution_time,
            "priority": self.priority,
            "sequence": self.sequence,
            "description": self.description,
            "metadata": dict(self.metadata),
            "status": self.status.value,
            "error": self.error,
        }


# ============================================================
# EVENT SCHEDULER
# ============================================================

class EventScheduler:
    """
    Deterministic SAR-Sec simulation scheduler.

    One scheduler instance belongs to one simulation mission.

    Example:

        scheduler = EventScheduler(
            context=context,
            simulation_duration_seconds=300,
        )

        scheduler.schedule_event(
            event_type="NETWORK_UPDATE",
            execution_time=1.0,
            callback=network_callback,
        )

        scheduler.run()
    """

    def __init__(
        self,
        context: SimulationContext,
        simulation_duration_seconds: float = 300.0,
        realtime: bool = False,
        log_internal_events: bool = False,
    ) -> None:

        if not isinstance(context, SimulationContext):
            raise EventValidationError(
                "context must be a SimulationContext instance."
            )

        self._validate_positive_number(
            simulation_duration_seconds,
            "simulation_duration_seconds",
        )

        if not isinstance(realtime, bool):
            raise EventValidationError(
                "realtime must be a boolean."
            )

        if not isinstance(log_internal_events, bool):
            raise EventValidationError(
                "log_internal_events must be a boolean."
            )

        self.context = context

        self.simulation_duration_seconds = float(
            simulation_duration_seconds
        )

        self.realtime = realtime
        self.log_internal_events = log_internal_events

        # Priority queue
        self._queue: List[ScheduledEvent] = []

        # All scheduled events
        self._events: Dict[str, ScheduledEvent] = {}

        # Deterministic insertion order
        self._sequence = itertools.count()

        # Thread safety
        self._lock = threading.RLock()

        # Stop control
        self._stop_event = threading.Event()
        self._stop_requested = False

        # Execution state
        self._running = False
        self._has_run = False

        # Execution records
        self.execution_log: List[
            Dict[str, Any]
        ] = []


    # ========================================================
    # VALIDATION
    # ========================================================

    @staticmethod
    def _validate_positive_number(
        value: float,
        name: str,
    ) -> None:

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value <= 0
        ):
            raise EventValidationError(
                f"{name} must be a positive finite number."
            )


    @staticmethod
    def _validate_time(
        value: float,
        name: str,
    ) -> float:

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise EventValidationError(
                f"{name} must be a finite number."
            )

        return float(value)


    @staticmethod
    def _validate_priority(
        priority: int,
    ) -> None:

        if (
            isinstance(priority, bool)
            or not isinstance(priority, int)
        ):
            raise EventValidationError(
                "priority must be an integer."
            )


    # ========================================================
    # INTERNAL LOGGING
    # ========================================================

    def _record_internal_event(
        self,
        event_type: str,
        description: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Record scheduler diagnostics only when enabled.

        This prevents thousands of unnecessary scheduler
        messages from filling mission event logs.
        """

        if not self.log_internal_events:
            return

        self.context.record_event(
            event_type=event_type,
            description=description,
            source_id="EventScheduler",
            metadata=dict(metadata or {}),
        )


    # ========================================================
    # SCHEDULE EVENT
    # ========================================================

    def schedule_event(
        self,
        event_type: str,
        execution_time: float,
        callback: Callable[..., Any],
        description: str = "",
        priority: int = 10,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Schedule one event at a specified simulation time.

        Callback signature:

            callback(context, event)

        Returns:
            Event identifier.
        """

        if not isinstance(event_type, str):
            raise EventValidationError(
                "event_type must be a string."
            )

        event_type = event_type.strip()

        if not event_type:
            raise EventValidationError(
                "event_type must not be empty."
            )

        execution_time = self._validate_time(
            execution_time,
            "execution_time",
        )

        self._validate_priority(priority)

        if not callable(callback):
            raise EventValidationError(
                "callback must be callable."
            )

        if metadata is not None and not isinstance(
            metadata,
            dict,
        ):
            raise EventValidationError(
                "metadata must be a dictionary."
            )

        with self._lock:

            if self._stop_requested:
                raise EventSchedulerError(
                    "Cannot schedule events after stop was requested."
                )

            if self._has_run and not self._running:
                raise EventSchedulerError(
                    "This scheduler has already completed execution."
                )

            current_time = float(
                self.context.current_time_seconds
            )

            if execution_time < current_time:
                raise EventValidationError(
                    "Cannot schedule an event in the past."
                )

            if execution_time > self.simulation_duration_seconds:
                raise EventValidationError(
                    "Event exceeds simulation duration."
                )

            sequence = next(self._sequence)

            event_id = f"EVT-{sequence:06d}"

            event = ScheduledEvent(
                execution_time=execution_time,
                priority=priority,
                sequence=sequence,
                event_id=event_id,
                event_type=event_type,
                callback=callback,
                description=description,
                metadata=dict(metadata or {}),
            )

            heapq.heappush(
                self._queue,
                event,
            )

            self._events[event_id] = event

        self._record_internal_event(
            event_type="EVENT_SCHEDULED",
            description=f"Scheduled {event_type}.",
            metadata={
                "scheduled_event_id": event_id,
                "execution_time": execution_time,
                "priority": priority,
            },
        )

        return event_id


    # ========================================================
    # RECURRING EVENTS
    # ========================================================

    def schedule_recurring_event(
        self,
        event_type: str,
        start_time: float,
        interval_seconds: float,
        callback: Callable[..., Any],
        repetitions: int,
        description: str = "",
        priority: int = 10,
    ) -> List[str]:
        """
        Schedule a finite sequence of recurring events.

        Example:
            start_time = 1
            interval_seconds = 1
            repetitions = 300

        Produces events at:
            1, 2, 3, ..., 300 seconds.
        """

        start_time = self._validate_time(
            start_time,
            "start_time",
        )

        self._validate_positive_number(
            interval_seconds,
            "interval_seconds",
        )

        if (
            isinstance(repetitions, bool)
            or not isinstance(repetitions, int)
            or repetitions <= 0
        ):
            raise EventValidationError(
                "repetitions must be a positive integer."
            )

        interval_seconds = float(
            interval_seconds
        )

        final_time = (
            start_time
            + (repetitions - 1) * interval_seconds
        )

        if final_time > self.simulation_duration_seconds:
            raise EventValidationError(
                "Recurring events exceed simulation duration."
            )

        event_ids: List[str] = []

        for index in range(repetitions):

            event_time = (
                start_time
                + index * interval_seconds
            )

            event_id = self.schedule_event(
                event_type=event_type,
                execution_time=event_time,
                callback=callback,
                description=description,
                priority=priority,
                metadata={
                    "recurring": True,
                    "occurrence": index + 1,
                    "total_occurrences": repetitions,
                },
            )

            event_ids.append(event_id)

        return event_ids


    # ========================================================
    # CANCEL EVENT
    # ========================================================

    def cancel_event(
        self,
        event_id: str,
    ) -> bool:
        """
        Cancel one pending event.

        Cancelled events remain in the heap until encountered,
        but their callbacks will never execute.
        """

        with self._lock:

            event = self._events.get(event_id)

            if event is None:
                raise EventValidationError(
                    f"Unknown event: {event_id}"
                )

            if event.status != EventStatus.PENDING:
                return False

            event.status = EventStatus.CANCELLED

        self._record_internal_event(
            event_type="EVENT_CANCELLED",
            description=f"Cancelled {event.event_type}.",
            metadata={
                "scheduled_event_id": event_id
            },
        )

        return True


    # ========================================================
    # STOP
    # ========================================================

    def request_stop(self) -> None:
        """
        Request controlled scheduler termination.

        This can be called from the Tkinter controller thread.
        """

        with self._lock:
            self._stop_requested = True

        self._stop_event.set()


    @property
    def stop_requested(self) -> bool:

        return self._stop_event.is_set()


    @property
    def is_running(self) -> bool:

        with self._lock:
            return self._running


    # ========================================================
    # RUN SCHEDULER
    # ========================================================

    def run(
        self,
        until_seconds: Optional[float] = None,
        continue_on_error: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Execute events in deterministic chronological order.

        Simulation time advances according to scheduled events.

        realtime=False:
            No artificial wall-clock waiting.

        realtime=True:
            Wait approximately the simulated time difference
            between events.

        A scheduler instance is intended for one mission run.
        """

        if not isinstance(continue_on_error, bool):
            raise EventValidationError(
                "continue_on_error must be boolean."
            )

        end_time = (
            self.simulation_duration_seconds
            if until_seconds is None
            else self._validate_time(
                until_seconds,
                "until_seconds",
            )
        )

        with self._lock:

            if self._running:
                raise EventSchedulerError(
                    "Scheduler is already running."
                )

            if self._has_run:
                raise EventSchedulerError(
                    "Scheduler instances are single-use."
                )

            if self.context.status != SimulationStatus.RUNNING:
                raise EventSchedulerError(
                    "Simulation context must be RUNNING."
                )

            current_time = float(
                self.context.current_time_seconds
            )

            if not (
                current_time
                <= end_time
                <= self.simulation_duration_seconds
            ):
                raise EventValidationError(
                    "Invalid scheduler end time."
                )

            self._running = True
            self._has_run = True

        try:

            while not self.stop_requested:

                # --------------------------------------------
                # Get next event safely
                # --------------------------------------------

                with self._lock:

                    if not self._queue:
                        break

                    event = heapq.heappop(
                        self._queue
                    )

                    if event.status == EventStatus.CANCELLED:
                        continue

                    if event.execution_time > end_time:

                        heapq.heappush(
                            self._queue,
                            event,
                        )

                        break

                # --------------------------------------------
                # Advance simulation clock
                # --------------------------------------------

                elapsed = (
                    event.execution_time
                    - self.context.current_time_seconds
                )

                if elapsed < -1e-9:
                    raise EventSchedulerError(
                        "Scheduler encountered an event in the past."
                    )

                elapsed = max(0.0, elapsed)

                if elapsed > 0:

                    if (
                        self.realtime
                        and self._stop_event.wait(elapsed)
                    ):
                        break

                    if self.stop_requested:
                        break

                    self.context.advance_time(
                        elapsed
                    )

                # --------------------------------------------
                # Execute event
                # --------------------------------------------

                if self.stop_requested:
                    break

                self._execute_event(
                    event,
                    continue_on_error,
                )

            # ------------------------------------------------
            # Advance to requested simulation endpoint
            # ------------------------------------------------

            if (
                not self.stop_requested
                and self.context.current_time_seconds < end_time
            ):

                remaining = (
                    end_time
                    - self.context.current_time_seconds
                )

                if (
                    self.realtime
                    and self._stop_event.wait(remaining)
                ):
                    self.request_stop()

                if not self.stop_requested:

                    self.context.advance_time(
                        remaining
                    )

        finally:

            with self._lock:
                self._running = False

        return list(
            self.execution_log
        )


    # ========================================================
    # EXECUTE ONE EVENT
    # ========================================================

    def _execute_event(
        self,
        event: ScheduledEvent,
        continue_on_error: bool,
    ) -> None:
        """
        Execute an event callback.

        Callback receives:
            SimulationContext
            ScheduledEvent
        """

        with self._lock:
            event.status = EventStatus.EXECUTING

        self._record_internal_event(
            event_type="EVENT_EXECUTION_STARTED",
            description=f"Executing {event.event_type}.",
            metadata={
                "scheduled_event_id": event.event_id
            },
        )

        try:

            result = event.callback(
                self.context,
                event,
            )

            with self._lock:

                event.result = result
                event.status = EventStatus.COMPLETED

                self.execution_log.append({
                    "event_id": event.event_id,
                    "event_type": event.event_type,
                    "execution_time":
                        self.context.current_time_seconds,
                    "status": event.status.value,
                    "result": result,
                })

            self._record_internal_event(
                event_type="EVENT_EXECUTION_COMPLETED",
                description=f"Completed {event.event_type}.",
                metadata={
                    "scheduled_event_id": event.event_id
                },
            )

        except Exception as exc:

            with self._lock:

                event.status = EventStatus.FAILED
                event.error = str(exc)

                self.execution_log.append({
                    "event_id": event.event_id,
                    "event_type": event.event_type,
                    "execution_time":
                        self.context.current_time_seconds,
                    "status": event.status.value,
                    "error": event.error,
                })

            self.context.record_error(
                component="event_scheduler",
                message=(
                    f"{event.event_type} failed: {exc}"
                ),
            )

            if not continue_on_error:

                raise EventSchedulerError(
                    f"Event {event.event_id} failed: {exc}"
                ) from exc


    # ========================================================
    # PENDING EVENTS
    # ========================================================

    def get_pending_events(
        self,
    ) -> List[Dict[str, Any]]:

        with self._lock:

            pending = [
                event
                for event in self._queue
                if event.status == EventStatus.PENDING
            ]

            return [
                event.to_dict()
                for event in sorted(pending)
            ]


    # ========================================================
    # EVENT LOOKUP
    # ========================================================

    def get_event(
        self,
        event_id: str,
    ) -> Dict[str, Any]:

        with self._lock:

            event = self._events.get(
                event_id
            )

            if event is None:
                raise EventValidationError(
                    f"Unknown event: {event_id}"
                )

            return event.to_dict()


    # ========================================================
    # SUMMARY
    # ========================================================

    def get_summary(
        self,
    ) -> Dict[str, Any]:
        """
        Return scheduler statistics for the simulation engine.
        """

        with self._lock:

            statuses = {
                status.value: sum(
                    event.status == status
                    for event in self._events.values()
                )
                for status in EventStatus
            }

            return {
                "total_events": len(self._events),

                "statuses": statuses,

                "executed_events": len(
                    self.execution_log
                ),

                "current_simulation_time":
                    self.context.current_time_seconds,

                "simulation_duration_seconds":
                    self.simulation_duration_seconds,

                "pending_events": sum(
                    event.status == EventStatus.PENDING
                    for event in self._queue
                ),

                "stop_requested":
                    self._stop_requested,

                "running":
                    self._running,

                "realtime":
                    self.realtime,
            }


# ============================================================
# END OF MODULE
# ============================================================