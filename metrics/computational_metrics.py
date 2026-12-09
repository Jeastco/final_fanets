
"""
SAR-Sec FANET — Computational Metrics

Measures computational overhead associated with SAR-Sec
protocol operations during controlled simulations.

Measurements use Python's high-resolution monotonic timer.

The module supports:
- Individual operation timing.
- Per-UAV measurements.
- Per-protocol-phase measurements.
- Repeated operation measurements.
- Statistical summaries.
- Integration with MetricsCollector.

Execution-time measurements represent observed software
processing time, not processor instruction counts or CPU
energy consumption.
"""

from __future__ import annotations

import math
import statistics
import threading
import time

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, TypeVar

from .metrics_collector import (
    MetricsCollector,
    MetricsCollectorError,
)


T = TypeVar("T")


class ComputationalMetricsError(Exception):
    """Base exception for computational metric errors."""


class ComputationalMeasurementError(
    ComputationalMetricsError
):
    """Raised when a computational measurement is invalid."""


@dataclass
class ComputationalMeasurement:
    """Stores one protocol operation timing observation."""

    operation: str
    execution_time_ms: float

    uav_id: Optional[str] = None
    phase: Optional[str] = None
    success: bool = True

    timestamp: float = field(default_factory=time.time)

    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "operation": self.operation,
            "execution_time_ms": self.execution_time_ms,
            "uav_id": self.uav_id,
            "phase": self.phase,
            "success": self.success,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


class ComputationalMetrics:
    """
    Measures execution time for SAR-Sec operations.

    An optional MetricsCollector receives each completed
    computational measurement.
    """

    def __init__(
        self,
        collector: Optional[MetricsCollector] = None,
    ) -> None:

        if collector is not None and not isinstance(
            collector, MetricsCollector
        ):
            raise TypeError(
                "collector must be a MetricsCollector instance."
            )

        self.collector = collector

        self.measurements: List[
            ComputationalMeasurement
        ] = []

        self._active_timers: Dict[str, int] = {}

        self._lock = threading.RLock()

    # --------------------------------------------------------
    # VALIDATION
    # --------------------------------------------------------

    @staticmethod
    def _validate_operation(operation: str) -> str:

        if not isinstance(operation, str):
            raise ComputationalMeasurementError(
                "Operation name must be a string."
            )

        operation = operation.strip()

        if not operation:
            raise ComputationalMeasurementError(
                "Operation name cannot be empty."
            )

        return operation

    @staticmethod
    def _validate_execution_time(
        execution_time_ms: float,
    ) -> float:

        if isinstance(execution_time_ms, bool):
            raise ComputationalMeasurementError(
                "Execution time must be numeric."
            )

        try:
            value = float(execution_time_ms)
        except (TypeError, ValueError) as exc:
            raise ComputationalMeasurementError(
                "Execution time must be numeric."
            ) from exc

        if not math.isfinite(value) or value < 0:
            raise ComputationalMeasurementError(
                "Execution time must be finite and non-negative."
            )

        return value

    # --------------------------------------------------------
    # TIMER MANAGEMENT
    # --------------------------------------------------------

    def start_timer(self, operation_id: str) -> None:
        """
        Start timing an operation.

        operation_id must uniquely identify an active timer.
        """

        if not isinstance(operation_id, str) or not operation_id:
            raise ComputationalMeasurementError(
                "operation_id must be a non-empty string."
            )

        with self._lock:

            if operation_id in self._active_timers:
                raise ComputationalMetricsError(
                    f"Timer already active: {operation_id}"
                )

            self._active_timers[operation_id] = (
                time.perf_counter_ns()
            )

    def stop_timer(
        self,
        operation_id: str,
        *,
        operation: Optional[str] = None,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        success: bool = True,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> ComputationalMeasurement:
        """Stop a timer and record its elapsed duration."""

        with self._lock:

            if operation_id not in self._active_timers:
                raise ComputationalMetricsError(
                    f"No active timer found: {operation_id}"
                )

            started_ns = self._active_timers.pop(operation_id)

        elapsed_ns = time.perf_counter_ns() - started_ns

        elapsed_ms = elapsed_ns / 1_000_000

        return self.record_duration(
            operation=operation or operation_id,
            execution_time_ms=elapsed_ms,
            uav_id=uav_id,
            phase=phase,
            success=success,
            metadata=metadata,
        )

    # --------------------------------------------------------
    # RECORD MEASUREMENT
    # --------------------------------------------------------

    def record_duration(
        self,
        operation: str,
        execution_time_ms: float,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        success: bool = True,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> ComputationalMeasurement:

        operation = self._validate_operation(operation)

        execution_time_ms = self._validate_execution_time(
            execution_time_ms
        )

        if not isinstance(success, bool):
            raise ComputationalMeasurementError(
                "success must be a boolean."
            )

        measurement = ComputationalMeasurement(
            operation=operation,
            execution_time_ms=execution_time_ms,
            uav_id=uav_id,
            phase=phase,
            success=success,
            metadata=dict(metadata or {}),
        )

        # Forward to the central metrics collector.
        if self.collector is not None:

            try:
                self.collector.record_computational_overhead(
                    execution_time_ms,
                    uav_id=uav_id,
                    phase=phase,
                    metadata={
                        "operation": operation,
                        "success": success,
                        **dict(metadata or {}),
                    },
                )

            except MetricsCollectorError as exc:
                raise ComputationalMetricsError(
                    f"Central metric collection failed: {exc}"
                ) from exc

        with self._lock:
            self.measurements.append(measurement)

        return measurement

    # --------------------------------------------------------
    # MEASURE CALLABLE
    # --------------------------------------------------------

    def measure_callable(
        self,
        operation: str,
        function: Callable[..., T],
        *args: Any,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> T:
        """
        Execute a callable and measure its elapsed duration.

        The original function result is returned.
        Exceptions are propagated after recording a failed
        operation measurement.
        """

        operation = self._validate_operation(operation)

        if not callable(function):
            raise ComputationalMeasurementError(
                "function must be callable."
            )

        started_ns = time.perf_counter_ns()

        try:
            result = function(*args, **kwargs)

        except Exception as exc:

            elapsed_ms = (
                time.perf_counter_ns() - started_ns
            ) / 1_000_000

            self.record_duration(
                operation,
                elapsed_ms,
                uav_id=uav_id,
                phase=phase,
                success=False,
                metadata={
                    **dict(metadata or {}),
                    "exception_type": type(exc).__name__,
                },
            )

            raise

        elapsed_ms = (
            time.perf_counter_ns() - started_ns
        ) / 1_000_000

        self.record_duration(
            operation,
            elapsed_ms,
            uav_id=uav_id,
            phase=phase,
            success=True,
            metadata=metadata,
        )

        return result

    # --------------------------------------------------------
    # RETRIEVAL
    # --------------------------------------------------------

    def get_measurements(
        self,
        operation: Optional[str] = None,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
    ) -> List[ComputationalMeasurement]:

        with self._lock:
            results = list(self.measurements)

        if operation is not None:
            results = [
                item for item in results
                if item.operation == operation
            ]

        if uav_id is not None:
            results = [
                item for item in results
                if item.uav_id == uav_id
            ]

        if phase is not None:
            results = [
                item for item in results
                if item.phase == phase
            ]

        return results

    # --------------------------------------------------------
    # STATISTICAL SUMMARY
    # --------------------------------------------------------

    @staticmethod
    def _calculate_statistics(
        values: List[float],
    ) -> Dict[str, Any]:

        if not values:
            return {
                "count": 0,
                "mean_ms": None,
                "median_ms": None,
                "minimum_ms": None,
                "maximum_ms": None,
                "standard_deviation_ms": None,
            }

        return {
            "count": len(values),
            "mean_ms": statistics.mean(values),
            "median_ms": statistics.median(values),
            "minimum_ms": min(values),
            "maximum_ms": max(values),
            "standard_deviation_ms": (
                statistics.stdev(values)
                if len(values) > 1 else 0.0
            ),
        }

    def get_summary(self) -> Dict[str, Any]:

        with self._lock:
            measurements = list(self.measurements)

        grouped: Dict[str, List[float]] = {}

        for item in measurements:
            grouped.setdefault(
                item.operation, []
            ).append(item.execution_time_ms)

        operation_summary = {
            operation: self._calculate_statistics(values)
            for operation, values in grouped.items()
        }

        all_values = [
            item.execution_time_ms
            for item in measurements
        ]

        successful = sum(
            1 for item in measurements if item.success
        )

        failed = len(measurements) - successful

        return {
            "total_measurements": len(measurements),
            "successful_operations": successful,
            "failed_operations": failed,
            "active_timers": len(self._active_timers),
            "overall": self._calculate_statistics(all_values),
            "operations": operation_summary,
            "unit": "milliseconds",
        }

    # --------------------------------------------------------
    # EXPORT AND RESET
    # --------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:

        return {
            "summary": self.get_summary(),
            "measurements": [
                item.to_dict()
                for item in self.get_measurements()
            ],
        }

    def clear(self) -> None:
        """Clear completed measurements and active timers."""

        with self._lock:
            self.measurements.clear()
            self._active_timers.clear()
