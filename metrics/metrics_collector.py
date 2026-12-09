
"""
SAR-Sec FANET — Metrics Collector

Central measurement coordinator for the SAR-Sec FANET
simulation framework.

Collects computational, storage, communication and energy
measurements from controlled simulation experiments.

All measurements must be supplied by the relevant simulation
components. This module does not fabricate empirical values.
"""

from __future__ import annotations

import math
import threading
import time

from collections import defaultdict
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional


class MetricType(str, Enum):
    COMPUTATIONAL = "computational_overhead"
    STORAGE = "storage_overhead"
    COMMUNICATION = "communication_overhead"
    ENERGY = "energy_consumption"


class MetricUnit(str, Enum):
    MILLISECONDS = "ms"
    BYTES = "bytes"
    JOULES = "joules"


METRIC_UNITS = {
    MetricType.COMPUTATIONAL: MetricUnit.MILLISECONDS,
    MetricType.STORAGE: MetricUnit.BYTES,
    MetricType.COMMUNICATION: MetricUnit.BYTES,
    MetricType.ENERGY: MetricUnit.JOULES,
}


class MetricsCollectorError(Exception):
    """Base exception for metrics collection errors."""


class MetricValidationError(MetricsCollectorError):
    """Raised when a metric measurement is invalid."""


@dataclass
class MetricMeasurement:
    """Represents one individual metric observation."""

    metric_type: str
    value: float
    unit: str

    simulation_id: Optional[str] = None
    scenario_id: Optional[str] = None
    repetition: Optional[int] = None
    uav_id: Optional[str] = None
    phase: Optional[str] = None

    timestamp: float = field(default_factory=time.time)

    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert measurement into a serializable dictionary."""

        return asdict(self)


class MetricsCollector:
    """
    Coordinates metric collection for SAR-Sec simulations.

    Thread-safe collection is supported through an internal lock.
    """

    def __init__(
        self,
        simulation_id: Optional[str] = None,
        scenario_id: Optional[str] = None,
        repetition: int = 0,
        collect_computational: bool = True,
        collect_storage: bool = True,
        collect_communication: bool = True,
        collect_energy: bool = True,
    ) -> None:

        if (
            isinstance(repetition, bool)
            or not isinstance(repetition, int)
            or repetition < 0
        ):
            raise ValueError(
                "repetition must be a non-negative integer."
            )

        self.simulation_id = simulation_id
        self.scenario_id = scenario_id
        self.repetition = repetition

        self.enabled_metrics = {
            MetricType.COMPUTATIONAL:
                collect_computational,
            MetricType.STORAGE:
                collect_storage,
            MetricType.COMMUNICATION:
                collect_communication,
            MetricType.ENERGY:
                collect_energy,
        }

        self.measurements: List[MetricMeasurement] = []

        self._lock = threading.RLock()

        self._started_at = time.perf_counter()

        self._collection_counts = defaultdict(int)

    # --------------------------------------------------------
    # VALIDATION
    # --------------------------------------------------------

    def _validate_measurement(
        self,
        metric_type: MetricType,
        value: float,
    ) -> float:

        if metric_type not in self.enabled_metrics:
            raise MetricValidationError(
                f"Unsupported metric type: {metric_type}"
            )

        if not self.enabled_metrics[metric_type]:
            raise MetricsCollectorError(
                f"Metric collection is disabled: {metric_type.value}"
            )

        if isinstance(value, bool):
            raise MetricValidationError(
                "Boolean values are not valid measurements."
            )

        try:
            numeric_value = float(value)
        except (TypeError, ValueError) as exc:
            raise MetricValidationError(
                "Measurement value must be numeric."
            ) from exc

        if not math.isfinite(numeric_value):
            raise MetricValidationError(
                "Measurement must be finite."
            )

        if numeric_value < 0:
            raise MetricValidationError(
                "Measurement cannot be negative."
            )

        return numeric_value

    # --------------------------------------------------------
    # GENERAL COLLECTION
    # --------------------------------------------------------

    def record(
        self,
        metric_type: MetricType,
        value: float,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MetricMeasurement:

        if not isinstance(metric_type, MetricType):
            try:
                metric_type = MetricType(metric_type)
            except ValueError as exc:
                raise MetricValidationError(
                    f"Unknown metric type: {metric_type}"
                ) from exc

        numeric_value = self._validate_measurement(
            metric_type,
            value,
        )

        measurement = MetricMeasurement(
            metric_type=metric_type.value,
            value=numeric_value,
            unit=METRIC_UNITS[metric_type].value,
            simulation_id=self.simulation_id,
            scenario_id=self.scenario_id,
            repetition=self.repetition,
            uav_id=uav_id,
            phase=phase,
            metadata=dict(metadata or {}),
        )

        with self._lock:
            self.measurements.append(measurement)
            self._collection_counts[metric_type.value] += 1

        return measurement

    # --------------------------------------------------------
    # COMPUTATIONAL METRICS
    # --------------------------------------------------------

    def record_computational_overhead(
        self,
        execution_time_ms: float,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MetricMeasurement:

        return self.record(
            MetricType.COMPUTATIONAL,
            execution_time_ms,
            uav_id=uav_id,
            phase=phase,
            metadata=metadata,
        )

    # --------------------------------------------------------
    # STORAGE METRICS
    # --------------------------------------------------------

    def record_storage_overhead(
        self,
        storage_bytes: float,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MetricMeasurement:

        return self.record(
            MetricType.STORAGE,
            storage_bytes,
            uav_id=uav_id,
            phase=phase,
            metadata=metadata,
        )

    # --------------------------------------------------------
    # COMMUNICATION METRICS
    # --------------------------------------------------------

    def record_communication_overhead(
        self,
        communication_bytes: float,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MetricMeasurement:

        return self.record(
            MetricType.COMMUNICATION,
            communication_bytes,
            uav_id=uav_id,
            phase=phase,
            metadata=metadata,
        )

    # --------------------------------------------------------
    # ENERGY METRICS
    # --------------------------------------------------------

    def record_energy_consumption(
        self,
        energy_joules: float,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MetricMeasurement:

        return self.record(
            MetricType.ENERGY,
            energy_joules,
            uav_id=uav_id,
            phase=phase,
            metadata=metadata,
        )

    # --------------------------------------------------------
    # AGGREGATION
    # --------------------------------------------------------

    def get_measurements(
        self,
        metric_type: Optional[MetricType] = None,
    ) -> List[MetricMeasurement]:

        with self._lock:
            if metric_type is None:
                return list(self.measurements)

            return [
                item
                for item in self.measurements
                if item.metric_type == metric_type.value
            ]

    def get_summary(self) -> Dict[str, Any]:

        with self._lock:
            grouped = defaultdict(list)

            for measurement in self.measurements:
                grouped[measurement.metric_type].append(
                    measurement.value
                )

            summary = {}

            for metric_type, values in grouped.items():

                summary[metric_type] = {
                    "count": len(values),
                    "total": sum(values),
                    "mean": sum(values) / len(values),
                    "minimum": min(values),
                    "maximum": max(values),
                    "unit": values and next(
                        item.unit
                        for item in self.measurements
                        if item.metric_type == metric_type
                    ),
                }

            return {
                "simulation_id": self.simulation_id,
                "scenario_id": self.scenario_id,
                "repetition": self.repetition,
                "measurement_count": len(self.measurements),
                "elapsed_collection_seconds": (
                    time.perf_counter() - self._started_at
                ),
                "metrics": summary,
            }

    # --------------------------------------------------------
    # EXPORT
    # --------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:

        with self._lock:
            return {
                "summary": self.get_summary(),
                "measurements": [
                    item.to_dict()
                    for item in self.measurements
                ],
            }

    def clear(self) -> None:
        """Clear measurements and reset collection counters."""

        with self._lock:
            self.measurements.clear()
            self._collection_counts.clear()
            self._started_at = time.perf_counter()

    def get_collection_counts(self) -> Dict[str, int]:

        with self._lock:
            return dict(self._collection_counts)
