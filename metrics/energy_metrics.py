
"""
SAR-Sec FANET — Energy Metrics

Estimates energy consumption associated with SAR-Sec
protocol operations in controlled simulations.

Supported energy categories:
- Computational energy.
- Transmission energy.
- Reception energy.

Energy is calculated using:

    Energy (J) = Power (W) * Duration (seconds)

This module uses configured power assumptions. It does not
claim to measure physical UAV battery consumption.

All estimates must be identified as model-based estimates
in experimental reporting.
"""

from __future__ import annotations

import math
import statistics
import threading
import time

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .metrics_collector import (
    MetricsCollector,
    MetricsCollectorError,
)


class EnergyMetricsError(Exception):
    """Base exception for energy metric errors."""


class EnergyMeasurementError(EnergyMetricsError):
    """Raised when an energy measurement is invalid."""


@dataclass
class EnergyMeasurement:
    """Represents one energy consumption observation."""

    operation: str
    energy_joules: float
    power_watts: float
    duration_seconds: float
    energy_category: str

    uav_id: Optional[str] = None
    phase: Optional[str] = None

    timestamp: float = field(default_factory=time.time)

    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "operation": self.operation,
            "energy_joules": self.energy_joules,
            "power_watts": self.power_watts,
            "duration_seconds": self.duration_seconds,
            "energy_category": self.energy_category,
            "uav_id": self.uav_id,
            "phase": self.phase,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


class EnergyMetrics:
    """
    Estimates energy consumption using configured power models.

    An optional MetricsCollector receives every successfully
    recorded energy measurement.
    """

    VALID_CATEGORIES = frozenset({
        "COMPUTATIONAL",
        "TRANSMISSION",
        "RECEPTION",
    })

    def __init__(
        self,
        collector: Optional[MetricsCollector] = None,
        *,
        cpu_power_watts: float = 2.0,
        transmission_power_watts: float = 1.5,
        reception_power_watts: float = 0.8,
    ) -> None:

        if collector is not None and not isinstance(
            collector, MetricsCollector
        ):
            raise TypeError(
                "collector must be a MetricsCollector instance."
            )

        self.collector = collector

        self.cpu_power_watts = self._validate_nonnegative(
            cpu_power_watts,
            "cpu_power_watts",
        )

        self.transmission_power_watts = (
            self._validate_nonnegative(
                transmission_power_watts,
                "transmission_power_watts",
            )
        )

        self.reception_power_watts = (
            self._validate_nonnegative(
                reception_power_watts,
                "reception_power_watts",
            )
        )

        self.measurements: List[EnergyMeasurement] = []

        self._lock = threading.RLock()

    # --------------------------------------------------------
    # VALIDATION
    # --------------------------------------------------------

    @staticmethod
    def _validate_nonnegative(
        value: float,
        field_name: str,
    ) -> float:

        if isinstance(value, bool):
            raise EnergyMeasurementError(
                f"{field_name} must be numeric."
            )

        try:
            numeric_value = float(value)
        except (TypeError, ValueError) as exc:
            raise EnergyMeasurementError(
                f"{field_name} must be numeric."
            ) from exc

        if not math.isfinite(numeric_value):
            raise EnergyMeasurementError(
                f"{field_name} must be finite."
            )

        if numeric_value < 0:
            raise EnergyMeasurementError(
                f"{field_name} cannot be negative."
            )

        return numeric_value

    @staticmethod
    def _validate_operation(operation: str) -> str:

        if not isinstance(operation, str):
            raise EnergyMeasurementError(
                "Operation must be a string."
            )

        operation = operation.strip()

        if not operation:
            raise EnergyMeasurementError(
                "Operation cannot be empty."
            )

        return operation

    # --------------------------------------------------------
    # GENERAL ENERGY RECORDING
    # --------------------------------------------------------

    def record_energy(
        self,
        operation: str,
        energy_joules: float,
        power_watts: float,
        duration_seconds: float,
        energy_category: str,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> EnergyMeasurement:

        operation = self._validate_operation(operation)

        energy_joules = self._validate_nonnegative(
            energy_joules,
            "energy_joules",
        )

        power_watts = self._validate_nonnegative(
            power_watts,
            "power_watts",
        )

        duration_seconds = self._validate_nonnegative(
            duration_seconds,
            "duration_seconds",
        )

        if not isinstance(energy_category, str):
            raise EnergyMeasurementError(
                "energy_category must be a string."
            )

        energy_category = energy_category.strip().upper()

        if energy_category not in self.VALID_CATEGORIES:
            raise EnergyMeasurementError(
                f"Unsupported energy category: {energy_category}"
            )

        expected_energy = power_watts * duration_seconds

        if not math.isclose(
            energy_joules,
            expected_energy,
            rel_tol=1e-9,
            abs_tol=1e-12,
        ):
            raise EnergyMeasurementError(
                "Energy must equal power multiplied by duration."
            )

        measurement = EnergyMeasurement(
            operation=operation,
            energy_joules=energy_joules,
            power_watts=power_watts,
            duration_seconds=duration_seconds,
            energy_category=energy_category,
            uav_id=uav_id,
            phase=phase,
            metadata={
                "estimation_method": "power_time_product",
                "energy_status": "MODEL_ESTIMATE",
                **dict(metadata or {}),
            },
        )

        if self.collector is not None:

            try:
                self.collector.record_energy_consumption(
                    energy_joules,
                    uav_id=uav_id,
                    phase=phase,
                    metadata={
                        "operation": operation,
                        "energy_category": energy_category,
                        "energy_status": "MODEL_ESTIMATE",
                        **dict(metadata or {}),
                    },
                )

            except MetricsCollectorError as exc:
                raise EnergyMetricsError(
                    f"Central metric collection failed: {exc}"
                ) from exc

        with self._lock:
            self.measurements.append(measurement)

        return measurement

    # --------------------------------------------------------
    # COMPUTATIONAL ENERGY
    # --------------------------------------------------------

    def record_computational_energy(
        self,
        execution_time_ms: float,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        operation: str = "protocol_computation",
        cpu_power_watts: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> EnergyMeasurement:

        duration = (
            self._validate_nonnegative(
                execution_time_ms,
                "execution_time_ms",
            ) / 1000.0
        )

        power = (
            self.cpu_power_watts
            if cpu_power_watts is None
            else self._validate_nonnegative(
                cpu_power_watts,
                "cpu_power_watts",
            )
        )

        return self.record_energy(
            operation,
            power * duration,
            power,
            duration,
            "COMPUTATIONAL",
            uav_id=uav_id,
            phase=phase,
            metadata=metadata,
        )

    # --------------------------------------------------------
    # TRANSMISSION ENERGY
    # --------------------------------------------------------

    def record_transmission_energy(
        self,
        transmission_duration_seconds: float,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        operation: str = "message_transmission",
        transmission_power_watts: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> EnergyMeasurement:

        duration = self._validate_nonnegative(
            transmission_duration_seconds,
            "transmission_duration_seconds",
        )

        power = (
            self.transmission_power_watts
            if transmission_power_watts is None
            else self._validate_nonnegative(
                transmission_power_watts,
                "transmission_power_watts",
            )
        )

        return self.record_energy(
            operation,
            power * duration,
            power,
            duration,
            "TRANSMISSION",
            uav_id=uav_id,
            phase=phase,
            metadata=metadata,
        )

    # --------------------------------------------------------
    # RECEPTION ENERGY
    # --------------------------------------------------------

    def record_reception_energy(
        self,
        reception_duration_seconds: float,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        operation: str = "message_reception",
        reception_power_watts: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> EnergyMeasurement:

        duration = self._validate_nonnegative(
            reception_duration_seconds,
            "reception_duration_seconds",
        )

        power = (
            self.reception_power_watts
            if reception_power_watts is None
            else self._validate_nonnegative(
                reception_power_watts,
                "reception_power_watts",
            )
        )

        return self.record_energy(
            operation,
            power * duration,
            power,
            duration,
            "RECEPTION",
            uav_id=uav_id,
            phase=phase,
            metadata=metadata,
        )

    # --------------------------------------------------------
    # RETRIEVAL
    # --------------------------------------------------------

    def get_measurements(
        self,
        energy_category: Optional[str] = None,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
    ) -> List[EnergyMeasurement]:

        with self._lock:
            results = list(self.measurements)

        if energy_category is not None:
            category = energy_category.strip().upper()

            results = [
                item for item in results
                if item.energy_category == category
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
    # STATISTICS
    # --------------------------------------------------------

    @staticmethod
    def _calculate_statistics(
        values: List[float],
    ) -> Dict[str, Any]:

        if not values:
            return {
                "count": 0,
                "total_joules": 0.0,
                "mean_joules": None,
                "median_joules": None,
                "minimum_joules": None,
                "maximum_joules": None,
                "standard_deviation_joules": None,
            }

        return {
            "count": len(values),
            "total_joules": sum(values),
            "mean_joules": statistics.mean(values),
            "median_joules": statistics.median(values),
            "minimum_joules": min(values),
            "maximum_joules": max(values),
            "standard_deviation_joules": (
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
                item.energy_category, []
            ).append(item.energy_joules)

        all_values = [
            item.energy_joules
            for item in measurements
        ]

        return {
            "total_measurements": len(measurements),
            "total_energy_joules": sum(all_values),
            "overall": self._calculate_statistics(
                all_values
            ),
            "energy_categories": {
                category: self._calculate_statistics(values)
                for category, values in grouped.items()
            },
            "measurement_basis": "MODEL_ESTIMATE",
            "unit": "joules",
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
            "power_configuration": {
                "cpu_power_watts": self.cpu_power_watts,
                "transmission_power_watts":
                    self.transmission_power_watts,
                "reception_power_watts":
                    self.reception_power_watts,
            },
        }

    def clear(self) -> None:

        with self._lock:
            self.measurements.clear()
