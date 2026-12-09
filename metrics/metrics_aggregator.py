
"""
SAR-Sec FANET — Metrics Aggregator

Aggregates computational, storage, communication and energy
measurements from controlled SAR-Sec simulation experiments.

Supported operations:
- Aggregate measurements from individual metric collectors.
- Group observations by scenario, repetition and UAV.
- Calculate descriptive statistics.
- Compare baseline and attack scenarios.
- Aggregate results across simulation repetitions.
- Export JSON-compatible summaries.

Important:
Measurements with different units are never combined.
Missing measurements remain None rather than being treated
as zero.
"""

from __future__ import annotations

import math
import statistics
import threading

from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional


class MetricsAggregationError(Exception):
    """Base exception for metric aggregation errors."""


class MetricsAggregationValidationError(
    MetricsAggregationError
):
    """Raised when aggregation input is invalid."""


class MetricsAggregator:
    """
    Consolidates measurements from SAR-Sec metric components.

    Input records are expected to be dictionaries generated
    by the individual metric components' to_dict() methods.
    """

    METRIC_FIELDS = {
        "computational_overhead": (
            "execution_time_ms",
            "ms",
        ),
        "storage_overhead": (
            "storage_bytes",
            "bytes",
        ),
        "communication_overhead": (
            "message_size_bytes",
            "bytes",
        ),
        "energy_consumption": (
            "energy_joules",
            "joules",
        ),
    }

    def __init__(self) -> None:

        self._records: List[Dict[str, Any]] = []

        self._lock = threading.RLock()

    # --------------------------------------------------------
    # VALIDATION
    # --------------------------------------------------------

    @staticmethod
    def _validate_record(
        record: Dict[str, Any],
    ) -> Dict[str, Any]:

        if not isinstance(record, dict):
            raise MetricsAggregationValidationError(
                "Each measurement must be a dictionary."
            )

        return dict(record)

    @staticmethod
    def _validate_numeric(
        value: Any,
        field_name: str,
    ) -> float:

        if isinstance(value, bool):
            raise MetricsAggregationValidationError(
                f"{field_name} cannot be boolean."
            )

        try:
            numeric_value = float(value)
        except (TypeError, ValueError) as exc:
            raise MetricsAggregationValidationError(
                f"{field_name} must be numeric."
            ) from exc

        if not math.isfinite(numeric_value):
            raise MetricsAggregationValidationError(
                f"{field_name} must be finite."
            )

        if numeric_value < 0:
            raise MetricsAggregationValidationError(
                f"{field_name} cannot be negative."
            )

        return numeric_value

    # --------------------------------------------------------
    # RECORD REGISTRATION
    # --------------------------------------------------------

    def add_measurement(
        self,
        metric_type: str,
        record: Dict[str, Any],
        *,
        simulation_id: Optional[str] = None,
        scenario_id: Optional[str] = None,
        repetition: Optional[int] = None,
        uav_count: Optional[int] = None,
        attack_type: Optional[str] = None,
    ) -> None:

        if metric_type not in self.METRIC_FIELDS:
            raise MetricsAggregationValidationError(
                f"Unsupported metric type: {metric_type}"
            )

        record = self._validate_record(record)

        value_field, unit = self.METRIC_FIELDS[metric_type]

        if value_field not in record:
            raise MetricsAggregationValidationError(
                f"Missing measurement field: {value_field}"
            )

        value = self._validate_numeric(
            record[value_field],
            value_field,
        )

        normalized = {
            "metric_type": metric_type,
            "value": value,
            "unit": unit,
            "simulation_id": simulation_id,
            "scenario_id": scenario_id,
            "repetition": repetition,
            "uav_count": uav_count,
            "attack_type": attack_type,
            "uav_id": record.get("uav_id"),
            "phase": record.get("phase"),
            "timestamp": record.get("timestamp"),
            "metadata": dict(record.get("metadata") or {}),
        }

        with self._lock:
            self._records.append(normalized)

    def add_measurements(
        self,
        metric_type: str,
        records: Iterable[Dict[str, Any]],
        **context: Any,
    ) -> int:
        """Register multiple observations of one metric type."""

        if isinstance(records, dict):
            raise MetricsAggregationValidationError(
                "records must be an iterable of measurement dictionaries."
            )

        count = 0

        for record in records:
            self.add_measurement(
                metric_type,
                record,
                **context,
            )
            count += 1

        return count

    # --------------------------------------------------------
    # COLLECTOR IMPORT
    # --------------------------------------------------------

    def import_computational_metrics(
        self,
        measurements: Iterable[Any],
        **context: Any,
    ) -> int:

        records = [
            item.to_dict()
            for item in measurements
        ]

        return self.add_measurements(
            "computational_overhead",
            records,
            **context,
        )

    def import_storage_metrics(
        self,
        measurements: Iterable[Any],
        **context: Any,
    ) -> int:

        records = [
            item.to_dict()
            for item in measurements
        ]

        return self.add_measurements(
            "storage_overhead",
            records,
            **context,
        )

    def import_communication_metrics(
        self,
        measurements: Iterable[Any],
        **context: Any,
    ) -> int:

        records = [
            item.to_dict()
            for item in measurements
            if item.direction == "SENT"
        ]

        # Communication is counted at the sender.
        return self.add_measurements(
            "communication_overhead",
            records,
            **context,
        )

    def import_energy_metrics(
        self,
        measurements: Iterable[Any],
        **context: Any,
    ) -> int:

        records = [
            item.to_dict()
            for item in measurements
        ]

        return self.add_measurements(
            "energy_consumption",
            records,
            **context,
        )

    # --------------------------------------------------------
    # STATISTICS
    # --------------------------------------------------------

    @staticmethod
    def calculate_statistics(
        values: List[float],
    ) -> Dict[str, Any]:

        if not values:
            return {
                "count": 0,
                "total": None,
                "mean": None,
                "median": None,
                "minimum": None,
                "maximum": None,
                "standard_deviation": None,
            }

        return {
            "count": len(values),
            "total": sum(values),
            "mean": statistics.mean(values),
            "median": statistics.median(values),
            "minimum": min(values),
            "maximum": max(values),
            "standard_deviation": (
                statistics.stdev(values)
                if len(values) > 1 else 0.0
            ),
        }

    # --------------------------------------------------------
    # FILTERING
    # --------------------------------------------------------

    def _filter_records(
        self,
        *,
        metric_type: Optional[str] = None,
        scenario_id: Optional[str] = None,
        repetition: Optional[int] = None,
        uav_count: Optional[int] = None,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
    ) -> List[Dict[str, Any]]:

        with self._lock:
            records = list(self._records)

        filters = {
            "metric_type": metric_type,
            "scenario_id": scenario_id,
            "repetition": repetition,
            "uav_count": uav_count,
            "uav_id": uav_id,
            "phase": phase,
        }

        for field, expected in filters.items():

            if expected is not None:
                records = [
                    item for item in records
                    if item.get(field) == expected
                ]

        return records

    # --------------------------------------------------------
    # PER-METRIC SUMMARY
    # --------------------------------------------------------

    def summarize_metric(
        self,
        metric_type: str,
        **filters: Any,
    ) -> Dict[str, Any]:

        if metric_type not in self.METRIC_FIELDS:
            raise MetricsAggregationValidationError(
                f"Unsupported metric type: {metric_type}"
            )

        records = self._filter_records(
            metric_type=metric_type,
            **filters,
        )

        values = [
            item["value"]
            for item in records
        ]

        return {
            "metric_type": metric_type,
            "unit": self.METRIC_FIELDS[metric_type][1],
            **self.calculate_statistics(values),
        }

    # --------------------------------------------------------
    # GROUP BY SCENARIO
    # --------------------------------------------------------

    def summarize_by_scenario(
        self,
    ) -> Dict[str, Any]:

        grouped = defaultdict(list)

        with self._lock:
            records = list(self._records)

        for record in records:
            scenario = (
                record["scenario_id"] or "UNSPECIFIED"
            )

            grouped[scenario].append(record)

        result = {}

        for scenario, scenario_records in grouped.items():

            metric_summaries = {}

            for metric_type in self.METRIC_FIELDS:

                values = [
                    item["value"]
                    for item in scenario_records
                    if item["metric_type"] == metric_type
                ]

                metric_summaries[metric_type] = {
                    "unit": self.METRIC_FIELDS[metric_type][1],
                    **self.calculate_statistics(values),
                }

            result[scenario] = metric_summaries

        return result

    # --------------------------------------------------------
    # GROUP BY REPETITION
    # --------------------------------------------------------

    def summarize_by_repetition(
        self,
        scenario_id: Optional[str] = None,
    ) -> Dict[str, Any]:

        records = self._filter_records(
            scenario_id=scenario_id,
        )

        grouped = defaultdict(list)

        for record in records:

            repetition = record["repetition"]

            if repetition is not None:
                grouped[repetition].append(record)

        result = {}

        for repetition, repetition_records in grouped.items():

            metrics = {}

            for metric_type in self.METRIC_FIELDS:

                values = [
                    item["value"]
                    for item in repetition_records
                    if item["metric_type"] == metric_type
                ]

                metrics[metric_type] = {
                    "unit": self.METRIC_FIELDS[metric_type][1],
                    **self.calculate_statistics(values),
                }

            result[str(repetition)] = metrics

        return result

    # --------------------------------------------------------
    # OVERALL SUMMARY
    # --------------------------------------------------------

    def get_summary(self) -> Dict[str, Any]:

        with self._lock:
            records = list(self._records)

        metric_summaries = {}

        for metric_type in self.METRIC_FIELDS:

            values = [
                item["value"]
                for item in records
                if item["metric_type"] == metric_type
            ]

            metric_summaries[metric_type] = {
                "unit": self.METRIC_FIELDS[metric_type][1],
                **self.calculate_statistics(values),
            }

        return {
            "total_observations": len(records),
            "metric_summaries": metric_summaries,
            "scenario_count": len({
                item["scenario_id"]
                for item in records
                if item["scenario_id"] is not None
            }),
            "repetition_count": len({
                item["repetition"]
                for item in records
                if item["repetition"] is not None
            }),
            "measurement_basis": "registered_observations",
        }

    # --------------------------------------------------------
    # EXPORT
    # --------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:

        with self._lock:
            records = list(self._records)

        return {
            "summary": self.get_summary(),
            "scenario_summaries": self.summarize_by_scenario(),
            "repetition_summaries": self.summarize_by_repetition(),
            "measurements": records,
        }

    def clear(self) -> None:

        with self._lock:
            self._records.clear()

    def get_measurement_count(self) -> int:

        with self._lock:
            return len(self._records)
