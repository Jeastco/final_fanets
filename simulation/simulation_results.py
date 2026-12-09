
"""
SAR-Sec FANET — Simulation Results Manager

Manages, validates, aggregates and exports results from
controlled offline SAR-Sec FANET simulation experiments.

Primary research metrics:
    - Computational overhead
    - Storage overhead
    - Communication overhead
    - Energy consumption

Additional operational metrics:
    - Packet delivery ratio
    - Packet loss ratio
    - Attack detection rate
    - Attack mitigation rate

Important:
    Missing measurements remain None.
    Placeholder values must not be interpreted as measured data.
"""

from __future__ import annotations

import csv
import json
import math
import statistics

from collections import defaultdict
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional


class SimulationResultsError(RuntimeError):
    """Raised when result processing fails."""


class SimulationResultsValidationError(ValueError):
    """Raised when simulation result data is invalid."""


@dataclass
class SimulationResult:
    """Structured result from one simulation repetition."""

    simulation_id: str
    scenario_id: str
    repetition: int
    uav_count: int
    security_enabled: bool

    status: str = "UNKNOWN"

    computational_overhead_ms: Optional[float] = None
    storage_overhead_bytes: Optional[float] = None
    communication_overhead_bytes: Optional[float] = None
    energy_consumption_joules: Optional[float] = None

    packet_delivery_ratio: Optional[float] = None
    packet_loss_ratio: Optional[float] = None

    attacks_executed: int = 0
    protocol_outcomes_recorded: int = 0
    attacks_detected: int = 0
    attacks_mitigated: int = 0

    execution_time_seconds: Optional[float] = None

    metadata: Dict[str, Any] = field(default_factory=dict)

    timestamp_utc: str = field(
        default_factory=lambda: datetime.now(
            timezone.utc
        ).isoformat()
    )

    def __post_init__(self) -> None:
        """Validate result identity and metric values."""

        if not self.simulation_id:
            raise SimulationResultsValidationError(
                "simulation_id cannot be empty."
            )

        if not self.scenario_id:
            raise SimulationResultsValidationError(
                "scenario_id cannot be empty."
            )

        if self.repetition < 0:
            raise SimulationResultsValidationError(
                "repetition cannot be negative."
            )

        if self.uav_count <= 0:
            raise SimulationResultsValidationError(
                "uav_count must be positive."
            )

        if not isinstance(self.security_enabled, bool):
            raise SimulationResultsValidationError(
                "security_enabled must be boolean."
            )

        if not isinstance(self.metadata, dict):
            raise SimulationResultsValidationError(
                "metadata must be a dictionary."
            )

        for metric_name in (
            "computational_overhead_ms",
            "storage_overhead_bytes",
            "communication_overhead_bytes",
            "energy_consumption_joules",
            "execution_time_seconds",
        ):
            value = getattr(self, metric_name)

            if value is not None:
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not math.isfinite(value)
                    or value < 0
                ):
                    raise SimulationResultsValidationError(
                        f"Invalid metric value: {metric_name}"
                    )

        for metric_name in (
            "packet_delivery_ratio",
            "packet_loss_ratio",
        ):
            value = getattr(self, metric_name)

            if value is not None:
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not math.isfinite(value)
                    or not 0 <= value <= 1
                ):
                    raise SimulationResultsValidationError(
                        f"{metric_name} must be between 0 and 1."
                    )

        for counter in (
            "attacks_executed",
            "protocol_outcomes_recorded",
            "attacks_detected",
            "attacks_mitigated",
        ):
            value = getattr(self, counter)

            if (
                not isinstance(value, int)
                or isinstance(value, bool)
                or value < 0
            ):
                raise SimulationResultsValidationError(
                    f"{counter} must be a non-negative integer."
                )

        if self.attacks_detected > self.protocol_outcomes_recorded:
            raise SimulationResultsValidationError(
                "Detected attacks cannot exceed recorded outcomes."
            )

        if self.attacks_mitigated > self.attacks_detected:
            raise SimulationResultsValidationError(
                "Mitigated attacks cannot exceed detected attacks."
            )


class SimulationResults:
    """
    Stores and analyzes simulation results.

    Each result represents one experiment repetition.
    """

    METRIC_FIELDS = (
        "computational_overhead_ms",
        "storage_overhead_bytes",
        "communication_overhead_bytes",
        "energy_consumption_joules",
        "packet_delivery_ratio",
        "packet_loss_ratio",
        "execution_time_seconds",
    )

    def __init__(
        self,
        output_directory: str = "results",
    ) -> None:

        self.output_directory = Path(output_directory)
        self.records: List[SimulationResult] = []

        self._simulation_ids = set()

    # ========================================================
    # 1. ADD RESULTS
    # ========================================================

    def add_result(
        self,
        result: SimulationResult,
    ) -> None:
        """Add a validated simulation result."""

        if not isinstance(result, SimulationResult):
            raise SimulationResultsValidationError(
                "result must be a SimulationResult instance."
            )

        if result.simulation_id in self._simulation_ids:
            raise SimulationResultsValidationError(
                f"Duplicate simulation_id: {result.simulation_id}"
            )

        self.records.append(result)
        self._simulation_ids.add(result.simulation_id)

    # ========================================================
    # 2. CONVERT ENGINE OUTPUT
    # ========================================================

    def add_engine_result(
        self,
        engine_result: Mapping[str, Any],
    ) -> SimulationResult:
        """
        Convert a SimulationEngine output dictionary into
        a validated SimulationResult.

        Only metrics with explicitly supplied values are
        recorded as measurements.
        """

        if not isinstance(engine_result, Mapping):
            raise SimulationResultsValidationError(
                "engine_result must be a mapping."
            )

        context = engine_result.get("context", {})
        network = engine_result.get("network", {})
        attacks = engine_result.get("attacks", {})

        if not isinstance(context, Mapping):
            context = {}

        if not isinstance(network, Mapping):
            network = {}

        if not isinstance(attacks, Mapping):
            attacks = {}

        metrics = context.get("metrics", {})

        if not isinstance(metrics, Mapping):
            metrics = {}

        def measured(name: str) -> Optional[float]:
            """Return a metric only when a real value is supplied."""

            value = metrics.get(name)

            if value is None:
                value = network.get(name)

            if isinstance(value, bool):
                return None

            if isinstance(value, (int, float)) and math.isfinite(value):
                return float(value)

            if isinstance(value, list):
                valid = [
                    item for item in value
                    if (
                        isinstance(item, (int, float))
                        and not isinstance(item, bool)
                        and math.isfinite(item)
                    )
                ]

                if valid:
                    return float(statistics.mean(valid))

            return None

        record = SimulationResult(
            simulation_id=str(
                engine_result.get("simulation_id", "")
            ),
            scenario_id=str(
                engine_result.get("scenario_id", "")
            ),
            repetition=int(
                engine_result.get("repetition", 0)
            ),
            uav_count=int(
                engine_result.get("uav_count", 0)
            ),
            security_enabled=bool(
                engine_result.get("security_enabled", False)
            ),
            status=str(
                engine_result.get("simulation_status", "UNKNOWN")
            ),
            computational_overhead_ms=measured(
                "computational_overhead_ms"
            ),
            storage_overhead_bytes=measured(
                "storage_overhead_bytes"
            ),
            communication_overhead_bytes=measured(
                "communication_overhead_bytes"
            ),
            energy_consumption_joules=measured(
                "energy_consumption_joules"
            ),
            packet_delivery_ratio=measured(
                "packet_delivery_ratio"
            ),
            packet_loss_ratio=measured(
                "packet_loss_ratio"
            ),
            attacks_executed=int(
                attacks.get(
                    "total_attack_scenarios_executed", 0
                )
            ),
            protocol_outcomes_recorded=int(
                attacks.get(
                    "protocol_outcomes_recorded", 0
                )
            ),
            attacks_detected=int(
                attacks.get("protocol_detections", 0)
            ),
            attacks_mitigated=int(
                attacks.get("protocol_mitigations", 0)
            ),
            execution_time_seconds=engine_result.get(
                "wall_clock_execution_seconds"
            ),
            metadata={
                "population": engine_result.get("population", {}),
                "scheduler": engine_result.get("scheduler", {}),
                "attack_results": engine_result.get(
                    "execution_results", []
                ),
                "measurement_status": {
                    name: (
                        "MEASURED"
                        if measured(name) is not None
                        else "NOT_AVAILABLE"
                    )
                    for name in self.METRIC_FIELDS
                },
            },
        )

        self.add_result(record)
        return record

    # ========================================================
    # 3. FILTER RESULTS
    # ========================================================

    def get_results(
        self,
        scenario_id: Optional[str] = None,
        uav_count: Optional[int] = None,
        security_enabled: Optional[bool] = None,
    ) -> List[SimulationResult]:
        """Retrieve records matching optional filters."""

        results = self.records

        if scenario_id is not None:
            results = [
                r for r in results
                if r.scenario_id == scenario_id
            ]

        if uav_count is not None:
            results = [
                r for r in results
                if r.uav_count == uav_count
            ]

        if security_enabled is not None:
            results = [
                r for r in results
                if r.security_enabled == security_enabled
            ]

        return list(results)

    # ========================================================
    # 4. STATISTICAL AGGREGATION
    # ========================================================

    @staticmethod
    def _calculate_statistics(
        values: Iterable[float],
    ) -> Dict[str, Optional[float]]:
        """Calculate descriptive statistics for available values."""

        data = [
            float(value)
            for value in values
            if (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and math.isfinite(value)
            )
        ]

        if not data:
            return {
                "sample_size": 0,
                "mean": None,
                "median": None,
                "standard_deviation": None,
                "minimum": None,
                "maximum": None,
            }

        return {
            "sample_size": len(data),
            "mean": statistics.mean(data),
            "median": statistics.median(data),
            "standard_deviation": (
                statistics.stdev(data)
                if len(data) > 1
                else 0.0
            ),
            "minimum": min(data),
            "maximum": max(data),
        }

    def aggregate(
        self,
        group_by: tuple = ("scenario_id", "uav_count"),
    ) -> List[Dict[str, Any]]:
        """
        Aggregate records by selected dimensions.

        Example:
            group_by=("scenario_id", "uav_count")
        """

        allowed_fields = {
            "scenario_id",
            "uav_count",
            "security_enabled",
        }

        if not group_by or not set(group_by).issubset(allowed_fields):
            raise SimulationResultsValidationError(
                "Invalid aggregation grouping fields."
            )

        groups = defaultdict(list)

        for record in self.records:
            key = tuple(
                getattr(record, field_name)
                for field_name in group_by
            )
            groups[key].append(record)

        aggregated = []

        for key, records in sorted(
            groups.items(),
            key=lambda item: str(item[0]),
        ):
            group = {
                field_name: value
                for field_name, value in zip(group_by, key)
            }

            group["repetitions"] = len(records)

            group["metrics"] = {}

            for metric in self.METRIC_FIELDS:
                group["metrics"][metric] = (
                    self._calculate_statistics(
                        getattr(record, metric)
                        for record in records
                    )
                )

            total_outcomes = sum(
                record.protocol_outcomes_recorded
                for record in records
            )

            total_detected = sum(
                record.attacks_detected
                for record in records
            )

            total_mitigated = sum(
                record.attacks_mitigated
                for record in records
            )

            group["security"] = {
                "protocol_outcomes_recorded": total_outcomes,
                "attacks_detected": total_detected,
                "attacks_mitigated": total_mitigated,
                "detection_rate": (
                    total_detected / total_outcomes
                    if total_outcomes
                    else None
                ),
                "mitigation_rate": (
                    total_mitigated / total_detected
                    if total_detected
                    else None
                ),
            }

            aggregated.append(group)

        return aggregated

    # ========================================================
    # 5. EXPORT JSON
    # ========================================================

    def export_json(
        self,
        filename: str = "simulation_results.json",
    ) -> Path:
        """Export raw and aggregated results to JSON."""

        self.output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path = self.output_directory / filename

        payload = {
            "metadata": {
                "project": "SAR-Sec FANET",
                "exported_at_utc": datetime.now(
                    timezone.utc
                ).isoformat(),
                "total_records": len(self.records),
            },
            "records": [
                asdict(record)
                for record in self.records
            ],
            "aggregated_results": self.aggregate(),
        }

        with output_path.open(
            "w",
            encoding="utf-8",
        ) as file:
            json.dump(
                payload,
                file,
                indent=4,
                allow_nan=False,
            )

        return output_path

    # ========================================================
    # 6. EXPORT RAW CSV
    # ========================================================

    def export_csv(
        self,
        filename: str = "simulation_results.csv",
    ) -> Path:
        """Export one row per simulation repetition."""

        self.output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path = self.output_directory / filename

        rows = [
            asdict(record)
            for record in self.records
        ]

        fieldnames = [
            "simulation_id",
            "scenario_id",
            "repetition",
            "uav_count",
            "security_enabled",
            "status",
            *self.METRIC_FIELDS,
            "attacks_executed",
            "protocol_outcomes_recorded",
            "attacks_detected",
            "attacks_mitigated",
            "timestamp_utc",
        ]

        with output_path.open(
            "w",
            newline="",
            encoding="utf-8",
        ) as file:
            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames,
                extrasaction="ignore",
            )

            writer.writeheader()

            for row in rows:
                writer.writerow(row)

        return output_path

    # ========================================================
    # 7. EXPORT AGGREGATED CSV
    # ========================================================

    def export_aggregated_csv(
        self,
        filename: str = "aggregated_results.csv",
    ) -> Path:
        """Export grouped statistical results."""

        self.output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path = self.output_directory / filename

        rows = []

        for group in self.aggregate():
            row = {
                "scenario_id": group.get("scenario_id"),
                "uav_count": group.get("uav_count"),
                "repetitions": group["repetitions"],
                "protocol_outcomes_recorded": (
                    group["security"]["protocol_outcomes_recorded"]
                ),
                "attacks_detected": (
                    group["security"]["attacks_detected"]
                ),
                "attacks_mitigated": (
                    group["security"]["attacks_mitigated"]
                ),
                "detection_rate": (
                    group["security"]["detection_rate"]
                ),
                "mitigation_rate": (
                    group["security"]["mitigation_rate"]
                ),
            }

            for metric, stats in group["metrics"].items():
                for stat_name, value in stats.items():
                    row[f"{metric}_{stat_name}"] = value

            rows.append(row)

        fieldnames = sorted({
            key
            for row in rows
            for key in row
        })

        if not fieldnames:
            fieldnames = [
                "scenario_id",
                "uav_count",
                "repetitions",
            ]

        with output_path.open(
            "w",
            newline="",
            encoding="utf-8",
        ) as file:
            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames,
            )

            writer.writeheader()
            writer.writerows(rows)

        return output_path

    # ========================================================
    # 8. SUMMARY
    # ========================================================

    def get_summary(self) -> Dict[str, Any]:
        """Return an experiment-level summary."""

        scenarios = sorted({
            record.scenario_id
            for record in self.records
        })

        populations = sorted({
            record.uav_count
            for record in self.records
        })

        return {
            "project": "SAR-Sec FANET",
            "total_simulation_records": len(self.records),
            "scenario_count": len(scenarios),
            "uav_populations": populations,
            "scenarios": scenarios,
            "completed_runs": sum(
                record.status == "COMPLETED"
                for record in self.records
            ),
            "failed_runs": sum(
                record.status == "FAILED"
                for record in self.records
            ),
            "aggregated_groups": len(self.aggregate()),
        }


def create_simulation_results(
    output_directory: str = "results",
) -> SimulationResults:
    """Create a SimulationResults manager."""

    return SimulationResults(
        output_directory=output_directory
    )
