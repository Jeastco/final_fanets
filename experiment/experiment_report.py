"""
SAR-Sec FANET — Experiment Report Generator

Generates structured research reports from completed
experimental campaigns.

Supported outputs:
    - JSON report
    - CSV run summary
    - CSV metric summary
    - Human-readable text report

Research metrics:
    - Computational overhead (milliseconds)
    - Storage overhead (bytes)
    - Communication overhead (bytes)
    - Energy consumption (joules)

Only recorded measurements are included. Missing values
are never silently replaced with zero.
"""

from __future__ import annotations

import csv
import json
import math
import statistics

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Dict, Iterable, List, Optional


class ExperimentReportError(RuntimeError):
    """Base exception for report generation failures."""


class ExperimentReportValidationError(ExperimentReportError):
    """Raised when report input data is invalid."""


class ExperimentReport:
    """Generate and export SAR-Sec experimental reports."""

    METRIC_DEFINITIONS = {
        "computational_overhead": {
            "field": "computational_overhead_ms",
            "unit": "milliseconds",
            "label": "Computational Overhead",
        },
        "storage_overhead": {
            "field": "storage_overhead_bytes",
            "unit": "bytes",
            "label": "Storage Overhead",
        },
        "communication_overhead": {
            "field": "communication_overhead_bytes",
            "unit": "bytes",
            "label": "Communication Overhead",
        },
        "energy_consumption": {
            "field": "energy_consumption_joules",
            "unit": "joules",
            "label": "Energy Consumption",
        },
    }

    def __init__(
        self,
        experiment_id: str,
        experiment_name: str = "SAR-Sec FANET",
        output_directory: str = "results/experiments/reports",
    ) -> None:

        if not isinstance(experiment_id, str) or not experiment_id.strip():
            raise ExperimentReportValidationError(
                "experiment_id must be a non-empty string."
            )

        if not isinstance(experiment_name, str) or not experiment_name.strip():
            raise ExperimentReportValidationError(
                "experiment_name must be a non-empty string."
            )

        self.experiment_id = experiment_id
        self.experiment_name = experiment_name
        self.output_directory = Path(output_directory)

        self._lock = RLock()

        self._runs: List[Dict[str, Any]] = []
        self._campaign_summary: Dict[str, Any] = {}
        self._metadata: Dict[str, Any] = {}

        self._generated_at: Optional[str] = None

    # ---------------------------------------------------------
    # Input normalization
    # ---------------------------------------------------------

    @staticmethod
    def _to_dict(record: Any) -> Dict[str, Any]:
        """Convert supported record objects into dictionaries."""

        if isinstance(record, dict):
            return dict(record)

        if hasattr(record, "to_dict"):
            result = record.to_dict()

            if isinstance(result, dict):
                return result

        if hasattr(record, "__dict__"):
            return dict(record.__dict__)

        raise ExperimentReportValidationError(
            "Run record must be a dictionary or serializable object."
        )

    @staticmethod
    def _normalize_status(record: Dict[str, Any]) -> str:
        status = record.get("status", "UNKNOWN")

        if hasattr(status, "value"):
            status = status.value

        return str(status).upper()

    def _validate_run(
        self,
        record: Dict[str, Any],
    ) -> Dict[str, Any]:

        run = self._to_dict(record)

        run_id = run.get("run_id")

        if not isinstance(run_id, str) or not run_id.strip():
            raise ExperimentReportValidationError(
                "Every run must have a valid run_id."
            )

        experiment_id = run.get("experiment_id", self.experiment_id)

        if experiment_id != self.experiment_id:
            raise ExperimentReportValidationError(
                f"Run {run_id} belongs to another experiment."
            )

        for field in (
            "computational_overhead_ms",
            "storage_overhead_bytes",
            "communication_overhead_bytes",
            "energy_consumption_joules",
            "execution_time_seconds",
        ):

            if field not in run:
                continue

            value = run[field]

            if value is None:
                continue

            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value < 0
            ):
                raise ExperimentReportValidationError(
                    f"Invalid value for {field} in run {run_id}."
                )

        run["experiment_id"] = experiment_id
        run["status"] = self._normalize_status(run)

        return run

    def load_runs(
        self,
        runs: Iterable[Any],
        replace: bool = True,
    ) -> int:
        """Load experiment run records."""

        if not isinstance(replace, bool):
            raise ExperimentReportValidationError(
                "replace must be a boolean."
            )

        validated = [
            self._validate_run(record)
            for record in runs
        ]

        run_ids = [run["run_id"] for run in validated]

        if len(run_ids) != len(set(run_ids)):
            raise ExperimentReportValidationError(
                "Duplicate run IDs found in report input."
            )

        with self._lock:

            if replace:
                self._runs = validated

            else:
                existing = {
                    run["run_id"]
                    for run in self._runs
                }

                duplicates = existing.intersection(run_ids)

                if duplicates:
                    raise ExperimentReportValidationError(
                        f"Duplicate run IDs: {sorted(duplicates)}"
                    )

                self._runs.extend(validated)

        return len(validated)

    def set_campaign_summary(
        self,
        summary: Dict[str, Any],
    ) -> None:

        if not isinstance(summary, dict):
            raise ExperimentReportValidationError(
                "Campaign summary must be a dictionary."
            )

        with self._lock:
            self._campaign_summary = dict(summary)

    def set_metadata(
        self,
        metadata: Dict[str, Any],
    ) -> None:

        if not isinstance(metadata, dict):
            raise ExperimentReportValidationError(
                "Metadata must be a dictionary."
            )

        with self._lock:
            self._metadata = dict(metadata)

    # ---------------------------------------------------------
    # Statistical calculations
    # ---------------------------------------------------------

    @staticmethod
    def calculate_statistics(
        values: List[float],
    ) -> Dict[str, Any]:
        """Calculate descriptive statistics for observed values."""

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
                if len(values) > 1
                else 0.0
            ),
        }

    def _metric_values(
        self,
        metric_name: str,
        runs: Optional[List[Dict[str, Any]]] = None,
    ) -> List[float]:

        if metric_name not in self.METRIC_DEFINITIONS:
            raise ExperimentReportValidationError(
                f"Unknown metric: {metric_name}"
            )

        field = self.METRIC_DEFINITIONS[metric_name]["field"]

        source = self._runs if runs is None else runs

        values = []

        for run in source:

            value = run.get(field)

            if value is not None:
                values.append(float(value))

        return values

    def summarize_metrics(self) -> Dict[str, Any]:
        """Summarize each research metric across recorded runs."""

        with self._lock:

            summary = {}

            for metric_name, definition in self.METRIC_DEFINITIONS.items():

                values = self._metric_values(metric_name)

                summary[metric_name] = {
                    "label": definition["label"],
                    "unit": definition["unit"],
                    "statistics": self.calculate_statistics(values),
                    "missing_measurements": (
                        len(self._runs) - len(values)
                    ),
                }

            return summary

    def summarize_by_condition(self) -> Dict[str, Any]:
        """Group metric statistics by experimental condition."""

        with self._lock:

            grouped = defaultdict(list)

            for run in self._runs:
                condition = run.get("condition_id", "UNKNOWN")
                grouped[str(condition)].append(run)

            result = {}

            for condition, runs in grouped.items():

                result[condition] = {
                    "run_count": len(runs),
                    "status_counts": self._status_counts(runs),
                    "metrics": {},
                }

                for metric_name, definition in self.METRIC_DEFINITIONS.items():

                    values = self._metric_values(metric_name, runs)

                    result[condition]["metrics"][metric_name] = {
                        "unit": definition["unit"],
                        "statistics": self.calculate_statistics(values),
                        "missing_measurements": len(runs) - len(values),
                    }

            return result

    def summarize_by_population(self) -> Dict[str, Any]:
        """Group metric statistics by UAV population."""

        with self._lock:

            grouped = defaultdict(list)

            for run in self._runs:
                population = run.get("population")

                if population is not None:
                    grouped[int(population)].append(run)

            result = {}

            for population, runs in sorted(grouped.items()):

                result[str(population)] = {
                    "run_count": len(runs),
                    "metrics": {},
                }

                for metric_name, definition in self.METRIC_DEFINITIONS.items():

                    values = self._metric_values(metric_name, runs)

                    result[str(population)]["metrics"][metric_name] = {
                        "unit": definition["unit"],
                        "statistics": self.calculate_statistics(values),
                        "missing_measurements": len(runs) - len(values),
                    }

            return result

    @staticmethod
    def _status_counts(
        runs: List[Dict[str, Any]],
    ) -> Dict[str, int]:

        counts = defaultdict(int)

        for run in runs:
            counts[run.get("status", "UNKNOWN")] += 1

        return dict(counts)

    # ---------------------------------------------------------
    # Report generation
    # ---------------------------------------------------------

    def generate_report(self) -> Dict[str, Any]:
        """Build the consolidated experiment report."""

        with self._lock:

            statuses = self._status_counts(self._runs)

            report = {
                "report_type": "SAR-SEC-FANET-EXPERIMENT-REPORT",
                "experiment": {
                    "experiment_id": self.experiment_id,
                    "experiment_name": self.experiment_name,
                },
                "generated_at": datetime.now(
                    timezone.utc
                ).isoformat(),
                "campaign_summary": dict(self._campaign_summary),
                "run_summary": {
                    "total_runs": len(self._runs),
                    "status_counts": statuses,
                    "completed_runs": statuses.get("COMPLETED", 0),
                    "failed_runs": statuses.get("FAILED", 0),
                    "cancelled_runs": statuses.get("CANCELLED", 0),
                },
                "metric_summary": self.summarize_metrics(),
                "condition_summary": self.summarize_by_condition(),
                "population_summary": self.summarize_by_population(),
                "metadata": dict(self._metadata),
                "runs": [
                    dict(run)
                    for run in self._runs
                ],
            }

            self._generated_at = report["generated_at"]

            return report

    # ---------------------------------------------------------
    # File export
    # ---------------------------------------------------------

    def _prepare_output_directory(self) -> None:

        try:
            self.output_directory.mkdir(
                parents=True,
                exist_ok=True,
            )

        except OSError as exc:
            raise ExperimentReportError(
                f"Unable to create report directory: {exc}"
            ) from exc

    def export_json(
        self,
        filename: Optional[str] = None,
    ) -> str:

        report = self.generate_report()

        self._prepare_output_directory()

        output = self.output_directory / (
            filename or f"{self.experiment_id}_report.json"
        )

        try:

            with output.open("w", encoding="utf-8") as file:
                json.dump(
                    report,
                    file,
                    indent=4,
                    ensure_ascii=False,
                    allow_nan=False,
                )

        except (OSError, TypeError, ValueError) as exc:
            raise ExperimentReportError(
                f"JSON report export failed: {exc}"
            ) from exc

        return str(output)

    def export_runs_csv(
        self,
        filename: Optional[str] = None,
    ) -> str:

        self._prepare_output_directory()

        output = self.output_directory / (
            filename or f"{self.experiment_id}_runs.csv"
        )

        fields = [
            "run_id",
            "experiment_id",
            "population",
            "condition_id",
            "attack_type",
            "repetition",
            "random_seed",
            "security_enabled",
            "status",
            "simulation_id",
            "execution_time_seconds",
            "computational_overhead_ms",
            "storage_overhead_bytes",
            "communication_overhead_bytes",
            "energy_consumption_joules",
            "error_message",
        ]

        try:

            with output.open(
                "w",
                newline="",
                encoding="utf-8",
            ) as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=fields,
                    extrasaction="ignore",
                )

                writer.writeheader()
                writer.writerows(self._runs)

        except OSError as exc:
            raise ExperimentReportError(
                f"Run CSV export failed: {exc}"
            ) from exc

        return str(output)

    def export_metrics_csv(
        self,
        filename: Optional[str] = None,
    ) -> str:

        self._prepare_output_directory()

        output = self.output_directory / (
            filename or f"{self.experiment_id}_metrics.csv"
        )

        fields = [
            "run_id",
            "population",
            "condition_id",
            "attack_type",
            "repetition",
            "computational_overhead_ms",
            "storage_overhead_bytes",
            "communication_overhead_bytes",
            "energy_consumption_joules",
        ]

        try:

            with output.open(
                "w",
                newline="",
                encoding="utf-8",
            ) as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=fields,
                    extrasaction="ignore",
                )

                writer.writeheader()
                writer.writerows(self._runs)

        except OSError as exc:
            raise ExperimentReportError(
                f"Metrics CSV export failed: {exc}"
            ) from exc

        return str(output)

    def export_text(
        self,
        filename: Optional[str] = None,
    ) -> str:
        """Export a concise human-readable report."""

        report = self.generate_report()

        self._prepare_output_directory()

        output = self.output_directory / (
            filename or f"{self.experiment_id}_report.txt"
        )

        lines = [
            "=" * 72,
            self.experiment_name.upper(),
            "SAR-SEC FANET EXPERIMENTAL REPORT",
            "=" * 72,
            f"Experiment ID: {self.experiment_id}",
            f"Generated: {report['generated_at']}",
            "",
            "RUN SUMMARY",
            "-" * 72,
            f"Total runs: {report['run_summary']['total_runs']}",
            f"Completed: {report['run_summary']['completed_runs']}",
            f"Failed: {report['run_summary']['failed_runs']}",
            f"Cancelled: {report['run_summary']['cancelled_runs']}",
            "",
            "RESEARCH METRICS",
            "-" * 72,
        ]

        for metric_name, metric in report["metric_summary"].items():

            stats = metric["statistics"]

            lines.extend([
                metric["label"],
                f"  Unit: {metric['unit']}",
                f"  Observations: {stats['count']}",
                f"  Mean: {stats['mean']}",
                f"  Median: {stats['median']}",
                f"  Minimum: {stats['minimum']}",
                f"  Maximum: {stats['maximum']}",
                f"  Standard deviation: {stats['standard_deviation']}",
                f"  Missing measurements: {metric['missing_measurements']}",
                "",
            ])

        lines.extend([
            "=" * 72,
            "END OF REPORT",
            "=" * 72,
        ])

        try:
            output.write_text(
                "\n".join(lines),
                encoding="utf-8",
            )

        except OSError as exc:
            raise ExperimentReportError(
                f"Text report export failed: {exc}"
            ) from exc

        return str(output)

    def get_run_count(self) -> int:

        with self._lock:
            return len(self._runs)

    def clear(self) -> None:

        with self._lock:
            self._runs.clear()
            self._campaign_summary.clear()
            self._metadata.clear()
            self._generated_at = None


def create_experiment_report(
    experiment_id: str,
    experiment_name: str = "SAR-Sec FANET",
    output_directory: str = "results/experiments/reports",
) -> ExperimentReport:
    """Create an experiment report generator."""

    return ExperimentReport(
        experiment_id=experiment_id,
        experiment_name=experiment_name,
        output_directory=output_directory,
    )