"""
SAR-Sec FANET — Experimental Results Loader

Loads, validates, normalizes, and prepares experimental
results for statistical analysis.

Supported formats:
    - JSON
    - CSV

Research metrics:
    - Computational overhead (ms)
    - Storage overhead (bytes)
    - Communication overhead (bytes)
    - Energy consumption (joules)

Experimental conditions:
    - BASELINE
    - JAMMING
    - SPOOFING
    - REPLAY
    - DOS

This module performs no statistical inference.
"""

from __future__ import annotations

import csv
import json
import math

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence


class ResultsLoaderError(RuntimeError):
    """Base exception for results loading failures."""


class ResultsValidationError(ResultsLoaderError):
    """Raised when experimental result data is invalid."""


class ResultsLoader:
    """Load and validate SAR-Sec experimental datasets."""

    ACTIVE_ATTACK_TYPES = frozenset({
        "JAMMING",
        "SPOOFING",
        "REPLAY",
        "DOS",
    })

    VALID_CONDITIONS = frozenset({
        "BASELINE",
        "SAR-JAM-001",
        "SAR-SPOOF-001",
        "SAR-REPLAY-001",
        "SAR-DOS-001",
    })

    METRIC_FIELDS = {
        "computational_overhead_ms": "milliseconds",
        "storage_overhead_bytes": "bytes",
        "communication_overhead_bytes": "bytes",
        "energy_consumption_joules": "joules",
    }

    REQUIRED_FIELDS = {
        "run_id",
        "population",
        "condition_id",
        "repetition",
        "status",
    }

    def __init__(
        self,
        expected_populations: Optional[Sequence[int]] = None,
        strict: bool = True,
        completed_only: bool = True,
    ) -> None:

        self.expected_populations = (
            tuple(expected_populations)
            if expected_populations is not None
            else (10, 20, 30, 40, 50)
        )

        if not self.expected_populations:
            raise ResultsValidationError(
                "Expected populations cannot be empty."
            )

        if any(
            isinstance(value, bool)
            or not isinstance(value, int)
            or value <= 0
            for value in self.expected_populations
        ):
            raise ResultsValidationError(
                "Expected populations must be positive integers."
            )

        if len(set(self.expected_populations)) != len(
            self.expected_populations
        ):
            raise ResultsValidationError(
                "Expected populations must be unique."
            )

        if not isinstance(strict, bool):
            raise ResultsValidationError(
                "strict must be a boolean."
            )

        if not isinstance(completed_only, bool):
            raise ResultsValidationError(
                "completed_only must be a boolean."
            )

        self.strict = strict
        self.completed_only = completed_only

        self._records: List[Dict[str, Any]] = []
        self._validation_warnings: List[str] = []
        self._source_files: List[str] = []

    # ---------------------------------------------------------
    # FILE LOADING
    # ---------------------------------------------------------

    def load_file(
        self,
        filepath: str | Path,
        replace: bool = True,
    ) -> List[Dict[str, Any]]:
        """Load a CSV or JSON experimental result file."""

        path = Path(filepath)

        if not path.exists():
            raise ResultsLoaderError(
                f"Results file does not exist: {path}"
            )

        if not path.is_file():
            raise ResultsLoaderError(
                f"Expected a file, received: {path}"
            )

        suffix = path.suffix.lower()

        if suffix == ".csv":
            records = self._load_csv(path)

        elif suffix == ".json":
            records = self._load_json(path)

        else:
            raise ResultsLoaderError(
                f"Unsupported results format: {suffix}"
            )

        validated = self.validate_records(records)

        if replace:
            self._records = validated
            self._source_files = [str(path.resolve())]
        else:
            self.add_records(validated)
            self._source_files.append(str(path.resolve()))

        return self.get_records()

    def load_files(
        self,
        filepaths: Sequence[str | Path],
        replace: bool = True,
    ) -> List[Dict[str, Any]]:
        """Load multiple compatible result files."""

        if not filepaths:
            raise ResultsLoaderError(
                "At least one results file must be supplied."
            )

        combined = []

        for filepath in filepaths:

            path = Path(filepath)

            if not path.exists() or not path.is_file():
                raise ResultsLoaderError(
                    f"Results file not found: {path}"
                )

            if path.suffix.lower() == ".csv":
                combined.extend(self._load_csv(path))

            elif path.suffix.lower() == ".json":
                combined.extend(self._load_json(path))

            else:
                raise ResultsLoaderError(
                    f"Unsupported results format: {path.suffix}"
                )

        validated = self.validate_records(combined)

        if replace:
            self._records = validated
            self._source_files = [
                str(Path(path).resolve())
                for path in filepaths
            ]
        else:
            self.add_records(validated)
            self._source_files.extend([
                str(Path(path).resolve())
                for path in filepaths
            ])

        return self.get_records()

    @staticmethod
    def _load_csv(path: Path) -> List[Dict[str, Any]]:

        try:
            with path.open(
                "r",
                newline="",
                encoding="utf-8-sig",
            ) as file:

                reader = csv.DictReader(file)

                if not reader.fieldnames:
                    raise ResultsValidationError(
                        f"CSV file has no header: {path}"
                    )

                return [
                    dict(row)
                    for row in reader
                ]

        except (OSError, csv.Error) as exc:
            raise ResultsLoaderError(
                f"Unable to read CSV file {path}: {exc}"
            ) from exc

    @staticmethod
    def _load_json(path: Path) -> List[Dict[str, Any]]:

        try:
            with path.open("r", encoding="utf-8") as file:
                payload = json.load(file)

        except (OSError, json.JSONDecodeError) as exc:
            raise ResultsLoaderError(
                f"Unable to read JSON file {path}: {exc}"
            ) from exc

        if isinstance(payload, list):
            records = payload

        elif isinstance(payload, dict):

            if isinstance(payload.get("runs"), list):
                records = payload["runs"]

            elif isinstance(payload.get("results"), list):
                records = payload["results"]

            elif isinstance(payload.get("records"), list):
                records = payload["records"]

            else:
                raise ResultsValidationError(
                    "JSON must contain a runs, results, or records list."
                )

        else:
            raise ResultsValidationError(
                "JSON root must be an object or list."
            )

        if not all(isinstance(record, dict) for record in records):
            raise ResultsValidationError(
                "Every JSON result record must be an object."
            )

        return records

    # ---------------------------------------------------------
    # NORMALIZATION
    # ---------------------------------------------------------

    @staticmethod
    def _parse_number(
        value: Any,
        field: str,
        allow_missing: bool = True,
    ) -> Optional[float]:

        if value is None or value == "":
            if allow_missing:
                return None

            raise ResultsValidationError(
                f"Missing required numeric field: {field}"
            )

        if isinstance(value, bool):
            raise ResultsValidationError(
                f"Boolean value is invalid for {field}."
            )

        try:
            number = float(value)

        except (TypeError, ValueError) as exc:
            raise ResultsValidationError(
                f"Invalid numeric value for {field}: {value}"
            ) from exc

        if not math.isfinite(number) or number < 0:
            raise ResultsValidationError(
                f"{field} must be finite and non-negative."
            )

        return number

    @staticmethod
    def _parse_integer(
        value: Any,
        field: str,
    ) -> int:

        if isinstance(value, bool):
            raise ResultsValidationError(
                f"Invalid integer value for {field}."
            )

        try:
            number = float(value)

        except (TypeError, ValueError) as exc:
            raise ResultsValidationError(
                f"Invalid integer value for {field}: {value}"
            ) from exc

        if not math.isfinite(number) or not number.is_integer():
            raise ResultsValidationError(
                f"{field} must be a finite integer."
            )

        return int(number)

    @staticmethod
    def _parse_boolean(value: Any, field: str) -> Optional[bool]:

        if value is None or value == "":
            return None

        if isinstance(value, bool):
            return value

        if isinstance(value, int) and value in (0, 1):
            return bool(value)

        if isinstance(value, str):

            normalized = value.strip().lower()

            if normalized in ("true", "1", "yes"):
                return True

            if normalized in ("false", "0", "no"):
                return False

        raise ResultsValidationError(
            f"Invalid boolean value for {field}: {value}"
        )

    def _normalize_record(
        self,
        raw: Dict[str, Any],
    ) -> Dict[str, Any]:

        record = dict(raw)

        missing = self.REQUIRED_FIELDS.difference(record)

        if missing:
            raise ResultsValidationError(
                f"Missing required fields: {sorted(missing)}"
            )

        run_id = record.get("run_id")

        if not isinstance(run_id, str) or not run_id.strip():
            raise ResultsValidationError(
                "run_id must be a non-empty string."
            )

        condition_id = str(record["condition_id"]).strip().upper()

        if condition_id not in self.VALID_CONDITIONS:
            raise ResultsValidationError(
                f"Unknown experimental condition: {condition_id}"
            )

        population = self._parse_integer(
            record["population"],
            "population",
        )

        if population not in self.expected_populations:
            raise ResultsValidationError(
                f"Unexpected UAV population: {population}"
            )

        repetition = self._parse_integer(
            record["repetition"],
            "repetition",
        )

        if repetition < 0:
            raise ResultsValidationError(
                "repetition cannot be negative."
            )

        status = str(record["status"]).strip().upper()

        if status not in {
            "COMPLETED",
            "FAILED",
            "CANCELLED",
            "PENDING",
            "RUNNING",
        }:
            raise ResultsValidationError(
                f"Unknown run status: {status}"
            )

        record["run_id"] = run_id.strip()
        record["condition_id"] = condition_id
        record["population"] = population
        record["repetition"] = repetition
        record["status"] = status

        if record.get("attack_type") in ("", None):
            record["attack_type"] = (
                None if condition_id == "BASELINE"
                else self._attack_from_condition(condition_id)
            )
        else:
            record["attack_type"] = str(
                record["attack_type"]
            ).strip().upper()

        if condition_id == "BASELINE" and record["attack_type"] is not None:
            raise ResultsValidationError(
                "Baseline runs cannot have an attack type."
            )

        if (
            condition_id != "BASELINE"
            and record["attack_type"] not in self.ACTIVE_ATTACK_TYPES
        ):
            raise ResultsValidationError(
                f"Invalid attack type for {condition_id}."
            )

        if record.get("security_enabled") not in (None, ""):
            record["security_enabled"] = self._parse_boolean(
                record["security_enabled"],
                "security_enabled",
            )

        for field in self.METRIC_FIELDS:

            record[field] = self._parse_number(
                record.get(field),
                field,
            )

        record["execution_time_seconds"] = self._parse_number(
            record.get("execution_time_seconds"),
            "execution_time_seconds",
        )

        return record

    @staticmethod
    def _attack_from_condition(condition_id: str) -> Optional[str]:

        mapping = {
            "SAR-JAM-001": "JAMMING",
            "SAR-SPOOF-001": "SPOOFING",
            "SAR-REPLAY-001": "REPLAY",
            "SAR-DOS-001": "DOS",
        }

        return mapping.get(condition_id)

    # ---------------------------------------------------------
    # DATA VALIDATION
    # ---------------------------------------------------------

    def validate_records(
        self,
        records: Sequence[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Validate and normalize experimental records."""

        if not isinstance(records, (list, tuple)):
            raise ResultsValidationError(
                "Records must be supplied as a list or tuple."
            )

        validated = []
        warnings = []

        seen_ids = set()

        for index, raw in enumerate(records):

            try:
                if not isinstance(raw, dict):
                    raise ResultsValidationError(
                        "Record must be a dictionary."
                    )

                record = self._normalize_record(raw)

                if record["run_id"] in seen_ids:
                    raise ResultsValidationError(
                        f"Duplicate run ID: {record['run_id']}"
                    )

                seen_ids.add(record["run_id"])

                missing_metrics = [
                    field
                    for field in self.METRIC_FIELDS
                    if record[field] is None
                ]

                if missing_metrics:
                    warnings.append(
                        f"{record['run_id']}: missing measurements "
                        f"{missing_metrics}"
                    )

                if (
                    self.completed_only
                    and record["status"] != "COMPLETED"
                ):
                    warnings.append(
                        f"{record['run_id']}: excluded because "
                        f"status is {record['status']}"
                    )
                    continue

                validated.append(record)

            except ResultsValidationError as exc:

                if self.strict:
                    raise ResultsValidationError(
                        f"Record {index}: {exc}"
                    ) from exc

                warnings.append(
                    f"Record {index}: {exc}"
                )

        self._validation_warnings.extend(warnings)

        return validated

    # ---------------------------------------------------------
    # RECORD MANAGEMENT
    # ---------------------------------------------------------

    def add_records(
        self,
        records: Sequence[Dict[str, Any]],
    ) -> int:
        """Add validated records without duplicate run IDs."""

        validated = self.validate_records(records)

        existing_ids = {
            record["run_id"]
            for record in self._records
        }

        incoming_ids = {
            record["run_id"]
            for record in validated
        }

        duplicates = existing_ids.intersection(incoming_ids)

        if duplicates:
            raise ResultsValidationError(
                f"Duplicate run IDs already loaded: {sorted(duplicates)}"
            )

        self._records.extend(validated)

        return len(validated)

    def get_records(self) -> List[Dict[str, Any]]:
        """Return a copy of loaded experimental records."""

        return [
            dict(record)
            for record in self._records
        ]

    def get_records_by_condition(
        self,
        condition_id: str,
    ) -> List[Dict[str, Any]]:

        normalized = condition_id.strip().upper()

        return [
            dict(record)
            for record in self._records
            if record["condition_id"] == normalized
        ]

    def get_records_by_population(
        self,
        population: int,
    ) -> List[Dict[str, Any]]:

        return [
            dict(record)
            for record in self._records
            if record["population"] == population
        ]

    def get_records_by_metric(
        self,
        metric_name: str,
    ) -> List[Dict[str, Any]]:

        if metric_name not in self.METRIC_FIELDS:
            raise ResultsValidationError(
                f"Unknown metric: {metric_name}"
            )

        return [
            dict(record)
            for record in self._records
            if record[metric_name] is not None
        ]

    # ---------------------------------------------------------
    # DATASET SUMMARY
    # ---------------------------------------------------------

    def get_dataset_summary(self) -> Dict[str, Any]:

        total = len(self._records)

        metric_coverage = {}

        for metric in self.METRIC_FIELDS:

            observed = sum(
                record[metric] is not None
                for record in self._records
            )

            metric_coverage[metric] = {
                "observed": observed,
                "missing": total - observed,
                "coverage_percentage": (
                    observed / total * 100
                    if total else 0.0
                ),
                "unit": self.METRIC_FIELDS[metric],
            }

        conditions = sorted({
            record["condition_id"]
            for record in self._records
        })

        populations = sorted({
            record["population"]
            for record in self._records
        })

        return {
            "total_records": total,
            "conditions": conditions,
            "populations": populations,
            "metric_coverage": metric_coverage,
            "source_files": list(self._source_files),
            "validation_warning_count": len(
                self._validation_warnings
            ),
        }

    def get_validation_warnings(self) -> List[str]:

        return list(self._validation_warnings)

    def clear(self) -> None:

        self._records.clear()
        self._validation_warnings.clear()
        self._source_files.clear()


def create_results_loader(
    expected_populations: Optional[Sequence[int]] = None,
    strict: bool = True,
    completed_only: bool = True,
) -> ResultsLoader:
    """Create a configured experimental results loader."""

    return ResultsLoader(
        expected_populations=expected_populations,
        strict=strict,
        completed_only=completed_only,
    )