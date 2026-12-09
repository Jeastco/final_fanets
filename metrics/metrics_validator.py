
"""
SAR-Sec FANET — Metrics Validator

Validates metric measurements before aggregation and export.

Supported categories:
- Computational overhead (milliseconds)
- Storage overhead (bytes)
- Communication overhead (bytes)
- Energy consumption (joules)

This module validates measurement integrity. It does not
establish that a simulation model is physically calibrated
or that a measurement represents a real UAV deployment.
"""

from __future__ import annotations

import math
import threading

from collections import Counter
from typing import Any, Dict, Iterable, List, Optional


class MetricsValidationError(Exception):
    """Base exception for metrics validation."""


class MetricsRecordValidationError(MetricsValidationError):
    """Raised when a measurement record is invalid."""


class MetricsValidator:
    """Validates SAR-Sec simulation metric records."""

    SCHEMAS = {
        "computational_overhead": {
            "value_field": "execution_time_ms",
            "unit": "ms",
        },
        "storage_overhead": {
            "value_field": "storage_bytes",
            "unit": "bytes",
        },
        "communication_overhead": {
            "value_field": "message_size_bytes",
            "unit": "bytes",
        },
        "energy_consumption": {
            "value_field": "energy_joules",
            "unit": "joules",
        },
    }

    VALID_PHASES = {
        "REGISTRATION",
        "TICKETING",
        "SESSION_ESTABLISHMENT",
        "SECURE_COMMUNICATION",
        "SESSION_TERMINATION",
        "KEY_REVOCATION",
        "REKEYING",
        "SIMULATION",
    }

    def __init__(
        self,
        strict: bool = True,
        allow_zero: bool = True,
    ) -> None:

        self.strict = strict
        self.allow_zero = allow_zero

        self._lock = threading.RLock()

        self._validation_history: List[Dict[str, Any]] = []

    # --------------------------------------------------------
    # BASIC VALIDATION
    # --------------------------------------------------------

    @staticmethod
    def _is_valid_number(value: Any) -> bool:

        if isinstance(value, bool):
            return False

        if not isinstance(value, (int, float)):
            return False

        return math.isfinite(float(value))

    @staticmethod
    def _validate_identifier(
        value: Any,
        field_name: str,
    ) -> Optional[str]:

        if value is None:
            return None

        if not isinstance(value, str) or not value.strip():
            raise MetricsRecordValidationError(
                f"{field_name} must be a non-empty string."
            )

        return value.strip()

    # --------------------------------------------------------
    # INDIVIDUAL RECORD VALIDATION
    # --------------------------------------------------------

    def validate_record(
        self,
        metric_type: str,
        record: Dict[str, Any],
        *,
        require_context: bool = False,
    ) -> Dict[str, Any]:

        errors: List[str] = []
        warnings: List[str] = []

        if metric_type not in self.SCHEMAS:

            raise MetricsRecordValidationError(
                f"Unsupported metric type: {metric_type}"
            )

        if not isinstance(record, dict):

            raise MetricsRecordValidationError(
                "Measurement record must be a dictionary."
            )

        schema = self.SCHEMAS[metric_type]

        value_field = schema["value_field"]

        # Required measurement field.
        if value_field not in record:

            errors.append(
                f"Missing required field: {value_field}"
            )

        else:

            value = record[value_field]

            if not self._is_valid_number(value):

                errors.append(
                    f"{value_field} must be a finite numeric value."
                )

            elif float(value) < 0:

                errors.append(
                    f"{value_field} cannot be negative."
                )

            elif float(value) == 0 and not self.allow_zero:

                errors.append(
                    f"{value_field} cannot be zero."
                )

        # Optional contextual fields.
        for field in (
            "uav_id",
            "phase",
        ):

            if field in record and record[field] is not None:

                if not isinstance(record[field], str):

                    errors.append(
                        f"{field} must be a string."
                    )

        phase = record.get("phase")

        if (
            phase is not None
            and isinstance(phase, str)
            and phase.upper() not in self.VALID_PHASES
        ):

            warnings.append(
                f"Unrecognized protocol phase: {phase}"
            )

        # Timestamp validation.
        timestamp = record.get("timestamp")

        if timestamp is not None:

            if (
                not self._is_valid_number(timestamp)
                or float(timestamp) < 0
            ):

                errors.append(
                    "timestamp must be a finite non-negative number."
                )

        # Metadata validation.
        metadata = record.get("metadata", {})

        if not isinstance(metadata, dict):

            errors.append(
                "metadata must be a dictionary."
            )

        # Optional experiment context.
        if require_context:

            for field in (
                "simulation_id",
                "scenario_id",
                "repetition",
                "uav_count",
            ):

                if field not in record or record[field] is None:

                    errors.append(
                        f"Missing experiment context: {field}"
                    )

        repetition = record.get("repetition")

        if repetition is not None:

            if (
                isinstance(repetition, bool)
                or not isinstance(repetition, int)
                or repetition < 0
            ):

                errors.append(
                    "repetition must be a non-negative integer."
                )

        uav_count = record.get("uav_count")

        if uav_count is not None:

            if (
                isinstance(uav_count, bool)
                or not isinstance(uav_count, int)
                or uav_count <= 0
            ):

                errors.append(
                    "uav_count must be a positive integer."
                )

        # Unit consistency.
        supplied_unit = record.get("unit")

        if (
            supplied_unit is not None
            and supplied_unit != schema["unit"]
        ):

            errors.append(
                f"Expected unit '{schema['unit']}', "
                f"received '{supplied_unit}'."
            )

        report = {
            "valid": len(errors) == 0,
            "metric_type": metric_type,
            "expected_unit": schema["unit"],
            "errors": errors,
            "warnings": warnings,
        }

        self._record_validation(report)

        if errors and self.strict:

            raise MetricsRecordValidationError(
                "; ".join(errors)
            )

        return report

    # --------------------------------------------------------
    # BATCH VALIDATION
    # --------------------------------------------------------

    def validate_batch(
        self,
        metric_type: str,
        records: Iterable[Dict[str, Any]],
        *,
        require_context: bool = False,
    ) -> Dict[str, Any]:

        if isinstance(records, dict):

            raise MetricsRecordValidationError(
                "Batch input must be an iterable of records."
            )

        valid_records = []
        invalid_records = []

        for index, record in enumerate(records):

            try:

                report = self.validate_record(
                    metric_type,
                    record,
                    require_context=require_context,
                )

                if report["valid"]:

                    valid_records.append({
                        "index": index,
                        "record": record,
                    })

                else:

                    invalid_records.append({
                        "index": index,
                        "record": record,
                        "errors": report["errors"],
                    })

            except MetricsRecordValidationError as exc:

                invalid_records.append({
                    "index": index,
                    "record": record,
                    "errors": [str(exc)],
                })

        return {
            "metric_type": metric_type,
            "total_records": (
                len(valid_records) + len(invalid_records)
            ),
            "valid_count": len(valid_records),
            "invalid_count": len(invalid_records),
            "valid_records": valid_records,
            "invalid_records": invalid_records,
            "passed": len(invalid_records) == 0,
        }

    # --------------------------------------------------------
    # CROSS-RECORD DUPLICATE CHECK
    # --------------------------------------------------------

    @staticmethod
    def find_duplicates(
        records: Iterable[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:

        seen = {}
        duplicates = []

        for index, record in enumerate(records):

            if not isinstance(record, dict):
                continue

            key = (
                record.get("simulation_id"),
                record.get("scenario_id"),
                record.get("repetition"),
                record.get("metric_type"),
                record.get("uav_id"),
                record.get("phase"),
                record.get("timestamp"),
                record.get("value"),
            )

            if key in seen:

                duplicates.append({
                    "first_index": seen[key],
                    "duplicate_index": index,
                    "key": key,
                })

            else:

                seen[key] = index

        return duplicates

    # --------------------------------------------------------
    # AGGREGATION INPUT VALIDATION
    # --------------------------------------------------------

    def validate_aggregator_input(
        self,
        records: Iterable[Dict[str, Any]],
    ) -> Dict[str, Any]:

        records = list(records)

        errors = []
        warnings = []

        allowed_types = set(self.SCHEMAS)

        for index, record in enumerate(records):

            if not isinstance(record, dict):

                errors.append(
                    f"Record {index} is not a dictionary."
                )

                continue

            metric_type = record.get("metric_type")

            if metric_type not in allowed_types:

                errors.append(
                    f"Record {index} has unsupported metric_type."
                )

                continue

            value_field = self.SCHEMAS[
                metric_type
            ]["value_field"]

            if "value" not in record:

                errors.append(
                    f"Record {index} is missing normalized value."
                )

            elif (
                not self._is_valid_number(record["value"])
                or float(record["value"]) < 0
            ):

                errors.append(
                    f"Record {index} has an invalid normalized value."
                )

            if record.get("unit") != self.SCHEMAS[metric_type]["unit"]:

                errors.append(
                    f"Record {index} has an inconsistent unit."
                )

            if record.get("scenario_id") is None:

                warnings.append(
                    f"Record {index} has no scenario identifier."
                )

            if record.get("repetition") is None:

                warnings.append(
                    f"Record {index} has no repetition identifier."
                )

        duplicates = self.find_duplicates(records)

        if duplicates:

            warnings.append(
                f"{len(duplicates)} potential duplicate records found."
            )

        return {
            "valid": len(errors) == 0,
            "record_count": len(records),
            "error_count": len(errors),
            "warning_count": len(warnings),
            "errors": errors,
            "warnings": warnings,
            "potential_duplicates": duplicates,
        }

    # --------------------------------------------------------
    # VALIDATION HISTORY
    # --------------------------------------------------------

    def _record_validation(
        self,
        report: Dict[str, Any],
    ) -> None:

        with self._lock:

            self._validation_history.append(
                dict(report)
            )

    def get_validation_history(
        self,
    ) -> List[Dict[str, Any]]:

        with self._lock:

            return [
                dict(item)
                for item in self._validation_history
            ]

    def get_validation_summary(
        self,
    ) -> Dict[str, Any]:

        with self._lock:

            history = list(self._validation_history)

        counts = Counter(
            item["metric_type"]
            for item in history
        )

        valid_count = sum(
            1 for item in history
            if item["valid"]
        )

        return {
            "total_validations": len(history),
            "valid_count": valid_count,
            "invalid_count": len(history) - valid_count,
            "by_metric_type": dict(counts),
        }

    def clear_history(self) -> None:

        with self._lock:

            self._validation_history.clear()
