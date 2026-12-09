
"""
SAR-Sec FANET — Storage Metrics

Measures storage overhead associated with SAR-Sec protocol
data structures and serialized protocol records.

Primary measurement:
    Serialized storage size in bytes.

Supported measurements:
- Serialized JSON objects.
- Raw byte sequences.
- Certificate and ticket records.
- Session and key-management records.
- Per-UAV and per-protocol-phase storage.
- Aggregated storage statistics.

Measurements represent serialized data size, not total
operating-system memory consumption or disk allocation.
"""

from __future__ import annotations

import json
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


class StorageMetricsError(Exception):
    """Base exception for storage metric errors."""


class StorageMeasurementError(StorageMetricsError):
    """Raised when a storage measurement is invalid."""


@dataclass
class StorageMeasurement:
    """Represents one storage measurement."""

    record_type: str
    storage_bytes: int

    uav_id: Optional[str] = None
    phase: Optional[str] = None
    storage_category: Optional[str] = None

    timestamp: float = field(default_factory=time.time)

    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "record_type": self.record_type,
            "storage_bytes": self.storage_bytes,
            "uav_id": self.uav_id,
            "phase": self.phase,
            "storage_category": self.storage_category,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


class StorageMetrics:
    """
    Measures serialized storage requirements for SAR-Sec.

    An optional central MetricsCollector receives every
    successfully recorded storage measurement.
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

        self.measurements: List[StorageMeasurement] = []

        self._lock = threading.RLock()

    # --------------------------------------------------------
    # VALIDATION
    # --------------------------------------------------------

    @staticmethod
    def _validate_record_type(record_type: str) -> str:

        if not isinstance(record_type, str):
            raise StorageMeasurementError(
                "record_type must be a string."
            )

        record_type = record_type.strip()

        if not record_type:
            raise StorageMeasurementError(
                "record_type cannot be empty."
            )

        return record_type

    @staticmethod
    def _validate_size(storage_bytes: int) -> int:

        if isinstance(storage_bytes, bool):
            raise StorageMeasurementError(
                "Storage size must be an integer."
            )

        if not isinstance(storage_bytes, int):
            raise StorageMeasurementError(
                "Storage size must be an integer."
            )

        if storage_bytes < 0:
            raise StorageMeasurementError(
                "Storage size cannot be negative."
            )

        return storage_bytes

    # --------------------------------------------------------
    # SERIALIZATION
    # --------------------------------------------------------

    @staticmethod
    def serialized_size(data: Any) -> int:
        """
        Calculate the UTF-8 JSON serialized size of an object.

        The object must be JSON serializable. Unsupported
        Python objects are rejected rather than measured
        using an arbitrary fallback representation.
        """

        try:
            serialized = json.dumps(
                data,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )

            return len(serialized.encode("utf-8"))

        except (TypeError, ValueError, OverflowError) as exc:
            raise StorageMeasurementError(
                "Object cannot be serialized as valid JSON."
            ) from exc

    @staticmethod
    def raw_size(data: bytes) -> int:
        """Return the exact length of a byte sequence."""

        if not isinstance(data, bytes):
            raise StorageMeasurementError(
                "Raw storage measurement requires bytes."
            )

        return len(data)

    # --------------------------------------------------------
    # GENERAL MEASUREMENT
    # --------------------------------------------------------

    def record_storage(
        self,
        record_type: str,
        storage_bytes: int,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        storage_category: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> StorageMeasurement:

        record_type = self._validate_record_type(
            record_type
        )

        storage_bytes = self._validate_size(storage_bytes)

        measurement = StorageMeasurement(
            record_type=record_type,
            storage_bytes=storage_bytes,
            uav_id=uav_id,
            phase=phase,
            storage_category=storage_category,
            metadata=dict(metadata or {}),
        )

        if self.collector is not None:
            try:
                self.collector.record_storage_overhead(
                    storage_bytes,
                    uav_id=uav_id,
                    phase=phase,
                    metadata={
                        "record_type": record_type,
                        "storage_category": storage_category,
                        **dict(metadata or {}),
                    },
                )

            except MetricsCollectorError as exc:
                raise StorageMetricsError(
                    f"Central metric collection failed: {exc}"
                ) from exc

        with self._lock:
            self.measurements.append(measurement)

        return measurement

    # --------------------------------------------------------
    # OBJECT MEASUREMENT
    # --------------------------------------------------------

    def measure_object(
        self,
        record_type: str,
        data: Any,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        storage_category: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> StorageMeasurement:
        """
        Measure the UTF-8 JSON serialized size of a record.
        """

        size = self.serialized_size(data)

        return self.record_storage(
            record_type,
            size,
            uav_id=uav_id,
            phase=phase,
            storage_category=storage_category,
            metadata={
                "measurement_method": "json_utf8_serialization",
                **dict(metadata or {}),
            },
        )

    def measure_bytes(
        self,
        record_type: str,
        data: bytes,
        *,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        storage_category: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> StorageMeasurement:
        """Measure the exact size of raw serialized bytes."""

        size = self.raw_size(data)

        return self.record_storage(
            record_type,
            size,
            uav_id=uav_id,
            phase=phase,
            storage_category=storage_category,
            metadata={
                "measurement_method": "raw_byte_length",
                **dict(metadata or {}),
            },
        )

    # --------------------------------------------------------
    # PROTOCOL RECORD HELPERS
    # --------------------------------------------------------

    def measure_certificate(
        self,
        certificate: Any,
        *,
        uav_id: Optional[str] = None,
    ) -> StorageMeasurement:

        return self.measure_object(
            "certificate",
            certificate,
            uav_id=uav_id,
            phase="REGISTRATION",
            storage_category="CERTIFICATE",
        )

    def measure_ticket(
        self,
        ticket: Any,
        *,
        uav_id: Optional[str] = None,
    ) -> StorageMeasurement:

        return self.measure_object(
            "ticket",
            ticket,
            uav_id=uav_id,
            phase="TICKETING",
            storage_category="TICKET",
        )

    def measure_session_record(
        self,
        session_record: Any,
        *,
        uav_id: Optional[str] = None,
    ) -> StorageMeasurement:

        return self.measure_object(
            "session_record",
            session_record,
            uav_id=uav_id,
            phase="SESSION_ESTABLISHMENT",
            storage_category="SESSION",
        )

    def measure_key_metadata(
        self,
        key_metadata: Any,
        *,
        uav_id: Optional[str] = None,
    ) -> StorageMeasurement:

        return self.measure_object(
            "key_metadata",
            key_metadata,
            uav_id=uav_id,
            phase="SESSION_ESTABLISHMENT",
            storage_category="KEY_METADATA",
        )

    # --------------------------------------------------------
    # RETRIEVAL
    # --------------------------------------------------------

    def get_measurements(
        self,
        record_type: Optional[str] = None,
        uav_id: Optional[str] = None,
        phase: Optional[str] = None,
        storage_category: Optional[str] = None,
    ) -> List[StorageMeasurement]:

        with self._lock:
            results = list(self.measurements)

        if record_type is not None:
            results = [
                item for item in results
                if item.record_type == record_type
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

        if storage_category is not None:
            results = [
                item for item in results
                if item.storage_category == storage_category
            ]

        return results

    # --------------------------------------------------------
    # STATISTICS
    # --------------------------------------------------------

    @staticmethod
    def _calculate_statistics(
        values: List[int],
    ) -> Dict[str, Any]:

        if not values:
            return {
                "count": 0,
                "total_bytes": 0,
                "mean_bytes": None,
                "median_bytes": None,
                "minimum_bytes": None,
                "maximum_bytes": None,
                "standard_deviation_bytes": None,
            }

        return {
            "count": len(values),
            "total_bytes": sum(values),
            "mean_bytes": statistics.mean(values),
            "median_bytes": statistics.median(values),
            "minimum_bytes": min(values),
            "maximum_bytes": max(values),
            "standard_deviation_bytes": (
                statistics.stdev(values)
                if len(values) > 1 else 0.0
            ),
        }

    def get_summary(self) -> Dict[str, Any]:

        with self._lock:
            measurements = list(self.measurements)

        grouped: Dict[str, List[int]] = {}

        for item in measurements:
            grouped.setdefault(
                item.record_type, []
            ).append(item.storage_bytes)

        category_totals: Dict[str, int] = {}

        for item in measurements:
            category = (
                item.storage_category or "UNCATEGORIZED"
            )

            category_totals[category] = (
                category_totals.get(category, 0)
                + item.storage_bytes
            )

        all_values = [
            item.storage_bytes
            for item in measurements
        ]

        return {
            "total_measurements": len(measurements),
            "total_storage_bytes": sum(all_values),
            "overall": self._calculate_statistics(
                all_values
            ),
            "record_types": {
                record_type: self._calculate_statistics(
                    values
                )
                for record_type, values in grouped.items()
            },
            "storage_category_totals": category_totals,
            "unit": "bytes",
            "measurement_basis": "serialized_data_size",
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

        with self._lock:
            self.measurements.clear()
