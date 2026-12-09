
"""
SAR-Sec FANET — Metrics Package

Central package interface for collecting, measuring,
aggregating and validating simulation metrics.

Metric categories:
1. Computational overhead
2. Storage overhead
3. Communication overhead
4. Energy consumption
"""

from .metrics_collector import (
    MetricType,
    MetricUnit,
    MetricMeasurement,
    MetricsCollector,
    MetricsCollectorError,
)

from .computational_metrics import (
    ComputationalMeasurement,
    ComputationalMetrics,
    ComputationalMetricsError,
)

from .storage_metrics import (
    StorageMeasurement,
    StorageMetrics,
    StorageMetricsError,
)

from .communication_metrics import (
    CommunicationMeasurement,
    CommunicationMetrics,
    CommunicationMetricsError,
)

from .energy_metrics import (
    EnergyMeasurement,
    EnergyMetrics,
    EnergyMetricsError,
)

from .metrics_aggregator import (
    MetricsAggregator,
    MetricsAggregationError,
    MetricsAggregationValidationError,
)

from .metrics_validator import (
    MetricsValidator,
    MetricsValidationError,
    MetricsRecordValidationError,
)


__version__ = "1.0.0"

__author__ = "SAR-Sec FANET Research Project"


__all__ = [
    # Collector
    "MetricType",
    "MetricUnit",
    "MetricMeasurement",
    "MetricsCollector",
    "MetricsCollectorError",

    # Computational metrics
    "ComputationalMeasurement",
    "ComputationalMetrics",
    "ComputationalMetricsError",

    # Storage metrics
    "StorageMeasurement",
    "StorageMetrics",
    "StorageMetricsError",

    # Communication metrics
    "CommunicationMeasurement",
    "CommunicationMetrics",
    "CommunicationMetricsError",

    # Energy metrics
    "EnergyMeasurement",
    "EnergyMetrics",
    "EnergyMetricsError",

    # Aggregation
    "MetricsAggregator",
    "MetricsAggregationError",
    "MetricsAggregationValidationError",

    # Validation
    "MetricsValidator",
    "MetricsValidationError",
    "MetricsRecordValidationError",
]
