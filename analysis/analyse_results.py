"""
SAR-Sec FANET — Experimental Results Analysis

Performs descriptive and inferential statistical analysis
of SAR-Sec FANET experimental results.

Statistical methods:
    - Mean, median, standard deviation
    - Minimum and maximum
    - 95% confidence intervals
    - Independent-samples Welch t-test
    - One-way ANOVA
    - Effect size (Cohen's d)
    - ANOVA effect size (eta squared)

The analysis preserves experimental population and
condition dimensions. Missing measurements are excluded
from the relevant metric calculation, never replaced by zero.

This module performs offline analysis only.
"""

from __future__ import annotations

import math

from typing import Any, Dict, List, Optional, Sequence

import numpy as np
from scipy import stats

from analysis.load_results import ResultsLoader


class AnalysisError(RuntimeError):
    """Base exception for experimental analysis failures."""


class AnalysisValidationError(AnalysisError):
    """Raised when analysis input or configuration is invalid."""


class ResultsAnalyzer:
    """Perform statistical analysis of SAR-Sec experimental data."""

    METRICS = {
        "computational_overhead_ms": "Computational Overhead",
        "storage_overhead_bytes": "Storage Overhead",
        "communication_overhead_bytes": "Communication Overhead",
        "energy_consumption_joules": "Energy Consumption",
    }

    CONDITIONS = {
        "BASELINE": "Baseline",
        "SAR-JAM-001": "Jamming",
        "SAR-SPOOF-001": "Spoofing",
        "SAR-REPLAY-001": "Replay",
        "SAR-DOS-001": "Denial of Service",
    }

    def __init__(
        self,
        confidence_level: float = 0.95,
        significance_level: float = 0.05,
        minimum_sample_size: int = 2,
    ) -> None:

        if not 0 < confidence_level < 1:
            raise AnalysisValidationError(
                "Confidence level must be between 0 and 1."
            )

        if not 0 < significance_level < 1:
            raise AnalysisValidationError(
                "Significance level must be between 0 and 1."
            )

        if (
            isinstance(minimum_sample_size, bool)
            or not isinstance(minimum_sample_size, int)
            or minimum_sample_size < 2
        ):
            raise AnalysisValidationError(
                "Minimum sample size must be an integer of at least 2."
            )

        self.confidence_level = confidence_level
        self.significance_level = significance_level
        self.minimum_sample_size = minimum_sample_size

        self._records: List[Dict[str, Any]] = []
        self._results: Dict[str, Any] = {}

    # ---------------------------------------------------------
    # DATA INPUT
    # ---------------------------------------------------------

    def load_records(
        self,
        records: Sequence[Dict[str, Any]],
    ) -> None:
        """Load normalized records from ResultsLoader."""

        if not isinstance(records, (list, tuple)):
            raise AnalysisValidationError(
                "Records must be supplied as a list or tuple."
            )

        if not records:
            raise AnalysisValidationError(
                "No experimental records were supplied."
            )

        required = {
            "run_id",
            "population",
            "condition_id",
            "repetition",
            "status",
        }

        for index, record in enumerate(records):

            if not isinstance(record, dict):
                raise AnalysisValidationError(
                    f"Record {index} must be a dictionary."
                )

            missing = required.difference(record)

            if missing:
                raise AnalysisValidationError(
                    f"Record {index} is missing fields: "
                    f"{sorted(missing)}"
                )

            if str(record["status"]).upper() != "COMPLETED":
                raise AnalysisValidationError(
                    f"Record {record['run_id']} is not completed."
                )

        self._records = [
            dict(record)
            for record in records
        ]

        self._results.clear()

    def load_from_loader(
        self,
        loader: ResultsLoader,
    ) -> None:
        """Load data directly from a ResultsLoader instance."""

        if not isinstance(loader, ResultsLoader):
            raise AnalysisValidationError(
                "Expected a ResultsLoader instance."
            )

        self.load_records(loader.get_records())

    # ---------------------------------------------------------
    # DATA EXTRACTION
    # ---------------------------------------------------------

    def _get_values(
        self,
        metric: str,
        records: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> np.ndarray:

        if metric not in self.METRICS:
            raise AnalysisValidationError(
                f"Unsupported metric: {metric}"
            )

        source = records if records is not None else self._records

        values = []

        for record in source:

            value = record.get(metric)

            if value is None or value == "":
                continue

            if isinstance(value, bool):
                raise AnalysisValidationError(
                    f"Boolean measurement found in {metric}."
                )

            try:
                number = float(value)

            except (TypeError, ValueError) as exc:
                raise AnalysisValidationError(
                    f"Invalid value for {metric}: {value}"
                ) from exc

            if not math.isfinite(number) or number < 0:
                raise AnalysisValidationError(
                    f"Invalid measurement for {metric}: {value}"
                )

            values.append(number)

        return np.asarray(values, dtype=float)

    def _filter_records(
        self,
        population: Optional[int] = None,
        condition_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:

        records = self._records

        if population is not None:
            records = [
                record
                for record in records
                if record["population"] == population
            ]

        if condition_id is not None:

            normalized = condition_id.strip().upper()

            records = [
                record
                for record in records
                if record["condition_id"] == normalized
            ]

        return records

    # ---------------------------------------------------------
    # DESCRIPTIVE STATISTICS
    # ---------------------------------------------------------

    def descriptive_statistics(
        self,
        metric: str,
        records: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:

        values = self._get_values(metric, records)

        count = len(values)

        if count == 0:
            return {
                "metric": metric,
                "count": 0,
                "mean": None,
                "median": None,
                "standard_deviation": None,
                "minimum": None,
                "maximum": None,
                "confidence_interval": None,
            }

        mean = float(np.mean(values))
        median = float(np.median(values))

        standard_deviation = (
            float(np.std(values, ddof=1))
            if count >= 2
            else None
        )

        if count >= 2:

            standard_error = (
                standard_deviation / math.sqrt(count)
            )

            critical_value = stats.t.ppf(
                (1 + self.confidence_level) / 2,
                df=count - 1,
            )

            margin = critical_value * standard_error

            confidence_interval = {
                "lower": mean - margin,
                "upper": mean + margin,
                "confidence_level": self.confidence_level,
            }

        else:
            confidence_interval = None

        return {
            "metric": metric,
            "count": count,
            "mean": mean,
            "median": median,
            "standard_deviation": standard_deviation,
            "minimum": float(np.min(values)),
            "maximum": float(np.max(values)),
            "confidence_interval": confidence_interval,
        }

    def analyze_descriptive_statistics(self) -> Dict[str, Any]:

        results = {}

        for metric in self.METRICS:

            results[metric] = self.descriptive_statistics(
                metric
            )

        self._results["descriptive"] = results

        return results

    # ---------------------------------------------------------
    # GROUPED ANALYSIS
    # ---------------------------------------------------------

    def analyze_by_condition(self) -> Dict[str, Any]:

        results = {}

        condition_ids = sorted({
            record["condition_id"]
            for record in self._records
        })

        for condition_id in condition_ids:

            condition_records = self._filter_records(
                condition_id=condition_id
            )

            results[condition_id] = {
                "condition_name": self.CONDITIONS.get(
                    condition_id,
                    condition_id,
                ),
                "record_count": len(condition_records),
                "metrics": {
                    metric: self.descriptive_statistics(
                        metric,
                        condition_records,
                    )
                    for metric in self.METRICS
                },
            }

        self._results["by_condition"] = results

        return results

    def analyze_by_population(self) -> Dict[str, Any]:

        results = {}

        populations = sorted({
            record["population"]
            for record in self._records
        })

        for population in populations:

            population_records = self._filter_records(
                population=population
            )

            results[population] = {
                "record_count": len(population_records),
                "metrics": {
                    metric: self.descriptive_statistics(
                        metric,
                        population_records,
                    )
                    for metric in self.METRICS
                },
            }

        self._results["by_population"] = results

        return results

    def analyze_by_population_and_condition(self) -> Dict[str, Any]:
        """Preserve both experimental dimensions."""

        results = {}

        populations = sorted({
            record["population"]
            for record in self._records
        })

        conditions = sorted({
            record["condition_id"]
            for record in self._records
        })

        for population in populations:

            results[population] = {}

            for condition_id in conditions:

                grouped_records = self._filter_records(
                    population=population,
                    condition_id=condition_id,
                )

                results[population][condition_id] = {
                    "record_count": len(grouped_records),
                    "metrics": {
                        metric: self.descriptive_statistics(
                            metric,
                            grouped_records,
                        )
                        for metric in self.METRICS
                    },
                }

        self._results["by_population_and_condition"] = results

        return results

    # ---------------------------------------------------------
    # EFFECT SIZE
    # ---------------------------------------------------------

    @staticmethod
    def _cohens_d(
        first: np.ndarray,
        second: np.ndarray,
    ) -> Optional[float]:

        if len(first) < 2 or len(second) < 2:
            return None

        n1 = len(first)
        n2 = len(second)

        variance1 = np.var(first, ddof=1)
        variance2 = np.var(second, ddof=1)

        pooled_variance = (
            ((n1 - 1) * variance1)
            + ((n2 - 1) * variance2)
        ) / (n1 + n2 - 2)

        if pooled_variance <= 0:
            return 0.0

        pooled_standard_deviation = math.sqrt(
            pooled_variance
        )

        return float(
            (np.mean(first) - np.mean(second))
            / pooled_standard_deviation
        )

    # ---------------------------------------------------------
    # INDEPENDENT-SAMPLES T-TEST
    # ---------------------------------------------------------

    def independent_t_test(
        self,
        metric: str,
        first_condition: str,
        second_condition: str = "BASELINE",
        population: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Compare two independent experimental conditions.

        Welch's t-test is used because it does not assume
        equal population variances.
        """

        first_records = self._filter_records(
            population=population,
            condition_id=first_condition,
        )

        second_records = self._filter_records(
            population=population,
            condition_id=second_condition,
        )

        first = self._get_values(metric, first_records)
        second = self._get_values(metric, second_records)

        if (
            len(first) < self.minimum_sample_size
            or len(second) < self.minimum_sample_size
        ):
            return {
                "metric": metric,
                "first_condition": first_condition,
                "second_condition": second_condition,
                "population": population,
                "n_first": len(first),
                "n_second": len(second),
                "test": "Welch independent-samples t-test",
                "t_statistic": None,
                "p_value": None,
                "cohens_d": None,
                "significant": None,
                "status": "INSUFFICIENT_DATA",
            }

        test_result = stats.ttest_ind(
            first,
            second,
            equal_var=False,
            alternative="two-sided",
        )

        p_value = float(test_result.pvalue)

        return {
            "metric": metric,
            "first_condition": first_condition,
            "second_condition": second_condition,
            "population": population,
            "n_first": len(first),
            "n_second": len(second),
            "test": "Welch independent-samples t-test",
            "t_statistic": float(test_result.statistic),
            "p_value": p_value,
            "cohens_d": self._cohens_d(first, second),
            "significance_level": self.significance_level,
            "significant": p_value < self.significance_level,
            "status": "COMPLETED",
        }

    def compare_attacks_with_baseline(
        self,
        population: Optional[int] = None,
    ) -> Dict[str, Any]:

        results = {}

        for metric in self.METRICS:

            results[metric] = {}

            for condition_id in self.CONDITIONS:

                if condition_id == "BASELINE":
                    continue

                results[metric][condition_id] = (
                    self.independent_t_test(
                        metric=metric,
                        first_condition=condition_id,
                        second_condition="BASELINE",
                        population=population,
                    )
                )

        return results

    # ---------------------------------------------------------
    # ONE-WAY ANOVA
    # ---------------------------------------------------------

    def one_way_anova(
        self,
        metric: str,
        population: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Compare the means of available experimental conditions
        using one-way ANOVA.

        Each condition contributes one independent group.
        """

        groups = {}

        condition_ids = sorted({
            record["condition_id"]
            for record in self._records
        })

        for condition_id in condition_ids:

            group_records = self._filter_records(
                population=population,
                condition_id=condition_id,
            )

            values = self._get_values(
                metric,
                group_records,
            )

            if len(values) >= self.minimum_sample_size:
                groups[condition_id] = values

        if len(groups) < 2:
            return {
                "metric": metric,
                "population": population,
                "test": "One-way ANOVA",
                "group_count": len(groups),
                "f_statistic": None,
                "p_value": None,
                "eta_squared": None,
                "significant": None,
                "status": "INSUFFICIENT_DATA",
            }

        samples = list(groups.values())

        test_result = stats.f_oneway(*samples)

        all_values = np.concatenate(samples)

        grand_mean = float(np.mean(all_values))

        between_group_sum_squares = sum(
            len(group) * (
                float(np.mean(group)) - grand_mean
            ) ** 2
            for group in samples
        )

        total_sum_squares = float(
            np.sum((all_values - grand_mean) ** 2)
        )

        eta_squared = (
            between_group_sum_squares / total_sum_squares
            if total_sum_squares > 0
            else 0.0
        )

        p_value = float(test_result.pvalue)

        return {
            "metric": metric,
            "population": population,
            "test": "One-way ANOVA",
            "group_count": len(groups),
            "group_sample_sizes": {
                name: len(values)
                for name, values in groups.items()
            },
            "f_statistic": float(test_result.statistic),
            "p_value": p_value,
            "eta_squared": float(eta_squared),
            "significance_level": self.significance_level,
            "significant": p_value < self.significance_level,
            "status": "COMPLETED",
        }

    def analyze_anova(
        self,
        population: Optional[int] = None,
    ) -> Dict[str, Any]:

        results = {}

        for metric in self.METRICS:

            results[metric] = self.one_way_anova(
                metric=metric,
                population=population,
            )

        self._results["anova"] = results

        return results

    # ---------------------------------------------------------
    # COMPLETE ANALYSIS
    # ---------------------------------------------------------

    def run_full_analysis(self) -> Dict[str, Any]:

        if not self._records:
            raise AnalysisError(
                "No experimental records have been loaded."
            )

        self.analyze_descriptive_statistics()
        self.analyze_by_condition()
        self.analyze_by_population()
        self.analyze_by_population_and_condition()

        self._results["anova_by_population"] = {}

        for population in sorted({
            record["population"]
            for record in self._records
        }):

            self._results["anova_by_population"][population] = (
                self.analyze_anova(population=population)
            )

        self._results["baseline_comparisons"] = {}

        for population in sorted({
            record["population"]
            for record in self._records
        }):

            self._results["baseline_comparisons"][population] = (
                self.compare_attacks_with_baseline(
                    population=population
                )
            )

        self._results["metadata"] = {
            "record_count": len(self._records),
            "confidence_level": self.confidence_level,
            "significance_level": self.significance_level,
            "minimum_sample_size": self.minimum_sample_size,
            "metrics": list(self.METRICS.keys()),
            "statistical_methods": [
                "Descriptive statistics",
                "95% confidence intervals",
                "Welch independent-samples t-test",
                "One-way ANOVA",
                "Cohen's d",
                "Eta squared",
            ],
        }

        return self.get_results()

    # ---------------------------------------------------------
    # RESULTS
    # ---------------------------------------------------------

    def get_results(self) -> Dict[str, Any]:

        return dict(self._results)

    def clear(self) -> None:

        self._records.clear()
        self._results.clear()


def create_results_analyzer(
    confidence_level: float = 0.95,
    significance_level: float = 0.05,
    minimum_sample_size: int = 2,
) -> ResultsAnalyzer:

    return ResultsAnalyzer(
        confidence_level=confidence_level,
        significance_level=significance_level,
        minimum_sample_size=minimum_sample_size,
    )