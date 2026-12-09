"""
SAR-Sec FANET — Statistical Validation and Inference

Provides statistical tools for validating and interpreting
experimental results.

Methods:
    - Shapiro-Wilk normality test
    - Levene's homogeneity-of-variance test
    - Welch's independent-samples t-test
    - One-way ANOVA
    - Holm-Bonferroni correction
    - Confidence intervals
    - Cohen's d
    - Eta squared
    - Effect-size interpretation

All statistical functions operate on supplied observations.
Missing measurements are not converted to zero.
"""

from __future__ import annotations

import math

from typing import Any, Dict, List, Optional, Sequence

import numpy as np
from scipy import stats


class StatisticalAnalysisError(RuntimeError):
    """Base exception for statistical analysis failures."""


class StatisticalValidationError(StatisticalAnalysisError):
    """Raised when statistical input is invalid."""


class StatisticalAnalyzer:
    """Statistical validation and inference utilities."""

    EFFECT_SIZE_THRESHOLDS = {
        "cohens_d": {
            "small": 0.2,
            "medium": 0.5,
            "large": 0.8,
        },
        "eta_squared": {
            "small": 0.01,
            "medium": 0.06,
            "large": 0.14,
        },
    }

    def __init__(
        self,
        confidence_level: float = 0.95,
        significance_level: float = 0.05,
        normality_alpha: float = 0.05,
    ) -> None:

        for name, value in {
            "confidence_level": confidence_level,
            "significance_level": significance_level,
            "normality_alpha": normality_alpha,
        }.items():

            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not 0 < value < 1
            ):
                raise StatisticalValidationError(
                    f"{name} must be between 0 and 1."
                )

        self.confidence_level = float(confidence_level)
        self.significance_level = float(significance_level)
        self.normality_alpha = float(normality_alpha)

        self._history: List[Dict[str, Any]] = []

    # ---------------------------------------------------------
    # INPUT VALIDATION
    # ---------------------------------------------------------

    @staticmethod
    def _validate_sample(
        values: Sequence[float],
        name: str = "sample",
        minimum_size: int = 1,
    ) -> np.ndarray:

        if isinstance(values, (str, bytes)):
            raise StatisticalValidationError(
                f"{name} must be a numeric sequence."
            )

        try:
            sample = np.asarray(values, dtype=float)

        except (TypeError, ValueError) as exc:
            raise StatisticalValidationError(
                f"{name} contains invalid numeric values."
            ) from exc

        if sample.ndim != 1:
            raise StatisticalValidationError(
                f"{name} must be one-dimensional."
            )

        if len(sample) < minimum_size:
            raise StatisticalValidationError(
                f"{name} requires at least {minimum_size} observations."
            )

        if not np.all(np.isfinite(sample)):
            raise StatisticalValidationError(
                f"{name} contains non-finite observations."
            )

        return sample

    def _record(
        self,
        operation: str,
        result: Dict[str, Any],
    ) -> Dict[str, Any]:

        entry = {
            "operation": operation,
            "result": result,
        }

        self._history.append(entry)

        return result

    # ---------------------------------------------------------
    # CONFIDENCE INTERVALS
    # ---------------------------------------------------------

    def confidence_interval(
        self,
        values: Sequence[float],
        confidence_level: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Calculate a two-sided t-based CI for the sample mean."""

        sample = self._validate_sample(
            values,
            name="confidence interval sample",
            minimum_size=2,
        )

        level = (
            self.confidence_level
            if confidence_level is None
            else confidence_level
        )

        if (
            isinstance(level, bool)
            or not isinstance(level, (int, float))
            or not math.isfinite(level)
            or not 0 < level < 1
        ):
            raise StatisticalValidationError(
                "Confidence level must be between 0 and 1."
            )

        count = len(sample)
        mean = float(np.mean(sample))
        standard_deviation = float(np.std(sample, ddof=1))
        standard_error = standard_deviation / math.sqrt(count)

        critical_value = float(
            stats.t.ppf(
                (1 + level) / 2,
                df=count - 1,
            )
        )

        margin = critical_value * standard_error

        result = {
            "sample_size": count,
            "mean": mean,
            "standard_deviation": standard_deviation,
            "standard_error": standard_error,
            "confidence_level": float(level),
            "lower": mean - margin,
            "upper": mean + margin,
            "margin_of_error": margin,
            "method": "Student's t confidence interval",
        }

        return self._record("confidence_interval", result)

    # ---------------------------------------------------------
    # NORMALITY TEST
    # ---------------------------------------------------------

    def shapiro_wilk(
        self,
        values: Sequence[float],
    ) -> Dict[str, Any]:
        """
        Test the null hypothesis that observations follow
        a normal distribution.

        SciPy's Shapiro-Wilk implementation supports samples
        from 3 to 5000 observations for this application.
        """

        sample = self._validate_sample(
            values,
            name="Shapiro-Wilk sample",
            minimum_size=3,
        )

        if len(sample) > 5000:
            raise StatisticalValidationError(
                "Shapiro-Wilk sample size cannot exceed 5000."
            )

        if np.all(sample == sample[0]):
            raise StatisticalValidationError(
                "Shapiro-Wilk cannot assess a constant sample."
            )

        statistic, p_value = stats.shapiro(sample)

        p_value = float(p_value)

        result = {
            "test": "Shapiro-Wilk",
            "sample_size": len(sample),
            "statistic": float(statistic),
            "p_value": p_value,
            "alpha": self.normality_alpha,
            "approximately_normal": (
                p_value >= self.normality_alpha
            ),
            "interpretation": (
                "Insufficient evidence to reject normality."
                if p_value >= self.normality_alpha
                else "Evidence against the normality assumption."
            ),
        }

        return self._record("shapiro_wilk", result)

    # ---------------------------------------------------------
    # HOMOGENEITY OF VARIANCE
    # ---------------------------------------------------------

    def levene_test(
        self,
        groups: Sequence[Sequence[float]],
        center: str = "median",
    ) -> Dict[str, Any]:
        """
        Test whether independent groups have equal variances.

        Median-centred Levene testing is the default because
        it is more robust to departures from normality.
        """

        if not isinstance(groups, (list, tuple)) or len(groups) < 2:
            raise StatisticalValidationError(
                "Levene's test requires at least two groups."
            )

        if center not in {"mean", "median", "trimmed"}:
            raise StatisticalValidationError(
                "center must be mean, median, or trimmed."
            )

        samples = [
            self._validate_sample(
                group,
                name=f"group_{index + 1}",
                minimum_size=2,
            )
            for index, group in enumerate(groups)
        ]

        statistic, p_value = stats.levene(
            *samples,
            center=center,
        )

        p_value = float(p_value)

        result = {
            "test": "Levene's test",
            "center": center,
            "group_count": len(samples),
            "group_sample_sizes": [
                len(sample)
                for sample in samples
            ],
            "statistic": float(statistic),
            "p_value": p_value,
            "alpha": self.significance_level,
            "equal_variances_supported": (
                p_value >= self.significance_level
            ),
            "interpretation": (
                "Insufficient evidence of unequal variances."
                if p_value >= self.significance_level
                else "Evidence of unequal group variances."
            ),
        }

        return self._record("levene_test", result)

    # ---------------------------------------------------------
    # WELCH T-TEST
    # ---------------------------------------------------------

    def welch_t_test(
        self,
        first: Sequence[float],
        second: Sequence[float],
    ) -> Dict[str, Any]:

        sample_a = self._validate_sample(
            first,
            name="first t-test sample",
            minimum_size=2,
        )

        sample_b = self._validate_sample(
            second,
            name="second t-test sample",
            minimum_size=2,
        )

        result = stats.ttest_ind(
            sample_a,
            sample_b,
            equal_var=False,
            alternative="two-sided",
        )

        p_value = float(result.pvalue)

        output = {
            "test": "Welch independent-samples t-test",
            "n_first": len(sample_a),
            "n_second": len(sample_b),
            "t_statistic": float(result.statistic),
            "p_value": p_value,
            "significance_level": self.significance_level,
            "significant": (
                p_value < self.significance_level
            ),
            "cohens_d": self.cohens_d(
                sample_a,
                sample_b,
            ),
        }

        return self._record("welch_t_test", output)

    # ---------------------------------------------------------
    # ONE-WAY ANOVA
    # ---------------------------------------------------------

    def one_way_anova(
        self,
        groups: Sequence[Sequence[float]],
    ) -> Dict[str, Any]:

        if not isinstance(groups, (list, tuple)) or len(groups) < 2:
            raise StatisticalValidationError(
                "ANOVA requires at least two groups."
            )

        samples = [
            self._validate_sample(
                group,
                name=f"ANOVA group {index + 1}",
                minimum_size=2,
            )
            for index, group in enumerate(groups)
        ]

        result = stats.f_oneway(*samples)

        all_values = np.concatenate(samples)

        grand_mean = float(np.mean(all_values))

        ss_between = sum(
            len(group) * (
                float(np.mean(group)) - grand_mean
            ) ** 2
            for group in samples
        )

        ss_total = float(
            np.sum((all_values - grand_mean) ** 2)
        )

        eta_squared = (
            float(ss_between / ss_total)
            if ss_total > 0
            else 0.0
        )

        p_value = float(result.pvalue)

        output = {
            "test": "One-way ANOVA",
            "group_count": len(samples),
            "group_sample_sizes": [
                len(sample)
                for sample in samples
            ],
            "f_statistic": float(result.statistic),
            "p_value": p_value,
            "significance_level": self.significance_level,
            "significant": (
                p_value < self.significance_level
            ),
            "eta_squared": eta_squared,
            "effect_size_interpretation": (
                self.interpret_eta_squared(eta_squared)
            ),
        }

        return self._record("one_way_anova", output)

    # ---------------------------------------------------------
    # EFFECT SIZES
    # ---------------------------------------------------------

    @staticmethod
    def cohens_d(
        first: Sequence[float],
        second: Sequence[float],
    ) -> Optional[float]:

        sample_a = StatisticalAnalyzer._validate_sample(
            first,
            name="first effect-size sample",
            minimum_size=2,
        )

        sample_b = StatisticalAnalyzer._validate_sample(
            second,
            name="second effect-size sample",
            minimum_size=2,
        )

        n1 = len(sample_a)
        n2 = len(sample_b)

        pooled_variance = (
            ((n1 - 1) * np.var(sample_a, ddof=1))
            + ((n2 - 1) * np.var(sample_b, ddof=1))
        ) / (n1 + n2 - 2)

        if pooled_variance <= 0:
            return 0.0

        pooled_standard_deviation = math.sqrt(
            float(pooled_variance)
        )

        return float(
            (np.mean(sample_a) - np.mean(sample_b))
            / pooled_standard_deviation
        )

    @classmethod
    def interpret_cohens_d(
        cls,
        value: float,
    ) -> str:

        magnitude = abs(value)
        thresholds = cls.EFFECT_SIZE_THRESHOLDS["cohens_d"]

        if magnitude < thresholds["small"]:
            return "Negligible"

        if magnitude < thresholds["medium"]:
            return "Small"

        if magnitude < thresholds["large"]:
            return "Medium"

        return "Large"

    @classmethod
    def interpret_eta_squared(
        cls,
        value: float,
    ) -> str:

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or not 0 <= value <= 1
        ):
            raise StatisticalValidationError(
                "Eta squared must be between 0 and 1."
            )

        thresholds = cls.EFFECT_SIZE_THRESHOLDS["eta_squared"]

        if value < thresholds["small"]:
            return "Negligible"

        if value < thresholds["medium"]:
            return "Small"

        if value < thresholds["large"]:
            return "Medium"

        return "Large"

    # ---------------------------------------------------------
    # MULTIPLE COMPARISON CORRECTION
    # ---------------------------------------------------------

    def holm_bonferroni(
        self,
        p_values: Sequence[float],
    ) -> Dict[str, Any]:
        """
        Apply Holm-Bonferroni family-wise error correction.

        The corrected p-values are returned in the original
        input order.
        """

        if isinstance(p_values, (str, bytes)):
            raise StatisticalValidationError(
                "p_values must be a numeric sequence."
            )

        try:
            values = np.asarray(p_values, dtype=float)

        except (TypeError, ValueError) as exc:
            raise StatisticalValidationError(
                "Invalid p-value sequence."
            ) from exc

        if values.ndim != 1 or len(values) == 0:
            raise StatisticalValidationError(
                "At least one p-value is required."
            )

        if (
            not np.all(np.isfinite(values))
            or np.any(values < 0)
            or np.any(values > 1)
        ):
            raise StatisticalValidationError(
                "Every p-value must be between 0 and 1."
            )

        count = len(values)

        order = np.argsort(values)
        sorted_values = values[order]

        adjusted_sorted = np.empty(count, dtype=float)

        running_maximum = 0.0

        for index, p_value in enumerate(sorted_values):

            adjusted = (count - index) * p_value

            running_maximum = max(
                running_maximum,
                adjusted,
            )

            adjusted_sorted[index] = min(
                running_maximum,
                1.0,
            )

        adjusted_original = np.empty(count, dtype=float)
        adjusted_original[order] = adjusted_sorted

        output = {
            "method": "Holm-Bonferroni",
            "comparison_count": count,
            "significance_level": self.significance_level,
            "comparisons": [
                {
                    "original_p_value": float(original),
                    "adjusted_p_value": float(adjusted),
                    "significant": (
                        adjusted < self.significance_level
                    ),
                }
                for original, adjusted in zip(
                    values,
                    adjusted_original,
                )
            ],
        }

        return self._record("holm_bonferroni", output)

    # ---------------------------------------------------------
    # GROUP ASSUMPTION REPORT
    # ---------------------------------------------------------

    def validate_anova_assumptions(
        self,
        groups: Sequence[Sequence[float]],
    ) -> Dict[str, Any]:
        """
        Produce a preliminary ANOVA assumption report.

        Normality is assessed separately within each group.
        Homogeneity is assessed using median-centred Levene.

        Independence must be justified by the experimental
        design; it cannot be established by these tests.
        """

        if not isinstance(groups, (list, tuple)) or len(groups) < 2:
            raise StatisticalValidationError(
                "At least two groups are required."
            )

        samples = [
            self._validate_sample(
                group,
                name=f"assumption group {index + 1}",
                minimum_size=3,
            )
            for index, group in enumerate(groups)
        ]

        normality_results = []

        for index, sample in enumerate(samples):

            result = self.shapiro_wilk(sample)

            normality_results.append({
                "group": index + 1,
                **result,
            })

        variance_result = self.levene_test(
            samples,
            center="median",
        )

        normality_supported = all(
            item["approximately_normal"]
            for item in normality_results
        )

        variance_supported = (
            variance_result["equal_variances_supported"]
        )

        output = {
            "normality": normality_results,
            "homogeneity_of_variance": variance_result,
            "normality_supported": normality_supported,
            "homogeneity_supported": variance_supported,
            "independence": {
                "status": "REQUIRES_DESIGN_JUSTIFICATION",
                "note": (
                    "Independence must be supported by the "
                    "experimental design and run allocation."
                ),
            },
            "classical_anova_assumptions_supported": (
                normality_supported and variance_supported
            ),
        }

        return self._record(
            "anova_assumption_validation",
            output,
        )

    # ---------------------------------------------------------
    # HISTORY
    # ---------------------------------------------------------

    def get_history(self) -> List[Dict[str, Any]]:

        return [
            {
                "operation": item["operation"],
                "result": dict(item["result"]),
            }
            for item in self._history
        ]

    def clear_history(self) -> None:

        self._history.clear()


def create_statistical_analyzer(
    confidence_level: float = 0.95,
    significance_level: float = 0.05,
    normality_alpha: float = 0.05,
) -> StatisticalAnalyzer:

    return StatisticalAnalyzer(
        confidence_level=confidence_level,
        significance_level=significance_level,
        normality_alpha=normality_alpha,
    )