"""
SAR-Sec FANET — Research Figure Generation

Generates publication-quality figures from validated
experimental result records.

Output:
    results/figures/

Supported figures:
    1. Metric comparison by experimental condition.
    2. Metric trends across UAV populations.
    3. Baseline versus attack-condition comparisons.
    4. Metric distributions by experimental condition.

Figures are saved as PNG at 300 DPI.

Missing measurements are excluded, not replaced with zero.
"""

from __future__ import annotations

import math

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np

from analysis.load_results import ResultsLoader


class FigureGenerationError(RuntimeError):
    """Base exception for research figure generation failures."""


class FigureValidationError(FigureGenerationError):
    """Raised when figure input data is invalid."""


class ResearchFigureGenerator:
    """Generate figures for SAR-Sec FANET experimental results."""

    METRICS = {
        "computational_overhead_ms": {
            "title": "Computational Overhead",
            "ylabel": "Computational Overhead (ms)",
            "filename": "computational_overhead",
        },
        "storage_overhead_bytes": {
            "title": "Storage Overhead",
            "ylabel": "Storage Overhead (bytes)",
            "filename": "storage_overhead",
        },
        "communication_overhead_bytes": {
            "title": "Communication Overhead",
            "ylabel": "Communication Overhead (bytes)",
            "filename": "communication_overhead",
        },
        "energy_consumption_joules": {
            "title": "Energy Consumption",
            "ylabel": "Energy Consumption (J)",
            "filename": "energy_consumption",
        },
    }

    CONDITIONS = {
        "BASELINE": "Baseline",
        "SAR-JAM-001": "Jamming",
        "SAR-SPOOF-001": "Spoofing",
        "SAR-REPLAY-001": "Replay",
        "SAR-DOS-001": "DoS",
    }

    def __init__(
        self,
        output_directory: str | Path = "results/figures",
        dpi: int = 300,
        figure_format: str = "png",
    ) -> None:

        if (
            isinstance(dpi, bool)
            or not isinstance(dpi, int)
            or dpi < 72
        ):
            raise FigureValidationError(
                "DPI must be an integer of at least 72."
            )

        if figure_format.lower() != "png":
            raise FigureValidationError(
                "Only PNG output is supported."
            )

        self.output_directory = Path(output_directory)
        self.dpi = dpi
        self.figure_format = "png"

        self._records: List[Dict[str, Any]] = []
        self._generated_files: List[str] = []

        self.output_directory.mkdir(
            parents=True,
            exist_ok=True,
        )

        self._configure_style()

    # ---------------------------------------------------------
    # PRESENTATION
    # ---------------------------------------------------------

    @staticmethod
    def _configure_style() -> None:

        plt.rcParams.update({
            "figure.figsize": (10, 6),
            "figure.dpi": 120,
            "savefig.dpi": 300,
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.titlesize": 13,
            "axes.labelsize": 11,
            "legend.fontsize": 9,
            "xtick.labelsize": 9,
            "ytick.labelsize": 9,
            "axes.grid": True,
            "grid.alpha": 0.25,
            "axes.spines.top": False,
            "axes.spines.right": False,
        })

    # ---------------------------------------------------------
    # INPUT
    # ---------------------------------------------------------

    def load_records(
        self,
        records: Sequence[Dict[str, Any]],
    ) -> None:

        if not isinstance(records, (list, tuple)) or not records:
            raise FigureValidationError(
                "A non-empty list of result records is required."
            )

        required = {
            "population",
            "condition_id",
            "status",
        }

        normalized = []

        for index, raw in enumerate(records):

            if not isinstance(raw, dict):
                raise FigureValidationError(
                    f"Record {index} must be a dictionary."
                )

            missing = required.difference(raw)

            if missing:
                raise FigureValidationError(
                    f"Record {index} is missing {sorted(missing)}."
                )

            if str(raw["status"]).upper() != "COMPLETED":
                raise FigureValidationError(
                    f"Record {index} is not completed."
                )

            try:
                population = int(raw["population"])

            except (TypeError, ValueError) as exc:
                raise FigureValidationError(
                    f"Invalid population in record {index}."
                ) from exc

            if population <= 0:
                raise FigureValidationError(
                    "Population must be positive."
                )

            condition = str(
                raw["condition_id"]
            ).strip().upper()

            if condition not in self.CONDITIONS:
                raise FigureValidationError(
                    f"Unknown condition: {condition}"
                )

            record = dict(raw)
            record["population"] = population
            record["condition_id"] = condition

            for metric in self.METRICS:

                value = record.get(metric)

                if value is None or value == "":
                    record[metric] = None
                    continue

                if isinstance(value, bool):
                    raise FigureValidationError(
                        f"Invalid value for {metric}."
                    )

                try:
                    number = float(value)

                except (TypeError, ValueError) as exc:
                    raise FigureValidationError(
                        f"Invalid value for {metric}: {value}"
                    ) from exc

                if not math.isfinite(number) or number < 0:
                    raise FigureValidationError(
                        f"Invalid measurement for {metric}."
                    )

                record[metric] = number

            normalized.append(record)

        self._records = normalized

    def load_from_loader(
        self,
        loader: ResultsLoader,
    ) -> None:

        if not isinstance(loader, ResultsLoader):
            raise FigureValidationError(
                "Expected a ResultsLoader instance."
            )

        self.load_records(loader.get_records())

    # ---------------------------------------------------------
    # DATA EXTRACTION
    # ---------------------------------------------------------

    def _get_metric_values(
        self,
        metric: str,
        records: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> np.ndarray:

        if metric not in self.METRICS:
            raise FigureValidationError(
                f"Unsupported metric: {metric}"
            )

        source = records if records is not None else self._records

        values = [
            record[metric]
            for record in source
            if record.get(metric) is not None
        ]

        return np.asarray(values, dtype=float)

    def _save_figure(
        self,
        figure: plt.Figure,
        filename: str,
    ) -> str:

        path = self.output_directory / f"{filename}.png"

        try:
            figure.savefig(
                path,
                dpi=self.dpi,
                format=self.figure_format,
                bbox_inches="tight",
            )

        except OSError as exc:
            raise FigureGenerationError(
                f"Unable to save figure {path}: {exc}"
            ) from exc

        finally:
            plt.close(figure)

        self._generated_files.append(str(path))

        return str(path)

    # ---------------------------------------------------------
    # CONDITION COMPARISON
    # ---------------------------------------------------------

    def plot_metric_by_condition(
        self,
        metric: str,
    ) -> Optional[str]:
        """Plot mean and 95% t-based confidence intervals."""

        if not self._records:
            raise FigureGenerationError(
                "No result records have been loaded."
            )

        if metric not in self.METRICS:
            raise FigureValidationError(
                f"Unsupported metric: {metric}"
            )

        labels = []
        means = []
        errors = []

        condition_ids = [
            condition
            for condition in self.CONDITIONS
            if any(
                record["condition_id"] == condition
                for record in self._records
            )
        ]

        for condition in condition_ids:

            group = [
                record
                for record in self._records
                if record["condition_id"] == condition
            ]

            values = self._get_metric_values(
                metric,
                group,
            )

            if len(values) == 0:
                continue

            mean = float(np.mean(values))

            if len(values) >= 2:

                standard_error = (
                    float(np.std(values, ddof=1))
                    / math.sqrt(len(values))
                )

                from scipy import stats

                critical = stats.t.ppf(
                    0.975,
                    df=len(values) - 1,
                )

                margin = float(critical * standard_error)

            else:
                margin = 0.0

            labels.append(self.CONDITIONS[condition])
            means.append(mean)
            errors.append(margin)

        if not labels:
            return None

        figure, axis = plt.subplots()

        positions = np.arange(len(labels))

        axis.bar(
            positions,
            means,
            yerr=errors,
            capsize=5,
            edgecolor="black",
            linewidth=0.7,
        )

        axis.set_xticks(positions)
        axis.set_xticklabels(labels)
        axis.set_title(self.METRICS[metric]["title"])
        axis.set_ylabel(self.METRICS[metric]["ylabel"])
        axis.set_xlabel("Experimental Condition")

        figure.tight_layout()

        filename = self.METRICS[metric]["filename"]

        return self._save_figure(
            figure,
            f"{filename}_by_condition",
        )

    # ---------------------------------------------------------
    # POPULATION TRENDS
    # ---------------------------------------------------------

    def plot_metric_by_population(
        self,
        metric: str,
    ) -> Optional[str]:
        """Plot metric means against UAV population size."""

        if not self._records:
            raise FigureGenerationError(
                "No result records have been loaded."
            )

        if metric not in self.METRICS:
            raise FigureValidationError(
                f"Unsupported metric: {metric}"
            )

        conditions = [
            condition
            for condition in self.CONDITIONS
            if any(
                record["condition_id"] == condition
                for record in self._records
            )
        ]

        populations = sorted({
            record["population"]
            for record in self._records
        })

        figure, axis = plt.subplots()

        plotted = False

        for condition in conditions:

            x_values = []
            y_values = []

            for population in populations:

                group = [
                    record
                    for record in self._records
                    if (
                        record["condition_id"] == condition
                        and record["population"] == population
                    )
                ]

                values = self._get_metric_values(
                    metric,
                    group,
                )

                if len(values) == 0:
                    continue

                x_values.append(population)
                y_values.append(float(np.mean(values)))

            if x_values:

                axis.plot(
                    x_values,
                    y_values,
                    marker="o",
                    linewidth=1.8,
                    label=self.CONDITIONS[condition],
                )

                plotted = True

        if not plotted:
            plt.close(figure)
            return None

        axis.set_title(
            f"{self.METRICS[metric]['title']} Across UAV Populations"
        )

        axis.set_xlabel("Number of UAV Nodes")
        axis.set_ylabel(self.METRICS[metric]["ylabel"])
        axis.legend(title="Experimental Condition")

        figure.tight_layout()

        filename = self.METRICS[metric]["filename"]

        return self._save_figure(
            figure,
            f"{filename}_by_population",
        )

    # ---------------------------------------------------------
    # BASELINE COMPARISON
    # ---------------------------------------------------------

    def plot_attack_comparison(
        self,
        metric: str,
        population: Optional[int] = None,
    ) -> Optional[str]:
        """Compare attack-condition means with baseline."""

        if metric not in self.METRICS:
            raise FigureValidationError(
                f"Unsupported metric: {metric}"
            )

        records = self._records

        if population is not None:
            records = [
                record
                for record in records
                if record["population"] == population
            ]

        baseline_records = [
            record
            for record in records
            if record["condition_id"] == "BASELINE"
        ]

        baseline = self._get_metric_values(
            metric,
            baseline_records,
        )

        if len(baseline) == 0:
            return None

        baseline_mean = float(np.mean(baseline))

        labels = []
        differences = []

        for condition in self.CONDITIONS:

            if condition == "BASELINE":
                continue

            group = [
                record
                for record in records
                if record["condition_id"] == condition
            ]

            values = self._get_metric_values(
                metric,
                group,
            )

            if len(values) == 0:
                continue

            attack_mean = float(np.mean(values))

            labels.append(self.CONDITIONS[condition])

            differences.append(
                attack_mean - baseline_mean
            )

        if not labels:
            return None

        figure, axis = plt.subplots()

        positions = np.arange(len(labels))

        axis.bar(
            positions,
            differences,
            edgecolor="black",
            linewidth=0.7,
        )

        axis.axhline(
            0,
            linewidth=1,
            linestyle="--",
        )

        axis.set_xticks(positions)
        axis.set_xticklabels(labels)

        axis.set_title(
            f"{self.METRICS[metric]['title']}: "
            "Difference from Baseline"
        )

        axis.set_ylabel(
            f"Difference ({self.METRICS[metric]['ylabel']})"
        )

        axis.set_xlabel("Attack Condition")

        figure.tight_layout()

        suffix = (
            f"_population_{population}"
            if population is not None
            else "_all_populations"
        )

        filename = self.METRICS[metric]["filename"]

        return self._save_figure(
            figure,
            f"{filename}_attack_difference{suffix}",
        )

    # ---------------------------------------------------------
    # DISTRIBUTION PLOTS
    # ---------------------------------------------------------

    def plot_metric_distribution(
        self,
        metric: str,
    ) -> Optional[str]:
        """Generate box plots showing condition-level distributions."""

        if metric not in self.METRICS:
            raise FigureValidationError(
                f"Unsupported metric: {metric}"
            )

        labels = []
        samples = []

        for condition, label in self.CONDITIONS.items():

            group = [
                record
                for record in self._records
                if record["condition_id"] == condition
            ]

            values = self._get_metric_values(
                metric,
                group,
            )

            if len(values) == 0:
                continue

            labels.append(label)
            samples.append(values)

        if not samples:
            return None

        figure, axis = plt.subplots()

        axis.boxplot(
            samples,
            tick_labels=labels,
            showmeans=True,
        )

        axis.set_title(
            f"{self.METRICS[metric]['title']} Distribution"
        )

        axis.set_ylabel(self.METRICS[metric]["ylabel"])
        axis.set_xlabel("Experimental Condition")

        figure.tight_layout()

        filename = self.METRICS[metric]["filename"]

        return self._save_figure(
            figure,
            f"{filename}_distribution",
        )

    # ---------------------------------------------------------
    # COMPLETE FIGURE GENERATION
    # ---------------------------------------------------------

    def generate_all(self) -> Dict[str, Any]:
        """Generate all supported research figures."""

        if not self._records:
            raise FigureGenerationError(
                "No experimental records have been loaded."
            )

        generated = {}

        for metric in self.METRICS:

            generated[metric] = {
                "condition_comparison": (
                    self.plot_metric_by_condition(metric)
                ),
                "population_trend": (
                    self.plot_metric_by_population(metric)
                ),
                "attack_difference": (
                    self.plot_attack_comparison(metric)
                ),
                "distribution": (
                    self.plot_metric_distribution(metric)
                ),
            }

        return {
            "output_directory": str(
                self.output_directory.resolve()
            ),
            "dpi": self.dpi,
            "figure_count": len(self._generated_files),
            "figures": generated,
            "generated_files": list(self._generated_files),
        }

    def get_generated_files(self) -> List[str]:

        return list(self._generated_files)

    def clear_generated_files(self) -> None:

        self._generated_files.clear()


def create_figure_generator(
    output_directory: str | Path = "results/figures",
    dpi: int = 300,
) -> ResearchFigureGenerator:

    return ResearchFigureGenerator(
        output_directory=output_directory,
        dpi=dpi,
    )