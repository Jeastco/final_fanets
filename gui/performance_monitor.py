
"""
SAR-Sec FANET — Performance Monitoring View

Displays research performance measurements collected by
the SAR-Sec simulation and metrics packages.

Metrics:
    Computational overhead (milliseconds)
    Storage overhead (bytes)
    Communication overhead (bytes)
    Energy consumption (joules)

This module does not generate measurements.
It displays only observations supplied by the backend.
"""

from __future__ import annotations

import csv
import math
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from typing import Any, Dict, Iterable, Optional


class PerformanceMonitorPage(ttk.Frame):
    """Research performance metrics dashboard."""

    METRICS = {
        "computational_overhead_ms": {
            "label": "Computational Overhead",
            "unit": "ms",
            "description": "Protocol computation time",
        },
        "storage_overhead_bytes": {
            "label": "Storage Overhead",
            "unit": "bytes",
            "description": "Serialized protocol data size",
        },
        "communication_overhead_bytes": {
            "label": "Communication Overhead",
            "unit": "bytes",
            "description": "Application-level message size",
        },
        "energy_consumption_joules": {
            "label": "Energy Consumption",
            "unit": "J",
            "description": "Model-estimated or measured energy",
        },
    }

    TABLE_COLUMNS = (
        "timestamp",
        "uav_count",
        "condition",
        "repetition",
        "computational_overhead_ms",
        "storage_overhead_bytes",
        "communication_overhead_bytes",
        "energy_consumption_joules",
    )

    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent, padding=16)

        self._records: list[Dict[str, Any]] = []

        self._metric_labels: Dict[str, ttk.Label] = {}

        self._build_interface()

    def _build_interface(self) -> None:
        """Construct the performance monitoring interface."""

        header = ttk.Frame(self)
        header.pack(fill="x", pady=(0, 14))

        ttk.Label(
            header,
            text="Performance Analysis",
            font=("Segoe UI", 18, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            header,
            text=(
                "SAR-Sec protocol computational, storage, "
                "communication and energy measurements"
            ),
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(3, 0))

        # Metric summary cards
        ttk.Label(
            self,
            text="RESEARCH PERFORMANCE INDICATORS",
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(0, 8))

        cards = ttk.Frame(self)
        cards.pack(fill="x", pady=(0, 14))

        for metric_key, metadata in self.METRICS.items():
            card = ttk.LabelFrame(
                cards,
                text=metadata["label"],
                padding=12,
            )

            card.pack(
                side="left",
                fill="both",
                expand=True,
                padx=(0, 8),
            )

            value_label = ttk.Label(
                card,
                text="--",
                font=("Segoe UI", 17, "bold"),
            )
            value_label.pack(anchor="w")

            ttk.Label(
                card,
                text=metadata["description"],
                font=("Segoe UI", 8),
            ).pack(anchor="w", pady=(5, 0))

            self._metric_labels[metric_key] = value_label

        # Filter controls
        filters = ttk.LabelFrame(
            self,
            text="Observation Filters",
            padding=10,
        )
        filters.pack(fill="x", pady=(0, 14))

        self.population_var = tk.StringVar(value="All")
        self.condition_var = tk.StringVar(value="All")

        ttk.Label(
            filters,
            text="UAV Population:",
        ).pack(side="left", padx=(0, 6))

        self.population_combo = ttk.Combobox(
            filters,
            textvariable=self.population_var,
            values=("All", "10", "20", "30", "40", "50"),
            state="readonly",
            width=10,
        )
        self.population_combo.pack(side="left", padx=(0, 16))

        ttk.Label(
            filters,
            text="Condition:",
        ).pack(side="left", padx=(0, 6))

        self.condition_combo = ttk.Combobox(
            filters,
            textvariable=self.condition_var,
            values=(
                "All",
                "BASELINE",
                "JAMMING",
                "REPLAY",
                "SPOOFING",
                "DOS",
            ),
            state="readonly",
            width=16,
        )
        self.condition_combo.pack(side="left", padx=(0, 16))

        self.population_combo.bind(
            "<<ComboboxSelected>>",
            lambda _event: self._render_records(),
        )

        self.condition_combo.bind(
            "<<ComboboxSelected>>",
            lambda _event: self._render_records(),
        )

        ttk.Button(
            filters,
            text="Reset Filters",
            command=self._reset_filters,
        ).pack(side="left", padx=(0, 8))

        ttk.Button(
            filters,
            text="Export CSV",
            command=self.export_csv,
        ).pack(side="right")

        # Dataset information
        self.dataset_label = ttk.Label(
            self,
            text="Observations: 0",
            font=("Segoe UI", 9, "bold"),
        )
        self.dataset_label.pack(anchor="w", pady=(0, 8))

        # Measurement history
        table_frame = ttk.Frame(self)
        table_frame.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(
            table_frame,
            columns=self.TABLE_COLUMNS,
            show="headings",
            selectmode="browse",
        )

        headings = {
            "timestamp": "TIMESTAMP",
            "uav_count": "UAVs",
            "condition": "CONDITION",
            "repetition": "REPETITION",
            "computational_overhead_ms": "COMPUTATION (ms)",
            "storage_overhead_bytes": "STORAGE (bytes)",
            "communication_overhead_bytes": "COMMUNICATION (bytes)",
            "energy_consumption_joules": "ENERGY (J)",
        }

        widths = {
            "timestamp": 145,
            "uav_count": 70,
            "condition": 110,
            "repetition": 90,
            "computational_overhead_ms": 140,
            "storage_overhead_bytes": 140,
            "communication_overhead_bytes": 160,
            "energy_consumption_joules": 120,
        }

        for column in self.TABLE_COLUMNS:
            self.tree.heading(
                column,
                text=headings[column],
            )

            self.tree.column(
                column,
                width=widths[column],
                minwidth=80,
                anchor="center",
            )

        vertical_scroll = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.tree.yview,
        )

        horizontal_scroll = ttk.Scrollbar(
            table_frame,
            orient="horizontal",
            command=self.tree.xview,
        )

        self.tree.configure(
            yscrollcommand=vertical_scroll.set,
            xscrollcommand=horizontal_scroll.set,
        )

        self.tree.grid(
            row=0,
            column=0,
            sticky="nsew",
        )

        vertical_scroll.grid(
            row=0,
            column=1,
            sticky="ns",
        )

        horizontal_scroll.grid(
            row=1,
            column=0,
            sticky="ew",
        )

        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        self.empty_label = ttk.Label(
            self.tree,
            text="No performance measurements available.",
            font=("Segoe UI", 10),
        )

        self.empty_label.place(
            relx=0.5,
            rely=0.5,
            anchor="center",
        )

        # Measurement interpretation
        notes = ttk.LabelFrame(
            self,
            text="Measurement Notes",
            padding=10,
        )
        notes.pack(fill="x", pady=(12, 0))

        ttk.Label(
            notes,
            text=(
                "Computational overhead: measured execution duration.\n"
                "Storage overhead: serialized protocol object size.\n"
                "Communication overhead: application-level message bytes.\n"
                "Energy consumption: display the measurement method "
                "and distinguish model estimates from direct measurements."
            ),
            justify="left",
            font=("Segoe UI", 9),
        ).pack(anchor="w")

    @staticmethod
    def _numeric_value(
        value: Any,
        field_name: str,
    ) -> Optional[float]:
        """Validate a numeric measurement without inventing values."""

        if value is None:
            return None

        if isinstance(value, bool):
            raise ValueError(
                f"{field_name} must be numeric, not boolean."
            )

        try:
            number = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"Invalid numeric value for {field_name}: {value}"
            ) from exc

        if not math.isfinite(number) or number < 0:
            raise ValueError(
                f"{field_name} must be finite and non-negative."
            )

        return number

    @classmethod
    def _normalise_record(
        cls,
        record: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Validate and normalise one simulation result record."""

        if not isinstance(record, dict):
            raise ValueError(
                "Performance record must be a dictionary."
            )

        try:
            uav_count = int(record["uav_count"])
            repetition = int(record["repetition"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                "Record requires valid uav_count and repetition."
            ) from exc

        if uav_count <= 0 or repetition <= 0:
            raise ValueError(
                "UAV count and repetition must be positive."
            )

        condition = str(
            record.get(
                "condition",
                record.get("scenario_id", "UNKNOWN"),
            )
        ).strip().upper()

        if condition.startswith("SAR-JAM"):
            condition = "JAMMING"
        elif condition.startswith("SAR-SPOOF"):
            condition = "SPOOFING"
        elif condition.startswith("SAR-REPLAY"):
            condition = "REPLAY"
        elif condition.startswith("SAR-DOS"):
            condition = "DOS"

        normalised = {
            "timestamp": str(
                record.get("timestamp", "Unknown")
            ),
            "uav_count": uav_count,
            "condition": condition,
            "repetition": repetition,
        }

        for metric_key in cls.METRICS:
            normalised[metric_key] = cls._numeric_value(
                record.get(metric_key),
                metric_key,
            )

        normalised["energy_method"] = str(
            record.get("energy_method", "Unknown")
        )

        return normalised

    def update_records(
        self,
        records: Iterable[Dict[str, Any]],
    ) -> None:
        """
        Replace displayed observations with backend measurements.

        Expected records contain:
            timestamp
            uav_count
            condition
            repetition
            computational_overhead_ms
            storage_overhead_bytes
            communication_overhead_bytes
            energy_consumption_joules

        Metric values may be None when unavailable.
        """

        normalised = [
            self._normalise_record(record)
            for record in records
        ]

        self._records = normalised
        self._render_records()

    def append_record(
        self,
        record: Dict[str, Any],
    ) -> None:
        """Append one measurement observation."""

        normalised = self._normalise_record(record)

        self._records.append(normalised)
        self._render_records()

    def _get_filtered_records(
        self,
    ) -> list[Dict[str, Any]]:
        """Return records matching the active filters."""

        population = self.population_var.get()
        condition = self.condition_var.get()

        filtered = []

        for record in self._records:
            if (
                population != "All"
                and record["uav_count"] != int(population)
            ):
                continue

            if (
                condition != "All"
                and record["condition"] != condition
            ):
                continue

            filtered.append(record)

        return filtered

    @staticmethod
    def _format_value(value: Optional[float]) -> str:
        """Format a measurement for display."""

        if value is None:
            return "N/A"

        return f"{value:,.3f}"

    def _render_records(self) -> None:
        """Render the filtered observations and summary values."""

        for item in self.tree.get_children():
            self.tree.delete(item)

        records = self._get_filtered_records()

        self.empty_label.place_forget()

        for index, record in enumerate(records):
            values = [
                record["timestamp"],
                record["uav_count"],
                record["condition"],
                record["repetition"],
            ]

            for metric_key in self.METRICS:
                values.append(
                    self._format_value(record[metric_key])
                )

            self.tree.insert(
                "",
                "end",
                iid=f"performance-{index}",
                values=tuple(values),
            )

        if not records:
            self.empty_label.place(
                relx=0.5,
                rely=0.5,
                anchor="center",
            )

        self.dataset_label.configure(
            text=(
                f"Observations: {len(records)} "
                f"| Total stored: {len(self._records)}"
            )
        )

        self._update_metric_summaries(records)

    def _update_metric_summaries(
        self,
        records: list[Dict[str, Any]],
    ) -> None:
        """Calculate descriptive means for available observations."""

        for metric_key, metadata in self.METRICS.items():
            available = [
                record[metric_key]
                for record in records
                if record[metric_key] is not None
            ]

            if not available:
                summary = "--"
            else:
                mean_value = sum(available) / len(available)

                summary = (
                    f"{mean_value:,.3f} "
                    f"{metadata['unit']}"
                )

            self._metric_labels[metric_key].configure(
                text=summary
            )

    def _reset_filters(self) -> None:
        """Reset population and condition filters."""

        self.population_var.set("All")
        self.condition_var.set("All")
        self._render_records()

    def export_csv(self) -> None:
        """Export the currently filtered observations to CSV."""

        records = self._get_filtered_records()

        if not records:
            messagebox.showwarning(
                "No Data",
                "There are no performance observations to export.",
                parent=self,
            )
            return

        file_path = filedialog.asksaveasfilename(
            parent=self,
            title="Export Performance Measurements",
            defaultextension=".csv",
            filetypes=[
                ("CSV files", "*.csv"),
                ("All files", "*.*"),
            ],
        )

        if not file_path:
            return

        fieldnames = [
            "timestamp",
            "uav_count",
            "condition",
            "repetition",
            *self.METRICS.keys(),
            "energy_method",
        ]

        try:
            with open(
                file_path,
                "w",
                newline="",
                encoding="utf-8",
            ) as csv_file:
                writer = csv.DictWriter(
                    csv_file,
                    fieldnames=fieldnames,
                )

                writer.writeheader()

                for record in records:
                    writer.writerow(record)

        except OSError as exc:
            messagebox.showerror(
                "Export Failed",
                str(exc),
                parent=self,
            )
            return

        messagebox.showinfo(
            "Export Complete",
            f"Performance data exported successfully:\n{file_path}",
            parent=self,
        )

    def clear(self) -> None:
        """Clear the current performance observations."""

        self._records.clear()
        self._render_records()

    def get_summary(self) -> Dict[str, Any]:
        """Return descriptive summaries for current filters."""

        records = self._get_filtered_records()

        summary = {
            "observation_count": len(records),
            "metrics": {},
        }

        for metric_key, metadata in self.METRICS.items():
            values = [
                record[metric_key]
                for record in records
                if record[metric_key] is not None
            ]

            summary["metrics"][metric_key] = {
                "mean": (
                    sum(values) / len(values)
                    if values else None
                ),
                "available_observations": len(values),
                "unit": metadata["unit"],
            }

        return summary
