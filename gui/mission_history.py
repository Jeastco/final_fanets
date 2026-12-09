
"""
SAR-Sec FANET — Mission History View

Displays experiment campaign runs and their execution status.

The page is presentation-only. It does not create experiment
records or fabricate simulation results.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import csv
from typing import Any, Dict, Iterable


class MissionHistoryPage(ttk.Frame):
    """Display and filter historical experiment runs."""

    CONDITIONS = (
        "BASELINE",
        "JAMMING",
        "REPLAY",
        "SPOOFING",
        "DOS",
    )

    STATUSES = (
        "PLANNED",
        "PENDING",
        "RUNNING",
        "COMPLETED",
        "FAILED",
        "CANCELLED",
    )

    COLUMNS = (
        "run_id",
        "mission_id",
        "uav_count",
        "condition",
        "repetition",
        "status",
        "start_time",
        "duration",
        "result_location",
    )

    def __init__(
        self,
        parent: tk.Misc,
        on_run_selected=None,
    ) -> None:
        super().__init__(parent, padding=16)

        self.on_run_selected = on_run_selected
        self._records: Dict[str, Dict[str, str]] = {}

        self._build_interface()

    def _build_interface(self) -> None:
        """Construct mission history interface."""

        header = ttk.Frame(self)
        header.pack(fill="x", pady=(0, 14))

        ttk.Label(
            header,
            text="Mission History",
            font=("Segoe UI", 18, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            header,
            text="Research experiment campaign and execution records",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(3, 0))

        # Campaign summary
        summary = ttk.Frame(self)
        summary.pack(fill="x", pady=(0, 14))

        self.total_label = self._counter(
            summary, "TOTAL RUNS"
        )
        self.completed_label = self._counter(
            summary, "COMPLETED"
        )
        self.running_label = self._counter(
            summary, "RUNNING"
        )
        self.failed_label = self._counter(
            summary, "FAILED"
        )

        # Filters
        filters = ttk.LabelFrame(
            self,
            text="Mission Filters",
            padding=10,
        )
        filters.pack(fill="x", pady=(0, 12))

        self.search_var = tk.StringVar()
        self.condition_var = tk.StringVar(value="All")
        self.status_var = tk.StringVar(value="All")
        self.population_var = tk.StringVar(value="All")

        ttk.Label(filters, text="Search:").pack(
            side="left", padx=(0, 5)
        )

        search_entry = ttk.Entry(
            filters,
            textvariable=self.search_var,
            width=18,
        )
        search_entry.pack(side="left", padx=(0, 12))

        self.search_var.trace_add(
            "write",
            lambda *_: self._render_records(),
        )

        ttk.Label(filters, text="Population:").pack(
            side="left", padx=(0, 5)
        )

        population_combo = ttk.Combobox(
            filters,
            textvariable=self.population_var,
            values=("All", "10", "20", "30", "40", "50"),
            state="readonly",
            width=7,
        )
        population_combo.pack(side="left", padx=(0, 12))
        population_combo.bind(
            "<<ComboboxSelected>>",
            lambda _event: self._render_records(),
        )

        ttk.Label(filters, text="Condition:").pack(
            side="left", padx=(0, 5)
        )

        condition_combo = ttk.Combobox(
            filters,
            textvariable=self.condition_var,
            values=("All", *self.CONDITIONS),
            state="readonly",
            width=12,
        )
        condition_combo.pack(side="left", padx=(0, 12))
        condition_combo.bind(
            "<<ComboboxSelected>>",
            lambda _event: self._render_records(),
        )

        ttk.Label(filters, text="Status:").pack(
            side="left", padx=(0, 5)
        )

        status_combo = ttk.Combobox(
            filters,
            textvariable=self.status_var,
            values=("All", *self.STATUSES),
            state="readonly",
            width=12,
        )
        status_combo.pack(side="left", padx=(0, 12))
        status_combo.bind(
            "<<ComboboxSelected>>",
            lambda _event: self._render_records(),
        )

        ttk.Button(
            filters,
            text="Reset",
            command=self._reset_filters,
        ).pack(side="left", padx=(0, 8))

        ttk.Button(
            filters,
            text="Export CSV",
            command=self.export_csv,
        ).pack(side="right")

        # Run table
        table_frame = ttk.Frame(self)
        table_frame.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(
            table_frame,
            columns=self.COLUMNS,
            show="headings",
            selectmode="browse",
        )

        headings = {
            "run_id": "RUN ID",
            "mission_id": "MISSION",
            "uav_count": "UAVs",
            "condition": "CONDITION",
            "repetition": "REPETITION",
            "status": "STATUS",
            "start_time": "START TIME",
            "duration": "DURATION (s)",
            "result_location": "RESULT LOCATION",
        }

        widths = {
            "run_id": 120,
            "mission_id": 120,
            "uav_count": 65,
            "condition": 110,
            "repetition": 85,
            "status": 105,
            "start_time": 145,
            "duration": 105,
            "result_location": 240,
        }

        for column in self.COLUMNS:
            self.tree.heading(
                column,
                text=headings[column],
            )
            self.tree.column(
                column,
                width=widths[column],
                minwidth=75,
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

        self.tree.bind(
            "<<TreeviewSelect>>",
            self._handle_selection,
        )

        self.empty_label = ttk.Label(
            self.tree,
            text="No experiment records available.",
            font=("Segoe UI", 10),
        )
        self.empty_label.place(
            relx=0.5,
            rely=0.5,
            anchor="center",
        )

        # Selected run details
        details = ttk.LabelFrame(
            self,
            text="Selected Experiment Run",
            padding=12,
        )
        details.pack(fill="x", pady=(12, 0))

        self.details_label = ttk.Label(
            details,
            text="Select an experiment run to inspect its details.",
            justify="left",
            font=("Segoe UI", 9),
        )
        self.details_label.pack(anchor="w")

    @staticmethod
    def _counter(
        parent: ttk.Frame,
        title: str,
    ) -> ttk.Label:
        """Create a campaign summary counter."""

        card = ttk.LabelFrame(
            parent,
            text=title,
            padding=10,
        )
        card.pack(
            side="left",
            fill="x",
            expand=True,
            padx=(0, 8),
        )

        label = ttk.Label(
            card,
            text="0",
            font=("Segoe UI", 17, "bold"),
        )
        label.pack(anchor="w")

        return label

    @classmethod
    def _normalise_record(
        cls,
        record: Dict[str, Any],
    ) -> Dict[str, str]:
        """Validate and normalise an experiment record."""

        if not isinstance(record, dict):
            raise ValueError(
                "Experiment record must be a dictionary."
            )

        run_id = str(record.get("run_id", "")).strip()

        if not run_id:
            raise ValueError(
                "Experiment record requires run_id."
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
            record.get("condition", "UNKNOWN")
        ).strip().upper()

        status = str(
            record.get("status", "PLANNED")
        ).strip().upper()

        if status not in cls.STATUSES:
            raise ValueError(
                f"Unsupported experiment status: {status}"
            )

        duration = record.get("duration", "")

        return {
            "run_id": run_id,
            "mission_id": str(
                record.get("mission_id", "Unknown")
            ),
            "uav_count": str(uav_count),
            "condition": condition,
            "repetition": str(repetition),
            "status": status,
            "start_time": str(
                record.get("start_time", "Unknown")
            ),
            "duration": str(
                duration if duration is not None else ""
            ),
            "result_location": str(
                record.get("result_location", "Not available")
            ),
        }

    def update_records(
        self,
        records: Iterable[Dict[str, Any]],
    ) -> None:
        """
        Replace the displayed experiment history.

        Records should originate from ExperimentManager,
        ExperimentTracker, or the results repository.
        """

        updated = {}

        for record in records:
            normalised = self._normalise_record(record)
            run_id = normalised["run_id"]

            if run_id in updated:
                raise ValueError(
                    f"Duplicate experiment run ID: {run_id}"
                )

            updated[run_id] = normalised

        self._records = updated
        self._render_records()

    def append_record(
        self,
        record: Dict[str, Any],
    ) -> None:
        """Add or update a single experiment run."""

        normalised = self._normalise_record(record)
        run_id = normalised["run_id"]

        self._records[run_id] = normalised
        self._render_records()

    def _get_filtered_records(self):
        """Apply active filters."""

        search = self.search_var.get().strip().lower()
        population = self.population_var.get()
        condition = self.condition_var.get()
        status = self.status_var.get()

        results = []

        for record in self._records.values():
            if (
                population != "All"
                and record["uav_count"] != population
            ):
                continue

            if (
                condition != "All"
                and record["condition"] != condition
            ):
                continue

            if (
                status != "All"
                and record["status"] != status
            ):
                continue

            if search:
                searchable = " ".join(
                    record.values()
                ).lower()

                if search not in searchable:
                    continue

            results.append(record)

        return results

    def _render_records(self) -> None:
        """Refresh the table and campaign summary."""

        for item in self.tree.get_children():
            self.tree.delete(item)

        records = self._get_filtered_records()

        self.empty_label.place_forget()

        for record in records:
            self.tree.insert(
                "",
                "end",
                iid=record["run_id"],
                values=tuple(
                    record[column]
                    for column in self.COLUMNS
                ),
            )

        if not records:
            self.empty_label.place(
                relx=0.5,
                rely=0.5,
                anchor="center",
            )

        all_records = list(self._records.values())

        completed = sum(
            record["status"] == "COMPLETED"
            for record in all_records
        )
        running = sum(
            record["status"] == "RUNNING"
            for record in all_records
        )
        failed = sum(
            record["status"] == "FAILED"
            for record in all_records
        )

        self.total_label.configure(
            text=str(len(all_records))
        )
        self.completed_label.configure(
            text=str(completed)
        )
        self.running_label.configure(
            text=str(running)
        )
        self.failed_label.configure(
            text=str(failed)
        )

    def _handle_selection(self, _event=None) -> None:
        """Display selected experiment details."""

        selection = self.tree.selection()

        if not selection:
            return

        run_id = selection[0]
        record = self._records.get(run_id)

        if not record:
            return

        details = (
            f"Run ID: {record['run_id']}    |    "
            f"Mission: {record['mission_id']}    |    "
            f"Population: {record['uav_count']} UAVs\n"
            f"Condition: {record['condition']}    |    "
            f"Repetition: {record['repetition']}    |    "
            f"Status: {record['status']}\n"
            f"Start Time: {record['start_time']}    |    "
            f"Duration: {record['duration']} seconds\n"
            f"Results: {record['result_location']}"
        )

        self.details_label.configure(text=details)

        if callable(self.on_run_selected):
            self.on_run_selected(dict(record))

    def _reset_filters(self) -> None:
        """Reset all filters."""

        self.search_var.set("")
        self.population_var.set("All")
        self.condition_var.set("All")
        self.status_var.set("All")

        self._render_records()

    def export_csv(self) -> None:
        """Export currently filtered experiment records."""

        records = self._get_filtered_records()

        if not records:
            messagebox.showwarning(
                "No Data",
                "There are no experiment records to export.",
                parent=self,
            )
            return

        path = filedialog.asksaveasfilename(
            parent=self,
            title="Export Mission History",
            defaultextension=".csv",
            filetypes=[
                ("CSV files", "*.csv"),
                ("All files", "*.*"),
            ],
        )

        if not path:
            return

        try:
            with open(
                path,
                "w",
                newline="",
                encoding="utf-8",
            ) as csv_file:
                writer = csv.DictWriter(
                    csv_file,
                    fieldnames=self.COLUMNS,
                )
                writer.writeheader()
                writer.writerows(records)

        except OSError as exc:
            messagebox.showerror(
                "Export Failed",
                str(exc),
                parent=self,
            )
            return

        messagebox.showinfo(
            "Export Complete",
            f"Mission history exported:\n{path}",
            parent=self,
        )

    def clear(self) -> None:
        """Clear displayed mission records."""

        self._records.clear()
        self.details_label.configure(
            text="Select an experiment run to inspect its details."
        )
        self._render_records()

    def get_summary(self) -> Dict[str, int]:
        """Return campaign status totals."""

        records = list(self._records.values())

        return {
            "total": len(records),
            "completed": sum(
                record["status"] == "COMPLETED"
                for record in records
            ),
            "running": sum(
                record["status"] == "RUNNING"
                for record in records
            ),
            "failed": sum(
                record["status"] == "FAILED"
                for record in records
            ),
            "pending": sum(
                record["status"] in {"PLANNED", "PENDING"}
                for record in records
            ),
        }
