
"""
SAR-Sec FANET — UAV Monitoring View

Displays the current operational state of UAVs in the
controlled research simulation.

This module is presentation-only. It does not generate
UAV records or simulate protocol outcomes.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Any, Dict, Iterable, Optional


class UAVMonitorPage(ttk.Frame):
    """
    UAV monitoring dashboard component.

    Expected UAV record fields:
        uav_id: str
        registration_status: str
        ticket_status: str
        session_status: str
        operational_status: str
        last_activity: str

    Missing fields are displayed as "Unknown".
    """

    COLUMNS = (
        "uav_id",
        "registration",
        "ticket",
        "session",
        "status",
        "last_activity",
    )

    HEADINGS = {
        "uav_id": "UAV IDENTITY",
        "registration": "REGISTRATION",
        "ticket": "TICKET",
        "session": "SECURE SESSION",
        "status": "OPERATIONAL STATUS",
        "last_activity": "LAST ACTIVITY",
    }

    COLUMN_WIDTHS = {
        "uav_id": 150,
        "registration": 130,
        "ticket": 110,
        "session": 130,
        "status": 150,
        "last_activity": 180,
    }

    def __init__(
        self,
        parent: tk.Misc,
        on_uav_selected=None,
    ) -> None:
        super().__init__(parent, padding=16)

        self.on_uav_selected = on_uav_selected
        self._uav_records: Dict[str, Dict[str, Any]] = {}

        self._build_interface()

    def _build_interface(self) -> None:
        """Create the UAV monitoring interface."""

        header = ttk.Frame(self)
        header.pack(fill="x", pady=(0, 14))

        title_area = ttk.Frame(header)
        title_area.pack(side="left", fill="x", expand=True)

        ttk.Label(
            title_area,
            text="UAV Monitoring",
            font=("Segoe UI", 18, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            title_area,
            text="Live status of registered simulation nodes",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(3, 0))

        self.total_label = ttk.Label(
            header,
            text="UAVs: 0",
            font=("Segoe UI", 10, "bold"),
        )
        self.total_label.pack(side="right", padx=8)

        # Summary counters
        summary = ttk.Frame(self)
        summary.pack(fill="x", pady=(0, 14))

        self.registered_label = self._create_counter(
            summary, "REGISTERED", "0"
        )
        self.ticketed_label = self._create_counter(
            summary, "TICKETS ISSUED", "0"
        )
        self.session_label = self._create_counter(
            summary, "ACTIVE SESSIONS", "0"
        )

        # Search and filtering
        controls = ttk.Frame(self)
        controls.pack(fill="x", pady=(0, 10))

        ttk.Label(
            controls,
            text="Search UAV:",
        ).pack(side="left", padx=(0, 6))

        self.search_var = tk.StringVar()

        search_entry = ttk.Entry(
            controls,
            textvariable=self.search_var,
            width=28,
        )
        search_entry.pack(side="left")

        self.search_var.trace_add(
            "write",
            lambda *_: self._render_records(),
        )

        ttk.Button(
            controls,
            text="Clear Search",
            command=lambda: self.search_var.set(""),
        ).pack(side="left", padx=8)

        # Main table
        table_frame = ttk.Frame(self)
        table_frame.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(
            table_frame,
            columns=self.COLUMNS,
            show="headings",
            selectmode="browse",
        )

        for column in self.COLUMNS:
            self.tree.heading(
                column,
                text=self.HEADINGS[column],
            )
            self.tree.column(
                column,
                width=self.COLUMN_WIDTHS[column],
                minwidth=90,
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

        # Empty-state message
        self.empty_label = ttk.Label(
            self.tree,
            text="No UAV simulation records available.",
            font=("Segoe UI", 10),
        )

        self.empty_label.place(
            relx=0.5,
            rely=0.5,
            anchor="center",
        )

        # Selected UAV details
        details = ttk.LabelFrame(
            self,
            text="Selected UAV Details",
            padding=12,
        )
        details.pack(fill="x", pady=(14, 0))

        self.details_label = ttk.Label(
            details,
            text="Select a UAV record to inspect its status.",
            justify="left",
            font=("Segoe UI", 9),
        )
        self.details_label.pack(anchor="w")

    def _create_counter(
        self,
        parent: ttk.Frame,
        title: str,
        initial_value: str,
    ) -> ttk.Label:
        """Create a compact summary counter."""

        card = ttk.LabelFrame(
            parent,
            text=title,
            padding=12,
        )
        card.pack(
            side="left",
            fill="x",
            expand=True,
            padx=(0, 8),
        )

        value = ttk.Label(
            card,
            text=initial_value,
            font=("Segoe UI", 17, "bold"),
        )
        value.pack(anchor="w")

        return value

    @staticmethod
    def _normalise_record(record: Dict[str, Any]) -> Dict[str, str]:
        """Convert a supplied record into safe display values."""

        if not isinstance(record, dict):
            raise ValueError("Each UAV record must be a dictionary.")

        uav_id = record.get("uav_id")

        if not isinstance(uav_id, str) or not uav_id.strip():
            raise ValueError("UAV record requires a valid uav_id.")

        fields = {
            "uav_id": uav_id.strip(),
            "registration": record.get(
                "registration_status", "Unknown"
            ),
            "ticket": record.get(
                "ticket_status", "Unknown"
            ),
            "session": record.get(
                "session_status", "Unknown"
            ),
            "status": record.get(
                "operational_status", "Unknown"
            ),
            "last_activity": record.get(
                "last_activity", "Unknown"
            ),
        }

        return {
            key: str(value) if value is not None else "Unknown"
            for key, value in fields.items()
        }

    def update_uavs(
        self,
        records: Iterable[Dict[str, Any]],
    ) -> None:
        """
        Replace the displayed records with current simulation data.

        This method should be called by the application controller
        using data obtained from the simulation runtime.
        """

        updated: Dict[str, Dict[str, str]] = {}

        for record in records:
            normalised = self._normalise_record(record)
            uav_id = normalised["uav_id"]

            if uav_id in updated:
                raise ValueError(
                    f"Duplicate UAV identity received: {uav_id}"
                )

            updated[uav_id] = normalised

        self._uav_records = updated
        self._render_records()

    def _render_records(self) -> None:
        """Refresh the table and summary counters."""

        for item in self.tree.get_children():
            self.tree.delete(item)

        search_text = self.search_var.get().strip().lower()

        visible_records = []

        for uav_id, record in self._uav_records.items():
            searchable = " ".join(record.values()).lower()

            if search_text and search_text not in searchable:
                continue

            visible_records.append((uav_id, record))

        for uav_id, record in visible_records:
            self.tree.insert(
                "",
                "end",
                iid=uav_id,
                values=tuple(
                    record[column]
                    for column in self.COLUMNS
                ),
            )

        self.empty_label.place_forget()

        if not visible_records:
            message = (
                "No matching UAV records."
                if self._uav_records
                else "No UAV simulation records available."
            )

            self.empty_label.configure(text=message)
            self.empty_label.place(
                relx=0.5,
                rely=0.5,
                anchor="center",
            )

        total = len(self._uav_records)

        registered = sum(
            record["registration"].lower()
            in {"registered", "authenticated", "approved"}
            for record in self._uav_records.values()
        )

        ticketed = sum(
            record["ticket"].lower()
            in {"issued", "valid", "active"}
            for record in self._uav_records.values()
        )

        active_sessions = sum(
            record["session"].lower()
            in {"active", "established"}
            for record in self._uav_records.values()
        )

        self.total_label.configure(text=f"UAVs: {total}")
        self.registered_label.configure(text=str(registered))
        self.ticketed_label.configure(text=str(ticketed))
        self.session_label.configure(text=str(active_sessions))

    def _handle_selection(self, _event=None) -> None:
        """Display selected UAV information."""

        selection = self.tree.selection()

        if not selection:
            return

        uav_id = selection[0]
        record = self._uav_records.get(uav_id)

        if not record:
            return

        details = (
            f"UAV Identity: {record['uav_id']}    |    "
            f"Registration: {record['registration']}    |    "
            f"Ticket: {record['ticket']}\n"
            f"Secure Session: {record['session']}    |    "
            f"Operational Status: {record['status']}    |    "
            f"Last Activity: {record['last_activity']}"
        )

        self.details_label.configure(text=details)

        if callable(self.on_uav_selected):
            self.on_uav_selected(dict(record))

    def clear(self) -> None:
        """Clear all UAV records from the view."""

        self._uav_records.clear()
        self.details_label.configure(
            text="Select a UAV record to inspect its status."
        )
        self._render_records()
