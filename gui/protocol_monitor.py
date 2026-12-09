
"""
SAR-Sec FANET — Protocol Monitoring View

Displays execution events and status for the four SAR-Sec
protocol phases.

This module is presentation-only. It does not execute
cryptographic operations or generate protocol outcomes.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Any, Dict, Iterable, Optional


class ProtocolMonitorPage(ttk.Frame):
    """Monitor protocol phase execution and event history."""

    PHASES = (
        "REGISTRATION",
        "TICKETING",
        "SESSION_ESTABLISHMENT",
        "SESSION_TERMINATION",
    )

    PHASE_LABELS = {
        "REGISTRATION": "Registration",
        "TICKETING": "Ticketing",
        "SESSION_ESTABLISHMENT": "Session Establishment",
        "SESSION_TERMINATION": "Session Termination",
    }

    EVENT_COLUMNS = (
        "timestamp",
        "uav_id",
        "phase",
        "event",
        "result",
        "description",
    )

    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent, padding=16)

        self._events: list[Dict[str, str]] = []
        self._phase_stats = {
            phase: {"success": 0, "failure": 0}
            for phase in self.PHASES
        }

        self._build_interface()

    def _build_interface(self) -> None:
        """Build the protocol monitoring interface."""

        header = ttk.Frame(self)
        header.pack(fill="x", pady=(0, 14))

        ttk.Label(
            header,
            text="Protocol Monitor",
            font=("Segoe UI", 18, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            header,
            text="SAR-Sec protocol execution and event monitoring",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(3, 0))

        # Phase summary
        ttk.Label(
            self,
            text="PROTOCOL PHASE STATUS",
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(0, 8))

        self.phase_frame = ttk.Frame(self)
        self.phase_frame.pack(fill="x", pady=(0, 14))

        self.phase_labels: Dict[str, Dict[str, ttk.Label]] = {}

        for phase in self.PHASES:
            card = ttk.LabelFrame(
                self.phase_frame,
                text=self.PHASE_LABELS[phase],
                padding=10,
            )
            card.pack(
                side="left",
                fill="both",
                expand=True,
                padx=(0, 8),
            )

            status = ttk.Label(
                card,
                text="Awaiting events",
                font=("Segoe UI", 10, "bold"),
            )
            status.pack(anchor="w", pady=(0, 6))

            success = ttk.Label(
                card,
                text="Successful: 0",
            )
            success.pack(anchor="w")

            failure = ttk.Label(
                card,
                text="Failed: 0",
            )
            failure.pack(anchor="w")

            self.phase_labels[phase] = {
                "status": status,
                "success": success,
                "failure": failure,
            }

        # Overall summary
        summary = ttk.LabelFrame(
            self,
            text="Execution Summary",
            padding=10,
        )
        summary.pack(fill="x", pady=(0, 14))

        self.total_events_label = ttk.Label(
            summary,
            text="Total Events: 0",
            font=("Segoe UI", 10, "bold"),
        )
        self.total_events_label.pack(side="left", padx=(0, 20))

        self.success_label = ttk.Label(
            summary,
            text="Successful: 0",
        )
        self.success_label.pack(side="left", padx=(0, 20))

        self.failure_label = ttk.Label(
            summary,
            text="Failed: 0",
        )
        self.failure_label.pack(side="left")

        # Event history
        event_header = ttk.Frame(self)
        event_header.pack(fill="x", pady=(0, 8))

        ttk.Label(
            event_header,
            text="PROTOCOL EVENT HISTORY",
            font=("Segoe UI", 10, "bold"),
        ).pack(side="left")

        ttk.Button(
            event_header,
            text="Clear View",
            command=self.clear,
        ).pack(side="right")

        table_frame = ttk.Frame(self)
        table_frame.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(
            table_frame,
            columns=self.EVENT_COLUMNS,
            show="headings",
            selectmode="browse",
        )

        headings = {
            "timestamp": "TIMESTAMP",
            "uav_id": "UAV ID",
            "phase": "PROTOCOL PHASE",
            "event": "EVENT",
            "result": "RESULT",
            "description": "DESCRIPTION",
        }

        widths = {
            "timestamp": 150,
            "uav_id": 130,
            "phase": 190,
            "event": 150,
            "result": 100,
            "description": 300,
        }

        for column in self.EVENT_COLUMNS:
            self.tree.heading(
                column,
                text=headings[column],
            )
            self.tree.column(
                column,
                width=widths[column],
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

        self.empty_label = ttk.Label(
            self.tree,
            text="No protocol events received.",
            font=("Segoe UI", 10),
        )
        self.empty_label.place(
            relx=0.5,
            rely=0.5,
            anchor="center",
        )

    @classmethod
    def _normalise_phase(cls, value: Any) -> str:
        """Convert supported phase representations to a known phase."""

        if hasattr(value, "value"):
            value = value.value

        phase = str(value).strip().upper()

        aliases = {
            "PHASE1": "REGISTRATION",
            "PHASE_1": "REGISTRATION",
            "PHASE1_REGISTRATION": "REGISTRATION",
            "PHASE_1_REGISTRATION": "REGISTRATION",
            "PHASE2": "TICKETING",
            "PHASE_2": "TICKETING",
            "PHASE2_TICKETING": "TICKETING",
            "PHASE_2_TICKETING": "TICKETING",
            "PHASE3": "SESSION_ESTABLISHMENT",
            "PHASE_3": "SESSION_ESTABLISHMENT",
            "PHASE3_SESSION_ESTABLISHMENT": "SESSION_ESTABLISHMENT",
            "PHASE_3_SESSION_ESTABLISHMENT": "SESSION_ESTABLISHMENT",
            "PHASE4": "SESSION_TERMINATION",
            "PHASE_4": "SESSION_TERMINATION",
            "PHASE4_SESSION_TERMINATION": "SESSION_TERMINATION",
            "PHASE_4_SESSION_TERMINATION": "SESSION_TERMINATION",
        }

        phase = aliases.get(phase, phase)

        if phase not in cls.PHASES:
            raise ValueError(f"Unsupported protocol phase: {value}")

        return phase

    @staticmethod
    def _normalise_result(value: Any) -> str:
        """Normalise an event outcome."""

        if isinstance(value, bool):
            return "SUCCESS" if value else "FAILED"

        if hasattr(value, "value"):
            value = value.value

        result = str(value).strip().upper()

        if result in {"SUCCESS", "SUCCEEDED", "APPROVED", "ACCEPTED"}:
            return "SUCCESS"

        if result in {"FAILED", "FAILURE", "REJECTED", "ERROR"}:
            return "FAILED"

        return "UNKNOWN"

    @classmethod
    def _normalise_event(
        cls,
        event: Dict[str, Any],
    ) -> Dict[str, str]:
        """Validate and normalise one protocol event."""

        if not isinstance(event, dict):
            raise ValueError("Protocol event must be a dictionary.")

        phase = cls._normalise_phase(
            event.get("phase", event.get("event_type", ""))
        )

        result = cls._normalise_result(
            event.get("result", event.get("success", "UNKNOWN"))
        )

        return {
            "timestamp": str(
                event.get("timestamp", "Unknown")
            ),
            "uav_id": str(
                event.get("uav_id", event.get("source_id", "Unknown"))
            ),
            "phase": phase,
            "event": str(
                event.get("event", event.get("event_type", "Protocol Event"))
            ),
            "result": result,
            "description": str(
                event.get("description", "")
            ),
        }

    def update_events(
        self,
        events: Iterable[Dict[str, Any]],
    ) -> None:
        """
        Replace event history using records from the simulation backend.

        Only explicit success/failure outcomes contribute to counters.
        Unknown outcomes remain visible but are not counted.
        """

        normalised_events = [
            self._normalise_event(event)
            for event in events
        ]

        self._events = normalised_events
        self._recalculate_statistics()
        self._render_events()

    def append_event(self, event: Dict[str, Any]) -> None:
        """Append one event received from the simulation controller."""

        normalised = self._normalise_event(event)
        self._events.append(normalised)

        self._recalculate_statistics()
        self._render_events()

    def _recalculate_statistics(self) -> None:
        """Recalculate phase and overall counters from event records."""

        self._phase_stats = {
            phase: {"success": 0, "failure": 0}
            for phase in self.PHASES
        }

        for event in self._events:
            phase = event["phase"]
            result = event["result"]

            if result == "SUCCESS":
                self._phase_stats[phase]["success"] += 1

            elif result == "FAILED":
                self._phase_stats[phase]["failure"] += 1

        total_success = sum(
            values["success"]
            for values in self._phase_stats.values()
        )

        total_failure = sum(
            values["failure"]
            for values in self._phase_stats.values()
        )

        self.total_events_label.configure(
            text=f"Total Events: {len(self._events)}"
        )
        self.success_label.configure(
            text=f"Successful: {total_success}"
        )
        self.failure_label.configure(
            text=f"Failed: {total_failure}"
        )

        for phase, values in self._phase_stats.items():
            labels = self.phase_labels[phase]

            if values["success"] + values["failure"] > 0:
                status = "Events recorded"
            else:
                status = "Awaiting events"

            labels["status"].configure(text=status)
            labels["success"].configure(
                text=f"Successful: {values['success']}"
            )
            labels["failure"].configure(
                text=f"Failed: {values['failure']}"
            )

    def _render_events(self) -> None:
        """Refresh the event table."""

        for item in self.tree.get_children():
            self.tree.delete(item)

        self.empty_label.place_forget()

        for index, event in enumerate(self._events):
            self.tree.insert(
                "",
                "end",
                iid=f"protocol-event-{index}",
                values=tuple(
                    event[column]
                    for column in self.EVENT_COLUMNS
                ),
            )

        if not self._events:
            self.empty_label.place(
                relx=0.5,
                rely=0.5,
                anchor="center",
            )

    def clear(self) -> None:
        """Clear the current view."""

        self._events.clear()
        self._recalculate_statistics()
        self._render_events()

    def get_summary(self) -> Dict[str, Any]:
        """Return a copy of the currently displayed statistics."""

        return {
            "total_events": len(self._events),
            "phases": {
                phase: dict(values)
                for phase, values in self._phase_stats.items()
            },
        }
