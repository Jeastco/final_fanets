
"""
SAR-Sec FANET — Attack Monitoring View

Displays controlled, offline research attack scenarios and
their observed simulation outcomes.

Supported scenarios:
    JAMMING
    REPLAY
    SPOOFING
    DOS

This module is presentation-only. It does not generate attack
traffic or interact with operational UAVs or wireless networks.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Any, Dict, Iterable


class AttackMonitorPage(ttk.Frame):
    """Monitor controlled attack scenarios and their outcomes."""

    ATTACK_TYPES = (
        "JAMMING",
        "REPLAY",
        "SPOOFING",
        "DOS",
    )

    ATTACK_LABELS = {
        "JAMMING": "Jamming",
        "REPLAY": "Replay",
        "SPOOFING": "Spoofing",
        "DOS": "Denial of Service",
    }

    EVENT_COLUMNS = (
        "timestamp",
        "attack_type",
        "scenario_id",
        "target",
        "status",
        "detected",
        "mitigated",
        "description",
    )

    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent, padding=16)

        self._events: list[Dict[str, str]] = []

        self._attack_stats = {
            attack: {
                "attempts": 0,
                "detected": 0,
                "mitigated": 0,
                "successful": 0,
            }
            for attack in self.ATTACK_TYPES
        }

        self._build_interface()

    def _build_interface(self) -> None:
        """Build the attack monitoring interface."""

        header = ttk.Frame(self)
        header.pack(fill="x", pady=(0, 14))

        ttk.Label(
            header,
            text="Attack Simulation Monitor",
            font=("Segoe UI", 18, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            header,
            text=(
                "Controlled offline research scenarios "
                "and observed defensive outcomes"
            ),
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(3, 0))

        # Scenario summary cards
        ttk.Label(
            self,
            text="ATTACK SCENARIO SUMMARY",
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(0, 8))

        self.scenario_frame = ttk.Frame(self)
        self.scenario_frame.pack(fill="x", pady=(0, 14))

        self.scenario_labels: Dict[
            str, Dict[str, ttk.Label]
        ] = {}

        for attack in self.ATTACK_TYPES:
            card = ttk.LabelFrame(
                self.scenario_frame,
                text=self.ATTACK_LABELS[attack],
                padding=10,
            )

            card.pack(
                side="left",
                fill="both",
                expand=True,
                padx=(0, 8),
            )

            attempts = ttk.Label(
                card,
                text="Attempts: 0",
                font=("Segoe UI", 10, "bold"),
            )
            attempts.pack(anchor="w", pady=(0, 5))

            detected = ttk.Label(
                card,
                text="Detected: 0",
            )
            detected.pack(anchor="w")

            mitigated = ttk.Label(
                card,
                text="Mitigated: 0",
            )
            mitigated.pack(anchor="w")

            successful = ttk.Label(
                card,
                text="Successful: 0",
            )
            successful.pack(anchor="w")

            self.scenario_labels[attack] = {
                "attempts": attempts,
                "detected": detected,
                "mitigated": mitigated,
                "successful": successful,
            }

        # Overall statistics
        summary = ttk.LabelFrame(
            self,
            text="Overall Simulation Outcomes",
            padding=12,
        )
        summary.pack(fill="x", pady=(0, 14))

        self.total_attempts_label = ttk.Label(
            summary,
            text="Total Attempts: 0",
            font=("Segoe UI", 10, "bold"),
        )
        self.total_attempts_label.pack(
            side="left",
            padx=(0, 18),
        )

        self.total_detected_label = ttk.Label(
            summary,
            text="Detected: 0",
        )
        self.total_detected_label.pack(
            side="left",
            padx=(0, 18),
        )

        self.total_mitigated_label = ttk.Label(
            summary,
            text="Mitigated: 0",
        )
        self.total_mitigated_label.pack(
            side="left",
            padx=(0, 18),
        )

        self.total_successful_label = ttk.Label(
            summary,
            text="Successful: 0",
        )
        self.total_successful_label.pack(side="left")

        # Event history heading
        event_header = ttk.Frame(self)
        event_header.pack(fill="x", pady=(0, 8))

        ttk.Label(
            event_header,
            text="ATTACK EVENT HISTORY",
            font=("Segoe UI", 10, "bold"),
        ).pack(side="left")

        ttk.Button(
            event_header,
            text="Clear View",
            command=self.clear,
        ).pack(side="right")

        # Event table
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
            "attack_type": "ATTACK TYPE",
            "scenario_id": "SCENARIO ID",
            "target": "TARGET",
            "status": "EXECUTION STATUS",
            "detected": "DETECTED",
            "mitigated": "MITIGATED",
            "description": "DESCRIPTION",
        }

        widths = {
            "timestamp": 145,
            "attack_type": 130,
            "scenario_id": 150,
            "target": 110,
            "status": 140,
            "detected": 90,
            "mitigated": 90,
            "description": 260,
        }

        for column in self.EVENT_COLUMNS:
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
            text="No attack simulation events received.",
            font=("Segoe UI", 10),
        )

        self.empty_label.place(
            relx=0.5,
            rely=0.5,
            anchor="center",
        )

    @classmethod
    def _normalise_attack_type(cls, value: Any) -> str:
        """Normalise attack type names and enum values."""

        if hasattr(value, "value"):
            value = value.value

        attack = str(value).strip().upper()

        aliases = {
            "DENIAL_OF_SERVICE": "DOS",
            "DENIAL-OF-SERVICE": "DOS",
            "DOS_ATTACK": "DOS",
            "REPLAY_ATTACK": "REPLAY",
            "JAMMING_ATTACK": "JAMMING",
            "SPOOFING_ATTACK": "SPOOFING",
        }

        attack = aliases.get(attack, attack)

        if attack not in cls.ATTACK_TYPES:
            raise ValueError(
                f"Unsupported attack type: {value}"
            )

        return attack

    @staticmethod
    def _normalise_boolean(value: Any) -> str:
        """Convert explicit boolean values to display strings."""

        if isinstance(value, bool):
            return "Yes" if value else "No"

        if value is None:
            return "Unknown"

        if isinstance(value, str):
            normalised = value.strip().lower()

            if normalised in {"true", "yes", "1"}:
                return "Yes"

            if normalised in {"false", "no", "0"}:
                return "No"

        return "Unknown"

    @staticmethod
    def _normalise_status(value: Any) -> str:
        """Normalise execution outcome labels."""

        if hasattr(value, "value"):
            value = value.value

        status = str(value).strip().upper()

        aliases = {
            "SUCCESS": "SUCCESSFUL",
            "SUCCEEDED": "SUCCESSFUL",
            "FAILURE": "FAILED",
            "ERROR": "FAILED",
            "RUNNING": "IN PROGRESS",
            "EXECUTING": "IN PROGRESS",
        }

        return aliases.get(status, status or "UNKNOWN")

    @classmethod
    def _normalise_event(
        cls,
        event: Dict[str, Any],
    ) -> Dict[str, str]:
        """Validate and normalise an attack event."""

        if not isinstance(event, dict):
            raise ValueError(
                "Attack event must be a dictionary."
            )

        attack_type = cls._normalise_attack_type(
            event.get(
                "attack_type",
                event.get("scenario_type", ""),
            )
        )

        return {
            "timestamp": str(
                event.get("timestamp", "Unknown")
            ),
            "attack_type": attack_type,
            "scenario_id": str(
                event.get("scenario_id", "Unknown")
            ),
            "target": str(
                event.get(
                    "target",
                    event.get("target_id", "Unknown"),
                )
            ),
            "status": cls._normalise_status(
                event.get("status", "UNKNOWN")
            ),
            "detected": cls._normalise_boolean(
                event.get("detected")
            ),
            "mitigated": cls._normalise_boolean(
                event.get("mitigated")
            ),
            "description": str(
                event.get("description", "")
            ),
        }

    def update_events(
        self,
        events: Iterable[Dict[str, Any]],
    ) -> None:
        """
        Replace the current view with backend event records.

        Each record represents one observed scenario execution.
        Detection and mitigation must be explicitly reported.
        """

        normalised_events = [
            self._normalise_event(event)
            for event in events
        ]

        self._events = normalised_events

        self._recalculate_statistics()
        self._render_events()

    def append_event(
        self,
        event: Dict[str, Any],
    ) -> None:
        """Append one event from the simulation controller."""

        normalised = self._normalise_event(event)

        self._events.append(normalised)

        self._recalculate_statistics()
        self._render_events()

    def _recalculate_statistics(self) -> None:
        """Recalculate all scenario counters."""

        self._attack_stats = {
            attack: {
                "attempts": 0,
                "detected": 0,
                "mitigated": 0,
                "successful": 0,
            }
            for attack in self.ATTACK_TYPES
        }

        for event in self._events:
            attack = event["attack_type"]
            stats = self._attack_stats[attack]

            stats["attempts"] += 1

            if event["detected"] == "Yes":
                stats["detected"] += 1

            if event["mitigated"] == "Yes":
                stats["mitigated"] += 1

            if event["status"] == "SUCCESSFUL":
                stats["successful"] += 1

        totals = {
            key: sum(
                values[key]
                for values in self._attack_stats.values()
            )
            for key in (
                "attempts",
                "detected",
                "mitigated",
                "successful",
            )
        }

        self.total_attempts_label.configure(
            text=f"Total Attempts: {totals['attempts']}"
        )

        self.total_detected_label.configure(
            text=f"Detected: {totals['detected']}"
        )

        self.total_mitigated_label.configure(
            text=f"Mitigated: {totals['mitigated']}"
        )

        self.total_successful_label.configure(
            text=f"Successful: {totals['successful']}"
        )

        for attack, stats in self._attack_stats.items():
            labels = self.scenario_labels[attack]

            labels["attempts"].configure(
                text=f"Attempts: {stats['attempts']}"
            )

            labels["detected"].configure(
                text=f"Detected: {stats['detected']}"
            )

            labels["mitigated"].configure(
                text=f"Mitigated: {stats['mitigated']}"
            )

            labels["successful"].configure(
                text=f"Successful: {stats['successful']}"
            )

    def _render_events(self) -> None:
        """Refresh the attack event table."""

        for item in self.tree.get_children():
            self.tree.delete(item)

        self.empty_label.place_forget()

        for index, event in enumerate(self._events):
            self.tree.insert(
                "",
                "end",
                iid=f"attack-event-{index}",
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
        """Clear the displayed event history."""

        self._events.clear()

        self._recalculate_statistics()
        self._render_events()

    def get_summary(self) -> Dict[str, Any]:
        """Return a copy of current attack statistics."""

        return {
            "total_events": len(self._events),
            "attacks": {
                attack: dict(stats)
                for attack, stats in self._attack_stats.items()
            },
        }
