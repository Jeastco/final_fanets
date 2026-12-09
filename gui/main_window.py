
"""
SAR-Sec FANET — Main Desktop Dashboard

Central application window integrating:
    1. Overview
    2. UAV Monitoring
    3. Protocol Monitor
    4. Attack Simulation Monitor
    5. Performance Analysis
    6. Mission History

The dashboard is a presentation layer. Simulation execution
is disabled until a real application controller is connected.
"""

from __future__ import annotations

import tkinter as tk
import time
from tkinter import ttk
from typing import Dict

from gui.uav_monitor import UAVMonitorPage
from gui.protocol_monitor import ProtocolMonitorPage
from gui.attack_monitor import AttackMonitorPage
from gui.performance_monitor import PerformanceMonitorPage
from gui.mission_history import MissionHistoryPage

class SARSecDashboard(tk.Tk):
    """Main SAR-Sec FANET desktop application."""

    WINDOW_TITLE = "SAR-Sec FANET | Research Dashboard"

    PAGE_NAMES = {
        "overview": "Overview",
        "uav": "UAV Monitoring",
        "protocol": "Protocol Monitor",
        "attacks": "Attack Simulation",
        "performance": "Performance Analysis",
        "history": "Mission History",
    }

    def __init__(self, controller=None) -> None:
        super().__init__()

        self.controller = controller
        self._mission_timer_after = None
        self._mission_deadline = None
        self.pages: Dict[str, ttk.Frame] = {}
        self.navigation_buttons = {}

        self._configure_window()
        self._configure_styles()
        self._build_layout()
        self._build_pages()
        self.show_page("overview")

    # ---------------------------------------------------------
    # WINDOW CONFIGURATION
    # ---------------------------------------------------------

    def _configure_window(self) -> None:
        """Configure the desktop application window."""

        self.title(self.WINDOW_TITLE)
        self.geometry("1440x900")
        self.minsize(1100, 700)

        self.configure(background="#101827")

        self.protocol(
            "WM_DELETE_WINDOW",
            self._on_close,
        )

    def _configure_styles(self) -> None:
        """Configure the ttk visual theme."""

        style = ttk.Style(self)
        style.theme_use("clam")

        self.colors = {
            "background": "#101827",
            "sidebar": "#111C2D",
            "panel": "#1B293B",
            "panel_light": "#243449",
            "accent": "#14B8A6",
            "text": "#E5EDF5",
            "muted": "#94A3B8",
            "border": "#334155",
        }

        style.configure(
            ".",
            font=("Segoe UI", 9),
        )

        style.configure(
            "TFrame",
            background=self.colors["background"],
        )

        style.configure(
            "Sidebar.TFrame",
            background=self.colors["sidebar"],
        )

        style.configure(
            "Content.TFrame",
            background=self.colors["background"],
        )

        style.configure(
            "TLabel",
            background=self.colors["background"],
            foreground=self.colors["text"],
        )

        style.configure(
            "Sidebar.TLabel",
            background=self.colors["sidebar"],
            foreground=self.colors["text"],
        )

        style.configure(
            "Muted.TLabel",
            background=self.colors["background"],
            foreground=self.colors["muted"],
        )

        style.configure(
            "Header.TLabel",
            background=self.colors["background"],
            foreground=self.colors["text"],
            font=("Segoe UI", 15, "bold"),
        )

        style.configure(
            "Navigation.TButton",
            background=self.colors["sidebar"],
            foreground=self.colors["muted"],
            borderwidth=0,
            padding=(14, 11),
            anchor="w",
            font=("Segoe UI", 10),
        )

        style.map(
            "Navigation.TButton",
            background=[
                ("active", self.colors["panel_light"]),
            ],
            foreground=[
                ("active", self.colors["text"]),
            ],
        )

        style.configure(
            "TButton",
            padding=(10, 7),
        )

        style.configure(
            "Accent.TButton",
            background=self.colors["accent"],
            foreground="#071A1A",
            font=("Segoe UI", 9, "bold"),
            padding=(12, 8),
        )

        style.configure(
            "TLabelFrame",
            background=self.colors["background"],
            foreground=self.colors["text"],
            bordercolor=self.colors["border"],
        )

        style.configure(
            "TLabelFrame.Label",
            background=self.colors["background"],
            foreground=self.colors["text"],
            font=("Segoe UI", 9, "bold"),
        )

        style.configure(
            "Treeview",
            background="#172335",
            fieldbackground="#172335",
            foreground=self.colors["text"],
            rowheight=29,
            borderwidth=0,
        )

        style.configure(
            "Treeview.Heading",
            background=self.colors["panel"],
            foreground=self.colors["text"],
            padding=8,
            font=("Segoe UI", 8, "bold"),
        )

        style.map(
            "Treeview",
            background=[("selected", "#0F766E")],
            foreground=[("selected", "#FFFFFF")],
        )

        style.configure(
            "TCombobox",
            fieldbackground="#172335",
            background=self.colors["panel"],
            foreground=self.colors["text"],
            arrowcolor=self.colors["text"],
        )

        style.configure(
            "TEntry",
            fieldbackground="#172335",
            foreground=self.colors["text"],
        )

    # ---------------------------------------------------------
    # MAIN LAYOUT
    # ---------------------------------------------------------

    def _build_layout(self) -> None:
        """Build the sidebar, header and content containers."""

        self.main_container = ttk.Frame(self)
        self.main_container.pack(
            fill="both",
            expand=True,
        )

        self.main_container.columnconfigure(1, weight=1)
        self.main_container.rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_workspace()

    def _build_sidebar(self) -> None:
        """Create the main navigation sidebar."""

        self.sidebar = ttk.Frame(
            self.main_container,
            style="Sidebar.TFrame",
            width=235,
            padding=(12, 18),
        )

        self.sidebar.grid(
            row=0,
            column=0,
            sticky="ns",
        )

        self.sidebar.grid_propagate(False)

        ttk.Label(
            self.sidebar,
            text="SAR-SEC",
            style="Sidebar.TLabel",
            font=("Segoe UI", 19, "bold"),
        ).pack(anchor="w", padx=8)

        ttk.Label(
            self.sidebar,
            text="FANET RESEARCH PLATFORM",
            style="Sidebar.TLabel",
            font=("Segoe UI", 7, "bold"),
        ).pack(anchor="w", padx=9, pady=(2, 25))

        ttk.Separator(
            self.sidebar,
            orient="horizontal",
        ).pack(fill="x", pady=(0, 16))

        for page_id, page_name in self.PAGE_NAMES.items():
            button = ttk.Button(
                self.sidebar,
                text=page_name,
                style="Navigation.TButton",
                command=lambda selected=page_id: self.show_page(
                    selected
                ),
            )

            button.pack(
                fill="x",
                pady=3,
            )

            self.navigation_buttons[page_id] = button

        spacer = ttk.Frame(
            self.sidebar,
            style="Sidebar.TFrame",
        )
        spacer.pack(fill="both", expand=True)

        ttk.Separator(
            self.sidebar,
            orient="horizontal",
        ).pack(fill="x", pady=(12, 10))

        ttk.Label(
            self.sidebar,
            text="SAR-Sec FANET",
            style="Sidebar.TLabel",
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w", padx=8)

        ttk.Label(
            self.sidebar,
            text="Research Simulation Environment",
            style="Sidebar.TLabel",
            font=("Segoe UI", 8),
            wraplength=195,
        ).pack(anchor="w", padx=8, pady=(3, 0))

    def _build_workspace(self) -> None:
        """Create the application header and page container."""

        self.workspace = ttk.Frame(
            self.main_container,
            style="Content.TFrame",
            padding=(18, 14),
        )

        self.workspace.grid(
            row=0,
            column=1,
            sticky="nsew",
        )

        self.workspace.rowconfigure(1, weight=1)
        self.workspace.columnconfigure(0, weight=1)

        self._build_header()

        self.page_container = ttk.Frame(
            self.workspace,
            style="Content.TFrame",
        )

        self.page_container.grid(
            row=1,
            column=0,
            sticky="nsew",
            pady=(15, 0),
        )

        self.page_container.rowconfigure(0, weight=1)
        self.page_container.columnconfigure(0, weight=1)

    def _build_header(self) -> None:
        """Create the persistent application header."""

        header = ttk.Frame(self.workspace)
        header.grid(
            row=0,
            column=0,
            sticky="ew",
        )

        header.columnconfigure(0, weight=1)

        title_area = ttk.Frame(header)
        title_area.grid(
            row=0,
            column=0,
            sticky="w",
        )

        self.page_title = ttk.Label(
            title_area,
            text="Overview",
            style="Header.TLabel",
        )
        self.page_title.pack(anchor="w")

        ttk.Label(
            title_area,
            text="Search and Rescue Flying Ad Hoc Networks",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(3, 0))

        status_area = ttk.Frame(header)
        status_area.grid(
            row=0,
            column=1,
            sticky="e",
        )

        self.engine_status = ttk.Label(
            status_area,
            text="ENGINE: NOT CONNECTED",
            foreground="#F59E0B",
            font=("Segoe UI", 9, "bold"),
        )
        self.engine_status.pack(anchor="e")

        self.results_status = ttk.Label(
            status_area,
            text="RESULTS: NOT CONNECTED",
            style="Muted.TLabel",
            font=("Segoe UI", 8),
        )
        self.results_status.pack(anchor="e", pady=(4, 0))

    # ---------------------------------------------------------
    # PAGE REGISTRATION
    # ---------------------------------------------------------

    def _build_pages(self) -> None:
        """Instantiate and register all application pages."""

        self.pages["overview"] = self._build_overview()

        self.pages["uav"] = UAVMonitorPage(
            self.page_container,
        )

        self.pages["protocol"] = ProtocolMonitorPage(
            self.page_container,
        )

        self.pages["attacks"] = AttackMonitorPage(
            self.page_container,
        )

        self.pages["performance"] = PerformanceMonitorPage(
            self.page_container,
        )

        self.pages["history"] = MissionHistoryPage(
            self.page_container,
        )

        for page in self.pages.values():
            page.grid(
                row=0,
                column=0,
                sticky="nsew",
            )

    # ---------------------------------------------------------
    # OVERVIEW PAGE
    # ---------------------------------------------------------

    def _build_overview(self) -> ttk.Frame:
        """Build the mission overview and configuration page."""

        page = ttk.Frame(
            self.page_container,
            padding=8,
        )

        ttk.Label(
            page,
            text="Mission Overview",
            font=("Segoe UI", 17, "bold"),
        ).pack(anchor="w")

        ttk.Label(
            page,
            text=(
                "Monitor the research simulation and "
                "experimental campaign."
            ),
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(3, 16))

        # Operational summary cards
        cards = ttk.Frame(page)
        cards.pack(fill="x", pady=(0, 16))

        self.overview_values = {}

        summary_items = [
            ("Active Mission", "active_mission"),
            ("UAVs Deployed", "uav_count"),
            ("Authenticated UAVs", "authenticated"),
            ("Secure Sessions", "sessions"),
            ("Detected Attacks", "detected_attacks"),
            ("Mission Timer", "mission_timer"),
        ]

        for index, (label, key) in enumerate(summary_items):
            card = ttk.LabelFrame(
                cards,
                text=label,
                padding=12,
            )

            card.grid(
                row=index // 3,
                column=index % 3,
                sticky="nsew",
                padx=5,
                pady=5,
            )

            value = ttk.Label(
                card,
                text="--",
                font=("Segoe UI", 17, "bold"),
            )
            value.pack(anchor="w")

            self.overview_values[key] = value

            ttk.Label(
                card,
                text="Awaiting simulation data",
                style="Muted.TLabel",
                font=("Segoe UI", 8),
            ).pack(anchor="w", pady=(4, 0))

        for column in range(3):
            cards.columnconfigure(column, weight=1)

        # Mission configuration
        configuration = ttk.LabelFrame(
            page,
            text="Research Mission Configuration",
            padding=16,
        )
        configuration.pack(
            fill="x",
            pady=(0, 14),
        )

        self.population_var = tk.StringVar(value="10")
        self.scenario_var = tk.StringVar(value="BASELINE")
        self.duration_var = tk.StringVar(value="300")
        self.repetition_var = tk.StringVar(value="1")

        ttk.Label(
            configuration,
            text="UAV Population",
        ).grid(row=0, column=0, sticky="w", padx=8, pady=6)

        self.population_combo = ttk.Combobox(
            configuration,
            textvariable=self.population_var,
            values=("10", "20", "30", "40", "50"),
            state="readonly",
            width=15,
        )
        self.population_combo.grid(
            row=1,
            column=0,
            sticky="ew",
            padx=8,
        )

        ttk.Label(
            configuration,
            text="Experimental Condition",
        ).grid(row=0, column=1, sticky="w", padx=8, pady=6)

        self.scenario_combo = ttk.Combobox(
            configuration,
            textvariable=self.scenario_var,
            values=(
                "BASELINE",
                "JAMMING",
                "REPLAY",
                "SPOOFING",
                "DOS",
            ),
            state="readonly",
            width=18,
        )
        self.scenario_combo.grid(
            row=1,
            column=1,
            sticky="ew",
            padx=8,
        )

        ttk.Label(
            configuration,
            text="Duration (seconds)",
        ).grid(row=0, column=2, sticky="w", padx=8, pady=6)

        ttk.Entry(
            configuration,
            textvariable=self.duration_var,
            state="readonly",
            width=15,
        ).grid(
            row=1,
            column=2,
            sticky="ew",
            padx=8,
        )

        ttk.Label(
            configuration,
            text="Repetition",
        ).grid(row=0, column=3, sticky="w", padx=8, pady=6)

        self.repetition_combo = ttk.Combobox(
            configuration,
            textvariable=self.repetition_var,
            values=("1", "2", "3", "4", "5"),
            state="readonly",
            width=12,
        )
        self.repetition_combo.grid(
            row=1,
            column=3,
            sticky="ew",
            padx=8,
        )

        for column in range(4):
            configuration.columnconfigure(
                column,
                weight=1,
            )

        # Mission controls
        controls = ttk.Frame(page)
        controls.pack(fill="x", pady=(0, 16))

        self.start_button = ttk.Button(
            controls,
            text="Start Mission",
            style="Accent.TButton",
            state="disabled",
            command=self._start_mission,
        )
        self.start_button.pack(side="left", padx=(0, 8))

        self.stop_button = ttk.Button(
            controls,
            text="Stop Mission",
            state="disabled",
            command=self._stop_mission,
        )
        self.stop_button.pack(side="left", padx=8)

        self.reset_button = ttk.Button(
            controls,
            text="Reset",
            state="disabled",
            command=self._reset_mission,
        )
        self.reset_button.pack(side="left", padx=8)

        # Connection status
        status_panel = ttk.LabelFrame(
            page,
            text="Application Integration Status",
            padding=14,
        )
        status_panel.pack(fill="x")

        self.protocol_connection_label = ttk.Label(
            status_panel,
            text="Protocol runtime: Awaiting connection",
        )
        self.protocol_connection_label.pack(
            anchor="w",
            pady=3,
        )

        self.simulation_connection_label = ttk.Label(
            status_panel,
            text="Simulation engine: Awaiting connection",
        )
        self.simulation_connection_label.pack(
            anchor="w",
            pady=3,
        )

        self.results_connection_label = ttk.Label(
            status_panel,
            text="Results repository: Awaiting connection",
        )
        self.results_connection_label.pack(
            anchor="w",
            pady=3,
        )

        ttk.Label(
            page,
            text=(
                "Research conditions and example values are configuration "
                "options, not evidence of completed simulation runs."
            ),
            style="Muted.TLabel",
            wraplength=900,
        ).pack(anchor="w", pady=(14, 0))

        return page

    # ---------------------------------------------------------
    # NAVIGATION
    # ---------------------------------------------------------

    def show_page(self, page_id: str) -> None:
        """Display the requested application page."""

        if page_id not in self.pages:
            raise ValueError(
                f"Unknown dashboard page: {page_id}"
            )

        self.pages[page_id].tkraise()

        self.page_title.configure(
            text=self.PAGE_NAMES[page_id]
        )

        for current_id, button in self.navigation_buttons.items():
            if current_id == page_id:
                button.configure(
                    style="Accent.TButton",
                )
            else:
                button.configure(
                    style="Navigation.TButton",
                )

    # ---------------------------------------------------------
    # MISSION CONTROLS
    # ---------------------------------------------------------

    def _start_mission(self) -> None:
        """Start a mission through the connected controller."""

        if self.controller is None:
            return

        configuration = self.get_mission_configuration()

        try:
            self.controller.start_mission(configuration)
            self.start_mission_timer(
                configuration["duration_seconds"]
            )
        except Exception as exc:
            self._show_controller_error(
                "Unable to start mission",
                exc,
            )

    def _stop_mission(self) -> None:
        """Request mission termination through the controller."""

        if self.controller is None:
            return

        try:
            self.controller.stop_mission()
            self.stop_mission_timer("STOPPING")
        except Exception as exc:
            self._show_controller_error(
                "Unable to stop mission",
                exc,
            )

    def _reset_mission(self) -> None:
        """Request mission reset through the controller."""

        if self.controller is None:
            return

        try:
            self.controller.reset_mission()
            self.stop_mission_timer("--")
        except Exception as exc:
            self._show_controller_error(
                "Unable to reset mission",
                exc,
            )

    def start_mission_timer(self, duration_seconds: int) -> None:
        """Start the visible wall-clock mission countdown."""

        self.stop_mission_timer()

        self._mission_deadline = (
            time.monotonic() + int(duration_seconds)
        )
        self._update_mission_timer()

    def _update_mission_timer(self) -> None:
        """Refresh the countdown and request stop at zero."""

        if self._mission_deadline is None:
            return

        remaining = max(
            0,
            int(self._mission_deadline - time.monotonic() + 0.999),
        )

        minutes, seconds = divmod(remaining, 60)

        self.overview_values["mission_timer"].configure(
            text=f"{minutes:02d}:{seconds:02d}"
        )

        if remaining == 0:
            self._mission_deadline = None
            self._mission_timer_after = None

            self.overview_values["mission_timer"].configure(
                text="00:00"
            )

            if self.controller is not None:
                try:
                    self.controller.stop_mission()
                except Exception as exc:
                    self._show_controller_error(
                        "Automatic mission stop failed",
                        exc,
                    )
            return

        self._mission_timer_after = self.after(
            1000,
            self._update_mission_timer,
        )

    def stop_mission_timer(self, display=None) -> None:
        """Cancel countdown updates without affecting result handling."""

        self._mission_deadline = None

        if self._mission_timer_after is not None:
            try:
                self.after_cancel(self._mission_timer_after)
            except tk.TclError:
                pass

            self._mission_timer_after = None

        if display is not None:
            self.overview_values["mission_timer"].configure(
                text=str(display)
            )

    def get_mission_configuration(self) -> dict:
        """Return the currently selected mission configuration."""

        return {
            "uav_count": int(self.population_var.get()),
            "condition": self.scenario_var.get(),
            "duration_seconds": int(self.duration_var.get()),
            "repetition": int(self.repetition_var.get()),
        }

    def set_controller(self, controller) -> None:
        """
        Attach an application controller.

        The controller must implement:
            start_mission(configuration)
            stop_mission()
            reset_mission()

        This method does not assume that the controller's
        simulation backend is operational.
        """

        required_methods = (
            "start_mission",
            "stop_mission",
            "reset_mission",
        )

        missing = [
            method
            for method in required_methods
            if not callable(getattr(controller, method, None))
        ]

        if missing:
            raise TypeError(
                "Controller is missing required methods: "
                + ", ".join(missing)
            )

        self.controller = controller

        self.start_button.configure(state="normal")
        self.stop_button.configure(state="normal")
        self.reset_button.configure(state="normal")

        self.engine_status.configure(
            text="ENGINE: CONTROLLER ATTACHED",
            foreground="#F59E0B",
        )

    def update_connection_status(
        self,
        engine_connected: bool = False,
        protocol_connected: bool = False,
        results_connected: bool = False,
    ) -> None:
        """Update visible backend connection indicators."""

        if engine_connected:
            self.engine_status.configure(
                text="ENGINE: CONNECTED",
                foreground="#14B8A6",
            )
            self.simulation_connection_label.configure(
                text="Simulation engine: Connected"
            )
        else:
            self.engine_status.configure(
                text="ENGINE: NOT CONNECTED",
                foreground="#F59E0B",
            )
            self.simulation_connection_label.configure(
                text="Simulation engine: Not connected"
            )

        self.protocol_connection_label.configure(
            text=(
                "Protocol runtime: Connected"
                if protocol_connected
                else "Protocol runtime: Not connected"
            )
        )

        self.results_status.configure(
            text=(
                "RESULTS: CONNECTED"
                if results_connected
                else "RESULTS: NOT CONNECTED"
            )
        )

        self.results_connection_label.configure(
            text=(
                "Results repository: Connected"
                if results_connected
                else "Results repository: Not connected"
            )
        )

    def update_overview(self, values: dict) -> None:
        """
        Update overview cards with actual backend observations.

        Expected keys:
            active_mission
            uav_count
            authenticated
            sessions
            detected_attacks
            mission_timer
        """

        for key, label in self.overview_values.items():
            value = values.get(key)

            label.configure(
                text="--" if value is None else str(value)
            )

    def _show_controller_error(
        self,
        title: str,
        error: Exception,
    ) -> None:
        """Display controller errors without hiding the failure."""

        from tkinter import messagebox

        messagebox.showerror(
            title,
            str(error),
            parent=self,
        )

    # ---------------------------------------------------------
    # APPLICATION SHUTDOWN
    # ---------------------------------------------------------

    def _on_close(self) -> None:
        """Close the desktop application."""

        self.stop_mission_timer()

        if self.controller is not None:
            shutdown = getattr(
                self.controller,
                "shutdown",
                None,
            )

            if callable(shutdown):
                try:
                    shutdown()
                except Exception:
                    pass

        self.destroy()

def main() -> None:
    """Launch the SAR-Sec desktop dashboard."""

    application = SARSecDashboard()
    application.mainloop()

if __name__ == "__main__":
    main()