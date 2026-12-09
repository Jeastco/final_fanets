
"""
SAR-Sec FANET — Application Controller

Coordinates:
    - Tkinter research dashboard
    - Offline simulation engine
    - Simulation results repository
    - Background simulation execution
    - Controlled cancellation
    - Thread-safe GUI event delivery
    - UAV monitoring
    - Protocol monitoring
    - Attack monitoring
    - Performance analysis
    - Mission history
    - JSON and CSV exports

Security boundary:
    This application is designed for offline research simulation.
    It does not interact with operational UAVs or live wireless
    networks.

    Attack execution remains disabled pending implementation audit.
"""

from __future__ import annotations

import queue
import threading
import traceback

from datetime import datetime, timezone
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, Optional

from simulation.simulation_config import SimulationConfig
from simulation.simulation_engine import SimulationEngine
from simulation.simulation_context import SimulationStatus
from simulation.simulation_results import SimulationResults


# =========================================================
# EXCEPTIONS
# =========================================================

class ApplicationControllerError(RuntimeError):
    """Raised when an application controller operation fails."""


# =========================================================
# APPLICATION CONTROLLER
# =========================================================

class ApplicationController:
    """
    Central controller for the SAR-Sec FANET research dashboard.

    Responsibilities:
        1. Validate mission configuration.
        2. Construct simulation configuration.
        3. Execute simulation in a background worker.
        4. Deliver worker messages to Tkinter safely.
        5. Manage simulation lifecycle.
        6. Persist simulation results.
        7. Update dashboard pages.
        8. Maintain mission history.

    Tkinter widgets are only updated from the GUI thread.
    """

    POLL_INTERVAL_MS = 200

    SUPPORTED_CONDITIONS = {
        "Baseline",
        "Jamming",
        "Replay",
        "Spoofing",
        "DoS",
    }

    ENABLED_CONDITIONS = {
        "Baseline",
    }

    ATTACK_SCENARIO_IDS = {
        "Jamming": "SAR-JAM-001",
        "Spoofing": "SAR-SPOOF-001",
        "Replay": "SAR-REPLAY-001",
        "DoS": "SAR-DOS-001",
    }

    SUPPORTED_UAV_COUNTS = {
        10, 20, 30, 40, 50,
    }

    SUPPORTED_REPETITIONS = {
        1, 2, 3, 4, 5,
    }

    MIN_DURATION_SECONDS = 1
    MAX_DURATION_SECONDS = 3600

    # Attack runtime is intentionally disabled until its
    # implementation has passed the offline-only audit.
    ATTACK_RUNTIME_ENABLED = False

    # Protocol execution has not yet been independently validated.
    PROTOCOL_RUNTIME_ENABLED = False

    def __init__(
        self,
        dashboard,
        output_directory: str = "results",
    ) -> None:

        self.dashboard = dashboard

        self.results_repository = SimulationResults(
            output_directory=output_directory
        )

        self.engine: Optional[SimulationEngine] = None
        self.worker: Optional[threading.Thread] = None

        self._queue: queue.Queue = queue.Queue()
        self._lock = threading.RLock()

        self._running = False
        self._closing = False
        self._completion_pending = False
        self._stop_requested = False

        self._mission_configuration: Optional[
            Dict[str, Any]
        ] = None

        self._mission_started_at: Optional[str] = None

        self._mission_records = []

        self._last_result_paths: Dict[str, str] = {}
        self._last_error: Optional[str] = None
        self._last_result: Optional[Dict[str, Any]] = None

        self.protocol_connected = False
        self.attack_execution_enabled = (
            self.ATTACK_RUNTIME_ENABLED
        )

        self._connect_dashboard()

    # =====================================================
    # DASHBOARD CONNECTION
    # =====================================================

    def _connect_dashboard(self) -> None:
        """Connect the controller to the Tkinter dashboard."""

        if not hasattr(self.dashboard, "set_controller"):
            raise ApplicationControllerError(
                "Dashboard does not implement set_controller()."
            )

        self.dashboard.set_controller(self)

        self.dashboard.update_connection_status(
            engine_connected=False,
            protocol_connected=False,
            results_connected=True,
        )

        self.dashboard.after(
            self.POLL_INTERVAL_MS,
            self._process_queue,
        )

    def _get_page(self, page_name: str):
        """Return a dashboard page safely."""

        pages = getattr(self.dashboard, "pages", {})

        if not isinstance(pages, dict):
            return None

        return pages.get(page_name)

    # =====================================================
    # CONFIGURATION VALIDATION
    # =====================================================

    def _validate_configuration(
        self,
        configuration: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Validate and normalize a mission request."""

        if not isinstance(configuration, dict):
            raise ApplicationControllerError(
                "Mission configuration must be a dictionary."
            )

        try:
            raw_uav_count = configuration["uav_count"]
            raw_duration = configuration["duration_seconds"]
            raw_repetition = configuration["repetition"]

            numeric_values = (
                raw_uav_count,
                raw_duration,
                raw_repetition,
            )

            if any(
                isinstance(value, bool)
                for value in numeric_values
            ):
                raise ValueError(
                    "Boolean values are not valid numeric parameters."
                )

            uav_count = int(raw_uav_count)
            duration = int(raw_duration)
            repetition = int(raw_repetition)

            raw_condition = str(
                configuration["condition"]
            ).strip().upper()

            condition_map = {
                "BASELINE": "Baseline",
                "JAMMING": "Jamming",
                "REPLAY": "Replay",
                "SPOOFING": "Spoofing",
                "DOS": "DoS",
            }

            condition = condition_map.get(
                raw_condition,
                raw_condition,
            )

        except (KeyError, TypeError, ValueError) as exc:
            raise ApplicationControllerError(
                f"Invalid mission configuration: {exc}"
            ) from exc

        if condition not in self.SUPPORTED_CONDITIONS:
            raise ApplicationControllerError(
                f"Unsupported simulation condition: {condition}."
            )

        if condition not in self.ENABLED_CONDITIONS:
            raise ApplicationControllerError(
                f"{condition} is recognised but its attack runtime "
                "is not enabled. Complete the offline attack "
                "implementation audit before executing it."
            )

        if uav_count not in self.SUPPORTED_UAV_COUNTS:
            raise ApplicationControllerError(
                "UAV population must be 10, 20, 30, 40, or 50."
            )

        if not (
            self.MIN_DURATION_SECONDS
            <= duration
            <= self.MAX_DURATION_SECONDS
        ):
            raise ApplicationControllerError(
                "Simulation duration must be between "
                "1 and 3600 seconds."
            )

        if repetition not in self.SUPPORTED_REPETITIONS:
            raise ApplicationControllerError(
                "Repetition must be between 1 and 5."
            )

        return {
            "uav_count": uav_count,
            "duration_seconds": duration,
            "repetition": repetition,
            "condition": condition,
        }

    # =====================================================
    # MISSION IDENTIFICATION
    # =====================================================

    @classmethod
    def _get_scenario_id(
        cls,
        mission: Dict[str, Any],
    ) -> str:
        """Return the correct scenario identifier."""

        condition = mission.get("condition", "Baseline")

        if condition == "Baseline":
            return "BASELINE"

        return cls.ATTACK_SCENARIO_IDS.get(
            condition,
            "UNKNOWN",
        )

    # =====================================================
    # START MISSION
    # =====================================================

    def start_mission(
        self,
        configuration: Dict[str, Any],
    ) -> None:
        """Validate and launch a simulation worker."""

        with self._lock:

            if self._closing:
                raise ApplicationControllerError(
                    "The application is shutting down."
                )

            if self._running:
                raise ApplicationControllerError(
                    "A simulation is already running."
                )

            if self._completion_pending:
                raise ApplicationControllerError(
                    "The previous simulation result is still "
                    "being processed."
                )

            if (
                self.worker is not None
                and self.worker.is_alive()
            ):
                raise ApplicationControllerError(
                    "The previous simulation worker has not finished."
                )

            mission = self._validate_configuration(
                configuration
            )

            self._mission_configuration = mission

            self._mission_started_at = datetime.now(
                timezone.utc
            ).isoformat()

            self.engine = None
            self._stop_requested = False
            self._last_result = None
            self._last_error = None
            self._last_result_paths = {}

            self._running = True

            self.worker = threading.Thread(
                target=self._run_simulation,
                args=(mission,),
                name="SAR-Sec-SimulationWorker",
                daemon=True,
            )

            try:
                self.worker.start()

            except Exception as exc:
                self._running = False

                raise ApplicationControllerError(
                    f"Could not start simulation worker: {exc}"
                ) from exc

    # =====================================================
    # SIMULATION CONFIGURATION
    # =====================================================

    def _build_simulation_config(
        self,
        mission: Dict[str, Any],
    ) -> SimulationConfig:
        """Build a validated offline simulation configuration."""

        base_config = SimulationConfig()

        simulation_config = replace(
            base_config,

            simulation_duration_seconds=(
                mission["duration_seconds"]
            ),

            warmup_period_seconds=min(
                base_config.warmup_period_seconds,
                mission["duration_seconds"] - 1,
            ),

            repetitions=1,

            uav_node_counts=(
                mission["uav_count"],
            ),

            security_enabled=False,

            collect_events=True,
            collect_metrics=True,
        )

        simulation_config.validate()

        return simulation_config

    # =====================================================
    # SIMULATION WORKER
    # =====================================================

    def _run_simulation(
        self,
        mission: Dict[str, Any],
    ) -> None:
        """
        Execute the offline simulation in a background thread.

        No Tkinter widgets are accessed from this method.
        """

        engine = None
        message = None

        try:
            simulation_config = (
                self._build_simulation_config(mission)
            )

            repetition_index = mission["repetition"] - 1

            scenario_id = self._get_scenario_id(mission)

            engine = SimulationEngine(
                config=simulation_config,
                scenario_id=scenario_id,
                uav_count=mission["uav_count"],
                repetition=repetition_index,
                security_enabled=False,
                realtime=True,
            )

            with self._lock:
                self.engine = engine

            engine.initialize()

            with self._lock:
                stop_pending = self._stop_requested

            if stop_pending:
                engine.stop()

            self._queue.put({
                "type": "ENGINE_INITIALIZED",
                "engine": engine,
                "mission": mission,
            })

            result = engine.run(
                continue_on_error=False
            )

            if not isinstance(result, dict):
                raise ApplicationControllerError(
                    "Simulation engine returned an invalid result."
                )

            message = {
                "type": "SIMULATION_COMPLETED",
                "result": result,
                "engine": engine,
                "mission": mission,
            }

        except Exception as exc:
            message = {
                "type": "SIMULATION_FAILED",
                "error": str(exc),
                "traceback": traceback.format_exc(),
                "engine": engine,
                "mission": mission,
            }

        finally:
            with self._lock:
                self._running = False

                if not self._closing:
                    self._completion_pending = True
                else:
                    self._completion_pending = False

            if not self._closing and message is not None:
                self._queue.put(message)

    # =====================================================
    # STOP MISSION
    # =====================================================

    def stop_mission(self) -> None:
        """Request controlled cancellation, including during initialization."""

        with self._lock:
            if not self._running:
                raise ApplicationControllerError(
                    "There is no active simulation to stop."
                )

            self._stop_requested = True

            if self.engine is None:
                return

            if self.engine.context.status in (
                SimulationStatus.INITIALIZED,
                SimulationStatus.RUNNING,
            ):
                try:
                    self.engine.stop()
                except Exception as exc:
                    raise ApplicationControllerError(
                        f"Could not stop simulation: {exc}"
                    ) from exc

    # =====================================================
    # RESET MISSION
    # =====================================================

    def reset_mission(self) -> None:
        """Reset dashboard state when no worker is active."""

        with self._lock:

            if self._running:
                raise ApplicationControllerError(
                    "Stop the active simulation before resetting."
                )

            if self._completion_pending:
                raise ApplicationControllerError(
                    "Wait for result processing to finish."
                )

            if (
                self.worker is not None
                and self.worker.is_alive()
            ):
                raise ApplicationControllerError(
                    "The simulation worker is still active."
                )

            self.engine = None
            self._stop_requested = False
            self._mission_configuration = None
            self._mission_started_at = None

            self._last_result = None
            self._last_error = None
            self._last_result_paths = {}

        for page_name in (
            "uav",
            "protocol",
            "attacks",
            "performance",
            "history",
        ):
            page = self._get_page(page_name)

            if page is not None and hasattr(page, "clear"):
                page.clear()

        self._mission_records.clear()

        self.dashboard.update_overview({
            "active_mission": None,
            "uav_count": None,
            "authenticated": None,
            "sessions": None,
            "detected_attacks": None,
            "mission_timer": None,
        })

        self.dashboard.update_connection_status(
            engine_connected=False,
            protocol_connected=False,
            results_connected=True,
        )

    # =====================================================
    # GUI QUEUE PROCESSING
    # =====================================================

    def _process_queue(self) -> None:
        """Process worker messages on the Tkinter main thread."""

        if self._closing:
            return

        try:
            while True:

                try:
                    message = self._queue.get_nowait()

                except queue.Empty:
                    break

                message_type = message.get("type")

                try:
                    if message_type == "ENGINE_INITIALIZED":
                        self._handle_engine_initialized(
                            message["engine"],
                            message["mission"],
                        )

                    elif message_type == "SIMULATION_COMPLETED":
                        self._handle_simulation_completed(
                            message
                        )

                        with self._lock:
                            self._completion_pending = False

                    elif message_type == "SIMULATION_FAILED":
                        self._handle_simulation_failed(
                            message
                        )

                        with self._lock:
                            self._completion_pending = False

                except Exception as exc:
                    self._last_error = str(exc)

                    print(
                        "[CONTROLLER MESSAGE ERROR]",
                        message_type,
                        str(exc),
                    )

                    with self._lock:
                        self._completion_pending = False

        except Exception as exc:
            print(
                "[APPLICATION CONTROLLER ERROR]",
                str(exc),
            )

        finally:
            if not self._closing:
                try:
                    self.dashboard.after(
                        self.POLL_INTERVAL_MS,
                        self._process_queue,
                    )

                except Exception as exc:
                    print(
                        "[QUEUE SCHEDULING ERROR]",
                        str(exc),
                    )

    # =====================================================
    # ENGINE INITIALIZATION HANDLER
    # =====================================================

    def _handle_engine_initialized(
        self,
        engine: SimulationEngine,
        mission: Dict[str, Any],
    ) -> None:
        """Update the dashboard after engine initialization."""

        self.dashboard.update_connection_status(
            engine_connected=True,
            protocol_connected=False,
            results_connected=True,
        )

        self.dashboard.update_overview({
            "active_mission": self._get_scenario_id(mission),
            "uav_count": engine.uav_count,
            "authenticated": None,
            "sessions": None,
            "detected_attacks": None,
            "mission_timer": "Running",
        })

        self._update_uav_page(
            engine.context.get_snapshot()
        )

        print(
            "[ENGINE INITIALIZED]",
            engine.scenario_id,
            engine.uav_count,
        )

    # =====================================================
    # RESULT PERSISTENCE
    # =====================================================

    def _persist_result(
        self,
        result: Dict[str, Any],
    ) -> Dict[str, str]:
        """
        Register and export a simulation result.

        Export formats are attempted independently.
        """

        paths: Dict[str, str] = {}

        stored_result = (
            self.results_repository.add_engine_result(
                result
            )
        )

        print(
            "[RESULT REGISTERED]",
            stored_result.simulation_id,
        )

        exporters = {
            "json": self.results_repository.export_json,
            "csv": self.results_repository.export_csv,
            "aggregated_csv": (
                self.results_repository.export_aggregated_csv
            ),
        }

        for export_type, exporter in exporters.items():

            try:
                path: Path = exporter()

                if not path.exists() or not path.is_file():
                    raise ApplicationControllerError(
                        f"{export_type} export did not create a file."
                    )

                paths[export_type] = str(path.resolve())

                print(
                    f"[RESULT EXPORTED: {export_type.upper()}]",
                    paths[export_type],
                )

            except Exception as exc:
                print(
                    f"[EXPORT ERROR: {export_type.upper()}]",
                    str(exc),
                )

        self._last_result_paths = paths

        return paths

    # =====================================================
    # COMPLETED SIMULATION HANDLER
    # =====================================================

    def _handle_simulation_completed(
        self,
        message: Dict[str, Any],
    ) -> None:
        """Process and display a completed or cancelled simulation."""

        engine = message["engine"]
        result = message["result"]
        mission = message["mission"]

        self._last_result = result

        if hasattr(self.dashboard, "stop_mission_timer"):
            self.dashboard.stop_mission_timer()

        snapshot = engine.context.get_snapshot()

        export_paths = {}

        try:
            export_paths = self._persist_result(result)

        except Exception as exc:
            self._last_error = str(exc)

            print(
                "[RESULT REGISTRATION ERROR]",
                str(exc),
            )

        self._update_uav_page(snapshot)
        self._update_protocol_page(snapshot)
        self._update_attack_page(snapshot, result)

        self._update_performance_page(
            result,
            mission,
        )

        self._update_history_page(
            result,
            mission,
            export_paths,
        )

        self.dashboard.update_connection_status(
            engine_connected=True,
            protocol_connected=self.PROTOCOL_RUNTIME_ENABLED,
            results_connected=True,
        )

        status = snapshot.get(
            "status",
            result.get("simulation_status", "UNKNOWN"),
        )

        self.dashboard.update_overview({
            "active_mission": str(status),
            "uav_count": mission["uav_count"],
            "authenticated": None,
            "sessions": None,
            "detected_attacks": (
                len(snapshot.get("detected_nodes", []))
            ),
            "mission_timer": (
                f'{snapshot.get("current_time_seconds", 0):.1f}s'
            ),
        })

        print(
            "[SIMULATION FINISHED]",
            status,
        )

    # =====================================================
    # FAILED SIMULATION HANDLER
    # =====================================================

    def _handle_simulation_failed(
        self,
        message: Dict[str, Any],
    ) -> None:
        """Record a failed simulation without fabricating metrics."""

        error = message.get(
            "error",
            "Unknown simulation error.",
        )

        print("[SIMULATION FAILED]", error)
        print(message.get("traceback", ""))

        self._last_error = error

        if hasattr(self.dashboard, "stop_mission_timer"):
            self.dashboard.stop_mission_timer()

        mission = message.get("mission") or {}

        history_record = {
            "run_id": (
                "FAILED-"
                + datetime.now().strftime("%Y%m%d%H%M%S")
            ),

            "mission_id": self._get_scenario_id(mission),

            "uav_count": mission.get("uav_count"),

            "condition": mission.get(
                "condition",
                "Baseline",
            ),

            "repetition": mission.get("repetition"),

            "status": "FAILED",

            "start_time": self._mission_started_at,

            "duration": None,

            "result_location": None,
        }

        self._mission_records.append(history_record)

        page = self._get_page("history")

        if page is not None:
            page.update_records(self._mission_records)

        self.dashboard.update_overview({
            "active_mission": "FAILED",
            "uav_count": mission.get("uav_count"),
            "authenticated": None,
            "sessions": None,
            "detected_attacks": None,
            "mission_timer": None,
        })

    # =====================================================
    # UAV MONITORING PAGE
    # =====================================================

    def _update_uav_page(
        self,
        snapshot: Dict[str, Any],
    ) -> None:
        """Display simulated UAV node states."""

        page = self._get_page("uav")

        if page is None:
            return

        node_states = snapshot.get(
            "node_states",
            {},
        )

        if not isinstance(node_states, dict):
            node_states = {}

        records = []

        for node_id in snapshot.get("nodes", []):

            state = node_states.get(node_id, {})

            if not isinstance(state, dict):
                state = {}

            records.append({
                "uav_id": node_id,
                "registration_status": "Not connected",
                "ticket_status": "Not connected",
                "session_status": "Not connected",

                "operational_status": state.get(
                    "operational_status",
                    "Simulated",
                ),

                "last_activity": state.get(
                    "last_activity",
                    "N/A",
                ),
            })

        page.update_uavs(records)

    # =====================================================
    # PROTOCOL MONITOR PAGE
    # =====================================================

    def _update_protocol_page(
        self,
        snapshot: Dict[str, Any],
    ) -> None:
        """
        Keep protocol outcomes separate from lifecycle events.

        No authentication or session success is fabricated.
        """

        page = self._get_page("protocol")

        if page is None:
            return

        page.clear()

    # =====================================================
    # ATTACK MONITOR PAGE
    # =====================================================

    def _update_attack_page(
        self,
        snapshot: Dict[str, Any],
        result: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Display recorded attack execution events when available.

        Baseline runs do not contain attack execution records.
        """

        page = self._get_page("attacks")

        if page is None:
            return

        result = result or {}

        execution_results = result.get(
            "execution_results",
            [],
        )

        if not isinstance(execution_results, list):
            execution_results = []

        if execution_results:
            page.update_events(execution_results)
        else:
            page.clear()

    # =====================================================
    # METRIC EXTRACTION
    # =====================================================

    @staticmethod
    def _extract_measurement(
        metrics: Dict[str, Any],
        network: Dict[str, Any],
        metric_name: str,
    ) -> Optional[float]:
        """
        Extract a measured numeric value.

        Missing measurements remain None.
        Boolean values are not accepted as measurements.
        """

        value = metrics.get(metric_name)

        if value is None:
            value = network.get(metric_name)

        if (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
        ):
            return float(value)

        if isinstance(value, (list, tuple)):
            valid = [
                item
                for item in value
                if isinstance(item, (int, float))
                and not isinstance(item, bool)
            ]

            if valid:
                return sum(valid) / len(valid)

        return None

    # =====================================================
    # PERFORMANCE MONITOR PAGE
    # =====================================================

    def _update_performance_page(
        self,
        result: Dict[str, Any],
        mission: Dict[str, Any],
    ) -> None:
        """Update the dashboard with available performance metrics."""

        page = self._get_page("performance")

        if page is None:
            return

        context = result.get("context", {})

        if not isinstance(context, dict):
            context = {}

        metrics = context.get("metrics", {})
        network = result.get("network", {})

        if not isinstance(metrics, dict):
            metrics = {}

        if not isinstance(network, dict):
            network = {}

        record = {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),

            "uav_count": mission["uav_count"],

            "condition": mission["condition"],

            "repetition": mission["repetition"],

            "computational_overhead_ms": (
                self._extract_measurement(
                    metrics,
                    network,
                    "computational_overhead_ms",
                )
            ),

            "storage_overhead_bytes": (
                self._extract_measurement(
                    metrics,
                    network,
                    "storage_overhead_bytes",
                )
            ),

            "communication_overhead_bytes": (
                self._extract_measurement(
                    metrics,
                    network,
                    "communication_overhead_bytes",
                )
            ),

            "energy_consumption_joules": (
                self._extract_measurement(
                    metrics,
                    network,
                    "energy_consumption_joules",
                )
            ),

            "energy_method": (
                "Not available unless measured"
            ),
        }

        page.update_records([record])

    # =====================================================
    # MISSION HISTORY PAGE
    # =====================================================

    def _update_history_page(
        self,
        result: Dict[str, Any],
        mission: Dict[str, Any],
        export_paths: Optional[Dict[str, str]] = None,
    ) -> None:
        """Add a completed simulation to mission history."""

        export_paths = export_paths or {}

        result_location = (
            export_paths.get("json")
            or export_paths.get("csv")
            or export_paths.get("aggregated_csv")
        )

        record = {
            "run_id": result.get("simulation_id"),

            "mission_id": self._get_scenario_id(mission),

            "uav_count": mission["uav_count"],

            "condition": mission["condition"],

            "repetition": mission["repetition"],

            "status": result.get(
                "simulation_status",
                "UNKNOWN",
            ),

            "start_time": self._mission_started_at,

            "duration": result.get(
                "simulation_duration_seconds"
            ),

            "result_location": result_location,
        }

        self._mission_records.append(record)

        page = self._get_page("history")

        if page is not None:
            page.update_records(self._mission_records)

        if result_location:
            print(
                "[MISSION HISTORY UPDATED]",
                result_location,
            )
        else:
            print(
                "[MISSION HISTORY WARNING] "
                "No result export was successfully created."
            )

    # =====================================================
    # RESULT ACCESS
    # =====================================================

    def get_last_result(self) -> Optional[Dict[str, Any]]:
        """Return the most recently completed engine result."""

        with self._lock:
            return self._last_result

    def get_mission_history(self) -> list:
        """Return a copy of the in-memory mission history."""

        with self._lock:
            return list(self._mission_records)

    # =====================================================
    # SHUTDOWN
    # =====================================================

    def shutdown(self) -> None:
        """
        Stop queue polling and request simulation cancellation.

        The worker is a daemon thread. Shutdown does not wait
        indefinitely for a simulation callback.
        """

        with self._lock:

            if self._closing:
                return

            self._closing = True

            if (
                self._running
                and self.engine is not None
                and self.engine.context.status
                == SimulationStatus.RUNNING
            ):
                try:
                    self.engine.stop()

                except Exception as exc:
                    print(
                        "[SHUTDOWN WARNING]",
                        str(exc),
                    )

    # =====================================================
    # CONTROLLER STATUS
    # =====================================================

    def get_status(self) -> Dict[str, Any]:
        """Return a snapshot of controller state."""

        with self._lock:
            return {
                "running": self._running,

                "completion_pending": (
                    self._completion_pending
                ),

                "engine_connected": (
                    self.engine is not None
                ),

                "protocol_connected": (
                    self.protocol_connected
                ),

                "attack_execution_enabled": (
                    self.attack_execution_enabled
                ),

                "supported_conditions": sorted(
                    self.SUPPORTED_CONDITIONS
                ),

                "enabled_conditions": sorted(
                    self.ENABLED_CONDITIONS
                ),

                "result_count": len(
                    self.results_repository.records
                ),

                "last_result_paths": dict(
                    self._last_result_paths
                ),

                "last_error": self._last_error,

                "closing": self._closing,
            }

