"""
SAR-Sec FANET — Experiment Logger

Provides structured logging for experiment campaigns and
individual simulation runs.

Features:
    - Campaign-level logging
    - Run lifecycle logging
    - Error and exception logging
    - File and console output
    - JSON-formatted structured records
    - Configurable logging levels

This module does not execute simulations.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Dict, Optional


class ExperimentLoggerError(RuntimeError):
    """Base exception for experiment logging failures."""


class ExperimentLoggerConfigurationError(ExperimentLoggerError):
    """Raised when logger configuration is invalid."""


class StructuredFormatter(logging.Formatter):
    """Formats log records as JSON objects."""

    def format(self, record: logging.LogRecord) -> str:

        payload = {
            "timestamp": datetime.fromtimestamp(
                record.created,
                timezone.utc,
            ).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        reserved = {
            "name", "msg", "args", "levelname", "levelno",
            "pathname", "filename", "module", "exc_info",
            "exc_text", "stack_info", "lineno", "funcName",
            "created", "msecs", "relativeCreated", "thread",
            "threadName", "processName", "process", "message",
        }

        for key, value in record.__dict__.items():

            if key in reserved or key.startswith("_"):
                continue

            try:
                json.dumps(value)
                payload[key] = value
            except (TypeError, ValueError):
                payload[key] = str(value)

        if record.exc_info:
            payload["exception"] = self.formatException(
                record.exc_info
            )

        return json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
        )


class ExperimentLogger:
    """
    Structured logger for SAR-Sec experimental execution.

    A logger instance can be associated with a single experiment
    campaign and reused across its individual simulation runs.
    """

    LEVELS = {
        "DEBUG": logging.DEBUG,
        "INFO": logging.INFO,
        "WARNING": logging.WARNING,
        "ERROR": logging.ERROR,
        "CRITICAL": logging.CRITICAL,
    }

    def __init__(
        self,
        experiment_id: str,
        log_directory: str = "results/experiments/logs",
        level: str = "INFO",
        console_output: bool = True,
        file_output: bool = True,
        structured: bool = True,
    ) -> None:

        if not isinstance(experiment_id, str) or not experiment_id.strip():
            raise ExperimentLoggerConfigurationError(
                "experiment_id must be a non-empty string."
            )

        normalized_level = level.upper()

        if normalized_level not in self.LEVELS:
            raise ExperimentLoggerConfigurationError(
                f"Unsupported logging level: {level}"
            )

        if not isinstance(console_output, bool):
            raise ExperimentLoggerConfigurationError(
                "console_output must be a boolean."
            )

        if not isinstance(file_output, bool):
            raise ExperimentLoggerConfigurationError(
                "file_output must be a boolean."
            )

        if not isinstance(structured, bool):
            raise ExperimentLoggerConfigurationError(
                "structured must be a boolean."
            )

        if not console_output and not file_output:
            raise ExperimentLoggerConfigurationError(
                "At least one logging output must be enabled."
            )

        self.experiment_id = experiment_id
        self.log_directory = Path(log_directory)
        self.level = self.LEVELS[normalized_level]
        self.console_output = console_output
        self.file_output = file_output
        self.structured = structured

        self._lock = RLock()
        self._closed = False

        self._logger = logging.getLogger(
            f"sar_sec.experiment.{experiment_id}.{id(self)}"
        )

        self._logger.setLevel(self.level)
        self._logger.propagate = False

        self._handlers = []

        self.log_file: Optional[Path] = None

        self._configure_handlers()

    def _safe_filename(self) -> str:
        """Generate a filesystem-safe experiment identifier."""

        return re.sub(
            r"[^A-Za-z0-9_.-]+",
            "_",
            self.experiment_id,
        )

    def _configure_handlers(self) -> None:
        """Configure console and file logging handlers."""

        try:

            if self.file_output:

                self.log_directory.mkdir(
                    parents=True,
                    exist_ok=True,
                )

                self.log_file = (
                    self.log_directory
                    / f"{self._safe_filename()}.log"
                )

                file_handler = logging.FileHandler(
                    self.log_file,
                    mode="a",
                    encoding="utf-8",
                )

                self._configure_formatter(file_handler)
                self._logger.addHandler(file_handler)
                self._handlers.append(file_handler)

            if self.console_output:

                console_handler = logging.StreamHandler()

                self._configure_formatter(console_handler)
                self._logger.addHandler(console_handler)
                self._handlers.append(console_handler)

        except OSError as exc:

            for handler in self._handlers:
                handler.close()
                self._logger.removeHandler(handler)

            self._handlers.clear()

            raise ExperimentLoggerError(
                f"Unable to configure experiment logging: {exc}"
            ) from exc

    def _configure_formatter(
        self,
        handler: logging.Handler,
    ) -> None:

        if self.structured:
            formatter = StructuredFormatter()
        else:
            formatter = logging.Formatter(
                "%(asctime)s | %(levelname)s | %(message)s"
            )

        handler.setFormatter(formatter)

    def _log(
        self,
        level: int,
        message: str,
        event_type: str,
        run_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        exc_info: Any = None,
    ) -> None:

        with self._lock:

            if self._closed:
                raise ExperimentLoggerError(
                    "Cannot write to a closed experiment logger."
                )

            if not isinstance(message, str) or not message.strip():
                raise ExperimentLoggerConfigurationError(
                    "Log message must be a non-empty string."
                )

            if not isinstance(event_type, str) or not event_type.strip():
                raise ExperimentLoggerConfigurationError(
                    "event_type must be a non-empty string."
                )

            if metadata is not None and not isinstance(metadata, dict):
                raise ExperimentLoggerConfigurationError(
                    "metadata must be a dictionary."
                )

            extra = {
                "experiment_id": self.experiment_id,
                "event_type": event_type,
                "run_id": run_id,
                "metadata": metadata or {},
            }

            self._logger.log(
                level,
                message,
                extra=extra,
                exc_info=exc_info,
            )

    def debug(
        self,
        message: str,
        event_type: str = "DEBUG",
        run_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self._log(
            logging.DEBUG,
            message,
            event_type,
            run_id,
            metadata,
        )

    def info(
        self,
        message: str,
        event_type: str = "INFO",
        run_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self._log(
            logging.INFO,
            message,
            event_type,
            run_id,
            metadata,
        )

    def warning(
        self,
        message: str,
        event_type: str = "WARNING",
        run_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self._log(
            logging.WARNING,
            message,
            event_type,
            run_id,
            metadata,
        )

    def error(
        self,
        message: str,
        event_type: str = "ERROR",
        run_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self._log(
            logging.ERROR,
            message,
            event_type,
            run_id,
            metadata,
        )

    def exception(
        self,
        message: str,
        event_type: str = "EXCEPTION",
        run_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self._log(
            logging.ERROR,
            message,
            event_type,
            run_id,
            metadata,
            exc_info=True,
        )

    # ---------------------------------------------------------
    # Campaign lifecycle
    # ---------------------------------------------------------

    def campaign_started(
        self,
        planned_runs: int,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self.info(
            "Experimental campaign started.",
            event_type="CAMPAIGN_STARTED",
            metadata={
                "planned_runs": planned_runs,
                **(metadata or {}),
            },
        )

    def campaign_completed(
        self,
        completed_runs: int,
        failed_runs: int,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self.info(
            "Experimental campaign completed.",
            event_type="CAMPAIGN_COMPLETED",
            metadata={
                "completed_runs": completed_runs,
                "failed_runs": failed_runs,
                **(metadata or {}),
            },
        )

    def campaign_failed(
        self,
        reason: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self.error(
            f"Experimental campaign failed: {reason}",
            event_type="CAMPAIGN_FAILED",
            metadata=metadata,
        )

    # ---------------------------------------------------------
    # Individual run lifecycle
    # ---------------------------------------------------------

    def run_started(
        self,
        run_id: str,
        population: int,
        condition_id: str,
        repetition: int,
        random_seed: int,
    ) -> None:

        self.info(
            f"Experimental run started: {run_id}",
            event_type="RUN_STARTED",
            run_id=run_id,
            metadata={
                "population": population,
                "condition_id": condition_id,
                "repetition": repetition,
                "random_seed": random_seed,
            },
        )

    def run_completed(
        self,
        run_id: str,
        simulation_id: Optional[str] = None,
        execution_time_seconds: Optional[float] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self.info(
            f"Experimental run completed: {run_id}",
            event_type="RUN_COMPLETED",
            run_id=run_id,
            metadata={
                "simulation_id": simulation_id,
                "execution_time_seconds": execution_time_seconds,
                **(metadata or {}),
            },
        )

    def run_failed(
        self,
        run_id: str,
        reason: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self.error(
            f"Experimental run failed: {reason}",
            event_type="RUN_FAILED",
            run_id=run_id,
            metadata=metadata,
        )

    def run_cancelled(
        self,
        run_id: str,
        reason: Optional[str] = None,
    ) -> None:

        self.warning(
            f"Experimental run cancelled: {run_id}",
            event_type="RUN_CANCELLED",
            run_id=run_id,
            metadata={"reason": reason},
        )

    # ---------------------------------------------------------
    # Simulation and result events
    # ---------------------------------------------------------

    def simulation_event(
        self,
        event_type: str,
        description: str,
        run_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:

        self.info(
            description,
            event_type=f"SIMULATION_{event_type.upper()}",
            run_id=run_id,
            metadata=metadata,
        )

    def result_recorded(
        self,
        run_id: str,
        metrics: Dict[str, Any],
    ) -> None:

        self.info(
            f"Simulation result recorded: {run_id}",
            event_type="RESULT_RECORDED",
            run_id=run_id,
            metadata={"metrics": metrics},
        )

    # ---------------------------------------------------------
    # Management
    # ---------------------------------------------------------

    def get_log_file(self) -> Optional[str]:

        return str(self.log_file) if self.log_file else None

    def flush(self) -> None:

        with self._lock:

            if self._closed:
                return

            for handler in self._handlers:
                handler.flush()

    def close(self) -> None:
        """Flush and release all logging handlers."""

        with self._lock:

            if self._closed:
                return

            for handler in self._handlers:

                handler.flush()
                handler.close()

                self._logger.removeHandler(handler)

            self._handlers.clear()
            self._closed = True

    def __enter__(self) -> "ExperimentLogger":
        return self

    def __exit__(
        self,
        exc_type: Any,
        exc_value: Any,
        traceback: Any,
    ) -> None:

        if exc_type is not None:
            self.exception(
                "Experiment logging context exited with an exception.",
                metadata={"exception_type": str(exc_type)},
            )

        self.close()


def create_experiment_logger(
    experiment_id: str,
    log_directory: str = "results/experiments/logs",
    level: str = "INFO",
    console_output: bool = True,
    file_output: bool = True,
    structured: bool = True,
) -> ExperimentLogger:
    """Create a configured experiment logger."""

    return ExperimentLogger(
        experiment_id=experiment_id,
        log_directory=log_directory,
        level=level,
        console_output=console_output,
        file_output=file_output,
        structured=structured,
    )