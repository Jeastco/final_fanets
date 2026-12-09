
"""
====================================================================
SAR-Sec FANET — GUI Application Launcher
====================================================================

Responsibilities:
    - Initialize the SAR-Sec FANET dashboard
    - Attach the ApplicationController
    - Configure GUI logging
    - Handle application startup and shutdown
    - Provide a single GUI entry point

Research Project:
    An Efficient Security Protocol for Search and Rescue
    Flying Ad Hoc Networks Applications.

Execution:
    python -m gui.app
    python gui/app.py
====================================================================
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional


# ------------------------------------------------------------------
# PROJECT PATH
# ------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ------------------------------------------------------------------
# APPLICATION METADATA
# ------------------------------------------------------------------

APP_NAME = "SAR-Sec FANET"
APP_VERSION = "1.0.0"

logger = logging.getLogger(APP_NAME)


# ------------------------------------------------------------------
# LOGGING
# ------------------------------------------------------------------

def configure_logging(
    log_directory: Optional[Path] = None,
    level: int = logging.INFO,
) -> None:
    """Configure console and file logging."""

    if log_directory is None:
        log_directory = PROJECT_ROOT / "results" / "runs"

    log_directory.mkdir(parents=True, exist_ok=True)

    log_file = log_directory / "sar_sec_fanet_gui.log"

    logging.basicConfig(
        level=level,
        format=(
            "%(asctime)s | "
            "%(levelname)s | "
            "%(name)s | "
            "%(message)s"
        ),
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(
                log_file,
                encoding="utf-8",
            ),
        ],
        force=True,
    )


# ------------------------------------------------------------------
# GUI APPLICATION
# ------------------------------------------------------------------

class SARSecGUIApplication:
    """
    Coordinates the SAR-Sec FANET graphical application.

    The dashboard owns the Tkinter main loop.
    ApplicationController coordinates simulation operations.
    """

    def __init__(self) -> None:
        self.dashboard = None
        self.controller = None
        self.initialized = False
        self._shutdown_started = False

    def initialize(self) -> bool:
        """Create and connect the dashboard and controller."""

        if self.initialized:
            logger.warning("Application is already initialized.")
            return True

        try:
            logger.info("=" * 65)
            logger.info("%s GUI", APP_NAME)
            logger.info("Version: %s", APP_VERSION)
            logger.info("Project root: %s", PROJECT_ROOT)
            logger.info("=" * 65)

            from gui.main_window import SARSecDashboard
            from gui.application_controller import ApplicationController

            # Create the Tkinter dashboard.
            self.dashboard = SARSecDashboard()

            # Attach the application controller.
            self.controller = ApplicationController(
                dashboard=self.dashboard,
                output_directory=PROJECT_ROOT / "results" / "runs",
            )

            # Register a single, coordinated shutdown handler.
            self.dashboard.protocol(
                "WM_DELETE_WINDOW",
                self.shutdown,
            )

            self.initialized = True

            logger.info("Dashboard initialized successfully.")
            logger.info("ApplicationController attached successfully.")

            return True

        except Exception:
            logger.exception("GUI initialization failed.")

            if self.dashboard is not None:
                try:
                    self.dashboard.destroy()
                except Exception:
                    logger.exception(
                        "Failed to destroy partially initialized dashboard."
                    )

            self.dashboard = None
            self.controller = None

            return False

    def run(self) -> int:
        """Initialize and launch the Tkinter event loop."""

        if not self.initialize():
            return 1

        try:
            logger.info("Starting SAR-Sec FANET dashboard.")

            self.dashboard.mainloop()

            logger.info("Dashboard main loop exited.")

            return 0

        except KeyboardInterrupt:
            logger.warning("GUI interrupted by user.")
            self.shutdown()
            return 130

        except Exception:
            logger.exception("GUI execution failed.")
            self.shutdown()
            return 1

    def shutdown(self) -> None:
        """Stop controller activity and close the dashboard safely."""

        if self._shutdown_started:
            return

        self._shutdown_started = True

        logger.info("Initiating application shutdown.")

        if self.controller is not None:
            try:
                self.controller.shutdown()
                logger.info("Controller shutdown requested.")
            except Exception:
                logger.exception("Controller shutdown failed.")

        if self.dashboard is not None:
            try:
                self.dashboard.destroy()
                logger.info("Dashboard closed.")
            except Exception:
                logger.exception("Dashboard closure failed.")

        self.initialized = False


# ------------------------------------------------------------------
# ENTRY POINT
# ------------------------------------------------------------------

def main() -> int:
    """Application entry point."""

    configure_logging()

    application = SARSecGUIApplication()

    return application.run()


if __name__ == "__main__":
    raise SystemExit(main())
