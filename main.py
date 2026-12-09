
"""
====================================================================
SAR-Sec FANET
Main Application Entry Point
====================================================================

Research Project:
An Efficient Security Protocol for Search and Rescue
Flying Ad Hoc Networks Applications.

Responsibilities:
    - Initialize application configuration
    - Configure application logging
    - Validate runtime environment
    - Initialize application components
    - Provide command-line execution modes
    - Handle application shutdown

Author: SAR-Sec FANET Research Project
====================================================================
"""

import argparse
import logging
import sys
from pathlib import Path
from typing import Optional


# ------------------------------------------------------------------
# PROJECT PATHS
# ------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ------------------------------------------------------------------
# APPLICATION METADATA
# ------------------------------------------------------------------

APP_NAME = "SAR-Sec FANET"
APP_VERSION = "1.0.0"


# ------------------------------------------------------------------
# LOGGING CONFIGURATION
# ------------------------------------------------------------------

def setup_logging(
    log_level: str = "INFO",
    log_directory: Optional[Path] = None
) -> None:
    """
    Configure application-wide logging.

    Logs are written to the terminal and application log file.
    """

    if log_directory is None:
        log_directory = PROJECT_ROOT / "results" / "runs"

    log_directory.mkdir(parents=True, exist_ok=True)

    log_file = log_directory / "sar_sec_fanet.log"

    numeric_level = getattr(
        logging,
        log_level.upper(),
        logging.INFO
    )

    logging.basicConfig(
        level=numeric_level,
        format=(
            "%(asctime)s | "
            "%(levelname)s | "
            "%(name)s | "
            "%(message)s"
        ),
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(log_file, encoding="utf-8")
        ],
        force=True
    )


logger = logging.getLogger(APP_NAME)


# ------------------------------------------------------------------
# CONFIGURATION LOADING
# ------------------------------------------------------------------

def load_configuration():
    """
    Load the central project configuration.

    The config.py module will be implemented separately.
    """

    try:
        from config import Config

        configuration = Config()

        logger.info("Configuration loaded successfully.")

        return configuration

    except ImportError as exc:
        raise RuntimeError(
            "Unable to import Config from config.py. "
            "Verify that config.py defines the Config class."
        ) from exc

    except Exception as exc:
        raise RuntimeError(
            f"Configuration initialization failed: {exc}"
        ) from exc


# ------------------------------------------------------------------
# ENVIRONMENT VALIDATION
# ------------------------------------------------------------------

def validate_environment() -> bool:
    """
    Validate the basic project directory structure.
    """

    required_directories = [
        PROJECT_ROOT / "core",
        PROJECT_ROOT / "protocol",
        PROJECT_ROOT / "attacks",
        PROJECT_ROOT / "simulation",
        PROJECT_ROOT / "metrics",
        PROJECT_ROOT / "experiments",
        PROJECT_ROOT / "analysis",
        PROJECT_ROOT / "tests",
        PROJECT_ROOT / "data",
        PROJECT_ROOT / "results"
    ]

    missing_directories = [
        directory
        for directory in required_directories
        if not directory.is_dir()
    ]

    if missing_directories:
        for directory in missing_directories:
            logger.error(
                "Missing project directory: %s",
                directory
            )

        return False

    logger.info("Project directory validation successful.")

    return True


# ------------------------------------------------------------------
# APPLICATION INITIALIZATION
# ------------------------------------------------------------------

class SARSecApplication:
    """
    Main SAR-Sec FANET application controller.

    Coordinates application initialization and execution.
    """

    def __init__(self):
        self.configuration = None
        self.initialized = False

    def initialize(self) -> bool:
        """
        Initialize application dependencies.
        """

        logger.info("=" * 65)
        logger.info("%s", APP_NAME)
        logger.info("Version: %s", APP_VERSION)
        logger.info("=" * 65)

        if not validate_environment():
            logger.error("Environment validation failed.")
            return False

        self.configuration = load_configuration()

        self.initialized = True

        logger.info("Application initialized successfully.")

        return True

    def run(self, mode: str = "status") -> int:
        """
        Execute the selected application mode.

        Available modes:
            status       - Display application status
            simulation  - Run simulation entry point
            gui          - Launch graphical interface
            test         - Execute project tests
        """

        if not self.initialized:
            logger.error("Application has not been initialized.")
            return 1

        logger.info("Execution mode: %s", mode)

        try:

            if mode == "status":
                return self.show_status()

            elif mode == "simulation":
                return self.run_simulation()

            elif mode == "gui":
                return self.launch_gui()

            elif mode == "test":
                return self.run_tests()

            else:
                logger.error("Unsupported execution mode: %s", mode)
                return 2

        except KeyboardInterrupt:
            logger.warning("Application interrupted by user.")
            return 130

        except Exception:
            logger.exception("Application execution failed.")
            return 1

    def show_status(self) -> int:
        """
        Display basic application information.
        """

        logger.info("Application: %s", APP_NAME)
        logger.info("Version: %s", APP_VERSION)
        logger.info("Project root: %s", PROJECT_ROOT)
        logger.info("Initialization: SUCCESS")

        logger.info(
            "Protocol phases: Registration, Ticketing, "
            "Session Establishment, Termination"
        )

        logger.info("Application status check completed.")

        return 0

    def run_simulation(self) -> int:
        """
        Delegate simulation execution to simulation.runner.
        """

        from simulation.runner import SimulationRunner

        runner = SimulationRunner()

        runner.run()

        return 0

    def launch_gui(self) -> int:
        """
        Launch the graphical application.
        """

        from GUI.app import launch_application

        launch_application()

        return 0

    def run_tests(self) -> int:
        """
        Execute the project test suite using pytest.
        """

        import pytest

        return int(
            pytest.main([
                str(PROJECT_ROOT / "tests"),
                "-v"
            ])
        )

    def shutdown(self) -> None:
        """
        Perform application shutdown.
        """

        logger.info("Shutting down %s.", APP_NAME)

        self.initialized = False


# ------------------------------------------------------------------
# COMMAND-LINE INTERFACE
# ------------------------------------------------------------------

def parse_arguments():
    """
    Parse command-line application arguments.
    """

    parser = argparse.ArgumentParser(
        description=(
            "SAR-Sec FANET Research and Simulation Framework"
        )
    )

    parser.add_argument(
        "--mode",
        choices=[
            "status",
            "simulation",
            "gui",
            "test"
        ],
        default="status",
        help="Application execution mode."
    )

    parser.add_argument(
        "--log-level",
        choices=[
            "DEBUG",
            "INFO",
            "WARNING",
            "ERROR",
            "CRITICAL"
        ],
        default="INFO",
        help="Application logging level."
    )

    return parser.parse_args()


# ------------------------------------------------------------------
# MAIN EXECUTION
# ------------------------------------------------------------------

def main() -> int:
    """
    Main application execution function.
    """

    arguments = parse_arguments()

    setup_logging(
        log_level=arguments.log_level
    )

    application = SARSecApplication()

    exit_code = 1

    try:

        if not application.initialize():
            return 1

        exit_code = application.run(
            mode=arguments.mode
        )

        return exit_code

    finally:
        application.shutdown()


if __name__ == "__main__":
    sys.exit(main())
