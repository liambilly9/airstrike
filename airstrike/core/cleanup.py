"""Cleanup and resource management."""

import os
import signal
import atexit
import tempfile
from pathlib import Path
from typing import List, Callable
import logging


logger = logging.getLogger(__name__)


class CleanupManager:
    """Manages cleanup of resources on exit."""

    def __init__(self):
        self._cleanup_functions: List[Callable] = []
        self._temp_files: List[Path] = []
        self._temp_dirs: List[Path] = []
        self._registered = False
        self._cleaned = False

    def register_cleanup(self, func: Callable) -> None:
        """Register a cleanup function."""
        self._cleanup_functions.append(func)

    def register_temp_file(self, path: Path) -> None:
        """Register a temporary file for cleanup."""
        self._temp_files.append(path)

    def register_temp_dir(self, path: Path) -> None:
        """Register a temporary directory for cleanup."""
        self._temp_dirs.append(path)

    def cleanup(self) -> None:
        """Run all cleanup functions."""
        if self._cleaned:
            return  # already cleaned up (atexit + explicit call)
        self._cleaned = True
        logger.info("Running cleanup...")

        # Make cleanup non-interruptible: a second Ctrl+C while cleanup is
        # running (e.g. during 'airmon-ng stop') previously aborted teardown
        # mid-way, leaving monitor interfaces active.
        previous_handler = None
        try:
            previous_handler = signal.signal(signal.SIGINT, signal.SIG_IGN)
        except (ValueError, OSError):
            pass  # not main thread or unsupported; proceed anyway

        try:
            self._run_cleanup_tasks()
        finally:
            if previous_handler is not None:
                try:
                    signal.signal(signal.SIGINT, previous_handler)
                except (ValueError, OSError):
                    pass

    def _run_cleanup_tasks(self) -> None:
        # Run registered cleanup functions
        for func in self._cleanup_functions:
            try:
                func()
            except Exception as e:
                logger.warning(f"Cleanup function failed: {e}")

        # Clean up temp files
        for path in self._temp_files:
            try:
                if path.exists():
                    path.unlink()
                    logger.debug(f"Removed temp file: {path}")
            except Exception as e:
                logger.warning(f"Failed to remove temp file {path}: {e}")

        # Clean up temp directories (only if empty)
        for path in self._temp_dirs:
            try:
                if path.exists() and path.is_dir():
                    # Only remove if empty
                    if not any(path.iterdir()):
                        path.rmdir()
                        logger.debug(f"Removed temp dir: {path}")
            except Exception as e:
                logger.warning(f"Failed to remove temp dir {path}: {e}")

    def register_signals(self) -> None:
        """Register signal handlers for graceful shutdown."""
        if self._registered:
            return
        
        def sigint_handler(signum, frame):
            # Raise KeyboardInterrupt so interactive loops can handle it.
            # Atexit will run cleanup after the exception propagates.
            logger.info("Received SIGINT, interrupting...")
            raise KeyboardInterrupt
        
        def sigterm_handler(signum, frame):
            # SIGTERM = hard kill: cleanup then exit
            logger.info(f"Received signal {signum}, cleaning up...")
            self.cleanup()
            os._exit(0)
        
        signal.signal(signal.SIGINT, sigint_handler)
        signal.signal(signal.SIGTERM, sigterm_handler)
        self._registered = True

    def create_temp_dir(self, prefix: str = "airstrike_") -> Path:
        """Create and register a temporary directory."""
        path = Path(tempfile.mkdtemp(prefix=prefix))
        self.register_temp_dir(path)
        return path

    def create_temp_file(self, suffix: str = "", prefix: str = "airstrike_") -> Path:
        """Create and register a temporary file."""
        fd, path_str = tempfile.mkstemp(suffix=suffix, prefix=prefix)
        os.close(fd)
        path = Path(path_str)
        self.register_temp_file(path)
        return path


# Global cleanup manager
cleanup_manager = CleanupManager()


def register_cleanup(func: Callable) -> None:
    """Register a global cleanup function."""
    cleanup_manager.register_cleanup(func)


def register_temp_file(path: Path) -> None:
    """Register a global temp file."""
    cleanup_manager.register_temp_file(path)


def register_temp_dir(path: Path) -> None:
    """Register a global temp dir."""
    cleanup_manager.register_temp_dir(path)


def run_cleanup() -> None:
    """Run global cleanup."""
    cleanup_manager.cleanup()


def setup_signals() -> None:
    """Setup signal handlers."""
    cleanup_manager.register_signals()
    atexit.register(run_cleanup)