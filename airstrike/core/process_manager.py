"""Background process management for native tool orchestration."""

import subprocess
import signal
import os
import tempfile
import threading
import time
import atexit
from typing import Optional, List, Dict, Any, Callable
from dataclasses import dataclass, field
from pathlib import Path
import logging


logger = logging.getLogger(__name__)


@dataclass
class ProcessResult:
    """Result of a process execution."""
    pid: int
    returncode: Optional[int]
    stdout: str
    stderr: str
    timed_out: bool = False


@dataclass
class ManagedProcess:
    """A managed background process."""
    name: str
    process: subprocess.Popen
    stdout_file: Optional[str] = None
    stderr_file: Optional[str] = None
    stdout_thread: Optional[threading.Thread] = None
    stderr_thread: Optional[threading.Thread] = None
    stdout_buffer: List[str] = field(default_factory=list)
    stderr_buffer: List[str] = field(default_factory=list)
    start_time: float = field(default_factory=time.time)
    callback: Optional[Callable[[str], None]] = None


class ProcessManager:
    """Manages background processes for native tool execution."""

    def __init__(self, temp_dir: Optional[Path] = None):
        self.processes: Dict[str, ManagedProcess] = {}
        self.temp_dir = temp_dir or Path(tempfile.gettempdir()) / "airstrike"
        self.temp_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._shutdown = False
        atexit.register(self.cleanup_all)

    def start_process(
        self,
        name: str,
        args: List[str],
        cwd: Optional[Path] = None,
        env: Optional[Dict[str, str]] = None,
        stdout_callback: Optional[Callable[[str], None]] = None,
        stderr_callback: Optional[Callable[[str], None]] = None,
    ) -> ManagedProcess:
        """Start a managed background process."""
        with self._lock:
            if name in self.processes:
                existing = self.processes[name]
                if existing.process.poll() is None:
                    raise RuntimeError(f"Process '{name}' is already running")
                else:
                    del self.processes[name]

            if self._shutdown:
                raise RuntimeError("Process manager is shutting down")

            stdout_path = self.temp_dir / f"{name}_stdout.log"
            stderr_path = self.temp_dir / f"{name}_stderr.log"

            stdout_file = open(stdout_path, 'w+')
            stderr_file = open(stderr_path, 'w+')

            process_env = os.environ.copy()
            if env:
                process_env.update(env)

            try:
                process = subprocess.Popen(
                    args,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    cwd=str(cwd) if cwd else None,
                    env=process_env,
                    start_new_session=True,
                )
            except Exception as e:
                stdout_file.close()
                stderr_file.close()
                raise RuntimeError(f"Failed to start process '{name}': {e}")

            managed = ManagedProcess(
                name=name,
                process=process,
                stdout_file=str(stdout_path),
                stderr_file=str(stderr_path),
                callback=stdout_callback,
            )
            self.processes[name] = managed

            # Start output capture threads
            managed.stdout_thread = threading.Thread(
                target=self._capture_output,
                args=(managed, stdout_file, stdout_callback, 'stdout'),
                daemon=True
            )
            managed.stderr_thread = threading.Thread(
                target=self._capture_output,
                args=(managed, stderr_file, stderr_callback, 'stderr'),
                daemon=True
            )
            managed.stdout_thread.start()
            managed.stderr_thread.start()

            logger.info(f"Started process '{name}' (PID: {process.pid}) with args: {args}")
            return managed

    def _capture_output(
        self,
        managed: ManagedProcess,
        file_handle,
        callback: Optional[Callable[[str], None]],
        stream_name: str
    ) -> None:
        """Capture output from a process stream."""
        buffer = managed.stdout_buffer if stream_name == 'stdout' else managed.stderr_buffer
        try:
            file_handle.seek(0)
            while not self._shutdown:
                line = file_handle.readline()
                if not line:
                    if managed.process.poll() is not None:
                        break
                    time.sleep(0.01)
                    continue
                line = line.rstrip('\n')
                buffer.append(line)
                if callback:
                    try:
                        callback(line)
                    except Exception as e:
                        logger.warning(f"Callback error for {managed.name}: {e}")
        except Exception as e:
            logger.warning(f"Output capture error for {managed.name}: {e}")

    def get_process(self, name: str) -> Optional[ManagedProcess]:
        """Get a managed process by name."""
        with self._lock:
            return self.processes.get(name)

    def is_running(self, name: str) -> bool:
        """Check if a process is still running."""
        managed = self.get_process(name)
        if not managed:
            return False
        return managed.process.poll() is None

    def wait_for_process(self, name: str, timeout: Optional[float] = None) -> ProcessResult:
        """Wait for a process to complete and return its result."""
        managed = self.get_process(name)
        if not managed:
            raise KeyError(f"Process '{name}' not found")

        try:
            returncode = managed.process.wait(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            returncode = None
            timed_out = True

        # Read remaining output
        stdout = ""
        stderr = ""
        if managed.stdout_file:
            with open(managed.stdout_file, 'r') as f:
                stdout = f.read()
        if managed.stderr_file:
            with open(managed.stderr_file, 'r') as f:
                stderr = f.read()

        result = ProcessResult(
            pid=managed.process.pid,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out
        )

        logger.info(f"Process '{name}' finished with return code: {returncode}")
        return result

    def terminate_process(self, name: str, force: bool = False) -> bool:
        """Terminate a managed process."""
        managed = self.get_process(name)
        if not managed:
            return False

        try:
            if force:
                os.killpg(os.getpgid(managed.process.pid), signal.SIGKILL)
            else:
                os.killpg(os.getpgid(managed.process.pid), signal.SIGTERM)
            
            # Wait a bit for graceful termination
            try:
                managed.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                if not force:
                    return self.terminate_process(name, force=True)
            
            logger.info(f"Terminated process '{name}'")
            return True
        except ProcessLookupError:
            logger.info(f"Process '{name}' already terminated")
            return True
        except Exception as e:
            logger.error(f"Error terminating process '{name}': {e}")
            return False

    def terminate_all(self, force: bool = False) -> None:
        """Terminate all managed processes."""
        with self._lock:
            names = list(self.processes.keys())
        for name in names:
            self.terminate_process(name, force=force)

    def cleanup_process(self, name: str) -> None:
        """Clean up resources for a finished process."""
        with self._lock:
            managed = self.processes.pop(name, None)
        
        if managed:
            for f in [managed.stdout_file, managed.stderr_file]:
                if f and os.path.exists(f):
                    try:
                        os.unlink(f)
                    except Exception:
                        pass

    def cleanup_all(self) -> None:
        """Clean up all processes and resources."""
        self._shutdown = True
        self.terminate_all(force=True)
        
        with self._lock:
            for managed in self.processes.values():
                for f in [managed.stdout_file, managed.stderr_file]:
                    if f and os.path.exists(f):
                        try:
                            os.unlink(f)
                        except Exception:
                            pass
            self.processes.clear()

    def get_output(self, name: str) -> tuple[str, str]:
        """Get captured stdout and stderr for a process."""
        managed = self.get_process(name)
        if not managed:
            return "", ""
        
        stdout = "\n".join(managed.stdout_buffer)
        stderr = "\n".join(managed.stderr_buffer)
        return stdout, stderr

    def run_command(
        self,
        args: List[str],
        cwd: Optional[Path] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = 30,
        capture_output: bool = True
    ) -> ProcessResult:
        """Run a command synchronously and return result."""
        name = f"sync_{args[0]}_{int(time.time())}"
        managed = self.start_process(name, args, cwd=cwd, env=env)
        result = self.wait_for_process(name, timeout=timeout)
        self.cleanup_process(name)
        return result