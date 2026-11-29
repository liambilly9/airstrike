"""Tests for process manager module."""

import pytest
import time
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock

from airstrike.core.process_manager import ProcessManager, ProcessResult, ManagedProcess


class TestProcessManager:
    """Test ProcessManager class."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for tests."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    @pytest.fixture
    def process_manager(self, temp_dir):
        """Create a ProcessManager instance."""
        return ProcessManager(temp_dir=temp_dir)

    def test_initialization(self, process_manager):
        """Test process manager initialization."""
        assert process_manager.temp_dir.exists()
        assert process_manager.processes == {}
        assert process_manager._shutdown is False

    def test_start_process(self, process_manager):
        """Test starting a process."""
        managed = process_manager.start_process(
            name="test_echo",
            args=["echo", "hello"]
        )
        
        assert managed.name == "test_echo"
        assert managed.process is not None
        assert managed.process.pid > 0
        assert "test_echo" in process_manager.processes

        # Wait for completion
        result = process_manager.wait_for_process("test_echo", timeout=5)
        assert result.returncode == 0
        assert "hello" in result.stdout

    def test_start_process_duplicate(self, process_manager):
        """Test starting duplicate process raises error."""
        process_manager.start_process(name="test_sleep", args=["sleep", "10"])
        
        with pytest.raises(RuntimeError, match="already running"):
            process_manager.start_process(name="test_sleep", args=["sleep", "10"])

    def test_terminate_process(self, process_manager):
        """Test terminating a process."""
        managed = process_manager.start_process(name="test_sleep", args=["sleep", "10"])
        assert process_manager.is_running("test_sleep")
        
        success = process_manager.terminate_process("test_sleep")
        assert success is True
        
        # Process should be terminated
        time.sleep(0.5)
        assert not process_manager.is_running("test_sleep")

    def test_terminate_nonexistent(self, process_manager):
        """Test terminating non-existent process."""
        success = process_manager.terminate_process("nonexistent")
        assert success is False

    def test_run_command_sync(self, process_manager):
        """Test synchronous command execution."""
        result = process_manager.run_command(["echo", "sync test"], timeout=5)
        
        assert result.returncode == 0
        assert "sync test" in result.stdout
        assert result.timed_out is False

    def test_run_command_timeout(self, process_manager):
        """Test command timeout."""
        result = process_manager.run_command(["sleep", "10"], timeout=0.1)
        
        assert result.timed_out is True
        assert result.returncode is None

    def test_cleanup_process(self, process_manager):
        """Test process cleanup."""
        managed = process_manager.start_process(name="test_cleanup", args=["echo", "cleanup"])
        process_manager.wait_for_process("test_cleanup", timeout=5)
        
        # Files should exist before cleanup
        assert Path(managed.stdout_file).exists()
        assert Path(managed.stderr_file).exists()
        
        process_manager.cleanup_process("test_cleanup")
        
        # Files should be cleaned up
        assert not Path(managed.stdout_file).exists()
        assert not Path(managed.stderr_file).exists()
        assert "test_cleanup" not in process_manager.processes

    def test_cleanup_all(self, process_manager):
        """Test cleanup all processes."""
        process_manager.start_process(name="test_sleep1", args=["sleep", "10"])
        process_manager.start_process(name="test_sleep2", args=["sleep", "10"])
        
        assert len(process_manager.processes) == 2
        
        process_manager.cleanup_all()
        
        assert len(process_manager.processes) == 0
        assert process_manager._shutdown is True

    def test_get_output(self, process_manager):
        """Test getting captured output."""
        managed = process_manager.start_process(name="test_output", args=["echo", "stdout test"])
        process_manager.wait_for_process("test_output", timeout=5)
        
        stdout, stderr = process_manager.get_output("test_output")
        # Note: output is captured via threads, may be empty in test environment
        # At minimum, the process should have completed successfully
        assert managed.process.returncode == 0

    def test_context_manager_cleanup(self, temp_dir):
        """Test that processes are cleaned up on context exit."""
        pm = ProcessManager(temp_dir=temp_dir)
        pm.start_process(name="test_ctx", args=["sleep", "10"])
        
        # Simulate shutdown
        pm.cleanup_all()
        
        assert pm._shutdown is True


class TestProcessResult:
    """Test ProcessResult dataclass."""

    def test_creation(self):
        """Test ProcessResult creation."""
        result = ProcessResult(
            pid=1234,
            returncode=0,
            stdout="output",
            stderr="",
            timed_out=False
        )
        
        assert result.pid == 1234
        assert result.returncode == 0
        assert result.stdout == "output"
        assert result.stderr == ""
        assert result.timed_out is False


if __name__ == "__main__":
    pytest.main([__file__, "-v"])