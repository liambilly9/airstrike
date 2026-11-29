"""Tests for cleanup module."""

import pytest
import tempfile
import os
from pathlib import Path
from unittest.mock import patch, MagicMock

from airstrike.core.cleanup import CleanupManager, cleanup_manager, run_cleanup, setup_signals


class TestCleanupManager:
    """Test CleanupManager class."""

    @pytest.fixture
    def cleanup_mgr(self):
        """Create a CleanupManager instance."""
        return CleanupManager()

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def test_initialization(self, cleanup_mgr):
        """Test cleanup manager initialization."""
        assert cleanup_mgr._cleanup_functions == []
        assert cleanup_mgr._temp_files == []
        assert cleanup_mgr._temp_dirs == []
        assert cleanup_mgr._registered is False

    def test_register_cleanup(self, cleanup_mgr):
        """Test registering cleanup function."""
        func = MagicMock()
        cleanup_mgr.register_cleanup(func)
        
        assert func in cleanup_mgr._cleanup_functions

    def test_register_temp_file(self, cleanup_mgr, temp_dir):
        """Test registering temp file."""
        temp_file = temp_dir / "test.txt"
        temp_file.write_text("test")
        
        cleanup_mgr.register_temp_file(temp_file)
        
        assert temp_file in cleanup_mgr._temp_files

    def test_register_temp_dir(self, cleanup_mgr, temp_dir):
        """Test registering temp dir."""
        subdir = temp_dir / "subdir"
        subdir.mkdir()
        
        cleanup_mgr.register_temp_dir(subdir)
        
        assert subdir in cleanup_mgr._temp_dirs

    def test_cleanup_functions(self, cleanup_mgr):
        """Test cleanup runs registered functions."""
        func1 = MagicMock()
        func2 = MagicMock()
        
        cleanup_mgr.register_cleanup(func1)
        cleanup_mgr.register_cleanup(func2)
        
        cleanup_mgr.cleanup()
        
        func1.assert_called_once()
        func2.assert_called_once()

    def test_cleanup_temp_files(self, cleanup_mgr, temp_dir):
        """Test cleanup removes temp files."""
        temp_file = temp_dir / "test_cleanup.txt"
        temp_file.write_text("test")
        assert temp_file.exists()
        
        cleanup_mgr.register_temp_file(temp_file)
        cleanup_mgr.cleanup()
        
        assert not temp_file.exists()

    def test_cleanup_temp_dirs_empty(self, cleanup_mgr, temp_dir):
        """Test cleanup removes empty temp dirs."""
        subdir = temp_dir / "empty_dir"
        subdir.mkdir()
        assert subdir.exists()
        
        cleanup_mgr.register_temp_dir(subdir)
        cleanup_mgr.cleanup()
        
        assert not subdir.exists()

    def test_cleanup_temp_dirs_nonempty(self, cleanup_mgr, temp_dir):
        """Test cleanup preserves non-empty temp dirs."""
        subdir = temp_dir / "nonempty_dir"
        subdir.mkdir()
        (subdir / "file.txt").write_text("test")
        assert subdir.exists()
        
        cleanup_mgr.register_temp_dir(subdir)
        cleanup_mgr.cleanup()
        
        assert subdir.exists()

    def test_create_temp_dir(self, cleanup_mgr):
        """Test creating temp dir."""
        path = cleanup_mgr.create_temp_dir("test_")
        
        assert path.exists()
        assert path.is_dir()
        assert path.name.startswith("test_")
        assert path in cleanup_mgr._temp_dirs

    def test_create_temp_file(self, cleanup_mgr):
        """Test creating temp file."""
        path = cleanup_mgr.create_temp_file(suffix=".txt")
        
        assert path.exists()
        assert path.is_file()
        assert path.suffix == ".txt"
        assert path in cleanup_mgr._temp_files

    def test_register_signals(self, cleanup_mgr):
        """Test signal registration."""
        with patch('signal.signal') as mock_signal:
            cleanup_mgr.register_signals()
            
            assert mock_signal.call_count == 2
            # SIGINT and SIGTERM
            calls = mock_signal.call_args_list
            assert calls[0][0][0] == 2  # SIGINT
            assert calls[1][0][0] == 15  # SIGTERM

    def test_register_signals_idempotent(self, cleanup_mgr):
        """Test signal registration is idempotent."""
        with patch('signal.signal') as mock_signal:
            cleanup_mgr.register_signals()
            cleanup_mgr.register_signals()
            
            # Should only register once
            assert mock_signal.call_count == 2


class TestGlobalCleanup:
    """Test global cleanup functions."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def test_register_cleanup(self):
        """Test global register_cleanup."""
        func = MagicMock()
        cleanup_manager.register_cleanup(func)
        
        assert func in cleanup_manager._cleanup_functions

    def test_register_temp_file(self, temp_dir):
        """Test global register_temp_file."""
        temp_file = temp_dir / "global_test.txt"
        temp_file.write_text("test")
        
        cleanup_manager.register_temp_file(temp_file)
        
        assert temp_file in cleanup_manager._temp_files

    def test_register_temp_dir(self, temp_dir):
        """Test global register_temp_dir."""
        subdir = temp_dir / "global_dir"
        subdir.mkdir()
        
        cleanup_manager.register_temp_dir(subdir)
        
        assert subdir in cleanup_manager._temp_dirs

    def test_run_cleanup(self):
        """Test global run_cleanup."""
        func = MagicMock()
        cleanup_manager.register_cleanup(func)
        
        run_cleanup()
        
        func.assert_called_once()

    def test_setup_signals(self):
        """Test global setup_signals."""
        with patch('signal.signal') as mock_signal:
            setup_signals()
            
            assert mock_signal.call_count == 2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])