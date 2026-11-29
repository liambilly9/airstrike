"""Tests for tool detection module."""

import pytest
from unittest.mock import patch, MagicMock
from pathlib import Path

from airstrike.core.tool_detection import ToolDetector, ToolInfo, detect_tools


class TestToolDetector:
    """Test ToolDetector class."""

    def test_detector_initialization(self):
        """Test detector initializes all tools."""
        detector = ToolDetector()
        assert len(detector.tools) == 6
        assert all(name in detector.tools for name in [
            "airmon-ng", "airodump-ng", "aireplay-ng", "iw", "ip", "rfkill"
        ])

    @patch('core.tool_detection.shutil.which')
    def test_detect_tool_available(self, mock_which):
        """Test detection of available tool."""
        mock_which.return_value = "/usr/sbin/airmon-ng"
        
        with patch('core.tool_detection.subprocess.run') as mock_run:
            mock_run.return_value = MagicMock(
                stdout="airmon-ng 1.7\n",
                stderr="",
                returncode=0
            )
            detector = ToolDetector()
            tool = detector.get_tool("airmon-ng")
            
            assert tool.available is True
            assert tool.path == "/usr/sbin/airmon-ng"
            assert "1.7" in tool.version

    @patch('core.tool_detection.shutil.which')
    def test_detect_tool_missing(self, mock_which):
        """Test detection of missing tool."""
        mock_which.return_value = None
        
        detector = ToolDetector()
        tool = detector.get_tool("airmon-ng")
        
        assert tool.available is False
        assert tool.path == ""
        assert tool.notes == "Not found in PATH"

    def test_all_available(self):
        """Test all_available method."""
        detector = ToolDetector()
        # By default, tools may not be available in test environment
        result = detector.all_available()
        assert isinstance(result, bool)

    def test_get_missing_tools(self):
        """Test get_missing_tools method."""
        detector = ToolDetector()
        missing = detector.get_missing_tools()
        assert isinstance(missing, list)

    def test_get_summary(self):
        """Test get_summary method."""
        detector = ToolDetector()
        summary = detector.get_summary()
        assert isinstance(summary, str)
        assert "Tool Detection Summary" in summary
        assert "airmon-ng" in summary

    def test_get_install_guidance(self):
        """Test get_install_guidance method."""
        detector = ToolDetector()
        guidance = detector.get_install_guidance()
        assert isinstance(guidance, str)


class TestDetectToolsFunction:
    """Test detect_tools convenience function."""

    def test_returns_detector(self):
        """Test function returns ToolDetector instance."""
        detector = detect_tools()
        assert isinstance(detector, ToolDetector)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])