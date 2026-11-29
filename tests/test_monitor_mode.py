"""Tests for monitor mode module."""

import pytest
from unittest.mock import patch, MagicMock
from pathlib import Path

from airstrike.core.monitor_mode import MonitorModeManager, MonitorModeResult


class TestMonitorModeManager:
    """Test MonitorModeManager class."""

    @pytest.fixture
    def monitor_manager(self):
        """Create a MonitorModeManager instance."""
        return MonitorModeManager()

    @patch('core.monitor_mode.subprocess.run')
    def test_check_kill_success(self, mock_run, monitor_manager):
        """Test check_kill success."""
        mock_run.return_value = MagicMock(
            stdout="Killing wpa_supplicant\nStopping NetworkManager\n",
            stderr="",
            returncode=0
        )
        
        result = monitor_manager.check_kill(confirm=False)
        
        assert result.success is True
        assert len(result.processes_killed) == 2
        assert "wpa_supplicant" in result.processes_killed[0]

    @patch('core.monitor_mode.subprocess.run')
    def test_check_kill_failure(self, mock_run, monitor_manager):
        """Test check_kill failure."""
        mock_run.return_value = MagicMock(
            stdout="",
            stderr="Permission denied",
            returncode=1
        )
        
        result = monitor_manager.check_kill(confirm=False)
        
        assert result.success is False

    @patch('core.monitor_mode.subprocess.run')
    def test_start_monitor_mode_success_new_interface(self, mock_run, monitor_manager):
        """Test start_monitor_mode with new interface creation."""
        mock_run.return_value = MagicMock(
            stdout="(monitor mode enabled on wlan0mon)",
            stderr="",
            returncode=0
        )
        
        with patch.object(monitor_manager, '_interface_exists', return_value=True):
            with patch.object(monitor_manager, '_is_monitor_mode', return_value=True):
                result = monitor_manager.start_monitor_mode("wlan0")
        
        assert result.success is True
        assert result.original_interface == "wlan0"
        assert result.monitor_interface == "wlan0mon"

    @patch('airstrike.core.monitor_mode.subprocess.run')
    def test_start_monitor_mode_no_new_interface(self, mock_run, monitor_manager):
        """Test start_monitor_mode when interface is renamed."""
        mock_run.return_value = MagicMock(
            stdout="wlan0 (monitor mode enabled on wlan0)",
            stderr="",
            returncode=0
        )
        
        with patch.object(monitor_manager, '_interface_exists', return_value=True):
            with patch.object(monitor_manager, '_is_monitor_mode', return_value=True):
                result = monitor_manager.start_monitor_mode("wlan0")
        
        assert result.success is True
        assert result.monitor_interface == "wlan0"

    @patch('core.monitor_mode.subprocess.run')
    def test_start_monitor_mode_failure(self, mock_run, monitor_manager):
        """Test start_monitor_mode failure."""
        mock_run.return_value = MagicMock(
            stdout="",
            stderr="Interface not found",
            returncode=1
        )
        
        result = monitor_manager.start_monitor_mode("wlan0")
        
        assert result.success is False

    @patch('core.monitor_mode.subprocess.run')
    def test_stop_monitor_mode_success(self, mock_run, monitor_manager):
        """Test stop_monitor_mode success."""
        mock_run.return_value = MagicMock(
            stdout="wlan0mon stopped",
            stderr="",
            returncode=0
        )
        
        monitor_manager._active_monitor_interfaces["wlan0"] = "wlan0mon"
        
        result = monitor_manager.stop_monitor_mode("wlan0")
        
        assert result.success is True
        assert "wlan0" not in monitor_manager._active_monitor_interfaces

    @patch('core.monitor_mode.subprocess.run')
    def test_stop_monitor_mode_not_found(self, mock_run, monitor_manager):
        """Test stop_monitor_mode when no active monitor interface."""
        result = monitor_manager.stop_monitor_mode("wlan0")
        
        assert result.success is False
        assert "No active monitor interface" in result.message

    def test_get_monitor_interface(self, monitor_manager):
        """Test get_monitor_interface."""
        monitor_manager._active_monitor_interfaces["wlan0"] = "wlan0mon"
        
        result = monitor_manager.get_monitor_interface("wlan0")
        
        assert result == "wlan0mon"

    def test_verify_monitor_mode(self, monitor_manager):
        """Test verify_monitor_mode."""
        with patch.object(monitor_manager, '_is_monitor_mode', return_value=True):
            result = monitor_manager.verify_monitor_mode("wlan0mon")
            assert result is True
        
        with patch.object(monitor_manager, '_is_monitor_mode', return_value=False):
            result = monitor_manager.verify_monitor_mode("wlan0")
            assert result is False


class TestMonitorModeResult:
    """Test MonitorModeResult dataclass."""

    def test_creation(self):
        """Test MonitorModeResult creation."""
        result = MonitorModeResult(
            success=True,
            original_interface="wlan0",
            monitor_interface="wlan0mon",
            message="Success",
            processes_killed=["proc1", "proc2"]
        )
        
        assert result.success is True
        assert result.original_interface == "wlan0"
        assert result.monitor_interface == "wlan0mon"
        assert result.message == "Success"
        assert result.processes_killed == ["proc1", "proc2"]


class TestParseMonitorInterface:
    """Test _parse_monitor_interface against real airmon-ng outputs."""

    @pytest.fixture
    def monitor_manager(self):
        return MonitorModeManager()

    def test_modern_mac80211_output(self, monitor_manager):
        """Parse current airmon-ng output format (mac80211 vif enabled)."""
        output = (
            "PHY\tInterface\tDriver\t\tChipset\n"
            "\n"
            "phy0\twlan0\t\tiwlwifi\t\tIntel Corporation Wi-Fi 5(802.11ac)"
            " Wireless-AC 9x6x [Thunder Peak] (rev 29)\n"
            "\t\t(mac80211 monitor mode vif enabled for [phy0]wlan0"
            " on [phy0]wlan0mon)\n"
            "\t\t(mac80211 station mode vif disabled for [phy0]wlan0)\n"
        )
        result = monitor_manager._parse_monitor_interface(output, "wlan0")
        assert result == "wlan0mon"

    def test_legacy_output(self, monitor_manager):
        """Parse old airmon-ng output format."""
        output = "(monitor mode enabled on wlan0mon)"
        result = monitor_manager._parse_monitor_interface(output, "wlan0")
        assert result == "wlan0mon"

    def test_rejects_p2p_candidates(self, monitor_manager):
        """A P2P virtual interface must never be accepted as monitor iface."""
        output = "(mac80211 monitor mode vif enabled for [phy0]wlan0 on [phy0]p2p-wlan0-4)"
        result = monitor_manager._parse_monitor_interface(output, "wlan0")
        assert result != "p2p-wlan0-4"

    def test_fallback_to_existing_interface(self, monitor_manager):
        """When no pattern matches, fall back to checking known names."""
        with patch.object(monitor_manager, '_interface_exists', return_value=True):
            result = monitor_manager._parse_monitor_interface(
                "unrecognized output", "wlan0"
            )
        assert result == "wlan0mon"

    def test_no_match_returns_none(self, monitor_manager):
        """When nothing matches and no fallback exists, return None."""
        with patch.object(monitor_manager, '_interface_exists', return_value=False):
            result = monitor_manager._parse_monitor_interface(
                "unrecognized output", "wlan0"
            )
        assert result is None

    @patch('core.monitor_mode.subprocess.run')
    def test_start_modern_output_end_to_end(self, mock_run, monitor_manager):
        """start_monitor_mode succeeds with real-world modern output."""
        mock_run.return_value = MagicMock(
            stdout=(
                "\t\t(mac80211 monitor mode vif enabled for [phy0]wlan0"
                " on [phy0]wlan0mon)\n"
                "\t\t(mac80211 station mode vif disabled for [phy0]wlan0)\n"
            ),
            stderr="",
            returncode=0
        )
        with patch.object(monitor_manager, '_interface_exists', return_value=True) as mock_exists:
            with patch.object(monitor_manager, '_is_monitor_mode', return_value=True):
                result = monitor_manager.start_monitor_mode("wlan0")

        assert result.success is True
        assert result.monitor_interface == "wlan0mon"
        # The parsed monitor interface must have been verified to exist
        mock_exists.assert_any_call("wlan0mon")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])