"""Tests for wireless interface detection and P2P/virtual filtering.

Uses the real-world `iw dev` output shape observed on the target system,
which includes a P2P-client virtual interface, an unnamed/non-netdev
P2P-device block, and the physical wlan0 interface.
"""

import pytest
from unittest.mock import patch, MagicMock

from airstrike.core.interface import InterfaceManager, WirelessInterface


# Realistic `iw dev` output (matches the target system's adapter).
IW_DEV_OUTPUT = """phy#0
\tInterface p2p-wlan0-0
\t\tifindex 3
\t\twdev 0x3
\t\taddr 0c:dd:24:67:d6:2c
\t\ttype P2P-client
\t\tchannel 1 (2412 MHz), width: 40 MHz, center1: 2422 MHz
\t\ttxpower 22.00 dBm
\t\tmulticast TXQ:
\t\t\tqsz-byt\tqsz-pkt\tflows\tdrops\tmarks\toverlmt\thashcol\ttx-bytes\ttx-packets
\t\t\t0\t0\t0\t0\t0\t0\t0\t0\t\t0
\tUnnamed/non-netdev interface
\t\twdev 0x2
\t\taddr 0c:dd:24:67:d6:2b
\t\ttype P2P-device
\tInterface wlan0
\t\tifindex 2
\t\twdev 0x1
\t\taddr 0c:dd:24:67:d6:2b
\t\tssid Koli
\t\ttype managed
\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
\t\ttxpower 22.00 dBm
"""

# Same interfaces but with wlan0 listed BEFORE the unnamed P2P block,
# which must not cause wlan0's info to be clobbered by the P2P type.
IW_DEV_OUTPUT_REORDERED = """phy#0
\tInterface wlan0
\t\tifindex 2
\t\twdev 0x1
\t\taddr 0c:dd:24:67:d6:2b
\t\tssid Koli
\t\ttype managed
\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
\tUnnamed/non-netdev interface
\t\twdev 0x2
\t\ttype P2P-device
\tInterface p2p-wlan0-0
\t\tifindex 3
\t\twdev 0x3
\t\ttype P2P-client
"""

IP_LINK_OUTPUT = """lo               UNKNOWN        00:00:00:00:00:00
wlan0            UP             0c:dd:24:67:d6:2b
p2p-wlan0-0      UP             0c:dd:24:67:d6:2c
"""


class TestGetPhyInterfaces:
    """Test _get_phy_interfaces parsing and P2P filtering."""

    @pytest.fixture
    def manager(self):
        return InterfaceManager()

    @patch('core.interface.subprocess.run')
    def test_filters_p2p_interfaces(self, mock_run, manager):
        """p2p-* virtual interfaces must not be listed."""
        mock_run.return_value = MagicMock(stdout=IW_DEV_OUTPUT, returncode=0)
        result = manager._get_phy_interfaces()
        assert 'wlan0' in result
        assert 'p2p-wlan0-0' not in result
        assert all(not name.startswith('p2p-') for name in result)

    @patch('core.interface.subprocess.run')
    def test_filters_p2p_by_type(self, mock_run, manager):
        """Interfaces with a P2P type are filtered even without p2p- name."""
        output = IW_DEV_OUTPUT.replace('p2p-wlan0-0', 'virt0')
        mock_run.return_value = MagicMock(stdout=output, returncode=0)
        result = manager._get_phy_interfaces()
        assert 'virt0' not in result
        assert 'wlan0' in result

    @patch('core.interface.subprocess.run')
    def test_unnamed_block_does_not_clobber_previous(self, mock_run, manager):
        """The unnamed P2P-device block must not overwrite wlan0's info."""
        mock_run.return_value = MagicMock(
            stdout=IW_DEV_OUTPUT_REORDERED, returncode=0
        )
        result = manager._get_phy_interfaces()
        assert 'wlan0' in result
        assert result['wlan0']['type'] == 'managed'

    @patch('core.interface.subprocess.run')
    def test_reports_managed_type(self, mock_run, manager):
        """The physical interface reports its type from iw."""
        mock_run.return_value = MagicMock(stdout=IW_DEV_OUTPUT, returncode=0)
        result = manager._get_phy_interfaces()
        assert result['wlan0']['type'] == 'managed'
        assert result['wlan0']['phy'] == '0'


class TestGetWirelessInterfaces:
    """Test get_wireless_interfaces end to end with mocked commands."""

    @pytest.fixture
    def manager(self):
        return InterfaceManager()

    def _mock_subprocess(self, stdout_map):
        """Build a subprocess.run mock returning per-command output."""
        def side_effect(cmd, **kwargs):
            key = ' '.join(cmd)
            out = stdout_map.get(key, '')
            return MagicMock(stdout=out, stderr='', returncode=0)
        return side_effect

    @patch('core.interface.subprocess.run')
    def test_only_physical_interfaces_listed(self, mock_run, manager):
        """Only wlan0 appears; no P2P or unnamed interfaces."""
        mock_run.side_effect = self._mock_subprocess({
            'iw dev': IW_DEV_OUTPUT,
            'ip -br link show': IP_LINK_OUTPUT,
            'rfkill list': '',
            'iw phy0 info': '',
        })
        with patch.object(manager, '_check_monitor_mode_support', return_value=True):
            interfaces = manager.get_wireless_interfaces()

        names = [iface.name for iface in interfaces]
        assert names == ['wlan0']

    @patch('core.interface.subprocess.run')
    def test_mode_reported_from_iw(self, mock_run, manager):
        """current_mode reflects iw's type (managed), not 'unknown'."""
        mock_run.side_effect = self._mock_subprocess({
            'iw dev': IW_DEV_OUTPUT,
            'ip -br link show': IP_LINK_OUTPUT,
            'rfkill list': '',
            'iw phy0 info': '',
        })
        with patch.object(manager, '_check_monitor_mode_support', return_value=True):
            interfaces = manager.get_wireless_interfaces()

        assert interfaces[0].current_mode == 'managed'
        assert interfaces[0].mac_address == '0c:dd:24:67:d6:2b'
        assert interfaces[0].is_up is True

    @patch('core.interface.subprocess.run')
    def test_monitor_interface_excluded_from_managed_list(self, mock_run, manager):
        """A wlan0mon interface (type monitor) is still a physical iface."""
        iw_output = IW_DEV_OUTPUT.replace(
            'phy#0',
            'phy#0', 1
        ) + """\tInterface wlan0mon
\t\tifindex 5
\t\twdev 0x5
\t\ttype monitor
"""
        mock_run.side_effect = self._mock_subprocess({
            'iw dev': iw_output,
            'ip -br link show': IP_LINK_OUTPUT + 'wlan0mon         UP             0c:dd:24:67:d6:2b\n',
            'rfkill list': '',
            'iw phy0 info': '',
        })
        with patch.object(manager, '_check_monitor_mode_support', return_value=True):
            interfaces = manager.get_wireless_interfaces()

        names = sorted(iface.name for iface in interfaces)
        assert 'wlan0mon' in names
        assert 'p2p-wlan0-0' not in names


class TestWirelessInterface:
    """Test WirelessInterface dataclass defaults."""

    def test_capabilities_default_empty(self):
        iface = WirelessInterface(
            name='wlan0', phy='0', driver='iwlwifi', chipset='Intel'
        )
        assert iface.capabilities == []
        assert iface.current_mode == 'unknown'
        assert iface.monitor_mode_supported is False


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
