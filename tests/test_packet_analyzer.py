"""Tests for packet analyzer module."""

import pytest
from unittest.mock import patch, MagicMock
from pathlib import Path
from datetime import datetime

from airstrike.core.packet_analyzer import (
    PacketAnalyzer,
    DeauthEvent,
    DisassocEvent,
    ClientDeauthReport,
)


class TestDeauthEvent:
    """Test DeauthEvent dataclass."""

    def test_creation(self):
        """Test DeauthEvent creation."""
        event = DeauthEvent(
            timestamp=datetime.now(),
            source_mac="AA:BB:CC:DD:EE:FF",
            dest_mac="11:22:33:44:55:66",
            bssid="AA:BB:CC:DD:EE:FF",
            reason_code=1,
            packet_number=100,
        )
        
        assert event.source_mac == "AA:BB:CC:DD:EE:FF"
        assert event.dest_mac == "11:22:33:44:55:66"
        assert event.reason_code == 1


class TestDisassocEvent:
    """Test DisassocEvent dataclass."""

    def test_creation(self):
        """Test DisassocEvent creation."""
        event = DisassocEvent(
            timestamp=datetime.now(),
            source_mac="AA:BB:CC:DD:EE:FF",
            dest_mac="11:22:33:44:55:66",
            bssid="AA:BB:CC:DD:EE:FF",
            reason_code=2,
            packet_number=101,
        )
        
        assert event.reason_code == 2


class TestClientDeauthReport:
    """Test ClientDeauthReport dataclass."""

    def test_creation(self):
        """Test ClientDeauthReport creation."""
        report = ClientDeauthReport(
            client_mac="11:22:33:44:55:66",
            bssid="AA:BB:CC:DD:EE:FF",
        )
        
        assert report.client_mac == "11:22:33:44:55:66"
        assert report.deauth_count == 0
        assert report.disassoc_count == 0
        assert report.suspicious is False

    def test_add_deauth(self):
        """Test adding deauth event."""
        report = ClientDeauthReport(
            client_mac="11:22:33:44:55:66",
            bssid="AA:BB:CC:DD:EE:FF",
        )
        
        event = DeauthEvent(
            timestamp=datetime.now(),
            source_mac="AA:BB:CC:DD:EE:FF",
            dest_mac="11:22:33:44:55:66",
            bssid="AA:BB:CC:DD:EE:FF",
            reason_code=1,
            packet_number=1,
        )
        
        report.add_deauth(event)
        
        assert report.deauth_count == 1
        assert len(report.deauth_events) == 1
        assert report.first_event is not None
        assert report.last_event is not None

    def test_add_disassoc(self):
        """Test adding disassoc event."""
        report = ClientDeauthReport(
            client_mac="11:22:33:44:55:66",
            bssid="AA:BB:CC:DD:EE:FF",
        )
        
        event = DisassocEvent(
            timestamp=datetime.now(),
            source_mac="AA:BB:CC:DD:EE:FF",
            dest_mac="11:22:33:44:55:66",
            bssid="AA:BB:CC:DD:EE:FF",
            reason_code=2,
            packet_number=1,
        )
        
        report.add_disassoc(event)
        
        assert report.disassoc_count == 1
        assert len(report.disassoc_events) == 1


class TestPacketAnalyzer:
    """Test PacketAnalyzer class."""

    @pytest.fixture
    def analyzer(self):
        """Create a PacketAnalyzer instance."""
        return PacketAnalyzer()

    def test_initialization(self, analyzer):
        """Test analyzer initialization."""
        assert analyzer.deauth_events == []
        assert analyzer.disassoc_events == []
        assert analyzer.client_reports == {}
        assert analyzer.bssid_reports == {}

    def test_analyze_nonexistent_pcap(self, analyzer):
        """Test analyzing non-existent pcap."""
        result = analyzer.analyze_pcap(Path("/nonexistent/file.pcap"))
        
        assert result['total_deauth'] == 0
        assert result['total_disassoc'] == 0

    @patch('airstrike.core.packet_analyzer.SCAPY_AVAILABLE', False)
    def test_analyze_without_scapy(self, analyzer):
        """Test analysis when scapy not available."""
        result = analyzer.analyze_pcap(Path("dummy.pcap"))
        
        assert result['total_deauth'] == 0
        assert result['total_disassoc'] == 0

    def test_get_client_report(self, analyzer):
        """Test getting client report."""
        # Add a mock report
        report = ClientDeauthReport(
            client_mac="11:22:33:44:55:66",
            bssid="AA:BB:CC:DD:EE:FF",
        )
        analyzer.client_reports["11:22:33:44:55:66"] = report
        
        result = analyzer.get_client_report("11:22:33:44:55:66")
        assert result is report
        
        result = analyzer.get_client_report("AA:BB:CC:DD:EE:FF")
        assert result is None

    def test_get_suspicious_clients(self, analyzer):
        """Test getting suspicious clients."""
        report1 = ClientDeauthReport(client_mac="11:22:33:44:55:66", bssid="AA:BB:CC:DD:EE:FF")
        report1.suspicious = True
        
        report2 = ClientDeauthReport(client_mac="77:88:99:AA:BB:CC", bssid="AA:BB:CC:DD:EE:FF")
        report2.suspicious = False
        
        analyzer.client_reports["11:22:33:44:55:66"] = report1
        analyzer.client_reports["77:88:99:AA:BB:CC"] = report2
        
        suspicious = analyzer.get_suspicious_clients()
        
        assert len(suspicious) == 1
        assert suspicious[0].client_mac == "11:22:33:44:55:66"

    def test_get_bssid_summary(self, analyzer):
        """Test getting BSSID summary."""
        analyzer.bssid_reports["AA:BB:CC:DD:EE:FF"] = {
            'deauth_count': 5,
            'disassoc_count': 2,
            'clients_affected': {"11:22:33:44:55:66"},
        }
        
        summary = analyzer.get_bssid_summary("AA:BB:CC:DD:EE:FF")
        
        assert summary['deauth_count'] == 5
        assert summary['disassoc_count'] == 2

    def test_empty_result(self, analyzer):
        """Test empty result generation."""
        result = analyzer._empty_result()
        
        assert result['total_deauth'] == 0
        assert result['total_disassoc'] == 0
        assert result['unique_clients'] == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])