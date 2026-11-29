"""Tests for airodump parser module."""

import pytest
import tempfile
from pathlib import Path
from datetime import datetime

from airstrike.parsers.airodump_parser import AirodumpCSVParser, AirodumpLiveParser, Network, Client


class TestNetwork:
    """Test Network dataclass."""

    def test_creation(self):
        """Test Network creation."""
        net = Network(
            bssid="AA:BB:CC:DD:EE:FF",
            essid="TestNetwork",
            channel=6,
            power=-42,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        
        assert net.bssid == "AA:BB:CC:DD:EE:FF"
        assert net.essid == "TestNetwork"
        assert net.channel == 6
        assert net.power == -42

    def test_hidden_essid_normalization(self):
        """Test hidden ESSID normalization."""
        net = Network(
            bssid="AA:BB:CC:DD:EE:FF",
            essid="<length: 0>",
            channel=6,
            power=-42,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        
        assert net.essid == "<hidden>"

    def test_power_string_conversion(self):
        """Test power string to int conversion."""
        net = Network(
            bssid="AA:BB:CC:DD:EE:FF",
            essid="Test",
            channel=6,
            power="-50",  # string
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        
        assert net.power == -50


class TestClient:
    """Test Client dataclass."""

    def test_creation(self):
        """Test Client creation."""
        client = Client(
            station_mac="11:22:33:44:55:66",
            bssid="AA:BB:CC:DD:EE:FF",
            power=-50,
            packets=100,
            first_seen=datetime.now(),
            last_seen=datetime.now(),
        )
        
        assert client.station_mac == "11:22:33:44:55:66"
        assert client.bssid == "AA:BB:CC:DD:EE:FF"
        assert client.packets == 100


class TestAirodumpCSVParser:
    """Test AirodumpCSVParser class."""

    @pytest.fixture
    def parser(self):
        """Create a parser instance."""
        return AirodumpCSVParser()

    @pytest.fixture
    def sample_csv(self):
        """Create sample CSV content."""
        return """BSSID,First time seen,Last time seen,channel,Speed,Privacy,Cipher,Authentication,Power,# beacons,# IV,LAN IP,ID-length,ESSID,Key
AA:BB:CC:DD:EE:01,2024-01-15 10:00:00,2024-01-15 10:05:00,6,54,WPA2,CCMP,PSK,-42,100,0,192.168.1.1,12,HomeNetwork,
AA:BB:CC:DD:EE:02,2024-01-15 10:01:00,2024-01-15 10:06:00,11,54,WPA3,CCMP,SAE,-61,50,0,192.168.1.1,10,OfficeWiFi,

Station MAC,First time seen,Last time seen,Power,# packets,BSSID,Probed ESSIDs
11:22:33:44:55:66,2024-01-15 10:02:00,2024-01-15 10:07:00,-50,100,AA:BB:CC:DD:EE:01,
77:88:99:AA:BB:CC,2024-01-15 10:03:00,2024-01-15 10:08:00,-70,50,AA:BB:CC:DD:EE:02,
"""

    @pytest.fixture
    def real_airodump_csv(self):
        """Sample CSV matching real airodump-ng 1.7 output (spaces after commas)."""
        return """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
D8:6D:17:2E:1A:6B, 2026-11-22 02:19:10, 2026-11-22 02:19:40,  1,  130, WPA2, CCMP, PSK, -31,    2,    0,   0.0.0.0,   9, Ketrashee, 
E0:36:66:78:53:2D, 2026-11-22 02:19:11, 2026-11-22 02:19:41,  6,  130, WPA2, CCMP, PSK, -39,   52,   14,   0.0.0.0,   4, Koli, 
DA:6D:17:1E:1A:6B, 2026-11-22 02:19:12, 2026-11-22 02:19:42,  1,  130, OPN,    ,     , -36,    4,   10,   0.0.0.0,  13, HIVECOM WIFI, 

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
AA:BB:CC:DD:EE:FF, 2026-11-22 02:19:15, 2026-11-22 02:19:45, -50, 100, D8:6D:17:2E:1A:6B, 
"""

    @pytest.fixture
    def mixed_case_csv(self):
        """Sample CSV with mixed-case headers like real airodump-ng."""
        return """bssid,first time seen,last time seen,CHANNEL,Speed,PRIVACY,Cipher,Auth,POWER,# beacons,# IV,LAN IP,ID-length,ESSID,Key
AA:BB:CC:DD:EE:01,2024-01-15 10:00:00,2024-01-15 10:05:00,6,54,WPA2,CCMP,PSK,-42,100,0,192.168.1.1,12,HomeNetwork,
AA:BB:CC:DD:EE:02,2024-01-15 10:01:00,2024-01-15 10:06:00,11,54,WPA3,CCMP,SAE,-61,50,0,192.168.1.1,10,OfficeWiFi,

STATION MAC,First time seen,Last time seen,Power,# packets,BSSID,Probed ESSIDs
11:22:33:44:55:66,2024-01-15 10:02:00,2024-01-15 10:07:00,-50,100,AA:BB:CC:DD:EE:01,
77:88:99:AA:BB:CC,2024-01-15 10:03:00,2024-01-15 10:08:00,-70,50,AA:BB:CC:DD:EE:02,
"""

    def test_parse_networks(self, parser, sample_csv):
        """Test parsing networks from CSV."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(sample_csv)
            csv_path = Path(f.name)
        
        try:
            networks, clients = parser.parse_file(csv_path)
            
            assert len(networks) == 2
            assert networks[0].bssid == "AA:BB:CC:DD:EE:01"
            assert networks[0].essid == "HomeNetwork"
            assert networks[0].channel == 6
            assert networks[0].power == -42
            assert networks[0].encryption == "WPA2"
            assert networks[0].network_id == 1
            
            assert networks[1].bssid == "AA:BB:CC:DD:EE:02"
            assert networks[1].essid == "OfficeWiFi"
            assert networks[1].network_id == 2
        finally:
            csv_path.unlink()

    def test_parse_real_airodump_format(self, parser, real_airodump_csv):
        """Test parsing a CSV in the exact format airodump-ng 1.7 writes
        (headers have spaces after commas, values have leading spaces)."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(real_airodump_csv)
            csv_path = Path(f.name)
        
        try:
            networks, clients = parser.parse_file(csv_path)
            
            assert len(networks) == 3
            assert len(clients) == 1
            
            ketrashee = networks[0]
            assert ketrashee.bssid == "D8:6D:17:2E:1A:6B"
            assert ketrashee.essid == "Ketrashee"
            assert ketrashee.channel == 1
            assert ketrashee.power == -31
            assert ketrashee.encryption == "WPA2"
            assert ketrashee.cipher == "CCMP"
            assert ketrashee.auth == "PSK"
            
            koli = networks[1]
            assert koli.essid == "Koli"
            assert koli.channel == 6
            assert koli.power == -39
            
            hivecom = networks[2]
            assert hivecom.essid == "HIVECOM WIFI"
            assert hivecom.encryption == "OPN"
            assert hivecom.auth == ""
            
            assert clients[0].station_mac == "AA:BB:CC:DD:EE:FF"
            assert clients[0].bssid == "D8:6D:17:2E:1A:6B"
            assert clients[0].packets == 100
            # Network station count updated from client section
            assert ketrashee.stations_count == 1
        finally:
            csv_path.unlink()

    def test_parse_mixed_case_headers(self, parser, mixed_case_csv):
        """Test parsing works with mixed-case column headers."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(mixed_case_csv)
            csv_path = Path(f.name)
        
        try:
            networks, clients = parser.parse_file(csv_path)
            
            assert len(networks) == 2
            assert networks[0].bssid == "AA:BB:CC:DD:EE:01"
            assert networks[0].essid == "HomeNetwork"
            assert networks[0].channel == 6
            assert networks[0].power == -42
            assert networks[0].encryption == "WPA2"
            assert networks[0].network_id == 1
            
            assert len(clients) == 2
            assert clients[0].station_mac == "11:22:33:44:55:66"
            assert clients[0].bssid == "AA:BB:CC:DD:EE:01"
        finally:
            csv_path.unlink()

    def test_parse_bssid_client_format(self, parser):
        """Test parsing clients with --bssid CSV columns (Rate, Lost, Frames, Notes, Probes, Manufacturer)."""
        bssid_csv = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
D8:6D:17:2E:1A:6B, 2026-11-22 02:19:10, 2026-11-22 02:19:40, 1, 130, WPA2, CCMP, PSK, -31, 2, 0, 0.0.0.0, 9, Ketrashee, 

Station MAC, First time seen, Last time seen, Power, Rate, Lost, Frames, Notes, Probes, BSSID, Manufacturer
11:22:33:44:55:66, 2026-11-22 02:19:15, 2026-11-22 02:19:45, -45, 54, 2, 120, , TestSSID, D8:6D:17:2E:1A:6B, Apple
"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(bssid_csv)
            csv_path = Path(f.name)
        
        try:
            networks, clients = parser.parse_file(csv_path)
            
            assert len(clients) == 1
            c = clients[0]
            assert c.station_mac == "11:22:33:44:55:66"
            assert c.bssid == "D8:6D:17:2E:1A:6B"
            assert c.power == -45
            assert c.rate == "54"
            assert c.lost == 2
            assert c.frames == 120
            assert c.probes == "TestSSID"
            assert c.manufacturer == "Apple"
        finally:
            csv_path.unlink()

    def test_parse_clients(self, parser, sample_csv):
        """Test parsing clients from CSV."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(sample_csv)
            csv_path = Path(f.name)
        
        try:
            networks, clients = parser.parse_file(csv_path)
            
            assert len(clients) == 2
            assert clients[0].station_mac == "11:22:33:44:55:66"
            assert clients[0].bssid == "AA:BB:CC:DD:EE:01"
            assert clients[0].power == -50
            assert clients[0].packets == 100
            assert clients[0].client_id == 1
            
            assert clients[1].station_mac == "77:88:99:AA:BB:CC"
            assert clients[1].client_id == 2
        finally:
            csv_path.unlink()

    def test_get_network_by_id(self, parser, sample_csv):
        """Test getting network by display ID."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(sample_csv)
            csv_path = Path(f.name)
        
        try:
            parser.parse_file(csv_path)
            
            net = parser.get_network_by_id(1)
            assert net is not None
            assert net.bssid == "AA:BB:CC:DD:EE:01"
            
            net = parser.get_network_by_id(2)
            assert net is not None
            assert net.bssid == "AA:BB:CC:DD:EE:02"
            
            net = parser.get_network_by_id(999)
            assert net is None
        finally:
            csv_path.unlink()

    def test_get_client_by_id(self, parser, sample_csv):
        """Test getting client by display ID."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(sample_csv)
            csv_path = Path(f.name)
        
        try:
            parser.parse_file(csv_path)
            
            client = parser.get_client_by_id(1)
            assert client is not None
            assert client.station_mac == "11:22:33:44:55:66"
            
            client = parser.get_client_by_id(999)
            assert client is None
        finally:
            csv_path.unlink()

    def test_get_clients_for_network(self, parser, sample_csv):
        """Test getting clients for a specific network."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(sample_csv)
            csv_path = Path(f.name)
        
        try:
            parser.parse_file(csv_path)
            
            clients = parser.get_clients_for_network("AA:BB:CC:DD:EE:01")
            assert len(clients) == 1
            assert clients[0].station_mac == "11:22:33:44:55:66"
        finally:
            csv_path.unlink()

    def test_empty_csv(self, parser):
        """Test parsing empty CSV."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write("")
            csv_path = Path(f.name)
        
        try:
            networks, clients = parser.parse_file(csv_path)
            assert networks == []
            assert clients == []
        finally:
            csv_path.unlink()

    def test_missing_file(self, parser):
        """Test parsing non-existent file."""
        networks, clients = parser.parse_file(Path("/nonexistent/file.csv"))
        assert networks == []
        assert clients == []


class TestAirodumpLiveParser:
    """Test AirodumpLiveParser class."""

    @pytest.fixture
    def sample_csv(self):
        """Create sample CSV content."""
        return """BSSID,First time seen,Last time seen,channel,Speed,Privacy,Cipher,Authentication,Power,# beacons,# IV,LAN IP,ID-length,ESSID,Key
AA:BB:CC:DD:EE:01,2024-01-15 10:00:00,2024-01-15 10:05:00,6,54,WPA2,CCMP,PSK,-42,100,0,192.168.1.1,12,HomeNetwork,
AA:BB:CC:DD:EE:02,2024-01-15 10:01:00,2024-01-15 10:06:00,11,54,WPA3,CCMP,SAE,-61,50,0,192.168.1.1,10,OfficeWiFi,

Station MAC,First time seen,Last time seen,Power,# packets,BSSID,Probed ESSIDs
11:22:33:44:55:66,2024-01-15 10:02:00,2024-01-15 10:07:00,-50,100,AA:BB:CC:DD:EE:01,
77:88:99:AA:BB:CC,2024-01-15 10:03:00,2024-01-15 10:08:00,-70,50,AA:BB:CC:DD:EE:02,
"""

    def test_refresh(self):
        """Test live parser refresh."""
        parser = AirodumpLiveParser()
        
        # Should return empty lists when no file set
        networks, clients = parser.refresh()
        assert networks == []
        assert clients == []

    def test_glob_finds_latest_csv(self, sample_csv):
        """AirodumpLiveParser.refresh should glob for the latest CSV file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir = Path(tmpdir)
            csv1 = tmpdir / "scan_wlan0_123-01.csv"
            csv2 = tmpdir / "scan_wlan0_123-02.csv"
            csv1.write_text(sample_csv)
            import time
            time.sleep(0.01)
            csv2.write_text(sample_csv)

            live = AirodumpLiveParser()
            live.set_output_file(csv1)
            networks, clients = live.refresh()

            assert len(networks) == 2


class TestHiddenEssidIdLength:
    """Test hidden ESSID ID-length detection and display formatting."""

    @pytest.fixture
    def parser(self):
        """Create a parser instance."""
        return AirodumpCSVParser()

    def test_visible_essid_with_valid_id_length(self):
        """Test 1: Visible ESSID with valid ID-length displays visible ESSID."""
        net = Network(
            bssid="AA:BB:CC:DD:EE:01",
            essid="HomeNetwork",
            channel=6,
            power=-42,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=11,  # length of "HomeNetwork"
        )
        assert net.display_essid == "HomeNetwork"
        assert net.essid == "HomeNetwork"

    def test_hidden_essid_with_id_length_5(self):
        """Test 2: Hidden ESSID with ID-length 5 displays <hidden:~5>."""
        net = Network(
            bssid="AA:BB:CC:DD:EE:02",
            essid="<hidden>",
            channel=11,
            power=-50,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=5,
        )
        assert net.display_essid == "<hidden:~5>"
        assert net.essid == "<hidden>"

    def test_hidden_essid_with_id_length_8(self):
        """Test 3: Hidden ESSID with ID-length 8 displays <hidden:~8>."""
        net = Network(
            bssid="AA:BB:CC:DD:EE:03",
            essid="<hidden>",
            channel=6,
            power=-60,
            encryption="WPA3",
            cipher="CCMP",
            auth="SAE",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=8,
        )
        assert net.display_essid == "<hidden:~8>"

    def test_hidden_essid_with_id_length_12(self):
        """Test 4: Hidden ESSID with ID-length 12 displays <hidden:~12>."""
        net = Network(
            bssid="AA:BB:CC:DD:EE:04",
            essid="<hidden>",
            channel=1,
            power=-70,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=12,
        )
        assert net.display_essid == "<hidden:~12>"

    def test_hidden_essid_with_id_length_0(self):
        """Test 5: Hidden ESSID with ID-length 0 displays <hidden:length unknown>."""
        net = Network(
            bssid="AA:BB:CC:DD:EE:05",
            essid="<hidden>",
            channel=6,
            power=-50,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=0,
        )
        assert net.display_essid == "<hidden:length unknown>"

    def test_hidden_essid_missing_id_length(self):
        """Test 6: Hidden ESSID with missing ID-length displays <hidden:length unknown>."""
        net = Network(
            bssid="AA:BB:CC:DD:EE:06",
            essid="<hidden>",
            channel=6,
            power=-50,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=None,
        )
        assert net.display_essid == "<hidden:length unknown>"

    def test_hidden_essid_malformed_id_length(self):
        """Test 7: Hidden ESSID with malformed ID-length displays <hidden:length unknown>."""
        # This is tested by parser behavior - if ID-length is non-numeric, it becomes None
        net = Network(
            bssid="AA:BB:CC:DD:EE:07",
            essid="<hidden>",
            channel=6,
            power=-50,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=None,  # malformed values become None in parser
        )
        assert net.display_essid == "<hidden:length unknown>"

    def test_multiple_hidden_networks_different_bssids_and_lengths(self):
        """Test 8: Multiple hidden networks with different BSSIDs render independently."""
        net1 = Network(
            bssid="AA:BB:CC:DD:EE:01",
            essid="<hidden>",
            channel=1,
            power=-50,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=5,
        )
        net2 = Network(
            bssid="AA:BB:CC:DD:EE:02",
            essid="<hidden>",
            channel=6,
            power=-60,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=8,
        )
        net3 = Network(
            bssid="AA:BB:CC:DD:EE:03",
            essid="<hidden>",
            channel=11,
            power=-70,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=0,
        )
        assert net1.display_essid == "<hidden:~5>"
        assert net2.display_essid == "<hidden:~8>"
        assert net3.display_essid == "<hidden:length unknown>"

    def test_csv_refresh_updates_id_length(self, parser):
        """Test 9: CSV refresh updating an existing network's length."""
        # Initial CSV with unknown length
        csv1 = """BSSID,First time seen,Last time seen,channel,Speed,Privacy,Cipher,Authentication,Power,# beacons,# IV,LAN IP,ID-length,ESSID,Key
AA:BB:CC:DD:EE:01,2024-01-15 10:00:00,2024-01-15 10:05:00,6,54,WPA2,CCMP,PSK,-42,100,0,192.168.1.1,,<hidden>,
"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(csv1)
            csv_path = Path(f.name)
        
        try:
            networks, _ = parser.parse_file(csv_path)
            net = networks[0]
            assert net.display_essid == "<hidden:length unknown>"
            assert net.id_length is None
            
            # Updated CSV with known length
            csv2 = """BSSID,First time seen,Last time seen,channel,Speed,Privacy,Cipher,Authentication,Power,# beacons,# IV,LAN IP,ID-length,ESSID,Key
AA:BB:CC:DD:EE:01,2024-01-15 10:00:00,2024-01-15 10:05:00,6,54,WPA2,CCMP,PSK,-42,100,0,192.168.1.1,8,<hidden>,
"""
            with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
                f.write(csv2)
                csv_path2 = Path(f.name)
            
            try:
                networks, _ = parser.parse_file(csv_path2)
                net = networks[0]
                assert net.display_essid == "<hidden:~8>"
                assert net.id_length == 8
            finally:
                csv_path2.unlink()
        finally:
            csv_path.unlink()

    def test_partial_csv_writes_handled_safely(self, parser):
        """Test 10: Partial CSV writes handled safely (missing ID-length field)."""
        # CSV with ID-length column but empty value for one row
        csv = """BSSID,First time seen,Last time seen,channel,Speed,Privacy,Cipher,Authentication,Power,# beacons,# IV,LAN IP,ID-length,ESSID,Key
AA:BB:CC:DD:EE:01,2024-01-15 10:00:00,2024-01-15 10:05:00,6,54,WPA2,CCMP,PSK,-42,100,0,192.168.1.1,,<hidden>,
AA:BB:CC:DD:EE:02,2024-01-15 10:01:00,2024-01-15 10:06:00,11,54,WPA3,CCMP,SAE,-61,50,0,192.168.1.1,10,<hidden>,
"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(csv)
            csv_path = Path(f.name)
        
        try:
            networks, _ = parser.parse_file(csv_path)
            assert len(networks) == 2
            # First network: empty ID-length -> unknown
            assert networks[0].display_essid == "<hidden:length unknown>"
            # Second network: ID-length=10 -> <hidden:~10>
            assert networks[1].display_essid == "<hidden:~10>"
        finally:
            csv_path.unlink()

    def test_visible_essid_rendering_unchanged(self):
        """Test 11: Visible ESSID rendering remains exactly as before."""
        net = Network(
            bssid="AA:BB:CC:DD:EE:01",
            essid="MyWiFi",
            channel=6,
            power=-42,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=6,
        )
        assert net.display_essid == "MyWiFi"
        
        # Also test with special characters
        net2 = Network(
            bssid="AA:BB:CC:DD:EE:02",
            essid="Home Network 5G",
            channel=36,
            power=-50,
            encryption="WPA3",
            cipher="CCMP",
            auth="SAE",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=15,
        )
        assert net2.display_essid == "Home Network 5G"

    def test_sta_count_and_pwr_unaffected(self, parser):
        """Test 12: STA counts and PWR updates remain unaffected by ID-length parsing."""
        csv = """BSSID,First time seen,Last time seen,channel,Speed,Privacy,Cipher,Authentication,Power,# beacons,# IV,LAN IP,ID-length,ESSID,Key
AA:BB:CC:DD:EE:01,2024-01-15 10:00:00,2024-01-15 10:05:00,6,54,WPA2,CCMP,PSK,-42,100,0,192.168.1.1,8,<hidden>,
AA:BB:CC:DD:EE:02,2024-01-15 10:01:00,2024-01-15 10:06:00,11,54,WPA3,CCMP,SAE,-61,50,0,192.168.1.1,10,HomeWiFi,
"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as f:
            f.write(csv)
            csv_path = Path(f.name)
        
        try:
            networks, _ = parser.parse_file(csv_path)
            # Both networks should have correct PWR values
            assert networks[0].power == -42
            assert networks[1].power == -61
            # STA counts start at 0 (populated from client section)
            assert networks[0].stations_count == 0
            assert networks[1].stations_count == 0
        finally:
            csv_path.unlink()

    def test_essid_length_extracted_from_essid_field(self):
        """Test that <length: N> in ESSID field is parsed and used when ID-length missing."""
        # Network created with <length: 5> in essid but no id_length
        net = Network(
            bssid="AA:BB:CC:DD:EE:01",
            essid="<length: 5>",
            channel=6,
            power=-42,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=None,
        )
        # __post_init__ should extract length from essid field
        assert net.id_length == 5
        assert net.essid == "<hidden>"
        assert net.display_essid == "<hidden:~5>"
        
        # Test <length: 0> -> unknown
        net2 = Network(
            bssid="AA:BB:CC:DD:EE:02",
            essid="<length: 0>",
            channel=6,
            power=-42,
            encryption="WPA2",
            cipher="CCMP",
            auth="PSK",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            id_length=None,
        )
        assert net2.id_length is None or net2.id_length == 0
        assert net2.essid == "<hidden>"
        assert net2.display_essid == "<hidden:length unknown>"

    def test_no_additional_scanning_process(self, parser):
        """Test 12: No additional scanning process or waiting introduced."""
        # This is a design verification - the parser only reads existing CSV files
        # No subprocess, no sleep, no thread waits, no additional airodump processes
        import inspect
        source = inspect.getsource(parser.parse_file)
        # Verify no process spawning or waiting
        assert "subprocess" not in source.lower()
        assert "popen" not in source.lower()
        assert "sleep" not in source.lower()
        assert "wait" not in source.lower()
        assert "threading" not in source.lower()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])