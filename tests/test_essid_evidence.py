"""Tests for passive ESSID evidence extraction and BSSID correlation."""

from datetime import datetime, timedelta

import pytest

scapy = pytest.importorskip("scapy.all")

from scapy.all import (  # noqa: E402
    Dot11,
    Dot11AssoReq,
    Dot11Beacon,
    Dot11Elt,
    Dot11ProbeReq,
    Dot11ProbeResp,
    Dot11ReassoReq,
    RadioTap,
)

from airstrike.core.essid_reveal import (  # noqa: E402
    Classification,
    EssidEvidenceEngine,
    EssidFinding,
    decode_ssid_bytes,
)
from airstrike.parsers.airodump_parser import Network  # noqa: E402


TARGET = "AA:BB:CC:DD:EE:01"
CLIENT = "11:22:33:44:55:66"
OTHER_BSSID = "99:88:77:66:55:44"
BROADCAST = "ff:ff:ff:ff:ff:ff"


class FakeClock:
    def __init__(self):
        self.current = datetime(2026, 1, 1, 12, 0, 0)

    def __call__(self):
        return self.current

    def advance(self, seconds):
        self.current += timedelta(seconds=seconds)


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def engine(clock):
    return EssidEvidenceEngine(
        target_bssid=TARGET,
        channel=6,
        advertised_id_length=5,
        clock=clock,
    )


# AP-centered mode: all probe requests from any client are candidates
def test_ap_centered_probe_requests_from_multiple_clients_are_candidates(engine):
    """In AP-centered mode, probe requests from any client are candidates."""
    client1 = "11:22:33:44:55:66"
    client2 = "AA:BB:CC:DD:EE:FF"
    
    finding1 = engine.process_packet(make_probe_request(client1, b"NetA"))
    finding2 = engine.process_packet(make_probe_request(client2, b"NetB"))
    
    assert finding1 is not None
    assert finding1.classification is Classification.CANDIDATE
    assert finding1.client_mac == client1
    
    assert finding2 is not None
    assert finding2.classification is Classification.CANDIDATE
    assert finding2.client_mac == client2
    
    candidates = {f.essid_display for f in engine.get_candidates()}
    assert candidates == {"NetA", "NetB"}
    clients = set(engine.get_clients_observed())
    assert clients == {client1, client2}


# ---------------------------------------------------------------------------
# Frame builders (real Scapy 802.11 management frames)
# ---------------------------------------------------------------------------

def make_beacon(bssid, ssid):
    return (
        RadioTap()
        / Dot11(type=0, subtype=8, addr1=BROADCAST, addr2=bssid, addr3=bssid)
        / Dot11Beacon()
        / Dot11Elt(ID=0, info=ssid)
    )


def make_probe_request(client, ssid, bssid=BROADCAST):
    return (
        RadioTap()
        / Dot11(type=0, subtype=4, addr1=BROADCAST, addr2=client, addr3=bssid)
        / Dot11ProbeReq()
        / Dot11Elt(ID=0, info=ssid)
    )


def make_probe_response(bssid, client, ssid):
    return (
        RadioTap()
        / Dot11(type=0, subtype=5, addr1=client, addr2=bssid, addr3=bssid)
        / Dot11ProbeResp()
        / Dot11Elt(ID=0, info=ssid)
    )


def make_assoc_request(client, bssid, ssid):
    return (
        RadioTap()
        / Dot11(type=0, subtype=0, addr1=bssid, addr2=client, addr3=bssid)
        / Dot11AssoReq()
        / Dot11Elt(ID=0, info=ssid)
    )


def make_reassoc_request(client, bssid, current_ap, ssid):
    return (
        RadioTap()
        / Dot11(type=0, subtype=2, addr1=bssid, addr2=client, addr3=current_ap)
        / Dot11ReassoReq()
        / Dot11Elt(ID=0, info=ssid)
    )


# ---------------------------------------------------------------------------
# 1-6: frame evidence
# ---------------------------------------------------------------------------

class TestFrameEvidence:
    def test_beacon_with_visible_essid_is_confirmed(self, engine):
        finding = engine.process_packet(make_beacon(TARGET, b"billy"))

        assert finding is not None
        assert finding.classification is Classification.CONFIRMED
        assert finding.essid_bytes == b"billy"
        assert finding.essid_display == "billy"
        assert finding.frame_type == "Beacon"
        assert finding.evidence_source == "passive-capture"
        assert finding.target_bssid == TARGET
        assert finding.observed_bssid == TARGET
        assert engine.get_passively_confirmed()

    def test_hidden_beacon_with_advertised_length_stays_unknown(self, engine):
        finding = engine.process_packet(make_beacon(TARGET, b""))

        assert finding is None
        assert engine.get_passively_confirmed() == []
        assert engine.get_candidates() == []
        assert engine.advertised_id_length == 5
        assert engine.frames_observed["Beacon"] == 1

    def test_probe_request_is_candidate_not_confirmation(self, engine):
        finding = engine.process_packet(make_probe_request(CLIENT, b"SomeOtherNet"))

        assert finding is not None
        assert finding.classification is Classification.CANDIDATE
        assert finding.frame_type == "Probe Request"
        assert finding.client_mac == CLIENT
        assert not engine.get_passively_confirmed()
        assert len(engine.get_candidates()) == 1

    def test_probe_response_from_target_is_confirmed(self, engine):
        finding = engine.process_packet(make_probe_response(TARGET, CLIENT, b"billy"))

        assert finding is not None
        assert finding.classification is Classification.CONFIRMED
        assert finding.frame_type == "Probe Response"
        assert finding.observed_bssid == TARGET
        assert finding.client_mac == CLIENT

    def test_association_request_to_target_is_confirmed(self, engine):
        finding = engine.process_packet(make_assoc_request(CLIENT, TARGET, b"billy"))

        assert finding is not None
        assert finding.classification is Classification.CONFIRMED
        assert finding.frame_type == "Association Request"
        assert finding.observed_bssid == TARGET
        assert finding.client_mac == CLIENT

    def test_reassociation_request_to_target_is_confirmed(self, engine):
        finding = engine.process_packet(
            make_reassoc_request(CLIENT, TARGET, OTHER_BSSID, b"billy")
        )

        assert finding is not None
        assert finding.classification is Classification.CONFIRMED
        assert finding.frame_type == "Reassociation Request"
        assert finding.observed_bssid == TARGET


# ---------------------------------------------------------------------------
# 7-12: correlation, dedupe, randomized MACs, Unicode, malformed frames
# ---------------------------------------------------------------------------

class TestCorrelation:
    def test_uncorrelated_probe_requests_remain_candidates(self, engine):
        engine.process_packet(make_probe_request(CLIENT, b"NeighbourNet"))
        # Probe response from a different AP must not confirm the target.
        other = engine.process_packet(
            make_probe_response(OTHER_BSSID, CLIENT, b"NeighbourNet")
        )

        assert other is None
        assert not engine.get_passively_confirmed()
        candidates = engine.get_candidates()
        assert len(candidates) == 1
        assert candidates[0].observed_bssid == BROADCAST.upper()

    def test_reassociation_away_from_target_is_not_confirmed(self, engine):
        # addr1 is the new AP, addr3 is the current AP (the target). The SSID
        # belongs to the new AP and must not be confirmed against the target.
        finding = engine.process_packet(
            make_reassoc_request(CLIENT, OTHER_BSSID, TARGET, b"NeighbourNet")
        )

        assert finding is not None
        assert finding.classification is Classification.CANDIDATE
        assert finding.observed_bssid == OTHER_BSSID
        assert not engine.get_passively_confirmed()

    def test_multiple_hidden_aps_same_channel_stay_independent(self, engine):
        # Other AP advertises a visible SSID on the same channel.
        assert engine.process_packet(make_beacon(OTHER_BSSID, b"OtherAP")) is None
        # Target AP beacon is hidden (empty SSID).
        assert engine.process_packet(make_beacon(TARGET, b"")) is None
        # Client associating to the other AP is a candidate, not target proof.
        finding = engine.process_packet(
            make_assoc_request(CLIENT, OTHER_BSSID, b"OtherAP")
        )

        assert finding is not None
        assert finding.classification is Classification.CANDIDATE
        assert finding.observed_bssid == OTHER_BSSID
        assert not engine.get_passively_confirmed()

    def test_duplicate_evidence_is_merged(self, engine, clock):
        engine.process_packet(make_beacon(TARGET, b"billy"))
        first = engine.get_passively_confirmed()[0]
        first_seen = first.first_seen

        clock.advance(2)
        engine.process_packet(make_beacon(TARGET, b"billy"))
        engine.process_packet(make_beacon(TARGET, b"billy"))

        findings = engine.get_passively_confirmed()
        assert len(findings) == 1
        finding = findings[0]
        assert finding.evidence_count == 3
        assert finding.first_seen == first_seen
        assert finding.last_seen == clock()

    def test_randomized_client_mac_is_candidate_only(self, engine):
        randomized = "02:AA:BB:CC:DD:EE"
        finding = engine.process_packet(make_probe_request(randomized, b"billy"))

        assert finding is not None
        assert finding.classification is Classification.CANDIDATE
        assert finding.client_randomized is True
        assert "randomized" in finding.confidence.lower()
        assert not engine.get_passively_confirmed()

    def test_unicode_essid_uses_byte_length(self, engine):
        # "Café" is 5 UTF-8 bytes but 4 Unicode characters.
        finding = engine.process_packet(make_probe_request(CLIENT, b"Caf\xc3\xa9"))

        assert finding is not None
        assert finding.essid_bytes == b"Caf\xc3\xa9"
        assert finding.essid_length == 5
        assert len("Café") == 4
        assert finding.essid_display == "Café"
        assert finding.length_matches_advertised is True
        assert "Byte length 5 matches" in finding.confidence
        assert finding.classification is Classification.CANDIDATE

    def test_malformed_and_incomplete_frames_are_safe(self, engine):
        malformed_inputs = [
            b"",
            b"\x00",
            b"\x80\x00\x00\x00",
            Dot11(type=0, subtype=8),  # no addresses, no SSID
            Dot11(type=0, subtype=4) / scapy.Raw(b"\x00"),  # truncated IE
            Dot11(type=0, subtype=4) / scapy.Raw(b"\x00\x20abc"),  # overlong IE
        ]
        for packet in malformed_inputs:
            engine.process_packet(packet)  # must never raise

        # The overlong IE contains an SSID element with truncated bytes; it is
        # either ignored or recorded as a candidate, but never confirmed.
        assert not engine.get_passively_confirmed()

    def test_decode_ssid_bytes_escapes_control_characters(self):
        assert decode_ssid_bytes(b"normal") == "normal"
        assert "\\x00" in decode_ssid_bytes(b"evil\x00name")
        assert decode_ssid_bytes(b"Caf\xc3\xa9") == "Café"


class TestFindingModel:
    def test_finding_key_is_tied_to_target_and_evidence(self):
        now = datetime(2026, 1, 1)
        finding = EssidFinding(
            essid_bytes=b"abc",
            essid_display="abc",
            target_bssid=TARGET,
            observed_bssid=TARGET,
            client_mac=CLIENT,
            frame_type="Beacon",
            evidence_source="passive-capture",
            classification=Classification.CONFIRMED,
            first_seen=now,
            last_seen=now,
            advertised_id_length=3,
            confidence="test",
        )
        assert finding.key[0] == TARGET
        assert finding.essid_length == 3
        assert finding.length_matches_advertised is True
        assert not finding.is_administrator_verified

    def test_administrator_verification_is_distinct_from_passive(self, engine):
        finding = engine.add_administrator_verification("RouterConfiguredSSID")

        assert finding.is_administrator_verified
        assert finding.verification_method == "administrator-assisted"
        assert finding.evidence_source == "router-configuration"
        assert finding.classification is Classification.CONFIRMED
        assert engine.get_passively_confirmed() == []
        assert engine.get_administrator_verified()
        assert "NOT recovered from wireless frames" in finding.confidence

    def test_administrator_verification_validates_ssid(self, engine):
        with pytest.raises(ValueError):
            engine.add_administrator_verification("")
        with pytest.raises(ValueError):
            engine.add_administrator_verification("x" * 33)
        # 32 bytes is the 802.11 maximum and is accepted.
        finding = engine.add_administrator_verification("x" * 32)
        assert finding.essid_length == 32

    def test_ap_centered_association_requests_from_any_client_confirmed(self, engine):
        """In AP-centered mode, association requests to target AP from any client are confirmed."""
        client1 = "11:22:33:44:55:66"
        client2 = "AA:BB:CC:DD:EE:FF"
        
        finding1 = engine.process_packet(make_assoc_request(client1, TARGET, b"TargetNet"))
        finding2 = engine.process_packet(make_assoc_request(client2, TARGET, b"TargetNet"))
        
        assert finding1 is not None
        assert finding1.classification is Classification.CONFIRMED
        assert finding1.client_mac == client1
        
        assert finding2 is not None
        assert finding2.classification is Classification.CONFIRMED
        assert finding2.client_mac == client2
        
        confirmed = engine.get_passively_confirmed()
        # Each client's association request creates a separate finding (different client_mac in key)
        assert len(confirmed) == 2
        assert {f.essid_display for f in confirmed} == {"TargetNet"}

    def test_network_is_hidden_property(self):
        now = datetime(2026, 1, 1)
        hidden = Network(
            bssid=TARGET, essid="<hidden>", channel=6, power=-40,
            encryption="WPA2", cipher="CCMP", auth="PSK",
            first_seen=now, last_seen=now, id_length=5,
        )
        visible = Network(
            bssid=TARGET, essid="billy", channel=6, power=-40,
            encryption="WPA2", cipher="CCMP", auth="PSK",
            first_seen=now, last_seen=now, id_length=5,
        )
        assert hidden.is_hidden is True
        assert hidden.display_essid == "<hidden:~5>"
        assert visible.is_hidden is False
