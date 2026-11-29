"""Tests for the hybrid ESSID discovery workflow (Part B)."""

from datetime import datetime, timedelta

import pytest

scapy = pytest.importorskip("scapy.all")

from scapy.all import Dot11, Dot11AssoReq, Dot11Beacon, Dot11Elt, Dot11ProbeReq, RadioTap  # noqa: E402

from airstrike.core.essid_reveal import (  # noqa: E402
    DEFAULT_OBSERVATION_SECONDS,
    ESSID_FOLLOWUP_OPTIONS,
    EXTENDED_OBSERVATION_SECONDS,
    FOLLOWUP_DURATIONS,
    LONG_OBSERVATION_SECONDS,
    Classification,
    EssidRevealManager,
)
from airstrike.parsers.airodump_parser import Network  # noqa: E402


TARGET = "AA:BB:CC:DD:EE:01"
CLIENT = "11:22:33:44:55:66"
OTHER_CLIENT = "AA:AA:AA:AA:AA:AA"
BROADCAST = "ff:ff:ff:ff:ff:ff"


class FakeTime:
    def __init__(self):
        self.t = 0.0
        self._now = datetime(2026, 1, 1, 12, 0, 0)
        self.sleep_calls = 0

    def monotonic(self):
        return self.t

    def sleep(self, seconds):
        self.sleep_calls += 1
        self.t += seconds
        self._now += timedelta(seconds=seconds)

    def now(self):
        return self._now


class FakeCapture:
    def __init__(self):
        self.running = False
        self.started = 0
        self.stopped = 0

    def start(self):
        self.started += 1
        self.running = True
        return True, "fake capture started"

    def stop(self):
        self.stopped += 1
        self.running = False

    def is_running(self):
        return self.running


def make_network(id_length=5):
    now = datetime(2026, 1, 1, 12, 0, 0)
    return Network(
        bssid=TARGET,
        essid="<hidden>",
        channel=6,
        power=-42,
        encryption="WPA2",
        cipher="CCMP",
        auth="PSK",
        first_seen=now,
        last_seen=now,
        id_length=id_length,
    )


def make_manager(faketime, capture=None):
    capture = capture or FakeCapture()
    return EssidRevealManager(
        make_network(),
        capture_factory=lambda iface, engine: capture,
        sleep_fn=faketime.sleep,
        monotonic=faketime.monotonic,
        clock=faketime.now,
    )


def make_beacon(bssid, ssid):
    return (
        RadioTap()
        / Dot11(type=0, subtype=8, addr1=BROADCAST, addr2=bssid, addr3=bssid)
        / Dot11Beacon()
        / Dot11Elt(ID=0, info=ssid)
    )


def make_probe_request(client, ssid):
    return (
        RadioTap()
        / Dot11(type=0, subtype=4, addr1=BROADCAST, addr2=client, addr3=BROADCAST)
        / Dot11ProbeReq()
        / Dot11Elt(ID=0, info=ssid)
    )


def make_assoc_request(client, bssid, ssid):
    return (
        RadioTap()
        / Dot11(type=0, subtype=0, addr1=bssid, addr2=client, addr3=bssid)
        / Dot11AssoReq()
        / Dot11Elt(ID=0, info=ssid)
    )


# ---------------------------------------------------------------------------
# 13-18: observation windows and extension options
# ---------------------------------------------------------------------------

class TestObservationWorkflow:
    def test_default_observation_is_15_seconds(self):
        assert DEFAULT_OBSERVATION_SECONDS == 15
        assert FOLLOWUP_DURATIONS[1] == 15

    def test_default_observation_runs_for_requested_duration(self):
        time = FakeTime()
        manager = make_manager(time)
        period = manager.observe(DEFAULT_OBSERVATION_SECONDS)

        assert period.requested_seconds == 15
        assert 15.0 <= period.observed_seconds <= 15.25
        assert period.stopped_by_user is False
        assert len(manager.observation_periods) == 1

    def test_user_can_stop_observation_via_stop_event(self):
        time = FakeTime()
        manager = make_manager(time)
        stop = __import__("threading").Event()

        original_sleep = time.sleep

        def sleep_and_stop(seconds):
            original_sleep(seconds)
            if time.sleep_calls >= 2:
                stop.set()

        manager._sleep = sleep_and_stop
        period = manager.observe(15, stop_event=stop)

        assert period.stopped_by_user is True
        assert period.observed_seconds < 15

    def test_ctrl_c_stops_observation_not_application(self):
        time = FakeTime()
        manager = make_manager(time)

        def interrupting_sleep(seconds):
            raise KeyboardInterrupt

        manager._sleep = interrupting_sleep
        period = manager.observe(15)

        assert period.stopped_by_user is True
        assert period.requested_seconds == 15

    def test_repeat_15_second_observation(self):
        time = FakeTime()
        manager = make_manager(time)

        first = manager.observe(FOLLOWUP_DURATIONS[1])
        second = manager.observe(FOLLOWUP_DURATIONS[1])

        assert first.requested_seconds == 15
        assert second.requested_seconds == 15
        assert len(manager.observation_periods) == 2

    def test_60_second_extension(self):
        assert FOLLOWUP_DURATIONS[2] == EXTENDED_OBSERVATION_SECONDS == 60
        time = FakeTime()
        manager = make_manager(time)
        period = manager.observe(FOLLOWUP_DURATIONS[2])
        assert period.requested_seconds == 60
        assert period.observed_seconds >= 60

    def test_three_minute_extension(self):
        assert FOLLOWUP_DURATIONS[3] == LONG_OBSERVATION_SECONDS == 180
        time = FakeTime()
        manager = make_manager(time)
        period = manager.observe(FOLLOWUP_DURATIONS[3])
        assert period.requested_seconds == 180
        assert period.observed_seconds >= 180

    def test_continuous_monitoring_until_stopped(self):
        assert FOLLOWUP_DURATIONS[4] is None
        time = FakeTime()
        manager = make_manager(time)

        calls = {"n": 0}
        original_sleep = time.sleep

        def sleep_for_a_while(seconds):
            original_sleep(seconds)
            calls["n"] += 1
            if calls["n"] >= 3:
                raise KeyboardInterrupt

        time.sleep = sleep_for_a_while
        manager._sleep = sleep_for_a_while
        period = manager.observe(None)

        assert period.requested_seconds is None
        assert period.continuous is True
        assert period.stopped_by_user is True

    def test_continuous_observation_stops_on_confirmed_essid(self):
        """Option 8: continuous observation stops when ESSID is confirmed."""
        time = FakeTime()
        manager = make_manager(time)

        calls = {"n": 0}
        original_sleep = time.sleep

        def sleep_until_confirmed(seconds):
            original_sleep(seconds)
            calls["n"] += 1
            if calls["n"] >= 1:
                # Simulate ESSID being found during observation
                manager.engine.process_packet(make_beacon(TARGET, b"FoundIt"))

        time.sleep = sleep_until_confirmed
        manager._sleep = sleep_until_confirmed

        period = manager.observe(None, stop_on_confirmed=True)

        assert period.requested_seconds is None
        assert period.continuous is True
        assert period.stopped_by_user is False  # Stopped by confirmation, not user
        assert manager.engine.has_passive_confirmation()

    def test_all_eight_followup_options_are_present(self):
        assert len(ESSID_FOLLOWUP_OPTIONS) == 8
        labels = [label for _, label, _ in ESSID_FOLLOWUP_OPTIONS]
        assert any("15 seconds" in label for label in labels)
        assert any("60 seconds" in label for label in labels)
        assert any("3 minutes" in label for label in labels)
        assert any("Continuous observation until stopped" in label for label in labels)
        assert any("Administrator" in label for label in labels)
        assert any("report" in label.lower() for label in labels)
        assert any("Deauthenticate" in label for label in labels)
        assert any("until ESSID found" in label for label in labels)


# ---------------------------------------------------------------------------
# 19-23: verification, preservation, modes, unknown result
# ---------------------------------------------------------------------------

class TestDiscoveryOutcomes:
    def test_router_assisted_manual_verification(self):
        time = FakeTime()
        manager = make_manager(time)
        manager.observe(0.01)
        finding = manager.engine.add_administrator_verification("RouterSSID")

        assert finding.is_administrator_verified
        assert finding.verification_method == "administrator-assisted"
        report = manager.build_report()
        assert report.confirmed == []
        assert report.administrator_verified
        assert report.status == "ADMINISTRATOR VERIFIED"
        assert "not a wireless-frame recovery" in report.status_explanation.lower()

    def test_findings_are_preserved_between_observation_periods(self):
        time = FakeTime()
        manager = make_manager(time)

        manager.engine.process_packet(make_beacon(TARGET, b"billy"))
        manager.engine.process_packet(make_probe_request(CLIENT, b"GuestNet"))
        manager.observe(15)

        # Second observation period: duplicate beacon + new probe request.
        manager.observe(60)
        manager.engine.process_packet(make_beacon(TARGET, b"billy"))
        manager.engine.process_packet(make_probe_request(CLIENT, b"Neighbour"))

        assert manager.engine.has_passive_confirmation()
        candidates = {f.essid_display for f in manager.engine.get_candidates()}
        assert candidates == {"GuestNet", "Neighbour"}
        beacon = manager.engine.get_passively_confirmed()[0]
        assert beacon.evidence_count == 2
        assert len(manager.observation_periods) == 2

    def test_ap_centered_discovery_includes_all_clients(self):
        """AP-centered mode examines evidence from all associated clients."""
        time = FakeTime()
        manager = make_manager(time)

        manager.engine.process_packet(make_probe_request(CLIENT, b"NetA"))
        manager.engine.process_packet(make_probe_request(OTHER_CLIENT, b"NetB"))

        candidates = {f.essid_display for f in manager.engine.get_candidates()}
        assert candidates == {"NetA", "NetB"}
        clients = set(manager.engine.get_clients_observed())
        assert clients == {CLIENT, OTHER_CLIENT}

    def test_ap_centered_association_requests_from_any_client_confirmed(self):
        """AP-centered mode confirms association requests to target from any client."""
        time = FakeTime()
        manager = make_manager(time)

        manager.engine.process_packet(make_assoc_request(CLIENT, TARGET, b"TargetNet"))
        manager.engine.process_packet(make_assoc_request(OTHER_CLIENT, TARGET, b"TargetNet"))

        confirmed = manager.engine.get_passively_confirmed()
        # Each client's association request creates a separate finding (different client_mac in key)
        assert len(confirmed) == 2
        assert {f.essid_display for f in confirmed} == {"TargetNet"}

    def test_unknown_result_when_no_evidence_exists(self):
        time = FakeTime()
        manager = make_manager(time)
        manager.observe(15)

        report = manager.build_report()
        assert report.status == "UNKNOWN (no reliable ESSID evidence)"
        assert report.confirmed == []
        assert report.candidates == []
        assert report.administrator_verified == []
        assert "Unknown" in report.to_markdown() or "UNKNOWN" in report.to_markdown()

    def test_capture_session_is_reused_and_stopped(self):
        time = FakeTime()
        capture = FakeCapture()
        manager = make_manager(time, capture=capture)

        ok, _ = manager.start_capture("wlan0mon")
        assert ok
        ok, _ = manager.start_capture("wlan0mon")
        assert ok
        assert capture.started == 1  # extended, not restarted

        manager.stop_capture()
        assert capture.stopped == 1
        assert not manager.is_capturing()


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

class TestEssidReport:
    def test_report_distinguishes_all_evidence_classes(self, tmp_path):
        time = FakeTime()
        manager = make_manager(time)
        manager.observe(15)

        manager.engine.process_packet(make_beacon(TARGET, b"billy"))
        manager.engine.process_packet(make_probe_request(CLIENT, b"GuestNet"))
        manager.engine.add_administrator_verification("AdminSSID")

        report = manager.build_report()
        markdown = report.to_markdown()

        assert "Confirmed ESSIDs (passively observed)" in markdown
        assert "Candidate ESSIDs (NOT confirmed)" in markdown
        assert "Administrator-verified (not recovered from frames)" in markdown
        assert "billy" in markdown
        assert "GuestNet" in markdown
        assert "AdminSSID" in markdown
        assert "must not be reported as a recovered ESSID" in markdown

        path = report.save(tmp_path)
        assert path.exists()
        assert path.read_text(encoding="utf-8") == markdown

    def test_report_contains_target_timing_and_limitations(self):
        time = FakeTime()
        manager = make_manager(time)
        manager.observe(15)
        manager.observe(60)
        report = manager.build_report()

        markdown = report.to_markdown()
        assert TARGET in markdown
        assert "Channel | 6" in markdown
        assert "Advertised ID-length | ~5" in markdown
        assert "Total observation:" in markdown
        assert "Capture limitations" in markdown
        assert "no probe requests" in markdown.lower()
        assert "UNKNOWN" in markdown

    def test_report_candidates_only_status_is_not_recovered(self):
        time = FakeTime()
        manager = make_manager(time)
        manager.engine.process_packet(make_probe_request(CLIENT, b"MaybeThis"))

        report = manager.build_report()
        assert report.status == "CANDIDATES ONLY (not confirmed)"
        assert "not confirmed" in report.status_explanation.lower()
        assert "MaybeThis" in report.to_markdown()
        assert "RECOVERED" not in report.status
