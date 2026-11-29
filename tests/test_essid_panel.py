"""Tests for the dedicated ESSID reveal Rich panel and follow-up controls."""

import io
from datetime import datetime

import pytest

scapy = pytest.importorskip("scapy.all")

from scapy.all import Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeReq, RadioTap  # noqa: E402

from rich.console import Console  # noqa: E402

from airstrike.core.essid_reveal import (  # noqa: E402
    EssidRevealManager,
    FOLLOWUP_DURATIONS,
)
from airstrike.parsers.airodump_parser import Client, Network  # noqa: E402
from airstrike.ui.essid_panel import EssidRevealPanel, _classification_text  # noqa: E402


TARGET = "AA:BB:CC:DD:EE:01"
CLIENT = "11:22:33:44:55:66"
BROADCAST = "ff:ff:ff:ff:ff:ff"


def make_network():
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
        id_length=5,
    )


def make_client(client_id=1, bssid=TARGET):
    now = datetime(2026, 1, 1, 12, 0, 0)
    return Client(
        station_mac=CLIENT,
        bssid=bssid,
        power=-50,
        packets=10,
        first_seen=now,
        last_seen=now,
        client_id=client_id,
    )


def make_manager():
    return EssidRevealManager(
        make_network(),
        sleep_fn=lambda seconds: None,
        monotonic=lambda: 0.0,
        clock=lambda: datetime(2026, 1, 1, 12, 0, 0),
    )


def make_beacon(ssid):
    return (
        RadioTap()
        / Dot11(type=0, subtype=8, addr1=BROADCAST, addr2=TARGET, addr3=TARGET)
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


def make_panel():
    stream = io.StringIO()
    console = Console(file=stream, width=180, force_terminal=False, color_system=None)
    return EssidRevealPanel(console), stream


# ---------------------------------------------------------------------------
# Target / evidence rendering
# ---------------------------------------------------------------------------

class TestPanelRendering:
    def test_intro_states_passive_and_active_and_target(self):
        panel, stream = make_panel()

        panel.show_intro(make_network())
        text = stream.getvalue()

        assert "PASSIVE + ACTIVE DISCOVERY" in text
        assert "deauthentication" in text.lower()
        assert "AP-CENTERED" in text
        assert TARGET in text

    def test_intro_mentions_ap_centered_discovery(self):
        panel, stream = make_panel()

        panel.show_intro(make_network())
        text = stream.getvalue()

        assert "AP-centered discovery" in text
        assert "all clients associated" in text

    def test_target_panel_shows_target_information(self):
        panel, stream = make_panel()
        manager = make_manager()

        panel.console.print(panel.build_target_panel(manager, 15))
        text = stream.getvalue()

        assert TARGET in text
        assert "~5" in text
        assert "STOPPED" in text
        assert "15 seconds" in text
        assert "AP-CENTERED" in text

    def test_empty_findings_table_reports_unknown(self):
        panel, stream = make_panel()

        panel.console.print(panel.build_findings_table(make_manager().engine))
        text = stream.getvalue()

        assert "UNKNOWN" in text
        assert "No sufficiently reliable ESSID evidence" in text

    def test_findings_table_distinguishes_confirmed_candidate_and_admin(self):
        panel, stream = make_panel()
        manager = make_manager()

        manager.engine.process_packet(make_beacon(b"billy"))
        manager.engine.process_packet(make_probe_request(CLIENT, b"GuestNet"))
        manager.engine.add_administrator_verification("AdminSSID")

        panel.console.print(panel.build_findings_table(manager.engine))
        text = stream.getvalue()

        assert "billy" in text
        assert "GuestNet" in text
        assert "AdminSSID" in text
        assert "CONFIRMED" in text
        assert "CANDIDATE" in text

        # The narrow CLASS column may visually truncate the admin marker, so
        # verify the classification label itself distinguishes admin evidence.
        admin_finding = manager.engine.get_administrator_verified()[0]
        assert _classification_text(admin_finding).plain == "CONFIRMED (admin)"

    def test_status_panel_shows_live_counts(self):
        panel, stream = make_panel()
        manager = make_manager()

        manager.engine.process_packet(make_beacon(b"billy"))
        manager.engine.process_packet(make_probe_request(CLIENT, b"GuestNet"))
        manager.engine.add_administrator_verification("AdminSSID")

        panel.console.print(
            panel.build_status_panel(manager, remaining=12.5, elapsed=2.5, capturing=False)
        )
        text = stream.getvalue()

        assert "2.5s" in text
        assert "12 seconds" in text
        assert "Confirmed" in text and "1" in text
        assert "Candidates" in text
        assert "Admin verified" in text
        assert "STOPPED" in text

    def test_render_once_includes_controls(self):
        panel, stream = make_panel()
        manager = make_manager()

        panel.render_once(manager, remaining=15, elapsed=0, capturing=False)
        text = stream.getvalue()

        assert "ESSID REVEAL" in text
        assert "Ctrl+C = stop observation early" in text
        assert "no packets are transmitted" in text


# ---------------------------------------------------------------------------
# Follow-up controls / router verification
# ---------------------------------------------------------------------------

class TestPanelControls:
    @pytest.mark.parametrize("key", ["1", "2", "3", "4", "5", "6"])
    def test_followup_menu_accepts_every_documented_option(self, monkeypatch, key):
        panel, _ = make_panel()
        monkeypatch.setattr(
            "airstrike.ui.essid_panel.Prompt.ask", lambda *a, **k: key
        )

        assert panel.show_followup_menu() == key

    def test_followup_menu_offers_all_six_actions_and_details(self, monkeypatch):
        panel, stream = make_panel()
        monkeypatch.setattr(
            "airstrike.ui.essid_panel.Prompt.ask", lambda *a, **k: "6"
        )

        result = panel.show_followup_menu()
        text = stream.getvalue()

        assert result == "6"
        assert "another 15 seconds" in text
        assert "60 seconds" in text
        assert "3 minutes" in text
        assert "Continuous" in text
        assert "Administrator" in text
        assert "Finish" in text
        assert "View evidence details" in text
        assert "Switch network-wide" not in text

    def test_followup_durations_cover_all_timed_options(self):
        assert FOLLOWUP_DURATIONS[1] == 15
        assert FOLLOWUP_DURATIONS[2] == 60
        assert FOLLOWUP_DURATIONS[3] == 180
        assert FOLLOWUP_DURATIONS[4] is None

    def test_controls_footer_matches_actual_menu_keys(self):
        panel, stream = make_panel()

        panel.print_controls()
        text = stream.getvalue()

        assert "5 = router verification" in text
        assert "6 = finish and report" in text
        assert "m = switch mode" not in text
        assert "r = router" not in text
        assert "q = finish" not in text

    def test_router_essid_accepts_valid_value(self, monkeypatch):
        panel, _ = make_panel()
        monkeypatch.setattr(
            "airstrike.ui.essid_panel.Prompt.ask", lambda *a, **k: "RouterSSID"
        )

        assert panel.ask_router_essid() == "RouterSSID"

    def test_router_essid_rejects_overlong_utf8_and_can_cancel(self, monkeypatch):
        panel, stream = make_panel()
        answers = iter(["é" * 17, ""])  # 34 UTF-8 bytes, then cancel
        monkeypatch.setattr(
            "airstrike.ui.essid_panel.Prompt.ask", lambda *a, **k: next(answers)
        )

        assert panel.ask_router_essid() is None
        assert "34 bytes" in stream.getvalue()
        assert "maximum" in stream.getvalue()

    def test_router_essid_accepts_32_utf8_bytes(self, monkeypatch):
        panel, _ = make_panel()
        monkeypatch.setattr(
            "airstrike.ui.essid_panel.Prompt.ask", lambda *a, **k: "é" * 16
        )

        assert panel.ask_router_essid() == "é" * 16


# ---------------------------------------------------------------------------
# Report rendering
# ---------------------------------------------------------------------------

class TestReportRendering:
    def test_report_distinguishes_administrator_verified_from_frames(self):
        panel, stream = make_panel()
        manager = make_manager()
        manager.engine.add_administrator_verification("AdminSSID")

        panel.show_report(manager.build_report())
        text = stream.getvalue()

        assert "ADMINISTRATOR VERIFIED" in text
        assert "not a wireless-frame recovery" in text.lower()
        assert "AdminSSID" in text

    def test_report_does_not_present_candidates_as_recovered(self):
        panel, stream = make_panel()
        manager = make_manager()
        manager.engine.process_packet(make_probe_request(CLIENT, b"MaybeNet"))

        panel.show_report(manager.build_report())
        text = stream.getvalue()

        assert "CANDIDATES ONLY" in text
        assert "MaybeNet" in text
        assert "RECOVERED" not in text
