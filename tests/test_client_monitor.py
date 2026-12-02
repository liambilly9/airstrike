"""Tests for client classification and state tracking (ClientMonitor)."""

from datetime import datetime

import pytest

from airstrike.core.client_monitor import (
    ClientMonitor,
    MonitoredClient,
    STATUS_PROTECTED,
    STATUS_UNAPPROVED,
    STATUS_TARGET,
    STATUS_APPROVED,
    STATUS_OFFLINE,
)
from airstrike.parsers.airodump_parser import Client


AP_BSSID = "AA:BB:CC:DD:EE:FF"
CLIENT_A = "11:22:33:44:55:66"
CLIENT_B = "22:33:44:55:66:77"
CLIENT_C = "33:44:55:66:77:88"
NOW = 1000.0


def make_client(station_mac, bssid=AP_BSSID, packets=10, last_seen=None):
    return Client(
        station_mac=station_mac,
        bssid=bssid,
        power=-50,
        packets=packets,
        first_seen=datetime(2026, 1, 1, 12, 0, 0),
        last_seen=last_seen or datetime(2026, 1, 1, 12, 0, 0),
    )


def by_mac(entries):
    return {e.client.station_mac.upper(): e for e in entries}


# ---------------------------------------------------------------------------
# Protect mode
# ---------------------------------------------------------------------------

class TestProtectMode:
    def test_protected_mac_classified_protected(self):
        monitor = ClientMonitor("protect", [CLIENT_A])
        entries = by_mac(monitor.update([make_client(CLIENT_A)], now=NOW))
        assert entries[CLIENT_A].status == STATUS_PROTECTED

    def test_other_clients_unapproved(self):
        monitor = ClientMonitor("protect", [CLIENT_A])
        entries = by_mac(monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW))
        assert entries[CLIENT_A].status == STATUS_PROTECTED
        assert entries[CLIENT_B].status == STATUS_UNAPPROVED

    def test_multiple_protected_macs(self):
        monitor = ClientMonitor("protect", [CLIENT_A, CLIENT_B])
        entries = by_mac(monitor.update(
            [make_client(CLIENT_A), make_client(CLIENT_B), make_client(CLIENT_C)], now=NOW))
        assert entries[CLIENT_A].status == STATUS_PROTECTED
        assert entries[CLIENT_B].status == STATUS_PROTECTED
        assert entries[CLIENT_C].status == STATUS_UNAPPROVED

    def test_new_client_classified_unapproved(self):
        monitor = ClientMonitor("protect", [CLIENT_A])
        monitor.update([make_client(CLIENT_A)], now=NOW)
        entries = by_mac(monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW + 5))
        assert entries[CLIENT_B].status == STATUS_UNAPPROVED

    def test_protected_stays_protected_on_rediscovery(self):
        monitor = ClientMonitor("protect", [CLIENT_A])
        monitor.update([make_client(CLIENT_A)], now=NOW)
        entries = by_mac(monitor.update([make_client(CLIENT_A)], now=NOW + 5))
        assert entries[CLIENT_A].status == STATUS_PROTECTED

    def test_lowercase_protected_mac_matches(self):
        monitor = ClientMonitor("protect", [CLIENT_A.lower()])
        entries = by_mac(monitor.update([make_client(CLIENT_A)], now=NOW))
        assert entries[CLIENT_A].status == STATUS_PROTECTED


# ---------------------------------------------------------------------------
# Deauth / target-selection mode
# ---------------------------------------------------------------------------

class TestDeauthMode:
    def test_target_mac_classified_target(self):
        monitor = ClientMonitor("deauth", [CLIENT_A])
        entries = by_mac(monitor.update([make_client(CLIENT_A)], now=NOW))
        assert entries[CLIENT_A].status == STATUS_TARGET

    def test_other_clients_approved(self):
        monitor = ClientMonitor("deauth", [CLIENT_A])
        entries = by_mac(monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW))
        assert entries[CLIENT_A].status == STATUS_TARGET
        assert entries[CLIENT_B].status == STATUS_APPROVED

    def test_multiple_target_macs(self):
        monitor = ClientMonitor("deauth", [CLIENT_A, CLIENT_B])
        entries = by_mac(monitor.update(
            [make_client(CLIENT_A), make_client(CLIENT_B), make_client(CLIENT_C)], now=NOW))
        assert entries[CLIENT_A].status == STATUS_TARGET
        assert entries[CLIENT_B].status == STATUS_TARGET
        assert entries[CLIENT_C].status == STATUS_APPROVED

    def test_new_client_classified_approved(self):
        monitor = ClientMonitor("deauth", [CLIENT_A])
        monitor.update([make_client(CLIENT_A)], now=NOW)
        entries = by_mac(monitor.update([make_client(CLIENT_A), make_client(CLIENT_C)], now=NOW + 5))
        assert entries[CLIENT_C].status == STATUS_APPROVED

    def test_target_stays_target_on_rediscovery(self):
        monitor = ClientMonitor("deauth", [CLIENT_A])
        monitor.update([make_client(CLIENT_A)], now=NOW)
        entries = by_mac(monitor.update([make_client(CLIENT_A)], now=NOW + 5))
        assert entries[CLIENT_A].status == STATUS_TARGET

    def test_get_target_macs(self):
        monitor = ClientMonitor("deauth", [CLIENT_A, CLIENT_B])
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B), make_client(CLIENT_C)], now=NOW)
        assert set(monitor.get_target_macs()) == {CLIENT_A, CLIENT_B}


# ---------------------------------------------------------------------------
# All-clients monitoring mode
# ---------------------------------------------------------------------------

class TestAllClientsMode:
    def test_all_clients_unapproved(self):
        monitor = ClientMonitor("all")
        entries = by_mac(monitor.update(
            [make_client(CLIENT_A), make_client(CLIENT_B), make_client(CLIENT_C)], now=NOW))
        assert all(e.status == STATUS_UNAPPROVED for e in entries.values())

    def test_new_clients_unapproved(self):
        monitor = ClientMonitor("all")
        monitor.update([make_client(CLIENT_A)], now=NOW)
        entries = by_mac(monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW + 5))
        assert entries[CLIENT_B].status == STATUS_UNAPPROVED

    def test_explicit_mac_list_ignored_in_all_mode(self):
        monitor = ClientMonitor("all", [CLIENT_A])
        entries = by_mac(monitor.update([make_client(CLIENT_A)], now=NOW))
        assert entries[CLIENT_A].status == STATUS_UNAPPROVED


# ---------------------------------------------------------------------------
# Client state: new detection, offline, returning
# ---------------------------------------------------------------------------

class TestClientState:
    def test_baseline_clients_not_counted_as_new(self):
        monitor = ClientMonitor("all")
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW)
        assert monitor.counters()["new"] == 0

    def test_clients_arriving_after_baseline_are_new(self):
        monitor = ClientMonitor("all")
        monitor.update([make_client(CLIENT_A)], now=NOW)
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW + 5)
        counters = monitor.counters()
        assert counters["new"] == 1
        assert counters["total"] == 2

    def test_disappearing_client_marked_offline_not_removed(self):
        monitor = ClientMonitor("all")
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW)
        entries = by_mac(monitor.update([make_client(CLIENT_A)], now=NOW + 5))
        assert entries[CLIENT_B].status == STATUS_OFFLINE
        assert len(entries) == 2  # still visible

    def test_offline_client_keeps_classification(self):
        monitor = ClientMonitor("protect", [CLIENT_B])
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW)
        entries = by_mac(monitor.update([make_client(CLIENT_A)], now=NOW + 5))
        assert entries[CLIENT_B].status == STATUS_OFFLINE
        assert entries[CLIENT_B].classification == STATUS_PROTECTED

    def test_returning_client_restores_active_status(self):
        monitor = ClientMonitor("protect", [CLIENT_B])
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW)
        monitor.update([make_client(CLIENT_A)], now=NOW + 5)  # B disappears
        entries = by_mac(monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW + 10))
        assert entries[CLIENT_B].status == STATUS_PROTECTED

    def test_returning_approved_client_restores_status(self):
        monitor = ClientMonitor("deauth", [CLIENT_A])
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW)
        monitor.update([make_client(CLIENT_A)], now=NOW + 5)
        entries = by_mac(monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW + 10))
        assert entries[CLIENT_B].status == STATUS_APPROVED

    def test_returning_client_refreshes_last_seen(self):
        later = datetime(2026, 1, 1, 12, 5, 0)
        monitor = ClientMonitor("all")
        monitor.update([make_client(CLIENT_A)], now=NOW)
        entries = by_mac(monitor.update([make_client(CLIENT_A, last_seen=later)], now=NOW + 5))
        assert entries[CLIENT_A].client.last_seen == later

    def test_new_flag_only_during_detection_cycle(self):
        monitor = ClientMonitor("all")
        monitor.update([make_client(CLIENT_A)], now=NOW)
        entries = by_mac(monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW + 5))
        assert entries[CLIENT_B].is_new
        entries = by_mac(monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW + 10))
        assert not entries[CLIENT_B].is_new

    def test_entries_stay_in_first_seen_order(self):
        monitor = ClientMonitor("all")
        monitor.update([make_client(CLIENT_B)], now=NOW)
        monitor.update([make_client(CLIENT_B), make_client(CLIENT_A)], now=NOW + 5)
        macs = [e.client.station_mac.upper() for e in monitor.get_entries()]
        assert macs == [CLIENT_B, CLIENT_A]


# ---------------------------------------------------------------------------
# Counters
# ---------------------------------------------------------------------------

class TestCounters:
    def test_protect_mode_counters(self):
        monitor = ClientMonitor("protect", [CLIENT_A])
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B), make_client(CLIENT_C)], now=NOW)
        counters = monitor.counters()
        assert counters["total"] == 3
        assert counters["protected"] == 1
        assert counters["unapproved"] == 2
        assert counters["new"] == 0

    def test_deauth_mode_counters(self):
        monitor = ClientMonitor("deauth", [CLIENT_A, CLIENT_B])
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B), make_client(CLIENT_C)], now=NOW)
        counters = monitor.counters()
        assert counters["total"] == 3
        assert counters["targets"] == 2
        assert counters["approved"] == 1

    def test_all_mode_counters(self):
        monitor = ClientMonitor("all")
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW)
        counters = monitor.counters()
        assert counters["total"] == 2
        assert counters["unapproved"] == 2

    def test_offline_counter(self):
        monitor = ClientMonitor("all")
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW)
        monitor.update([make_client(CLIENT_A)], now=NOW + 5)
        counters = monitor.counters()
        assert counters["offline"] == 1
        assert counters["total"] == 2

    def test_offline_client_still_counted_in_classification(self):
        monitor = ClientMonitor("protect", [CLIENT_B])
        monitor.update([make_client(CLIENT_A), make_client(CLIENT_B)], now=NOW)
        monitor.update([make_client(CLIENT_A)], now=NOW + 5)
        counters = monitor.counters()
        assert counters["protected"] == 1  # classification preserved while offline
        assert counters["unapproved"] == 1

    def test_empty_update(self):
        monitor = ClientMonitor("all")
        assert monitor.counters()["total"] == 0
        assert monitor.update([], now=NOW) == []


# ---------------------------------------------------------------------------
# Construction validation
# ---------------------------------------------------------------------------

class TestConstruction:
    def test_unknown_mode_rejected(self):
        with pytest.raises(ValueError):
            ClientMonitor("bogus")

    def test_no_macs_needed_for_all_mode(self):
        monitor = ClientMonitor("all")
        assert monitor.macs == set()

    def test_macs_normalized_uppercase(self):
        monitor = ClientMonitor("protect", [CLIENT_A.lower()])
        assert monitor.macs == {CLIENT_A}
