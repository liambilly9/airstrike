"""Tests for AP client-monitoring command parsing (network prompt syntax)."""

import pytest

from airstrike.core.monitor_command import (
    MonitorCommand,
    parse_monitor_command,
    MODE_ALL,
    MODE_PROTECT,
    MODE_DEAUTH,
)


PROTECTED = "AA:BB:CC:DD:EE:FF"
TARGET = "11:22:33:44:55:66"
THIRD = "22:33:44:55:66:77"


# ---------------------------------------------------------------------------
# Non-monitoring input -> None (existing handling must proceed unchanged)
# ---------------------------------------------------------------------------

class TestNonMonitorInput:
    @pytest.mark.parametrize("raw", [
        "",
        "   ",
        "2",
        " 2 ",
        "10",
        "-show",
        "2-show",
        "12-show",
        "abc",
        "hello world",
        "-",
        "q",
    ])
    def test_returns_none(self, raw):
        assert parse_monitor_command(raw) is None


# ---------------------------------------------------------------------------
# All-clients monitoring mode
# ---------------------------------------------------------------------------

class TestAllClientsMode:
    def test_bracket_only_starts_all_clients_monitoring(self):
        cmd = parse_monitor_command("2[1000]")
        assert cmd is not None
        assert cmd.valid
        assert cmd.network_index == 2
        assert cmd.mode == MODE_ALL
        assert cmd.packet_count == 1000
        assert cmd.macs == []
        assert cmd.is_monitoring

    def test_zero_index_rejected(self):
        cmd = parse_monitor_command("0[1000]")
        assert cmd is not None and not cmd.valid
        assert ">= 1" in cmd.error


# ---------------------------------------------------------------------------
# Protect mode
# ---------------------------------------------------------------------------

class TestProtectMode:
    def test_one_protected_mac(self):
        cmd = parse_monitor_command(f"2[1000] --protect {PROTECTED}")
        assert cmd.valid
        assert cmd.mode == MODE_PROTECT
        assert cmd.packet_count == 1000
        assert cmd.macs == [PROTECTED]

    def test_multiple_protected_macs_as_separate_arguments(self):
        cmd = parse_monitor_command(f"2[1000] --protect {PROTECTED} {TARGET} {THIRD}")
        assert cmd.valid
        assert cmd.macs == [PROTECTED, TARGET, THIRD]

    def test_default_packet_count_is_one(self):
        cmd = parse_monitor_command(f"2 --protect {PROTECTED}")
        assert cmd.valid
        assert cmd.packet_count == 1
        assert cmd.mode == MODE_PROTECT

    def test_lowercase_mac_normalized(self):
        cmd = parse_monitor_command("2 --protect aa:bb:cc:dd:ee:ff")
        assert cmd.valid
        assert cmd.macs == [PROTECTED]

    def test_hyphen_mac_normalized(self):
        cmd = parse_monitor_command("2 --protect AA-BB-CC-DD-EE-FF")
        assert cmd.valid
        assert cmd.macs == [PROTECTED]

    def test_quoted_mac_argument(self):
        cmd = parse_monitor_command(f'2[500] --protect "{PROTECTED}"')
        assert cmd.valid
        assert cmd.packet_count == 500
        assert cmd.macs == [PROTECTED]

    def test_duplicate_macs_removed(self):
        cmd = parse_monitor_command(f"2 --protect {PROTECTED} {PROTECTED} {PROTECTED}")
        assert cmd.valid
        assert cmd.macs == [PROTECTED]

    def test_protect_without_mac_rejected(self):
        cmd = parse_monitor_command("2 --protect")
        assert not cmd.valid
        assert "requires at least one MAC" in cmd.error

    def test_empty_mac_argument_rejected(self):
        cmd = parse_monitor_command('2 --protect ""')
        assert not cmd.valid
        assert "empty" in cmd.error.lower()


# ---------------------------------------------------------------------------
# Deauth / target-selection mode
# ---------------------------------------------------------------------------

class TestDeauthMode:
    def test_one_target_mac(self):
        cmd = parse_monitor_command(f"2[1000] --deauth {TARGET}")
        assert cmd.valid
        assert cmd.mode == MODE_DEAUTH
        assert cmd.packet_count == 1000
        assert cmd.macs == [TARGET]

    def test_multiple_target_macs(self):
        cmd = parse_monitor_command(f"2[1000] --deauth {TARGET} {PROTECTED}")
        assert cmd.valid
        assert cmd.macs == [TARGET, PROTECTED]

    def test_default_packet_count_is_one(self):
        cmd = parse_monitor_command(f"2 --deauth {TARGET}")
        assert cmd.valid
        assert cmd.packet_count == 1
        assert cmd.mode == MODE_DEAUTH

    def test_deauth_without_mac_rejected(self):
        cmd = parse_monitor_command("2 --deauth")
        assert not cmd.valid
        assert "requires at least one MAC" in cmd.error


# ---------------------------------------------------------------------------
# Conflicting options
# ---------------------------------------------------------------------------

class TestConflictingOptions:
    def test_protect_and_deauth_rejected(self):
        cmd = parse_monitor_command(f"2 --protect {PROTECTED} --deauth {TARGET}")
        assert not cmd.valid
        assert "mutually exclusive" in cmd.error

    def test_deauth_and_protect_rejected(self):
        cmd = parse_monitor_command(f"2 --deauth {TARGET} --protect {PROTECTED}")
        assert not cmd.valid
        assert "mutually exclusive" in cmd.error

    def test_repeated_protect_rejected(self):
        cmd = parse_monitor_command(f"2 --protect {PROTECTED} --protect {TARGET}")
        assert not cmd.valid

    def test_repeated_deauth_rejected(self):
        cmd = parse_monitor_command(f"2 --deauth {TARGET} --deauth {PROTECTED}")
        assert not cmd.valid


# ---------------------------------------------------------------------------
# Packet-count parsing
# ---------------------------------------------------------------------------

class TestPacketCount:
    def test_large_count_parses(self):
        cmd = parse_monitor_command("2[1000]")
        assert cmd.packet_count == 1000

    def test_count_one_parses(self):
        cmd = parse_monitor_command("2[1]")
        assert cmd.valid and cmd.packet_count == 1

    def test_zero_count_rejected(self):
        cmd = parse_monitor_command("2[0]")
        assert not cmd.valid
        assert "positive integer" in cmd.error

    def test_negative_count_rejected(self):
        cmd = parse_monitor_command("2[-1]")
        assert not cmd.valid

    def test_malformed_count_rejected(self):
        cmd = parse_monitor_command("2[abc]")
        assert not cmd.valid

    def test_empty_count_rejected(self):
        cmd = parse_monitor_command("2[]")
        assert not cmd.valid
        assert "empty" in cmd.error.lower()

    def test_huge_count_rejected(self):
        cmd = parse_monitor_command("2[999999]")
        assert not cmd.valid
        assert "exceeds maximum" in cmd.error

    def test_flag_without_bracket_defaults_to_one(self):
        for raw in (f"2 --protect {PROTECTED}", f"2 --deauth {PROTECTED}"):
            cmd = parse_monitor_command(raw)
            assert cmd.valid
            assert cmd.packet_count == 1


# ---------------------------------------------------------------------------
# MAC validation
# ---------------------------------------------------------------------------

class TestMacValidation:
    @pytest.mark.parametrize("mac", [
        "AA:BB:CC:DD:EE:FF",
        "aa:bb:cc:dd:ee:ff",
        "AA-BB-CC-DD-EE-FF",
        "00:11:22:33:44:55",
    ])
    def test_valid_macs(self, mac):
        cmd = parse_monitor_command(f"2 --protect {mac}")
        assert cmd.valid
        assert cmd.macs == [mac.upper().replace('-', ':')]

    @pytest.mark.parametrize("mac", [
        "AA:BB:CC:DD:EE",       # too short
        "AA:BB:CC:DD:EE:FF:00", # too long
        "AA:BB:CC:DD:EE:GG",    # invalid hex
        "AABBCCDDEEFF",         # no separators
        "AA BB CC DD EE FF",    # spaces
        "not-a-mac",
        "ZZ:BB:CC:DD:EE:FF",
    ])
    def test_invalid_macs_rejected(self, mac):
        cmd = parse_monitor_command(f"2 --protect {mac}")
        assert not cmd.valid
        assert "MAC" in cmd.error or "MAC address format" in cmd.error

    def test_mixed_case_duplicates_removed(self):
        cmd = parse_monitor_command(f"2 --protect {PROTECTED} aa:bb:cc:dd:ee:ff")
        assert cmd.valid
        assert cmd.macs == [PROTECTED]

    def test_error_names_the_bad_mac(self):
        cmd = parse_monitor_command("2 --protect XX:BB:CC:DD:EE:FF")
        assert not cmd.valid
        assert "XX:BB:CC:DD:EE:FF" in cmd.error


# ---------------------------------------------------------------------------
# Malformed / unexpected syntax
# ---------------------------------------------------------------------------

class TestMalformedSyntax:
    def test_unexpected_argument_rejected(self):
        cmd = parse_monitor_command("2 foo")
        assert not cmd.valid
        assert "Unexpected argument" in cmd.error

    def test_flag_without_network_id_rejected(self):
        cmd = parse_monitor_command(f"--protect {PROTECTED}")
        assert not cmd.valid
        assert "network ID" in cmd.error

    def test_unknown_flag_rejected(self):
        cmd = parse_monitor_command(f"2 --unknown {PROTECTED}")
        assert not cmd.valid

    def test_unbalanced_quoting_rejected(self):
        cmd = parse_monitor_command(f'2 --protect "{PROTECTED}')
        assert not cmd.valid
        assert "quoting" in cmd.error.lower()

    def test_extra_mac_before_flag_rejected(self):
        cmd = parse_monitor_command(f"2 {PROTECTED} --protect {PROTECTED}")
        assert not cmd.valid
