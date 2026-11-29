"""Tests for airstrike.core.oui_lookup — offline OUI manufacturer lookup."""

import os
import tempfile
from pathlib import Path

import pytest

from airstrike.core.oui_lookup import (
    OUILookup,
    is_randomized_mac,
    lookup_vendor,
    reset_cache,
    shorten_name,
)


@pytest.fixture
def fixture_db(tmp_path):
    """Small CSV database fixture in Debian ieee-data format."""
    csv_file = tmp_path / "oui.csv"
    csv_file.write_text(
        "Registry,Assignment,Organization Name,Organization Address\n"
        'MA-L,382656,"TCL King Electrical Appliances(Huizhou)Co.,Ltd","Huizhou CN"\n'
        "MA-L,0C9A42,FN-LINK TECHNOLOGY LIMITED,\"Shenzhen CN\"\n"
        'MA-L,E03666,"Apple, Inc.","1 Infinite Loop Cupertino CA US"\n'
        "MA-L,C0FFEE,Private,\n",
        encoding="utf-8",
    )
    return OUILookup(sources=[str(csv_file)])


class TestShortenName:
    def test_strips_legal_suffixes(self):
        assert shorten_name("Apple, Inc.") == "Apple"
        assert shorten_name("FN-LINK TECHNOLOGY LIMITED") == "FN-LINK TECHNOLOGY"

    def test_truncates_long_names(self):
        out = shorten_name("TCL King Electrical Appliances(Huizhou)Co.,Ltd")
        assert len(out) <= 22
        assert out.endswith("…")
        assert out == "TCL King Electrical A…"

    def test_empty(self):
        assert shorten_name("") == ""

    def test_collapses_whitespace(self):
        assert shorten_name("Foo   Bar   Inc.") == "Foo Bar"


class TestIsRandomizedMac:
    def test_randomized(self):
        # 0x76 = 0b01110110 -> U/L bit set
        assert is_randomized_mac("76:AF:4B:D3:7D:E4") is True

    def test_universal(self):
        # 0x38 = 0b00111000 -> U/L bit clear
        assert is_randomized_mac("38:26:56:A2:3F:22") is False

    def test_boundary_octets(self):
        assert is_randomized_mac("02:00:00:00:00:00") is True
        assert is_randomized_mac("00:00:00:00:00:00") is False
        assert is_randomized_mac("03:00:00:00:00:00") is True

    def test_various_formats(self):
        assert is_randomized_mac("76af4bd37de4") is True
        assert is_randomized_mac("76-AF-4B-D3-7D-E4") is True
        assert is_randomized_mac("76af.4bd3.7de4") is True

    def test_invalid_input(self):
        assert is_randomized_mac("") is False
        assert is_randomized_mac("zz") is False
        assert is_randomized_mac(None) is False


class TestOUILookup:
    def test_universal_mac_resolves(self, fixture_db):
        short, full, rnd = fixture_db.lookup("38:26:56:A2:3F:22")
        assert rnd is False
        assert short == "TCL King Electrical A…"
        assert full == "TCL King Electrical Appliances(Huizhou)Co.,Ltd"

    def test_randomized_mac_flagged(self, fixture_db):
        short, full, rnd = fixture_db.lookup("76:AF:4B:D3:7D:E4")
        assert rnd is True
        assert short == "Randomized"
        assert full == ""

    def test_unknown_universal_mac(self, fixture_db):
        short, full, rnd = fixture_db.lookup("11:22:33:44:55:66")
        assert rnd is False
        assert short == ""
        assert full == ""

    def test_private_assignment(self, fixture_db):
        # C0FFEE: U/L bit clear (0xC0 = 0b11000000), valid fixture OUI.
        short, full, rnd = fixture_db.lookup("C0:FF:EE:00:11:22")
        assert rnd is False
        assert short == "Private"
        assert full == "Private"

    def test_format_variants(self, fixture_db):
        # Hyphen, dotted, bare-hex, and lowercase forms all resolve.
        for mac in ("e0-36-66-80-50-1b", "E036.6680.501B", "e0366680501b"):
            short, _, rnd = fixture_db.lookup(mac)
            assert rnd is False
            assert short == "Apple"

    def test_invalid_input_returns_empty(self, fixture_db):
        assert fixture_db.lookup("garbage") == ("", "", False)
        assert fixture_db.lookup("") == ("", "", False)
        assert fixture_db.lookup(None) == ("", "", False)
        assert fixture_db.lookup("1234") == ("", "", False)

    def test_lookup_short_convenience(self, fixture_db):
        assert fixture_db.lookup_short("0C:9A:42:B5:B5:11") == "FN-LINK TECHNOLOGY"
        assert fixture_db.lookup_short("76:AF:4B:D3:7D:E4") == "Randomized"
        assert fixture_db.lookup_short("11:22:33:44:55:66") == ""

    def test_source_used_and_db_size(self, fixture_db):
        fixture_db.lookup("38:26:56:A2:3F:22")
        assert fixture_db.db_size == 4
        assert fixture_db.source_used.endswith("oui.csv")

    def test_missing_sources_degrade_gracefully(self, tmp_path):
        lk = OUILookup(sources=[str(tmp_path / "does_not_exist.csv")])
        short, _, rnd = lk.lookup("38:26:56:A2:3F:22")
        assert short == ""
        assert rnd is False
        assert lk.db_size == 0


class TestModuleLevel:
    def test_lookup_vendor_with_real_db(self):
        """Uses whatever IEEE data is installed; must not crash."""
        reset_cache()
        result = lookup_vendor("38:26:56:A2:3F:22")
        assert isinstance(result, str)

    def test_reset_cache(self):
        reset_cache()
        a = lookup_vendor("38:26:56:A2:3F:22")
        b = lookup_vendor("38:26:56:A2:3F:22")
        assert a == b


class TestRealDatabase:
    """Integration tests against the installed ieee-data package (if present)."""

    IEEE_OUI = "/usr/share/ieee-data/oui.csv"

    @pytest.mark.skipif(
        not os.path.isfile(IEEE_OUI), reason="ieee-data package not installed"
    )
    def test_real_tcl_lookup(self):
        lk = OUILookup()  # real sources
        short, full, rnd = lk.lookup("38:26:56:A2:3F:22")
        assert rnd is False
        assert "TCL" in full
        assert short

    @pytest.mark.skipif(
        not os.path.isfile(IEEE_OUI), reason="ieee-data package not installed"
    )
    def test_real_fnlink_lookup(self):
        lk = OUILookup()
        short, _, rnd = lk.lookup("0C:9A:42:B5:B5:11")
        assert rnd is False
        assert "FN-LINK" in short

    @pytest.mark.skipif(
        not os.path.isfile(IEEE_OUI), reason="ieee-data package not installed"
    )
    def test_real_unallocated_oui(self):
        # E0:36:66 is verified unallocated (no IEEE registration).
        lk = OUILookup()
        short, full, rnd = lk.lookup("E0:36:66:80:50:1B")
        assert rnd is False
        assert short == ""
        assert full == ""
