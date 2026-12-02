"""Regression and performance coverage for the ESSID reveal feature.

These tests guard the two invariants that matter most outside the feature
itself:
  * normal network/client listing never activates ESSID capture or analysis;
  * the feature stays passive and bounded (no transmission, no unbounded
    duplicate growth, no capture when capability checks fail).
"""

import ast
import inspect
import io
import textwrap
import time

import pytest

from rich.console import Console

from airstrike.__main__ import AirStrikeApp, cmd_listwifi
from airstrike.essid_reveal_flow import EssidRevealFlowMixin
from airstrike.core import essid_capture, essid_reveal
from airstrike.core.essid_capture import EssidCaptureSession, check_capture_capability
from airstrike.core.essid_reveal import EssidEvidenceEngine, EssidRevealManager
from airstrike.parsers.airodump_parser import Network
from datetime import datetime


TARGET = "AA:BB:CC:DD:EE:01"
CLIENT = "11:22:33:44:55:66"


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


class FakePrompts:
    def __init__(self):
        self.errors = []
        self.infos = []

    def show_error(self, message):
        self.errors.append(message)

    def show_info(self, message):
        self.infos.append(message)


# ---------------------------------------------------------------------------
# Activation boundaries
# ---------------------------------------------------------------------------

class TestExplicitActivationOnly:
    def test_only_show_handler_dispatches_the_reveal_workflow(self):
        # The ESSID workflow methods live in the mixin composed into
        # AirStrikeApp, so both class sources are inspected.
        source = inspect.getsource(AirStrikeApp) + "\n" + inspect.getsource(
            EssidRevealFlowMixin
        )
        tree = ast.parse(textwrap.dedent(source))
        parents = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parents[child] = parent

        def callers_of(target_name):
            callers = set()
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                name = getattr(func, "attr", None) or getattr(func, "id", None)
                if name != target_name:
                    continue
                parent = node
                while parent in parents and not isinstance(
                    parent, (ast.FunctionDef, ast.AsyncFunctionDef)
                ):
                    parent = parents[parent]
                callers.add(getattr(parent, "name", "<module>"))
            return callers

        # The reveal workflow may only be reached through the explicit show
        # handler; its small wrapper exists solely to pause the live table.
        assert callers_of("run_essid_reveal") <= {"_dispatch_essid_reveal"}
        assert callers_of("_dispatch_essid_reveal") == {"handle_show_command"}

    def test_normal_discovery_entrypoints_do_not_launch_reveal(self):
        for method in (
            AirStrikeApp.run_network_discovery,
            AirStrikeApp.run_client_discovery,
            AirStrikeApp.run_passive_analysis,
            AirStrikeApp._stop_live_scan,
            AirStrikeApp._stop_client_live_scan,
        ):
            tree = ast.parse(textwrap.dedent(inspect.getsource(method)))
            names = {
                getattr(node.func, "attr", None) or getattr(node.func, "id", None)
                for node in ast.walk(tree)
                if isinstance(node, ast.Call)
            }
            assert "run_essid_reveal" not in names
            assert "EssidRevealManager" not in names
            assert "EssidCaptureSession" not in names

    def test_listwifi_command_has_no_essid_reveal_call(self):
        tree = ast.parse(textwrap.dedent(inspect.getsource(cmd_listwifi)))
        names = {
            getattr(node.func, "attr", None) or getattr(node.func, "id", None)
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        }
        assert "run_essid_reveal" not in names

    def test_constructing_manager_does_not_start_capture(self, monkeypatch):
        started = []

        def fail_start(self):
            started.append(True)
            raise AssertionError("capture must not start during construction")

        monkeypatch.setattr(EssidCaptureSession, "start", fail_start)
        manager = EssidRevealManager(make_network())

        assert started == []
        assert manager.is_capturing() is False

    def test_capture_capability_failure_is_graceful(self, monkeypatch):
        app = AirStrikeApp.__new__(AirStrikeApp)
        app.selected_network = make_network()
        app.monitor_interface = "wlan0mon"
        app.monitor_manager = None
        app.prompts = FakePrompts()
        app.console = Console(file=io.StringIO(), width=120)

        monkeypatch.setattr(
            "airstrike.essid_reveal_flow.check_capture_capability",
            lambda iface, manager: (False, "interface is not in monitor mode"),
        )

        result = app.run_essid_reveal()

        assert result is None
        assert "not in monitor mode" in app.prompts.errors[0]
        assert any("remain unaffected" in info for info in app.prompts.infos)

    def test_capability_check_reports_missing_scapy_and_bad_interface(self, monkeypatch):
        ok, reason = check_capture_capability("", None)
        assert ok is False
        assert "monitor-mode interface" in reason

        class Monitor:
            def verify_monitor_mode(self, interface):
                return False

        ok, reason = check_capture_capability("wlan0mon", Monitor())
        assert ok is False
        assert "not in monitor mode" in reason

    def test_capture_start_failure_returns_reason_and_stops_cleanly(self):
        manager = EssidRevealManager(make_network())

        class BrokenSniffer:
            def start(self):
                raise OSError("no permission")

            def stop(self):
                pass

        manager._capture_factory = lambda iface, engine: EssidCaptureSession(
            iface, engine, sniffer_factory=lambda **kwargs: BrokenSniffer()
        )

        ok, message = manager.start_capture("wlan0mon")

        assert ok is False
        assert "no permission" in message
        assert manager.is_capturing() is False


# ---------------------------------------------------------------------------
# Passive-only guarantees
# ---------------------------------------------------------------------------

class TestPassiveOnly:
    def test_capture_module_is_passive_only(self):
        """essid_capture.py must remain purely passive."""
        source = inspect.getsource(essid_capture).lower()

        for forbidden in ("aireplay", "sendp(", "srp(", "send(", "deauth_frame"):
            assert forbidden not in source

    def test_capture_uses_scapy_sniffer_without_injection(self):
        source = inspect.getsource(essid_capture)

        assert "AsyncSniffer" in source
        assert "type mgt" in source
        assert "iface" in source

    def test_capture_packet_handler_never_raises(self):
        engine = EssidEvidenceEngine(TARGET)
        capture = EssidCaptureSession("wlan0mon", engine)

        # Malformed objects and an engine that fails must not kill capture.
        capture.handle_packet(b"garbage")
        capture.handle_packet(None)

        engine.process_packet = lambda packet: (_ for _ in ()).throw(RuntimeError("boom"))
        capture.handle_packet(object())

        assert capture.packets_seen == 3
        assert capture.capture_errors == 1


# ---------------------------------------------------------------------------
# Performance / bounded state
# ---------------------------------------------------------------------------

class TestPerformanceAndRegressions:
    def test_high_rate_duplicate_evidence_stays_bounded_and_fast(self):
        scapy = pytest.importorskip("scapy.all")
        packet = (
            scapy.RadioTap()
            / scapy.Dot11(
                type=0,
                subtype=8,
                addr1="ff:ff:ff:ff:ff:ff",
                addr2=TARGET,
                addr3=TARGET,
            )
            / scapy.Dot11Beacon()
            / scapy.Dot11Elt(ID=0, info=b"billy")
        )
        engine = EssidEvidenceEngine(TARGET)

        frames = 5000
        started = time.perf_counter()
        for _ in range(frames):
            engine.process_packet(packet)
        elapsed = time.perf_counter() - started

        findings = engine.get_passively_confirmed()
        assert len(findings) == 1
        assert findings[0].evidence_count == frames
        assert elapsed < 2.0, f"ESSID analysis too slow: {frames} frames in {elapsed:.3f}s"

    def test_engine_work_is_proportional_to_distinct_findings(self):
        scapy = pytest.importorskip("scapy.all")
        engine = EssidEvidenceEngine(TARGET)

        for index in range(200):
            packet = (
                scapy.RadioTap()
                / scapy.Dot11(
                    type=0,
                    subtype=4,
                    addr1="ff:ff:ff:ff:ff:ff",
                    addr2=CLIENT,
                    addr3="ff:ff:ff:ff:ff:ff",
                )
                / scapy.Dot11ProbeReq()
                / scapy.Dot11Elt(ID=0, info=f"Net{index}".encode())
            )
            engine.process_packet(packet)

        assert len(engine.get_candidates()) == 200
        assert engine.get_passively_confirmed() == []
