"""Client monitoring session for AirStrike.

Runs the passive AP client-monitoring session: live client table,
deauth packet budget sharing and continuous background enforcement.
"""

import threading
import time
from typing import List, Tuple

from airstrike.core.client_monitor import ClientMonitor, MODE_LABELS, STATUS_UNAPPROVED
from airstrike.core.monitor_command import MonitorCommand
from airstrike.parsers.airodump_parser import Client
from airstrike.ui.banner import print_section_header
from airstrike.ui.monitor_table import ClientMonitorTable

# Client monitoring: how long to wait for the first client detections
# before offering the initial deauth burst (airodump CSV writes every 2s)
MONITOR_INITIAL_DETECTION_TRIES = 3
MONITOR_DETECTION_WAIT_SECONDS = 2.0
# Client monitoring: seconds between deauth enforcement cycles
MONITOR_ENFORCE_INTERVAL_SECONDS = 10.0


def share_deauth_budget(
    macs: List[str], remaining: int
) -> Tuple[List[Tuple[str, int]], int]:
    """Share a remaining deauth packet budget among the given clients.

    200 packets for 3 clients -> 66 each (integer division); the
    remainder stays in the budget for re-sharing as clients join or
    drop. When fewer packets remain than there are clients, 1 packet
    goes to each of the first ``remaining`` clients so the budget is
    never stranded.

    Returns (targets, packets_used) where targets is a list of
    (client_mac, packet_count) pairs.
    """
    per_client = remaining // len(macs)
    if per_client > 0:
        targets = [(mac, per_client) for mac in macs]
        used = per_client * len(macs)
    else:
        targets = [(mac, 1) for mac in macs[:remaining]]
        used = remaining
    return targets, used

class MonitorSessionMixin:
    """Client-monitoring session behaviour."""

    def _stop_monitor_live_scan(self) -> None:
        """Stop monitoring live view, refresh thread, and airodump process (idempotent).

        Only stops processes started by this monitoring operation.
        """
        self._monitor_refresh_running = False
        if hasattr(self, '_monitor_refresh_thread'):
            self._monitor_refresh_thread.join(timeout=2.0)
        monitor_table = getattr(self, '_monitor_table', None)
        if monitor_table is not None:
            monitor_table.stop_live()
        self.client_scanner.stop_client_scan()

    def run_client_monitoring(self, cmd: MonitorCommand) -> None:
        """Run the passive AP client-monitoring session for a parsed command.

        Modes:
          - all:     every detected client is UNAPPROVED
          - protect: listed MACs PROTECTED, all others UNAPPROVED
          - deauth:  listed MACs TARGET, all others APPROVED

        The packet count is the deauth budget for the whole session. After
        one confirmation the budget is shared among the unapproved clients
        (rounded down to whole packets per client, remainder kept for
        re-sharing) and transmitted purely asynchronously. While
        enforcement is active the remaining budget is re-shared in cycles
        as clients join or drop offline, and sending stops once the budget
        is exhausted. Protected clients are never attacked.
        """
        network = self.selected_network
        if not network:
            self.prompts.show_error("No network selected")
            return

        print_section_header(
            self.console, "CLIENT MONITORING",
            f"Target: {network.display_essid} ({network.bssid})",
        )

        self.prompts.show_info(
            f"Mode: {MODE_LABELS.get(cmd.mode, cmd.mode)}   "
            f"Deauth budget: {cmd.packet_count} packet(s) (asynchronous, "
            f"shared among unapproved clients)"
        )
        if cmd.macs:
            kind = "Protected" if cmd.mode == "protect" else "Target"
            for mac in cmd.macs:
                self.prompts.show_info(f"{kind} MAC: {mac}")

        monitor = ClientMonitor(mode=cmd.mode, macs=cmd.macs)
        monitor_table = ClientMonitorTable(self.console)
        monitor_table.set_session(network, cmd.mode, cmd.packet_count)
        self._monitor_table = monitor_table

        # Deauth budget state for this session
        self._monitor_deauth_remaining = cmd.packet_count
        self._monitor_enforcement_running = False
        self._monitor_enforcement_thread = None

        def unapproved_macs() -> List[str]:
            """MACs eligible for deauth right now.

            Deauth mode: the explicitly listed targets. All/protect modes:
            currently active unapproved clients — offline clients have
            stopped joining and release their share, and protected clients
            are never attacked.
            """
            if cmd.mode == "deauth":
                return list(cmd.macs)
            return [
                entry.client.station_mac
                for entry in monitor.get_entries()
                if entry.status == STATUS_UNAPPROVED
            ]

        def send_budget_deauth(macs: List[str], trigger: str) -> bool:
            """Transmit the next budget share to the given MACs."""
            if not macs or self._monitor_deauth_remaining <= 0:
                return False
            targets, used = share_deauth_budget(
                macs, self._monitor_deauth_remaining
            )
            self._monitor_deauth_remaining -= used
            monitor_table.add_deauth_sent(used)
            self.prompts.show_info(
                f"Deauth ({trigger}): {used} packet(s) — "
                + ", ".join(f"{mac} x{count}" for mac, count in targets)
                + f" — {self._monitor_deauth_remaining} left in budget"
            )
            self._send_monitor_deauth(targets)
            if self._monitor_deauth_remaining <= 0:
                self.prompts.show_success(
                    f"Deauth budget complete — all {cmd.packet_count} "
                    f"packets transmitted"
                )
            return True

        def enforcement_loop():
            """Continuously re-share the remaining budget among the
            clients that are still trying to join, until it is exhausted."""
            while self._monitor_deauth_remaining > 0:
                if not self._monitor_enforcement_running:
                    break
                macs = unapproved_macs()
                if not macs:
                    # Nobody to attack yet — keep listening for clients
                    time.sleep(1.0)
                    continue
                try:
                    send_budget_deauth(macs, "enforce")
                except Exception as e:
                    self.prompts.show_warning(f"Enforcement cycle failed: {e}")
                    break
                if self._monitor_deauth_remaining <= 0:
                    break
                time.sleep(MONITOR_ENFORCE_INTERVAL_SECONDS)
            self._monitor_enforcement_running = False
            monitor_table.set_enforcement(False)

        def update_callback(clients: List[Client]):
            monitor_table.update_entries(monitor.update(clients), monitor.counters())

        try:
            session = self.client_scanner.start_client_scan(
                network=network,
                interface=self.monitor_interface,
                update_callback=update_callback,
            )
        except Exception as e:
            self.prompts.show_error(f"Failed to start client scan: {e}")
            return

        # Start live display and background refresh thread (reuses the same
        # locked airodump process as client discovery - no extra subprocesses)
        monitor_table.start_live(refresh_rate=2.0)

        self._monitor_refresh_running = True
        def monitor_refresh_loop():
            while self._monitor_refresh_running:
                clients = self.client_scanner.refresh()
                monitor_table.update_entries(monitor.update(clients), monitor.counters())
                time.sleep(1.0)

        self._monitor_refresh_thread = threading.Thread(target=monitor_refresh_loop, daemon=True)
        self._monitor_refresh_thread.start()

        scan_active = True  # True = scan running; False = stopped by Ctrl+C

        try:
            # All/protect modes: wait briefly for the first clients to be
            # detected so the first enforcement cycle has targets.
            if cmd.mode != "deauth":
                for _ in range(MONITOR_INITIAL_DETECTION_TRIES):
                    if unapproved_macs():
                        break
                    time.sleep(MONITOR_DETECTION_WAIT_SECONDS)
                    monitor_table.update_entries(
                        monitor.update(self.client_scanner.refresh()),
                        monitor.counters(),
                    )

            # One confirmation enables continuous asynchronous enforcement:
            # the budget is shared among the unapproved clients and
            # re-shared in cycles as clients join or drop, until exhausted.
            # The live table is paused while asking so the question and the
            # typed answer are clearly visible instead of being redrawn over.
            monitor_table.stop_live()
            self.prompts.show_info(
                f"Deauth budget: {cmd.packet_count} packet(s) total — shared "
                f"among unapproved client(s) and re-shared as clients join "
                f"or drop, until the budget is used up. Transmission is "
                f"asynchronous."
            )
            enable_deauth = None
            try:
                enable_deauth = self.prompts.confirm_action(
                    "Enable deauth enforcement?"
                )
            except (KeyboardInterrupt, EOFError):
                # Ctrl+C/Ctrl+D at the offer: skip the deauth, keep monitoring
                self.prompts.show_info(
                    f"Deauth not enabled (budget untouched at 0/"
                    f"{cmd.packet_count}) — monitoring continues; "
                    f"press 'd' to send manually."
                )
            if enable_deauth:
                self.prompts.show_success(
                    f"Deauth enabled — {cmd.packet_count} packet(s) will be "
                    f"shared among unapproved clients automatically"
                )
                # First cycle runs inline so transmission starts
                # immediately; further cycles re-share the remaining
                # budget in the background.
                macs = unapproved_macs()
                if macs:
                    send_budget_deauth(macs, "enforce")
                if self._monitor_deauth_remaining > 0:
                    monitor_table.set_enforcement(True)
                    self._monitor_enforcement_running = True
                    self._monitor_enforcement_thread = threading.Thread(
                        target=enforcement_loop, daemon=True
                    )
                    self._monitor_enforcement_thread.start()
                else:
                    monitor_table.set_enforcement(False)
            elif enable_deauth is False:
                self.prompts.show_info(
                    "Deauth disabled — monitoring continues; press 'd' to send manually."
                )
            monitor_table.start_live(refresh_rate=2.0)

            while True:
                try:
                    choice = self.prompts.get_input(
                        monitor_table.session_hint(), default=""
                    )
                except EOFError:
                    # Ctrl+D = end the monitoring session
                    break
                except KeyboardInterrupt:
                    # Ctrl+C handling
                    if scan_active:
                        # First Ctrl+C: stop scan, freeze table, re-prompt
                        self.prompts.show_info(
                            "Scan stopped. Table frozen. Enter to refresh, or 'q' to quit."
                        )
                        self._stop_monitor_live_scan()
                        scan_active = False
                        continue
                    else:
                        # Second Ctrl+C: end the monitoring session
                        break

                choice = choice.strip().lower()
                if choice in ('q', 'quit', 'exit'):
                    break

                if choice == 'd':
                    if self._monitor_enforcement_running:
                        self.prompts.show_info(
                            "Continuous enforcement active — the remaining "
                            "budget is shared automatically."
                        )
                        continue
                    if self._monitor_deauth_remaining <= 0:
                        self.prompts.show_info(
                            "Deauth budget exhausted — all packets transmitted."
                        )
                        continue
                    macs = unapproved_macs()
                    if not macs:
                        self.prompts.show_info(
                            "No unapproved clients detected yet — nothing to send."
                        )
                        continue
                    if self.prompts.confirm_action(
                        f"Transmit the remaining {self._monitor_deauth_remaining} "
                        f"deauth packet(s), shared among {len(macs)} client(s)?"
                    ):
                        send_budget_deauth(macs, "manual")
                    continue

                # Empty input (or anything else) just refreshes via the
                # background thread and live display
        finally:
            # Stop enforcement, ensure scan is stopped and terminal state
            # restored
            self._monitor_enforcement_running = False
            if self._monitor_enforcement_thread is not None:
                self._monitor_enforcement_thread.join(timeout=1.0)
            self._stop_monitor_live_scan()
            self.pending_monitor_command = None

        self.prompts.show_info("Client monitoring stopped")
