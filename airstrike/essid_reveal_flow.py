"""ESSID reveal workflow for AirStrike.

Handles the '-show' commands and runs the AP-centered passive
ESSID discovery workflow with the live tables paused.
"""

from typing import Optional

from airstrike.core.essid_capture import check_capture_capability
from airstrike.core.essid_reveal import (
    DEFAULT_OBSERVATION_SECONDS,
    FOLLOWUP_DURATIONS,
    EssidReport,
    EssidRevealManager,
)
from airstrike.core.selection_parser import parse_show_command
from airstrike.ui.banner import print_section_header

class EssidRevealFlowMixin:
    """ESSID reveal workflow behaviour."""

    def handle_show_command(self, raw_input: str) -> bool:
        """Handle explicit ESSID reveal command entered at network or client prompt.

        Returns True when the input was an ESSID reveal command (handled or
        rejected), False when it is an ordinary selection.
        """
        command = parse_show_command(raw_input)
        if command is None:
            return False

        if not command.valid:
            self.prompts.show_error(command.error)
            return True

        if command.network_index is not None:
            network = self.network_scanner.parser.get_network_by_id(command.network_index)
            if not network:
                self.prompts.show_error(f"Invalid network ID: {command.network_index}")
                return True
            self.selected_network = network
            if hasattr(self, "network_table") and self.network_table:
                self.network_table.set_selected(command.network_index)

        target = self.selected_network
        if target is None:
            self.prompts.show_error(
                "Select a network before starting ESSID reveal (e.g. '5-show')."
            )
            return True

        # AP-centered mode only: network-wide passive discovery
        self._dispatch_essid_reveal()
        return True

    def _dispatch_essid_reveal(self) -> Optional[EssidReport]:
        """Run the AP-centered reveal workflow with the normal live table paused.

        Pausing prevents two Rich live displays from writing over each other
        and does not alter the scanners or their background refresh.
        """
        # Pause whichever table is currently live (network or client)
        network_table = getattr(self, "network_table", None)
        client_table = getattr(self, "client_table", None)
        
        network_paused = bool(network_table is not None and getattr(network_table, "is_live", False))
        client_paused = bool(client_table is not None and getattr(client_table, "is_live", False))
        
        if network_paused:
            network_table.stop_live()
        if client_paused:
            client_table.stop_live()
        try:
            return self.run_essid_reveal()
        finally:
            if network_paused and getattr(self, "_running_refresh", False):
                network_table.start_live(refresh_rate=2.0)
            if client_paused and getattr(self, "_client_refresh_running", False):
                client_table.start_live(refresh_rate=2.0)

    def run_essid_reveal(self) -> Optional[EssidReport]:
        """Run the AP-centered passive ESSID discovery workflow.

        Examines evidence from all clients associated with the selected AP.
        """
        target = self.selected_network
        if target is None:
            self.prompts.show_error("No network is selected.")
            return None
        if not self.monitor_interface:
            self.prompts.show_error("No monitor-mode interface is available.")
            return None

        capture_ok, capture_reason = check_capture_capability(
            self.monitor_interface, self.monitor_manager
        )
        if not capture_ok:
            self.prompts.show_error(
                f"Passive ESSID capture is unavailable: {capture_reason}"
            )
            self.prompts.show_info(
                "Normal Wi-Fi listing and client discovery remain unaffected."
            )
            return None

        print_section_header(
            self.console,
            "ESSID REVEAL",
            f"Target: {target.display_essid} ({target.bssid})",
        )
        self.essid_panel.show_intro(target)

        manager = EssidRevealManager(target)

        def channel_setter(channel: int) -> bool:
            if not channel:
                return True
            try:
                result = self.process_manager.run_command(
                    [
                        "iw", "dev", self.monitor_interface,
                        "set", "channel", str(channel),
                    ],
                    timeout=10,
                )
                if result.returncode not in (0, None):
                    self.prompts.show_warning(
                        f"Could not lock channel {channel}: "
                        f"{(result.stderr or '').strip()}"
                    )
                    return False
                return True
            except Exception as exc:
                self.prompts.show_warning(
                    f"Could not lock channel {channel}: {exc}"
                )
                return False

        started, message = manager.start_capture(
            self.monitor_interface, channel_setter=channel_setter
        )
        if not started:
            self.prompts.show_error(message)
            self.prompts.show_info(
                "ESSID reveal was not started; existing scanner state is unchanged."
            )
            return None

        self.prompts.show_success(message)
        try:
            self.essid_panel.observe(manager, DEFAULT_OBSERVATION_SECONDS)

            while True:
                action = self.essid_panel.show_followup_menu()

                if action == "6":
                    break

                if action == "d":
                    self.essid_panel.show_details(manager)
                    continue

                if action == "5":
                    essid = self.essid_panel.ask_router_essid()
                    if essid is not None:
                        try:
                            manager.engine.add_administrator_verification(essid)
                        except ValueError as exc:
                            self.prompts.show_error(str(exc))
                        else:
                            self.prompts.show_success(
                                "Administrator-verified ESSID recorded. This is "
                                "router configuration evidence, not frame evidence."
                            )
                            self.essid_panel.print_result_summary(manager)
                    continue

                if action in ("1", "2", "3", "4"):
                    duration = FOLLOWUP_DURATIONS.get(int(action))
                    self.essid_panel.observe(manager, duration)
                    continue

                if action == "7":
                    # Deauthenticate clients to force ESSID reveal
                    clients_observed = manager.engine.get_clients_observed()
                    if not clients_observed:
                        self.prompts.show_error("No clients observed to deauthenticate. Run passive observation first.")
                        continue
                    if self.essid_panel.confirm_deauth(len(clients_observed)):
                        success, message = manager.deauth_clients(
                            self.monitor_interface,
                            self.process_manager,
                            channel_setter=lambda ch: self.process_manager.run_command(
                                ["iw", "dev", self.monitor_interface, "set", "channel", str(ch)],
                                timeout=10,
                            ).returncode == 0,
                        )
                        if success:
                            self.prompts.show_success(message)
                            # Brief observation after deauth to catch reconnection frames
                            self.essid_panel.observe(manager, DEFAULT_OBSERVATION_SECONDS)
                        else:
                            self.prompts.show_error(message)
                    else:
                        self.prompts.show_info("Deauthentication attack cancelled.")
                    continue

                if action == "8":
                    # Continuous observation until ESSID found (passive)
                    self.prompts.show_info(
                        "Continuous passive observation until ESSID confirmed. "
                        "Press Ctrl+C to stop early."
                    )
                    self.essid_panel.observe(manager, None, stop_on_confirmed=True)
                    continue

                self.prompts.show_error("Invalid ESSID reveal action")
        except KeyboardInterrupt:
            self.prompts.show_info("ESSID reveal finished by user.")
        finally:
            manager.stop_capture()

        report = manager.build_report()
        self.essid_panel.show_report(report)
        try:
            path = report.save()
            self.prompts.show_success(f"Discovery report saved: {path}")
        except Exception as exc:
            self.prompts.show_warning(f"Could not save discovery report: {exc}")
        return report
