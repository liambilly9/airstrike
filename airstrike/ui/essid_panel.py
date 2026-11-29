"""Dedicated Rich panel and workflow UI for hidden ESSID discovery.

The panel is deliberately separate from the network and client tables so the
normal listing views stay uncluttered and keep their existing refresh cadence.

AP-centered workflow: examines evidence from all clients associated with the
selected AP. No client-focused mode exists.
"""

from __future__ import annotations

import threading
from typing import List, Optional, Tuple

from rich.console import Console, Group
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

from airstrike.core.essid_reveal import (
    Classification,
    DEFAULT_OBSERVATION_SECONDS,
    ESSID_FOLLOWUP_OPTIONS,
    MODE_LABELS,
    EssidEvidenceEngine,
    EssidReport,
    EssidRevealManager,
    ObservationPeriod,
)


def _format_duration(duration: Optional[float]) -> str:
    if duration is None:
        return "continuous (until stopped)"
    seconds = int(round(float(duration)))
    if seconds >= 120 and seconds % 60 == 0:
        return f"{seconds // 60} minutes"
    return f"{seconds} seconds"


def _classification_text(finding) -> Text:
    if finding.is_administrator_verified:
        return Text("CONFIRMED (admin)", style="bold green")
    if finding.classification is Classification.CONFIRMED:
        return Text("CONFIRMED", style="bold green")
    if finding.classification is Classification.CANDIDATE:
        return Text("CANDIDATE", style="bold yellow")
    return Text("UNKNOWN", style="bold red")


class EssidRevealPanel:
    """Renders ESSID reveal target info, evidence and observation controls."""

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()
        self._remaining: Optional[float] = None
        self._elapsed: float = 0.0
        self._stop_requested = threading.Event()

    # ------------------------------------------------------------ intro
    def show_intro(self, network) -> None:
        target = network.display_essid
        body = Text()
        body.append("ESSID reveal — passive + active options\n", style="bold red")
        body.append(
            "AirStrike observes management frames already present in the air "
            "(beacons, probe requests/responses, association and reassociation "
            "requests). Passive mode never transmits.\n",
            style="dim white",
        )
        body.append(
            "Active mode (option 7): sends deauthentication frames to force "
            "client reconnections, which may reveal the hidden ESSID in probe "
            "requests or association frames.\n",
            style="bold yellow",
        )
        body.append(
            "AP-centered discovery: evidence from all clients associated with "
            "the target AP is examined.\n",
            style="dim cyan",
        )
        body.append("\nTarget: ", style="dim")
        body.append(f"{target} ({network.bssid})", style="bold cyan")
        body.append(" | Mode: AP-CENTERED", style="dim")
        self.console.print(
            Panel(
                body,
                title="[bold red]ESSID REVEAL — PASSIVE + ACTIVE DISCOVERY[/bold red]",
                border_style="red",
                padding=(1, 2),
            )
        )

    # ------------------------------------------------------- target view
    def build_target_panel(self, manager: EssidRevealManager, duration: Optional[float] = None) -> Panel:
        network = manager.network
        engine = manager.engine
        advertised = (
            f"~{engine.advertised_id_length}"
            if engine.advertised_id_length
            else "unknown"
        )
        rows = [
            ("Target network ID", str(getattr(network, "network_id", "-"))),
            ("Target BSSID", network.bssid),
            ("Channel", str(network.channel)),
            ("Advertised ID-length", advertised),
            ("Discovery mode", "AP-CENTERED"),
            ("Observation duration", _format_duration(duration)),
            ("Capture", "RUNNING" if manager.is_capturing() else "STOPPED"),
        ]
        table = Table.grid(padding=(0, 2))
        table.add_column(style="bold cyan", width=22)
        table.add_column(style="white")
        for label, value in rows:
            table.add_row(label + ":", value)
        return Panel(
            table,
            title="[bold red]ESSID REVEAL — TARGET[/bold red]",
            border_style="red",
            padding=(0, 1),
        )

    # ---------------------------------------------------- findings view
    def build_findings_table(self, engine: EssidEvidenceEngine) -> Table:
        table = Table(
            title="ESSID EVIDENCE",
            title_style="bold red",
            border_style="red",
            header_style="bold white on red",
            show_header=True,
            show_lines=True,
            expand=True,
        )
        table.add_column("ESSID", style="white", width=22, overflow="ellipsis")
        table.add_column("CLASS", style="bold", width=14)
        table.add_column("SOURCE", style="blue", width=18, overflow="ellipsis")
        table.add_column("FRAME TYPE", style="cyan", width=22, overflow="ellipsis")
        table.add_column("CLIENT", style="green", width=17)
        table.add_column("FIRST SEEN", style="dim white", width=10)
        table.add_column("LAST SEEN", style="dim white", width=10)
        table.add_column("CONFIDENCE", style="dim white", width=40, overflow="ellipsis")

        findings = engine.get_findings()
        for finding in findings:
            table.add_row(
                finding.essid_display,
                _classification_text(finding),
                finding.evidence_source,
                finding.frame_type,
                finding.client_mac or "-",
                finding.first_seen.strftime("%H:%M:%S"),
                finding.last_seen.strftime("%H:%M:%S"),
                finding.confidence,
            )

        if not findings:
            table.add_row(
                "—",
                Text("UNKNOWN", style="bold red"),
                "no evidence yet",
                "—",
                "—",
                "—",
                "—",
                "No sufficiently reliable ESSID evidence captured.",
            )
        return table

    def build_status_panel(
        self,
        manager: EssidRevealManager,
        remaining: Optional[float],
        elapsed: float,
        capturing: bool,
    ) -> Panel:
        engine = manager.engine
        confirmed = len(engine.get_passively_confirmed())
        candidates = len(engine.get_candidates())
        admin = len(engine.get_administrator_verified())

        content = Text()
        content.append("Capture: ", style="dim")
        content.append(
            "RUNNING  " if capturing else "STOPPED  ",
            style="bold green" if capturing else "bold red",
        )
        content.append("Elapsed: ", style="dim")
        content.append(f"{elapsed:0.1f}s  ", style="bold white")
        content.append("Remaining: ", style="dim")
        content.append(
            (_format_duration(remaining) if remaining is not None else "until stopped")
            + "  ",
            style="bold yellow",
        )
        content.append("Confirmed: ", style="dim")
        content.append(f"{confirmed}  ", style="bold green")
        content.append("Candidates: ", style="dim")
        content.append(f"{candidates}  ", style="bold yellow")
        content.append("Admin verified: ", style="dim")
        content.append(f"{admin}", style="bold cyan")
        return Panel(content, border_style="red", padding=(0, 1))

    def build_observation_view(
        self,
        manager: EssidRevealManager,
        remaining: Optional[float],
        elapsed: float,
        capturing: bool,
    ) -> Group:
        footer = Panel(
            Text(
                "Ctrl+C = stop observation early. Only passive capture is "
                "running; no packets are transmitted.",
                style="dim white",
            ),
            border_style="grey37",
            padding=(0, 1),
        )
        return Group(
            self.build_target_panel(manager, remaining),
            self.build_findings_table(manager.engine),
            self.build_status_panel(manager, remaining, elapsed, capturing),
            footer,
        )

    def render_once(
        self,
        manager: EssidRevealManager,
        remaining: Optional[float] = None,
        elapsed: float = 0.0,
        capturing: bool = False,
    ) -> None:
        """Render the observation view once (used by tests / non-live output)."""
        self.console.print(self.build_observation_view(manager, remaining, elapsed, capturing))

    # ------------------------------------------------------- observation
    def observe(
        self,
        manager: EssidRevealManager,
        duration: Optional[float],
        stop_on_confirmed: bool = False,
    ) -> ObservationPeriod:
        """Show a responsive live view while one observation window runs."""
        state = {"remaining": duration, "elapsed": 0.0}

        panel = self

        class _ObservationView:
            def __rich_console__(self, console, options):
                yield panel.build_observation_view(
                    manager,
                    state["remaining"],
                    state["elapsed"],
                    manager.is_capturing(),
                )

        def on_tick(remaining: Optional[float], elapsed: float) -> None:
            state["remaining"] = remaining
            state["elapsed"] = elapsed

        live = Live(
            _ObservationView(),
            console=self.console,
            refresh_per_second=4,
            auto_refresh=True,
        )
        try:
            live.start()
            period = manager.observe(duration, tick_callback=on_tick, stop_on_confirmed=stop_on_confirmed)
        finally:
            live.stop()
            self.console.print()

        self.print_result_summary(manager, period)
        return period

    # ---------------------------------------------------- result summary
    def print_result_summary(self, manager: EssidRevealManager, period: Optional[ObservationPeriod] = None) -> None:
        engine = manager.engine
        confirmed = engine.get_passively_confirmed()
        admin = engine.get_administrator_verified()
        candidates = engine.get_candidates()

        if period is not None and period.stopped_by_user:
            self.console.print(
                f"[yellow]Observation stopped early after "
                f"{period.observed_seconds:.1f}s.[/yellow]"
            )

        if confirmed:
            seen = set()
            for finding in confirmed:
                if finding.essid_display in seen:
                    continue
                seen.add(finding.essid_display)
                self.console.print(
                    f"[bold green]Confirmed ESSID:[/bold green] "
                    f"[bold white]{finding.essid_display}[/bold white] "
                    f"[dim]({finding.frame_type}, {finding.evidence_source})[/dim]"
                )
        elif admin:
            names = ", ".join(sorted({f.essid_display for f in admin}))
            self.console.print(
                f"[bold cyan]Administrator-verified ESSID:[/bold cyan] "
                f"[bold white]{names}[/bold white] [dim](not recovered from frames)[/dim]"
            )
        elif candidates:
            self.console.print(
                f"[bold yellow]No confirmed ESSID.[/bold yellow] "
                f"{len(candidates)} candidate(s) observed; candidates are not "
                "proof of the target AP's SSID."
            )
        else:
            self.console.print(
                "[bold red]Result: UNKNOWN[/bold red] — no sufficiently "
                "reliable ESSID evidence was recovered."
            )

    # --------------------------------------------------------- details
    def show_details(self, manager: EssidRevealManager) -> None:
        findings = manager.engine.get_findings()
        if not findings:
            self.console.print("[yellow]No evidence records yet.[/yellow]")
            return

        self.console.print()
        self.console.print("[bold red]ESSID EVIDENCE DETAILS[/bold red]")
        for idx, finding in enumerate(findings, 1):
            table = Table.grid(padding=(0, 2))
            table.add_column(style="bold cyan", width=22)
            table.add_column(style="white")
            table.add_row("ESSID:", finding.essid_display)
            table.add_row("Classification:", _classification_text(finding))
            table.add_row("Evidence source:", finding.evidence_source)
            table.add_row("Frame type:", finding.frame_type)
            table.add_row("Target BSSID:", finding.target_bssid)
            table.add_row("Observed BSSID:", finding.observed_bssid or "-")
            table.add_row("Related client:", finding.client_mac or "-")
            table.add_row(
                "Client MAC type:",
                "Randomized (locally administered)"
                if finding.client_randomized
                else "Universal / not randomized",
            )
            table.add_row("SSID bytes:", str(finding.essid_length))
            table.add_row("Raw SSID bytes:", finding.essid_bytes.hex() or "-")
            table.add_row(
                "Advertised ID-length:",
                f"~{finding.advertised_id_length}"
                if finding.advertised_id_length
                else "unknown",
            )
            match = finding.length_matches_advertised
            table.add_row(
                "Length match:",
                "yes (not proof on its own)" if match is True
                else "no" if match is False
                else "n/a",
            )
            table.add_row("Evidence count:", str(finding.evidence_count))
            table.add_row("First seen:", finding.first_seen.strftime("%Y-%m-%d %H:%M:%S"))
            table.add_row("Last seen:", finding.last_seen.strftime("%Y-%m-%d %H:%M:%S"))
            table.add_row("Verification:", finding.verification_method)
            table.add_row("Confidence:", finding.confidence)
            self.console.print(
                Panel(
                    table,
                    title=f"[bold red]EVIDENCE #{idx} — {finding.essid_display}[/bold red]",
                    border_style="red",
                    padding=(0, 1),
                )
            )

    # ----------------------------------------------------- follow-up menu
    def show_followup_menu(self) -> str:
        self.console.print()
        self.console.print("[bold red]ESSID REVEAL — FOLLOW-UP[/bold red]")
        self.console.print(
            "[dim]Observation periods are not guaranteed ESSID recovery times.[/dim]"
        )
        for key, label, _ in ESSID_FOLLOWUP_OPTIONS:
            self.console.print(f"  [cyan]{key}.[/cyan] {label}")
        self.console.print(
            "  [cyan]d.[/cyan] View evidence details"
        )

        choices = [key for key, _, _ in ESSID_FOLLOWUP_OPTIONS] + ["d"]
        try:
            answer = Prompt.ask(
                "\nSelect action",
                choices=choices,
                default="6",
                show_choices=False,
            )
        except EOFError:
            return "6"
        return answer.strip().lower()

    # ------------------------------------------------- router assistance
    def ask_router_essid(self) -> Optional[str]:
        self.console.print()
        body = Text()
        body.append(
            "Administrator-assisted verification\n", style="bold cyan"
        )
        body.append(
            "The router's wireless configuration is authoritative for the "
            "SSID it is configured to broadcast, including when the SSID is "
            "hidden from normal scans.\n\n",
            style="white",
        )
        body.append(
            "1. Sign in to the router's administration page (use its LAN "
            "address; AirStrike does not log in for you).\n"
            "2. Open the wireless / Wi-Fi settings page.\n"
            "3. Locate the configured SSID (network name) for the target radio.\n"
            "4. Enter that value below.\n\n",
            style="dim white",
        )
        body.append(
            "Do not change router settings. A manually entered ESSID is recorded "
            "as administrator-verified, never as recovered from wireless frames.",
            style="yellow",
        )
        self.console.print(
            Panel(
                body,
                title="[bold red]ROUTER-ASSISTED VERIFICATION[/bold red]",
                border_style="red",
                padding=(1, 2),
            )
        )

        while True:
            try:
                answer = Prompt.ask(
                    "ESSID configured on the router (blank to cancel)",
                    default="",
                )
            except EOFError:
                return None
            if answer is None or answer == "":
                return None
            encoded = answer.encode("utf-8")
            if not encoded:
                self.console.print("[red]ESSID must not be empty.[/red]")
                continue
            if len(encoded) > 32:
                self.console.print(
                    f"[red]ESSID is {len(encoded)} bytes; the 802.11 maximum "
                    "is 32 bytes.[/red]"
                )
                continue
            return answer

    # ------------------------------------------------------------ deauth
    def confirm_deauth(self, client_count: int) -> bool:
        """Ask user to confirm deauthentication attack."""
        self.console.print()
        body = Text()
        body.append(
            "⚠  ACTIVE ATTACK: Deauthentication\n", style="bold yellow on red"
        )
        body.append(
            f"This will send deauthentication frames to {client_count} "
            f"client(s) associated with the target AP.\n\n",
            style="white",
        )
        body.append(
            "• This is an ACTIVE attack that transmits frames on the network.\n"
            "• Only use on networks you own or have explicit written authorization to test.\n"
            "• Deauthentication will disconnect users and may cause disruption.\n"
            "• Forced reconnections may reveal the hidden ESSID in probe/assoc frames.\n\n",
            style="bold yellow",
        )
        body.append(
            "AirStrike does NOT log in to routers or change settings.\n"
            "This action is recorded in the discovery report as an active attack.",
            style="dim white",
        )
        self.console.print(
            Panel(
                body,
                title="[bold red]DEAUTHENTICATION ATTACK CONFIRMATION[/bold red]",
                border_style="red",
                padding=(1, 2),
            )
        )
        try:
            return Prompt.ask(
                "Proceed with deauthentication attack?",
                choices=["y", "n"],
                default="n",
                show_choices=True,
            ) == "y"
        except EOFError:
            return False

    # ------------------------------------------------------ mode switch
    # AP-centered mode only; no mode switching supported.

    # ------------------------------------------------------------ report
    def show_report(self, report: EssidReport, saved_path=None) -> None:
        self.console.print()
        self.console.print(
            Panel(
                Text(report.status, style="bold white on red"),
                title="[bold red]ESSID DISCOVERY REPORT[/bold red]",
                border_style="red",
                padding=(0, 2),
            )
        )
        self.console.print(Markdown(report.to_markdown()))
        if saved_path is not None:
            self.console.print(f"[green]Report saved:[/green] {saved_path}")

    # ------------------------------------------------------------ footer
    def print_controls(self) -> None:
        self.console.print(
            Panel(
                Text(
                    "Controls: Ctrl+C = stop observation | d = evidence details | "
                    "5 = router verification | 7 = deauth clients | 8 = continuous until found | 6 = finish and report",
                    style="dim white",
                ),
                border_style="grey37",
                padding=(0, 1),
            )
        )
