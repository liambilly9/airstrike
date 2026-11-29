"""AirStrike banner and branding."""

from rich.console import Console
from rich.text import Text
from rich.panel import Panel
from rich.align import Align


BANNER_TEXT = """
╔════════════════════════════════════════════════════════════╗
║                     AIRSTRIKE                              ║
║         WIRELESS SECURITY AUDITING TOOLKIT                 ║
╚════════════════════════════════════════════════════════════╝
"""

SHORT_BANNER = "AIRSTRIKE - Wireless Security Auditing Toolkit"


def print_banner(console: Console = None) -> None:
    """Print the AirStrike banner."""
    if console is None:
        console = Console()
    
    banner = Text()
    banner.append("╔════════════════════════════════════════════════════════════╗\n", style="bold red")
    banner.append("║                     AIRSTRIKE                              ║\n", style="bold white on red")
    banner.append("║         WIRELESS SECURITY AUDITING TOOLKIT                 ║\n", style="bold red")
    banner.append("╚════════════════════════════════════════════════════════════╝", style="bold red")
    
    console.print(Align.center(banner))
    console.print()


def print_section_header(console: Console, title: str, subtitle: str = "") -> None:
    """Print a section header."""
    text = Text()
    text.append("▶ ", style="bold red")
    text.append(title, style="bold white")
    if subtitle:
        text.append(f" — {subtitle}", style="dim white")
    console.print(text)
    console.print()


def print_status(console: Console, label: str, value: str, style: str = "white") -> None:
    """Print a status line."""
    text = Text()
    text.append(f"  {label}: ", style="dim white")
    text.append(value, style=style)
    console.print(text)


def create_info_panel(title: str, content: str, style: str = "red") -> Panel:
    """Create an info panel."""
    return Panel(
        content,
        title=f"[bold {style}]{title}[/bold {style}]",
        border_style=style,
        padding=(1, 2),
    )