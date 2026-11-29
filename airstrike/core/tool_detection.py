"""Native tool detection for Kali Linux wireless utilities."""

import subprocess
import shutil
from dataclasses import dataclass
from typing import Optional, Dict, List
from pathlib import Path


@dataclass
class ToolInfo:
    """Information about a detected tool."""
    name: str
    path: str
    version: str
    available: bool
    supports_required_features: bool = True
    notes: str = ""


class ToolDetector:
    """Detects and validates required Kali wireless utilities."""

    REQUIRED_TOOLS = [
        "airmon-ng",
        "airodump-ng",
        "aireplay-ng",
        "iw",
        "ip",
        "rfkill",
    ]

    def __init__(self):
        self.tools: Dict[str, ToolInfo] = {}
        self._detect_all()

    def _run_version_check(self, tool: str, args: List[str]) -> str:
        """Run a tool with version args and return output."""
        try:
            result = subprocess.run(
                [tool] + args,
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.stdout + result.stderr
        except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError):
            return ""

    def _detect_airmon_ng(self) -> ToolInfo:
        path = shutil.which("airmon-ng")
        if not path:
            return ToolInfo("airmon-ng", "", "unknown", False, notes="Not found in PATH")
        
        output = self._run_version_check(path, [])
        version = "unknown"
        for line in output.split('\n'):
            if 'airmon-ng' in line.lower() and any(c.isdigit() for c in line):
                version = line.strip()
                break
        
        return ToolInfo(
            name="airmon-ng",
            path=path,
            version=version,
            available=True,
            supports_required_features=True
        )

    def _detect_airodump_ng(self) -> ToolInfo:
        path = shutil.which("airodump-ng")
        if not path:
            return ToolInfo("airodump-ng", "", "unknown", False, notes="Not found in PATH")
        
        output = self._run_version_check(path, ["--help"])
        version = "unknown"
        for line in output.split('\n'):
            if 'airodump-ng' in line.lower() and any(c.isdigit() for c in line):
                version = line.strip()
                break
        
        return ToolInfo(
            name="airodump-ng",
            path=path,
            version=version,
            available=True,
            supports_required_features=True
        )

    def _detect_aireplay_ng(self) -> ToolInfo:
        path = shutil.which("aireplay-ng")
        if not path:
            return ToolInfo("aireplay-ng", "", "unknown", False, notes="Not found in PATH")
        
        output = self._run_version_check(path, ["--help"])
        version = "unknown"
        for line in output.split('\n'):
            if 'aireplay-ng' in line.lower() and any(c.isdigit() for c in line):
                version = line.strip()
                break
        
        return ToolInfo(
            name="aireplay-ng",
            path=path,
            version=version,
            available=True,
            supports_required_features=True
        )

    def _detect_iw(self) -> ToolInfo:
        path = shutil.which("iw")
        if not path:
            return ToolInfo("iw", "", "unknown", False, notes="Not found in PATH")
        
        output = self._run_version_check(path, ["--version"])
        version = output.strip() or "unknown"
        
        return ToolInfo(
            name="iw",
            path=path,
            version=version,
            available=True,
            supports_required_features=True
        )

    def _detect_ip(self) -> ToolInfo:
        path = shutil.which("ip")
        if not path:
            return ToolInfo("ip", "", "unknown", False, notes="Not found in PATH")
        
        output = self._run_version_check(path, ["-V"])
        version = output.strip() or "unknown"
        
        return ToolInfo(
            name="ip",
            path=path,
            version=version,
            available=True,
            supports_required_features=True
        )

    def _detect_rfkill(self) -> ToolInfo:
        path = shutil.which("rfkill")
        if not path:
            return ToolInfo("rfkill", "", "unknown", False, notes="Not found in PATH")
        
        output = self._run_version_check(path, ["--version"])
        version = output.strip() or "unknown"
        
        return ToolInfo(
            name="rfkill",
            path=path,
            version=version,
            available=True,
            supports_required_features=True
        )

    def _detect_all(self) -> None:
        """Detect all required tools."""
        detectors = {
            "airmon-ng": self._detect_airmon_ng,
            "airodump-ng": self._detect_airodump_ng,
            "aireplay-ng": self._detect_aireplay_ng,
            "iw": self._detect_iw,
            "ip": self._detect_ip,
            "rfkill": self._detect_rfkill,
        }
        
        for name, detector in detectors.items():
            self.tools[name] = detector()

    def get_tool(self, name: str) -> Optional[ToolInfo]:
        """Get tool info by name."""
        return self.tools.get(name)

    def all_available(self) -> bool:
        """Check if all required tools are available."""
        return all(tool.available for tool in self.tools.values())

    def get_missing_tools(self) -> List[str]:
        """Get list of missing tool names."""
        return [name for name, tool in self.tools.items() if not tool.available]

    def get_summary(self) -> str:
        """Get a formatted summary of tool detection."""
        lines = ["Tool Detection Summary:", "=" * 50]
        for name in self.REQUIRED_TOOLS:
            tool = self.tools.get(name)
            if tool:
                status = "✓" if tool.available else "✗"
                lines.append(f"  {status} {name:15s} {tool.path:30s} v{tool.version}")
            else:
                lines.append(f"  ✗ {name:15s} {'NOT DETECTED':30s}")
        return "\n".join(lines)

    def get_install_guidance(self) -> str:
        """Get installation guidance for missing tools."""
        missing = self.get_missing_tools()
        if not missing:
            return "All required tools are available."
        
        lines = ["Missing tools detected:", "=" * 50]
        for tool in missing:
            if tool in ["airmon-ng", "airodump-ng", "aireplay-ng"]:
                lines.append(f"  {tool}: sudo apt update && sudo apt install aircrack-ng")
            elif tool == "iw":
                lines.append(f"  {tool}: sudo apt update && sudo apt install iw")
            elif tool == "ip":
                lines.append(f"  {tool}: sudo apt update && sudo apt install iproute2")
            elif tool == "rfkill":
                lines.append(f"  {tool}: sudo apt update && sudo apt install rfkill")
        return "\n".join(lines)


def detect_tools() -> ToolDetector:
    """Convenience function to detect tools."""
    return ToolDetector()