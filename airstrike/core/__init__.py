"""Core modules for AirStrike."""

from .tool_detection import detect_tools, ToolDetector, ToolInfo
from .process_manager import ProcessManager, ManagedProcess, ProcessResult
from .interface import InterfaceManager, WirelessInterface
from .monitor_mode import MonitorModeManager, MonitorModeResult
from .network_scanner import NetworkScanner, ScanSession
from .client_scanner import ClientScanner, ClientScanSession
from .packet_capture import PacketCaptureManager, CaptureSession
from .packet_analyzer import PacketAnalyzer, DeauthEvent, DisassocEvent, ClientDeauthReport
from .selection_parser import SelectionParser, SelectionResult, SelectionItem, ParseError
from .cleanup import CleanupManager, cleanup_manager, register_cleanup, run_cleanup, setup_signals

__all__ = [
    "detect_tools",
    "ToolDetector",
    "ToolInfo",
    "ProcessManager",
    "ManagedProcess",
    "ProcessResult",
    "InterfaceManager",
    "WirelessInterface",
    "MonitorModeManager",
    "MonitorModeResult",
    "NetworkScanner",
    "ScanSession",
    "ClientScanner",
    "ClientScanSession",
    "PacketCaptureManager",
    "CaptureSession",
    "PacketAnalyzer",
    "DeauthEvent",
    "DisassocEvent",
    "ClientDeauthReport",
    "SelectionParser",
    "SelectionResult",
    "SelectionItem",
    "ParseError",
    "CleanupManager",
    "cleanup_manager",
    "register_cleanup",
    "run_cleanup",
    "setup_signals",
]