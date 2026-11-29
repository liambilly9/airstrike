# AirStrike - Wireless Security Auditing Toolkit

A professional Kali Linux wireless auditing application that orchestrates native wireless utilities (airmon-ng, airodump-ng, iw, ip, rfkill) through a modern terminal interface.

## Features

- **Native Tool Integration**: Uses airmon-ng, airodump-ng, iw, ip, rfkill as subprocesses
- **Monitor Mode Management**: Automatic monitor mode initialization via airmon-ng
- **Network Discovery**: Continuous wireless scanning with live updating table
- **Client Discovery**: Passive client observation for selected networks
- **Packet Analysis**: Deauthentication/disassociation frame detection (passive only)
- **Professional Terminal UI**: Rich-based interface with dark theme, red/white accents
- **Global Installation**: Installs to `/usr/local/bin/airstrike` for system-wide access

## Installation

### Quick Install (Recommended)

```bash
cd ~/Tools/airstrike
sudo pip3 install -e .
```

This installs the `airstrike` command globally at `/usr/local/bin/airstrike`.

### Manual Install

```bash
cd ~/Tools/airstrike
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

### Uninstall

```bash
sudo pip3 uninstall airstrike
```

Note: Source code remains in `~/Tools/airstrike/`.

## Usage

### Check Tool Availability

```bash
airstrike --check-tools
```

### Network Discovery

```bash
sudo airstrike listwifi
```

With automatic process conflict resolution:

```bash
sudo airstrike listwifi --kill
```

### Options

```
usage: airstrike listwifi [-h] [--kill] [-i INTERFACE] [-c CHANNEL] [--no-client-scan]

Discover wireless networks and clients

options:
  -h, --help            show this help message and exit
  --kill                Run 'airmon-ng check kill' before starting monitor mode
  -i, --interface INTERFACE
                        Wireless interface to use (auto-detect if not specified)
  -c, --channel CHANNEL
                        Specific channel to scan (default: hop all channels)
  --no-client-scan      Skip client discovery phase
```

## Requirements

- Kali Linux (or compatible distribution with wireless tools)
- Python 3.10+
- Root privileges (for monitor mode and packet capture)
- Wireless adapter supporting monitor mode

### Required System Tools

- `aircrack-ng` (airmon-ng, airodump-ng, aireplay-ng)
- `iw`
- `iproute2` (ip)
- `rfkill`

Install on Kali/Debian:
```bash
sudo apt update && sudo apt install aircrack-ng iw iproute2 rfkill
```

## Architecture

```
airstrike/
├── airstrike.py              # Main entry point
├── pyproject.toml            # Package configuration
├── requirements.txt          # Python dependencies
├── core/                     # Core functionality
│   ├── tool_detection.py     # Native tool detection
│   ├── process_manager.py    # Background process management
│   ├── interface.py          # Wireless interface management
│   ├── monitor_mode.py       # Monitor mode via airmon-ng
│   ├── network_scanner.py    # Network discovery via airodump-ng
│   ├── client_scanner.py     # Client discovery
│   ├── packet_capture.py     # Packet capture management
│   ├── packet_analyzer.py    # Deauth/disassoc analysis (passive)
│   ├── selection_parser.py   # Selection string parsing
│   └── cleanup.py            # Resource cleanup
├── parsers/
│   └── airodump_parser.py    # CSV output parsing
├── ui/
│   ├── banner.py             # Branding and banners
│   ├── network_table.py      # Network discovery table
│   ├── client_table.py       # Client discovery table
│   └── prompts.py            # User prompts
├── tests/                    # Unit tests
├── logs/                     # Application logs
└── captures/                 # Packet captures
```

## Key Design Principles

1. **Native Tool Orchestration**: AirStrike doesn't reimplement wireless scanning - it manages airmon-ng, airodump-ng as subprocesses
2. **Passive Analysis Only**: No deauth/disassoc transmission - only detection and analysis
3. **Structured Output Parsing**: Uses airodump-ng's CSV output instead of terminal scraping
4. **Process Management**: Robust background process handling with cleanup
5. **Professional UI**: Rich-based terminal interface with live updates

## Testing

```bash
# Run all tests
cd ~/Tools/airstrike
python -m pytest tests/ -v

# Run specific test module
python -m pytest tests/test_tool_detection.py -v
```

## License

MIT License