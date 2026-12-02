#!/usr/bin/env python3
"""
AirStrike - Kali Linux Wireless Security Auditing Toolkit
Main entry point.

The application logic lives in dedicated modules:

- airstrike.app               -- AirStrikeApp (application assembly, discovery sessions)
- airstrike.cli               -- command-line interface (parser, commands, main entry)
- airstrike.monitor_session   -- client monitoring session and deauth budget sharing
- airstrike.deauth_attack     -- deauth attack execution (aireplay-ng runners)
- airstrike.essid_reveal_flow -- ESSID reveal workflow

The public names are re-exported here so the ``airstrike.__main__:main``
entry point and existing imports keep working.
"""

import logging
import sys

from airstrike.app import AirStrikeApp
from airstrike.monitor_session import (
    MONITOR_INITIAL_DETECTION_TRIES,
    MONITOR_DETECTION_WAIT_SECONDS,
    MONITOR_ENFORCE_INTERVAL_SECONDS,
    share_deauth_budget,
)
from airstrike.cli import (
    create_parser,
    cmd_check_tools,
    cmd_listwifi,
    cmd_listhosts,
    cmd_interactive_menu,
    main,
)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

if __name__ == "__main__":
    sys.exit(main())
