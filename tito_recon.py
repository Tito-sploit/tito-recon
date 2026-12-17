#!/usr/bin/env python3
"""Tito Recon - authorized domain reconnaissance with a client-ready report.

    python3 tito_recon.py -d example.com --authorized

Standard library only. Python 3.8+.
"""

import sys

from titorecon.cli import main

if __name__ == "__main__":
    sys.exit(main())
