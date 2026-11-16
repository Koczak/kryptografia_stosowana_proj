"""
Wallet & Network Web UI entrypoint.
Usage:
  python wallet/main.py [port=8080]
"""

import sys
from web import start_web_ui


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    start_web_ui(port)


if __name__ == "__main__":
    main()
