"""
P2P Node entrypoint.
Usage:
  python node/main.py [p2p_port] [rpc_port] [peer] [--lan] [--host IP]

Examples:
  python node/main.py 6001 3001
  python node/main.py 6002 3002 6001
  python node/main.py 6001 3001 --lan
  python node/main.py 6001 3001 192.168.1.10:6001 --lan
"""

import socket
import asyncio
import argparse
from typing import Optional

from p2p import P2PNode


def detect_lan_ip() -> str:
    """Detect the local LAN IPv4 address without sending network traffic."""
    for target in (("8.8.8.8", 80), ("10.255.255.255", 1)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(target)
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127."):
                    return ip
        except OSError:
            continue
    return "127.0.0.1"


def normalize_peer_url(raw_peer: str) -> Optional[str]:
    """Convert a port, host:port, or ws:// URL into a full WebSocket peer URL."""
    peer = raw_peer.strip()
    if not peer:
        return None
    if peer.startswith(("ws://", "wss://")):
        return peer
    if ":" in peer:
        return f"ws://{peer}"
    return f"ws://127.0.0.1:{peer}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Start a P2P Blockchain Node")
    parser.add_argument("p2p_port", nargs="?", type=int, default=6001)
    parser.add_argument("rpc_port", nargs="?", type=int, default=3001)
    parser.add_argument("peer", nargs="?", default="", help="Port (6001) or host:port (192.168.1.10:6001)")
    parser.add_argument("--lan", action="store_true", help="Advertise auto-detected LAN IP instead of 127.0.0.1")
    parser.add_argument("--host", default="", help="Explicit public IP/hostname to advertise to peers")
    args = parser.parse_args()

    public_host = args.host.strip() or (detect_lan_ip() if args.lan else "127.0.0.1")
    peer_url = normalize_peer_url(args.peer)
    initial_peers = [peer_url] if peer_url else []

    node = P2PNode(p2p_port=args.p2p_port, rpc_port=args.rpc_port, public_host=public_host)

    try:
        asyncio.run(node.run(initial_peers=initial_peers))
    except KeyboardInterrupt:
        print(f"\nStopped node on port {args.p2p_port}.")


if __name__ == "__main__":
    main()
