"""
P2P network node using WebSockets, Gossip protocol, and Blockchain synchronization.
"""

import os
import json
import time
import asyncio
from typing import Dict, Set, List, Optional, Union

import websockets
from websockets.asyncio.server import ServerConnection
from websockets.asyncio.client import ClientConnection
from aiohttp import web

from blockchain import Blockchain, Block

WebSocketConnection = Union[ServerConnection, ClientConnection]


class P2PNode:
    """P2P network node handling peer exchange, block propagation, and HTTP RPC."""

    def __init__(self, p2p_port: int, rpc_port: int) -> None:
        self.p2p_port: int = p2p_port
        self.rpc_port: int = rpc_port
        self.my_p2p_url: str = f"ws://127.0.0.1:{p2p_port}"
        self.node_id: str = f"node-{p2p_port}-{os.urandom(2).hex()}"
        self.start_time: float = time.time()

        self.active_sockets: Dict[WebSocketConnection, Optional[str]] = {}
        self.known_peers: Set[str] = {self.my_p2p_url}
        self.blockchain: Blockchain = Blockchain()

    def _is_self(self, url: str) -> bool:
        """Check whether the given URL points to this node."""
        return url == self.my_p2p_url or url.endswith(f":{self.p2p_port}")

    def log(self, msg: str) -> None:
        """Print timestamped log with node ID."""
        print(f"[{time.strftime('%H:%M:%S')}] [{self.node_id}] {msg}")

    async def _send(self, ws: WebSocketConnection, msg: dict) -> None:
        """Send JSON payload over WebSocket."""
        try:
            await ws.send(json.dumps(msg))
        except Exception:
            pass

    async def broadcast(self, msg: dict, exclude: Optional[WebSocketConnection] = None) -> None:
        """Broadcast a message to all currently connected peers except 'exclude'."""
        tasks = []
        for socket in list(self.active_sockets.keys()):
            if socket != exclude:
                tasks.append(self._send(socket, msg))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _handle_connection(self, ws: WebSocketConnection) -> None:
        """Handle incoming and outgoing WebSocket connections and P2P messaging."""
        handshake = {
            "type": "HANDSHAKE",
            "node_id": self.node_id,
            "sender_p2p_url": self.my_p2p_url,
            "known_peers": list(self.known_peers),
        }
        await self._send(ws, handshake)
        await self._send(ws, {"type": "QUERY_CHAIN"})

        try:
            async for raw in ws:
                data = json.loads(raw)
                msg_type = data.get("type")

                if msg_type == "HANDSHAKE":
                    remote_url = data.get("sender_p2p_url")
                    remote_id = data.get("node_id")

                    if remote_id == self.node_id or (remote_url and self._is_self(remote_url)):
                        await ws.close()
                        return

                    self.active_sockets[ws] = remote_url
                    if remote_url:
                        self.known_peers.add(remote_url)
                    self.log(f"Connected to peer: {remote_id} ({remote_url})")

                    for peer in data.get("known_peers", []):
                        if not self._is_self(peer) and peer not in self.known_peers:
                            self.known_peers.add(peer)
                            asyncio.create_task(self.connect_to_peer(peer))

                elif msg_type == "QUERY_CHAIN":
                    response = {
                        "type": "CHAIN_RESPONSE",
                        "chain": [b.to_dict() for b in self.blockchain.chain],
                    }
                    await self._send(ws, response)

                elif msg_type == "CHAIN_RESPONSE":
                    raw_chain = data.get("chain", [])
                    try:
                        received_chain = [Block.from_dict(b) for b in raw_chain]
                        if self.blockchain.replace_chain(received_chain):
                            self.log(
                                f"Synced blockchain with peer! New height: {len(self.blockchain.chain)} blocks "
                                f"(latest: {self.blockchain.get_latest_block().hash[:10]}...)"
                            )
                    except Exception as e:
                        self.log(f"Invalid chain received: {e}")

                elif msg_type == "NEW_BLOCK":
                    raw_block = data.get("block")
                    if raw_block:
                        try:
                            received_block = Block.from_dict(raw_block)
                            if self.blockchain.add_block(received_block):
                                self.log(
                                    f"Accepted NEW block #{received_block.index} "
                                    f"from network: {received_block.hash[:10]}... "
                                    f"Data: '{received_block.data}'"
                                )
                                await self.broadcast(data, exclude=ws)
                            elif received_block.index > self.blockchain.get_latest_block().index + 1:
                                self.log("Received block with higher index, requesting full chain...")
                                await self._send(ws, {"type": "QUERY_CHAIN"})
                        except Exception as e:
                            self.log(f"Error processing new block: {e}")

        except (websockets.exceptions.ConnectionClosed, Exception):
            pass
        finally:
            peer_url = self.active_sockets.pop(ws, None)
            self.log(f"Disconnected peer: {peer_url or 'client'}")

    async def connect_to_peer(self, peer_url: str) -> None:
        """Establish outgoing connection to a peer."""
        if self._is_self(peer_url) or peer_url in self.active_sockets.values():
            return
        try:
            self.log(f"Connecting to peer: {peer_url}...")
            client_ws = await websockets.connect(peer_url)
            self.active_sockets[client_ws] = peer_url
            self.known_peers.add(peer_url)
            await self._handle_connection(client_ws)
        except Exception as e:
            self.log(f"Connection failed to {peer_url}: {e}")

    async def _http_status(self, request: web.Request) -> web.Response:
        """HTTP RPC endpoint for wallet status query: GET /status."""
        connected = [url for url in self.active_sockets.values() if url]
        latest_block = self.blockchain.get_latest_block()
        data = {
            "node_id": self.node_id,
            "status": "ONLINE",
            "p2p_url": self.my_p2p_url,
            "rpc_port": self.rpc_port,
            "uptime_seconds": int(time.time() - self.start_time),
            "connected_peers_count": len(connected),
            "connected_peers": connected,
            "all_known_peers": list(self.known_peers),
            "blockchain_height": len(self.blockchain.chain),
            "latest_block_index": latest_block.index,
            "latest_block_hash": latest_block.hash,
        }
        return web.json_response(data)

    async def _http_get_blocks(self, request: web.Request) -> web.Response:
        """HTTP RPC endpoint to inspect entire blockchain: GET /blocks."""
        chain_data = [b.to_dict() for b in self.blockchain.chain]
        return web.json_response({
            "length": len(chain_data),
            "chain": chain_data,
        })

    async def _http_mine_block(self, request: web.Request) -> web.Response:
        """HTTP RPC endpoint to trigger mining a new block: POST /mine or GET /mine."""
        payload_data = f"Block #{len(self.blockchain.chain)} mined by {self.node_id}"
        if request.method == "POST":
            try:
                body = await request.json()
                if "data" in body:
                    payload_data = body["data"]
            except Exception:
                pass
        elif "data" in request.query:
            payload_data = request.query["data"]

        new_block = self.blockchain.generate_next_block(data=payload_data)

        if self.blockchain.add_block(new_block):
            self.log(
                f"MINED new block #{new_block.index} ({new_block.hash[:10]}...). "
                f"Broadcasting to {len(self.active_sockets)} peers..."
            )
            broadcast_msg = {
                "type": "NEW_BLOCK",
                "block": new_block.to_dict(),
            }
            await self.broadcast(broadcast_msg)

            return web.json_response({
                "status": "SUCCESS",
                "message": "Block mined and broadcasted to network",
                "block": new_block.to_dict(),
            })

        return web.json_response(
            {"status": "ERROR", "message": "Failed to add mined block to chain"},
            status=500,
        )

    async def run(self, initial_peers: Optional[List[str]] = None) -> None:
        """Start WebSocket P2P server and HTTP RPC service."""
        self.log(f"Starting P2P on {self.my_p2p_url} | HTTP RPC on http://127.0.0.1:{self.rpc_port}")

        p2p_server = await websockets.serve(self._handle_connection, "127.0.0.1", self.p2p_port)

        app = web.Application()
        app.router.add_get("/status", self._http_status)
        app.router.add_get("/blocks", self._http_get_blocks)
        app.router.add_get("/mine", self._http_mine_block)
        app.router.add_post("/mine", self._http_mine_block)

        runner = web.AppRunner(app)
        await runner.setup()
        await web.TCPSite(runner, "127.0.0.1", self.rpc_port).start()

        for peer in (initial_peers or []):
            asyncio.create_task(self.connect_to_peer(peer))

        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            p2p_server.close()
            await p2p_server.wait_closed()
            await runner.cleanup()
