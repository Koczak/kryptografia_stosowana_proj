"""
P2P network node using WebSockets, Gossip protocol, Mempool, PoW Mining, and HTTP RPC.
"""

import os
import json
import time
import asyncio
import urllib.parse
from typing import Dict, Set, List, Optional, Union, Tuple

import websockets
from websockets.asyncio.server import ServerConnection
from websockets.asyncio.client import ClientConnection
from aiohttp import web

from blockchain import Blockchain, Block
from transaction import Transaction

WebSocketConnection = Union[ServerConnection, ClientConnection]


class P2PNode:
    """P2P network node handling peer exchange, mempool, PoW mining, and HTTP RPC."""

    def __init__(
        self,
        p2p_port: int,
        rpc_port: int,
        public_host: str = "127.0.0.1",
        bind_host: str = "0.0.0.0",
    ) -> None:
        self.p2p_port: int = p2p_port
        self.rpc_port: int = rpc_port
        self.public_host: str = public_host
        self.bind_host: str = bind_host
        self.my_p2p_url: str = f"ws://{public_host}:{p2p_port}"
        self.node_id: str = f"node-{p2p_port}-{os.urandom(2).hex()}"
        self.default_miner_address: str = f"miner-{p2p_port}"
        self.start_time: float = time.time()

        self.active_sockets: Dict[WebSocketConnection, Optional[str]] = {}
        self.known_peers: Set[str] = {self.my_p2p_url}
        self.blockchain: Blockchain = Blockchain()
        self.mempool: List[Transaction] = []

    def _is_self(self, url: str) -> bool:
        """Check whether the given URL points to this node."""
        if url == self.my_p2p_url:
            return True
        parsed = urllib.parse.urlparse(url)
        if parsed.port != self.p2p_port:
            return False
        return (parsed.hostname or "") in (
            self.public_host,
            "127.0.0.1",
            "localhost",
            "0.0.0.0",
        )

    def log(self, msg: str) -> None:
        """Print timestamped log with node ID."""
        print(f"[{time.strftime('%H:%M:%S')}] [{self.node_id}] {msg}")

    def add_transaction(self, tx: Transaction, quiet_dup: bool = False) -> Tuple[bool, str]:
        """Validate and add a transaction to the local mempool."""
        ok, reason = self.blockchain.validate_transaction_for_mempool(tx, self.mempool)
        if not ok:
            if not (quiet_dup and "already in mempool" in reason):
                self.log(f"REJECTED TX {tx.tx_id[:10]}...: {reason}")
            return False, reason

        self.mempool.append(tx)
        self.log(
            f"Mempool +TX {tx.tx_id[:10]}... "
            f"({tx.sender[:8]}... -> {tx.recipient[:8]}...: {tx.amount}, nonce={tx.nonce})"
        )
        return True, "Transaction accepted into mempool."

    def prune_mempool(self) -> None:
        """Remove confirmed or invalidated transactions after chain updates."""
        confirmed_ids: Set[str] = set()
        for block in self.blockchain.chain[1:]:
            if isinstance(block.data, list):
                for item in block.data:
                    if isinstance(item, dict) and "tx_id" in item:
                        confirmed_ids.add(item["tx_id"])

        kept: List[Transaction] = []
        for tx in self.mempool:
            if tx.tx_id in confirmed_ids:
                continue
            ok, _ = self.blockchain.validate_transaction_for_mempool(tx, kept)
            if ok:
                kept.append(tx)
        self.mempool = kept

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
        await self._send(ws, {"type": "QUERY_MEMPOOL"})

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
                            self.prune_mempool()
                            self.log(
                                f"Synced blockchain with peer! New height: {len(self.blockchain.chain)} blocks "
                                f"(latest: {self.blockchain.get_latest_block().hash[:10]}...)"
                            )
                    except Exception as e:
                        self.log(f"Invalid chain received: {e}")

                elif msg_type == "QUERY_MEMPOOL":
                    await self._send(
                        ws,
                        {
                            "type": "MEMPOOL_RESPONSE",
                            "mempool": [tx.to_dict() for tx in self.mempool],
                        },
                    )

                elif msg_type == "MEMPOOL_RESPONSE":
                    for raw_tx in data.get("mempool", []):
                        try:
                            tx = Transaction.from_dict(raw_tx)
                            self.add_transaction(tx, quiet_dup=True)
                        except Exception:
                            pass

                elif msg_type == "NEW_TRANSACTION":
                    raw_tx = data.get("transaction")
                    if raw_tx:
                        try:
                            tx = Transaction.from_dict(raw_tx)
                            ok, _ = self.add_transaction(tx, quiet_dup=True)
                            if ok:
                                await self.broadcast(data, exclude=ws)
                        except Exception as e:
                            self.log(f"Error processing new transaction: {e}")

                elif msg_type == "NEW_BLOCK":
                    raw_block = data.get("block")
                    if raw_block:
                        try:
                            received_block = Block.from_dict(raw_block)
                            if self.blockchain.add_block(received_block):
                                self.prune_mempool()
                                tx_count = (
                                    len(received_block.data)
                                    if isinstance(received_block.data, list)
                                    else 0
                                )
                                self.log(
                                    f"Accepted NEW block #{received_block.index} "
                                    f"(nonce={received_block.nonce}, txs={tx_count}): "
                                    f"{received_block.hash[:12]}..."
                                )
                                await self.broadcast(data, exclude=ws)
                            elif (
                                received_block.index
                                > self.blockchain.get_latest_block().index + 1
                            ):
                                self.log(
                                    "Received block with higher index, requesting full chain..."
                                )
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
            "difficulty": self.blockchain.difficulty,
            "mining_reward": self.blockchain.mining_reward,
            "mempool_count": len(self.mempool),
        }
        return web.json_response(data)

    async def _http_get_blocks(self, request: web.Request) -> web.Response:
        """HTTP RPC endpoint to inspect entire blockchain: GET /blocks."""
        chain_data = [b.to_dict() for b in self.blockchain.chain]
        return web.json_response(
            {
                "length": len(chain_data),
                "chain": chain_data,
            }
        )

    async def _http_get_mempool(self, request: web.Request) -> web.Response:
        """HTTP RPC endpoint to inspect pending mempool transactions: GET /mempool."""
        return web.json_response(
            {
                "count": len(self.mempool),
                "transactions": [tx.to_dict() for tx in self.mempool],
            }
        )

    async def _http_get_balance(self, request: web.Request) -> web.Response:
        """HTTP RPC endpoint to inspect account balance/nonce or all accounts: GET /balance."""
        address = request.query.get("address", "").strip()
        if address:
            conf_bal, conf_nonce = self.blockchain.compute_state()
            pend_bal, pend_nonce = self.blockchain.get_pending_state(self.mempool)
            return web.json_response(
                {
                    "address": address,
                    "balance": conf_bal.get(address, 0.0),
                    "nonce": conf_nonce.get(address, 0),
                    "pending_balance": pend_bal.get(address, 0.0),
                    "pending_nonce": pend_nonce.get(address, 0),
                }
            )
        return web.json_response(
            {
                "accounts": self.blockchain.get_all_accounts(self.mempool),
            }
        )

    async def _http_submit_tx(self, request: web.Request) -> web.Response:
        """HTTP RPC endpoint to submit a signed transaction: POST /transaction."""
        try:
            body = await request.json()
            tx = Transaction.from_dict(body)
        except Exception as e:
            return web.json_response(
                {"status": "REJECTED", "error": f"Malformed transaction JSON: {e}"},
                status=400,
            )

        ok, msg = self.add_transaction(tx)
        if not ok:
            return web.json_response(
                {"status": "REJECTED", "error": msg},
                status=400,
            )

        await self.broadcast({"type": "NEW_TRANSACTION", "transaction": tx.to_dict()})
        return web.json_response(
            {
                "status": "ACCEPTED",
                "message": msg,
                "transaction": tx.to_dict(),
            }
        )

    async def _http_mine_block(self, request: web.Request) -> web.Response:
        """HTTP RPC endpoint to mine a new PoW block with coinbase + mempool txs."""
        miner_address = self.default_miner_address
        if request.method == "POST":
            try:
                body = await request.json()
                if isinstance(body, dict) and str(body.get("miner_address", "")).strip():
                    miner_address = str(body["miner_address"]).strip()
            except Exception:
                pass
        elif request.query.get("miner_address", "").strip():
            miner_address = request.query["miner_address"].strip()

        snapshot_chain = list(self.blockchain.chain)
        snapshot_mempool = list(self.mempool)

        try:
            new_block = await asyncio.to_thread(
                self.blockchain.mine_block,
                miner_address,
                snapshot_mempool,
                snapshot_chain,
            )
        except Exception as e:
            return web.json_response(
                {"status": "ERROR", "error": str(e)},
                status=400,
            )

        if self.blockchain.add_block(new_block):
            self.prune_mempool()
            tx_count = len(new_block.data) if isinstance(new_block.data, list) else 0
            self.log(
                f"MINED PoW block #{new_block.index} (nonce={new_block.nonce}, "
                f"txs={tx_count}, miner={miner_address[:12]}...) "
                f"hash={new_block.hash[:12]}... -> broadcasting to {len(self.active_sockets)} peers"
            )
            broadcast_msg = {
                "type": "NEW_BLOCK",
                "block": new_block.to_dict(),
            }
            await self.broadcast(broadcast_msg)

            return web.json_response(
                {
                    "status": "SUCCESS",
                    "message": "PoW block mined and broadcasted to network",
                    "block": new_block.to_dict(),
                }
            )

        return web.json_response(
            {
                "status": "ERROR",
                "error": "Chain updated during mining; mined block no longer attaches to tip.",
            },
            status=409,
        )

    async def run(self, initial_peers: Optional[List[str]] = None) -> None:
        """Start WebSocket P2P server and HTTP RPC service."""
        self.log(
            f"Starting P2P on {self.my_p2p_url} | HTTP RPC on http://127.0.0.1:{self.rpc_port} "
            f"| PoW difficulty={self.blockchain.difficulty}"
        )

        p2p_server = await websockets.serve(self._handle_connection, self.bind_host, self.p2p_port)

        app = web.Application()
        app.router.add_get("/status", self._http_status)
        app.router.add_get("/blocks", self._http_get_blocks)
        app.router.add_get("/mempool", self._http_get_mempool)
        app.router.add_get("/balance", self._http_get_balance)
        app.router.add_post("/transaction", self._http_submit_tx)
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
