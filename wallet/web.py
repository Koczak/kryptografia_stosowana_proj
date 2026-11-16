"""
Web UI server for the Wallet client and P2P Node Process Manager.
Each P2P node runs as an independent OS process (node/main.py), preserving strict separation
between Wallet and Node while allowing everything to be controlled from one browser window.
"""

import os
import sys
import json
import time
import atexit
import subprocess
import threading
import urllib.request
import urllib.parse
from collections import deque
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from typing import Dict, Any, List

from crypto import CryptoIdentity
from keystore import SecureWallet

# Import Blockchain module for running full system self-tests
NODE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "node"))
sys.path.insert(0, NODE_DIR)
from blockchain import Blockchain, Block


UI_FILE = os.path.join(os.path.dirname(__file__), "ui.html")
NODE_SCRIPT = os.path.join(NODE_DIR, "main.py")

managed_nodes: Dict[int, Dict[str, Any]] = {}
nodes_lock = threading.Lock()


def _log_reader(rpc_port: int, pipe: Any) -> None:
    """Background thread reading stdout/stderr from a node process."""
    try:
        for line in iter(pipe.readline, ""):
            text = line.rstrip("\r\n")
            if text:
                with nodes_lock:
                    if rpc_port in managed_nodes:
                        managed_nodes[rpc_port]["logs"].append(text)
    except Exception:
        pass
    finally:
        try:
            pipe.close()
        except Exception:
            pass


def start_node_process(p2p_port: int, rpc_port: int, peer_port: str = "") -> Dict[str, Any]:
    """Launch node/main.py as an independent subprocess."""
    with nodes_lock:
        existing = managed_nodes.get(rpc_port)
        if existing and existing["proc"].poll() is None:
            raise ValueError(f"Węzeł na porcie RPC {rpc_port} już działa.")

        for rp, info in managed_nodes.items():
            if info["proc"].poll() is None and info["p2p_port"] == p2p_port:
                raise ValueError(f"Port P2P {p2p_port} jest już zajęty przez węzeł RPC {rp}.")

        cmd = [sys.executable, "-u", NODE_SCRIPT, str(p2p_port), str(rpc_port)]
        if peer_port:
            cmd.append(str(peer_port))

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

        managed_nodes[rpc_port] = {
            "proc": proc,
            "p2p_port": p2p_port,
            "rpc_port": rpc_port,
            "peer_port": peer_port,
            "logs": deque(maxlen=80),
        }

        t = threading.Thread(target=_log_reader, args=(rpc_port, proc.stdout), daemon=True)
        t.start()

        return {
            "p2p_port": p2p_port,
            "rpc_port": rpc_port,
            "peer_port": peer_port,
            "pid": proc.pid,
        }


def stop_node_process(rpc_port: int) -> bool:
    """Stop a managed node subprocess."""
    with nodes_lock:
        info = managed_nodes.get(rpc_port)
        if not info:
            return False
        proc = info["proc"]
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
        info["logs"].append("[Stopped by user]")
        return True


def list_node_processes() -> List[Dict[str, Any]]:
    """Return status and recent logs of all managed node processes."""
    with nodes_lock:
        result = []
        for rpc_port in sorted(managed_nodes.keys()):
            info = managed_nodes[rpc_port]
            running = info["proc"].poll() is None
            result.append({
                "p2p_port": info["p2p_port"],
                "rpc_port": info["rpc_port"],
                "peer_port": info["peer_port"],
                "pid": info["proc"].pid,
                "running": running,
                "logs": list(info["logs"]),
            })
        return result


def cleanup_all_nodes() -> None:
    """Ensure all spawned node subprocesses are terminated on exit."""
    with nodes_lock:
        for info in managed_nodes.values():
            proc = info["proc"]
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    proc.kill()


atexit.register(cleanup_all_nodes)


def run_all_tests() -> List[Dict[str, Any]]:
    """Run all Milestone 1 & 2 verification tests and return raw execution logs."""
    results = []

    # Test 1: Identity
    t0 = time.perf_counter()
    trace = []
    try:
        id1 = CryptoIdentity.generate()
        trace.append(f"call: id1 = CryptoIdentity.generate()")
        trace.append(f"out:  len(private_bytes)={len(id1.private_bytes)} hex={id1.private_bytes.hex()}")
        trace.append(f"out:  len(public_bytes) ={len(id1.public_bytes)} hex={id1.public_key_hex}")
        trace.append(f"out:  address (Base58) ={id1.address}")
        assert len(id1.public_bytes) == 32 and len(id1.private_bytes) == 32
        trace.append("assert len(public_bytes)==32 and len(private_bytes)==32 -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append({"name": f"Test 1: Ed25519 + Base58 [{ms:.2f} ms]", "passed": True, "trace": trace})
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append({"name": "Test 1: Ed25519 + Base58", "passed": False, "trace": trace})
        return results

    # Test 2: Encryption
    t0 = time.perf_counter()
    trace = []
    try:
        pwd = "Password123!"
        w_data = SecureWallet.create_wallet_data(id1, pwd)
        c = w_data["crypto"]
        trace.append(f"call: w_data = SecureWallet.create_wallet_data(id1, {pwd!r})")
        trace.append(f"out:  cipher={c['cipher']} kdf={c['kdf']} iter={c['kdf_params']['iterations']}")
        trace.append(f"out:  salt  (16B) = {c['kdf_params']['salt']}")
        trace.append(f"out:  nonce (12B) = {c['nonce']}")
        trace.append(f"out:  ct+tag(48B) = {c['ciphertext']}")
        assert c["cipher"] == "aes-256-gcm" and len(bytes.fromhex(c["ciphertext"])) == 48
        trace.append("assert cipher=='aes-256-gcm' and len(ct+tag)==48 -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append({"name": f"Test 2: AES-256-GCM + PBKDF2 [{ms:.2f} ms]", "passed": True, "trace": trace})
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append({"name": "Test 2: AES-256-GCM + PBKDF2", "passed": False, "trace": trace})
        return results

    # Test 3: Wrong password
    t0 = time.perf_counter()
    trace = []
    try:
        salt_bytes = bytes.fromhex(w_data["crypto"]["kdf_params"]["salt"])
        key_good = SecureWallet._derive_symmetric_key("Password123!", salt_bytes)
        key_wrong = SecureWallet._derive_symmetric_key("WRONG_PASSWORD", salt_bytes)
        trace.append(f"call: _derive_symmetric_key('Password123!', salt)   -> {key_good.hex()}")
        trace.append(f"call: _derive_symmetric_key('WRONG_PASSWORD', salt) -> {key_wrong.hex()}")
        assert key_good != key_wrong
        trace.append("assert key_good != key_wrong -> OK")

        blocked = False
        try:
            trace.append("call: SecureWallet.unlock_wallet_data(w_data, 'WRONG_PASSWORD')")
            SecureWallet.unlock_wallet_data(w_data, "WRONG_PASSWORD")
        except ValueError as ve:
            blocked = True
            trace.append(f"raised: ValueError({str(ve)!r})")
        assert blocked is True
        trace.append("assert blocked is True -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append({"name": f"Test 3: Wrong Password / InvalidTag [{ms:.2f} ms]", "passed": True, "trace": trace})
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append({"name": "Test 3: Wrong Password / InvalidTag", "passed": False, "trace": trace})

    # Test 4: Signature
    t0 = time.perf_counter()
    trace = []
    try:
        unlocked = SecureWallet.unlock_wallet_data(w_data, "Password123!")
        trace.append("call: unlocked = SecureWallet.unlock_wallet_data(w_data, 'Password123!')")
        assert unlocked.private_bytes == id1.private_bytes
        trace.append(f"assert unlocked.private_bytes == id1.private_bytes -> OK ({unlocked.private_bytes.hex()[:16]}...)")

        msg = b"Sample transaction payload"
        bad_msg = b"Tampered payload"
        sig = unlocked.sign(msg)
        trace.append(f"call: sig = unlocked.sign({msg!r})")
        trace.append(f"out:  len(sig)={len(sig)} hex={sig.hex()}")

        v_ok = CryptoIdentity.verify(msg, sig, unlocked.public_bytes)
        v_bad = CryptoIdentity.verify(bad_msg, sig, unlocked.public_bytes)
        trace.append(f"call: CryptoIdentity.verify({msg!r}, sig, pub) -> {v_ok}")
        trace.append(f"call: CryptoIdentity.verify({bad_msg!r}, sig, pub) -> {v_bad}")
        assert v_ok is True and v_bad is False
        trace.append("assert v_ok is True and v_bad is False -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append({"name": f"Test 4: Ed25519 Sign & Verify [{ms:.2f} ms]", "passed": True, "trace": trace})
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append({"name": "Test 4: Ed25519 Sign & Verify", "passed": False, "trace": trace})

    # Test 5: Genesis
    t0 = time.perf_counter()
    trace = []
    try:
        bc = Blockchain()
        g = bc.chain[0]
        trace.append("call: bc = Blockchain()")
        trace.append(f"out:  chain[0].index={g.index} nonce={g.nonce} data={g.data!r}")
        trace.append(f"out:  chain[0].previous_hash={g.previous_hash}")
        trace.append(f"out:  chain[0].hash         ={g.hash}")
        valid = bc.is_valid_chain(bc.chain)
        trace.append(f"call: bc.is_valid_chain(bc.chain) -> {valid}")
        assert len(bc.chain) == 1 and g.index == 0 and g.previous_hash == "0" * 64 and valid is True
        trace.append("assert len==1 and index==0 and prev=='0'*64 and valid -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append({"name": f"Test 5: Genesis Block [{ms:.2f} ms]", "passed": True, "trace": trace})
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append({"name": "Test 5: Genesis Block", "passed": False, "trace": trace})
        return results

    # Test 6: Mining blocks
    t0 = time.perf_counter()
    trace = []
    try:
        b1 = bc.generate_next_block("Block #1 Data")
        ok1 = bc.add_block(b1)
        trace.append(f"call: b1 = bc.generate_next_block('Block #1 Data'); bc.add_block(b1) -> {ok1}")
        trace.append(f"out:  b1.prev={b1.previous_hash}")
        trace.append(f"out:  b1.hash={b1.hash}")

        b2 = bc.generate_next_block("Block #2 Data")
        ok2 = bc.add_block(b2)
        trace.append(f"call: b2 = bc.generate_next_block('Block #2 Data'); bc.add_block(b2) -> {ok2}")
        trace.append(f"out:  b2.prev={b2.previous_hash}")
        trace.append(f"out:  b2.hash={b2.hash}")

        assert ok1 and ok2 and b2.previous_hash == b1.hash and len(bc.chain) == 3 and bc.is_valid_chain(bc.chain)
        trace.append(f"assert b2.previous_hash == b1.hash and len(bc.chain)==3 -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append({"name": f"Test 6: Block Creation & SHA-256 Linking [{ms:.2f} ms]", "passed": True, "trace": trace})
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append({"name": "Test 6: Block Creation & SHA-256 Linking", "passed": False, "trace": trace})

    # Test 7: Tamper detection
    t0 = time.perf_counter()
    trace = []
    try:
        orig = bc.chain[1].data
        stored_hash = bc.chain[1].hash
        bc.chain[1].data = "Hacked data payload"
        recomputed = Block.calculate_hash(
            bc.chain[1].index, bc.chain[1].previous_hash, bc.chain[1].timestamp, bc.chain[1].data, bc.chain[1].nonce
        )
        valid_hacked = bc.is_valid_chain(bc.chain)
        trace.append(f"mutate: bc.chain[1].data = 'Hacked data payload' (was {orig!r})")
        trace.append(f"out:    stored_hash     = {stored_hash}")
        trace.append(f"out:    recomputed_hash = {recomputed}")
        trace.append(f"call:   bc.is_valid_chain(bc.chain) -> {valid_hacked}")
        assert stored_hash != recomputed and valid_hacked is False

        bc.chain[1].data = orig
        valid_restored = bc.is_valid_chain(bc.chain)
        trace.append(f"restore: bc.chain[1].data = {orig!r} -> is_valid_chain() = {valid_restored}")
        assert valid_restored is True
        trace.append("assert valid_hacked is False and valid_restored is True -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append({"name": f"Test 7: Chain Tamper Detection [{ms:.2f} ms]", "passed": True, "trace": trace})
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append({"name": "Test 7: Chain Tamper Detection", "passed": False, "trace": trace})

    # Test 8: Longest Chain Rule
    t0 = time.perf_counter()
    trace = []
    try:
        old_len = len(bc.chain)
        bc_longer = Blockchain()
        for i in range(1, 5):
            bc_longer.add_block(bc_longer.generate_next_block(f"Peer Block #{i}"))
        trace.append(f"state: len(local_chain)={old_len}, len(peer_chain)={len(bc_longer.chain)}")
        replaced = bc.replace_chain(bc_longer.chain)
        trace.append(f"call:  bc.replace_chain(bc_longer.chain) -> {replaced}")
        trace.append(f"out:   len(bc.chain)={len(bc.chain)} tip={bc.get_latest_block().hash}")
        assert replaced is True and len(bc.chain) == 5
        trace.append("assert replaced is True and len(bc.chain)==5 -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append({"name": f"Test 8: Consensus / Longest Chain Rule [{ms:.2f} ms]", "passed": True, "trace": trace})
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append({"name": "Test 8: Consensus / Longest Chain Rule", "passed": False, "trace": trace})

    return results


class WalletWebHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving UI, Node Manager, and local crypto API."""

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send_json(self, data: Any, status: int = 200) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            with open(UI_FILE, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return

        if parsed.path == "/api/tests":
            self._send_json({"tests": run_all_tests()})
            return

        if parsed.path == "/api/nodes/list":
            self._send_json({"nodes": list_node_processes()})
            return

        if parsed.path in ("/api/node/status", "/api/node/blocks"):
            port = params.get("port", ["3001"])[0]
            endpoint = "status" if parsed.path.endswith("status") else "blocks"
            url = f"http://127.0.0.1:{port}/{endpoint}"
            try:
                with urllib.request.urlopen(url, timeout=2.0) as resp:
                    self._send_json(json.loads(resp.read().decode("utf-8")))
            except Exception as e:
                self._send_json({"error": str(e)}, status=502)
            return

        self.send_error(404)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)
        body = self._read_json_body()

        if parsed.path == "/api/nodes/start":
            try:
                p2p_port = int(body.get("p2p_port", 6001))
                rpc_port = int(body.get("rpc_port", 3001))
                peer_port = str(body.get("peer_port", "")).strip()
                info = start_node_process(p2p_port, rpc_port, peer_port)
                self._send_json({"status": "started", "node": info})
            except Exception as e:
                self._send_json({"error": str(e)}, status=400)
            return

        if parsed.path == "/api/nodes/stop":
            try:
                rpc_port = int(body.get("rpc_port"))
                stopped = stop_node_process(rpc_port)
                self._send_json({"stopped": stopped})
            except Exception as e:
                self._send_json({"error": str(e)}, status=400)
            return

        if parsed.path == "/api/wallet/unlock":
            filepath = body.get("filepath", "wallet.json")
            password = body.get("password", "")
            try:
                if not os.path.exists(filepath):
                    identity = CryptoIdentity.generate()
                    keystore = SecureWallet.create_wallet_data(identity, password)
                    SecureWallet.save_file(filepath, keystore)
                    self._send_json({
                        "created": True,
                        "address": identity.address,
                        "public_key": identity.public_key_hex,
                        "keystore": keystore,
                    })
                else:
                    keystore = SecureWallet.load_file(filepath)
                    identity = SecureWallet.unlock_wallet_data(keystore, password)
                    self._send_json({
                        "created": False,
                        "address": identity.address,
                        "public_key": identity.public_key_hex,
                        "keystore": keystore,
                    })
            except Exception as e:
                self._send_json({"error": str(e)}, status=400)
            return

        if parsed.path == "/api/wallet/sign":
            filepath = body.get("filepath", "wallet.json")
            password = body.get("password", "")
            message = body.get("message", "")
            try:
                keystore = SecureWallet.load_file(filepath)
                identity = SecureWallet.unlock_wallet_data(keystore, password)
                sig = identity.sign(message.encode("utf-8"))
                self._send_json({
                    "signature_hex": sig.hex(),
                    "public_key_hex": identity.public_key_hex,
                })
            except Exception as e:
                self._send_json({"error": str(e)}, status=400)
            return

        if parsed.path == "/api/wallet/verify":
            message = body.get("message", "")
            sig_hex = body.get("signature_hex", "")
            pub_hex = body.get("public_key_hex", "")
            try:
                valid = CryptoIdentity.verify(
                    message.encode("utf-8"),
                    bytes.fromhex(sig_hex),
                    bytes.fromhex(pub_hex),
                )
                self._send_json({"valid": valid})
            except Exception:
                self._send_json({"valid": False})
            return

        if parsed.path == "/api/node/mine":
            port = params.get("port", ["3001"])[0]
            url = f"http://127.0.0.1:{port}/mine"
            try:
                req = urllib.request.Request(
                    url,
                    data=json.dumps({"data": body.get("data", "")}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    self._send_json(json.loads(resp.read().decode("utf-8")))
            except Exception as e:
                self._send_json({"error": str(e)}, status=502)
            return

        self.send_error(404)


def start_web_ui(port: int = 8080) -> None:
    """Start the Wallet Web UI server."""
    server = ThreadingHTTPServer(("127.0.0.1", port), WalletWebHandler)
    print(f"Panel Web UI uruchomiony pod adresem: http://127.0.0.1:{port}")
    print("Naciśnij Ctrl+C, aby zatrzymać serwer oraz wszystkie uruchomione węzły.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nZatrzymywanie panelu i węzłów sieci...")
    finally:
        cleanup_all_nodes()
        server.server_close()
