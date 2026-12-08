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
import urllib.error
from collections import deque
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from typing import Dict, Any, List, Optional, Tuple

from crypto import CryptoIdentity
from keystore import SecureWallet

# Import Node core modules for running full system self-tests and transaction serialization
NODE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "node"))
sys.path.insert(0, NODE_DIR)
from blockchain import Blockchain, Block
from transaction import Transaction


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


def start_node_process(
    p2p_port: int, rpc_port: int, peer_port: str = "", lan_mode: bool = False
) -> Dict[str, Any]:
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
        if lan_mode:
            cmd.append("--lan")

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


def _proxy_node_request(
    url: str,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    timeout: float = 5.0,
) -> Tuple[int, Dict[str, Any]]:
    """Send an HTTP request to a local node RPC endpoint and preserve JSON error payloads."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", errors="replace")
        try:
            return he.code, json.loads(raw)
        except Exception:
            return he.code, {"error": raw or str(he)}
    except Exception as e:
        return 502, {"error": str(e)}


def _sign_transfer(
    identity: CryptoIdentity, recipient: str, amount: float, nonce: int
) -> Transaction:
    """Build and sign an Ed25519 transfer transaction using a CryptoIdentity."""
    tx = Transaction(
        tx_type=Transaction.TX_TYPE_TRANSFER,
        sender=identity.address,
        recipient=recipient,
        amount=amount,
        nonce=nonce,
        timestamp=time.time(),
        sender_public_key=identity.public_key_hex,
    )
    tx.signature = identity.sign(tx.signing_payload()).hex()
    return tx


def run_all_tests() -> List[Dict[str, Any]]:
    """Run Milestone 1, 2, and 3 verification tests and return execution logs."""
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

    # Test 6: PoW Mining & Coinbase Reward
    t0 = time.perf_counter()
    trace = []
    try:
        alice = id1
        bob = CryptoIdentity.generate()
        b1 = bc.mine_block(miner_address=alice.address)
        ok1 = bc.add_block(b1)
        bal_alice = bc.get_balance(alice.address)
        nonce_alice = bc.get_nonce(alice.address)
        trace.append(
            f"call: b1 = bc.mine_block(miner={alice.address[:12]}...) [difficulty={bc.difficulty}]"
        )
        trace.append(f"out:  b1.nonce={b1.nonce} b1.hash={b1.hash}")
        trace.append(
            f"out:  b1.data[0] tx_type={b1.data[0]['tx_type']} recipient={b1.data[0]['recipient'][:12]}... amount={b1.data[0]['amount']}"
        )
        trace.append(
            f"out:  bc.add_block(b1) -> {ok1} | Alice balance={bal_alice}, nonce={nonce_alice}"
        )
        assert (
            ok1
            and b1.hash.startswith("0" * bc.difficulty)
            and b1.data[0]["tx_type"] == "coinbase"
            and bal_alice == bc.mining_reward
            and nonce_alice == 0
        )
        trace.append(
            "assert PoW zeros, coinbase at index 0, balance==50.0, nonce==0 -> OK"
        )
        ms = (time.perf_counter() - t0) * 1000
        results.append(
            {
                "name": f"Test 6: Proof-of-Work & Coinbase [{ms:.2f} ms]",
                "passed": True,
                "trace": trace,
            }
        )
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append(
            {"name": "Test 6: Proof-of-Work & Coinbase", "passed": False, "trace": trace}
        )

    # Test 7: Chain Tamper Detection
    t0 = time.perf_counter()
    trace = []
    try:
        orig_amount = bc.chain[1].data[0]["amount"]
        bc.chain[1].data[0]["amount"] = 999999.0
        valid_hacked = bc.is_valid_chain(bc.chain)
        trace.append(
            f"mutate: bc.chain[1].data[0]['amount'] = 999999.0 (was {orig_amount})"
        )
        trace.append(f"call:   bc.is_valid_chain(bc.chain) -> {valid_hacked}")
        assert valid_hacked is False

        bc.chain[1].data[0]["amount"] = orig_amount
        valid_restored = bc.is_valid_chain(bc.chain)
        trace.append(
            f"restore: amount={orig_amount} -> is_valid_chain() = {valid_restored}"
        )
        assert valid_restored is True
        trace.append("assert valid_hacked is False and valid_restored is True -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append(
            {
                "name": f"Test 7: Chain Tamper Detection [{ms:.2f} ms]",
                "passed": True,
                "trace": trace,
            }
        )
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append(
            {"name": "Test 7: Chain Tamper Detection", "passed": False, "trace": trace}
        )

    # Test 8: Consensus / Longest Valid PoW Chain
    t0 = time.perf_counter()
    trace = []
    try:
        bc_local = Blockchain(difficulty=3)
        bc_local.add_block(bc_local.mine_block(alice.address))

        bc_longer = Blockchain(difficulty=3)
        for _ in range(3):
            bc_longer.add_block(bc_longer.mine_block(bob.address))

        # Also test that a fake-PoW longer chain is rejected
        bc_fake = Blockchain(difficulty=3)
        for _ in range(4):
            bc_fake.add_block(bc_fake.mine_block(bob.address))
        bc_fake.chain[-1].hash = "abcd" + bc_fake.chain[-1].hash[4:]

        rejected_fake = bc_local.replace_chain(bc_fake.chain)
        accepted_valid = bc_local.replace_chain(bc_longer.chain)
        trace.append(
            f"call: replace_chain(fake_pow_len_5) -> {rejected_fake} (must be False)"
        )
        trace.append(
            f"call: replace_chain(valid_pow_len_4) -> {accepted_valid} (len={len(bc_local.chain)})"
        )
        assert rejected_fake is False and accepted_valid is True and len(bc_local.chain) == 4
        trace.append("assert fake rejected and valid longer PoW chain accepted -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append(
            {
                "name": f"Test 8: Consensus / Longest PoW Chain [{ms:.2f} ms]",
                "passed": True,
                "trace": trace,
            }
        )
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append(
            {
                "name": "Test 8: Consensus / Longest PoW Chain",
                "passed": False,
                "trace": trace,
            }
        )

    # Test 9: Signed Transfer & Account Balances
    t0 = time.perf_counter()
    trace = []
    try:
        bc3 = Blockchain(difficulty=3)
        bc3.add_block(bc3.mine_block(alice.address))
        tx1 = _sign_transfer(alice, bob.address, 15.0, nonce=0)
        b2 = bc3.mine_block(miner_address=alice.address, transactions=[tx1])
        ok2 = bc3.add_block(b2)
        bal_a = bc3.get_balance(alice.address)
        bal_b = bc3.get_balance(bob.address)
        nonce_a = bc3.get_nonce(alice.address)
        nonce_b = bc3.get_nonce(bob.address)
        trace.append(f"step1: Alice mines block #1 -> balance=50.0")
        trace.append(
            f"step2: Alice signs transfer 15.0 -> Bob (nonce=0, tx_id={tx1.tx_id[:12]}...)"
        )
        trace.append(
            f"step3: Alice mines block #2 (+50 reward, -15 sent) -> ok={ok2}"
        )
        trace.append(
            f"out:   Alice balance={bal_a} nonce={nonce_a} | Bob balance={bal_b} nonce={nonce_b}"
        )
        assert (
            ok2
            and bal_a == 85.0
            and bal_b == 15.0
            and nonce_a == 1
            and nonce_b == 0
            and bc3.is_valid_chain(bc3.chain)
        )
        trace.append("assert Alice==85.0 (nonce=1), Bob==15.0 (nonce=0) -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append(
            {
                "name": f"Test 9: Signed Transfer & Balances [{ms:.2f} ms]",
                "passed": True,
                "trace": trace,
            }
        )
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append(
            {
                "name": "Test 9: Signed Transfer & Balances",
                "passed": False,
                "trace": trace,
            }
        )

    # Test 10: Forgery / Signature Tamper Rejection
    t0 = time.perf_counter()
    trace = []
    try:
        tx_legit = _sign_transfer(alice, bob.address, 5.0, nonce=1)
        tx_tampered = Transaction.from_dict(tx_legit.to_dict())
        tx_tampered.amount = 500.0
        ok_tamper, msg_tamper = tx_tampered.validate_basic()

        # Forger uses own keypair to sign a tx claiming sender=alice.address
        tx_spoof = _sign_transfer(bob, bob.address, 5.0, nonce=1)
        tx_spoof.sender = alice.address
        tx_spoof.tx_id = tx_spoof.calculate_id()
        ok_spoof, msg_spoof = tx_spoof.validate_basic()

        trace.append(f"tamper amount -> validate_basic(): ({ok_tamper}, {msg_tamper!r})")
        trace.append(f"spoof sender  -> validate_basic(): ({ok_spoof}, {msg_spoof!r})")
        assert ok_tamper is False and ok_spoof is False
        trace.append("assert both tampered and spoofed transactions rejected -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append(
            {
                "name": f"Test 10: Signature Tamper & Spoof Rejection [{ms:.2f} ms]",
                "passed": True,
                "trace": trace,
            }
        )
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append(
            {
                "name": "Test 10: Signature Tamper & Spoof Rejection",
                "passed": False,
                "trace": trace,
            }
        )

    # Test 11: Double-Spending Protection (Replay & Overspend)
    t0 = time.perf_counter()
    trace = []
    try:
        mempool: List[Transaction] = []
        # 1) Replay already-confirmed tx1 (nonce=0, while Alice's confirmed nonce is 1)
        ok_replay, msg_replay = bc3.validate_transaction_for_mempool(tx1, mempool)
        trace.append(f"replay nonce=0 -> ({ok_replay}, {msg_replay!r})")

        # 2) Valid tx with nonce=1 for 60.0 (Alice has 85.0 -> 25.0 remaining)
        tx2 = _sign_transfer(alice, bob.address, 60.0, nonce=1)
        ok_tx2, msg_tx2 = bc3.validate_transaction_for_mempool(tx2, mempool)
        if ok_tx2:
            mempool.append(tx2)
        trace.append(f"valid tx nonce=1 (60.0 of 85.0) -> ({ok_tx2}, {msg_tx2!r})")

        # 3) Competing double-spend with same nonce=1
        tx2_dup_nonce = _sign_transfer(alice, bob.address, 10.0, nonce=1)
        ok_dup, msg_dup = bc3.validate_transaction_for_mempool(tx2_dup_nonce, mempool)
        trace.append(f"same nonce=1 double-spend -> ({ok_dup}, {msg_dup!r})")

        # 4) Sequential nonce=2 trying to spend 40.0 when only 25.0 remains after pending tx2
        tx3_overspend = _sign_transfer(alice, bob.address, 40.0, nonce=2)
        ok_over, msg_over = bc3.validate_transaction_for_mempool(tx3_overspend, mempool)
        trace.append(
            f"overspend nonce=2 (40.0 > 25.0 pending) -> ({ok_over}, {msg_over!r})"
        )

        assert (
            ok_replay is False
            and ok_tx2 is True
            and ok_dup is False
            and ok_over is False
        )
        trace.append("assert replay, duplicate nonce, and overspend all blocked -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append(
            {
                "name": f"Test 11: Double-Spending Protection [{ms:.2f} ms]",
                "passed": True,
                "trace": trace,
            }
        )
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append(
            {
                "name": "Test 11: Double-Spending Protection",
                "passed": False,
                "trace": trace,
            }
        )

    # Test 12: Mempool Confirmation & Invalid Block Rejection
    t0 = time.perf_counter()
    trace = []
    try:
        b3 = bc3.mine_block(miner_address=bob.address, transactions=mempool)
        ok3 = bc3.add_block(b3)
        bal_a_after = bc3.get_balance(alice.address)
        bal_b_after = bc3.get_balance(bob.address)
        trace.append(
            f"mine block #3 by Bob with mempool[tx2] -> ok={ok3}, txs={len(b3.data)}"
        )
        trace.append(
            f"out: Alice={bal_a_after} (85-60=25), Bob={bal_b_after} (15+60+50=125)"
        )

        # Craft an invalid block directly containing a double-spend without coinbase rules
        bad_coinbase = Transaction.create_coinbase(bob.address, 50.0, bc3.chain[-1].index + 1)
        bad_block_data = [bad_coinbase.to_dict(), tx2.to_dict()]
        bad_block = Block(
            index=bc3.chain[-1].index + 1,
            previous_hash=bc3.chain[-1].hash,
            timestamp=time.time(),
            data=bad_block_data,
            hash_value="",
            nonce=0,
        )
        while not bc3.is_valid_pow(bad_block.hash):
            bad_block.nonce += 1
            bad_block.hash = Block.calculate_hash(
                bad_block.index,
                bad_block.previous_hash,
                bad_block.timestamp,
                bad_block.data,
                bad_block.nonce,
            )
        ok_bad_block = bc3.add_block(bad_block)
        trace.append(
            f"add PoW block replaying already-mined tx2 -> ok={ok_bad_block} (must be False)"
        )

        assert (
            ok3
            and bal_a_after == 25.0
            and bal_b_after == 125.0
            and ok_bad_block is False
        )
        trace.append("assert mempool confirmed and double-spend block rejected -> OK")
        ms = (time.perf_counter() - t0) * 1000
        results.append(
            {
                "name": f"Test 12: Mempool Confirmation & Block Guard [{ms:.2f} ms]",
                "passed": True,
                "trace": trace,
            }
        )
    except Exception as e:
        trace.append(f"FAIL: {type(e).__name__}: {e}")
        results.append(
            {
                "name": "Test 12: Mempool Confirmation & Block Guard",
                "passed": False,
                "trace": trace,
            }
        )

    return results


class WalletWebHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving UI, Node Manager, and local wallet/crypto API."""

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

        if parsed.path in (
            "/api/node/status",
            "/api/node/blocks",
            "/api/node/mempool",
            "/api/node/balance",
        ):
            port = params.get("port", ["3001"])[0]
            endpoint = parsed.path.split("/")[-1]
            url = f"http://127.0.0.1:{port}/{endpoint}"
            if endpoint == "balance" and "address" in params and params["address"][0]:
                addr = urllib.parse.quote(params["address"][0])
                url = f"{url}?address={addr}"
            status, data = _proxy_node_request(url, method="GET", timeout=2.5)
            self._send_json(data, status=status)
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
                lan_mode = bool(body.get("lan_mode", False))
                info = start_node_process(p2p_port, rpc_port, peer_port, lan_mode)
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

        if parsed.path == "/api/wallet/send_tx":
            port = params.get("port", [str(body.get("port", 3001))])[0]
            filepath = body.get("filepath", "wallet.json")
            password = body.get("password", "")
            recipient = str(body.get("recipient", "")).strip()
            raw_amount = body.get("amount", 0)
            raw_nonce = body.get("nonce", None)

            try:
                keystore = SecureWallet.load_file(filepath)
                identity = SecureWallet.unlock_wallet_data(keystore, password)
                amount = float(raw_amount)

                if raw_nonce is None or str(raw_nonce).strip() == "":
                    bal_url = f"http://127.0.0.1:{port}/balance?address={urllib.parse.quote(identity.address)}"
                    bal_status, bal_data = _proxy_node_request(bal_url, method="GET", timeout=2.5)
                    if bal_status != 200:
                        self._send_json(
                            {"error": f"Nie udało się pobrać nonce z węzła :{port}: {bal_data.get('error', bal_status)}"},
                            status=502,
                        )
                        return
                    nonce = int(bal_data.get("pending_nonce", 0))
                else:
                    nonce = int(raw_nonce)

                tx = _sign_transfer(identity, recipient, amount, nonce)
            except Exception as e:
                self._send_json({"error": str(e)}, status=400)
                return

            node_status, node_data = _proxy_node_request(
                f"http://127.0.0.1:{port}/transaction",
                method="POST",
                payload=tx.to_dict(),
                timeout=5.0,
            )
            response_payload = {
                "signed_tx": tx.to_dict(),
                "node_response": node_data,
            }
            if node_status >= 400:
                response_payload["error"] = node_data.get("error", "Transaction rejected")
            self._send_json(response_payload, status=node_status)
            return

        if parsed.path == "/api/node/submit_tx":
            port = params.get("port", ["3001"])[0]
            status, data = _proxy_node_request(
                f"http://127.0.0.1:{port}/transaction",
                method="POST",
                payload=body,
                timeout=5.0,
            )
            self._send_json(data, status=status)
            return

        if parsed.path == "/api/node/mine":
            port = params.get("port", ["3001"])[0]
            status, data = _proxy_node_request(
                f"http://127.0.0.1:{port}/mine",
                method="POST",
                payload={"miner_address": body.get("miner_address", "")},
                timeout=15.0,
            )
            self._send_json(data, status=status)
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
