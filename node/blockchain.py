"""
Blockchain core data structures, Proof-of-Work mining, account state, and validation.
"""

import time
import json
import hashlib
from typing import List, Dict, Any, Optional, Tuple

from transaction import Transaction


class Block:
    """Represents a single block in the blockchain."""

    def __init__(
        self,
        index: int,
        previous_hash: str,
        timestamp: float,
        data: Any,
        hash_value: str,
        nonce: int = 0,
    ) -> None:
        self.index: int = index
        self.previous_hash: str = previous_hash
        self.timestamp: float = timestamp
        self.data: Any = data
        self.nonce: int = nonce
        self.hash: str = hash_value

    @staticmethod
    def calculate_hash(
        index: int, previous_hash: str, timestamp: float, data: Any, nonce: int = 0
    ) -> str:
        """Calculate SHA-256 hash over block header and payload."""
        data_str = json.dumps(data, sort_keys=True) if not isinstance(data, str) else data
        payload = f"{index}:{previous_hash}:{timestamp}:{data_str}:{nonce}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        """Serialize block to dictionary."""
        return {
            "index": self.index,
            "previous_hash": self.previous_hash,
            "timestamp": self.timestamp,
            "data": self.data,
            "nonce": self.nonce,
            "hash": self.hash,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Block":
        """Deserialize block from dictionary."""
        return cls(
            index=data["index"],
            previous_hash=data["previous_hash"],
            timestamp=data["timestamp"],
            data=data["data"],
            nonce=data.get("nonce", 0),
            hash_value=data["hash"],
        )


class Blockchain:
    """Manages the distributed ledger, PoW consensus, and account balances."""

    GENESIS_TIMESTAMP: float = 1700000000.0
    DEFAULT_DIFFICULTY: int = 4
    MINING_REWARD: float = 50.0

    def __init__(
        self,
        difficulty: int = DEFAULT_DIFFICULTY,
        mining_reward: float = MINING_REWARD,
    ) -> None:
        self.difficulty: int = difficulty
        self.mining_reward: float = mining_reward
        self.chain: List[Block] = [self._create_genesis_block()]

    def _create_genesis_block(self) -> Block:
        """Create the hardcoded first block in the blockchain."""
        previous_hash = "0" * 64
        index = 0
        data = "Genesis Block"
        timestamp = self.GENESIS_TIMESTAMP
        nonce = 0
        genesis_hash = Block.calculate_hash(index, previous_hash, timestamp, data, nonce)

        return Block(
            index=index,
            previous_hash=previous_hash,
            timestamp=timestamp,
            data=data,
            hash_value=genesis_hash,
            nonce=nonce,
        )

    def get_latest_block(self) -> Block:
        """Return the most recent block in the chain."""
        return self.chain[-1]

    def is_valid_pow(self, block_hash: str) -> bool:
        """Verify that block hash meets current Proof-of-Work leading-zero target."""
        return block_hash.startswith("0" * self.difficulty)

    def validate_block_transactions(
        self,
        block: Block,
        balances: Dict[str, float],
        nonces: Dict[str, int],
    ) -> Tuple[Dict[str, float], Dict[str, int]]:
        """
        Validate all transactions in a non-genesis block against account balances/nonces.
        Returns updated (balances, nonces) copies or raises ValueError on violation.
        """
        if not isinstance(block.data, list) or len(block.data) == 0:
            raise ValueError("Block data must be a non-empty list of transactions.")

        next_balances = dict(balances)
        next_nonces = dict(nonces)

        try:
            txs = [Transaction.from_dict(item) for item in block.data]
        except Exception as e:
            raise ValueError(f"Malformed transaction entry in block: {e}")

        coinbase = txs[0]
        if coinbase.tx_type != Transaction.TX_TYPE_COINBASE:
            raise ValueError("First transaction in block must be a coinbase transaction.")

        ok, reason = coinbase.validate_basic()
        if not ok:
            raise ValueError(f"Invalid coinbase transaction: {reason}")

        if coinbase.nonce != block.index:
            raise ValueError(
                f"Coinbase nonce ({coinbase.nonce}) must match block index ({block.index})."
            )

        if abs(coinbase.amount - self.mining_reward) > 1e-8:
            raise ValueError(
                f"Invalid coinbase reward: expected {self.mining_reward}, got {coinbase.amount}."
            )

        next_balances[coinbase.recipient] = round(
            next_balances.get(coinbase.recipient, 0.0) + coinbase.amount, 8
        )

        for tx in txs[1:]:
            if tx.tx_type != Transaction.TX_TYPE_TRANSFER:
                raise ValueError("Only the first transaction in a block may be coinbase.")

            ok, reason = tx.validate_basic()
            if not ok:
                raise ValueError(f"Invalid transaction {tx.tx_id[:10]}: {reason}")

            expected_nonce = next_nonces.get(tx.sender, 0)
            if tx.nonce != expected_nonce:
                raise ValueError(
                    f"Double-spend / nonce mismatch for {tx.sender}: "
                    f"expected {expected_nonce}, got {tx.nonce}."
                )

            sender_balance = next_balances.get(tx.sender, 0.0)
            if sender_balance + 1e-9 < tx.amount:
                raise ValueError(
                    f"Double-spend / insufficient balance for {tx.sender}: "
                    f"has {sender_balance}, needs {tx.amount}."
                )

            next_balances[tx.sender] = round(max(0.0, sender_balance - tx.amount), 8)
            next_balances[tx.recipient] = round(
                next_balances.get(tx.recipient, 0.0) + tx.amount, 8
            )
            next_nonces[tx.sender] = expected_nonce + 1

        return next_balances, next_nonces

    def compute_state(
        self, chain_slice: Optional[List[Block]] = None
    ) -> Tuple[Dict[str, float], Dict[str, int]]:
        """Replay blocks from Genesis and return (balances, account_nonces)."""
        target = self.chain if chain_slice is None else chain_slice
        balances: Dict[str, float] = {}
        nonces: Dict[str, int] = {}

        for block in target[1:]:
            balances, nonces = self.validate_block_transactions(block, balances, nonces)

        return balances, nonces

    def get_balance(self, address: str) -> float:
        """Return confirmed balance for a given wallet address."""
        balances, _ = self.compute_state()
        return round(balances.get(address, 0.0), 8)

    def get_nonce(self, address: str) -> int:
        """Return next expected confirmed transaction nonce for a wallet address."""
        _, nonces = self.compute_state()
        return nonces.get(address, 0)

    def get_pending_state(
        self, mempool: List[Transaction]
    ) -> Tuple[Dict[str, float], Dict[str, int]]:
        """Compute account balances and next nonces after applying pending mempool txs."""
        balances, nonces = self.compute_state()
        for tx in mempool:
            if tx.tx_type != Transaction.TX_TYPE_TRANSFER:
                continue
            ok, _ = tx.validate_basic()
            if not ok:
                continue
            expected = nonces.get(tx.sender, 0)
            bal = balances.get(tx.sender, 0.0)
            if tx.nonce == expected and bal + 1e-9 >= tx.amount:
                balances[tx.sender] = round(max(0.0, bal - tx.amount), 8)
                balances[tx.recipient] = round(
                    balances.get(tx.recipient, 0.0) + tx.amount, 8
                )
                nonces[tx.sender] = expected + 1
        return balances, nonces

    def get_all_accounts(
        self, mempool: Optional[List[Transaction]] = None
    ) -> Dict[str, Dict[str, Any]]:
        """Return confirmed and pending balances/nonces for all known addresses."""
        conf_bal, conf_nonce = self.compute_state()
        pend_bal, pend_nonce = (
            self.get_pending_state(mempool)
            if mempool
            else (dict(conf_bal), dict(conf_nonce))
        )
        all_addrs = sorted(set(conf_bal.keys()) | set(pend_bal.keys()))
        return {
            addr: {
                "balance": conf_bal.get(addr, 0.0),
                "nonce": conf_nonce.get(addr, 0),
                "pending_balance": pend_bal.get(addr, 0.0),
                "pending_nonce": pend_nonce.get(addr, 0),
            }
            for addr in all_addrs
        }

    def validate_transaction_for_mempool(
        self, tx: Transaction, current_mempool: List[Transaction]
    ) -> Tuple[bool, str]:
        """Validate a transfer transaction against confirmed state + pending mempool."""
        if tx.tx_type != Transaction.TX_TYPE_TRANSFER:
            return False, "Only transfer transactions can be submitted to the mempool."

        ok, reason = tx.validate_basic()
        if not ok:
            return False, reason

        for existing in current_mempool:
            if existing.tx_id == tx.tx_id:
                return False, f"Duplicate transaction {tx.tx_id[:10]} already in mempool."
            if existing.sender == tx.sender and existing.nonce == tx.nonce:
                return (
                    False,
                    f"Double-spend detected: pending tx in mempool already uses nonce {tx.nonce}.",
                )

        balances, nonces = self.get_pending_state(current_mempool)
        expected_nonce = nonces.get(tx.sender, 0)
        if tx.nonce < expected_nonce:
            return (
                False,
                f"Double-spend / replay detected: nonce {tx.nonce} already used (expected {expected_nonce}).",
            )
        if tx.nonce > expected_nonce:
            return (
                False,
                f"Invalid nonce: expected {expected_nonce}, got {tx.nonce}.",
            )

        sender_balance = balances.get(tx.sender, 0.0)
        if sender_balance + 1e-9 < tx.amount:
            return (
                False,
                f"Double-spend / insufficient balance: available {sender_balance:.4f}, requested {tx.amount:.4f}.",
            )

        return True, "OK"

    def mine_block(
        self,
        miner_address: str,
        transactions: Optional[List[Transaction]] = None,
        chain_snapshot: Optional[List[Block]] = None,
    ) -> Block:
        """Mine a new PoW block containing coinbase reward + valid transactions."""
        if not isinstance(miner_address, str) or not miner_address.strip():
            raise ValueError("Miner address cannot be empty.")

        chain_ref = self.chain if chain_snapshot is None else chain_snapshot
        latest_block = chain_ref[-1]
        next_index = latest_block.index + 1
        previous_hash = latest_block.hash

        balances, nonces = self.compute_state(chain_ref)
        coinbase_tx = Transaction.create_coinbase(
            recipient=miner_address.strip(),
            amount=self.mining_reward,
            block_index=next_index,
        )
        block_txs: List[Transaction] = [coinbase_tx]

        for tx in transactions or []:
            if tx.tx_type != Transaction.TX_TYPE_TRANSFER:
                continue
            ok, _ = tx.validate_basic()
            if not ok:
                continue
            expected_nonce = nonces.get(tx.sender, 0)
            sender_bal = balances.get(tx.sender, 0.0)
            if tx.nonce == expected_nonce and sender_bal + 1e-9 >= tx.amount:
                block_txs.append(tx)
                balances[tx.sender] = round(max(0.0, sender_bal - tx.amount), 8)
                balances[tx.recipient] = round(
                    balances.get(tx.recipient, 0.0) + tx.amount, 8
                )
                nonces[tx.sender] = expected_nonce + 1

        data = [tx.to_dict() for tx in block_txs]
        timestamp = round(time.time(), 6)

        nonce = 0
        while True:
            new_hash = Block.calculate_hash(
                next_index, previous_hash, timestamp, data, nonce
            )
            if self.is_valid_pow(new_hash):
                break
            nonce += 1

        return Block(
            index=next_index,
            previous_hash=previous_hash,
            timestamp=timestamp,
            data=data,
            hash_value=new_hash,
            nonce=nonce,
        )

    def _is_valid_block_header(self, new_block: Block, previous_block: Block) -> bool:
        """Validate block linking, hash integrity, and Proof-of-Work."""
        if previous_block.index + 1 != new_block.index:
            return False

        if new_block.previous_hash != previous_block.hash:
            return False

        recalculated_hash = Block.calculate_hash(
            new_block.index,
            new_block.previous_hash,
            new_block.timestamp,
            new_block.data,
            new_block.nonce,
        )
        if recalculated_hash != new_block.hash:
            return False

        if not self.is_valid_pow(new_block.hash):
            return False

        return True

    def is_valid_new_block(self, new_block: Block, previous_block: Block) -> bool:
        """Validate a new block's header, PoW, and transactions against current chain state."""
        if not self._is_valid_block_header(new_block, previous_block):
            return False

        try:
            # Compute state up to previous_block in local chain
            if (
                previous_block.index < len(self.chain)
                and self.chain[previous_block.index].hash == previous_block.hash
            ):
                balances, nonces = self.compute_state(
                    self.chain[: previous_block.index + 1]
                )
            else:
                balances, nonces = self.compute_state()
            self.validate_block_transactions(new_block, balances, nonces)
        except ValueError:
            return False

        return True

    def is_valid_chain(self, chain_to_validate: List[Block]) -> bool:
        """Verify header links, PoW, and full transaction/balance history from Genesis."""
        if not chain_to_validate:
            return False

        genesis = self._create_genesis_block()
        first_block = chain_to_validate[0]
        if first_block.hash != genesis.hash or first_block.previous_hash != genesis.previous_hash:
            return False

        balances: Dict[str, float] = {}
        nonces: Dict[str, int] = {}

        for i in range(1, len(chain_to_validate)):
            current_block = chain_to_validate[i]
            prev_block = chain_to_validate[i - 1]
            if not self._is_valid_block_header(current_block, prev_block):
                return False
            try:
                balances, nonces = self.validate_block_transactions(
                    current_block, balances, nonces
                )
            except ValueError:
                return False

        return True

    def add_block(self, new_block: Block) -> bool:
        """Attempt to append a new block to the local chain."""
        if self.is_valid_new_block(new_block, self.get_latest_block()):
            self.chain.append(new_block)
            return True
        return False

    def replace_chain(self, new_chain: List[Block]) -> bool:
        """Adopt received chain if it is valid and longer than the local chain."""
        if len(new_chain) > len(self.chain) and self.is_valid_chain(new_chain):
            self.chain = new_chain
            return True
        return False
