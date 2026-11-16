"""
Blockchain core data structures and validation module.
"""

import time
import json
import hashlib
from typing import List, Dict, Any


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
    """Manages the distributed ledger and chain validation."""

    GENESIS_TIMESTAMP: float = 1700000000.0

    def __init__(self) -> None:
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

    def generate_next_block(self, data: Any = "Block data") -> Block:
        """Create a new block linked to the latest block."""
        latest_block = self.get_latest_block()
        next_index = latest_block.index + 1
        previous_hash = latest_block.hash
        timestamp = time.time()
        nonce = 0
        new_hash = Block.calculate_hash(next_index, previous_hash, timestamp, data, nonce)

        return Block(
            index=next_index,
            previous_hash=previous_hash,
            timestamp=timestamp,
            data=data,
            hash_value=new_hash,
            nonce=nonce,
        )

    def is_valid_new_block(self, new_block: Block, previous_block: Block) -> bool:
        """Validate if a newly received block correctly attaches to previous block."""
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

        return True

    def is_valid_chain(self, chain_to_validate: List[Block]) -> bool:
        """Verify the integrity of an entire blockchain."""
        if not chain_to_validate:
            return False

        genesis = self._create_genesis_block()
        first_block = chain_to_validate[0]
        if first_block.hash != genesis.hash or first_block.previous_hash != genesis.previous_hash:
            return False

        for i in range(1, len(chain_to_validate)):
            if not self.is_valid_new_block(chain_to_validate[i], chain_to_validate[i - 1]):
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
