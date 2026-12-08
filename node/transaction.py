"""
Transaction data structure, deterministic hashing, and Ed25519 verification.
"""

import time
import json
import math
import hashlib
from typing import Dict, Any, Tuple

import base58
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature


class Transaction:
    """Represents either a coinbase reward or a signed account-to-account transfer."""

    TX_TYPE_COINBASE: str = "coinbase"
    TX_TYPE_TRANSFER: str = "transfer"
    COINBASE_SENDER: str = "COINBASE"

    def __init__(
        self,
        tx_type: str,
        sender: str,
        recipient: str,
        amount: float,
        nonce: int = 0,
        timestamp: float | None = None,
        sender_public_key: str = "",
        signature: str = "",
        tx_id: str | None = None,
    ) -> None:
        self.tx_type: str = tx_type
        self.sender: str = sender
        self.recipient: str = recipient
        self.amount: float = round(float(amount), 8)
        self.nonce: int = int(nonce)
        self.timestamp: float = round(
            time.time() if timestamp is None else float(timestamp), 6
        )
        self.sender_public_key: str = sender_public_key
        self.signature: str = signature
        self.tx_id: str = tx_id if tx_id is not None else self.calculate_id()

    def signing_payload(self) -> bytes:
        """Return deterministic UTF-8 JSON bytes covered by tx_id and Ed25519 signature."""
        payload = {
            "tx_type": self.tx_type,
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": f"{self.amount:.8f}",
            "nonce": self.nonce,
            "timestamp": f"{self.timestamp:.6f}",
        }
        return json.dumps(payload, sort_keys=True).encode("utf-8")

    def calculate_id(self) -> str:
        """Calculate SHA-256 transaction identifier over the canonical payload."""
        return hashlib.sha256(self.signing_payload()).hexdigest()

    @classmethod
    def create_coinbase(
        cls,
        recipient: str,
        amount: float,
        block_index: int,
        timestamp: float | None = None,
    ) -> "Transaction":
        """Create a coinbase transaction minting mining rewards for a block."""
        return cls(
            tx_type=cls.TX_TYPE_COINBASE,
            sender=cls.COINBASE_SENDER,
            recipient=recipient,
            amount=amount,
            nonce=block_index,
            timestamp=timestamp,
            sender_public_key="",
            signature="",
        )

    def validate_basic(self) -> Tuple[bool, str]:
        """Validate transaction structure, amount, tx_id, and Ed25519 signature."""
        if not isinstance(self.recipient, str) or not self.recipient.strip():
            return False, "Recipient address cannot be empty."

        if (
            not isinstance(self.amount, (int, float))
            or isinstance(self.amount, bool)
            or not math.isfinite(self.amount)
            or self.amount <= 0
        ):
            return False, "Transaction amount must be a positive finite number."

        if isinstance(self.nonce, bool) or not isinstance(self.nonce, int):
            return False, "Transaction nonce must be an integer."

        if self.tx_id != self.calculate_id():
            return False, "Transaction ID does not match payload hash."

        if self.tx_type == self.TX_TYPE_COINBASE:
            if self.sender != self.COINBASE_SENDER:
                return False, "Coinbase sender must be 'COINBASE'."
            if self.sender_public_key or self.signature:
                return False, "Coinbase cannot contain sender public key or signature."
            if self.nonce < 1:
                return False, "Coinbase nonce must match block index (>= 1)."
            return True, "OK"

        if self.tx_type != self.TX_TYPE_TRANSFER:
            return False, f"Unsupported transaction type: {self.tx_type}"

        if self.sender == self.COINBASE_SENDER or not self.sender.strip():
            return False, "Invalid transfer sender address."

        if self.nonce < 0:
            return False, "Transfer nonce cannot be negative."

        if not self.sender_public_key or not self.signature:
            return False, "Transfer requires sender_public_key and signature."

        try:
            pub_bytes = bytes.fromhex(self.sender_public_key)
            if len(pub_bytes) != 32:
                return False, "Sender public key must be 32 bytes."
            derived_address = base58.b58encode(pub_bytes).decode("utf-8")
            if derived_address != self.sender:
                return False, "Sender address does not match sender_public_key."

            sig_bytes = bytes.fromhex(self.signature)
            if len(sig_bytes) != 64:
                return False, "Ed25519 signature must be 64 bytes."

            pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            pub_key.verify(sig_bytes, self.signing_payload())
        except InvalidSignature:
            return False, "Invalid Ed25519 signature."
        except Exception as e:
            return False, f"Malformed cryptographic fields: {e}"

        return True, "OK"

    def to_dict(self) -> Dict[str, Any]:
        """Serialize transaction to dictionary."""
        return {
            "tx_id": self.tx_id,
            "tx_type": self.tx_type,
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "sender_public_key": self.sender_public_key,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Transaction":
        """Deserialize transaction from dictionary."""
        return cls(
            tx_type=data["tx_type"],
            sender=data["sender"],
            recipient=data["recipient"],
            amount=data["amount"],
            nonce=data.get("nonce", 0),
            timestamp=data["timestamp"],
            sender_public_key=data.get("sender_public_key", ""),
            signature=data.get("signature", ""),
            tx_id=data.get("tx_id"),
        )
