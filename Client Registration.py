#!/usr/bin/env python3
"""
Simulated implementation of "Algorithm 1: Client Registration in Blockchain-based FL".

NOTES:
- This is a simulation for research/prototyping and uses simple primitives from the Python standard library.
- Replace the keypair/signing/verification primitives with real crypto libraries (e.g., cryptography, PyNaCl)
  for production use.
"""

from dataclasses import dataclass, asdict
from typing import Dict, Any, List, Tuple
import time
import hashlib
import hmac
import secrets
import json

# -------------------------
# Crypto / utility helpers
# -------------------------

def current_time_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def generate_keypair_simulated() -> Tuple[str, str]:
    """
    Simulated keypair generation.
    Returns (public_key, private_key) as hex tokens.
    Replace with real asymmetric keypair generation for production.
    """
    sk = secrets.token_hex(32)  # simulated private key
    pk = sha256_hex(sk.encode())  # simulated public key (derived)
    return pk, sk

def sign_simulated(message_bytes: bytes, sk: str) -> str:
    """
    Simulated signing using HMAC-SHA256 with the 'private key' as HMAC key.
    Returns hex signature.
    NOTE: This is not a substitution for asymmetric signatures; used for demo only.
    """
    signature = hmac.new(sk.encode(), message_bytes, hashlib.sha256).hexdigest()
    return signature

def verify_simulated(message_bytes: bytes, signature_hex: str, sk: str) -> bool:
    """
    Verify the simulated signature using HMAC. In real world, verification uses public key and asymmetric verification.
    """
    expected = sign_simulated(message_bytes, sk)
    return hmac.compare_digest(expected, signature_hex)

def make_zkp_placeholder(data: Dict[str, Any]) -> str:
    """
    Produce a placeholder "ZKP" commitment (a hash) from input data.
    In practice, this would be a proper zk-proof object.
    """
    j = json.dumps(data, sort_keys=True).encode()
    return sha256_hex(j)

# -------------------------
# Blockchain and Node
# -------------------------

@dataclass
class Transaction:
    tx_id: str
    sender_pk: str
    payload: Dict[str, Any]
    signature: str
    timestamp: str

@dataclass
class Block:
    index: int
    timestamp: str
    transactions: List[Transaction]
    prev_hash: str
    nonce: int
    block_hash: str

class SimpleBlockchain:
    """
    Simple chain that stores blocks. Mining is simulated by computing a block hash.
    Only stores small metadata and does not implement consensus or p2p networking.
    """
    def __init__(self):
        self.chain: List[Block] = []
        self.pending_txs: List[Transaction] = []
        self._create_genesis()

    def _create_genesis(self):
        genesis = Block(
            index=0,
            timestamp=current_time_iso(),
            transactions=[],
            prev_hash="0"*64,
            nonce=0,
            block_hash="0"*64
        )
        self.chain.append(genesis)

    def add_transaction(self, tx: Transaction):
        self.pending_txs.append(tx)

    def mine_block(self, miner_address: str) -> Block:
        """
        Very light-weight miner: package pending transactions into a block,
        compute block hash = sha256(prev_hash + index + txs + nonce) until minimal condition.
        For speed, we don't loop much — this is not real POW.
        """
        index = len(self.chain)
        timestamp = current_time_iso()
        prev_hash = self.chain[-1].block_hash
        transactions = list(self.pending_txs)  # copy
        self.pending_txs = []

        # For demo, try a few nonces and choose one which gives a hash with a small prefix condition
        nonce = 0
        block_hash = ""
        max_iters = 10000
        target_prefix = "000"  # adjust difficulty small for simulation
        for i in range(max_iters):
            candidate = (
                prev_hash
                + str(index)
                + timestamp
                + str(nonce)
                + "".join(tx.tx_id for tx in transactions)
            ).encode()
            h = sha256_hex(candidate)
            if h.startswith(target_prefix) or i == max_iters - 1:
                block_hash = h
                nonce = i
                break
            nonce += 1

        block = Block(
            index=index,
            timestamp=timestamp,
            transactions=transactions,
            prev_hash=prev_hash,
            nonce=nonce,
            block_hash=block_hash
        )
        self.chain.append(block)
        return block

    def get_block(self, index: int) -> Block:
        return self.chain[index]

# -------------------------
# Node / Miner (validator)
# -------------------------

class Node:
    def __init__(self, node_id: str, blockchain: SimpleBlockchain):
        self.node_id = node_id
        self.blockchain = blockchain

    def receive_registration(self, tx: Transaction) -> Dict[str, Any]:
        """
        Process a registration transaction: add to pending transactions and mine a block.
        Returns a receipt with block hash/index/logs.
        """
        # Basic validation: verify signature (in simulated way)
        payload_bytes = json.dumps(tx.payload, sort_keys=True).encode()
        # NOTE: signature verification uses the sender's secret on this simulation; in real system use public key verify
        # For demo we accept the transaction; in production verify via asymmetric verify.
        self.blockchain.add_transaction(tx)

        # For the demo we mine immediately
        block = self.blockchain.mine_block(miner_address=self.node_id)

        # Create logs (smart-contract style event logs)
        logs = [{
            "event": "ClientRegistered",
            "client_pk": tx.sender_pk,
            "tx_id": tx.tx_id,
            "timestamp": block.timestamp,
            "block_index": block.index
        }]

        receipt = {
            "transaction_id": tx.tx_id,
            "block_index": block.index,
            "block_hash": block.block_hash,
            "logs": logs
        }
        return receipt

# -------------------------
# Client
# -------------------------

class Client:
    def __init__(self, client_id: str):
        self.client_id = client_id
        self.public_key: str = ""
        self.private_key: str = ""
        self.registered: bool = False
        self.registration_receipt: Dict[str, Any] = {}

    def generate_keys(self):
        pk, sk = generate_keypair_simulated()
        self.public_key = pk
        self.private_key = sk
        return pk, sk

    def build_registration_payload(self) -> Dict[str, Any]:
        """
        Build the C_s^(in) payload structure (registration info).
        Following the algorithm's notation, include:
           ID, PK, M(data) : Node(data), ZKP(data), Timestamp
        """
        # M(data) could be node metadata; for demo we include a few sample fields
        node_data = {
            "client_id": self.client_id,
            "capabilities": {
                "gpu": True,
                "ram_gb": 16
            },
            "notes": "Registration for FL participation"
        }

        # ZKP placeholder: we build a commitment over node_data
        zkp_data = make_zkp_placeholder(node_data)

        payload = {
            "ID": self.client_id,
            "PK": self.public_key,
            "M_data": node_data,
            "ZKP_data": zkp_data,
            "Timestamp": current_time_iso()
        }
        return payload

    def create_registration_transaction(self, node: Node) -> Transaction:
        """
        Create a transaction for registration, sign it, and return Transaction object.
        """
        payload = self.build_registration_payload()
        payload_bytes = json.dumps(payload, sort_keys=True).encode()
        signature = sign_simulated(payload_bytes, self.private_key)
        tx_id = sha256_hex(payload_bytes + signature.encode() + secrets.token_bytes(8))

        tx = Transaction(
            tx_id=tx_id,
            sender_pk=self.public_key,
            payload=payload,
            signature=signature,
            timestamp=current_time_iso()
        )
        return tx

    def register(self, node: Node) -> Dict[str, Any]:
        tx = self.create_registration_transaction(node)
        # send to node
        receipt = node.receive_registration(tx)
        self.registered = True
        self.registration_receipt = receipt
        return receipt

# -------------------------
# Demo / main
# -------------------------

def demo_register_clients(n_clients: int = 3):
    # create blockchain and a validator node
    blockchain = SimpleBlockchain()
    node = Node(node_id="Node-1", blockchain=blockchain)

    clients: List[Client] = []
    receipts = []

    print(f"\n--- Demo: Registering {n_clients} clients ---\n")
    for i in range(1, n_clients + 1):
        cid = f"client_{i}"
        c = Client(client_id=cid)
        pk, sk = c.generate_keys()
        print(f"Client {cid}: generated simulated PK={pk[:12]}..., SK={sk[:8]}...")
        tx = c.create_registration_transaction(node)
        print(f"Client {cid}: created tx {tx.tx_id[:10]}... signing payload.")
        receipt = c.register(node)
        receipts.append((c.client_id, receipt))
        print(f"--> Registration receipt for {c.client_id}: block_index={receipt['block_index']}, block_hash={receipt['block_hash'][:12]}...")
        print(f"    Logs: {receipt['logs']}\n")

    print("\n--- Final blockchain summary ---\n")
    for blk in blockchain.chain:
        print(f"Block {blk.index}: hash={blk.block_hash[:12]}..., tx_count={len(blk.transactions)}")

    return receipts, blockchain

if __name__ == "__main__":
    # Run demo with 3 clients by default
    demo_register_clients(3)
