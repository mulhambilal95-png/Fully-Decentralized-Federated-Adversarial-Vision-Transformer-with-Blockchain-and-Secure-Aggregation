#!/usr/bin/env python3
"""
Simulated implementation of Algorithm 8:
Blockchain-based Consensus Global Model Validation in Full Decentralized FL.

This script demonstrates:
- Clients compute hash of their locally reconstructed global model (W_global_i).
- Clients sign the hash and submit (h_i, sigma_i, PK_i) to a blockchain node.
- Node verifies signatures, counts votes per unique hash, checks threshold (>50%).
- If consensus found, node stores the chosen model (simulated IPFS) and emits an event.
"""

import time
import json
import hashlib
import hmac
import secrets
from typing import Dict, Any, List, Tuple
from dataclasses import dataclass

# -----------------------
# Utilities / Simulated Crypto
# -----------------------

def current_time_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def generate_keypair_simulated() -> Tuple[str, str]:
    """
    Simulate generation of (public_key, private_key).
    Public key is derived as SHA256(SK) for demo only.
    """
    sk = secrets.token_hex(32)
    pk = sha256_hex(sk.encode())
    return pk, sk

def sign_simulated(message_bytes: bytes, sk: str) -> str:
    """
    Simulated signature using HMAC-SHA256 keyed by 'sk' (private key).
    Returns hex signature.
    """
    return hmac.new(sk.encode(), message_bytes, hashlib.sha256).hexdigest()

def verify_simulated(message_bytes: bytes, signature_hex: str, sk: str) -> bool:
    """
    Simulated verify: recompute HMAC using sk and compare.
    NOTE: In real asymmetric scheme, verification uses public key and different math.
    For this simulation, the node must know the sender's SK (or we map PK->SK).
    We'll keep a registry mapping PK->SK for verification in this demo.
    """
    expected = hmac.new(sk.encode(), message_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_hex)

# -----------------------
# Simple IPFS-like storage simulator
# -----------------------

def ipfs_store_simulated(data_bytes: bytes) -> str:
    """
    Simulate storing data in IPFS: return a fake CID (sha256 prefix).
    """
    cid = "CID-" + sha256_hex(data_bytes)[:32]
    return cid

# -----------------------
# Data classes
# -----------------------

@dataclass
class VotePayload:
    client_id: str
    pk: str
    h: str        # model hash (hex)
    sigma: str    # signature hex
    timestamp: str

# -----------------------
# Blockchain Node / Consensus
# -----------------------

class ConsensusNode:
    def __init__(self, node_id: str):
        self.node_id = node_id
        self.received_votes: List[VotePayload] = []
        # Registry to map PK -> SK in this simulation (for verify_simulated).
        # In a real system verification uses PK and asymmetric verify; here we store SK to emulate verification.
        self.pk_to_sk_registry: Dict[str, str] = {}

    def register_client_keys(self, pk: str, sk: str):
        """Register client keypair in node registry for simulated verification."""
        self.pk_to_sk_registry[pk] = sk

    def receive_vote(self, vote: VotePayload):
        """Receive a vote (h, sigma, PK) from a client."""
        # Store vote; verification performed in tally step
        self.received_votes.append(vote)

    def verify_signature(self, vote: VotePayload) -> bool:
        """
        Verify signature for the vote using registry's SK.
        Returns True if valid.
        """
        sk = self.pk_to_sk_registry.get(vote.pk)
        if sk is None:
            return False
        # message is hash h as bytes (we follow algorithm: h_i = H(W_global_i) and sign(h_i)
        message_bytes = vote.h.encode()
        return verify_simulated(message_bytes, vote.sigma, sk)

    def tally_votes(self, threshold_ratio: float = 0.5) -> Tuple[bool, str, Dict[str, int]]:
        """
        Verify and count votes, return (consensus_found, consensus_hash, vote_counts).
        consensus_hash is empty string if not found.
        """
        vote_counts: Dict[str, int] = {}
        valid_vote_count = 0

        for v in self.received_votes:
            if self.verify_signature(v):
                vote_counts[v.h] = vote_counts.get(v.h, 0) + 1
                valid_vote_count += 1
            else:
                # invalid signature: skip
                pass

        # If no valid votes, no consensus
        if valid_vote_count == 0:
            return False, "", vote_counts

        # Find candidate with max votes
        for h_val, cnt in vote_counts.items():
            if cnt > valid_vote_count * threshold_ratio:
                return True, h_val, vote_counts

        return False, "", vote_counts

    def store_model_and_announce(self, chosen_hash: str, model_bytes: bytes) -> Dict[str, Any]:
        """
        Simulate storing the verified global model (bytes) to IPFS and create a blockchain event log.
        Returns a dict with CID and an event-like log.
        """
        cid = ipfs_store_simulated(model_bytes)
        event = {
            "event": "GlobalModelAccepted",
            "chosen_hash": chosen_hash,
            "cid": cid,
            "node": self.node_id,
            "timestamp": current_time_iso()
        }
        # In a real blockchain, we'd emit event via smart contract. Here we simply return it.
        return {"cid": cid, "event": event}

# -----------------------
# Client
# -----------------------

class Client:
    def __init__(self, client_id: str):
        self.client_id = client_id
        self.pk = ""
        self.sk = ""
        # Client's local reconstructed global model (bytes or vector)
        self.W_global: bytes = b""  # store as bytes for hashing and IPFS storage simulation

    def generate_keys(self):
        self.pk, self.sk = generate_keypair_simulated()
        return self.pk, self.sk

    def set_reconstructed_model(self, model_bytes: bytes):
        """Set the client's reconstructed global model (binary)."""
        self.W_global = model_bytes

    def compute_model_hash(self) -> str:
        """Compute hash h_i = H(W_global_i) as hex string."""
        return sha256_hex(self.W_global)

    def sign_hash(self, h: str) -> str:
        """Sign the hash (string) and return signature hex."""
        return sign_simulated(h.encode(), self.sk)

    def create_vote_payload(self) -> VotePayload:
        """Create vote payload (h, sigma, PK)."""
        h = self.compute_model_hash()
        sigma = self.sign_hash(h)
        payload = VotePayload(
            client_id=self.client_id,
            pk=self.pk,
            h=h,
            sigma=sigma,
            timestamp=current_time_iso()
        )
        return payload

# -----------------------
# Demo / Simulation
# -----------------------

def demo_consensus_scenario(num_clients: int = 6, honest_fraction: float = 0.7):
    """
    Simulate a consensus scenario with `num_clients`. A fraction `honest_fraction` of clients
    will share the same correct reconstructed model; the rest will (optionally) submit a different hash.
    """
    # Create node
    node = ConsensusNode(node_id="Node-1")

    # Create clients and register their keys at the node (for simulated verification)
    clients: List[Client] = []
    for i in range(num_clients):
        c = Client(client_id=f"client_{i+1}")
        pk, sk = c.generate_keys()
        node.register_client_keys(pk, sk)
        clients.append(c)

    # Define a "true" global model bytes (simulated) and an alternative (poisoned) model
    true_model = b"GLOBAL_MODEL_TRUE_V1"  # in practice this is the model bytes serialized
    alt_model = b"GLOBAL_MODEL_POISONED_V1"

    # Decide which clients are honest: first K are honest
    K = int(round(num_clients * honest_fraction))
    for idx, c in enumerate(clients):
        if idx < K:
            c.set_reconstructed_model(true_model)
        else:
            # some clients propose alternative model (simulating conflicting reconstructions)
            c.set_reconstructed_model(alt_model)

    # Each client computes hash, signs it and sends vote to node
    for c in clients:
        payload = c.create_vote_payload()
        node.receive_vote(payload)
        print(f"[Client {c.client_id}] submitted hash {payload.h[:10]}... sig={payload.sigma[:8]}")

    # Node tallies votes and checks consensus
    consensus_found, chosen_hash, vote_counts = node.tally_votes(threshold_ratio=0.5)
    print("\nVote counts (hash prefix : count):")
    for h_val, cnt in vote_counts.items():
        print(f"  {h_val[:12]}... : {cnt}")

    if consensus_found:
        print(f"\nConsensus reached on hash {chosen_hash[:12]}...")

        # Node stores the chosen model to IPFS (we must pick model bytes corresponding to chosen_hash)
        # Find first client that submitted chosen hash to extract model bytes
        model_bytes = None
        for c in clients:
            if c.compute_model_hash() == chosen_hash:
                model_bytes = c.W_global
                break
        if model_bytes is None:
            # This should not happen; fallback to true_model
            model_bytes = true_model

        store_res = node.store_model_and_announce(chosen_hash, model_bytes)
        print("Stored model to IPFS (simulated). CID:", store_res["cid"])
        print("Event:", json.dumps(store_res["event"], indent=2))
    else:
        print("\nNo consensus hash achieved.")

    return {
        "consensus_found": consensus_found,
        "chosen_hash": chosen_hash,
        "vote_counts": vote_counts
    }

if __name__ == "__main__":
    # Run a few scenarios with different client counts
    print("\n--- Demo: Consensus with majority honest clients ---")
    res1 = demo_consensus_scenario(num_clients=6, honest_fraction=0.7)  # 70% honest -> consensus expected

    print("\n--- Demo: Consensus with tie / no majority ---")
    res2 = demo_consensus_scenario(num_clients=6, honest_fraction=0.5)  # 50% honest -> threshold > 0.5 fails -> no consensus

    print("\n--- Demo: Larger group ---")
    res3 = demo_consensus_scenario(num_clients=9, honest_fraction=0.6)
