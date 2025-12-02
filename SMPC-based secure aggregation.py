#!/usr/bin/env python3
"""
SMPC-based Secure Aggregation with Masking and Additive Sharing (simulation)

This script simulates Algorithm: masking + additive secret sharing across N clients,
then reconstructs the global aggregated model.

Notes:
- This is a simulation (no real networking). Replace simulated send/receive
  with network transport if needed.
- The protocol implemented follows the pseudocode: every client masks its update,
  splits the masked update into N additive shares, distributes shares to peers,
  each peer sums received shares -> partial sum A_j, then all A_j summed and
  masks subtracted to reconstruct global sum.
- For privacy in real deployments, mask handling must be done via secure protocols;
  here we reveal masks at the final step to follow the provided algorithm.
"""

import numpy as np
from typing import List, Dict, Any
import secrets

# --- Utilities ----------------------------------------------------------------

def additive_split(vec: np.ndarray, n_shares: int, rng=np.random.default_rng()) -> List[np.ndarray]:
    """
    Split 'vec' into n_shares additive shares such that sum(shares) == vec.
    - vec: numpy array (1D)
    - returns: list of n_shares numpy arrays
    """
    assert vec.ndim == 1
    d = vec.shape[0]
    shares = []
    # generate n_shares-1 random shares
    for _ in range(n_shares - 1):
        # uniform random in same dtype range
        s = rng.normal(loc=0.0, scale=1.0, size=d).astype(np.float64)
        shares.append(s)
    # last share = vec - sum(previous)
    last = vec - sum(shares)
    shares.append(last)
    # Verify numerical closeness
    recon = sum(shares)
    if not np.allclose(recon, vec, atol=1e-8, rtol=1e-6):
        # fallback: correct last share directly
        shares[-1] = vec - sum(shares[:-1])
    return shares

# --- SMPC Aggregation Simulation ---------------------------------------------

class ClientSimulator:
    def __init__(self, client_id: int, weights: np.ndarray):
        self.id = client_id
        self.W = weights.astype(np.float64)  # local model update vector
        self.R = None            # mask vector
        self.W_masked = None     # masked update
        self.shares_sent: Dict[int, np.ndarray] = {}    # shares this client sent to others (keyed by recipient id)
        self.shares_received: Dict[int, np.ndarray] = {} # shares received from others (keyed by sender id)
        self.partial_sum_A = None  # A_j
    def __repr__(self):
        return f"Client({self.id})"

def smpc_secure_aggregation(clients: List[ClientSimulator], rng_seed: int = 42):
    """
    Perform the whole SMPC secure aggregation simulation for the given list of clients.
    Returns the reconstructed global average vector and diagnostic info.
    """
    rng = np.random.default_rng(rng_seed)
    N = len(clients)
    d = clients[0].W.shape[0]

    # Step 1: Each client generates random mask R_i and computes W_masked = W_i + R_i
    for c in clients:
        # random mask vector -- choose from normal distribution scaled to magnitude of weights
        scale = max(1.0, np.linalg.norm(c.W) / np.sqrt(d))
        c.R = rng.normal(loc=0.0, scale=scale * 0.1, size=d).astype(np.float64)  # small mask
        c.W_masked = c.W + c.R

    # Step 2: For each client, split W_masked into N additive shares and "send" them
    # We'll store shares in each recipient's shares_received
    for i, sender in enumerate(clients):
        shares = additive_split(sender.W_masked, N, rng=rng)  # list length N
        # distribute: share j goes to client j (indexing aligned)
        for j, share in enumerate(shares):
            recipient = clients[j]
            # store sender->recipient mapping
            sender.shares_sent[recipient.id] = share
            # recipient records received share from sender.id
            recipient.shares_received[sender.id] = share.copy()

    # Step 3: Each client computes partial sum A_j = sum_{i=1..N} S_i^j (i.e., sum of shares received by j)
    for c in clients:
        # ensure they have a share from every sender
        received_shares = [c.shares_received[sender.id] for sender in clients]
        c.partial_sum_A = sum(received_shares)
        # Sanity: partial_sum_A length d
        assert c.partial_sum_A.shape == (d,)

    # Step 4: Reconstruct total masked sum by summing all partial sums A_j
    sum_masked_all = sum([c.partial_sum_A for c in clients])

    # Step 5: Reconstruct sum of masks (this demonstration reveals masks)
    sum_masks = sum([c.R for c in clients])

    # Step 6: Recover sum of original updates: sum_W = sum_masked_all - sum_masks
    sum_W_reconstructed = sum_masked_all - sum_masks

    # Step 7: Compute global average
    W_global_reconstructed = sum_W_reconstructed / N

    # For validation: direct average computed centrally
    sum_W_direct = sum([c.W for c in clients])
    W_global_direct = sum_W_direct / N

    # Diagnostics
    diagnostics = {
        "sum_masked_all": sum_masked_all,
        "sum_masks": sum_masks,
        "sum_W_reconstructed": sum_W_reconstructed,
        "W_global_reconstructed": W_global_reconstructed,
        "W_global_direct": W_global_direct,
        "difference_norm": np.linalg.norm(W_global_reconstructed - W_global_direct)
    }
    return diagnostics

# --- Demo / test -------------------------------------------------------------

def demo_run(num_clients: int = 3, vector_dim: int = 10, rng_seed: int = 123):
    rng = np.random.default_rng(rng_seed)
    # create synthetic client weight vectors (simulate model updates)
    clients = []
    for i in range(num_clients):
        w = rng.normal(loc=0.0, scale=1.0, size=vector_dim).astype(np.float64)
        c = ClientSimulator(client_id=i, weights=w)
        clients.append(c)

    print(f"Simulating SMPC secure aggregation with {num_clients} clients, vector dim={vector_dim}.\n")
    diagnostics = smpc_secure_aggregation(clients, rng_seed=rng_seed)

    print("=== Diagnostics ===")
    print(f"Norm of reconstruction difference (should be ~0): {diagnostics['difference_norm']:.3e}")
    print("\nFirst client W (example):", np.array2string(clients[0].W, precision=3, suppress_small=True))
    print("Global average (direct):    ", np.array2string(diagnostics['W_global_direct'], precision=4, suppress_small=True))
    print("Global average (reconstruct):", np.array2string(diagnostics['W_global_reconstructed'], precision=4, suppress_small=True))

    # Assert correctness (small numerical tolerance)
    assert diagnostics['difference_norm'] < 1e-8, "Reconstructed global differs from direct global beyond tolerance!"

if __name__ == "__main__":
    # quick runs for 3, 6, 9 and 20 clients (vector dim small for demo)
    for n in [3, 6, 9, 20]:
        try:
            demo_run(num_clients=n, vector_dim=64, rng_seed=100 + n)
            print("-" * 70)
        except AssertionError as e:
            print(f"Assertion failed for n={n}: {e}")
            break
