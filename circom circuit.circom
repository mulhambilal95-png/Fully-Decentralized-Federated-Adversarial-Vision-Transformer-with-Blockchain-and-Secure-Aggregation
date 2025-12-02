pragma circom 2.0.0;

include "circomlib/sha256.circom";

template ModelAuthentication(n) {
    // Public inputs
    signal input commitment[2]; // SHA256 hash output (2 field elements)
    signal input W_masked[n];
    signal input shares[n];

    // Private inputs
    signal input W_i[n];
    signal input r_i[n];

    // Internal signals
    signal computed_W_masked[n];
    signal computed_shares[n];
    signal hash_input[512]; // 512 bits for SHA256 input

    // Constraint 1: W_masked = W_i + r_i
    for (var i = 0; i < n; i++) {
        computed_W_masked[i] <== W_i[i] + r_i[i];
        computed_W_masked[i] === W_masked[i];
    }

    // Constraint 2: shares = W_masked (for simplicity; in practice, implement proper share splitting)
    for (var i = 0; i < n; i++) {
        computed_shares[i] <== W_masked[i];
        computed_shares[i] === shares[i];
    }

    // Constraint 3: commitment = SHA256(W_i)
    // Prepare hash input: convert W_i to bits
    for (var i = 0; i < n; i++) {
        // Assuming each W_i[i] is 32 bits
        for (var j = 0; j < 32; j++) {
            hash_input[i * 32 + j] <== (W_i[i] >> j) & 1;
        }
    }
    // Pad the rest with zeros
    for (var i = n * 32; i < 512; i++) {
        hash_input[i] <== 0;
    }

    component hasher = Sha256();
    for (var i = 0; i < 512; i++) {
        hasher.in[i] <== hash_input[i];
    }

    for (var i = 0; i < 2; i++) {
        hasher.out[i] === commitment[i];
    }
}

component main = ModelAuthentication(4);
