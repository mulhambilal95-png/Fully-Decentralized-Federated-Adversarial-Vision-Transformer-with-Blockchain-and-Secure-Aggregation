const snarkjs = require("snarkjs");
const fs = require("fs");

async function runVerifier() {
    const proof = JSON.parse(fs.readFileSync("proof.json"));
    const publicSignals = JSON.parse(fs.readFileSync("public.json"));
    const vKey = JSON.parse(fs.readFileSync("verification_key.json"));

    const res = await snarkjs.groth16.verify(vKey, publicSignals, proof);

    if (res === true) {
        console.log(" Proof is valid!");
    } else {
        console.log(" Invalid proof.");
    }
}

runVerifier().catch(err => {
    console.error(" Error during verification:", err);
});
