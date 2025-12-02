const snarkjs = require("snarkjs");
const fs = require("fs");
const { execSync } = require("child_process");

async function runProver() {
    console.log("Generating witness...");
    execSync("node model_authentication_js/generate_witness.js model_authentication_js/model_authentication.wasm input.json witness.wtns");

    console.log("Generating proof...");
    await snarkjs.groth16.fullProve(
        JSON.parse(fs.readFileSync("input.json")),
        "model_authentication_js/model_authentication.wasm",
        "model_authentication_final.zkey"
    ).then(({ proof, publicSignals }) => {
        fs.writeFileSync("proof.json", JSON.stringify(proof, null, 2));
        fs.writeFileSync("public.json", JSON.stringify(publicSignals, null, 2));
        console.log(" Proof and public signals written to disk.");
    });
}

runProver().catch(err => {
    console.error(" Error during proving:", err);
});
