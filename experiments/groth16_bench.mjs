// In-process Groth16 timing with the snarkjs JavaScript API (excludes Node start-up).
//
// Usage: node groth16_bench.mjs <circuit.zkey> <witness.wtns> <vk.json> <repeat>
// Prints JSON: median/min/max prove and verify times (ms), proof size, validity.
// Run from a directory whose node_modules contains snarkjs.
import * as snarkjs from "snarkjs";
import fs from "fs";

const [zkey, wtns, vkPath, repeatArg] = process.argv.slice(2);
const repeat = parseInt(repeatArg || "5", 10);
const vk = JSON.parse(fs.readFileSync(vkPath));
const zkeyBuf = new Uint8Array(fs.readFileSync(zkey));
const wtnsBuf = new Uint8Array(fs.readFileSync(wtns));

const median = (a) => { const s = [...a].sort((x, y) => x - y); const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };

let peakRss = process.memoryUsage().rss;
const sampler = setInterval(() => { peakRss = Math.max(peakRss, process.memoryUsage().rss); }, 20);

// Warm-up (loads WASM field arithmetic, curve tables).
let { proof, publicSignals } = await snarkjs.groth16.prove(zkeyBuf, wtnsBuf);
await snarkjs.groth16.verify(vk, publicSignals, proof);

const prove = [], verify = [];
let ok = true;
for (let i = 0; i < repeat; i++) {
  let t = performance.now();
  ({ proof, publicSignals } = await snarkjs.groth16.prove(zkeyBuf, wtnsBuf));
  prove.push(performance.now() - t);
  t = performance.now();
  ok = (await snarkjs.groth16.verify(vk, publicSignals, proof)) && ok;
  verify.push(performance.now() - t);
}
// Binary size: 2 G1 points (pi_a, pi_c) + 1 G2 point (pi_b), uncompressed, 32-byte coordinates.
const proofBytes = 2 * 64 + 128;
console.log(JSON.stringify({
  prove_ms_median: median(prove), prove_ms_min: Math.min(...prove), prove_ms_max: Math.max(...prove),
  verify_ms_median: median(verify), verify_ms_min: Math.min(...verify), verify_ms_max: Math.max(...verify),
  proof_bytes: proofBytes, public_signals: publicSignals.length, valid: ok, repeat,
  peak_rss_mb: Math.round(Math.max(peakRss, process.memoryUsage().rss) / 2 ** 20),
}));
clearInterval(sampler);
process.exit(0);
