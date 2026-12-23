// Checks the good samples in ../samples against SPEC.md with nothing but Node:
// the exact bytes each signature covers, the ids and the signatures. Rust made
// them, so this shows they are not one library's idea of the format. It is no
// verifier: the samples that must be refused are for a real implementation.
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const read = (name) => JSON.parse(readFileSync(new URL(`../samples/${name}.json`, import.meta.url), "utf8"));
const FILES = ["encoding", "keys", "signers", "grants", "actions", "tokens", "organization", "revoking", "large"];
const N = { p256: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
            secp256k1: 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n };
const SPKI = { ed25519: "302a300506032b6570032100",
               p256: "3039301306072a8648ce3d020106082a8648ce3d030107032200",
               secp256k1: "3036301006072a8648ce3d020106052b8104000a032200" };

const jcs = (v) => Array.isArray(v) ? `[${v.map(jcs)}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + jcs(v[k]))}}`
  : JSON.stringify(v);
const bytes = (kind, content) => `baklava/v1/${kind}\n${jcs(content)}`;
const id = (text) => crypto.createHash("sha256").update(text).digest("hex");
const without = ({ sigs, ...rest }) => rest;
const keysOf = (s) => (s.of ? s.of.flatMap(keysOf) : [s]);

function good(key, message, hex) {
  const pub = crypto.createPublicKey({ key: Buffer.from(SPKI[key.alg] + key.key, "hex"), format: "der", type: "spki" });
  const data = Buffer.from(message), sig = Buffer.from(hex, "hex");
  if (key.alg === "ed25519") return crypto.verify(null, data, pub, sig);
  return BigInt("0x" + hex.slice(64)) <= N[key.alg] / 2n
    && crypto.verify("sha256", data, { key: pub, dsaEncoding: "ieee-p1363" }, sig);
}
const enough = (s, by) => (s.of ? s.of.filter((m) => enough(m, by)).length >= s.need : by.includes(s.key));
/** Whether every signature is good, by a key of `signers`, and enough for `all` of them. */
function check(text, sigs, signers, all = true) {
  const keys = new Map(signers.flatMap(keysOf).map((k) => [k.key, k])), by = sigs.map((s) => s.by);
  assert.deepEqual(by, [...new Set(by)].sort());
  for (const s of sigs) assert.ok(keys.has(s.by) && good(keys.get(s.by), text, s.sig), `by ${s.by}`);
  assert.ok(all ? signers.every((s) => enough(s, by)) : signers.some((s) => enough(s, by)), "not enough");
}

/** Every signed thing in a grant, worked out from the grant alone. */
function layers(grant, trust) {
  let prev = "", signer = trust.grants;
  return grant.layers.map((layer) => {
    const text = bytes("layer", { v: grant.v, org: grant.org, app: grant.app, prev, layer: without(layer) });
    check(text, layer.sigs, [signer]);
    prev = id(text);
    signer = layer.holder;
    return { kind: "layer", bytes: text, id: prev, sigs: layer.sigs };
  });
}
const alone = (kind, v, signers, all) => {
  const text = bytes(kind, without(v));
  check(text, v.sigs, signers, all);
  return { kind, bytes: text, id: id(text), sigs: v.sigs };
};

const { given } = read("setup");
let samples = 0, signatures = 0;
for (const sample of FILES.flatMap((f) => read(f).samples).filter((s) => s.expect === "ok")) {
  const { trust } = { ...given, ...sample.given };
  const token = sample.check === "token";
  const text = token ? Buffer.from(sample.sent.slice("bklv1_".length), "base64url").toString() : sample.sent;
  const sent = JSON.parse(text);
  assert.equal(jcs(sent), text, sample.name);
  if (token) assert.equal("bklv1_" + Buffer.from(text).toString("base64url"), sample.sent, sample.name);
  let found = [];
  try {
    if (sample.check === "grant") found = layers(sent, trust);
    if (token) found = layers(sent.grant, trust);
    if (sample.check === "action") {
      found = layers(sent.grant, trust);
      assert.equal(sent.action.grant, found.at(-1).id);
      found.push(alone("action", sent.action, [sent.grant.layers.at(-1).holder]));
    }
    if (sample.check === "revoke") {
      found = layers(sent.grant, trust);
      const upTo = found.findIndex((l) => l.id === sent.revoke.id) + 1;
      const may = [trust.grants, ...sent.grant.layers.slice(0, upTo).map((l) => l.holder)];
      found.push(alone("revoke", sent.revoke, may, false));
    }
    if (sample.check === "revoked") found = [alone("revoked", sent, [trust.grants])];
    if (sample.check === "root") {
      assert.equal(sent.prev, id(bytes("root", trust)));
      found = [alone("root", sent, [trust.changes, sent.grants, sent.changes])];
    }
    if (sample.signed) assert.deepEqual(found, sample.signed);
  } catch (e) {
    throw new Error(sample.name, { cause: e });
  }
  samples += 1;
  signatures += found.reduce((n, f) => n + f.sigs.length, 0);
}
assert.ok(samples > 80 && signatures > 250, `only ${samples} samples and ${signatures} signatures`);
console.log(`ok: ${samples} good samples, ${signatures} signatures, their bytes and ids`);
