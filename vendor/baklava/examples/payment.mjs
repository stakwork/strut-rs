// Checks payment.json, a payment approved by two of three people, against
// SPEC.md. `--write` makes it again. An example, not a library: it checks only
// what this one file needs. The keys are made from public text: never use them.
import crypto from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import assert from "node:assert/strict";

const FILE = new URL("payment.json", import.meta.url);
const N = { p256: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
            secp256k1: 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n };
const CURVE = { p256: "prime256v1", secp256k1: "secp256k1" };
const SPKI = { ed25519: "302a300506032b6570032100",
               p256: "3039301306072a8648ce3d020106082a8648ce3d030107032200",
               secp256k1: "3036301006072a8648ce3d020106052b8104000a032200" };
const sha = (b) => crypto.createHash("sha256").update(b).digest();

// JCS, for what section 2 allows: ASCII keys and whole numbers.
const jcs = (v) => Array.isArray(v) ? `[${v.map(jcs)}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + jcs(v[k]))}}`
  : JSON.stringify(v);
const bytes = (kind, content) => Buffer.from(`baklava/v1/${kind}\n${jcs(content)}`);
const id = (b) => sha(b).toString("hex");
const without = ({ sigs, ...rest }) => rest;
const layerBytes = (g, prev, layer) =>
  bytes("layer", { v: g.v, org: g.org, app: g.app, prev, layer: without(layer) });

function good(key, message, hex) {
  const sig = Buffer.from(hex, "hex");
  if (sig.length !== 64) return false;
  const pub = crypto.createPublicKey({ key: Buffer.from(SPKI[key.alg] + key.key, "hex"), format: "der", type: "spki" });
  if (key.alg === "ed25519") return crypto.verify(null, message, pub, sig);
  if (BigInt("0x" + hex.slice(64)) > N[key.alg] / 2n) return false;
  return crypto.verify("sha256", message, { key: pub, dsaEncoding: "ieee-p1363" }, sig);
}
const keysOf = (s) => (s.of ? s.of.flatMap(keysOf) : [s]);
function satisfied(signer, message, sigs) {
  const by = sigs.map((s) => s.by);
  if (jcs(by) !== jcs([...new Set(by)].sort())) return false;
  const keys = new Map(keysOf(signer).map((k) => [k.key, k]));
  if (!sigs.every((s) => keys.has(s.by) && good(keys.get(s.by), message, s.sig))) return false;
  const has = (s) => (s.of ? s.of.filter(has).length >= s.need : by.includes(s.key));
  return has(signer);
}

/** Whether the action is one the organization's `grants` signer allows, now. */
function check({ trust, sent }, { now, at }) {
  const { grant, action } = sent;
  if (grant.org !== trust.org) return "wrong_org";
  let signer = trust.grants, prev = "", pass = 16;
  for (const layer of grant.layers) {
    const message = layerBytes(grant, prev, layer);
    if (!satisfied(signer, message, layer.sigs)) return "bad_signature";
    if (now + 60 < layer.from) return "not_yet";
    if (now >= layer.until) return "expired";
    if (layer.pass >= pass) return "not_allowed_to_pass";
    ({ holder: signer, pass } = layer);
    prev = id(message);
  }
  if (grant.layers.at(-1).proof !== "sign") return "wrong_proof";
  if (action.grant !== prev) return "bad_signature";
  if (action.at !== at) return "wrong_place";
  if (now >= action.until) return "expired";
  return satisfied(signer, bytes("action", without(action)), action.sigs) ? "ok" : "refused";
}

const pair = (alg, label) => {
  const secret = sha("baklava test key: " + label);
  if (alg === "ed25519") {
    const priv = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), secret]), format: "der", type: "pkcs8" });
    const key = crypto.createPublicKey(priv).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
    return { pub: { alg, key }, sign: (m) => crypto.sign(null, m, priv).toString("hex") };
  }
  const ec = crypto.createECDH(CURVE[alg]);
  ec.setPrivateKey(secret);
  const point = ec.getPublicKey(), b64 = (b) => b.toString("base64url");
  const priv = crypto.createPrivateKey({ format: "jwk", key: { kty: "EC", crv: alg === "p256" ? "P-256" : "secp256k1",
    d: b64(secret), x: b64(point.subarray(1, 33)), y: b64(point.subarray(33)) } });
  return { pub: { alg, key: ec.getPublicKey("hex", "compressed") }, sign: (m) => {
    const sig = crypto.sign("sha256", m, { key: priv, dsaEncoding: "ieee-p1363" }).toString("hex");
    let s = BigInt("0x" + sig.slice(64));
    if (s > N[alg] / 2n) s = N[alg] - s;
    return sig.slice(0, 64) + s.toString(16).padStart(64, "0");
  } };
};

function make() {
  const signed = (thing, message, who) => ({ ...thing, sigs: who.map((k) => ({ by: k.pub.key, sig: k.sign(message) })).sort((a, b) => (a.by < b.by ? -1 : 1)) });

  const alice = pair("p256", "alice's laptop"), phone = pair("p256", "alice's phone");
  const bob = pair("ed25519", "bob"), carol = pair("secp256k1", "carol");
  const people = { need: 2, of: [{ need: 1, of: [alice.pub, phone.pub] }, bob.pub, carol.pub] };
  const offline = [pair("ed25519", "offline 1"), pair("ed25519", "offline 2")];
  const trust = { v: 1, org: "acme", seq: 1, prev: "", grants: people, changes: { need: 2, of: offline.map((k) => k.pub) } };

  const head = { v: 1, org: "acme", app: "strut-run" };
  const layer = { nonce: "000102030405060708090a0b0c0d0e0f", from: 1798000000, until: 1798600000, holder: people, proof: "sign", pass: 0,
                  terms: { levels: ["fix"], sats: 500000, servers: ["node-1"] } };
  const m1 = layerBytes(head, "", layer);
  const grant = { ...head, layers: [signed(layer, m1, [bob, carol])] };
  const action = { v: 1, grant: id(m1), at: "node-1", type: "run", id: "101112131415161718191a1b1c1d1e1f", from: 1798000100, until: 1798003700,
                   body: { input: { invoice: "lnbcrt...", sats: 120000 }, workflow: "pay-invoice" } };
  const m2 = bytes("action", action);
  return { about: "A payment approved by two of three people. Test keys, made from public text: never use them.",
           trust, sent: { action: signed(action, m2, [phone, bob]), grant },
           // Alice twice, by laptop and phone: one person, so not enough.
           one_person: signed(action, m2, [alice, phone]).sigs,
           signed_text: { layer: m1.toString(), action: m2.toString() }, ids: { layer: id(m1), action: id(m2) } };
}

if (process.argv.includes("--write")) writeFileSync(FILE, JSON.stringify(make(), null, 2) + "\n");
const example = JSON.parse(readFileSync(FILE, "utf8"));
const { sent, signed_text, ids } = example, when = { now: 1798000200, at: "node-1" };
assert.equal(layerBytes(sent.grant, "", sent.grant.layers[0]).toString(), signed_text.layer);
assert.equal(bytes("action", without(sent.action)).toString(), signed_text.action);
assert.deepEqual(ids, { layer: id(signed_text.layer), action: id(signed_text.action) });
assert.equal(check(example, when), "ok");

// And what must not pass.
const refused = (change, code, how = when) => {
  const copy = structuredClone(example);
  change(copy.sent);
  assert.equal(check(copy, how), code, change.toString());
};
const [first, second] = sent.action.sigs;
refused((s) => { s.action.body.input.sats = 120001; }, "refused");
refused((s) => { s.action.sigs = [first]; }, "refused");
refused((s) => { s.action.sigs = [first, first]; }, "refused");
refused((s) => { s.action.sigs = [first, { ...second, sig: first.sig }]; }, "refused");
refused((s) => { s.action.sigs = example.one_person; }, "refused");
refused((s) => { s.action.sigs = s.grant.layers[0].sigs; }, "refused");
refused((s) => { s.grant.app = "other"; }, "bad_signature");
refused((s) => { s.grant.layers[0].terms.sats = 900000; }, "bad_signature");
refused((s) => { s.grant.layers[0].sigs.pop(); }, "bad_signature");
refused(() => {}, "wrong_place", { ...when, at: "node-2" });
refused(() => {}, "expired", { ...when, now: 1798003700 });

// Any number of any group: 3 of 5, by every choice of members.
const five = ["ed25519", "p256", "secp256k1", "ed25519", "p256"].map((alg, i) => pair(alg, `member ${i}`));
const text = Buffer.from("any"), group = { need: 3, of: five.map((k) => k.pub) };
for (let chosen = 0; chosen < 32; chosen++) {
  const who = five.filter((_, i) => chosen & (1 << i));
  const sigs = who.map((k) => ({ by: k.pub.key, sig: k.sign(text) })).sort((a, b) => (a.by < b.by ? -1 : 1));
  assert.equal(satisfied(group, text, sigs), who.length >= 3);
}
// A group inside another, with a threshold of its own: both of the first two, or the third.
const nested = { need: 1, of: [{ need: 2, of: [five[0].pub, five[1].pub] }, five[2].pub] };
for (const [members, want] of [[[0], false], [[1], false], [[0, 1], true], [[2], true], [[0, 2], true]]) {
  const sigs = members.map((i) => ({ by: five[i].pub.key, sig: five[i].sign(text) })).sort((a, b) => (a.by < b.by ? -1 : 1));
  assert.equal(satisfied(nested, text, sigs), want, String(members));
}
console.log("ok: the example holds, and eleven changed ones are refused; 3 of 5 and a group in a group hold too");
