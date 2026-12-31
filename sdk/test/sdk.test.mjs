import assert from "node:assert/strict";
import "./live.mjs";
import "./application-window.test.mjs";
import "./registered.test.mjs";
import "./rotation.test.mjs";
import "./recovery.test.mjs";
import "./pair.test.mjs";
import "./validator-history.test.mjs";
import "./set-record.test.mjs";
import "./set-record-snapshot.test.mjs";
import "./set-record-v27.test.mjs";
import "./freshness.test.mjs";
import "./continuation32.test.mjs";
import "./continuation34.test.mjs";
import "./continuation35.test.mjs";
import "./relay-v29.test.mjs";
import "./wallet-export.test.mjs";
import test from "node:test";
import { dataLength, getBytes, hexlify } from "ethers/utils";
import { keccak256 } from "ethers/crypto";
import {
  AGGREGATE_REP, Bridge, ZERO, apps, appsAbi, boundPrincipal, bridgeAbi, categoryId, decimalJSON,
  decodeLatest, delivery, facts, factsAbi, finalizedState, history, historyAbi, inspectRecord, keys,
  proofRequest, ratingTotal, retrieve, verifyBundle, verifyValue, walletOpening, walletStanding,
  activePrincipal, earlierAbi, earlierValue, openValue, pack, packedAbi, packedValues, proofPage,
  transactionAbi, validatorArgs,
} from "../dist/index.js";
import { command } from "../dist/commands.js";
import { proofnic } from "../examples/proofnic.mjs";
import { decision } from "../examples/decision.mjs";
import { compact } from "../examples/compact.mjs";
import { archiveSource, profile, prepareEntry, prepareExhibit, prepareMint, previewRelay }
  from "../dist/examples/client.js";
import { detached, earlier, transaction } from "./archive.mjs";
import { reference } from "./native.mjs";
import { addr, caps, digest, harness, included, operator } from "./provider.mjs";

const fixture = proofnic();
const { record, wallet, principal, category, leaf } = fixture;
const block = inspectRecord(record);
const bundle = verifyBundle(block, fixture);
const names = fixture.proofs.map(p => p.key);
const nic = { matter: "nic" };
const rep = { matter: "rep", category };
const current = { ...block, continuation: digest("01"), verifierVersion: 1 };
const transition = reference();

function flip(data, offset) {
  const bytes = getBytes(data);
  bytes[offset < 0 ? bytes.length + offset : offset] ^= 1;
  return hexlify(bytes);
}

test("native checkpoint, two state trees and twelve claims under one root", () => {
  assert.equal(block.height, 1895n);
  assert.equal(block.slot, 1896n);
  assert.equal(block.epoch, 237n);
  assert.equal(block.stateRoot, "0x890a042b674d83f305a02f23f61aac8deca37877d55880ea0e677b874e4c4e71");
  assert.equal(bundle.proofs.length, 12);
  assert.ok(bundle.get("0x0c1a").value.startsWith("0x0c1a0001"));
  assert.equal(boundPrincipal(bundle, wallet), principal);
  assert.equal(activePrincipal(bundle, wallet), principal);
  assert.deepEqual(ratingTotal(bundle, principal, nic), { score: 36n, raters: 1n });
  assert.equal(ratingTotal(bundle, principal, rep), null);
  assert.equal(ratingTotal(bundle, principal, { matter: "rep", category: AGGREGATE_REP }), null);
  assert.equal(categoryId("Art"), category);
  assert.throws(() => categoryId("art "));
  assert.throws(() => categoryId("å"));
  assert.throws(() => keys.rating(principal, { matter: "rep", category: ZERO }));
  assert.throws(() => ratingTotal(bundle, digest("aa"), nic), /No proof/);
});

test("exact paths distinguish missing data, mismatched key and authenticated absence", () => {
  const absent = bundle.get(keys.rating(principal, rep));
  assert.equal(verifyValue(block, absent.key, absent.stateProof), null);
  assert.throws(() => verifyValue(block, keys.rating(principal, nic), absent.stateProof));
  assert.throws(() => verifyValue(block, absent.key, flip(absent.stateProof, -1)));
  assert.throws(() => verifyValue(block, absent.key, flip(absent.stateProof, 6)));
  assert.throws(() => verifyValue(block, absent.key, absent.stateProof + "00"));
  assert.throws(() => verifyBundle(block, { record, proofs: [{ ...absent, member: true }] }));
  assert.throws(() => verifyBundle(block, fixture, [...names].reverse()));
  assert.throws(() => verifyBundle(block, { ...fixture, version: 2 }));
  assert.throws(() => verifyBundle({ ...block, height: 1900n }, fixture));
  assert.throws(() => verifyBundle({ ...block, network: digest("01") }, fixture));
  assert.throws(() => inspectRecord(flip(record, 48 + 56))); // Header parent.
  assert.throws(() => inspectRecord(flip(record, -1)));
});

test("four keys at a time and byte-identical native records across pages", async () => {
  let count = 0;
  const source = async request => {
    ++count;
    assert.equal(request.version, 1);
    assert.equal(request.network, block.network);
    assert.equal(request.blockRoot, block.blockRoot);
    assert.equal(request.keys.length, 4);
    return { record, proofs: request.keys.map(key => bundle.get(key)) };
  };
  const fetched = await retrieve(block, names, source);
  assert.equal(count, 3);
  assert.deepEqual(fetched.proofs, fixture.proofs);
  const changedSignature = flip(record, -577);
  // A proposal signature is outside the root. Pages must still name one identical record.
  assert.deepEqual(inspectRecord(changedSignature), block);
  await assert.rejects(retrieve(block, names, async request => ({
    ...await source(request), record: count === 4 ? record : changedSignature,
  })), /differ across pages/);
  await assert.rejects(retrieve(block, names, async () => ({ record, proofs: [] })));
  assert.throws(() => proofRequest(block.network, block.blockRoot, [names[0], names[0]]));
  assert.throws(() => proofRequest(block.network, block.blockRoot, names));
});

test("wallet and consolidation use the authenticated daily list", () => {
  const verified = walletStanding(bundle, wallet, leaf);
  assert.equal(verified.cycle, 20752);
  assert.equal(verified.standing.walletTDH, 24540n);
  assert.equal(verified.standing.identityTDH, 24540n);
  assert.equal(verified.ruleId, "0xe8b260b3ed1fd294ecc40c35eca110a58aea19a60df896a7a0851c6b95805de5");
  assert.throws(() => walletStanding(bundle, addr("01"), leaf));
  assert.throws(() => walletStanding(bundle, wallet, {
    ...leaf, standing: { ...leaf.standing, walletTDH: 0n },
  }));
  assert.throws(() => walletStanding(bundle, wallet, { ...leaf, siblings: leaf.siblings.slice(1) }));
  const entries = ["01", "02", "03"].map(id => ({ wallet: addr(id), standing: leaf.standing }));
  assert.equal(walletOpening(entries, addr("03")).siblings.length, 1);
  assert.equal(walletOpening(entries, addr("01")).siblings.length, 2);
  assert.throws(() => walletOpening(entries.reverse(), addr("01")));
});

test("archive and Validator source use one request contract with explicit roots and selected keys", async () => {
  const request = proofRequest(block.network, block.blockRoot, [names[2], names[1]]);
  const page = proofPage(bundle, request);
  assert.deepEqual(page, { version: 1, record, proofs: [fixture.proofs[2], fixture.proofs[1]] });
  assert.deepEqual(validatorArgs("copy", request), ["chain", "finalized-record", "--data-dir", "copy",
    "--json", "--proof-key", names[2], "--proof-key", names[1]]);
  assert.throws(() => validatorArgs("--json", request));
  assert.throws(() => proofPage(bundle, { ...request, network: digest("02") }));
  assert.throws(() => proofPage(bundle, { ...request, blockRoot: digest("03") }));
  assert.throws(() => proofPage(bundle, { ...request, keys: ["0x9999"] }));
  assert.throws(() => proofPage(bundle, { ...request, version: 2 }));
  const query = { ...block };
  const obtained = await retrieve(query, names, async request => {
    query.blockRoot = digest("04");
    return proofPage(bundle, request);
  });
  assert.deepEqual(obtained.proofs, fixture.proofs);
});

test("the packed transport reuses common fields for both trees and returns the original records", () => {
  const packet = pack(bundle, names);
  const query = packedValues(bundle, names);
  assert.equal(dataLength(packet), 5277);
  assert.equal(keccak256(packet), "0x014b65d4da3fd3c703112a3875dc7bd5b0eecb8dfae59c6699584d77d995448f");
  assert.equal(dataLength(query.data), 7012);
  assert.equal(keccak256(query.data), "0x44855b352b73dcd07c810e6ba70481030bbd802a4f2ee178f489654f9313b1d0");
  assert.equal(packedAbi.decodeFunctionData("values", query.data)[2], packet);
  assert.ok(dataLength(query.data) < 0.55 * dataLength(facts.values(bundle, names).data));
  const values = names.map(k => bundle.get(k).value);
  const response = items => packedAbi.encodeFunctionResult("values", [items.map(x => x ?? "0x")]);
  assert.deepEqual(query.decode(response(values)), values);
  assert.throws(() => query.decode(response(values.slice(1))));
  assert.throws(() => pack(bundle, [names[0], names[0]]));
});

test("one Ethereum endpoint can read NIC at 1863 via history and 1879 via direct native finality", () => {
  const key = keys.rating(principal, nic);
  for (const { pin, score, proof, via } of earlier()) {
    assert.equal(key, pin.stateKeys[0]);
    const root = pin.finalizedRoot;
    const query = earlierValue(bundle, root, key, proof, via);
    const prior = openValue(root, key, proof);
    const encoded = earlierAbi.encodeFunctionResult("value", [[pin.finalizedEpoch, pin.finalizedHeight,
      prior.nativeTimeMs, 7, true, prior.value]]);
    const result = query.decode(encoded);
    assert.equal(result.finalizedEpoch, BigInt(pin.finalizedEpoch));
    assert.equal(result.height, BigInt(pin.finalizedHeight));
    assert.equal(BigInt("0x" + result.value.slice(10, 42)), score);
    assert.throws(() => earlierValue(bundle, root, keys.binding(wallet), proof, via));
    assert.throws(() => earlierValue(bundle, digest("dd"), key, proof, via));
    assert.throws(() => query.decode(earlierAbi.encodeFunctionResult("value",
      [[pin.finalizedEpoch, pin.finalizedHeight, prior.nativeTimeMs, 7, false, "0x"]])));
  }
  assert.equal(ratingTotal(bundle, principal, nic).score, 36n);
});

test("native transaction inclusion and recorded execution have different return types", () => {
  const tx = transaction();
  for (const paired of [false, true]) {
    const opening = paired ? tx.paired : tx.included;
    const query = history.transaction(bundle, { ...tx, opening, index: 0 });
    assert.equal(dataLength(query.data), paired ? 1924 : 1892);
    const output = [1867, tx.blockRoot, tx.signaturesHash, paired, 0, 0, paired ? 3315200000000000n : 0, paired ? 172600 : 0];
    const result = query.decode(transactionAbi.encodeFunctionResult("transaction", [output]));
    assert.equal(result.height, 1867n);
    assert.deepEqual(result.result, paired ? { code: 0, detail: 0, feePaid: 3315200000000000n, ruUsed: 172600n } : null);
    assert.throws(() => history.transaction(bundle, { ...tx, opening, index: 1 }));
  }
});

test("fact call codecs use exact block, keys, signed totals, and explicit absence", () => {
  const rating = facts.rating(bundle, principal, nic);
  const fields = factsAbi.decodeFunctionData("rating", rating.data);
  assert.equal(fields[0], block.blockRoot);
  assert.equal(fields[1], principal);
  assert.equal(fields[2], 2n);
  assert.equal(fields[3], ZERO);
  const result = (score, raters, present) => factsAbi.encodeFunctionResult("rating", [score, raters, present]);
  assert.deepEqual(rating.decode(result(36n, 1n, true)), { score: 36n, raters: 1n });
  assert.throws(() => rating.decode(result(-36n, 1n, true)));
  assert.throws(() => rating.decode(result(36n, 1n, true) + "00"));
  assert.equal(facts.rating(bundle, principal, rep).decode(result(0n, 0n, false)), null);
  assert.throws(() => facts.rating(bundle, principal, rep).decode(result(0n, 0n, true)));
  const input = facts.values(bundle, names);
  const values = names.map(k => bundle.get(k).value);
  const encoded = factsAbi.encodeFunctionResult("values", [values.map(x => x ?? "0x")]);
  assert.deepEqual(input.decode(encoded), values);
  const proof = factsAbi.decodeFunctionData("walletTdh", facts.walletTdh(bundle, wallet, leaf).data)[2];
  assert.equal(proof.index, 3n);
  assert.equal(proof.standing.identityTDH, 24540n);
  assert.equal(factsAbi.decodeFunctionData("identity", facts.identity(bundle, wallet).data)[2].length, 2);
  const person = facts.identity(bundle, wallet);
  assert.equal(person.decode(factsAbi.encodeFunctionResult("identity", [principal, true])), principal);
  assert.throws(() => person.decode(factsAbi.encodeFunctionResult("identity", [ZERO, false])));
  const standing = facts.walletTdh(bundle, wallet, leaf);
  const { cycle, ruleId } = walletStanding(bundle, wallet, leaf);
  assert.deepEqual(standing.decode(factsAbi.encodeFunctionResult("walletTdh", [cycle, ruleId, leaf.standing])),
    { cycle, ruleId, ...leaf.standing });
  assert.throws(() => standing.decode(factsAbi.encodeFunctionResult("walletTdh", [cycle + 1, ruleId, leaf.standing])));
  assert.throws(() => facts.mainStage(bundle));
});

test("reference update ABI matches the independent EVM relay across a rule and weight change", () => {
  const { from, target, evidence } = transition;
  assert.deepEqual([from.height, target.height, from.epoch, target.epoch], [24n, 311n, 3n, 39n]);
  assert.notEqual(from.scheduleRoot, target.scheduleRoot);
  assert.notEqual(from.rosterRoot, target.rosterRoot);
  const direct = delivery(evidence);
  assert.equal(dataLength(direct.data), 26468);
  assert.equal(direct.digest, "0xa73761125d16a793aba4ca6d23fb4dffd078cce50ac05a98402ffaca9f1c3e9a");
  assert.equal(direct.value, 0n);
});

test("application calldata stay separate from the verifier", () => {
  const call = apps.mint(bundle, wallet, leaf, "0x1234");
  const [update, root] = appsAbi.decodeFunctionData("mint", call);
  assert.equal(update, "0x1234");
  assert.equal(root, block.blockRoot);
  assert.equal(appsAbi.decodeFunctionData("enter", apps.enter(bundle, wallet, category))[0], block.blockRoot);
  assert.throws(() => apps.enter(bundle, wallet, AGGREGATE_REP));
});

test("all four application calls match Forge abi.encodeCall including the separate Rule 19 decision", () => {
  const governance = decision();
  assert.equal(governance.bundle.proofs.length, 4);
  assert.equal(governance.bundle.block.rule, 19);
  assert.equal(governance.bundle.block.epoch, 221n);
  const request = { minHeight: 1900n, minTimeMs: 1793023201000n, maxAgeMs: 500000n,
    expiresAt: 1793026800n, amountWei: 1n };
  for (const [data, size, expected] of [
    [prepareMint(bundle, wallet, leaf), 2532, "0xea2e8126d5239c6ccbe87989f7b2cdc7eb6e13f64cd4734138722a3c089b7acc"],
    [prepareEntry(bundle, wallet, "art"), 3076, "0x9e29ba9a000fcad6946167af773fd9470026c19b234563cabd960feef62919e5"],
    [prepareExhibit(governance.bundle, governance.proposal), 1380,
      "0x34b3f89b5d52ed8b141d573909360f0aecd40a2f2d181b0485f4e65a5a724e82"],
  ]) {
    assert.equal(dataLength(data), size);
    assert.equal(keccak256(data), expected);
  }
});

test("compact devnet packages preserve bootstrap and exact direct evidence across both fixture profiles", async () => {
  const same = compact();
  const cross = compact("cross");
  assert.equal(same.from.height, 1847n);
  assert.equal(same.target.height, 1895n);
  assert.equal(same.target.blockRoot, block.blockRoot);
  assert.equal(cross.from.height, 0n);
  const atomic = prepareMint(bundle, wallet, leaf, same.evidence);
  assert.equal(dataLength(atomic), 42052);
  assert.equal(keccak256(atomic), "0x66591bfe2d429bbb0f02314ef5f843b4086de4693a53c96e1b990eb6b8ffbbf4");
  for (const [item, size, expected] of [
    [same, 39588, "0xd04348db82bd8907db890e53252ecadab5572112f1997e78ebbf5d5501eacd8f"],
    [cross, 71620, "0x3d73bd5296a23b5173bf0d0d307d3c754ec53665d6b507722d407adf1389a094"],
  ]) {
    const call = delivery(item.evidence);
    assert.equal(dataLength(call.data), size);
    assert.equal(call.digest, expected);
  }
  const { deployment, update, provider } = harness(same);
  const preview = await previewRelay(new Bridge(provider, deployment), operator, update.target, update.evidence, caps);
  assert.equal(preview.next.blockRoot, block.blockRoot);
});

test("typed example retrieves a profile from an independent archive and reads a pinned snapshot", async () => {
  const { fixture: rpc, deployment, provider } = harness({ ...transition, from: current });
  Object.assign(rpc, walletStanding(bundle, wallet, leaf), { principal });
  const snapshot = await new Bridge(provider, deployment).snapshot();
  const answer = await profile(snapshot, archiveSource(bundle), wallet, leaf, "Art");
  assert.equal(answer.principal, principal);
  assert.equal(answer.tdh.identityTDH, 24540n);
  assert.equal(answer.nic.score, 36n);
  assert.equal(answer.categoryRep, null);
  assert.equal(rpc.transferred.length, 0);
  const stale = { ...facts.identity(bundle, wallet), blockRoot: digest("03") };
  await assert.rejects(snapshot.read(stale), /different checkpoint/);
  const changed = { ...deployment, facts: { ...deployment.facts, runtimeHash: digest("71") } };
  await assert.rejects((await new Bridge(provider, changed).snapshot()).read(facts.identity(bundle, wallet)));
});

test("a history claim opens the same 17 commitment fields", () => {
  const path = history.verify(bundle, current, "0x0100");
  const [a, fields, witness] = historyAbi.decodeFunctionData("verify", path.data);
  assert.equal(a.blockRoot, block.blockRoot);
  assert.equal(fields[0], block.network);
  assert.equal(fields[2], block.height);
  assert.equal(fields[16], block.scheduleRoot);
  assert.equal(witness, "0x0100");
  assert.equal(path.decode(historyAbi.encodeFunctionResult("verify", [false])), false);
});

test("detached rule 19 schema vectors check all ranks and held, pending, burned and absent units", () => {
  const { claims, work, serials, units, decision, atMs, result } = detached();
  const query = facts.outcome(claims, decision, atMs);
  const answer = query.decode(factsAbi.encodeFunctionResult("outcome", result));
  assert.equal(answer.settledHeight, 123n);
  assert.deepEqual(answer.winners.map(w => w.score), [53n, 46n, 40n]);
  const changed = structuredClone(result);
  changed[2][0][2] = -53n;
  assert.throws(() => query.decode(factsAbi.encodeFunctionResult("outcome", changed)));
  for (const [i, serial] of serials.entries()) {
    const unit = facts.unit(claims, work, 3, serial);
    const [holder, status, flags, present] = units[i];
    const value = unit.decode(factsAbi.encodeFunctionResult("unit", units[i]));
    assert.deepEqual(value, present ? { holder, status, flags } : null);
    assert.throws(() => unit.decode(factsAbi.encodeFunctionResult("unit", [holder, status, flags, !present])));
    assert.throws(() => facts.unit(claims, work, 2, serial));
  }
});

test("pinned Ethereum read defaults to a single finalized block", async () => {
  const { fixture: rpc, deployment, provider } = harness({ ...transition, from: current });
  const bridge = new Bridge(provider, { ...deployment, network: block.network });
  const snapshot = await bridge.snapshot();
  assert.equal(snapshot.state.stateRoot, block.stateRoot);
  assert.equal(rpc.calls[1].params[0], "finalized");
  assert.equal((await snapshot.read(facts.rating(bundle, principal, nic))).score, 36n);
  assert.equal(rpc.transferred.length, 0);
});

test("wrong chain, bytecode, source, version and bootstrap all stop before delivery", async () => {
  for (const changes of [
    { chain: "0x1" }, { anchor: ZERO }, { state: { ...transition.from, network: digest("01") } },
    { state: { ...transition.from, verifierVersion: 2 } }, { readerAnchor: ZERO }, { source: addr("ef") },
    { code: { bridge: "0x12" } }, { state: { ...transition.from, continuation: digest("99") } },
  ]) {
    const { fixture: rpc, deployment, provider, update } = harness(transition);
    Object.assign(rpc, changes);
    const client = new Bridge(provider, deployment);
    if (changes.readerAnchor || changes.source) {
      rpc.state = current;
      const reader = new Bridge(provider, { ...deployment, network: block.network });
      const snapshot = await reader.snapshot("latest");
      await assert.rejects(snapshot.read(facts.rating(bundle, principal, nic)), /Reader/);
    } else {
      await assert.rejects(client.submit(update, caps));
    }
    assert.equal(rpc.transferred.length, 0);
  }
});

test("previews quote an exact calldata digest and budget without sending", async () => {
  const { fixture: rpc, deployment, provider, update } = harness(transition);
  const client = new Bridge(provider, deployment);
  const direct = await client.preview(update, caps);
  assert.equal(direct.transaction.to, deployment.bridge.address);
  assert.equal(direct.transaction.from, operator);
  assert.equal(direct.worstFeeWei, caps.maxTotalFeeWei);
  assert.equal(rpc.transferred.length, 0);
  const tx = await client.submit(update, caps);
  assert.equal(tx, digest("77"));
  assert.deepEqual(rpc.transferred, [direct.transaction]);
});

test("regression, stale preview, wrong returned target and fee overruns never send", async () => {
  const { fixture: rpc, deployment, provider, update } = harness(transition);
  const client = new Bridge(provider, deployment);
  await assert.rejects(client.submit({ ...update, target: update.from }, caps));
  await assert.rejects(client.submit(update, { ...caps, maxTotalFeeWei: 1n }));
  await assert.rejects(client.submit(update, { ...caps, maxPriorityFeePerGas: caps.maxFeePerGas + 1n }));
  await client.preview(update, caps);
  rpc.state = update.target;
  await assert.rejects(client.submit(update, caps));
  rpc.state = update.from;
  rpc.next = { ...update.target, stateRoot: digest("34") };
  await assert.rejects(client.submit(update, caps));
  rpc.next = update.target;
  assert.equal(rpc.transferred.length, 0);
});

test("CLI validates the independently supplied epoch, network and root", () => {
  const args = ["FILE", block.network, block.blockRoot, String(block.epoch)];
  const read = () => decimalJSON(fixture);
  assert.equal(JSON.parse(command(["verify", ...args], read)).proofs.length, 12);
  assert.equal(JSON.parse(command(["fact", ...args, "nic", principal], read)).value.score, "36");
  assert.equal(JSON.parse(command(["fact", ...args, "rep", principal, "all"], read)).value, null);
  assert.equal(JSON.parse(command(["fact", ...args, "tdh", wallet], read)).value.standing.identityTDH, "24540");
  assert.throws(() => command(["verify", "FILE", block.network, block.blockRoot, "238"], read));
  assert.throws(() => command(["verify", "FILE", block.network, digest("aa"), "237"], read));
  assert.throws(() => command(["verify", "FILE", digest("aa"), block.blockRoot, "237"], read));
});

test("exact receipt reconciliation distinguishes missing, tentative, finalized and reverted deliveries", async () => {
  const { provider, deployment, fixture, update, hash } = included(transition);
  const client = new Bridge(provider, deployment);
  const read = () => client.receipt(hash, update);
  const receipt = fixture.receipt;
  fixture.receipt = null;
  assert.equal((await read()).status, "unseen");
  fixture.receipt = receipt;
  fixture.final = { hash: digest("11"), number: "0x1f" };
  const pending = await read();
  assert.equal(pending.status, "included");
  assert.equal(pending.finalized, false);
  assert.equal(pending.gasCostWei, 0xabcdn * 0x1234n);
  fixture.final = { ...fixture.canonical };
  const result = await read();
  assert.equal(result.status, "finalized");
  assert.equal(result.currentAtBlockEnd, true);
  fixture.state = { ...fixture.state, epoch: 40n, height: 319n, slot: 320n,
    blockRoot: digest("80"), nativeTimeMs: fixture.state.nativeTimeMs + 1n };
  assert.equal((await read()).currentAtBlockEnd, false);
  fixture.receipt = { ...receipt, status: "0x0", logs: [] };
  const lost = await read();
  assert.equal(lost.status, "reverted");
  assert.equal(lost.finalized, true);
  assert.equal(lost.gasCostWei, result.gasCostWei);
  assert.equal(fixture.transferred.length, 0);
});

test("a mismatched, removed or incomplete event fails", async () => {
  const direct = included(transition);
  const result = await new Bridge(direct.provider, direct.deployment).receipt(direct.hash, direct.update);
  assert.equal(result.status, "finalized");
  for (const change of [
    f => { f.final.hash = digest("21"); },
    f => { f.canonical.hash = digest("32"); },
    f => { f.transaction.input = "0x00112233"; },
    f => { f.transaction.value = "0x1"; },
    f => { f.transaction.to = addr("aa"); },
    f => { f.receipt.logs[0].removed = true; },
    f => { f.receipt.logs[0].address = addr("aa"); },
    f => { f.receipt.logs[0].data = flip(f.receipt.logs[0].data, 0); },
    f => { f.receipt.logs.splice(0, 1); },
    f => { f.receipt.logs.push(f.receipt.logs.at(-1)); },
    f => { f.state = transition.from; },
  ]) {
    const { provider, deployment, fixture, update, hash } = included(transition);
    change(fixture);
    await assert.rejects(new Bridge(provider, deployment).receipt(hash, update));
    assert.equal(fixture.transferred.length, 0);
  }
});

test("CLI keeps 64-bit integers exact and rejects extra fields", () => {
  const latest = bridgeAbi.encodeFunctionResult("latest", [current]);
  assert.deepEqual(decodeLatest(latest), current);
  assert.deepEqual(finalizedState(JSON.parse(command(["latest", "FILE"], () => latest))), current);
  assert.throws(() => decodeLatest(latest + "00"));
  assert.throws(() => finalizedState({ ...current, height: Number.MAX_SAFE_INTEGER + 1 }));
  const update = input => JSON.parse(command(["update", "FILE"], () => decimalJSON(input)));
  assert.equal(update({ evidence: transition.evidence }).route, "bridge");
  assert.throws(() => update({ evidence: transition.evidence, incentive: {} }), /Unexpected update field/);
  assert.throws(() => delivery(transition.evidence, {}), /direct delivery/);
});
