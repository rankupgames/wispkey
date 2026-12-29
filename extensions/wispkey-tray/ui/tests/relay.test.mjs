// Runs the approval controller against synthetic owner replies, without a
// window, a browser or owner IPC.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createSession, loadController } from "./controllers.mjs";

const { createRelay } = await loadController("relay");

const ok = (result) => ({ ok: true, result });
const refused = { ok: false, error: { code: "not_found", message: "Synthetic refusal" } };
const ready = { approval_passphrase_set: true, owner_signed_in: true, transfer: null };
const device = (id) => ({ id, tier: "device", device: "synthetic-laptop", code: "SYN-0001" });
const critical = { id: "critical", tier: "critical", credential: "synthetic-key", agent: "synthetic-agent", device: "synthetic-laptop", action: "http.get", destination: "api.example.test" };
const expired = { id: "expired", credential: "synthetic-old-key", reason: "expired" };

async function open(approvals, { unavailable = [], confirm } = {}) {
  const owner = { approvals, unavailable, sent: [], confirmed: [], closed: 0, replies: {} };
  const request = async (method, params) => {
    if (method === "relay_decide_approval") owner.sent.push(params);
    const reply = owner.replies[method];
    if (reply) return typeof reply === "function" ? reply() : reply;
    if (method === "relay_status") return ok(ready);
    if (method === "relay_list_approvals") return ok({ approvals: owner.approvals, unavailable: owner.unavailable });
    if (method === "relay_decide_approval") owner.approvals = owner.approvals.filter(({ id }) => id !== params.id);
    return ok({ accepted: true });
  };
  const feedback = { message: "", notice: "", mutationNotice: "" };
  const session = createSession({ request, cancelPending() {} });
  const confirmItem = async (method, params, label, isCurrent) => {
    assert.equal(session.busy, true);
    owner.confirmed.push({ method, params, label });
    return confirm ? confirm({ owner, session, relay, isCurrent }) : request(method, params);
  };
  const relay = createRelay({ session, request, feedback, isAvailable: () => true, confirmItem,
    fail: (response) => { feedback.message = response.error.message; },
    onAllDecided: () => {
      assert.equal(session.busy, false);
      owner.closed += 1;
    } });
  await relay.load();
  return { owner, session, relay, feedback };
}

test("the tray closes only after the last confirmed decision", async () => {
  const { owner, relay } = await open([device("first"), device("second")]);
  await relay.decide(relay.approvals[0], "allow");
  assert.deepEqual(relay.approvals.map(({ id }) => id), ["second"]);
  assert.equal(owner.closed, 0);
  await relay.decide(relay.approvals[0], "deny");
  assert.equal(owner.closed, 1);
  assert.deepEqual(owner.sent, [{ id: "first", decision: "allow" }, { id: "second", decision: "deny" }]);
});

test("an import and a confirmed critical approval close after the last decision", async () => {
  const offer = { id: "offer", tier: "import", agent: "synthetic-agent", device: "synthetic-laptop", project: "source", keys: ["API_KEY"] };
  const imported = await open([offer]);
  await imported.relay.decide(offer, "allow");
  assert.equal(imported.owner.closed, 0);
  assert.equal(imported.owner.sent.length, 0);
  await imported.relay.decide(offer, "allow", { project: "destination", partition: "default" });
  assert.equal(imported.owner.closed, 1);

  const scanned = await open([critical]);
  await scanned.relay.decide(critical, "allow_24h");
  assert.equal(scanned.feedback.message, "Invalid decision");
  assert.equal(scanned.owner.sent.length, 0);
  await scanned.relay.decide(critical, "allow");
  assert.equal(scanned.owner.closed, 1);
  assert.deepEqual(scanned.owner.sent, [{ id: "critical", decision: "allow" }]);
  assert.deepEqual(scanned.owner.confirmed, [{ method: "relay_decide_approval", params: { id: "critical", decision: "allow" },
    label: "Allow http.get on api.example.test with synthetic-key" }]);
});

test("unconfirmed decisions and failed refreshes keep the tray open", async () => {
  const cases = {
    "refused, cancelled or stale decision": { relay_decide_approval: refused },
    "unconfirmed decision": { relay_decide_approval: ok({}) },
    "failed status refresh": { relay_status: refused },
    "invalid status refresh": { relay_status: ok({}) },
    "owner signed out": { relay_status: ok({ ...ready, owner_signed_in: false }) },
    "failed list refresh": { relay_list_approvals: refused },
    "invalid list refresh": { relay_list_approvals: ok({}) },
  };
  for (const [name, replies] of Object.entries(cases)) {
    const { owner, relay } = await open([device("only")]);
    // The owner holds nothing more, so only the failed step can keep it open.
    owner.approvals = [];
    owner.replies = replies;
    await relay.decide(relay.approvals[0], "allow");
    assert.equal(owner.sent.length, 1, name);
    assert.equal(owner.closed, 0, name);
  }
});

test("only an allowed critical item asks for confirmation", async () => {
  const operation = { ...critical, id: "operation", tier: "operation", action: "operation.ssh-helper" };
  for (const [item, decision, confirmed] of [
    [critical, "deny", 0], [device("only"), "allow", 0], [operation, "allow", 0], [{ ...operation, tier: "critical_operation" }, "allow", 1],
  ]) {
    const { owner, relay } = await open([item]);
    await relay.decide(relay.approvals[0], decision);
    assert.equal(owner.confirmed.length, confirmed, item.tier);
    assert.deepEqual(owner.sent, [{ id: item.id, decision }], item.tier);
    if (confirmed) assert.equal(owner.confirmed[0].label, "Allow SSH operation on api.example.test with synthetic-key");
  }
});

test("a cancelled or unavailable confirmation keeps the request and the tray open", async () => {
  const missing = { ok: false, error: { code: "not_enrolled", message: "No confirmation method" } };
  for (const [reply, message] of [[null, ""], [missing, "No confirmation method"]]) {
    const { owner, session, relay, feedback } = await open([critical], { confirm: () => reply });
    await relay.decide(relay.approvals[0], "allow");
    assert.equal(owner.confirmed.length, 1);
    assert.equal(owner.sent.length, 0);
    assert.equal(owner.closed, 0);
    assert.equal(session.busy, false);
    assert.equal(feedback.message, message);
    assert.equal(feedback.notice, "");
    assert.deepEqual(relay.approvals.map(({ id }) => id), ["critical"]);
  }
});

test("a critical confirmation covers only the reviewed request in its session", async () => {
  const changes = {
    "changed destination": async ({ owner, relay }) => { owner.approvals = [{ ...critical, destination: "other.example.test" }]; await relay.load(); },
    "removed request": async ({ owner, relay }) => { owner.approvals = []; await relay.load(); },
    "new session": ({ session }) => session.invalidate(),
    "closed view": ({ relay }) => relay.clearPrivate(),
  };
  for (const [name, change] of Object.entries(changes)) {
    const { owner, relay } = await open([critical], { confirm: async (context) => {
      assert.equal(context.isCurrent(), true, name);
      await context.relay.load();
      assert.equal(context.isCurrent(), true, name);
      await change(context);
      assert.equal(context.isCurrent(), false, name);
      return null;
    } });
    await relay.decide(relay.approvals[0], "allow");
    assert.equal(owner.confirmed.length, 1, name);
    assert.equal(owner.closed, 0, name);
  }
  const { owner, relay, feedback } = await open([critical]);
  await relay.decide({ ...critical, destination: "other.example.test" }, "allow");
  assert.equal(owner.confirmed.length, 0);
  assert.equal(feedback.message, "This request changed. Review it again.");
});

test("a second decision during confirmation is ignored", async () => {
  let settle;
  const { owner, relay } = await open([critical], { confirm: () => new Promise((done) => { settle = done; }) });
  const first = relay.decide(relay.approvals[0], "allow");
  await relay.decide(relay.approvals[0], "allow");
  await relay.decide(relay.approvals[0], "deny");
  settle(null);
  await first;
  assert.equal(owner.confirmed.length, 1);
  assert.equal(owner.sent.length, 0);
});

test("leaving the view before a reply or a refresh settles never closes the tray", async () => {
  for (const method of ["relay_decide_approval", "relay_status", "relay_list_approvals"]) {
    const { owner, session, relay } = await open([device("only")]);
    owner.approvals = [];
    owner.replies[method] = () => {
      session.invalidate();
      return ok({ ...ready, accepted: true, approvals: [], unavailable: [] });
    };
    await relay.decide(relay.approvals[0], "allow");
    assert.equal(owner.closed, 0, method);
  }
});

test("unavailable requests keep the tray open", async () => {
  const { owner, relay } = await open([device("only")], { unavailable: [expired] });
  await relay.decide(relay.approvals[0], "allow");
  assert.equal(relay.approvals.length, 0);
  assert.equal(owner.closed, 0);
});
