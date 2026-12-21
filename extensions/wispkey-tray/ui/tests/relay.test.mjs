// Runs the approval controller against synthetic owner replies, without a
// window, a browser or owner IPC.
import { after, test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { createServer } from "vite";

const vite = await createServer({
  root: fileURLToPath(new URL("..", import.meta.url)),
  appType: "custom",
  server: { middlewareMode: true, hmr: false, ws: false, watch: null },
  optimizeDeps: { noDiscovery: true },
});
after(() => vite.close());
const { createRelay } = await vite.ssrLoadModule("/src/relay.svelte.js");
const { createSession } = await vite.ssrLoadModule("/src/session.svelte.js");

const ok = (result) => ({ ok: true, result });
const refused = { ok: false, error: { code: "not_found", message: "Synthetic refusal" } };
const ready = { approval_passphrase_set: true, owner_signed_in: true, transfer: null };
const device = (id) => ({ id, tier: "device", device: "synthetic-laptop", code: "SYN-0001" });
const critical = { id: "critical", tier: "critical", credential: "synthetic-key", agent: "synthetic-agent", device: "synthetic-laptop", action: "http.get", destination: "api.example.test" };
const expired = { id: "expired", credential: "synthetic-old-key", reason: "expired" };

async function open(approvals, { unavailable = [], touchId = false } = {}) {
  const owner = { approvals, unavailable, sent: [], closed: 0, replies: {} };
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
  const relay = createRelay({ session, request, feedback, isAvailable: () => true, isTouchIdReady: () => touchId,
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

test("an import and a Touch ID approval close after the last decision", async () => {
  const offer = { id: "offer", tier: "import", agent: "synthetic-agent", device: "synthetic-laptop", project: "source", keys: ["API_KEY"] };
  const imported = await open([offer]);
  await imported.relay.decide(offer, "allow");
  assert.equal(imported.owner.closed, 0);
  assert.equal(imported.owner.sent.length, 0);
  await imported.relay.decide(offer, "allow", { project: "destination", partition: "default" });
  assert.equal(imported.owner.closed, 1);

  const scanned = await open([critical], { touchId: true });
  await scanned.relay.decide(critical, "allow_24h");
  assert.equal(scanned.feedback.message, "Invalid decision");
  assert.equal(scanned.owner.sent.length, 0);
  await scanned.relay.decide(critical, "allow");
  assert.equal(scanned.owner.closed, 1);
  assert.deepEqual(scanned.owner.sent, [{ id: "critical", decision: "allow" }]);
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

test("a missing approval passphrase sends nothing and keeps the tray open", async () => {
  const { owner, relay, feedback } = await open([critical]);
  await relay.decide(critical, "allow");
  assert.equal(feedback.message, "Enter the approval passphrase");
  assert.equal(owner.sent.length, 0);
  assert.equal(owner.closed, 0);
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
