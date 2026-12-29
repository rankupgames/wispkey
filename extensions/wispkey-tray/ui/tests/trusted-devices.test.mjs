import assert from "node:assert/strict";
import { test } from "node:test";
import { createSession, loadController } from "./controllers.mjs";
const { createDevices, grantState, permissionList } = await loadController("trusted-devices");

const grant = { name: "fixture", target: "https://example.test", grant: "reference", operation: "browser-fill",
  ring: "restricted", permissions: { discover: true, use: true, request: true, replicate: false },
  replicated: false, status: "owner_confirmation_required" };

test("rights are separate and unknown authority never offers a fill", () => {
  assert.deepEqual(permissionList({ discover: true, use: 1, request: "true", plugin: true }), ["discover"]);
  assert.equal(grantState(grant).fill, true);
  assert.equal(grantState({ ...grant, operation: "https-get" }).fill, false);
  for (const diff of [
    { ring: "critical" }, { ring: "future" }, { operation:"other" }, { status: "new" },
    { status:"online_check_required" }, { replicated:true }, { permissions: { use: true, discover: true } },
  ]) assert.equal(grantState({ ...grant, ...diff }).fill, false);
  const hidden = grantState({ ...grant, permissions:{ replicate:true }, replicated:true, status:"use_denied" });
  assert.equal(hidden.fill, false);
  assert.equal(hidden.canAsk, false);
  assert.ok(!JSON.stringify(hidden).includes(grant.name) && !JSON.stringify(hidden).includes(grant.target));
  const ask = grantState({ ...grant, permissions:{ request:true, discover:true }, status:"owner_grant_required" });
  assert.ok(ask.canAsk && !ask.fill);
});

test("critical GET is status only, never a fill, replica or unattended permission", () => {
  const item = { ...grant, ring: "critical", operation: "https-get" };
  const state = grantState(item);
  assert.match(state.status, /Owner runs each GET/);
  assert.equal(state.fill, false);
  assert.equal(state.local, "No local copy");
  for (const changes of [
    { operation: "browser-fill" },
    { status: "online_check_required" },
    { permissions: { use: true } },
    { permissions: { ...item.permissions, replicate: true }, replicated: true },
  ]) assert.equal(grantState({ ...item, ...changes }).status, "Use denied");
});

function fixture(send, confirmItem = send) {
  const session = createSession({ request:send, cancelPending() {} });
  const panel = createDevices({ request:send, session, confirmItem });
  return { panel, session };
}

test("desktop consumes one review handle and sends no client verification claim", async () => {
  const calls = [];
  const {panel} = fixture(async (method, params) => {
    assert.equal(method, "trusted_devices");
    if (params.review_id) {
      assert.deepEqual(Object.keys(params).sort(),["review_id"]);
      calls.push(params.review_id);
      return {ok:true,result:{ok:true}};
    }
    if (params.command.action === "list") return {ok:true,result:{devices:[]}};
    return {ok:true,result:{review_id:"once",review:{scope:{label:"test"},expires:Date.now()+20000}}};
  });
  await panel.load(true);
  await panel.act({action:"respond",id:"device",sequence:1});
  assert.ok(panel.review);
  await Promise.all([panel.confirm(),panel.confirm()]);
  assert.deepEqual(calls,["once"]);
  assert.equal(panel.review,null);
  assert.equal(panel.notice,"Approved.");
});

test("closing the panel drops late inventory and invalidates pending reviews", async () => {
  const replies = [];
  const { panel,session } = fixture(() => new Promise(done=>replies.push(done)));
  const request = panel.load(true);
  session.invalidate();
  panel.clear();
  replies.shift()({ok:true,result:{devices:[{id:"late"}]}});
  await request;
  assert.equal(session.busy,false);
  assert.equal(panel.items.length,0);
  assert.equal(panel.review,null);
});

test("only an explicit unenrolled status offers enrollment and an offline read hides old grants", async () => {
  const inputs = [
    {ok:false,error:{code:"device enrollment required"}},
    {ok:true,result:{id:"peer",scope:{label:"test"},grants:[grant]}},
    {ok:false,error:{code:"offline",message:"Unavailable"}},
  ];
  const {panel} = fixture(async()=>inputs.shift());
  await panel.load(false);
  assert.equal(panel.needsEnrollment,true);
  await panel.load(false);
  assert.equal(panel.items.length,1);
  await panel.load(false);
  assert.equal(panel.needsEnrollment,false);
  assert.equal(panel.items.length,0);
  assert.equal(panel.message,"Unavailable");
});

test("a rejected write hides stale access and allows a fresh status check", async () => {
  const {panel,session} = fixture(async (_, {command}) => {
    if (command.action === "status") return {ok:true,result:{id:"peer",scope:{label:"test"},grants:[grant]}};
    throw new Error("untrusted reply");
  });
  await panel.load(false);
  assert.equal(panel.items.length, 1);
  await panel.act({action:"fill",grant:"reference",origin:grant.target});
  assert.equal(session.busy, false);
  assert.equal(panel.items.length, 0);
  assert.equal(panel.needsEnrollment, false);
  assert.ok(!panel.message.includes("untrusted"));
  await panel.load(false);
  assert.equal(panel.items.length, 1);
});

async function reviewed(confirm, review = {}) {
  const log = { cancelled:[], confirmed:[], lists:0 };
  const context = fixture(async (_, params) => {
    if (params.cancel) { log.cancelled.push(params.review_id); return {ok:true,result:{cancelled:true}}; }
    if (params.command.action === "list") { log.lists += 1; return {ok:true,result:{devices:[{id:"device"}]}}; }
    return {ok:true,result:{review_id:"held",review:{scope:{label:"laptop"},revision:1,expires:Date.now()+20000,...review}}};
  }, async (method, params, label, isCurrent) => {
    assert.equal(context.session.busy, true);
    log.confirmed.push({method,params,label});
    return confirm({...context,log,isCurrent});
  });
  await context.panel.load(true);
  await context.panel.act({action:"respond",id:"device",sequence:1});
  return {...context,log};
}

test("a review stays held through confirmation and names its action", async () => {
  for (const [review, label] of [
    [{}, "Approve device laptop"],
    [{revision:2}, "Replace access for laptop"],
    [{sequence:1,credential:"fixture",target:"https://example.test"}, "Approve one use of fixture on https://example.test for laptop"],
  ]) {
    const {panel,log} = await reviewed(({panel,log,isCurrent}) => {
      assert.equal(panel.review.review_id,"held");
      assert.equal(isCurrent(),true);
      assert.equal(log.cancelled.length,0);
      return {ok:true,result:{ok:true}};
    }, review);
    await panel.confirm();
    assert.deepEqual(log.confirmed,[{method:"trusted_devices",params:{review_id:"held"},label}]);
    assert.deepEqual(log.cancelled,[]);
    assert.equal(panel.review,null);
    assert.equal(panel.notice,"Approved.");
  }
});

test("an owner cancel releases the review once without another submission", async () => {
  const {panel,session,log} = await reviewed(() => null);
  await panel.confirm();
  await panel.confirm();
  assert.equal(log.confirmed.length,1);
  assert.deepEqual(log.cancelled,["held"]);
  assert.equal(panel.review,null);
  assert.equal(panel.message,"");
  assert.equal(panel.items.length,1);
  assert.equal(log.lists,1);
  assert.equal(session.busy,false);
});

test("a missing confirmation method releases the review and shows the reason", async () => {
  const {panel,log} = await reviewed(() => ({ok:false,error:{code:"not_enrolled",message:"No confirmation method"}}));
  await panel.confirm();
  assert.deepEqual(log.cancelled,["held"]);
  assert.equal(panel.review,null);
  assert.equal(panel.message,"No confirmation method");
});

test("an expired review is released and replaced by a fresh list", async (t) => {
  t.mock.timers.enable({apis:["Date"],now:1000000});
  for (const reply of [null, {ok:false,error:{code:"device_review_expired",message:"Expired"}}]) {
    const {panel,log} = await reviewed(({isCurrent}) => {
      if (reply === null) {
        t.mock.timers.tick(20000);
        assert.equal(isCurrent(),false);
      }
      return reply;
    });
    await panel.confirm();
    assert.deepEqual(log.cancelled,["held"]);
    assert.equal(log.lists,2);
    assert.equal(panel.review,null);
    assert.equal(panel.notice,"Review expired. Check the request again.");
  }
});

test("a closed panel or a new session stops the confirmation and drops its result", async () => {
  for (const reply of [null, {ok:true,result:{ok:true}}]) {
    const {panel,log} = await reviewed(({panel,isCurrent}) => {
      panel.clear();
      assert.equal(isCurrent(),false);
      return reply;
    });
    await panel.confirm();
    assert.deepEqual(log.cancelled,["held"]);
    assert.equal(panel.notice,"");
    assert.equal(log.lists,1);
  }
  const {panel,log} = await reviewed(({session,isCurrent}) => {
    session.invalidate();
    assert.equal(isCurrent(),false);
    return null;
  });
  await panel.confirm();
  assert.deepEqual(log.cancelled,["held"]);
  assert.equal(panel.review,null);
  assert.equal(log.lists,1);
});
