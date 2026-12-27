// Keep only review metadata. Neither the CLI receipt nor the grant belongs in a webview.
const fields = ["id", "runner", "runner_id", "project", "partition", "bundle", "alternative", "method", "origin"];
function projectRun(item) {
  if (!fields.every((key) => typeof item?.[key] === "string" && item[key].trim()) ||
      !["pending", "starting", "active", "revoked"].includes(item.state) ||
      !["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].includes(item.method) ||
      !Number.isSafeInteger(item.expires) || !Number.isFinite(new Date(item.expires * 1000).valueOf())) return null;
  try {
    if (!item.origin.startsWith("https://") || new URL(item.origin).origin !== item.origin) return null;
  } catch { return null; }
  const run = { state: item.state, expires: item.expires };
  for (const key of fields) run[key] = item[key];
  return run;
}

export function createAgentRuns({ session, request, feedback, fail, isTouchIdReady }) {
  let items = $state(null);
  let selectedId = $state(null);
  let passphrase = $state("");
  let manual = $state(false);
  let revision = 0;
  const selected = $derived(items?.find((item) => item.id === selectedId));
  const touchId = $derived(isTouchIdReady() && !manual);

  function clearSecrets() {
    passphrase = "";
    manual = false;
  }

  function clearPrivate() {
    ++revision;
    items = null;
    selectedId = null;
    clearSecrets();
  }

  function select(id) {
    clearSecrets();
    feedback.message = "";
    feedback.notice = "";
    selectedId = id;
  }

  async function load(openId) {
    const epoch = session.generation;
    const read = ++revision;
    const response = await request("agent_run_list");
    if (read !== revision || epoch !== session.generation) return;
    if (!response.ok) { clearPrivate(); fail(response); return; }
    const raw = response.result.runs;
    const next = Array.isArray(raw) ? raw.map(projectRun) : [null];
    if (next.includes(null) || new Set(next.map((item) => item.id)).size !== next.length) {
      clearPrivate();
      feedback.message = "Invalid agent run list";
      return;
    }
    const current = selected;
    const replacement = next.find((item) => item.id === selectedId);
    if (current && (!replacement || current.state !== replacement.state || current.expires !== replacement.expires ||
        fields.some((key) => current[key] !== replacement[key]))) clearSecrets();
    items = next;
    if (openId && items.some((item) => item.id === openId)) select(openId);
    if (selectedId && !selected) {
      select(null);
      feedback.notice = "This run expired or is no longer pending.";
    }
  }

  async function decide(decision) {
    const run = selected;
    if (session.busy || !run) return;
    const revoke = decision === "revoke";
    if (revoke ? run.state !== "active" : run.state !== "pending" || !["allow", "deny"].includes(decision)) return;
    if (decision === "allow" && !touchId && !passphrase) {
      feedback.message = "Enter the approval passphrase";
      return;
    }
    const params = { id: run.id };
    if (!revoke) params.decision = decision;
    if (decision === "allow" && !touchId) params.approval_passphrase = passphrase;
    passphrase = "";
    feedback.message = "";
    ++revision;
    const epoch = session.generation;
    const owner = session.begin();
    try {
      const response = await request(revoke ? "agent_run_revoke" : "agent_run_decide", params);
      if (epoch !== session.generation) return;
      if (!response.ok) { fail(response); return; }
      const expected = { revoke: "revoked", allow: "starting", deny: "denied" }[decision];
      if (response.result.id !== run.id || response.result.state !== expected) {
        clearPrivate();
        feedback.message = "Check the run before retrying.";
        return;
      }
      if (decision === "deny") {
        select(null);
        feedback.notice = "Agent run denied.";
      }
      await load();
    } finally {
      session.finish(owner);
    }
  }

  return {
    get items() { return items; },
    get selected() { return selected; },
    get touchId() { return touchId; },
    get passphrase() { return passphrase; },
    set passphrase(value) { passphrase = value; },
    choosePassphrase(chosen) { manual = chosen; passphrase = ""; feedback.message = ""; },
    clearPrivate, clearSecrets, select, load, decide,
  };
}
