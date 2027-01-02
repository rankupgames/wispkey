// Keep only review metadata. Neither the CLI receipt nor the grant belongs in a webview.
const fields = ["id", "runner", "runner_id", "project", "partition", "bundle", "alternative", "method", "origin"];
const signingFields = ["id", "runner", "runner_id", "project", "key_id", "credential", "method", "sha256"];
function projectRun(item) {
  if (item?.method === "SIGN") {
    if (!signingFields.every(key => typeof item[key] === "string" && item[key].trim()) ||
        !item.id.startsWith("sign-") || !/^[0-9a-f]{64}$/.test(item.sha256) ||
        !Number.isSafeInteger(item.bytes) || item.bytes <= 0 || item.bytes > 2 ** 32 ||
        !Number.isSafeInteger(item.expires) || !Number.isFinite(new Date(item.expires * 1000).valueOf()) ||
        !["pending", "starting"].includes(item.state)) return null;
    const review = { state: item.state, expires: item.expires, bytes: item.bytes };
    for (const key of signingFields) review[key] = item[key];
    return review;
  }
  if (!fields.every((key) => typeof item?.[key] === "string" && item[key].trim()) ||
      item.id.startsWith("sign-") || !["pending", "starting", "active", "revoked"].includes(item.state) ||
      !["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].includes(item.method) ||
      !Number.isSafeInteger(item.expires) || !Number.isFinite(new Date(item.expires * 1000).valueOf())) return null;
  try {
    if (!item.origin.startsWith("https://") || new URL(item.origin).origin !== item.origin) return null;
  } catch { return null; }
  const run = { state: item.state, expires: item.expires };
  for (const key of fields) run[key] = item[key];
  return run;
}

export function createAgentRuns({ session, request, feedback, fail, confirmItem }) {
  let items = $state(null);
  let selectedId = $state(null);
  let revision = 0;
  const selected = $derived(items?.find((item) => item.id === selectedId));

  function clearPrivate() {
    ++revision;
    items = null;
    selectedId = null;
  }

  function select(id) {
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
    const epoch = session.generation;
    const isCurrent = () => epoch === session.generation && selected?.state === "pending" &&
      selected.expires === run.expires && run.expires * 1000 > Date.now() &&
      selected.bytes === run.bytes &&
      (run.method === "SIGN" ? signingFields : fields).every((key) => selected[key] === run[key]);
    if (decision === "allow" && !isCurrent()) {
      feedback.message = "This run expired or is no longer pending.";
      return;
    }
    const params = { id: run.id };
    if (!revoke) params.decision = decision;
    feedback.message = "";
    ++revision;
    const owner = session.begin();
    try {
      const response = decision === "allow"
        ? await confirmItem("agent_run_decide", params, run.method === "SIGN"
          ? `Sign ${run.bytes} bytes for ${run.runner} with ${run.project} / ${run.credential} (SHA-256 ${run.sha256})`
          : `Allow ${run.runner} to use ${run.bundle} on ${run.origin}`, isCurrent)
        : await request(revoke ? "agent_run_revoke" : "agent_run_decide", params);
      // Only a confirmation returns null: the owner cancelled or the run went stale.
      if (epoch !== session.generation || response === null) return;
      if (!response.ok) { fail(response); return; }
      const expected = { revoke: "revoked", allow: "starting", deny: "denied" }[decision];
      if (response.result.id !== run.id || response.result.state !== expected) {
        clearPrivate();
        feedback.message = "Check the run before retrying.";
        return;
      }
      if (decision === "deny") {
        select(null);
        feedback.notice = run.method === "SIGN" ? "Signature denied." : "Agent run denied.";
      }
      await load();
    } finally {
      session.finish(owner);
    }
  }

  return {
    get items() { return items; },
    get selected() { return selected; },
    clearPrivate, select, load, decide,
  };
}
