import { SvelteMap } from "svelte/reactivity";

// Relay approvals are public metadata. Passphrases stay in this controller only
// until their request is sent, and every reply is checked against the epoch.
const tiers = new Map([["import", ["deny", "allow"]], ["device", ["deny", "allow"]], ["critical", ["deny", "allow_24h", "allow"]], ["operation", ["deny", "allow"]], ["critical_operation", ["deny", "allow"]]]);
export const needsPassphrase = (tier) => tier === "critical" || tier === "critical_operation";
const reasons = new Map([
  ["expired", "Expired"],
  ["unknown_credential", "Unknown credential"],
  ["machine_limit_reached", "This account has reached its device limit. Remove a paired device in WispKey Cloud before adding another."],
  ["request_not_completable", "This pairing request is closed."],
]);
const signInNotice = "Waiting for Cloud sign-in.";
const text = (value) => typeof value === "string" && value.length > 0;
const fields = (value, names) => value && typeof value === "object" && names.every((name) => text(value[name]));

function projectStatus(value) {
  if (typeof value?.approval_passphrase_set !== "boolean" || typeof value.owner_signed_in !== "boolean") return null;
  const approvalDayExpiresAt = value.approval_day_expires_at ?? null;
  if (approvalDayExpiresAt !== null && (!text(approvalDayExpiresAt) || !Number.isFinite(Date.parse(approvalDayExpiresAt)))) return null;
  const transfer = value.transfer ?? null;
  if (transfer !== null && !(transfer.stage === "prepare" ? fields(transfer, ["id", "device", "code"]) : transfer.stage === "confirm" && fields(transfer, ["id", "from", "to", "code"]))) return null;
  return {
    approval_passphrase_set: value.approval_passphrase_set,
    owner_signed_in: value.owner_signed_in,
    sessionExpired: value.relay_session_expired === true,
    approvalDayExpiresAt,
    transfer: transfer && (transfer.stage === "prepare"
      ? { id: transfer.id, stage: "prepare", device: transfer.device, code: transfer.code }
      : { id: transfer.id, stage: "confirm", from: transfer.from, to: transfer.to, code: transfer.code }),
  };
}

function projectApproval(item) {
  if (!fields(item, ["id"]) || !tiers.has(item.tier)) return null;
  if (item.tier === "import") {
    if (!fields(item, ["agent", "device", "project"]) || !Array.isArray(item.keys) || !item.keys.length || !item.keys.every(text)) return null;
    return { id: item.id, tier: "import", agent: item.agent, device: item.device, project: item.project, keys: item.keys };
  }
  if (item.tier === "device") {
    if (!fields(item, ["device", "code"]) || (item.headless !== undefined && typeof item.headless !== "boolean")) return null;
    if (item.headless && !text(item.project)) return null;
    return { id: item.id, tier: "device", device: item.device, code: item.code, headless: item.headless === true, project: item.project };
  }
  if (!fields(item, ["credential", "agent", "device", "action", "destination"])) return null;
  return { id: item.id, tier: item.tier, credential: item.credential, agent: item.agent, device: item.device, action: item.action, destination: item.destination };
}

function projectUnavailable(item) {
  return fields(item, ["id", "credential"]) && reasons.has(item.reason) ? { id: item.id, credential: item.credential, reason: reasons.get(item.reason) } : null;
}

function stageFor(status) {
  if (!status) return null;
  if (!status.approval_passphrase_set) return "passphrase";
  if (status.transfer?.stage === "prepare") return "prepare";
  if (status.transfer?.stage === "confirm") return "transfer";
  return status.owner_signed_in ? "approvals" : "owner";
}

export function createRelay({ session, request, feedback, fail, isAvailable, isTouchIdReady, onAllDecided }) {
  let status = $state(null);
  let signInFailed = $state(false);
  let approvals = $state([]);
  let unavailable = $state([]);
  const secrets = $state({ passphrase: "", confirmation: "", critical: new SvelteMap() });
  let passphraseChosen = $state(false);
  let loadRevision = 0;
  const touchId = $derived(isTouchIdReady() && !passphraseChosen);
  const stage = $derived(signInFailed ? "owner" : stageFor(status));

  function clearSecrets() {
    secrets.passphrase = "";
    secrets.confirmation = "";
    secrets.critical.clear();
  }

  function clearPrivate() {
    loadRevision += 1;
    status = null;
    signInFailed = false;
    approvals = [];
    unavailable = [];
    passphraseChosen = false;
    clearSecrets();
  }

  function choosePassphrase(chosen) {
    clearSecrets();
    feedback.message = "";
    passphraseChosen = chosen;
  }

  function invalid(message) {
    clearPrivate();
    feedback.message = message;
  }

  // Returns true only when this call applied a fresh approval list.
  async function load() {
    if (!isAvailable()) return false;
    const epoch = session.generation;
    const revision = ++loadRevision;
    const response = await request("relay_status");
    if (epoch !== session.generation || revision !== loadRevision) return false;
    if (!response.ok) {
      clearPrivate();
      signInFailed = response.error?.code === "relay_sign_in_failed";
      if (feedback.notice === signInNotice) feedback.notice = "";
      fail(response);
      return false;
    }
    const next = projectStatus(response.result);
    if (!next) { invalid("Invalid relay status"); return false; }
    const nextStage = stageFor(next);
    if (signInFailed) feedback.message = "";
    signInFailed = false;
    if (nextStage !== "owner" && feedback.notice === signInNotice) feedback.notice = "";
    if (nextStage !== "approvals") {
      if (stage !== nextStage || status?.transfer?.id !== next.transfer?.id) clearSecrets();
      status = next;
      approvals = [];
      unavailable = [];
      return false;
    }
    const listed = await request("relay_list_approvals");
    if (epoch !== session.generation || revision !== loadRevision) return false;
    if (!listed.ok) { clearPrivate(); fail(listed); return false; }
    const { approvals: rawApprovals, unavailable: rawUnavailable } = listed.result;
    const nextApprovals = Array.isArray(rawApprovals) ? rawApprovals.map(projectApproval) : [null];
    const nextUnavailable = Array.isArray(rawUnavailable) ? rawUnavailable.map(projectUnavailable) : [null];
    const items = [...nextApprovals, ...nextUnavailable];
    if (items.includes(null) || new Set(items.map((item) => item.id)).size !== items.length) {
      invalid("Invalid approval list");
      return false;
    }
    if (stage !== nextStage) clearSecrets();
    const criticalIds = new Set(nextApprovals.filter((item) => needsPassphrase(item.tier)).map((item) => item.id));
    for (const id of secrets.critical.keys()) if (!criticalIds.has(id)) secrets.critical.delete(id);
    status = next;
    approvals = nextApprovals;
    unavailable = nextUnavailable;
    return true;
  }

  // Returns true only when the owner accepted the request and the list refreshed.
  async function send(method, params, notice) {
    loadRevision += 1;
    const owner = session.begin();
    const epoch = session.generation;
    try {
      const response = await request(method, params);
      if (epoch !== session.generation) return false;
      if (!response.ok) { fail(response); return false; }
      const accepted = response.result.accepted === true;
      if (!accepted) feedback.message = "Check the approval result before retrying.";
      else if (notice) {
        feedback.notice = notice;
        if (notice !== signInNotice) feedback.mutationNotice = notice;
      }
      const refreshed = await load();
      return accepted && refreshed;
    } finally {
      session.finish(owner);
    }
  }

  function start() {
    if (session.busy || !isAvailable()) return false;
    feedback.message = "";
    feedback.notice = "";
    return true;
  }

  async function setPassphrase(event) {
    event.preventDefault();
    if (!start()) return;
    const params = { approval_passphrase: secrets.passphrase, confirm_approval_passphrase: secrets.confirmation };
    clearSecrets();
    if (!params.approval_passphrase || params.approval_passphrase !== params.confirm_approval_passphrase) { feedback.message = "Passphrases must match"; return; }
    await send("relay_set_approval_passphrase", params, "Approval passphrase set");
  }

  async function signIn() {
    if (start()) await send("relay_owner_sign_in", {}, signInNotice);
  }

  async function partitions(project) {
    const epoch = session.generation;
    const response = await request("list_partitions", { project });
    if (epoch !== session.generation) return [];
    if (!response.ok) { fail(response); return []; }
    if (!Array.isArray(response.result.partitions)) { feedback.message = "Invalid partition list"; return []; }
    return response.result.partitions.map((part) => part.name);
  }

  async function sendDecision(params, notice) {
    if (await send("relay_decide_approval", params, notice) && !approvals.length && !unavailable.length) onAllDecided();
  }

  async function decide(item, decision, destination) {
    if (!start()) return;
    const passphrase = secrets.critical.get(item.id) ?? "";
    const scan = touchId;
    clearSecrets();
    if (!tiers.get(item.tier)?.includes(decision)) { feedback.message = "Invalid decision"; return; }
    const params = { id: item.id, decision };
    if (item.tier === "import" && decision === "allow") {
      if (!fields(destination, ["project", "partition"])) { feedback.message = "Choose a destination"; return; }
      await sendDecision({ ...params, project: destination.project, partition: destination.partition, destination_confirmed: true }, "Import saved");
      return;
    }
    // Without a passphrase the owner process asks for Touch ID itself.
    if (needsPassphrase(item.tier) && decision !== "deny" && !scan) {
      if (!passphrase) { feedback.message = "Enter the approval passphrase"; return; }
      params.approval_passphrase = passphrase;
    }
    const notice = decision === "deny" ? "Request denied" : item.headless ? "Pairing approval submitted" : "Request allowed";
    await sendDecision(params, notice);
  }

  async function removeUnavailable(item) {
    if (start()) await send("relay_remove_unavailable", { id: item.id }, "Request metadata removed");
  }

  async function prepareTransfer(event) {
    event.preventDefault();
    if (!start()) return;
    const params = { id: status?.transfer?.id, approval_passphrase: secrets.passphrase };
    clearSecrets();
    if (status?.transfer?.stage !== "prepare") { feedback.message = "Invalid relay status"; return; }
    if (!params.approval_passphrase) { feedback.message = "Enter the approval passphrase"; return; }
    await send("relay_prepare_transfer", params, "Device verified");
  }

  async function confirmTransfer() {
    if (!start()) return;
    if (status?.transfer?.stage !== "confirm") { feedback.message = "Invalid relay status"; return; }
    await send("relay_confirm_transfer", { id: status.transfer.id }, "Transfer approved");
  }

  return {
    get stage() { return stage; },
    get sessionExpired() { return status?.sessionExpired === true; },
    get transfer() { return status?.transfer ?? null; },
    get approvalDayExpiresAt() { return status?.approvalDayExpiresAt ?? null; },
    get approvals() { return approvals; },
    get unavailable() { return unavailable; },
    get touchId() { return touchId; },
    secrets, choosePassphrase,
    load, partitions, clearSecrets, clearPrivate, setPassphrase, signIn, decide, removeUnavailable, prepareTransfer, confirmTransfer,
  };
}
