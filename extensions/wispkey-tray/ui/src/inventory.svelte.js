// Inventory scope and review targets belong to the list, not to save destinations.
export function createInventory({ session, request, feedback, fail, isUnlocked }) {
  let project = $state("");
  let credentials = $state([]);
  let filter = $state("all");
  let search = $state("");
  let removeTarget = $state(null);
  let rotateTarget = $state(null);
  let ringTarget = $state(null);
  let inventoryRead = 0;
  let history = $state(null);
  let historyRead = 0;
  const filteredCredentials = $derived.by(() => {
    const rows = credentials.filter((item) => item.name.toLowerCase().includes(search.toLowerCase()));
    if (filter !== "recent") return rows;
    return [...rows].sort((a, b) => (b.last_used_at || b.updated_at || "").localeCompare(a.last_used_at || a.updated_at || "")).slice(0, 10);
  });

  async function loadCredentials() {
    if (!isUnlocked() || !project) return;
    const epoch = session.generation;
    const read = ++inventoryRead;
    const response = await request("list_credentials", filter === "project" ? { project } : { all_projects: true });
    if (epoch !== session.generation || read !== inventoryRead) return;
    if (!response.ok) { credentials = []; fail(response); return; }
    if (!Array.isArray(response.result.credentials) || !response.result.credentials.every((item) => typeof item.name === "string" && typeof item.type === "string" && typeof item.project === "string")) {
      credentials = []; feedback.message = "Invalid credential list"; return;
    }
    credentials = response.result.credentials;
    return credentials;
  }

  async function credentialAction(method, credential, choice) {
    if (session.busy) return;
    const disclosure = method === "critical_secret";
    if (disclosure && (!isUnlocked() || credential.native_disclosure !== true ||
        credential.access_ring !== "critical" || !["reveal", "copy"].includes(choice))) return;
    feedback.message = "";
    feedback.notice = "";
    feedback.mutationNotice = "";
    const owner = session.begin();
    const epoch = session.generation;
    const isRingChange = method === "change_access_ring";
    const { id, name, project_id, updated_at, access_ring } = credential;
    const scope = { name, project: credential.project || project };
    const params = isRingChange || disclosure
      ? { review: { ...scope, id, project_id, updated_at, access_ring },
          ...(isRingChange ? { ring: choice } : { action: choice }) }
      : { ...scope, ...(["remove_credential", "rotate_credential"].includes(method) ? { destination_confirmed: true } : {}) };
    const response = await request(method, params);
    if (epoch === session.generation) dismissReview();
    // Keep the controls busy until a fresh inventory confirms the reviewed key.
    const refreshed = isRingChange && response.ok && !response.result.cancelled && epoch === session.generation
      ? await loadCredentials() : undefined;
    session.finish(owner);
    if (disclosure && (epoch !== session.generation || !isUnlocked())) return;
    if (!response.ok) {
      if (epoch === session.generation) {
        fail(response);
        if (response.error.code === "stale_review") await loadCredentials();
      } else {
        feedback.message = "The credential operation failed. Check its result before retrying.";
      }
      return;
    }
    if (disclosure) {
      if (response.result.cancelled === true) return;
      if (response.result.cancelled !== false || Object.keys(response.result).length !== 1) {
        feedback.message = "Could not confirm the credential action.";
      } else if (choice === "copy") {
        feedback.notice = "Copied for 20 seconds";
      }
      return;
    }
    if (isRingChange) {
      if (response.result.cancelled === true) return;
      if (response.result.access_ring !== choice || epoch !== session.generation || !refreshed?.some((item) =>
        item.id === id && item.project_id === project_id && item.name === name &&
        item.project === scope.project && item.access_ring === choice)) {
        feedback.message ||= "Could not confirm the access ring change. Check the credential before retrying.";
        return;
      }
      feedback.notice = "Access ring changed";
    } else {
      feedback.notice = method === "copy_token" ? "Token copied" : method === "rotate_credential" ? "Token rotated" : "Credential removed";
    }
    if (method !== "copy_token") feedback.mutationNotice = feedback.notice;
    if (!isRingChange && method !== "copy_token" && epoch === session.generation) await loadCredentials();
  }

  async function openHistory(credential) {
    if (session.busy || !isUnlocked()) return;
    dismissReview();
    const selected = credential?.project || project;
    if (!selected) return;
    feedback.message = "";
    feedback.notice = "";
    const read = ++historyRead;
    const epoch = session.generation;
    const response = await request(credential ? "history_list" : "history_trash",
      credential ? { project: selected, name: credential.name } : { project: selected });
    if (epoch !== session.generation || read !== historyRead || !isUnlocked()) return;
    if (!response.ok) { fail(response); return; }
    const rows = response.result?.items;
    if (!Array.isArray(rows) || !rows.every((row) =>
      row.project === selected && row.trashed === !credential && (!credential || row.name === credential.name) &&
      typeof row.partition === "string" && typeof row.name === "string" && typeof row.item_id === "string" &&
      typeof row.review === "string" && typeof row.can_restore === "boolean" &&
      Array.isArray(row.revisions) && row.revisions.length && row.revisions.every((revision) =>
        typeof revision.id === "string" && Number.isInteger(revision.position) &&
        Number.isFinite(Date.parse(revision.recorded_at)) && ["edit", "restore", "recover", "trash"].includes(revision.action)))) {
      feedback.message = "Invalid history response";
      return;
    }
    history = { project: selected, name: credential?.name, items: rows };
  }

  async function applyHistory(item, revision) {
    if (session.busy || !isUnlocked() || !history?.items.includes(item)) return;
    if (revision && (!item.can_restore || !item.revisions.includes(revision) ||
      (item.trashed && item.revisions[0] !== revision))) return;
    const owner = session.begin();
    const epoch = session.generation;
    const review = history;
    feedback.message = feedback.mutationNotice = feedback.notice = "";
    try {
      const response = await request(revision ? "history_restore" : "history_purge", {
        project: item.project, item: item.item_id, review: item.review, destination_confirmed: true,
        ...(revision ? { revision: revision.id } : {}),
      });
      if (epoch !== session.generation || history !== review) return;
      dismissReview();
      if (!response.ok) { fail(response); return; }
      if (response.result?.ok !== true) { feedback.message = "Check the item before trying again."; return; }
      feedback.mutationNotice = feedback.notice = revision ? "Revision restored" : "Local history purged";
      await loadCredentials();
    } finally {
      session.finish(owner);
    }
  }

  function clearPrivate() {
    ++inventoryRead;
    credentials = [];
    dismissReview();
  }

  function dismissReview() {
    ++historyRead;
    if (!removeTarget && !rotateTarget && !ringTarget && !history) return false;
    history = null;
    removeTarget = null;
    rotateTarget = null;
    ringTarget = null;
    return true;
  }

  return {
    get project() { return project; }, set project(value) { if (value !== project) dismissReview(); project = value; },
    get credentials() { return credentials; },
    get filter() { return filter; }, set filter(value) { dismissReview(); filter = value; },
    get search() { return search; }, set search(value) { search = value; },
    get removeTarget() { return removeTarget; }, set removeTarget(value) { removeTarget = value; },
    get rotateTarget() { return rotateTarget; }, set rotateTarget(value) { rotateTarget = value; },
    get ringTarget() { return ringTarget; }, set ringTarget(value) { ringTarget = value; },
    get filteredCredentials() { return filteredCredentials; },
    get history() { return history; }, openHistory, applyHistory,
    loadCredentials, credentialAction, clearPrivate, dismissReview,
  };
}
