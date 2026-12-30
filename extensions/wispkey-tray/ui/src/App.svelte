<script>
  import { onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import brandIcon from "../../../../branding/wispkey-icon.svg?inline";
  import brandLogo from "../../../../branding/wispkey-logo.svg?inline";
  import Unlock from "./Unlock.svelte";
  import Confirmation from "./Confirmation.svelte";
  import { createConfirmation } from "./confirmation.svelte.js";
  import AddCredential from "./AddCredential.svelte";
  import Credentials from "./Credentials.svelte";
  import Intake from "./Intake.svelte";
  import Settings from "./Settings.svelte";
  import TrustedDevices from "./TrustedDevices.svelte";
  import ChangePassword from "./ChangePassword.svelte";
  import Relay from "./Relay.svelte";
  import AgentRuns from "./AgentRuns.svelte";
  import { request, cancelPending } from "./ipc.js";
  import { createSession } from "./session.svelte.js";
  import { createCredentialEntry } from "./credential-entry.svelte.js";
  import { createInventory } from "./inventory.svelte.js";
  import { createIntake } from "./intake.svelte.js";
  import { createRelay } from "./relay.svelte.js";
  import { createAgentRuns } from "./agent-runs.svelte.js";
  import "./app.css";

  const requestedView = window.__WISPKEY_VIEW;
  const desktopVersion = window.__WISPKEY_DESKTOP_VERSION;
  const initialView = ({ list: "credentials", add: "add", login: "add", unlock: "unlock", settings: "settings" })[requestedView] || "intake";
  const navigation = $state({ view: initialView });
  const feedback = $state({ message: "", notice: "", mutationNotice: "" });
  const fields = $state({ password: "", approval: "", confirmation: "", revealPassword: false, remember: false, touchId: false });
  const passwordChange = $state({ current: "", next: "", confirmation: "" });
  let vault = $state(null);
  const session = createSession({ request, cancelPending });
  const confirmation = createConfirmation({ session, request, vault: () => vault });
  const { confirmItem } = confirmation;
  const entry = createCredentialEntry({ session, request, feedback, fail: failure, loadProjects, requestedView });
  const inventory = createInventory({ session, request, feedback, fail: failure, isUnlocked: () => unlocked });
  const intake = createIntake({ session, request, feedback, fail: failure, isUnlocked: () => unlocked, navigation });
  const relay = createRelay({ session, request, feedback, fail: failure, isAvailable: () => relayAvailable, confirmItem, onAllDecided: closeToHome });
  const runs = createAgentRuns({ session, request, feedback, fail: failure, confirmItem });
  let dragging = $state(false);
  let projects = $state([]);
  let settings = $state(null);
  let readRevision = 0;
  let settingsReadPending = $state(false);
  let settingsWritePending = $state(false);
  let pauseFailed = $state(false);
  let touchFailed = $state(false);
  let update = $state({ phase: "current", version: null });
  let sendingUpdate = $state(false);
  let updateNotice = $state(null);
  let content;
  let scopeInitialized = false;
  let openedRelayAttention;
  let openedRun;
  let handledUnlockRequest;
  const view = $derived(navigation.view);
  const busy = $derived(session.busy);
  const message = $derived(feedback.message);
  const notice = $derived(feedback.notice);
  const unlocked = $derived(vault?.initialized === true && vault?.session_active === true);
  const relaySupported = $derived(Array.isArray(vault?.capabilities) && vault.capabilities.includes("relay"));
  const relayAvailable = $derived(unlocked && relaySupported);
  const runsAvailable = $derived(unlocked && Array.isArray(vault.capabilities) && vault.capabilities.includes("agent_runs"));
  const preferredUnlock = $derived(confirmation.preferredUnlock);
  const panelHeight = $derived(view === "runs" && runs.selected ? 383 : 370);
  let appliedHeight = 370;
  $effect(() => {
    if (panelHeight === appliedHeight) return;
    appliedHeight = panelHeight;
    void request("resize_window", { height: panelHeight });
  });
  const updateProgress = $derived({
    downloading: "Downloading the desktop bundle",
    verifying: "Verifying the published bundle",
    installing: "Installing and restarting WispKey",
  }[update.phase]);

  function clearSecrets() {
    fields.password = "";
    fields.approval = "";
    fields.confirmation = "";
    fields.revealPassword = false;
    fields.touchId = false;
    fields.remember = false;
    passwordChange.current = "";
    passwordChange.next = "";
    passwordChange.confirmation = "";
    entry.clearSecrets();
    intake.clearSecrets();
    relay.clearSecrets();
    confirmation.clear();
  }

  function clearPrivateState(reason) {
    pauseFailed = false;
    touchFailed = false;
    session.invalidate();
    clearSecrets();
    intake.clearPrivate(reason);
    if (view === "scanning") session.abandonPreview();
    inventory.clearPrivate();
    relay.clearPrivate();
    runs.clearPrivate();
    openedRun = undefined;
    ++readRevision;
    settingsReadPending = false;
    settings = null;
  }

  function privateView() {
    return unlocked ? intake.outcome ? "import_done" : "intake" : "unlock";
  }

  async function enterUnlocked() {
    navigation.view = "intake";
    await loadScope();
  }

  function failure(response) {
    feedback.message = response.error?.message || "The operation failed";
    if (["locked", "session_expired", "not_initialized"].includes(response.error?.code)) {
      clearPrivateState();
      vault = { ...vault, session_active: false, initialized: response.error.code !== "not_initialized" };
      navigation.view = "unlock";
    }
  }

  async function refreshStatus() {
    void refreshUpdate();
    const response = await request("status");
    if (!response.ok) { failure(response); return; }
    const next = response.result;
    if (typeof next.initialized !== "boolean" || typeof next.session_active !== "boolean") {
      clearPrivateState();
      vault = null;
      feedback.message = "Invalid vault status";
      return;
    }
    const wasUnlocked = unlocked;
    vault = next;
    // A local expiry or session change must not wait for another IPC reply.
    confirmation.check();
    if (!next.initialized || !next.session_active) {
      if (wasUnlocked) clearPrivateState();
      if (view !== "settings" && view !== "update" && view !== "relay") navigation.view = "unlock";
    }
    if (view === "relay" && !relaySupported) {
      session.invalidate();
      relay.clearPrivate();
      navigation.view = unlocked ? "settings" : "unlock";
    }
    if (view === "runs" && !runsAvailable) {
      runs.clearPrivate();
      navigation.view = unlocked ? "settings" : "unlock";
    }
    if (view === "unlock" && relaySupported && !unlocked &&
      (next.relay_pairing_waiting === true || next.relay_session_expired === true)) {
      navigation.view = "relay";
    }
    if (!scopeInitialized && typeof next.active_project === "string") {
      entry.form.project = next.active_project;
      intake.project = next.active_project;
      inventory.project = next.active_project;
      scopeInitialized = true;
    }
    if (!wasUnlocked && unlocked) {
      if (view === "unlock") await enterUnlocked();
      else await loadScope();
    }
    const attention = next.relay_session_expired === true ? "session-expired"
      : next.relay_pending === true ? next.relay_attention_id : undefined;
    if (attention == null) openedRelayAttention = undefined;
    if (view === "intake" && relayAvailable && !busy &&
      typeof attention === "string" && attention !== openedRelayAttention) {
      openedRelayAttention = attention;
      await navigate("relay");
      return;
    }
    const pendingRun = next.agent_run_attention_id;
    if (!pendingRun) openedRun = undefined;
    if (view === "intake" && runsAvailable && !busy && typeof pendingRun === "string" && pendingRun && pendingRun !== openedRun) {
      openedRun = pendingRun;
      await navigate("runs", pendingRun);
      return;
    }
    if (view === "settings") await loadSettings();
    // While the owner types, dismiss a review if its request changes or disappears.
    if (!busy || confirmation.awaitingInput) {
      if (view === "runs" && runsAvailable) await runs.load();
      if (view === "relay" && relayAvailable) {
        openedRelayAttention = attention;
        await relay.load();
      }
      confirmation.check();
    }
  }

  async function loadProjects() {
    const response = await request("list_projects");
    if (!response.ok) { failure(response); return; }
    if (!Array.isArray(response.result.projects)) { feedback.message = "Invalid project list"; return; }
    projects = response.result.projects;
  }

  async function loadScope() {
    await loadProjects();
    if (view === "add") await entry.loadPartitions(entry.form.project);
    else await intake.loadPartitions();
  }

  async function navigate(next, runId) {
    if (confirmation.screen) return;
    session.invalidate();
    feedback.message = "";
    feedback.notice = "";
    feedback.mutationNotice = "";
    updateNotice = null;
    clearSecrets();
    if (view === "relay") relay.clearPrivate();
    if (view === "runs") runs.clearPrivate();
    if (view === "scanning") session.abandonPreview();
    intake.discardPlan();
    intake.outcome = null;
    content?.scrollTo(0, 0);
    navigation.view = next;
    if (next === "unlock" && preferredUnlock && !busy) await submitUnlock("preferred");
    if (next === "credentials") await inventory.loadCredentials();
    if (next === "add") await entry.loadPartitions(entry.form.project);
    if (next === "settings") await loadSettings();
    if (next === "relay") await relay.load();
    if (next === "runs" && runsAvailable) await runs.load(runId);
  }

  async function unlockVault(event) {
    event.preventDefault();
    if (busy) return;
    feedback.message = "";
    if (!vault?.initialized && (!fields.password || fields.password !== fields.confirmation)) {
      feedback.message = "Passwords must match";
      clearSecrets();
      return;
    }
    if (!vault.initialized) return submitUnlock("initialize", { password: fields.password, password_confirmation: fields.confirmation });
    if (view === "touch_setup") {
      if (!vault.touch_id_supported || vault.touch_id_enabled) {
        clearSecrets();
        feedback.message = "Touch ID setup is unavailable";
        return;
      }
      return submitUnlock("enroll_touch_id", { password: fields.password });
    }
    if (fields.touchId) {
      if (!vault.touch_id_available || vault.touch_id_enabled) {
        clearSecrets();
        feedback.message = "Touch ID setup is unavailable";
        return;
      }
      return submitUnlock("enable_touch_id", { password: fields.password });
    }
    return submitUnlock("unlock", { password: fields.password, remember: fields.remember });
  }

  async function submitUnlock(method, params = {}) {
    if (busy) return;
    feedback.message = "";
    const owner = session.begin();
    const epoch = session.generation;
    clearSecrets();
    let response;
    try {
      if (method === "preferred") response = await confirmation.unlock();
      else if (method === "enroll_touch_id" || method === "enable_touch_id") response = await confirmation.setupTouchId(method, params);
      else response = await request(method, params);
    } finally {
      session.finish(owner);
    }
    if (epoch !== session.generation || response === null) return;
    if (method === "enroll_touch_id") touchFailed = !response.ok;
    if (!response.ok) { failure(response); return; }
    await refreshStatus();
    if (!unlocked) { feedback.message = "The vault is still locked"; return; }
    if (view === "touch_setup" && vault.touch_id_enabled) await navigate("settings");
    else if (view === "unlock") await enterUnlocked();
  }

  // A local command needs the vault. Scan once per request, and only with an
  // existing enrollment. After a failure the owner chooses the next step.
  async function unlockOnRequest() {
    const requested = window.__wispkeyUnlockRequest;
    if (!requested || !vault || requested === handledUnlockRequest) return;
    handledUnlockRequest = requested;
    if (busy || unlocked) return;
    if (view !== "unlock" && view !== "relay") await navigate("unlock");
    else if (vault.initialized && preferredUnlock && !fields.password) await submitUnlock("preferred");
    if (unlocked && view === "intake") closeToHome();
  }

  async function requestUnlock() {
    await refreshStatus();
    await unlockOnRequest();
  }

  async function disableTouchId() {
    if (busy) return;
    const owner = session.begin();
    feedback.message = "";
    const response = await request("disable_touch_id");
    session.finish(owner);
    if (!response.ok) { failure(response); return; }
    await refreshStatus();
  }

  async function setPassphraseUnlock(enable) {
    if (busy || !unlocked) return;
    const owner = session.begin();
    const epoch = session.generation;
    feedback.message = "";
    const params = enable ? { master_password: fields.password, approval_passphrase: fields.approval } : {};
    clearSecrets();
    try {
      const response = await request(enable ? "enable_passphrase_unlock" : "disable_passphrase_unlock", params);
      if (epoch !== session.generation) return;
      if (!response.ok) { failure(response); return; }
      await refreshStatus();
      if (epoch !== session.generation) return;
      if (response.result.passphrase_unlock_enabled !== enable || vault?.passphrase_unlock_enabled !== enable) {
        feedback.message = "Check the passphrase unlock setting before trying again.";
      } else if (enable) await navigate("settings");
    } finally {
      session.finish(owner);
    }
  }

  async function lockVault() {
    clearPrivateState();
    const epoch = session.generation;
    const owner = session.begin();
    const response = await request("lock");
    session.finish(owner);
    if (!response.ok) {
      // The previous view may require private data we already discarded.
      if (epoch === session.generation) navigation.view = privateView();
      failure(response);
      return;
    }
    vault = { ...vault, session_active: false };
    navigation.view = "unlock";
    feedback.message = "";
    await refreshStatus();
  }

  async function changePassword(event) {
    event.preventDefault();
    if (busy) return;
    feedback.message = "";
    feedback.notice = "";
    const params = { current_password: passwordChange.current, new_password: passwordChange.next, confirm_password: passwordChange.confirmation };
    clearSecrets();
    if (!params.new_password || params.new_password !== params.confirm_password) {
      feedback.message = "Passwords must match";
      return;
    }
    const owner = session.begin();
    const response = await request("change_master_password", params);
    session.finish(owner);
    if (!response.ok) {
      if (response.error?.code === "busy") feedback.message = "Stop the WispKey proxy and MCP server, then try again.";
      else failure(response);
      if (response.error?.code === "timeout") await refreshStatus();
      return;
    }
    const active = response.result.session_active;
    if (typeof active !== "boolean" || response.result.protector_cleared !== true) {
      await refreshStatus();
      feedback.message = "Check whether the password changed before you retry.";
      return;
    }
    if (!active) {
      clearPrivateState();
      vault = { ...vault, session_active: false };
      navigation.view = "unlock";
      feedback.notice = feedback.mutationNotice = "Password changed. Unlock with the new password.";
      return;
    }
    if (view === "password") navigation.view = "settings";
    feedback.notice = feedback.mutationNotice = "Vault password changed";
    await refreshStatus();
  }

  async function refreshUpdate() {
    const response = await request("update_status");
    if (!response.ok || typeof response.result.phase !== "string") return;
    update = response.result;
    if (typeof update.notice === "string") updateNotice = { text: update.notice, failed: update.installFailed === true };
  }

  async function runUpdate(method) {
    if (sendingUpdate) return;
    sendingUpdate = true;
    feedback.message = "";
    const response = await request(method);
    if (!response.ok) failure(response);
    else if (method === "update_install") update = { ...update, phase: "installing" };
    else await refreshUpdate();
    sendingUpdate = false;
  }

  async function showUpdate() {
    await navigate("update");
    if (update.phase === "available") await runUpdate("update_download");
  }

  async function loadSettings() {
    if (!vault || settingsReadPending || settingsWritePending) return;
    const revision = ++readRevision;
    settingsReadPending = true;
    const response = await request("get_settings", { check_owner: unlocked || !vault.initialized });
    if (revision !== readRevision) return;
    settingsReadPending = false;
    if (view !== "settings") return;
    if (!response.ok || typeof response.result.start_at_login !== "boolean" ||
        typeof response.result.start_at_login_supported !== "boolean") {
      settings = null;
      if (!response.ok) failure(response);
      else feedback.message = "Invalid settings response";
      return;
    }
    settings = response.result;
    if (!settings.relay?.enabled) pauseFailed = false;
  }

  async function updateSettings(method, params = {}) {
    if (busy || settingsWritePending) return;
    ++readRevision;
    settingsReadPending = false;
    settingsWritePending = true;
    pauseFailed = false;
    feedback.message = "";
    const response = await request(method, params);
    settingsWritePending = false;
    if (view !== "settings") return;
    await loadSettings();
    if (view !== "settings") return;
    if (params.relay_enabled === false && settings?.relay?.enabled === true) {
      pauseFailed = true;
      return;
    }
    if (!response.ok) { failure(response); return; }
    if ((method !== "set_settings" && response.result.accepted !== true) ||
        ("start_at_login" in params && settings?.start_at_login !== params.start_at_login) ||
        ("relay_enabled" in params && settings?.relay?.enabled !== params.relay_enabled) ||
        (params.automatic_sync === false && (!settings?.cloud_sync || settings.cloud_sync.automatic != null))) {
      feedback.message = "Could not confirm the setting";
    }
  }

  async function viewAccount() {
    feedback.message = "";
    const response = await request("view_account");
    if (!response.ok) failure(response);
  }

  async function signInOwner() {
    await navigate("relay");
    if (view === "relay" && relay.stage === "owner") await relay.signIn();
  }

  function closeToHome() {
    if (unlocked) void navigate("intake");
    void request("close_window");
  }

  function escape(event) {
    if (event.key !== "Escape") return;
    if (confirmation.screen) {
      event.preventDefault();
      confirmation.cancel();
      return;
    }
    if (!inventory.dismissReview() && !busy) {
      if (intake.plan || view === "clipboard_name") void navigate("intake");
      else closeToHome();
    }
    clearSecrets();
  }

  onMount(() => session.bindWindow({
    start: async (isAlive) => {
      await refreshStatus();
      if (!isAlive()) return;
      if (window.__wispkeyUnlockRequest) await unlockOnRequest();
      else if (preferredUnlock && (view === "unlock" || view === "relay")) await submitUnlock("preferred");
      if (!isAlive() || !unlocked) return;
      if (view === "intake" && requestedView === "intake" && relayAvailable &&
        (vault.relay_pending === true || vault.relay_session_expired === true)) {
        await navigate("relay");
        return;
      }
      await loadScope();
      if (view === "credentials") await inventory.loadCredentials();
    },
    refreshStatus,
    filesDropped: (paths) => {
      if (!Array.isArray(paths) || !paths.length) { feedback.message = "No files were dropped"; return; }
      void intake.previewImport({ paths });
    },
    setDragging: (active) => { dragging = active; },
    clearPrivate: (reason) => {
      clearPrivateState(reason);
      navigation.view = privateView();
      if (reason === "blur") {
        feedback.message = "";
        feedback.notice = feedback.mutationNotice;
      }
      if (reason === "idle") feedback.notice = "Entered secrets cleared after inactivity";
    },
  }));
</script>

<svelte:window onwispkey-unlock={requestUnlock} onkeydown={(event) => { escape(event); session.activity(); }} onpointerdown={session.activity} />
<main style:height={`min(${panelHeight}px, 100vh)`}>
  <header inert={!!confirmation.screen}>
    <button type="button" class="logo icon-button" aria-label={unlocked ? "Intake" : "Vault"} title={unlocked ? "Intake" : "Vault"} aria-current={view === "intake" || view === "unlock" ? "page" : undefined} onclick={() => navigate(unlocked ? "intake" : "unlock")}>
      {#if unlocked}<img src={brandIcon} alt="" width="24" />{:else}<img src={brandLogo} alt="" width="85" />{/if}
    </button>
    {#if window.__WISPKEY_DEV}<strong class="dev-build">Dev</strong>{/if}
    <span class="spacer"></span>
    {#if update.version}
      <button class="icon-button update-button" aria-label={`WispKey update ${update.version}`} title={`WispKey update ${update.version}`} disabled={busy} onclick={showUpdate}><Icon name="download" /></button>
    {/if}
    {#if unlocked}
      <button type="button" class="icon-button" class:intake-key={view === "intake"} aria-label="Credentials" title="Credentials" aria-current={view === "credentials" ? "page" : undefined} onclick={() => navigate("credentials")}><Icon name="key" /></button>
    {/if}
    {#if vault}
      <button class="lock-control" class:unlocked class:locked={vault.initialized === true && !unlocked} disabled={!unlocked || busy} aria-label={unlocked ? "Lock vault" : vault.initialized === false ? "No vault" : "Vault locked"} title={unlocked ? "Lock vault" : undefined} onclick={lockVault}><Icon name={unlocked ? "unlock" : "lock"} />{#if !unlocked}{vault.initialized === false ? "No vault" : "Locked"}{/if}</button>
    {/if}
    <button type="button" class="icon-button" aria-label="Settings" title="Settings" aria-current={view === "settings" || view === "runs" ? "page" : undefined} onclick={() => navigate("settings")}><Icon name="settings" /></button>
  </header>
  {#if confirmation.screen}<Confirmation {confirmation} />{/if}
  <section bind:this={content} class="content" hidden={!!confirmation.screen} inert={!!confirmation.screen} aria-busy={busy}>
    <div class="content-body" class:grouped={view === "settings"}>
      {#if view === "settings"}
        <div class="title-row">
          <h1>Settings</h1>
          {#if desktopVersion}<p class="muted">Version {desktopVersion}</p>{/if}
        </div>
      {/if}
      {#if view === "update"}
        <h1>Update WispKey {update.version || ""}</h1>
        {#if updateProgress}
          <p role="status">{updateProgress}</p>
          <progress class="update-progress" aria-label={updateProgress} max="100" value={update.progress ?? undefined}></progress>
        {:else if update.phase === "ready"}
          <p role="status">Download verified. Ready to install.</p>
        {:else if update.phase === "failed"}
          <p class="error-text" role="alert">{update.error}</p>
        {/if}
        <div class="actions">
          <button disabled={update.phase === "installing"} onclick={() => navigate(unlocked ? "intake" : "unlock")}>Back</button>
          {#if update.phase === "ready"}
            <button class="primary" disabled={sendingUpdate} onclick={() => runUpdate("update_install")}>Install and restart</button>
          {:else if update.phase === "failed" || update.phase === "available"}
            <button class="primary" disabled={sendingUpdate} onclick={() => runUpdate("update_download")}>{update.phase === "failed" ? "Retry download" : "Download"}</button>
          {/if}
        </div>
      {:else if !vault}
        <div class="empty"><p>Connecting to vault</p><button onclick={refreshStatus}>Retry</button></div>
      {:else if view === "settings"}
        <Settings {vault} {unlocked} {settings} {busy} {navigate} {relaySupported} {signInOwner} {viewAccount} {pauseFailed} {touchFailed}
          saving={settingsWritePending} save={(params) => updateSettings("set_settings", params)}
          syncAction={(action) => updateSettings("cloud_sync_" + action)}
          toggleTouch={(on) => on ? navigate("touch_setup") : disableTouchId()}
          togglePassphrase={(on) => on ? navigate("passphrase_setup") : setPassphraseUnlock(false)} />
      {:else if view === "devices" && unlocked && settings?.trusted_devices === true}
        <TrustedDevices {session} {request} {confirmItem} {navigate} {busy} project={vault.active_project}
          owner={settings.relay?.role === "owner"} />
      {:else if view === "runs" && runsAvailable}
        <AgentRuns {runs} {busy} {navigate} />
      {:else if view === "passphrase_setup" && unlocked}
        <form onsubmit={(event) => { event.preventDefault(); void setPassphraseUnlock(true); }}>
          <h1>Unlock with approval passphrase</h1>
          <p>This passphrase will open the entire vault on this device.</p>
          <label for="enable-master">Master password</label>
          <input id="enable-master" type="password" bind:value={fields.password} autocomplete="off" disabled={busy} required />
          <label for="enable-phrase">Approval passphrase</label>
          <input id="enable-phrase" type="password" bind:value={fields.approval} autocomplete="off" disabled={busy} required />
          <div class="actions">
            <button type="button" disabled={busy} onclick={() => navigate("settings")}>Cancel</button>
            <button type="submit" class="primary" disabled={busy}>Enable unlock</button>
          </div>
        </form>
      {:else if view === "touch_setup" && unlocked}
        <h1>Set up Touch ID</h1>
        <Unlock {vault} {fields} {preferredUnlock} message="" {busy} {unlockVault} {submitUnlock} cancelSetup={() => navigate("settings")} />
      {:else if view === "relay" && relaySupported}
        {#if unlocked}
          <Relay {relay} {busy} {navigate} {projects} />
        {:else}
          <h1>Unlock for Cloud Relay</h1>
          <Unlock {vault} {fields} {preferredUnlock} {message} {busy} {unlockVault} {submitUnlock} />
        {/if}
      {:else if !unlocked || view === "unlock"}
        <Unlock {vault} {fields} {preferredUnlock} {message} {busy} {unlockVault} {submitUnlock} />
      {:else if view === "password"}
        <ChangePassword {passwordChange} {busy} {changePassword} {navigate} />
      {:else if view === "add"}
        <AddCredential {entry} {projects} {busy} {feedback} {navigate} />
      {:else if view === "credentials"}
        <Credentials {inventory} {projects} {busy} />
      {:else}
        <Intake {intake} {view} {dragging} {busy} {navigate} />
      {/if}
      {#if message && ((unlocked && view !== "unlock") || view === "settings" || view === "update" || !vault)}<p class="error-text feedback" role="alert">{message}</p>{/if}
      {#if updateNotice && view !== "update"}<p class:error-text={updateNotice.failed} class="feedback" role="status">{updateNotice.text}</p>{/if}
      {#if notice}<p class="feedback" role="status">{notice}</p>{/if}
    </div>
  </section>
  <datalist id="projects">{#each projects as item}<option value={item.name}></option>{/each}</datalist>
</main>
