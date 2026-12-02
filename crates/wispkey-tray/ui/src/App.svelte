<script>
  import { onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import brandIcon from "../../../../branding/wispkey-icon.svg?inline";
  import brandLogo from "../../../../branding/wispkey-logo.svg?inline";
  import Unlock from "./Unlock.svelte";
  import AddCredential from "./AddCredential.svelte";
  import Credentials from "./Credentials.svelte";
  import Intake from "./Intake.svelte";
  import ChangePassword from "./ChangePassword.svelte";
  import Relay from "./Relay.svelte";
  import { request, cancelPending } from "./ipc.js";
  import { createSession } from "./session.svelte.js";
  import { createCredentialEntry } from "./credential-entry.svelte.js";
  import { createInventory } from "./inventory.svelte.js";
  import { createIntake } from "./intake.svelte.js";
  import { createRelay } from "./relay.svelte.js";
  import "./app.css";

  const requestedView = window.__WISPKEY_VIEW;
  const desktopVersion = window.__WISPKEY_DESKTOP_VERSION;
  const initialView = ({ list: "credentials", add: "add", login: "add", unlock: "unlock", settings: "settings" })[requestedView] || "intake";
  const navigation = $state({ view: initialView });
  const feedback = $state({ message: "", notice: "", mutationNotice: "" });
  const fields = $state({ password: "", confirmation: "", revealPassword: false, remember: false });
  const passwordChange = $state({ current: "", next: "", confirmation: "" });
  const session = createSession({ request, cancelPending });
  const entry = createCredentialEntry({ session, request, feedback, fail: failure, loadProjects, requestedView });
  const inventory = createInventory({ session, request, feedback, fail: failure, isUnlocked: () => unlocked });
  const intake = createIntake({ session, request, feedback, fail: failure, isUnlocked: () => unlocked, navigation });
  const relay = createRelay({ session, request, feedback, fail: failure, isAvailable: () => relayAvailable });
  let vault = $state(null);
  let menuOpen = $state(false);
  let dragging = $state(false);
  let projects = $state([]);
  let startAtLogin = $state(false);
  let autostartSupported = $state(false);
  let update = $state({ phase: "current", version: null });
  let sendingUpdate = $state(false);
  let root;
  let scopeInitialized = false;
  const view = $derived(navigation.view);
  const busy = $derived(session.busy);
  const message = $derived(feedback.message);
  const notice = $derived(feedback.notice);
  const unlocked = $derived(vault?.initialized === true && vault?.session_active === true);
  const relayAvailable = $derived(unlocked && Array.isArray(vault?.capabilities) && vault.capabilities.includes("relay"));
  const updateProgress = $derived({
    downloading: "Downloading the desktop bundle",
    verifying: "Verifying the published bundle",
    installing: "Installing and restarting WispKey",
  }[update.phase]);

  function clearSecrets() {
    fields.password = "";
    fields.confirmation = "";
    fields.revealPassword = false;
    passwordChange.current = "";
    passwordChange.next = "";
    passwordChange.confirmation = "";
    entry.clearSecrets();
    intake.clearSecrets();
    relay.clearSecrets();
  }

  function clearPrivateState() {
    session.invalidate();
    clearSecrets();
    intake.clearPrivate();
    if (view === "scanning") session.abandonPreview();
    inventory.clearPrivate();
    relay.clearPrivate();
    menuOpen = false;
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
    if (!next.initialized || !next.session_active) {
      if (wasUnlocked) clearPrivateState();
      if (view !== "settings" && view !== "update") navigation.view = "unlock";
    }
    if (view === "relay" && !relayAvailable) {
      session.invalidate();
      relay.clearPrivate();
      if (unlocked) navigation.view = "settings";
    }
    if (!scopeInitialized && typeof next.active_project === "string") {
      entry.form.project = next.active_project;
      intake.project = next.active_project;
      inventory.project = next.active_project;
      scopeInitialized = true;
    }
    if (!wasUnlocked && unlocked && view === "unlock") await enterUnlocked();
    if (view === "relay" && relayAvailable && !busy) await relay.load();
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

  async function navigate(next) {
    session.invalidate();
    menuOpen = false;
    feedback.message = "";
    feedback.notice = "";
    feedback.mutationNotice = "";
    clearSecrets();
    if (view === "relay") relay.clearPrivate();
    if (view === "scanning") session.abandonPreview();
    intake.discardPlan();
    intake.outcome = null;
    navigation.view = next;
    if (next === "credentials") await inventory.loadCredentials();
    if (next === "add") await entry.loadPartitions(entry.form.project);
    if (next === "settings") await loadSettings();
    if (next === "relay") await relay.load();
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
    const owner = session.begin();
    const epoch = session.generation;
    const response = await request(vault.initialized ? "unlock" : "initialize", vault.initialized
      ? { password: fields.password, remember: fields.remember }
      : { password: fields.password, password_confirmation: fields.confirmation });
    if (epoch === session.generation) clearSecrets();
    session.finish(owner);
    if (!response.ok) { failure(response); return; }
    await refreshStatus();
    if (!unlocked) { feedback.message = "The vault is still locked"; return; }
    if (view === "unlock") await enterUnlocked();
  }

  async function lockVault() {
    clearPrivateState();
    const owner = session.begin();
    const response = await request("lock");
    session.finish(owner);
    if (!response.ok) { failure(response); return; }
    vault = { ...vault, session_active: false };
    navigation.view = "unlock";
    feedback.message = "";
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
    if (response.ok && typeof response.result.phase === "string") update = response.result;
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
    const response = await request("get_settings");
    if (!response.ok) { failure(response); return; }
    startAtLogin = response.result.start_at_login === true;
    autostartSupported = response.result.start_at_login_supported === true;
  }

  async function saveSettings() {
    const response = await request("set_settings", { start_at_login: startAtLogin });
    if (!response.ok) { failure(response); return; }
    feedback.notice = "Settings saved";
  }

  function closeMenus(event) {
    if (!event.target.closest(".navigation")) menuOpen = false;
  }

  function escape(event) {
    if (event.key !== "Escape") return;
    if (menuOpen) { menuOpen = false; root?.querySelector(".menu-button")?.focus(); }
    else if (!inventory.dismissReview() && !busy) {
      if (intake.plan || view === "clipboard_name") void navigate("intake");
      else {
        if (unlocked) void navigate("intake");
        void request("close_window");
      }
    }
    clearSecrets();
  }

  onMount(() => session.bindWindow({
    root,
    start: async (isAlive) => {
      await refreshStatus();
      if (!isAlive() || !unlocked) return;
      if (requestedView === "intake" && relayAvailable && vault.relay_pending === true) {
        await navigate("relay");
        return;
      }
      await loadScope();
      if (view === "credentials") await inventory.loadCredentials();
      if (view === "settings") await loadSettings();
    },
    refreshStatus,
    filesDropped: (paths) => {
      if (!Array.isArray(paths) || !paths.length) { feedback.message = "No files were dropped"; return; }
      void intake.previewImport({ paths });
    },
    setDragging: (active) => { dragging = active; },
    clearPrivate: (reason) => {
      clearPrivateState();
      navigation.view = privateView();
      if (reason === "blur") {
        feedback.message = "";
        feedback.notice = feedback.mutationNotice;
      }
      if (reason === "idle") feedback.notice = "Entered secrets cleared after inactivity";
    },
  }));
</script>

<svelte:window onkeydown={(event) => { escape(event); session.activity(); }} onpointerdown={(event) => { closeMenus(event); session.activity(); }} />
<main bind:this={root}>
  <header>
    {#if unlocked}
      <div class="navigation" role="group" onpointerleave={() => (menuOpen = false)}>
        <button class="icon-button menu-button" aria-label="Navigation" aria-expanded={menuOpen} aria-controls="navigation-menu" onpointerenter={() => (menuOpen = true)} onfocus={() => (menuOpen = true)} onclick={() => (menuOpen = true)}><Icon name="menu" /></button>
        {#if menuOpen}
          <nav id="navigation-menu" aria-label="Local navigation">
            <button class:active={view === "intake"} onclick={() => navigate("intake")}><Icon name="download" />Intake</button>
            <button class:active={view === "credentials"} onclick={() => navigate("credentials")}><Icon name="key" />Credentials</button>
            <button class:active={view === "add"} onclick={() => navigate("add")}><Icon name="plus" />Add credential</button>
          </nav>
        {/if}
      </div>
    {/if}
    <span class="logo">{#if unlocked}<img src={brandIcon} alt="WispKey" width="24" />{:else}<img src={brandLogo} alt="WispKey" width="85" />{/if}</span>
    <span class="spacer"></span>
    {#if vault}
      <button class="lock-control" class:unlocked disabled={!unlocked || busy} aria-label={unlocked ? "Lock vault" : vault.initialized === false ? "No vault" : "Vault locked"} onclick={lockVault}><Icon name={unlocked ? "unlock" : "lock"} />{vault.initialized === false ? "No vault" : unlocked ? "Unlocked" : "Locked"}</button>
    {/if}
    {#if update.version}
      <button class="icon-button update-button" aria-label={`WispKey update ${update.version}`} title={`WispKey update ${update.version}`} disabled={busy} onclick={showUpdate}><Icon name="download" /></button>
    {/if}
    <button class="icon-button" aria-label="Settings" onclick={() => navigate("settings")}><Icon name="settings" /></button>
  </header>
  <section class="content" aria-busy={busy}>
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
      <label class="check"><input type="checkbox" bind:checked={startAtLogin} disabled={!autostartSupported} /><span>Start at login</span></label>
      {#if !autostartSupported}<p class="muted">Start at login is not supported on this platform.</p>{/if}
      {#if unlocked}<button class="text-button" onclick={() => navigate("password")}>Change vault password</button>{/if}
      {#if relayAvailable}<button class="text-button" onclick={() => navigate("relay")}>Approvals</button>{/if}
      <div class="actions"><button onclick={() => navigate(unlocked ? "intake" : "unlock")}>Back</button><button class="primary" disabled={!autostartSupported} onclick={saveSettings}>Save</button></div>
    {:else if !unlocked || view === "unlock"}
      <Unlock {vault} {fields} {message} {busy} {unlockVault} />
    {:else if view === "password"}
      <ChangePassword {passwordChange} {busy} {changePassword} {navigate} />
    {:else if view === "relay" && relayAvailable}
      <Relay {relay} {busy} {navigate} />
    {:else if view === "add"}
      <AddCredential {entry} {projects} {busy} {feedback} {navigate} />
    {:else if view === "credentials"}
      <Credentials {inventory} {projects} {busy} />
    {:else}
      <Intake {intake} {view} {dragging} {busy} {navigate} />
    {/if}
    {#if message && ((unlocked && view !== "unlock") || view === "settings" || view === "update" || !vault)}<p class="error-text feedback" role="alert">{message}</p>{/if}
    {#if update.notice && view !== "update"}<p class:error-text={update.installFailed} class="feedback" role="status">{update.notice}</p>{/if}
    {#if notice}<p class="feedback" role="status">{notice}</p>{/if}
  </section>
  <datalist id="projects">{#each projects as item}<option value={item.name}></option>{/each}</datalist>
</main>
