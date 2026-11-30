<script>
  import { onMount } from "svelte";
  import Icon from "./Icon.svelte";
  import brandIcon from "../../../../branding/wispkey-icon.svg?inline";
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
  const initialView = ({ list: "credentials", add: "add", login: "add", unlock: "unlock", settings: "settings" })[requestedView] || "intake";
  const navigation = $state({ view: initialView });
  const feedback = $state({ message: "", notice: "", mutationNotice: "" });
  const fields = $state({ password: "", confirmation: "", revealPassword: false, remember: false });
  const passwordChange = $state({ current: "", next: "", confirmation: "" });
  let execApproval = $state(null);
  let execApprovalReady = $state(false);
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
  let root;
  let scopeInitialized = false;
  const view = $derived(navigation.view);
  const busy = $derived(session.busy);
  const message = $derived(feedback.message);
  const notice = $derived(feedback.notice);
  const unlocked = $derived(vault?.initialized === true && vault?.session_active === true);
  const relayAvailable = $derived(unlocked && Array.isArray(vault?.capabilities) && vault.capabilities.includes("relay"));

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
    execApproval = null;
    execApprovalReady = false;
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
      if (view !== "settings") navigation.view = "unlock";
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
    if (unlocked && !busy && view === "intake" && next.exec_approval_pending === true) {
      await navigate("exec_approval");
    } else if (unlocked && !busy && view === "exec_approval") {
      await loadExecApproval();
    }
    if (view === "relay" && relayAvailable && !busy) await relay.load();
  }

  async function loadExecApproval() {
    const epoch = session.generation;
    const response = await request("exec_approval_list");
    if (epoch !== session.generation || view !== "exec_approval") return;
    if (!response.ok) { failure(response); return; }
    const items = response.result.approvals;
    if (!Array.isArray(items)) { feedback.message = "Invalid command approval list"; return; }
    const next = items.find((item) => item?.id === execApproval?.id) ?? items[0] ?? null;
    if (next && (typeof next.id !== "string" || typeof next.project !== "string" ||
        typeof next.credential !== "string" || typeof next.directory !== "string" ||
        !Array.isArray(next.command) || !next.command.every((arg) => typeof arg === "string"))) {
      feedback.message = "Invalid command approval"; return;
    }
    execApproval = next;
    execApprovalReady = response.result.ready === true;
  }

  function commandText(value) {
    return JSON.stringify(value, null, 2).replace(/[\u202a-\u202e\u2066-\u2069]/g,
      (character) => "\\u" + character.charCodeAt(0).toString(16).padStart(4, "0"));
  }

  async function decideExec(decision) {
    if (busy || !execApproval || !execApprovalReady) return;
    session.invalidate();
    const owner = session.begin();
    const epoch = session.generation;
    const response = await request("exec_approval_decide", { id: execApproval.id, decision });
    session.finish(owner);
    if (epoch !== session.generation) return;
    if (!response.ok) failure(response);
    else feedback.notice = decision === "allow" ? "Command approved" : "Command denied";
    await loadExecApproval();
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
    if (next === "exec_approval") await loadExecApproval();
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

  async function openUpdateDownloads() {
    feedback.message = "";
    const response = await request("open_update_downloads");
    if (!response.ok && view === "settings") failure(response);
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
      if (!isAlive() || !unlocked || view === "exec_approval") return;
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
    <span class="logo"><img src={brandIcon} alt="WispKey" width="24" /></span>
    <span class="spacer"></span>
    <button class="lock-control" class:unlocked disabled={!unlocked || busy} aria-label={unlocked ? "Lock vault" : vault?.initialized === false ? "No vault" : "Vault locked"} onclick={lockVault}><Icon name={unlocked ? "unlock" : "lock"} />{vault?.initialized === false ? "No vault" : unlocked ? "Unlocked" : "Locked"}</button>
    <button class="icon-button" aria-label="Settings" onclick={() => navigate("settings")}><Icon name="settings" /></button>
  </header>
  <section class="content" aria-busy={busy}>
    {#if !vault}
      <div class="empty"><p>Connecting to vault</p><button onclick={refreshStatus}>Retry</button></div>
    {:else if view === "settings"}
      <h1>Settings</h1>
      <label class="check"><input type="checkbox" bind:checked={startAtLogin} disabled={!autostartSupported} /><span>Start at login</span></label>
      {#if !autostartSupported}<p class="muted">Start at login is not supported on this platform.</p>{/if}
      <button class="text-button" onclick={openUpdateDownloads}>Download main builds</button>
      {#if unlocked}<button class="text-button" onclick={() => navigate("password")}>Change vault password</button>{/if}
      {#if relayAvailable}<button class="text-button" onclick={() => navigate("relay")}>Approvals</button>{/if}
      {#if unlocked && vault.exec_approval_pending === true}<button class="text-button" onclick={() => navigate("exec_approval")}>Local command approval</button>{/if}
      <div class="actions"><button onclick={() => navigate(unlocked ? "intake" : "unlock")}>Back</button><button class="primary" disabled={!autostartSupported} onclick={saveSettings}>Save</button></div>
    {:else if !unlocked || view === "unlock"}
      <Unlock {vault} {fields} {message} {busy} {unlockVault} />
    {:else if view === "password"}
      <ChangePassword {passwordChange} {busy} {changePassword} {navigate} />
    {:else if view === "exec_approval"}
      <h1>Approve local command</h1>
      {#if execApproval}
        <p>{execApproval.project} / {execApproval.credential}</p>
        <pre style="white-space: pre-wrap; overflow-wrap: anywhere; max-height: 12rem; overflow: auto">{commandText(execApproval.command)}</pre>
        <p>Working directory {commandText(execApproval.directory)}</p>
        <p>WispKey sends the saved credential to this command's standard input.</p>
        {#if execApprovalReady}
          <div class="actions">
            <button type="button" disabled={busy} onclick={() => decideExec("deny")}>Deny</button>
            <button class="primary" type="button" disabled={busy} onclick={() => decideExec("allow")}>Approve once</button>
          </div>
        {:else}
          <div class="actions">
            <button type="button" onclick={() => navigate("intake")}>Back</button>
            <button class="primary" type="button" disabled={busy} onclick={() => navigate("unlock")}>Unlock approvals</button>
          </div>
        {/if}
      {:else}
        <p>No pending local commands</p>
        <div class="actions"><button onclick={() => navigate("intake")}>Back</button></div>
      {/if}
    {:else if view === "relay" && relayAvailable}
      <Relay {relay} {busy} {navigate} />
    {:else if view === "add"}
      <AddCredential {entry} {projects} {busy} {feedback} {navigate} />
    {:else if view === "credentials"}
      <Credentials {inventory} {projects} {busy} />
    {:else}
      <Intake {intake} {view} {dragging} {busy} {navigate} />
    {/if}
    {#if message && ((unlocked && view !== "unlock") || view === "settings" || !vault)}<p class="error-text feedback" role="alert">{message}</p>{/if}
    {#if notice}<p class="feedback" role="status">{notice}</p>{/if}
  </section>
  <datalist id="projects">{#each projects as item}<option value={item.name}></option>{/each}</datalist>
</main>
