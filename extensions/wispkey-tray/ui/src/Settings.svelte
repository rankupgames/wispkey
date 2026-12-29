<script>
  import Icon from "./Icon.svelte";
  import { automaticSyncView } from "./automatic-sync.js";
  let { vault, unlocked, settings, busy, saving, navigate, save, syncAction, toggleTouch, togglePassphrase, relaySupported, signInOwner, viewAccount, pauseFailed, touchFailed } = $props();
  const sync = $derived(settings?.cloud_sync);
  const automatic = $derived(automaticSyncView(sync?.automatic));
  const worker = $derived(sync?.state === "signed_in" ? sync.background : null);
  const partitions = $derived(unlocked && worker?.state === "enabled" && Array.isArray(worker.partitions) ? worker.partitions : []);
  const phase = {
    pending: "Pending changes", offline: "Offline", locked: "Locked",
    conflict: "Resolve conflict", stale_policy: "Review access",
    reconciliation_required: "Upload unconfirmed", acknowledged: "Confirmed",
  };
  const relay = $derived(settings?.relay);
  const owner = $derived(relay?.role === "owner" || relay?.role === "owner_setup");
  const requester = $derived(relay?.role === "requester" && typeof relay.enabled === "boolean");
  const pairing = $derived((relay?.role === "pairing" || (requester && relay.project)) &&
    typeof relay.code === "string" && /^[A-Z0-9]{16}$/.test(relay.code));
  const locked = $derived(vault.initialized && !unlocked);
  const lockedDetail = $derived(worker ? "Sync pauses while locked." :
    automatic ? "Automatic sync is paused." : "Unlock to change sync, relay and vault settings.");
  const ownerExpired = $derived(relay?.state === "expired" || vault.relay_session_expired);
  const startup = $derived(settings?.start_at_login_supported === true);
  const syncCopy = {
    signed_in: ["Signed in", "Sync runs only when you start it."],
    signed_out: ["Signed out", "Copies encrypted partitions between devices."],
    signing_in: ["Signing in", "Continue in your browser."],
    signing_out: ["Signing out", ""],
    expired: ["Sign-in expired", "Sign in again to sync.", "warning-text"],
    invalid: ["Sign-in required", "Sign in again to sync.", "warning-text"],
  };
  const username = $derived(sync?.state === "signed_in" && typeof sync.username === "string" ? sync.username : "");
  const syncText = $derived.by(() => {
    const [label, detail, tone] = syncCopy[sync?.state] ?? (settings ? ["Status unavailable", "Check your Cloud Sync settings."] : ["Checking sign-in…", ""]);
    if (sync?.error === "failed") return [label, sync.state === "signed_in" ? "Could not change sign-in. Try again." : "Sign-in did not finish. Try again.", "error-text"];
    if (sync?.error === "revocation_unconfirmed") return [label, "Signed out locally. Cloud revocation is unconfirmed."];
    if (worker?.state === "unavailable" || worker?.state === "stale_policy") return [label, "Check sync access.", "warning-text"];
    if (worker?.state === "locked") return [label, "Sync pauses while locked."];
    return [label, partitions.length || (automatic && sync?.state === "signed_in") ? "" : detail, tone];
  });
  const routeTone = $derived(pauseFailed && requester && relay.enabled ? "error-text" : requester && relay.enabled && relay.project && ["expired", "offline"].includes(relay.presence) ? "warning-text" : "muted");
  const routeText = $derived.by(() => {
    if (pairing && !requester) return "Turns on after approval on the main device.";
    if (pauseFailed && requester && relay.enabled) return "Could not pause. Requests still go to the main device.";
    if (owner && relay.state === "replacement") return "Ownership transfer is pending.";
    if (owner && relay.state === "connected") return "This is the main device. It approves requests.";
    if (owner) return "Owner controls are on this device.";
    if (!requester) return relay?.role === "unpaired" ? "Not paired. Pair with the WispKey tools." : "Relay status unavailable.";
    if (!relay.enabled) return relay.project ? "Paused. New requests are refused. Still paired." : "Paused. Pairing not confirmed.";
    if (!relay.project) return "Pairing not confirmed. Use wispkey cloud relay pair.";
    if (relay.presence === "checking") return "Checking the main device…";
    if (relay.presence === "expired") return "Main device is signed out. Sign in there.";
    if (relay.presence === "offline") return "Main device is offline. Requests cannot reach it.";
    if (relay.presence === "locked") return "Unlock the main device to approve requests.";
    if (relay.presence === "unavailable") return "Cannot verify the main device. Check the pairing.";
    return `Paired for ${relay.project}.`;
  });
</script>

{#snippet caption(label, detail, tone = "muted", name = "")}
  <span class="caption"><span class:name={name} title={name || undefined}>{name || label}</span>{#if detail}<span class={tone}>{detail}</span>{/if}</span>
{/snippet}

{#snippet toggle(label, detail, checked, disabled, action, tone)}
  <label class="row" class:inactive={disabled} class:saving>
    {@render caption(label, detail, tone)}
    <input type="checkbox" role="switch" aria-label={label} {checked} disabled={disabled || saving || busy}
      onchange={(event) => { const next = event.currentTarget.checked; event.currentTarget.checked = checked; action(next); }} />
  </label>
{/snippet}

{#if !locked}
  <section aria-label="Cloud Sync">
    <h2>Cloud Sync</h2>
    <div class="row" aria-live="polite">
      {@render caption(syncText[0], syncText[1], syncText[2], username)}
      {#if sync?.state === "signed_in"}
        <div class="account-actions">
          <button class="text-button" onclick={viewAccount}>View account</button>
          <button class="icon-button sign-out" aria-label="Sign out of Cloud Sync" disabled={busy || saving} onclick={() => syncAction("sign_out")}><Icon name="log-out" /><span class="tooltip" aria-hidden="true">Sign out of Cloud Sync</span></button>
        </div>
      {:else if sync?.state === "signing_in"}
        <button class="text-button" aria-label="Cancel Cloud Sync sign-in" disabled={busy || saving} onclick={() => syncAction("cancel")}>Cancel</button>
      {:else if ["signed_out", "expired", "invalid"].includes(sync?.state)}
        <button aria-label="Sign in to Cloud Sync" disabled={busy || saving} onclick={() => syncAction("sign_in")}>Sign in</button>
      {/if}
    </div>
    {#if unlocked && settings?.trusted_devices === true && sync?.state === "signed_in"}
      <div class="row compact">
        <span>Trusted devices</span>
        <button class="text-button" aria-label="Manage trusted devices" disabled={busy || saving} onclick={() => navigate("devices")}>Manage</button>
      </div>
    {/if}
    {#if automatic}
      <div class="row" aria-live="polite">
        <span class="caption">
          <span class:warning-text={automatic.warning}>{automatic.label}</span>
          {#if automatic.scope}<span class="name muted" title={automatic.scope}>{automatic.scope}</span>{/if}
          {#if automatic.receipt}<span class="muted" title={automatic.revision}>{automatic.receipt}</span>{/if}
        </span>
        {#if automatic.canStop || automatic.canCancel}
          <button class="text-button" aria-label={automatic.canCancel ? "Cancel setup for automatic sync" : "Turn off automatic sync"}
            disabled={busy || saving} onclick={() => save({ automatic_sync: false })}>
            {automatic.canCancel ? "Cancel setup" : "Turn off"}
          </button>
        {/if}
      </div>
    {/if}
    {#each partitions as row (row.partition)}
      <div class="row compact">
        <div class="caption">
          <span class="name" title={row.partition}>{row.partition}</span>
          {#if row.acknowledged_revision}
            <details>
              <summary>Last confirmed {row.acknowledged_revision.slice(0, 8)}</summary>
              <code>{row.acknowledged_revision}</code>
            </details>
          {/if}
        </div>
        <span class={["acknowledged", "pending"].includes(row.state) ? "muted" : "warning-text"}>
          {Object.hasOwn(phase, row.state) ? phase[row.state] : "Status unavailable"}
        </span>
      </div>
    {/each}
  </section>
  {#if relaySupported || requester || pairing || relay?.role === "unpaired"}
    <section aria-label="Relay">
      <h2>Relay</h2>
      {@render toggle("Send requests to main device", routeText, requester && relay.enabled, !requester, (enabled) => save({ relay_enabled: enabled }), routeTone)}
      {#if pairing}
        <div class="row">
          {@render caption("Device code", "Match it on the main device.")}
          <span>{relay.code.match(/.{4}/g).join("-")}</span>
        </div>
      {:else if relaySupported && !requester}
        {#if owner && relay.state !== "replacement"}
          <div class="row">
            {@render caption("Owner sign-in", ownerExpired ? "Expired. Requests cannot reach this device." : relay.state === "connected" ? "Signed in to Cloud Relay." : relay.state === "signing_in" ? "Continue in your browser." : relay.state === "disconnected" ? "Waiting for the owner connection." : "Signed out. Requests cannot reach this device.", ownerExpired ? "warning-text" : "muted")}
            {#if ownerExpired || relay.state === "signed_out"}
              <button aria-label="Sign in to Cloud Relay" disabled={busy || saving} onclick={signInOwner}>Sign in</button>
            {/if}
          </div>
        {/if}
        <div class="row">
          {@render caption("Owner approvals", vault.relay_pending ? "A request is waiting." : "Device and credential requests.", vault.relay_pending ? "warning-text" : "muted")}
          <button class:text-button={!vault.relay_pending} aria-label={vault.relay_pending ? "Review owner approvals" : "Open owner approvals"} onclick={() => navigate("relay")}>{vault.relay_pending ? "Review" : "Open"}</button>
        </div>
      {/if}
    </section>
  {/if}
{/if}
<section aria-label="Vault">
  <h2>Vault</h2>
  {#if !unlocked}
    <div class="row">
      {@render caption(locked ? "Locked" : "No local vault", locked ? lockedDetail : "")}
      <button onclick={() => navigate("unlock")}>{locked ? "Unlock" : "Create vault"}</button>
    </div>
  {:else}
    {#if Array.isArray(vault.capabilities) && vault.capabilities.includes("agent_runs")}
      <div class="row compact">
        <span>Agent runs</span>
        <button class:text-button={!vault.agent_run_attention_id} disabled={busy || saving} aria-label="Open agent runs"
          onclick={() => navigate("runs")}>{vault.agent_run_attention_id ? "Review" : "Open"}</button>
      </div>
    {/if}
    <div class="row compact">
      <span>Vault password</span>
      <button class="text-button" aria-label="Change vault password" onclick={() => navigate("password")}>Change</button>
    </div>
    {#if vault.touch_id_supported || vault.touch_id_enabled}
      {@render toggle("Touch ID", vault.touch_id_enabled ? "Unlocks this vault and approves requests." : touchFailed ? "Setup did not finish. Touch ID is off." : "Setup asks for your vault password.", !!vault.touch_id_enabled, false, toggleTouch, touchFailed && !vault.touch_id_enabled ? "error-text" : "muted")}
    {/if}
    {#if vault.approval_passphrase_set || vault.passphrase_unlock_enabled}
      {@render toggle("Unlock with approval passphrase", vault.passphrase_unlock_enabled ? "Opens this vault on this device." : "Off until you confirm both passwords.", vault.passphrase_unlock_enabled === true, false, togglePassphrase)}
    {:else if relaySupported && vault.approval_passphrase_set === false}
      <div class="row compact">
        <span>Approval passphrase</span>
        <button class="text-button" disabled={busy || saving} onclick={() => navigate("relay")}>Set up</button>
      </div>
    {/if}
  {/if}
</section>
<section aria-label="Startup">
  <h2>Startup</h2>
  {@render toggle("Start at login", startup || !settings ? "" : settings.platform === "macos" ? "Needs an installed desktop release and the default vault." : settings.platform === "windows" ? "Not supported on Windows." : "Not supported on this platform.", !!settings?.start_at_login, !startup, (enabled) => save({start_at_login: enabled}))}
</section>

<style>
  h2 { margin: 0; color: var(--muted); font-size: 12px; line-height: 16px; font-weight: 600; }
  .row { display: flex; align-items: center; justify-content: space-between; min-height: 48px; gap: 16px; color: var(--ink); font-size: 13px; font-weight: 400; line-height: 18px; }
  .compact { min-height: 40px; }
  details { color: var(--muted); font-size: 12px; }
  summary { width: fit-content; cursor: pointer; }
  summary:focus-visible { outline: 2px solid currentColor; outline-offset: 2px; }
  code { user-select: text; overflow-wrap: anywhere; }
  .caption { display: flex; flex-direction: column; flex: 1; min-width: 0; gap: 2px; }
  .name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .account-actions { position: relative; left: 8px; display: flex; align-items: center; flex-shrink: 0; gap: 4px; }
  .sign-out { position: relative; }
  .tooltip { position: absolute; right: 0; bottom: calc(100% + 4px); display: none; padding: 4px 10px; border: 1px solid var(--line); background: var(--raised); color: var(--ink); font-size: 12px; pointer-events: none; }
  .sign-out:is(:hover, :focus-visible) .tooltip { display: block; }
  .text-button { align-self: center; min-height: 36px; }
  button { flex-shrink: 0; }
  label:not(.inactive) { cursor: pointer; }
  .inactive { color: var(--disabled); }
  .saving input[role=switch]:disabled { opacity: .45; }
</style>
