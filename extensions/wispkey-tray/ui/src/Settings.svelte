<script>
  let { vault, unlocked, settings, busy, saving, navigate, save, syncAction, toggleTouch, relaySupported, signInOwner } = $props();
  const sync = $derived(settings?.cloud_sync);
  const relay = $derived(settings?.relay);
  const owner = $derived(relay?.role === "owner" || relay?.role === "owner_setup");
  const requester = $derived(relay?.role === "requester" && typeof relay.enabled === "boolean");
  const locked = $derived(vault.initialized && !unlocked);
  const ownerExpired = $derived(relay?.state === "expired" || vault.relay_session_expired);
  const startup = $derived(settings?.start_at_login_supported === true);
  const syncCopy = {
    signed_in: ["Signed in", "Sync runs only when you start it."],
    signed_out: ["Signed out", "Copies encrypted partitions between devices."],
    signing_in: ["Signing in", "Continue in your browser."],
    signing_out: ["Signing out", ""],
    expired: ["Sign-in expired", "Sign in again to sync."],
    invalid: ["Sign-in required", "Sign in again to sync."],
  };
  const syncText = $derived(syncCopy[sync?.state] ?? (settings ? ["Status unavailable", "Check your Cloud Sync settings."] : ["Checking sign-in…", ""]));
  const routeText = $derived.by(() => {
    if (owner && relay.state === "replacement") return "Ownership transfer is pending.";
    if (owner && relay.state === "connected") return "This is the main Mac. It approves requests.";
    if (owner) return "Owner controls are on this device.";
    if (!requester) return relay?.role === "unpaired" ? "Pair with the main Mac using wispkey cloud relay pair." : "Relay status unavailable.";
    if (!relay.enabled) return relay.project ? "Paused. New requests are refused. Still paired." : "Paused. Pairing not confirmed.";
    if (!relay.project) return "Pairing not confirmed. Use wispkey cloud relay pair.";
    if (relay.presence === "checking") return "Checking the main Mac…";
    if (relay.presence === "expired") return "Main Mac is signed out. Sign in there.";
    if (relay.presence === "offline") return "Main Mac is offline. Requests cannot reach it.";
    if (relay.presence === "locked") return "Unlock the main Mac to approve requests.";
    if (relay.presence === "unavailable") return "Cannot verify the main Mac. Check the pairing.";
    return `Paired for ${relay.project}. Requests go through Cloud.`;
  });
</script>

{#snippet caption(label, detail)}
  <span class="caption"><span>{label}</span>{#if detail}<span class="muted">{detail}</span>{/if}</span>
{/snippet}

{#snippet toggle(label, detail, checked, disabled, action)}
  <label class="row" class:inactive={disabled} class:saving>
    {@render caption(label, detail)}
    <input type="checkbox" role="switch" aria-label={label} {checked} disabled={disabled || saving || busy}
      onchange={(event) => { const next = event.currentTarget.checked; event.currentTarget.checked = checked; action(next); }} />
  </label>
{/snippet}

{#if !locked}
  <section aria-label="Cloud Sync">
    <h2>Cloud Sync</h2>
    <div class="row" aria-live="polite">
      {@render caption(syncText[0], sync?.error === "failed" ? "Could not change sign-in. Try again." : sync?.error === "revocation_unconfirmed" ? "Signed out locally. Cloud revocation is unconfirmed." : syncText[1])}
      {#if sync?.state === "signed_in"}
        <button class="text-button" aria-label="Sign out of Cloud Sync" disabled={busy || saving} onclick={() => syncAction("sign_out")}>Sign out</button>
      {:else if sync?.state === "signing_in"}
        <button class="text-button" aria-label="Cancel Cloud Sync sign-in" disabled={busy || saving} onclick={() => syncAction("cancel")}>Cancel</button>
      {:else if ["signed_out", "expired", "invalid"].includes(sync?.state)}
        <button aria-label="Sign in to Cloud Sync" disabled={busy || saving} onclick={() => syncAction("sign_in")}>Sign in</button>
      {/if}
    </div>
  </section>
  {#if relaySupported || requester || relay?.role === "unpaired"}
    <section aria-label="Relay">
      <h2>Relay</h2>
      {@render toggle("Send requests to main Mac", routeText, requester && relay.enabled, !requester, (enabled) => save({ relay_enabled: enabled }))}
      {#if relaySupported && !requester}
        {#if owner && relay.state !== "replacement"}
          <div class="row">
            {@render caption("Owner sign-in", ownerExpired ? "Expired. Requests cannot reach this Mac." : relay.state === "connected" ? "Signed in to Cloud Relay." : relay.state === "signing_in" ? "Continue in your browser." : relay.state === "disconnected" ? "Waiting for the owner connection." : "Signed out. Requests cannot reach this Mac.")}
            {#if ownerExpired || relay.state === "signed_out"}
              <button aria-label="Sign in to Cloud Relay" disabled={busy || saving} onclick={signInOwner}>Sign in</button>
            {/if}
          </div>
        {/if}
        <div class="row">
          {@render caption("Owner approvals", vault.relay_pending ? "A request is waiting." : "Device and credential requests.")}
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
      {@render caption(locked ? "Locked" : "No local vault", locked ? "Unlock to change sync, relay and vault settings." : "")}
      <button onclick={() => navigate("unlock")}>{locked ? "Unlock" : "Create vault"}</button>
    </div>
  {:else}
    <div class="row compact">
      <span>Vault password</span>
      <button class="text-button" aria-label="Change vault password" onclick={() => navigate("password")}>Change</button>
    </div>
    {#if vault.touch_id_supported || vault.touch_id_enabled}
      {@render toggle("Touch ID", vault.touch_id_enabled ? "Unlocks this vault only." : "Setup asks for your vault password.", !!vault.touch_id_enabled, false, toggleTouch)}
    {/if}
  {/if}
</section>
<section aria-label="Startup">
  <h2>Startup</h2>
  {@render toggle("Start at login", startup ? "Open WispKey when you sign in." : !settings ? "" : settings.platform === "macos" ? "Not supported on macOS." : settings.platform === "windows" ? "Not supported on Windows." : "Not supported on this platform.", !!settings?.start_at_login, !startup, (enabled) => save({start_at_login: enabled}))}
</section>

<style>
  h2 { margin: 0; color: var(--muted); font-size: 12px; line-height: 16px; font-weight: 600; }
  .row { display: flex; align-items: center; justify-content: space-between; min-height: 48px; gap: 16px; color: var(--ink); font-size: 13px; font-weight: 400; line-height: 18px; }
  .compact { min-height: 40px; }
  .caption { display: flex; flex-direction: column; gap: 2px; }
  .text-button { align-self: center; min-height: 36px; }
  button { flex-shrink: 0; }
  label:not(.inactive) { cursor: pointer; }
  .inactive { color: var(--disabled); }
  .saving input[role=switch]:disabled { opacity: .45; }
</style>
