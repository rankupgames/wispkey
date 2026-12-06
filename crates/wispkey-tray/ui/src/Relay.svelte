<script>
  let { relay, busy, navigate } = $props();
  const titles = { device: "Approve device", critical: "Critical request", critical_once: "Critical request", operation: "Operation request" };
  const backInline = $derived(relay.approvals.length === 1 &&
    relay.approvals[0].tier === "device" && !relay.unavailable.length);
</script>

{#snippet metadata(rows)}
  <dl class="metadata">
    {#each rows as [label, value, mono]}<div><dt>{label}</dt><dd class:mono>{value}</dd></div>{/each}
  </dl>
{/snippet}

{#snippet passphrase(id, label, autocomplete, value, update)}
  <div class="password-field">
    <label for={id}>{label}</label>
    <input {id} type="password" {value} oninput={(event) => update(event.currentTarget.value)} {autocomplete} disabled={busy} />
  </div>
{/snippet}

{#if relay.stage === "passphrase"}
  <form onsubmit={relay.setPassphrase}>
    <h1>Set approval passphrase</h1>
    {@render passphrase("approval-passphrase", "Approval passphrase", "new-password", relay.secrets.passphrase, (value) => (relay.secrets.passphrase = value))}
    {@render passphrase("confirm-approval-passphrase", "Confirm approval passphrase", "new-password", relay.secrets.confirmation, (value) => (relay.secrets.confirmation = value))}
    <div class="actions"><button type="button" disabled={busy} onclick={() => navigate("settings")}>Back</button><button class="primary" type="submit" disabled={busy}>Continue</button></div>
  </form>
{:else if relay.stage === "owner"}
  <div class="relay-card">
    <h1>Set this machine as owner</h1>
    <p class="muted">Sign in to send approvals to this tray.</p>
    <div class="actions"><button disabled={busy} onclick={() => navigate("settings")}>Back</button><button class="primary" disabled={busy} onclick={relay.signIn}>Sign in to Cloud</button></div>
  </div>
{:else if relay.stage === "prepare"}
  <form onsubmit={relay.prepareTransfer}>
    <h1>Prepare this machine to become owner</h1>
    {@render metadata([["Device", relay.transfer.device], ["Device code", relay.transfer.code, true]])}
    {@render passphrase("transfer-approval-passphrase", "Approval passphrase", "current-password", relay.secrets.passphrase, (value) => (relay.secrets.passphrase = value))}
    <div class="actions"><button type="button" disabled={busy} onclick={() => navigate("settings")}>Cancel</button><button class="primary" type="submit" disabled={busy}>Verify</button></div>
  </form>
{:else if relay.stage === "transfer"}
  <div class="relay-card">
    <h1>Transfer ownership</h1>
    {@render metadata([["From", relay.transfer.from], ["To", relay.transfer.to], ["Device code", relay.transfer.code, true]])}
    <p class="muted">Match this code on the new owner machine. Keep both machines online.</p>
    <div class="actions"><button disabled={busy} onclick={() => navigate("settings")}>Cancel</button><button class="primary" disabled={busy} onclick={relay.confirmTransfer}>Transfer</button></div>
  </div>
{:else if relay.stage === "approvals"}
  {#if relay.approvalDayExpiresAt}
    <p role="status">Daily approval ends at {new Date(relay.approvalDayExpiresAt).toLocaleString()}.</p>
  {/if}
  {#each relay.approvals as item (item.id)}
    <section class="relay-card" aria-label={item.headless ? "Approve headless device" : titles[item.tier]}>
      <h1>{item.headless ? "Approve headless device" : titles[item.tier]}</h1>
      {#if item.tier === "device"}
        {@render metadata(item.headless
          ? [["Device", item.device], ["Project", item.project], ["Device code", item.code, true]]
          : [["Device", item.device], ["Device code", item.code, true]])}
        <p class="muted">{item.headless ? "Match this code with the agent before approving." : "Match this code on the device before approving."}</p>
      {:else}
        {@render metadata([["Credential", item.credential], ["Agent", `${item.agent} · ${item.device}`], ["Action", item.action], ["Destination", item.destination, true]])}
      {/if}
      {#if item.tier === "critical" || item.tier === "critical_once"}
        {@render passphrase(`critical-${item.id}`, "Approval passphrase", "current-password", relay.secrets.critical.get(item.id) ?? "", (value) => relay.secrets.critical.set(item.id, value))}
      {/if}
      <div class="actions">
        {#if backInline}
          <button class="back-inline" disabled={busy} onclick={() => navigate("settings")}>Back</button>
        {/if}
        <button disabled={busy} onclick={() => relay.decide(item, "deny")}>Deny</button>
        {#if item.tier === "critical"}
          <button disabled={busy} onclick={() => relay.decide(item, "allow")}>Allow once</button>
          <button class="primary" disabled={busy} onclick={() => relay.decide(item, "allow_24h")}>Allow paired agents for 24 hours</button>
        {:else if item.tier === "device" && item.headless}
          <button disabled={busy} onclick={() => relay.decide(item, "allow_connector")}>Approve as connector</button>
          <button class="primary" disabled={busy} onclick={() => relay.decide(item, "allow")}>Approve</button>
        {:else}
          <button class="primary" disabled={busy} onclick={() => relay.decide(item, "allow")}>{item.tier === "device" ? "Approve" : "Approve once"}</button>
        {/if}
      </div>
    </section>
  {/each}
  {#if relay.unavailable.length}
    <section class="relay-card" aria-label="Unavailable requests">
      <h1>Unavailable requests</h1>
      <ul class="unavailable-list">
        {#each relay.unavailable as item (item.id)}
          <li class="unavailable-row">
            <span class="grow"><strong>{item.credential}</strong><span class="warning-text">{item.reason === "expired" ? "Expired" : "Unknown credential"}</span></span>
            <button aria-label={`Remove metadata for ${item.credential}`} disabled={busy} onclick={() => relay.removeUnavailable(item)}>Remove</button>
          </li>
        {/each}
      </ul>
    </section>
  {/if}
  {#if !relay.approvals.length && !relay.unavailable.length}<div class="empty"><p class="muted">No pending requests</p></div>{/if}
  {#if !backInline}
    <div class="actions"><button disabled={busy} onclick={() => navigate("settings")}>Back</button></div>
  {/if}
{/if}

<style>
  form, .relay-card { display: flex; flex-direction: column; gap: 12px; }
  form h1 { margin: 0; }
  .password-field { display: flex; flex-direction: column; gap: 6px; }
  .metadata { display: flex; flex-direction: column; gap: 4px; margin: 0; }
  .metadata div { display: flex; align-items: center; gap: 12px; min-height: 24px; }
  .metadata dt { width: 88px; flex-shrink: 0; color: var(--muted); font-size: 12px; line-height: 16px; font-weight: 600; }
  .metadata dd { margin: 0; min-width: 0; color: var(--ink); font-size: 13px; line-height: 18px; overflow-wrap: anywhere; }
  .unavailable-list { display: flex; flex-direction: column; gap: 12px; }
  .unavailable-row { display: flex; align-items: center; gap: 8px; }
  .unavailable-row .grow { display: flex; flex-direction: column; gap: 2px; }
  .unavailable-row strong { font-size: 13px; line-height: 18px; font-weight: 400; }
  .actions { flex-wrap: wrap; }
  .back-inline { margin-right: auto; }
</style>
