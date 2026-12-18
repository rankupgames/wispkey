<script>
  import { needsPassphrase } from "./relay.svelte.js";
  import ImportApproval from "./ImportApproval.svelte";
  let { relay, busy, navigate, projects, touchIdReady } = $props();
  const lastApproval = $derived(relay.unavailable.length ? null : relay.approvals.at(-1)?.id);
  const titles = { import: "Import credentials", device: "Approve device", critical: "Critical request", operation: "Operation request", critical_operation: "Critical operation" };
</script>

{#snippet metadata(rows)}
  <dl class="metadata">
    {#each rows as [label, value, mono]}<div><dt>{label}</dt><dd class:mono>{value}</dd></div>{/each}
  </dl>
{/snippet}

{#snippet passphrase(id, label, autocomplete, value, update, offerTouchId = false)}
  <div class="password-field">
    <div class="title-row"><label for={id}>{label}</label>{#if offerTouchId}<button type="button" class="text-button" disabled={busy} onclick={() => relay.choosePassphrase(false)}>Use Touch ID</button>{/if}</div>
    <input {id} type="password" {value} oninput={(event) => update(event.currentTarget.value)} {autocomplete} disabled={busy} />
  </div>
{/snippet}

{#snippet backAction(id)}
  {#if id === lastApproval}<button class="back-action" disabled={busy} onclick={() => navigate("settings")}>Back</button>{/if}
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
    <h1>{relay.sessionExpired ? "Cloud Relay sign-in expired" : "Cloud Relay signed out"}</h1>
    <div class="actions"><button disabled={busy} onclick={() => navigate("settings")}>Back</button><button class="primary" disabled={busy} onclick={relay.signIn}>Sign in to Cloud</button></div>
  </div>
{:else if relay.stage === "prepare"}
  <form onsubmit={relay.prepareTransfer}>
    <h1>Prepare this device to become owner</h1>
    {@render metadata([["Device", relay.transfer.device], ["Device code", relay.transfer.code, true]])}
    {@render passphrase("transfer-approval-passphrase", "Approval passphrase", "current-password", relay.secrets.passphrase, (value) => (relay.secrets.passphrase = value))}
    <div class="actions"><button type="button" disabled={busy} onclick={() => navigate("settings")}>Cancel</button><button class="primary" type="submit" disabled={busy}>Verify</button></div>
  </form>
{:else if relay.stage === "transfer"}
  <div class="relay-card">
    <h1>Transfer ownership</h1>
    {@render metadata([["From", relay.transfer.from], ["To", relay.transfer.to], ["Device code", relay.transfer.code, true]])}
    <p class="muted">Match this code on the new owner device. Keep both devices online.</p>
    <div class="actions"><button disabled={busy} onclick={() => navigate("settings")}>Cancel</button><button class="primary" disabled={busy} onclick={relay.confirmTransfer}>Transfer</button></div>
  </div>
{:else if relay.stage === "approvals"}
  {#if relay.approvalDayExpiresAt}
    <p role="status">Daily approval ends at {new Date(relay.approvalDayExpiresAt).toLocaleString()}.</p>
  {/if}
  {#each relay.approvals as item (item.id)}
    <section class="relay-card" aria-label={item.headless ? "Approve headless device" : titles[item.tier]}>
      <h1>{item.headless ? "Approve headless device" : titles[item.tier]}</h1>
      {#if item.tier === "import"}
        {@render metadata([["Device", item.agent + " · " + item.device], ["Paired project", item.project], ["Keys", item.keys.join(", "), true]])}
        <ImportApproval {item} {relay} {busy} {projects}>{#snippet back()}{@render backAction(item.id)}{/snippet}</ImportApproval>
      {:else}
        {#if item.tier === "device"}
          {@render metadata(item.headless
            ? [["Device", item.device], ["Project", item.project], ["Device code", item.code, true]]
            : [["Device", item.device], ["Device code", item.code, true]])}
          <p class="muted">{item.headless ? "Match this code with the agent before approving." : "Match this code on the device before approving."}</p>
        {:else}
          {@render metadata([["Credential", item.credential], ["Agent", `${item.agent} · ${item.device}`], ["Action", item.action], ["Destination", item.destination, true]])}
        {/if}
        {#if needsPassphrase(item.tier)}
          {#if relay.touchId}
            <div class="method"><span class="field-label">Approval</span><span>Touch ID</span><button class="text-button" disabled={busy} onclick={() => relay.choosePassphrase(true)}>Use approval passphrase</button></div>
          {:else}
            {@render passphrase(`critical-${item.id}`, "Approval passphrase", "current-password", relay.secrets.critical.get(item.id) ?? "", (value) => relay.secrets.critical.set(item.id, value), touchIdReady)}
          {/if}
        {/if}
        <div class="actions" class:critical={item.tier === "critical"}>
          {@render backAction(item.id)}
          <button disabled={busy} onclick={() => relay.decide(item, "deny")}>Deny</button>
          {#if item.tier === "critical"}
            <button disabled={busy} onclick={() => relay.decide(item, "allow")}>Allow once</button>
            <button class="primary" disabled={busy} onclick={() => relay.decide(item, "allow_24h")}>Allow paired agents for 24 hours</button>
          {:else}
            <button class="primary" disabled={busy} onclick={() => relay.decide(item, "allow")}>Approve</button>
          {/if}
        </div>
      {/if}
    </section>
  {/each}
  {#if relay.unavailable.length}
    <section class="relay-card" aria-label="Unavailable requests">
      <h1>Unavailable requests</h1>
      <ul class="unavailable-list">
        {#each relay.unavailable as item (item.id)}
          <li class="unavailable-row">
            <span class="grow"><strong>{item.credential}</strong><span class="warning-text">{item.reason}</span></span>
            <button aria-label={`Remove metadata for ${item.credential}`} disabled={busy} onclick={() => relay.removeUnavailable(item)}>Remove</button>
          </li>
        {/each}
      </ul>
    </section>
  {/if}
  {#if !relay.approvals.length && !relay.unavailable.length}<div class="empty"><p class="muted">No pending requests</p></div>{/if}
  {#if !lastApproval}<div class="actions"><button disabled={busy} onclick={() => navigate("settings")}>Back</button></div>{/if}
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
  .method { display: flex; align-items: center; gap: 12px; min-height: 28px; font-size: 13px; line-height: 18px; }
  .method .field-label { width: 88px; flex-shrink: 0; }
  .method .text-button { margin-left: auto; }
  .back-action { margin-right: auto; }
  .actions.critical button { padding-inline: 6px; }
</style>
