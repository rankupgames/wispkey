<script>
  let { runs, busy, navigate } = $props();
  const run = $derived(runs.selected);
  const states = { pending: "Review", starting: "Starting", active: "Active", revoked: "Revoked" };
  const titles = { pending: "Allow agent run?", starting: "Waiting for the runner", active: "Agent run active", revoked: "Agent run revoked" };
  const date = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric" });
  const time = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false, timeZoneName: "short" });
  function expiry(seconds) {
    const instant = new Date(seconds * 1000);
    const remaining = Math.ceil((instant.getTime() - Date.now()) / 60000);
    const duration = remaining > 0 && remaining <= 60 && run.state !== "revoked" ? ` (${remaining} min)` : "";
    return `${date.format(instant)} · ${time.format(instant)}${duration}`;
  }
</script>

{#if !run}
  <h1>Agent runs</h1>
  {#if !runs.items}
    <p class="muted" role="status">Checking agent runs…</p>
  {:else if !runs.items.length}
    <p class="muted">No pending or unexpired runs</p>
  {:else}
    <ul>
      {#each runs.items as item (item.id)}
        <li><button type="button" class="summary" disabled={busy} onclick={() => runs.select(item.id)}>
          <span class="grow"><strong><bdi>{item.method === "SIGN" ? item.credential : item.bundle}</bdi> · <bdi>{item.runner}</bdi></strong>
            <span class="muted"><bdi>{item.project}</bdi> · {item.method} {item.origin ?? ""} · {item.id.slice(0, 8)}</span></span>
          <span class:revoked={item.state === "revoked"}>{states[item.state]}</span>
        </button></li>
      {/each}
    </ul>
  {/if}
  <div class="actions"><button disabled={busy} onclick={() => navigate("settings")}>Back</button></div>
{:else}
  <h1 class:revoked={run.state === "revoked"} aria-live="polite">{run.method === "SIGN" ? (run.state === "pending" ? "Sign this data?" : "Signature approved") : titles[run.state]}</h1>
  <dl class="metadata">
    {#if run.method === "SIGN"}
      <div><dt>Key</dt><dd><bdi>{run.project}</bdi> / <bdi>{run.credential}</bdi></dd></div>
      <div><dt>Request</dt><dd>{run.id}</dd></div>
      <div><dt>Key ID</dt><dd>{run.key_id}</dd></div>
      <div><dt>Caller</dt><dd><bdi>{run.runner}</bdi> · {run.runner_id}</dd></div>
      <div><dt>Size</dt><dd>{run.bytes} bytes</dd></div>
      <div><dt>SHA-256</dt><dd class="mono">{run.sha256}</dd></div>
      <div><dt>Expires</dt><dd>{expiry(run.expires)}</dd></div>
    {:else}
    <div><dt>Bundle</dt><dd><bdi>{run.bundle}</bdi> · <bdi>{run.alternative}</bdi></dd></div>
    <div><dt>Project</dt><dd><bdi>{run.project}</bdi> / <bdi>{run.partition}</bdi></dd></div>
    <div><dt>{run.state === "revoked" ? "Expiry" : "Expires"}</dt><dd>{expiry(run.expires)}</dd></div>
    <div><dt>Runner</dt><dd><bdi title={run.runner_id}>{run.runner}</bdi> · <span title={run.id}>run {run.id.slice(0, 8)}</span></dd></div>
    <div><dt>Method</dt><dd>{run.method}</dd></div>
    <div><dt>Origin</dt><dd class="mono">{run.origin}</dd></div>
    {/if}
  </dl>
  <p class="muted boundary">{run.method === "SIGN" ? "One ECDSA P-256 signature for this digest." : run.state === "revoked" ? "Access stopped. This run cannot be reused." : run.state === "starting" ? "The CLI must collect the grant before the request expires." : "Ends at expiry or when you revoke this run."}</p>
  <div class="actions">
    {#if run.state === "pending"}
      <button disabled={busy} onclick={() => runs.decide("deny")}>Deny</button>
      <button class="primary" disabled={busy} onclick={() => runs.decide("allow")}>{run.method === "SIGN" ? "Sign once" : "Allow this run"}</button>
    {:else}
      <button disabled={busy} onclick={() => runs.select(null)}>{run.state === "revoked" ? "Close" : "Back"}</button>
      {#if run.state === "active"}<button class="revoke" disabled={busy} onclick={() => runs.decide("revoke")}>Revoke run</button>{/if}
    {/if}
  </div>
{/if}

<style>
  ul { margin: 0; }
  li + li { border-top: 1px solid var(--line); }
  .summary { width: 100%; gap: 12px; text-align: left; padding: 10px 4px; white-space: normal; border: 0; background: transparent; }
  .summary .grow { display: flex; flex-direction: column; gap: 4px; }
  .metadata dd { overflow-wrap: anywhere; }
  .metadata { gap: 8px; }
  .boundary { margin-top: -4px; border-top: 1px solid var(--line); padding-top: 8px; line-height: 18px; font-size: 13px; }
  .revoked, .revoke { color: var(--error); }
  .revoke { font-weight: 600; border-color: currentColor; }
  .revoke:hover:not(:disabled) { background: var(--danger-surface); }
</style>
