<script>
  let { inventory, item, busy } = $props();
  const labels = { edit: "Before edit", restore: "Before restore", recover: "Recovered", trash: "Removed" };
  let selected = $state(0);
  let action = $state("");
  const revision = $derived(item.revisions[selected]);
</script>

<div class:delete-review={action === "purge"} class:ring-review={action !== "purge"}>
  <strong>{item.name} · {item.partition}</strong>
  {#if item.trashed}
    <span>Removed {new Date(revision.recorded_at).toLocaleString()}</span>
  {:else}
    <label for={`revision-${item.item_id}`}>Revision</label>
    <select id={`revision-${item.item_id}`} bind:value={selected} disabled={busy || !!action}>
      {#each item.revisions as row, index}
        <option value={index}>{row.position} · {labels[row.action]} · {new Date(row.recorded_at).toLocaleString()}</option>
      {/each}
    </select>
  {/if}
  {#if action}
    {#if action === "restore"}
      <span>{item.trashed ? "Restore with a new token? Previous access grants stay invalid." : "Restore this revision? The current value will stay in history."}</span>
    {:else}
      <span>Permanently delete all local revisions{item.trashed ? " and the removed item" : ""}? Backups and external copies remain.</span>
    {/if}
    <div class="actions">
      <button disabled={busy} onclick={() => (action = "")}>Cancel</button>
      <button class:primary={action === "restore"} class:danger-button={action === "purge"} disabled={busy}
        onclick={() => inventory.applyHistory(item, action === "restore" ? revision : null)}>
        {action === "restore" ? "Confirm restore" : "Delete permanently"}
      </button>
    </div>
  {:else}
    {#if !item.can_restore}<p class="muted">The name or location changed. Restore is unavailable.</p>{/if}
    <div class="actions">
      <button disabled={busy} onclick={() => (action = "purge")}>Purge history</button>
      <button class="primary" disabled={busy || !item.can_restore} onclick={() => (action = "restore")}>Restore</button>
    </div>
  {/if}
</div>
