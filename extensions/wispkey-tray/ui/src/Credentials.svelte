<script>
  import Icon from "./Icon.svelte";
  let { inventory, projects, busy } = $props();
  const rings = { routine: "Routine", restricted: "Restricted", critical: "Critical" };
  let nextRing = $state("");

  function reviewRing(credential) {
    inventory.dismissReview();
    inventory.ringTarget = credential;
    nextRing = credential.access_ring ?? "restricted";
  }
</script>

<div class="title-row"><h1>Credentials</h1><span class="muted">{inventory.filteredCredentials.length} of {inventory.credentials.length}</span></div>
<div class="filters" aria-label="Credential filters">{#each [["all", "All"], ["recent", "Recent"], ["project", "By project"]] as [value, label]}<button class:active={inventory.filter === value} aria-pressed={inventory.filter === value} onclick={() => { inventory.filter = value; void inventory.loadCredentials(); }}>{label}</button>{/each}</div>
<div class="field-row">{#if inventory.filter === "project"}<div><label for="list-project">Project</label><select id="list-project" bind:value={inventory.project} onchange={inventory.loadCredentials}>{#each projects as item}<option value={item.name}>{item.name}</option>{/each}</select></div>{/if}<div><label for="search-credentials">Search</label><input id="search-credentials" type="search" bind:value={inventory.search} /></div></div>
{#if !inventory.credentials.length}<p class="muted">No credentials in this project.</p>{:else}
  <ul class="credential-list">
    {#each inventory.filteredCredentials as credential (`${credential.project || inventory.project}:${credential.id || credential.name}`)}
      <li>
        <div class="credential-row">
          <div class="grow">
            <strong>{credential.name}</strong>
            <span class="muted">{credential.project || inventory.project} · {credential.partition || credential.type}</span>
          </div>
          {#if typeof credential.project_id === "string" && (credential.access_ring === null || Object.keys(rings).includes(credential.access_ring))}
            <button aria-label={`${rings[credential.access_ring ?? "restricted"]} access ring for ${credential.name} in ${credential.project}`} aria-expanded={inventory.ringTarget === credential} disabled={busy} onclick={() => reviewRing(credential)}>{rings[credential.access_ring ?? "restricted"]}</button>
          {/if}
          {#if credential.native_disclosure === true && credential.access_ring === "critical"}
            {@const field = credential.type === "website_login" ? "password" : "secret"}
            <button class="icon-button" title={`Reveal ${field}`} aria-label={`Reveal ${field} for ${credential.name}`} disabled={busy} onclick={() => inventory.credentialAction("critical_secret", credential, "reveal")}><Icon name="eye" size={14} /></button>
            <button class="icon-button" title={`Copy ${field}`} aria-label={`Copy ${field} for ${credential.name}`} disabled={busy} onclick={() => inventory.credentialAction("critical_secret", credential, "copy")}><Icon name="copy" size={14} /></button>
          {:else}
            <button class="icon-button" aria-label={`Copy token for ${credential.name}`} disabled={busy} onclick={() => inventory.credentialAction("copy_token", credential)}><Icon name="copy" size={14} /></button>
          {/if}
          <button class="icon-button" aria-label={`Rotate token for ${credential.name}`} disabled={busy} onclick={() => { inventory.dismissReview(); inventory.rotateTarget = credential; }}><Icon name="refresh" size={14} /></button>
          <button class="icon-button danger" aria-label={`Remove ${credential.name}`} disabled={busy} onclick={() => { inventory.dismissReview(); inventory.removeTarget = credential; }}><Icon name="trash" size={14} /></button>
        </div>
        {#if inventory.ringTarget === credential}
          <div class="ring-review">
            <div><label for="credential-access-ring">Access ring</label>
              <select id="credential-access-ring" bind:value={nextRing} disabled={busy}>
                {#each Object.entries(rings) as [value, label]}
                  <option {value}>{label}</option>
                {/each}
              </select>
            </div>
            <div class="actions">
              <button disabled={busy} onclick={inventory.dismissReview}>Cancel</button>
              <button class="primary" disabled={busy || nextRing === (credential.access_ring ?? "restricted")} onclick={() => inventory.credentialAction("change_access_ring", credential, nextRing)}>Continue</button>
            </div>
          </div>
        {:else if inventory.rotateTarget === credential}
          <div class="delete-review">
            <span>Rotate the token for {credential.name} in {credential.project || inventory.project}? The current token will stop working.</span>
            <div class="actions"><button onclick={() => (inventory.rotateTarget = null)}>Cancel</button><button class="primary" disabled={busy} onclick={() => inventory.credentialAction("rotate_credential", credential)}>Rotate token</button></div>
          </div>
        {:else if inventory.removeTarget === credential}
          <div class="delete-review">
            <span>Remove {credential.name} from {credential.project || inventory.project}?</span>
            <div class="actions"><button onclick={() => (inventory.removeTarget = null)}>Cancel</button><button class="danger-button" disabled={busy} onclick={() => inventory.credentialAction("remove_credential", credential)}>Remove credential</button></div>
          </div>
        {/if}
      </li>
    {/each}
  </ul>
{/if}
