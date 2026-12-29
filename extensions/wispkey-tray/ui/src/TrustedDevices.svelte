<script>
  import { onMount, untrack } from "svelte";
  import { createDevices, grantState, permissionList, rights } from "./trusted-devices.svelte.js";
  let { session, request, confirmItem, navigate, busy, owner, project } = $props();
  const panel = untrack(() => createDevices({ session, request, confirmItem }));
  let edit = $state(null);
  let removal = $state(null);
  let grants = $state([]);
  let label = $state("");
  let partition = $state("");
  let permissions = $state({});
  let comparison = $state("");
  let duration = $state(3600);
  let clock = $state(Date.now());
  const review = $derived(panel.review?.review);
  const code = $derived(comparison.toUpperCase().replace(/[-\s]/g, ""));
  const ready = $derived(grants.length > 0 && grants.every(g =>
    g.name.trim() && g.target.trim() && permissionList(g.permissions).length));
  const labels = { pending: "Pending", approved: "Approved", revoked: "Revoked", expired: "Expired", cancelled: "Cancelled" };
  const time = new Intl.DateTimeFormat(undefined, { month:"short", day:"numeric", hour:"numeric", minute:"2-digit" });
  const blank = () => ({name:"", target:"", permissions:{}});

  onMount(() => {
    void panel.load(owner);
    const timer = setInterval(() => { clock = Date.now(); }, 1000);
    return () => { clearInterval(timer); panel.clear(); };
  });

  function select(item) {
    edit = item;
    comparison = "";
    duration = 3600;
    grants = item.grants?.map(g => ({name:g.credential, target:g.target, permissions:{...g.permissions}})) ?? [blank()];
  }
  function closeEdit() {
    edit = null;
    comparison = "";
    grants = [];
  }
  async function propose(event) {
    event.preventDefault();
    if (!ready || busy) return;
    const grant = grants.flatMap(g => [g.name.trim(), g.target.trim(), permissionList(g.permissions).join(",")]);
    const command = edit.state === "pending"
      ? { action:"approve", id:edit.id, compare:code, grant, seconds:duration }
      : { action:"rotate", id:edit.id, grant };
    if (await panel.act(command)) closeEdit();
  }
  function confirm(event) {
    event.preventDefault();
    void panel.confirm();
  }
  function enroll(event) {
    event.preventDefault();
    void panel.act({action:"enroll", label:label.trim(), partition:partition.trim(), allow:permissionList(permissions).join(",")});
  }
  function remove() {
    const { action, id } = removal;
    removal = null;
    void panel.act({action, ...(id ? {id} : {})},
      action === "revoke" ? "Access revoked." : action === "forget" ? "Local keys removed." : "Request cancelled.");
  }
  function revoke(item) {
    removal = {action:"revoke", id:item.id, item, title:"Revoke device?", submit:"Revoke",
      detail:"Future access stops. Previously released values may remain on that device."};
  }
</script>

{#snippet choices(selection, ceiling)}
  <div class="permissions">
    {#each Object.entries(rights) as [key, title]}
      {#if !ceiling || ceiling[key] === true}
        <label class="check"><input type="checkbox" disabled={busy} checked={selection[key] === true}
          onchange={(e) => selection[key] = e.currentTarget.checked} />{title}</label>
      {/if}
    {/each}
  </div>
{/snippet}

{#snippet scope(item)}
  <div><strong><bdi>{item.scope?.label ?? "Unverified device"}</bdi></strong> <span class="muted mono">{item.id.slice(0,8)}</span></div>
  {#if item.scope}<span class="muted"><bdi>{item.scope.project}</bdi> / <bdi>{item.scope.partition}</bdi></span>{/if}
{/snippet}

{#snippet access(grant)}
  <strong><bdi>{grant.credential}</bdi> · {grant.ring}</strong>
  <span>{grant.operation === "browser-fill" ? "Fill" : "GET"} <bdi>{grant.target}</bdi></span>
  {#if grant.ring === "critical"}<span>Runs on this device after approval. Only the HTTP status goes back.</span>{/if}
  {#if grant.permissions}<span class="muted">{permissionList(grant.permissions).map(k => rights[k]).join(" · ")}</span>{/if}
{/snippet}

<div class="device-panel">
  {#if review}
    <form onsubmit={confirm}>
      <h1>{review.sequence ? "Approve one use?" : review.revision > 1 ? "Replace device access?" : "Approve device?"}</h1>
      {@render scope(review)}
      <span class="muted">Account <bdi>{review.account}</bdi></span>
      {#each review.grants ?? [review] as grant}
        <section>{@render access(grant)}</section>
      {/each}
      {#if review.valid_until}<span>Access ends {time.format(review.valid_until)}</span>{/if}
      {#if review.expires <= clock}
        <p class="warning-text" role="status">Review expired. Refresh to check the request.</p>
      {/if}
      <div class="actions">
        <button type="button" disabled={busy} onclick={panel.cancelReview}>Cancel</button>
        <button class="primary" disabled={busy || review.expires <= clock}>Approve</button>
      </div>
    </form>
  {:else if removal}
    <h1>{removal.title}</h1>
    {@render scope(removal.item)}
    <p>{removal.detail}</p>
    <div class="actions">
      <button disabled={busy} onclick={() => removal = null}>Back</button>
      <button class="danger-button" disabled={busy} onclick={remove}>{removal.submit}</button>
    </div>
  {:else if edit}
    <form onsubmit={propose}>
      <h1>{edit.state === "pending" ? "Choose access" : "Replace all grants"}</h1>
      {@render scope(edit)}
      {#if edit.state === "pending"}
        <label for="comparison">Code shown on the requesting device</label>
        <input class="mono" id="comparison" bind:value={comparison} autocomplete="off" spellcheck="false" disabled={busy} required />
        <label for="duration">Access duration</label>
        <select id="duration" bind:value={duration} disabled={busy}>
          <option value={3600}>1 hour</option><option value={86400}>1 day</option><option value={604800}>7 days</option>
        </select>
      {:else}
        <p class="muted">Only these credentials will keep access. All keys will change. Access ends {time.format(edit.expires)}.</p>
      {/if}
      {#each grants as grant, i}
        <section>
          <div class="title-row">
            <label for={"credential-"+i}>Credential name</label>
            {#if grants.length>1}<button class="text-button" type="button" disabled={busy} onclick={() => grants.splice(i,1)}>Remove</button>{/if}
          </div>
          <input id={"credential-"+i} bind:value={grant.name} disabled={busy} required maxlength="96" spellcheck="false" />
          <label for={"target-"+i}>Exact HTTPS GET URL or login origin</label>
          <input id={"target-"+i} type="url" bind:value={grant.target} disabled={busy} required maxlength="512" spellcheck="false" />
          {@render choices(grant.permissions, edit.scope.permissions)}
        </section>
      {/each}
      {#if grants.length < 16}<button type="button" class="text-button" disabled={busy} onclick={() => grants.push(blank())}>Add credential</button>{/if}
      <div class="actions">
        <button type="button" disabled={busy} onclick={closeEdit}>Back</button>
        <button class="primary" disabled={busy || !ready || (edit.state === "pending" && code.length !== 16) || clock >= edit.expires}>Review</button>
      </div>
    </form>
  {:else}
    <div class="title-row">
      <h1>Trusted devices</h1>
      <button class="text-button" disabled={busy} onclick={() => panel.load()}>Refresh</button>
    </div>
    <div class="tabs">
      <button aria-pressed={!panel.owner} disabled={busy} onclick={() => panel.load(false)}>This device</button>
      <button aria-pressed={panel.owner} disabled={busy} onclick={() => panel.load(true)}>Owner controls</button>
    </div>
    {#if panel.needsEnrollment}
      <form onsubmit={enroll}>
        <label for="device-label">Device name</label>
        <input id="device-label" bind:value={label} disabled={busy} required maxlength="64" />
        <label for="partition">Partition in <bdi>{project}</bdi></label>
        <input id="partition" bind:value={partition} disabled={busy} required maxlength="128" />
        {@render choices(permissions, null)}
        <button class="primary" disabled={busy || !permissionList(permissions).length || !label.trim() || !partition.trim()}>Request access</button>
      </form>
    {:else if !panel.items.length && !panel.message}
      <p role="status" class="muted">{busy ? "Checking access…" : "No device requests."}</p>
    {/if}
    {#each panel.items as item (item.id)}
      {@const live = (item.state === "pending" || item.state === "approved") && item.expires > clock}
      {@const pending = item.state === "pending"}
      <section>
        {@render scope(item)}
        <span class="muted">{item.status === "invalid_intent" ? "Request could not be verified" :
          !live && ["pending","approved"].includes(item.state) ? "Expired" : labels[item.state] ?? "Unverified"}
          {#if live} · Ends {time.format(item.expires)}{/if}</span>
        {#if item.status === "invalid_intent" && panel.owner && ["pending","approved"].includes(item.state)}
          <button disabled={busy} onclick={() => revoke(item)}>Revoke</button>
        {:else if live && pending && item.scope}
          <span>{permissionList(item.scope.permissions).map(k => rights[k]).join(" · ")}</span>
          {#if !panel.owner && item.comparison}
            <strong class="mono code">{item.comparison.match(/.{4}/g).join(" ")}</strong>
            <span>Compare this code on the owner device.</span>
          {/if}
          <div class="actions">
            <button disabled={busy} onclick={() => panel.act({action:"cancel",...(panel.owner ? {id:item.id} : {})},"Request cancelled.")}>Cancel request</button>
            {#if panel.owner}<button class="primary" disabled={busy} onclick={() => select(item)}>Choose access</button>{/if}
          </div>
        {:else if live && item.state === "approved"}
          {#each item.grants ?? [] as grant}
            <div class="grant">
              {#if panel.owner}
                {@render access(grant)}
              {:else}
                {@const info = grantState(grant)}
                <strong><bdi>{info.name}</bdi> · {grant.ring}</strong>
                {#if info.target}<bdi>{info.target}</bdi>{/if}
                <span>{info.local} · {info.status}</span>
                <span class="mono muted" title="CLI grant ID">{info.grant}</span>
                {#if info.canAsk}
                  <button disabled={busy} onclick={() => panel.act({action:"request", grant:info.grant, target:info.target, browser:info.login})}>Ask owner for access</button>
                {:else if info.fill}
                  <button disabled={busy} onclick={() => panel.act({action:"fill", grant:info.grant, origin:info.target})}>Request browser fill</button>
                {/if}
              {/if}
            </div>
          {/each}
          {#if panel.owner}
            {#if item.request && item.request_expires>clock}
              {@const claimed = item.request.status === "owner_claimed"}
              {#if item.request.credential}
                <strong>{item.request.ask_only ? "Requested grant change" : "Waiting for one use"}</strong>
                {@render access(item.request)}
              {:else if claimed}
                <span class="warning-text">Approved. The result is pending. Check the provider before requesting another use.</span>
              {:else}<span class="warning-text">Permission changed. Review this grant.</span>{/if}
              <div class="actions">
                <button disabled={busy} onclick={() => panel.act({action:"deny",id:item.id,sequence:item.request_sequence},claimed ? "Result discarded." : "Request denied.")}>{claimed ? "Discard result" : "Deny"}</button>
                {#if item.request.ask_only === false}<button class="primary" disabled={busy}
                  onclick={() => panel.act({action:"respond",id:item.id,sequence:item.request_sequence},"Answered once.")}>
                  {item.request.ring === "routine" ? "Allow once" : "Review"}</button>{/if}
              </div>
            {/if}
            <div class="actions">
              <button disabled={busy} onclick={() => revoke(item)}>Revoke</button>
              {#if item.grants?.length}<button disabled={busy} onclick={() => select(item)}>Edit and rotate</button>{/if}
            </div>
          {/if}
        {/if}
        {#if panel.owner && item.status === "reconciliation_required" && live}
          <button disabled={busy} onclick={() => panel.act({action:"resume",id:item.id},"Update confirmed.")}>Retry approved update</button>
        {/if}
        {#if !panel.owner && !pending}
          <button class="text-button" disabled={busy} onclick={() => removal = {action:"forget",item,title:"Remove local keys?",submit:"Remove",detail:"This deletes the device keys and encrypted copies here. Revoke access separately on the owner."}}>Remove local keys</button>
        {/if}
      </section>
    {/each}
    <button class="text-button" disabled={busy} onclick={() => navigate("settings")}>Back to settings</button>
  {/if}
  {#if panel.message}<p class="error-text" role="alert">{panel.message}</p>{/if}
  {#if panel.notice}<p role="status">{panel.notice}</p>{/if}
</div>

<style>
  .device-panel, section, .grant { display: flex; flex-direction: column; gap: 6px; min-width: 0; overflow-wrap: anywhere; }
  .device-panel { font-size: 13px; line-height: 18px; gap: 10px; }
  section { border-top: 1px solid var(--line); padding: 10px 0 2px; }
  .grant { padding: 6px 0; }
  .tabs { display: flex; }
  .tabs button { flex: 1; padding: 0 8px; color: var(--muted); background: transparent; border-width: 0 0 2px; }
  .tabs button[aria-pressed=true] { color: var(--ink); border-color: var(--accent); }
  .permissions { padding: 4px 0; }
  .permissions label { min-height: 30px; }
  .code { font-size: 16px; letter-spacing: .05em; user-select: text; }
  .mono { user-select: text; }
  p { margin: 0; }
</style>
