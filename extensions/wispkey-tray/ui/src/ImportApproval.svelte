<script>
  let { relay, item, busy, projects, back } = $props();
  let project = $state("");
  let partition = $state("");
  let partitions = $state([]);
  let revision = 0;

  async function chooseProject(event) {
    const current = ++revision;
    project = event.currentTarget.value;
    partition = "";
    partitions = [];
    if (!project) return;
    const names = await relay.partitions(project);
    if (current === revision) partitions = names;
  }
</script>

<div class="field-row">
  <div>
    <label for={"project-" + item.id}>Save to project</label>
    <select id={"project-" + item.id} value={project} onchange={chooseProject} disabled={busy}>
      <option value="">Choose project</option>
      {#each projects as entry}<option value={entry.name}>{entry.name}</option>{/each}
    </select>
  </div>
  <div>
    <label for={"partition-" + item.id}>Partition</label>
    <select id={"partition-" + item.id} bind:value={partition} disabled={busy || !partitions.length}>
      <option value="">Choose partition</option>
      {#each partitions as name}<option value={name}>{name}</option>{/each}
    </select>
  </div>
</div>
<div class="actions">
  {@render back()}
  <button disabled={busy} onclick={() => relay.decide(item, "deny")}>Deny</button>
  <button class="primary" disabled={busy || !project || !partition || !partitions.includes(partition)}
    onclick={() => relay.decide(item, "allow", { project, partition })}>Approve import</button>
</div>
