<script>
  import Icon from "./Icon.svelte";
  let { confirmation } = $props();
  const screen = $derived(confirmation.screen);
  const phrase = $derived(screen.step === "passphrase");
  let input = $state();
  let heading = $state();
  $effect(() => {
    const field = input;
    if (!field) {
      heading?.focus();
      return;
    }
    field.focus();
    return () => { field.value = ""; };
  });

  function submit(event) {
    event.preventDefault();
    confirmation.submit(input.value);
    input.value = "";
  }
</script>

<section class="content confirmation" aria-labelledby="confirm-title">
  <div class="content-body">
    {#if screen.step === "touch" || screen.step === "checking"}
      <div class="waiting" role="status">
        <Icon name="lock" size={26} />
        <h1 id="confirm-title" tabindex="-1" bind:this={heading}>{screen.step === "touch" ? "Waiting for Touch ID" : "Checking confirmation…"}</h1>
        <p><bdi>{screen.label}</bdi></p>
        {#if screen.step === "touch" && screen.next}
          <p class="muted">Cancel Touch ID to use your {screen.next === "passphrase" ? "approval passphrase" : "master password"}.</p>
        {/if}
      </div>
    {:else}
      <h1 id="confirm-title">{screen.unlock ? "Unlock vault" : "Confirm request"}</h1>
      {#if !screen.unlock}<p><bdi>{screen.label}</bdi></p>{/if}
      <form onsubmit={submit}>
        <label for="confirmation-input">{phrase ? "Approval passphrase" : "Master password"}</label>
        {#key screen.step}
          <input id="confirmation-input" type="password" bind:this={input} required autocomplete="off" aria-invalid={!!screen.message} />
        {/key}
        {#if screen.message}<p class="error-text" role="alert">{screen.message}</p>{/if}
        <div class="actions">
          {#if phrase}<button type="button" class="text-button" onclick={confirmation.useMaster}>Use master password</button>{/if}
          <button type="button" onclick={confirmation.cancel}>Cancel</button>
          <button class="primary" type="submit">{screen.unlock ? "Unlock" : "Approve"}</button>
        </div>
      </form>
    {/if}
  </div>
</section>

<style>
  .confirmation { font-size: 13px; line-height: 18px; }
  .waiting { display: grid; justify-items: center; gap: 10px; text-align: center; padding: 44px 8px 16px; }
  .waiting :global(svg) { color: var(--accent); }
  .waiting h1 { margin-top: 6px; outline: none; }
  .text-button { margin-right: auto; min-height: 36px; color: var(--ink); text-decoration: underline; text-underline-offset: 3px; }
  .actions { flex-wrap: wrap; }
</style>
