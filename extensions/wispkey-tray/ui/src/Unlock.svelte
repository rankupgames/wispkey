<script>
  import Icon from "./Icon.svelte";
  let { cancelSetup, vault, fields, preferredUnlock, message, busy, unlockVault, submitUnlock } = $props();
</script>

<form class="vault-form" onsubmit={unlockVault}>
  {#if vault.initialized && !cancelSetup && preferredUnlock}
    <button class="primary" type="button" disabled={busy} onclick={() => submitUnlock("preferred")}>Unlock with {preferredUnlock}</button>
  {/if}
  <label for="master-password">Master password</label>
  <div class="password-input" class:invalid={!!message}>
    <input id="master-password" type={fields.revealPassword ? "text" : "password"} bind:value={fields.password} autocomplete={vault.initialized ? "current-password" : "new-password"} required disabled={busy} />
    <button type="button" class="icon-button reveal" aria-label={fields.revealPassword ? "Hide password" : "Show password"} aria-pressed={fields.revealPassword} onclick={() => (fields.revealPassword = !fields.revealPassword)}><Icon name="eye" /></button>
    {#if vault.initialized && !cancelSetup}<button class="primary inline-unlock" type="submit" disabled={busy}>Unlock</button>{/if}
  </div>
  {#if message}<p class="error-text" role="alert">{message}</p>{/if}
  {#if !vault.initialized}
    <label for="confirm-password">Confirm password</label><input id="confirm-password" type="password" bind:value={fields.confirmation} autocomplete="new-password" required disabled={busy} />
    <p class="muted">A lost master password cannot be reset.</p>
    <div class="actions"><button class="primary" type="submit" disabled={busy}>Create vault</button></div>
  {:else if cancelSetup}
    <div class="actions"><button type="button" disabled={busy} onclick={cancelSetup}>Cancel</button><button class="primary" type="submit" disabled={busy}>Enable Touch ID</button></div>
  {:else if !vault.touch_id_enabled}
    {#if vault.touch_id_available}
      <label class="check remember"><input type="checkbox" role="switch" bind:checked={fields.touchId} disabled={busy || fields.remember} /><span>Enable Touch ID</span></label>
    {/if}
    <label class="check remember"><input type="checkbox" role="switch" bind:checked={fields.remember} disabled={busy || fields.touchId} /><span>Remember this device</span></label>
  {/if}
</form>
