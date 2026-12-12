<script>
  import Icon from "./Icon.svelte";
  let { setup = false, vault, fields, message, busy, unlockVault, submitUnlock } = $props();
</script>

<form class="vault-form" onsubmit={unlockVault}>
  {#if vault.initialized && vault.touch_id_enabled && vault.touch_id_available}
    <button class="primary" type="button" disabled={busy} onclick={() => submitUnlock("unlock_touch_id")}>Unlock with Touch ID</button>
  {/if}
  <label for="master-password">Master password</label>
  <div class="password-input" class:invalid={!!message}>
    <input id="master-password" type={fields.revealPassword ? "text" : "password"} bind:value={fields.password} autocomplete={vault.initialized ? "current-password" : "new-password"} required disabled={busy} />
    <button type="button" class="icon-button reveal" aria-label={fields.revealPassword ? "Hide password" : "Show password"} aria-pressed={fields.revealPassword} onclick={() => (fields.revealPassword = !fields.revealPassword)}><Icon name="eye" /></button>
    {#if vault.initialized}<button class="primary inline-unlock" type="submit" disabled={busy}>{setup ? "Enable Touch ID" : "Unlock"}</button>{/if}
  </div>
  {#if message}<p class="error-text" role="alert">{message}</p>{/if}
  {#if !vault.initialized}
    <label for="confirm-password">Confirm password</label><input id="confirm-password" type="password" bind:value={fields.confirmation} autocomplete="new-password" required disabled={busy} />
    <p class="muted">A lost master password cannot be reset.</p>
    <button class="primary" type="submit" disabled={busy}>Create vault</button>
  {:else if !setup && !vault.touch_id_enabled}
    {#if vault.touch_id_available}
      <label class="check remember"><input type="checkbox" role="switch" bind:checked={fields.touchId} disabled={busy || fields.remember} /><span>Enable Touch ID</span></label>
    {/if}
    <label class="check remember"><input type="checkbox" role="switch" bind:checked={fields.remember} disabled={busy || fields.touchId} /><span>Remember this device</span></label>
  {/if}
</form>
