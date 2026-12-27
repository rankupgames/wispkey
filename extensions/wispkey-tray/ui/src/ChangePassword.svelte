<script>
  let { passwordChange, busy, changePassword, navigate } = $props();
</script>

<form onsubmit={changePassword}>
  <h1>Change vault password</h1>
  <div class="password-field">
    <label for="current-password">Current password</label>
    <input id="current-password" type="password" bind:value={passwordChange.current} autocomplete="current-password" disabled={busy} />
  </div>
  <div class="password-field">
    <label for="new-password">New password</label>
    <input id="new-password" type="password" bind:value={passwordChange.next} autocomplete="new-password" required disabled={busy} />
  </div>
  <div class="password-field">
    <label for="confirm-new-password">Confirm new password</label>
    <input id="confirm-new-password" type="password" bind:value={passwordChange.confirmation} autocomplete="new-password" required disabled={busy} />
  </div>
  <div class="actions"><button type="button" disabled={busy} onclick={() => navigate("settings")}>Cancel</button><button class="primary" type="submit" disabled={busy}>Save</button></div>
</form>

<style>
  form { gap: 12px; }
  h1 { margin: 0; }
  .password-field { display: flex; flex-direction: column; gap: 6px; }
</style>
