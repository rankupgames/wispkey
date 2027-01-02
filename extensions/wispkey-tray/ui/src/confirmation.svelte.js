// One explicit owner action at a time. The caller owns session.begin/finish.
// A declined scan may offer a password. No other failure retries an action.
export function createConfirmation({ session, request, vault }) {
  let screen = $state(null);
  let active;
  let answer;

  const touchReady = (state) => state.touch_id_enabled === true && state.touch_id_supported === true &&
    (state.session_active === true || state.touch_id_available === true);

  function submit(value) {
    if (!answer) return;
    const resolve = answer;
    answer = undefined;
    resolve(value);
  }

  function clear() {
    active = undefined;
    screen = null;
    submit(null);
  }

  function check() {
    if (active && !active()) clear();
  }

  function sendPassword(method, params, step, secret) {
    if (step === "passphrase") {
      return request(method === "unlock" ? "unlock_passphrase" : method, { ...params, approval_passphrase: secret });
    }
    if (method === "unlock") return request(method, { password: secret });
    return request(method, { ...params, master_password: secret });
  }

  async function confirm(method, params, label, isCurrent) {
    const unlock = method === "unlock" || method === "enable_touch_id";
    const epoch = session.generation;
    const current = () => epoch === session.generation && vault()?.session_active === !unlock && isCurrent();
    if (active || !current()) return null;
    active = current;
    const live = () => active === current && current();
    const state = vault();
    const phrase = unlock ? state.passphrase_unlock_enabled : state.approval_passphrase_set;
    const context = { label: label.replace(/[\p{Cc}\p{Bidi_Control}]/gu, ""), unlock };
    const signing = method === "agent_run_decide" && params.id?.startsWith("sign-");
    let step = !signing && phrase === true ? "passphrase" : "master";
    try {
      // Enrollment already requires the master password. A second password
      // cannot replace the scan that creates the device-bound enrollment.
      if (method === "enroll_touch_id" || method === "enable_touch_id") {
        screen = { ...context, step: "touch" };
        const reply = await request(method, params);
        return live() ? reply : null;
      }
      if (touchReady(state)) {
        screen = { ...context, step: "touch", next: signing ? undefined : step };
        const reply = await request(unlock ? "unlock_touch_id" : method, params);
        if (!live()) return null;
        if (signing || reply.ok || reply.error?.code !== "touch_id_declined") return reply;
      }
      let message = "";
      while (live()) {
        screen = { ...context, step, message };
        const input = await new Promise((resolve) => { answer = resolve; });
        if (!live() || input === null) return null;
        if (step === "passphrase" && input === "useMaster") {
          step = "master";
          message = "";
          continue;
        }
        if (!input?.secret) return null;
        screen = { ...context, step: "checking" };
        const pending = sendPassword(method, params, step, input.secret);
        input.secret = "";
        const reply = await pending;
        if (!live()) return null;
        if (!unlock || reply.ok || reply.error?.code !== "unauthorized") return reply;
        message = step === "master" ? "Incorrect master password." : "Incorrect approval passphrase.";
      }
      return null;
    } finally {
      if (active === current) clear();
    }
  }

  return {
    get screen() { return screen; },
    get awaitingInput() { return !!answer; },
    get preferredUnlock() {
      const state = vault();
      if (state?.session_active !== false) return null;
      if (touchReady(state)) return "Touch ID";
      return state.passphrase_unlock_enabled === true ? "approval passphrase" : null;
    },
    confirmItem: confirm,
    unlock: () => confirm("unlock", {}, "Unlock this vault", () => true),
    setupTouchId: (method, params) => confirm(method, params, "Rest your finger on the Touch ID sensor to finish setup.", () => true),
    submit(secret) { if (secret) submit({ secret }); },
    useMaster() { if (screen?.step === "passphrase") submit("useMaster"); },
    cancel() { submit(null); },
    check, clear,
  };
}
