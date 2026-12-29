// The renderer receives metadata only. Native clipboard and file access stay in the host.
const pending = {};
let nextRequestId = 0;
const MAX_RENDERER_BYTES = 1024 * 1024;
const REQUEST_TIMEOUT_MS = 30000;
// The owner queue can take 29 seconds and owner IPC can take 30 more.
const RING_DISPATCH_TIMEOUT_MS = 65000;
const timedOut = { ok: false, error: { code: "timeout", message: "The operation timed out. Check its result before retrying." } };
const unavailable = { ok: false, error: { code: "unavailable", message: "IPC unavailable" } };

window.__wispkeyResolve = (id, response) => pending[id]?.finish(response);
window.__wispkeyProgress = (id, phase) => pending[id]?.progress(phase);

export function request(method, params = {}) {
  return new Promise((resolve) => {
    // Requests and their replies belong to this webview instance.
    const id = String(++nextRequestId);
    const nativePrompt = method === "change_access_ring" || method === "critical_secret";
    let phase = "waiting";
    const finish = (response) => {
      if (!pending[id]) return;
      clearTimeout(timer);
      delete pending[id];
      if (response?.ok === true && response.result && typeof response.result === "object") {
        resolve(response);
      } else if (response?.ok === false) {
        resolve({ ok: false, error: { code: typeof response.error?.code === "string" ? response.error.code : "unavailable", message: typeof response.error?.message === "string" ? response.error.message : "The operation failed" } });
      } else {
        resolve({ ok: false, error: { code: "invalid_response", message: "Invalid owner response" } });
      }
    };
    let timer = setTimeout(() => finish(timedOut), REQUEST_TIMEOUT_MS);
    const acceptBy = Date.now() + REQUEST_TIMEOUT_MS;
    const progress = (next) => {
      if (!nativePrompt) return;
      if (phase === "waiting" && next === "prompt") {
        if (Date.now() >= acceptBy) {
          finish(timedOut);
          return;
        }
        clearTimeout(timer);
        phase = "prompt";
      } else if (phase === "prompt" && next === "dispatch") {
        phase = "dispatch";
        timer = setTimeout(() => finish(timedOut), RING_DISPATCH_TIMEOUT_MS);
      }
    };
    pending[id] = { finish, progress };
    if (typeof window.ipc?.postMessage !== "function") {
      finish(unavailable);
      return;
    }
    Promise.resolve().then(() => {
      if (!pending[id]) return;
      const body = JSON.stringify({ id, method, params, accept_by: nativePrompt ? acceptBy : undefined });
      if (new TextEncoder().encode(body).byteLength > MAX_RENDERER_BYTES) {
        finish({ ok: false, error: { code: "limit_exceeded", message: "Request exceeds the desktop size limit" } });
        return;
      }
      return window.ipc.postMessage(body);
    }).then(undefined, () => finish(unavailable));
  });
}

export function cancelPending() {
  Object.values(pending).forEach(({ finish }) => finish(unavailable));
}
