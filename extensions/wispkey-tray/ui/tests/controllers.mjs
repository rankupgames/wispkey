// Compile the state modules for Node without a webview, DOM or native bridge.
import { after } from "node:test";
import { fileURLToPath } from "node:url";
import { createServer } from "vite";

const vite = await createServer({
  root: fileURLToPath(new URL("..", import.meta.url)),
  appType: "custom",
  server: { middlewareMode: true, hmr: false, ws: false, watch: null },
  optimizeDeps: { noDiscovery: true },
});
after(() => vite.close());
export const { createSession } = await vite.ssrLoadModule("/src/session.svelte.js");
export const loadView = async name => (await vite.ssrLoadModule(`/src/${name}.svelte`)).default;
export const { render } = await vite.ssrLoadModule("svelte/server");
export const loadController = (name) => vite.ssrLoadModule(`/src/${name}.svelte.js`);
