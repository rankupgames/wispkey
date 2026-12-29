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
export const loadController = (name) => vite.ssrLoadModule(`/src/${name}.svelte.js`);
// Load both through Vite so the component and renderer share Svelte's state.
export async function loadRenderer(name) {
  const { render } = await vite.ssrLoadModule("svelte/server");
  const { default: component } = await vite.ssrLoadModule(`/src/${name}.svelte`);
  return (props) => render(component, { props }).body;
}
