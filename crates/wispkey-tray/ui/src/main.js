import { mount } from "svelte";
import App from "./App.svelte";

function openTray() {
  mount(App, { target: document.getElementById("app") });
}

if (window.__wispkeyPreload && !window.__wispkeyOpened) {
  window.addEventListener("wispkey-open", openTray, { once: true });
} else {
  openTray();
}
