import { mkdir, copyFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.dirname(fileURLToPath(import.meta.url));
const icons = Object.fromEntries([16, 32, 48, 128].map(size => [size, `icons/icon-${size}.png`]));
for (const family of ["chromium", "firefox"]) {
  const out = path.join(root, "dist", family);
  await mkdir(out, { recursive: true });
  for (const file of ["background.js", "flow.js", "popup.js", "popup.html", "popup.css"]) {
    await copyFile(path.join(root, "src", file), path.join(out, file));
  }
  await mkdir(path.join(out, "icons"), { recursive: true });
  for (const file of Object.values(icons)) {
    await copyFile(path.join(root, "src", file), path.join(out, file));
  }
  await copyFile(path.join(root, "../../branding/wispkey-logo.svg"), path.join(out, "icons/wispkey-logo.svg"));
  const manifest = {
    manifest_version: 3,
    name: "WispKey local login handoff",
    version: "0.4.0",
    description: "Approve one-time login fills in a separate human-controlled browser profile.",
    permissions: ["nativeMessaging", "activeTab", "scripting"],
    icons,
    action: { default_popup: "popup.html", default_title: "WispKey login requests", default_icon: { 16: icons[16], 32: icons[32] } },
    ...(family === "chromium"
      ? { minimum_chrome_version: "106", background: { service_worker: "background.js" } }
      : {
          background: { scripts: ["flow.js", "background.js"] },
          browser_specific_settings: { gecko: { id: "browser-handoff@wispkey.local", strict_min_version: "128.0", data_collection_permissions: { required: ["none"] } } },
        }),
  };
  await writeFile(path.join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
}
