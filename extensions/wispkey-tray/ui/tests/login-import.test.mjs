import assert from "node:assert/strict";
import { test } from "node:test";
import { createSession, loadController } from "./controllers.mjs";

const { createIntake } = await loadController("intake");

test("login exports require explicit selection, unique names and destination review", async () => {
  const rows = [1, 2].map((id) => ({
    id: String(id), key: "Inventory", name: "Inventory", type: "website_login", source: `Record ${id}`,
    environment: "personal", hosts: ["https://inventory.example.test"], tokenizable: false,
    needs_hosts: false, conflict: false, conflict_status: "new",
  }));
  const navigation = {};
  const saved = [];
  const request = async (method, params) => {
    if (method === "import_preview") {
      return { ok: true, result: { plan_id: "plan", items: rows, logins: { records: 3, skipped: 1 } } };
    }
    assert.equal(method, "import_commit");
    saved.push(params);
    return { ok: true, result: { imported: 1, skipped: 2, reused: 0, files: [] } };
  };
  const session = createSession({ request, cancelPending() {} });
  const intake = createIntake({ session, request, feedback: {}, fail: assert.fail, isUnlocked: () => true, navigation });
  intake.project = "default";
  await intake.previewImport({ paths: ["logins.csv"] });
  assert.equal(navigation.view, "review");
  assert.equal(intake.selectedItems.length, 0);
  const submit = () => intake.commitImport({ preventDefault() {} });
  intake.importItems[0].selected = true;
  await submit();
  assert.equal(saved.length, 0);
  intake.destinationConfirmed = true;
  intake.importItems[1].selected = true;
  await submit();
  assert.equal(saved.length, 0);
  intake.importItems[1].selected = false;
  intake.rewriteHttp = true;
  await submit();
  assert.equal(saved.length, 1);
  assert.equal(saved[0].rewrite_http, false);
  assert.deepEqual(saved[0].items.map((row) => row.hosts), [[], []]);
  assert.equal(navigation.view, "import_done");
  assert.equal(intake.outcome.skipped, 2);
});
