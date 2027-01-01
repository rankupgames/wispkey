"""Offline SDK contract suite. Pass the source-built CLI as the first argument."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import wispkey_sdk as sdk

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / "examples/probe.json"
PROBE = sdk.Probe.read(CONFIG, "inventory")
REQUEST = "a529fbcf-bbd3-46f8-a9c4-5b525cd04031"


class Contract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory(prefix="wispkey-sdk-")
        cls.addClassCleanup(directory.cleanup)
        cls.temp = Path(directory.name)
        cls.client = sdk.Client(CLI)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("WISPKEY_")}
        env.update(WISPKEY_VAULT_PATH=str(cls.temp / "vault"), WISPKEY_PROTECTOR="file")
        isolate = patch.dict(os.environ, env, clear=True)
        isolate.start()
        cls.addClassCleanup(isolate.stop)
        version = subprocess.check_output([CLI, "--version"]).strip()
        if version != b"wispkey 1.0.0-dev":
            raise RuntimeError("source build required")
        result = subprocess.run(
            [CLI, "init"], env=dict(env, WISPKEY_PASSWORD=secrets.token_hex(20)),
            stdin=subprocess.DEVNULL, capture_output=True,
        )
        if result.returncode:
            raise RuntimeError("fixture initialization failed")

    def test_disposable_vault_and_unpaired_requester(self):
        self.assertEqual(self.client.status(), sdk.Status(True, False))
        with self.assertRaisesRegex(sdk.Error, "^request_unconfirmed$"):
            self.client.probe(PROBE)

    def test_reviewed_inputs(self):
        fields = json.loads(CONFIG.read_bytes())
        for key, value in [
            ("version", "v2"), ("host", "*.example.test"), ("host", "localhost:80"),
            ("host", "one.test@two.test"), ("path", "//elsewhere.test"),
            ("path", "/a/../b"), ("path", "/?token=value"), ("path", "/%2f"),
            ("method", "POST"), ("credential", "--help"), ("project", "*"),
            ("provider", "other"), ("command", "untrusted"), ("method", []),
        ]:
            with self.subTest(key=key, value=value):
                config = self.temp / "probe.json"
                config.write_text(json.dumps({**fields, key: value}), encoding="utf-8")
                with self.assertRaises(sdk.Error):
                    sdk.Probe.read(config, "inventory")
        config.write_text('{"host":"a.test","host":"b.test"}', encoding="utf-8")
        with self.assertRaisesRegex(sdk.Error, "invalid_scope"):
            sdk.Probe.read(config, "inventory")

    def test_one_submission_and_public_receipt(self):
        for outcome in ("released", "denied", "expired", "cancelled", "failed", "outcome_unknown"):
            status = 204 if outcome == "released" else None
            data = {"request_id": REQUEST, "outcome": outcome, "http_status": status}
            response = (int(status is None), json.dumps(data).encode())
            with patch.object(sdk, "_invoke", side_effect=[(0, b"wispkey 1.0.0"), response]) as call:
                self.assertEqual(self.client.probe(PROBE), sdk.Receipt(REQUEST, outcome, status))
            self.assertEqual(call.call_count, 2)
            self.assertEqual(call.call_args.args, (CLI, [
                "--format", "json", "cloud", "relay", "request", "--project", "demo",
                "--credential", "inventory-read", "--method", "head",
                "--url", "https://inventory.example.test/health",
            ]))

    def test_rejects_version_drift_and_private_diagnostics(self):
        with patch.object(sdk, "_invoke", return_value=(0, b"wispkey 2.0.0")) as call:
            with self.assertRaisesRegex(sdk.Error, "^unsupported_cli$"):
                self.client.probe(PROBE)
            self.assertEqual(call.call_count, 1)
        receipt = dict(request_id=REQUEST, outcome="released", http_status=200)
        for bad in ({"body": "private"}, {"request_id": "private"}, {"outcome": "private"},
                    {"http_status": True}, {"http_status": None}, {"outcome": "denied"}):
            response = (0, json.dumps({**receipt, **bad}).encode())
            with patch.object(sdk, "_invoke", side_effect=[(0, b"wispkey 1.0.0"), response]):
                with self.assertRaisesRegex(sdk.Error, "^invalid_response$"):
                    self.client.probe(PROBE)
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("private", 10)) as call:
            with self.assertRaisesRegex(sdk.Error, "^outcome_unknown$"):
                self.client.probe(PROBE)
            self.assertEqual(call.call_count, 1)

    def test_preview_checks_scope_without_invoking_cli(self):
        args = [str(CLI), str(CONFIG), "inventory", "--dry-run"]
        with patch.object(sdk, "_invoke") as invoke, patch("sys.stdout"), patch("sys.stderr"):
            self.assertEqual(sdk.main(args), 0)
            self.assertEqual(sdk.main(args + ["--dry-run"]), 2)
            self.assertEqual(sdk.main([*args[:2], "other", "--dry-run"]), 2)
            invoke.assert_not_called()

    def test_examples(self):
        for file, args, code in (("status", [], 0), ("probe", [CONFIG, "inventory"], 1)):
            result = subprocess.run(
                [sys.executable, "-B", ROOT / f"examples/{file}.py", CLI, *args],
                capture_output=True, env=dict(os.environ, PYTHONPATH=str(ROOT)),
            )
            self.assertEqual(result.returncode, code)
            if code:
                self.assertEqual(result.stderr.splitlines(), [b"request_unconfirmed", b"Recovery: wispkey cloud relay status"])

    def test_adapters(self):
        shell = ROOT.parent / "shell"
        bash = shutil.which("bash")
        if os.name == "nt":
            bash = Path(shutil.which("git")).parent.parent / "bin/bash.exe"
        if not bash:
            self.fail("Bash is required")
        command = '. "$1" || exit 90; wispkey_probe "$2" "$3" "$4"; code=$?; unset -f wispkey_probe; exit "$code"'
        adapters = [[bash, "--noprofile", "--norc", "-c", command, "test",
                     (shell / "wispkey.bash").as_posix(), str(CLI), str(CONFIG)]]
        powershell = shutil.which("pwsh") or shutil.which("powershell.exe")
        if powershell:
            script = self.temp / "test.ps1"
            script.write_text(
                ". $args[0]\nInvoke-WispKeyProbe $args[1] $args[2] $args[3]\n"
                "$code = $LASTEXITCODE\nRemove-Item Function:Invoke-WispKeyProbe\nexit $code\n",
                encoding="utf-8",
            )
            adapters.append([powershell, "-NoProfile", "-NonInteractive", "-File",
                             script, shell / "WispKey.ps1", CLI, CONFIG])
        elif os.name == "nt":
            self.fail("PowerShell is required on Windows")
        for adapter in adapters:
            for provider, expected in [("inventory", b"request_unconfirmed"), ("other", b"provider_mismatch")]:
                result = subprocess.run([*adapter, provider], capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr.splitlines(), [expected, b"Recovery: wispkey cloud relay status"])


if __name__ == "__main__":
    CLI = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
