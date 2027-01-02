"""WispKey SDK v1. Local status and mediated HTTPS probes only."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

__version__ = "1.0.0"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_OUTCOMES = {"released", "denied", "cancelled", "failed", "expired", "outcome_unknown"}


class Error(Exception):
    """A fixed, public error code. Never includes CLI output or configuration."""


def _unique(pairs: list[tuple[str, object]]) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


@dataclass(frozen=True)
class Probe:
    """One reviewed provider and destination. No request body or custom headers."""

    provider: str
    project: str
    credential: str
    host: str
    path: str
    method: str

    def __post_init__(self) -> None:
        names = (self.provider, self.project, self.credential)
        if (
            any(type(v) is not str for v in (*names, self.host, self.path, self.method))
            or not all(_NAME.fullmatch(n) for n in names)
            or not (1 < len(self.host) <= 253 and "." in self.host)
            or not all(_LABEL.fullmatch(label) for label in self.host.split("."))
            or not self.host.split(".")[-1].isalpha()
            or not re.fullmatch(r"/[a-zA-Z0-9._~/-]{0,1023}", self.path)
            or "//" in self.path
            or any(part in (".", "..") for part in self.path.split("/"))
            or self.method not in ("GET", "HEAD")
        ):
            raise Error("invalid_scope")

    @classmethod
    def read(cls, config: Path, provider: str) -> Probe:
        try:
            with config.open("rb") as stream:
                raw = stream.read(8193)
            if len(raw) > 8192:
                raise ValueError
            fields = json.loads(raw, object_pairs_hook=_unique)
            if type(fields) is not dict or fields.pop("version", None) != "v1":
                raise Error("unsupported_contract")
            probe = cls(**fields)
        except (TypeError, ValueError, OSError, RecursionError):
            raise Error("invalid_scope") from None
        if probe.provider != provider:
            raise Error("provider_mismatch")
        return probe


@dataclass(frozen=True)
class Status:
    session_active: bool
    proxy_running: bool


@dataclass(frozen=True)
class Receipt:
    request_id: str
    outcome: str
    http_status: int | None


def _invoke(cli: Path, args: list[str]) -> tuple[int, bytes]:
    try:
        result = subprocess.run(
            [str(cli), *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=300 if "relay" in args else 15,
            check=False, shell=False,
        )
    except subprocess.TimeoutExpired:
        raise Error("outcome_unknown") from None
    except (OSError, ValueError):
        raise Error("cli_unavailable") from None
    if len(result.stdout) > 65536:
        raise Error("invalid_response")
    return result.returncode, result.stdout


@dataclass(frozen=True)
class Client:
    """Bind to an absolute, operator-selected WispKey CLI executable."""

    cli: Path

    def _check_path(self) -> None:
        executable = "wispkey.exe" if os.name == "nt" else "wispkey"
        if not self.cli.is_absolute() or self.cli.name != executable:
            raise Error("invalid_cli")

    def _request(self, args: list[str]) -> tuple[int, dict]:
        self._check_path()
        code, version = _invoke(self.cli, ["--version"])
        if code or version.strip() not in (b"wispkey 1.0.0", b"wispkey 1.0.0-dev"):
            raise Error("unsupported_cli")
        code, output = _invoke(self.cli, ["--format", "json", *args])
        if code != 0 and not output:
            raise Error("request_unconfirmed")
        try:
            data = json.loads(output, object_pairs_hook=_unique)
        except (ValueError, RecursionError):
            raise Error("invalid_response") from None
        if type(data) is not dict:
            raise Error("invalid_response")
        return code, data

    def status(self) -> Status:
        code, data = self._request(["status"])
        if code or any(type(data.get(k)) is not bool for k in ("session_active", "proxy_running")):
            raise Error("invalid_response")
        return Status(data["session_active"], data["proxy_running"])

    def probe(self, scope: Probe) -> Receipt:
        """Submit once via the enrolled requester. Never auto-retry."""
        if type(scope) is not Probe:
            raise Error("invalid_scope")
        code, data = self._request([
            "cloud", "relay", "request", "--project", scope.project,
            "--credential", scope.credential, "--method", scope.method.lower(),
            "--url", f"https://{scope.host}{scope.path}",
        ])
        if set(data) != {"request_id", "outcome", "http_status"}:
            raise Error("invalid_response")
        receipt = Receipt(**data)
        outcome, status = receipt.outcome, receipt.http_status
        try:
            request_id = uuid.UUID(str(receipt.request_id))
        except ValueError:
            raise Error("invalid_response") from None
        if (
            not request_id.int or str(request_id) != receipt.request_id
            or type(outcome) is not str or outcome not in _OUTCOMES
            or code != (0 if outcome == "released" else 1)
            or (status is not None and (type(status) is not int or not 100 <= status <= 599))
            or (outcome == "released" and status is None)
        ):
            raise Error("invalid_response")
        return receipt


def main(args: list[str], *, example=False) -> int:
    preview = args[-1:] == ["--dry-run"]
    if preview:
        args = args[:-1]
    if len(args) != 3 or any(arg.startswith("-") for arg in args):
        print("expected CLI CONFIG PROVIDER [--dry-run]\nRecovery: wispkey cloud relay request --help", file=sys.stderr)
        return 2
    try:
        client = Client(Path(args[0]))
        client._check_path()
        scope = Probe.read(Path(args[1]), args[2])
        if preview:
            print(json.dumps({"dry_run": True, "executed": False, "method": scope.method}))
            return 0
        receipt = client.probe(scope)
    except Error as error:
        print(f"{error}\nRecovery: wispkey cloud relay status", file=sys.stderr)
        return 1 if example else 2
    if example:
        print(receipt.request_id, receipt.outcome, receipt.http_status)
    else:
        print(json.dumps(asdict(receipt)))
    if receipt.outcome != "released" or (example and not 200 <= receipt.http_status < 300):
        print("Recovery: wispkey cloud relay status", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
