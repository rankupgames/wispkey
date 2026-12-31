"""Run the installed WispKey requester in Dot's own persistent profile."""

import argparse
from itertools import takewhile
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID


def terminal_state(result):
    """Only an outcome the CLI verified as denied is a denial. Anything else is unknown."""
    if result.returncode == 0:
        return "completed"
    try:
        report = json.loads(result.stdout)
    except ValueError:
        return "unconfirmed"
    denied = isinstance(report, dict) and report.get("outcome") == "denied"
    return "denied" if denied else "unconfirmed"


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--offer", help="Offer one named action to a hosted OAuth client")
    parser.add_argument("--client-id", help="Exact OAuth client ID for --offer. Omit it for Dot")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "list", "proxy-status", "serve"):
        commands.add_parser(name)
    commands.choices["list"].add_argument("--offset", type=int, default=0)
    commands.choices["list"].add_argument("--limit", type=int, default=50)
    for name in ("enroll", "renew"):
        commands.add_parser(name).add_argument("invite")
    http = commands.add_parser("http")
    http.add_argument("method", choices=("get", "head"))
    http.add_argument("credential")
    http.add_argument("url")
    for name in ("exec", "upload", "download"):
        operation = commands.add_parser(name)
        operation.add_argument("credential")
        operation.add_argument("operation")
    offer = commands.add_parser("import")
    offer.add_argument("file")
    offer.add_argument("keys", nargs="+")
    for subcommand in commands.choices.values():
        subcommand.allow_abbrev = False
        subcommand.add_argument("--dry-run", action="store_true")
    options = [arg.partition("=")[0] for arg in takewhile("--".__ne__, sys.argv[1:])
               if arg.startswith("--")]
    if len(options) != len(set(options)):
        parser.error("Repeated option")
    args = parser.parse_args()

    profile = Path.home() / ".wispkey-dot"
    if profile.is_symlink() or profile.resolve() != profile.parent.resolve() / profile.name:
        parser.error("Dot needs a dedicated profile without links")
    env = dict(os.environ, WISPKEY_VAULT_PATH=str(profile))
    for key in ("WISPKEY_PROJECT", "WISPKEY_PASSWORD"):
        env.pop(key, None)

    def run(*arguments, **options):
        timeout = None if arguments[0] == "serve" else 370
        return subprocess.run(["wispkey", *arguments], env=env, check=True, timeout=timeout, **options)

    relay = ("cloud", "relay")
    command = args.command
    if args.offer is not None and (not args.offer or command not in
                                    ("import", "exec", "upload", "download", "http")):
        parser.error("Only a fixed relay request can be offered")
    if args.client_id is not None and (not args.client_id or args.offer is None):
        parser.error("--client-id needs a value and --offer")
    if command == "list" and not (0 <= args.offset < 2**64 and 1 <= args.limit <= 1000):
        parser.error("Use a nonnegative offset and a limit from 1 to 1000")
    if args.dry_run:
        print(json.dumps({"command": command, "executed": False, "dry_run": True}))
        return
    if command in ("enroll", "renew"):
        profile.mkdir(mode=0o700, exist_ok=True)
        flags = ["--renew"] if command == "renew" else []
        run(*relay, "enroll", "--invite-file", args.invite, "--label", "Dot", *flags)
        return
    status = json.loads(run("--format", "json", *relay, "status", stdout=subprocess.PIPE).stdout)
    project = status.get("headless_enrollment_project")
    if not isinstance(project, str) or not project.strip():
        parser.error("Dot has no saved project enrollment")
    def submit(*arguments):
        # An offer needs the JSON outcome to tell a denial from an unknown result.
        if args.offer is not None or command == "http":
            arguments = ("--format", "json", *arguments)
        if args.offer is None:
            run(*arguments)
            return
        # The branch CLI signs tickets. The installed CLI handles relay operations.
        signer = os.environ.get("WISPKEY_DOT_CLI", "wispkey")
        if "WISPKEY_DOT_CLI" in os.environ and not Path(signer).is_absolute():
            parser.error("WISPKEY_DOT_CLI must be an absolute executable path")
        client = [] if args.client_id is None else ["--client-id", args.client_id]
        claim = subprocess.run([signer, *relay, "dot-offer", args.offer, *client], env=env,
                               stdout=subprocess.PIPE, check=True, timeout=60)
        ticket = str(UUID(json.loads(claim.stdout)["id"]))
        try:
            result = subprocess.run(["wispkey", *arguments], env=env, stdout=subprocess.PIPE,
                                    check=False, timeout=370)
        except subprocess.TimeoutExpired:
            result = subprocess.CompletedProcess(arguments, 124, b'{"outcome":"unconfirmed"}\n')
        # A closed output pipe must not lose the hosted result, and a failed finish must not hide the request ID.
        try:
            subprocess.run([signer, *relay, "dot-finish", ticket, terminal_state(result)], env=env, check=True, timeout=60)
        finally:
            sys.stdout.buffer.write(result.stdout)
            sys.stdout.buffer.flush()
        result.check_returncode()

    if command == "status":
        print(json.dumps({"project": project, "device": "Dot"}))
    elif command == "list":
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "wispkey_relay_list", "arguments": {"offset": args.offset, "limit": args.limit}}}
        reply = run("mcp", "serve", "--relay", input=(json.dumps(request) + "\n").encode(),
                    stdout=subprocess.PIPE)
        result = json.loads(reply.stdout)["result"]
        print(result["content"][0]["text"])
        if result.get("isError"):
            sys.exit(1)
    elif command == "proxy-status":
        run("proxy", "status")
    elif command == "serve":
        run("serve", "--relay", "--random-port")
    elif command == "import":
        keys = [item for key in args.keys for item in ("--key", key)]
        submit(*relay, "import", "--env-file", args.file, *keys)
    elif command == "http":
        submit(*relay, "request", "--project", project, "--credential", args.credential,
            "--method", args.method, "--url", args.url)
    else:
        submit("ssh", command, args.operation, "--project", project, "--credential", args.credential)


if __name__ == "__main__":
    try:
        main()
    except SystemExit as error:
        if error.code:
            print("Recovery: python3 Plugin/skills/codex/wispkey/scripts/dot.py --help",file=sys.stderr)
        raise
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        # Subprocess exceptions can include the caller's entire argument list.
        raise SystemExit(f"{type(error).__name__}\nRecovery: python3 Plugin/skills/codex/wispkey/scripts/dot.py status") from None
