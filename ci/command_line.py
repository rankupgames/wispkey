"""Process boundary for the standalone CI and packaging commands."""

from contextlib import suppress
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading


# Set for every supervised child. Nested scripts then stay under the outer deadline.
SUPERVISED = "WISPKEY_CI_SUPERVISED"


class CheckError(ValueError):
    """A fixed validation message safe to show to the caller."""


class FixtureError(RuntimeError):
    """A fixed fixture failure without process arguments or output."""


def has_repeated_option(arguments, repeatable=()):
    seen = set()
    for arg in arguments:
        if arg == "--":
            break
        if arg.startswith("--"):
            key = arg.partition("=")[0]
            if key in seen and key not in repeatable:
                return True
            seen.add(key)
    return False


def run(main, *, seconds=3600):
    # Use the trusted entry point path only. Never replay input or print an
    # exception containing subprocess arguments, customer data or credentials.
    script = Path(sys.argv[0]).resolve().relative_to(Path(__file__).resolve().parents[1])
    recovery = f"Recovery: python3 {script.as_posix()} --help"

    def expired():
        os.write(2, f"Command deadline exceeded. Check the outcome before retrying.\n{recovery}\n".encode())
        os._exit(124)

    # Individual subprocess deadlines expire first. This timer also covers
    # blocked stdin, pipes, or a filesystem call that never returns.
    timer = threading.Timer(seconds, expired)
    timer.daemon = True
    timer.start()
    try:
        if has_repeated_option(sys.argv[1:]):
            raise SystemExit("Repeated option. Supply each option once.")
        code = main() or 0
    except SystemExit as error:
        code = error.code
        if isinstance(code, str):
            print(code[:1024], file=sys.stderr)
            code = 1
    except KeyboardInterrupt:
        code = 130
    except (CheckError, FixtureError) as error:
        print(str(error), file=sys.stderr)
        code = 1
    except Exception as error:
        print(f"Command failed ({type(error).__name__}).", file=sys.stderr)
        code = 1
    finally:
        timer.cancel()
    if code:
        print(recovery, file=sys.stderr)
    raise SystemExit(code)


def stop_on_abort():
    """Treat a CI abort or closed terminal as an interrupt. Neither reaches a supervised group."""
    for name in ("SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)
        if number is not None and signal.getsignal(number) != signal.SIG_IGN:
            signal.signal(number, signal.default_int_handler)


def execute(argv, *, timeout, env=None, **options):
    """Run one step and stop its process group on a deadline or interrupt.

    A nested step stays in the outer group. Its own group would escape the outer deadline.
    """
    owns_group = os.name == "posix" and SUPERVISED not in os.environ
    child = subprocess.Popen(argv, env={**(env or os.environ), SUPERVISED: "1"},
                             start_new_session=owns_group, **options)
    try:
        return subprocess.CompletedProcess(argv, child.wait(timeout=timeout))
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        if owns_group:
            # Let the step run its own cleanup before the group is killed.
            # macOS reports a group that holds only exited processes as not permitted.
            gone = (ProcessLookupError, PermissionError)
            with suppress(*gone, subprocess.TimeoutExpired):
                os.killpg(child.pid, signal.SIGTERM)
                child.wait(timeout=5)
            with suppress(*gone):
                os.killpg(child.pid, signal.SIGKILL)
        else:
            # Nested fixtures must have time to run their TERM cleanup traps.
            with suppress(ProcessLookupError, subprocess.TimeoutExpired):
                child.terminate()
                child.wait(timeout=4)
            if child.poll() is None:
                child.kill()
        child.wait(timeout=5)
        raise


def tail(stream, label):
    """Return the last 200 lines within 64 KiB, without nested recovery commands."""
    size = stream.seek(0, os.SEEK_END)
    stream.seek(max(0, size - 65536))
    lines = stream.read(65536).splitlines(keepends=True)
    if size > 65536 or len(lines) > 200:
        print(f"Showing the last 200 lines within 64 KiB of {label}.", file=sys.stderr)
    return b"".join(line for line in lines[-200:] if not line.startswith(b"Recovery:"))


def run_shell(bash, script, arguments, seconds=3600):
    """Supervise one allowlisted shell job."""
    path = Path(script).resolve()
    relative = path.relative_to(Path(__file__).resolve().parents[1]).as_posix()
    commands = {
        "ci/release/generate-homebrew-formula.sh": "--help",
        "ci/release/package-release-asset.sh": "--help",
        "ci/release/sha256sums.sh": "--help",
        "ci/check.sh": "rust --dry-run",
        "ci/jenkins-linux.sh": "linux-rust --dry-run",
        "ci/jenkins-macos.sh": "check macos --dry-run",
        "ci/fixtures/postgres_operation_fixture.sh": "--dry-run",
    }
    if relative not in commands or Path(bash).name.lower() not in ("bash", "bash.exe"):
        raise ValueError
    # Keep stdout and diagnostics separate. Some callers capture an asset path.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        try:
            hold = relative == "ci/fixtures/postgres_operation_fixture.sh" and arguments[:1] == ["--hold"]
            code = execute([bash, str(path), *arguments], timeout=seconds,
                           stdout=None if hold else output, stderr=None if hold else errors).returncode
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
            code = 124 if isinstance(error, subprocess.TimeoutExpired) else 130
            print("Command timed out or interrupted. Check the outcome before retrying.", file=sys.stderr)
        for stream, destination in [(output, sys.stdout), (errors, sys.stderr)]:
            destination.buffer.write(tail(stream, f"{path.name} output"))
            destination.flush()
    if code:
        print(f"Recovery: bash {relative} {commands[relative]}", file=sys.stderr)
    return code


if __name__ == "__main__":
    stop_on_abort()
    try:
        if len(sys.argv) < 3:
            raise ValueError
        raise SystemExit(run_shell(sys.argv[1], sys.argv[2], sys.argv[3:]))
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit("Cannot start the check.\nRecovery: python3 ci/verify.py --help") from None
