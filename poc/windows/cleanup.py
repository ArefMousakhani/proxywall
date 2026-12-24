"""Remove everything the experiment owns: WFP filters, the service and the firewall rule.

python cleanup.py [--filters-only] [--results DIR]
"""

import argparse
import os
import subprocess
import sys
import time
import traceback

import winapi

SERVICE = "ProxyWall"
FIREWALL_RULE = "ProxyWallPoC"


def logger(path=None):
    """A log function that writes to ``path`` (flushed at once) and to stdout when there is one."""
    stream = open(path, "a", encoding="utf-8", errors="replace") if path else None

    def log(message):
        line = "%s %s" % (time.strftime("%H:%M:%S"), message)
        for target in (stream, sys.stdout):
            if target is not None:
                try:
                    print(line, file=target, flush=True)
                except (OSError, UnicodeError):
                    pass

    return log


def command(log, args, timeout=30):
    """Run a program, log what it said and return (exit code, output). -1 means it did not finish."""
    try:
        done = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout)
        code, output = done.returncode, (done.stdout + done.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as error:
        code, output = -1, str(error)
    log("$ %s -> %s %s" % (subprocess.list2cmdline(args), code, output[:600]))
    return code, output


def wait_stopped(seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        state = winapi.service_state(SERVICE)
        if state is None or state[0] == winapi.STOPPED:
            return True
        time.sleep(0.25)
    return False


def clean(log, filters_only=False):
    """Every step runs even if an earlier one fails. True when no filter of ours is left."""
    def attempt(what, function):
        try:
            log("cleanup: %s: %s" % (what, function()))
        except Exception:
            log("cleanup: %s failed\n%s" % (what, traceback.format_exc()))

    def stop_service():
        state = winapi.service_state(SERVICE)
        if state is None:
            return "no service"
        if state[0] != winapi.STOPPED:
            try:
                winapi.service_stop(SERVICE)
            except winapi.ApiError as error:
                log("cleanup: stop: %s" % error)
            if not wait_stopped():
                command(log, ["taskkill", "/F", "/PID", str(winapi.service_state(SERVICE)[1])])
                wait_stopped()
        winapi.service_delete(SERVICE)
        return "stopped and deleted"

    # Filters first, so the network is back even if stopping the service hangs.
    attempt("remove our filters", winapi.wfp_remove)
    if not filters_only:
        attempt("service", stop_service)
        attempt("firewall rule", lambda: command(
            log, ["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + FIREWALL_RULE])[0])
        attempt("remove filters again", winapi.wfp_remove)
    try:
        left = len(winapi.wfp_filters())
    except Exception:
        log("cleanup: cannot list filters\n%s" % traceback.format_exc())
        return False
    log("cleanup: %d filters left" % left)
    return left == 0


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--filters-only", action="store_true")
    parser.add_argument("--results")
    args = parser.parse_args(argv)
    log = logger(os.path.join(args.results, "cleanup.log") if args.results else None)
    return 0 if clean(log, args.filters_only) else 1


if __name__ == "__main__":
    sys.exit(main())
