#!/usr/bin/env python3
"""Command-line interface for running selected STIG controls on one RHEL 8 host."""

import argparse
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

import auth
import platform_controls
import storage


HANDLERS = {
    "V-230243": storage.run,
    "V-230279": platform_controls.run,
    "V-230319": storage.run,
    "V-230326": storage.run,
    "V-230327": storage.run,
    "V-230503": platform_controls.run,
    "V-230524": platform_controls.run,
    "V-244528": platform_controls.run,
    "V-244531": storage.run,
    "V-244533": auth.run,
    "V-244534": auth.run,
    "V-274877": auth.run,
    "V-288831": auth.run,
}


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="rhel8-stig-bash.sh",
        description="Preview or apply one of the bundled DISA RHEL 8 STIG controls.",
        epilog="Supported IDs: " + ", ".join(sorted(HANDLERS)),
        allow_abbrev=False,
    )
    parser.add_argument("mode", choices=("check", "fix"))
    parser.add_argument("rule", metavar="V-ID", help="STIG vulnerability ID, with or without V-")
    parser.add_argument("--approve", action="store_true",
                        help="allow the selected reviewed change on this host")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                        help="color PASS and FAILED labels (default: when connected to a terminal)")
    storage.add_options(parser)
    platform_controls.add_options(parser)
    args = parser.parse_args(argv)
    args.rule = args.rule.upper()
    if args.rule.isdigit():
        args.rule = "V-" + args.rule
    if args.rule not in HANDLERS:
        parser.error("unsupported STIG ID {!r}".format(args.rule))
    if args.usb_rebuild_initramfs and args.rule != "V-230503":
        parser.error("--usb-rebuild-initramfs requires V-230503")
    if args.usbguard_policy_file and args.rule != "V-230524":
        parser.error("--usbguard-policy-file requires V-230524")
    if any((args.repairs, args.approved_groups, args.quarantine_list, args.quarantine_dir)) and (
            HANDLERS[args.rule] is not storage.run):
        parser.error("ownership and quarantine options require a filesystem finding")
    return args


class Report:
    def __init__(self, rule, color):
        self.rule = rule
        self.color = color == "always" or (
            color == "auto" and sys.stdout.isatty() and "NO_COLOR" not in os.environ
            and os.environ.get("TERM") != "dumb")
        self.count = 0
        self.failed = False

    def __call__(self, ok, message):
        self.failed = self.failed or not ok
        label = "PASS" if ok else "FAILED"
        if self.color:
            label = "\033[1;{}m{}\033[0m".format(32 if ok else 31, label)
        for line in str(message).split("\n"):
            # Keep paths and command diagnostics from adding terminal escape sequences.
            line = re.sub(r"[\x00-\x1f\x7f-\x9f]", lambda match: repr(match[0])[1:-1], line)
            print("{} {} {}".format(label, self.rule, line), flush=True)
            self.count += 1


def rhel_version():
    release = {}
    for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
        name, separator, value = line.partition("=")
        if separator and name in ("ID", "VERSION_ID"):
            fields = shlex.split(value)
            if len(fields) == 1:
                release[name] = fields[0]
    version = release.get("VERSION_ID", "")
    if release.get("ID") != "rhel" or not re.fullmatch(r"8(?:\.\d+)*", version):
        raise RuntimeError("This command requires Red Hat Enterprise Linux 8.")
    return version


@contextmanager
def fix_lock():
    descriptor = os.open("/run/rhel8-stig-bash.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another Bash STIG fix is still running on this host.")
        yield
    finally:
        os.close(descriptor)


def main(argv=None):
    args = parse_args(argv)
    report = Report(args.rule, args.color)
    try:
        if os.geteuid() != 0:
            raise RuntimeError("Run with sudo or from a root shell so every check can read its targets.")
        args.version = rhel_version()
    except (OSError, ValueError, RuntimeError) as error:
        report(False, error)
        return 2

    try:
        handler = HANDLERS[args.rule]
        if args.mode == "fix" and args.approve:
            with fix_lock():
                handler(args.rule, args, report)
        else:
            handler(args.rule, args, report)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        report(False, error)
    except KeyboardInterrupt:
        report(False, "Interrupted. Run the check again to see the current state.")
        return 130
    if not report.count:
        report(False, "The command did not return enough evidence to determine the result.")
    return int(report.failed)
