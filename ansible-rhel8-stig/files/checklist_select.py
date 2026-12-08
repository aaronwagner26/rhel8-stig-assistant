#!/usr/bin/env python3
"""Select supported RHEL 8 findings from local STIG Viewer checklists."""

from collections import Counter
import ipaddress
import json
from pathlib import Path
import re
import sys
from xml.etree import ElementTree


MAX_CHECKLIST_BYTES = 64 * 1024 * 1024
STATUSES = {"open", "notafinding", "notapplicable", "notreviewed"}
FINDING = re.compile(r"V-\d+")
RHEL8 = re.compile(r"\b(?:red hat enterprise linux|rhel) 8\b")


def string(value):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("Expected checklist fields to contain text.")
    return value.strip()


def rhel8_benchmark(*values):
    return any(RHEL8.search(re.sub(r"[^a-z0-9]+", " ", string(value).lower()))
               for value in values)


def record(rows, ident, status):
    ident = string(ident).upper()
    if not FINDING.fullmatch(ident):
        raise ValueError("A RHEL 8 checklist row is missing its V-number. Re-export with rule IDs.")
    state = re.sub(r"[\s_-]+", "", string(status).lower())
    if state not in STATUSES:
        raise ValueError("Missing or unrecognized status for {}. Re-export with statuses.".format(ident))
    if ident in rows and rows[ident] != state:
        raise ValueError("Conflicting checklist statuses for {}.".format(ident))
    rows[ident] = state


def numbered_fields(elements, name_path, value_path):
    return {string(node.findtext(name_path)).lower(): node.findtext(value_path)
            for node in elements}


def ckl(raw):
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        text = raw.decode("utf-32")
    elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8-sig")
    if "\x00" in text or re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.I):
        raise ValueError("CKL XML must not contain DTDs, entities, or NUL bytes.")
    root = ElementTree.fromstring(text)
    if root.tag != "CHECKLIST":
        raise ValueError("Expected a STIG Viewer CHECKLIST document.")
    asset = {name: root.findtext("ASSET/" + field) for name, field in (
        ("ip_address", "HOST_IP"), ("host_name", "HOST_NAME"), ("fqdn", "HOST_FQDN")
    )}
    rows = {}
    for benchmark in root.findall("STIGS/iSTIG"):
        metadata = numbered_fields(benchmark.findall("STIG_INFO/SI_DATA"), "SID_NAME", "SID_DATA")
        known_benchmark = rhel8_benchmark(metadata.get("stig_id"), metadata.get("title"))
        for vuln in benchmark.findall("VULN"):
            fields = numbered_fields(vuln.findall("STIG_DATA"), "VULN_ATTRIBUTE", "ATTRIBUTE_DATA")
            if known_benchmark or string(fields.get("rule_ver")).upper().startswith("RHEL-08-"):
                record(rows, fields.get("vuln_num"), vuln.findtext("STATUS"))
    return asset, rows


def unique_json_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON keys in checklist or selection input.")
    return result


def cklb(raw):
    data = json.loads(raw, object_pairs_hook=unique_json_keys)
    if not isinstance(data, dict) or not isinstance(data.get("stigs"), list):
        raise ValueError("Expected a STIG Viewer CKLB document.")
    asset = data.get("target_data") or {}
    if not isinstance(asset, dict):
        raise ValueError("Invalid CKLB target_data.")
    rows = {}
    for benchmark in data["stigs"]:
        if not isinstance(benchmark, dict) or not isinstance(benchmark.get("rules"), list):
            raise ValueError("Invalid CKLB benchmark or rules.")
        known_benchmark = rhel8_benchmark(benchmark.get("stig_name"), benchmark.get("display_name"),
                                          benchmark.get("stig_id"), benchmark.get("benchmark_id"))
        for rule in benchmark["rules"]:
            if not isinstance(rule, dict):
                raise ValueError("Invalid CKLB rule.")
            if known_benchmark or string(rule.get("rule_version")).upper().startswith("RHEL-08-"):
                record(rows, rule.get("group_id"), rule.get("status"))
    return asset, rows


def read_checklist(path):
    if not path.is_file():
        raise ValueError("Checklist path must identify a regular file.")
    with path.open("rb") as handle:
        raw = handle.read(MAX_CHECKLIST_BYTES + 1)
    if len(raw) > MAX_CHECKLIST_BYTES:
        raise ValueError("Checklist exceeds the 64 MiB input limit.")
    if path.suffix.lower() in (".ckl", ".xml"):
        return ckl(raw)
    if path.suffix.lower() in (".cklb", ".json"):
        return cklb(raw)
    raise ValueError("Use a .ckl or .cklb file, or its .xml or .json equivalent.")


def canonical_ip(value):
    text = value.strip("[]")
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def check_asset(asset, label, endpoint, allow_unidentified):
    reported_ip = string(asset.get("ip_address"))
    asset_ip = canonical_ip(reported_ip)
    target_ip = canonical_ip(endpoint)
    if reported_ip and not asset_ip:
        raise ValueError("Checklist has an invalid asset IP.")
    if asset_ip and target_ip:
        if asset_ip == target_ip:
            return
        raise ValueError("Checklist asset IP does not match the inventory target.")
    asset_names = {string(asset.get(key)).lower().rstrip(".") for key in ("host_name", "fqdn")} - {""}
    target_names = {name.lower().rstrip(".") for name in (label, endpoint) if not canonical_ip(name)}
    if asset_names & target_names:
        return
    if allow_unidentified and not asset_ip and not asset_names:
        return
    raise ValueError("Cannot match the checklist asset to the inventory target. Supply matching asset metadata.")


def select(options):
    targets = options["targets"]
    single = options["single_file"]
    files = options["files"]
    configured = options["configured"]
    auto_enable = options["auto_enable_open"]
    approved = set() if auto_enable else set(options["approved"])
    if not isinstance(targets, dict) or not targets:
        raise ValueError("Checklist selection requires at least one inventory target.")
    if single and (files or len(targets) != 1):
        raise ValueError("stig_ckl_file requires exactly one target and no stig_ckl_files map.")
    if approved - configured.keys():
        raise ValueError("Unknown IDs in stig_ckl_approved_ids: {}".format(", ".join(sorted(approved - configured.keys()))))
    result = {}
    already_used = set()
    for label, endpoint in targets.items():
        try:
            candidates = {files[name] for name in (label, endpoint) if name in files}
            if not single and len(candidates) != 1:
                raise ValueError("Supply exactly one matching entry in stig_ckl_files.")
            path = Path(single or candidates.pop()).expanduser().resolve(strict=True)
            if path in already_used:
                raise ValueError("A checklist cannot select findings for more than one inventory target.")
            already_used.add(path)
            asset, rows = read_checklist(path)
            if not rows:
                raise ValueError("No RHEL 8 checklist rows with statuses were found.")
            check_asset(asset, label, endpoint, options["allow_unidentified"])
            opened = {ident for ident, state in rows.items() if state == "open"}
            matched = opened & configured.keys()
            selected = matched if auto_enable else {
                ident for ident in matched if configured[ident] or ident in approved
            }
            result[label] = {
                "selection_mode": "all_supported_open" if auto_enable else "configured_switches_and_approvals",
                "enabled": {ident: ident in selected for ident in configured},
                "selected": sorted(selected),
                "held_for_review": sorted(matched - selected),
                "unsupported_open": sorted(opened - configured.keys()),
                "status_counts": dict(Counter(rows.values())),
            }
        except (OSError, ValueError, TypeError, ElementTree.ParseError) as exc:
            raise ValueError("{}: {}".format(label, exc)) from None
    return result


if __name__ == "__main__":
    try:
        print(json.dumps(select(json.load(sys.stdin, object_pairs_hook=unique_json_keys))))
    except (KeyError, OSError, ValueError, TypeError, RecursionError) as error:
        sys.exit("Checklist selection failed: {}".format(error))
