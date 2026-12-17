#!/usr/bin/env python3
"""Select supported RHEL 8 findings from local STIG Viewer checklists."""

from collections import Counter, defaultdict, namedtuple
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
from xml.etree import ElementTree


MAX_CHECKLIST_BYTES = 64 * 1024 * 1024
STATUSES = {"open", "notafinding", "notapplicable", "notreviewed"}
SEVERITY_CATEGORIES = {"high": "CAT I", "medium": "CAT II", "low": "CAT III"}
CATEGORY_TAGS = {"CAT I": "cat1", "CAT II": "cat2", "CAT III": "cat3"}
FINDING = re.compile(r"V-\d+")
RHEL8 = re.compile(r"\b(?:red hat enterprise linux|rhel) 8\b")
ChecklistFileIdentity = namedtuple("ChecklistFileIdentity", "device inode size modified_ns")


def string(value):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("Expected checklist fields to contain text.")
    return value.strip()


def rhel8_benchmark(*values):
    return any(RHEL8.search(re.sub(r"[^a-z0-9]+", " ", string(value).lower()))
               for value in values)


def display_title(value):
    if not isinstance(value, str) or any(marker in value for marker in ("{{", "{%", "{#")):
        return ""
    title = " ".join("".join(char if char.isprintable() else " " for char in value).split())
    if len(title) > 120:
        return title[:117].rstrip() + "..."
    return title


def record(rows, ident, status, title, severity):
    ident = string(ident).upper()
    if not FINDING.fullmatch(ident):
        raise ValueError("A RHEL 8 checklist row is missing its V-number. Re-export with rule IDs.")
    state = re.sub(r"[\s_-]+", "", string(status).lower())
    if state not in STATUSES:
        raise ValueError("Missing or unrecognized status for {}. Re-export with statuses.".format(ident))
    previous_state, previous_title, categories = rows.get(ident, (state, "", set()))
    if previous_state != state:
        raise ValueError("Conflicting checklist statuses for {}.".format(ident))
    if state == "open" and isinstance(severity, str):
        category = SEVERITY_CATEGORIES.get(severity.strip().lower())
        if category:
            categories.add(category)
    rows[ident] = (state, previous_title or (display_title(title) if state == "open" else ""), categories)


def numbered_fields(elements, name_path, value_path):
    return {string(node.findtext(name_path)).lower(): node.findtext(value_path)
            for node in elements}


def parse_ckl(raw):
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
    return root


def ckl_asset(root):
    return {name: root.findtext("ASSET/" + field) for name, field in (
        ("ip_address", "HOST_IP"), ("host_name", "HOST_NAME"), ("fqdn", "HOST_FQDN")
    )}


def ckl_benchmarks(root):
    for benchmark in root.findall("STIGS/iSTIG"):
        metadata = numbered_fields(benchmark.findall("STIG_INFO/SI_DATA"), "SID_NAME", "SID_DATA")
        yield rhel8_benchmark(metadata.get("stig_id"), metadata.get("title")), benchmark.findall("VULN")


def ckl_rule_fields(vuln):
    return numbered_fields(vuln.findall("STIG_DATA"), "VULN_ATTRIBUTE", "ATTRIBUTE_DATA")


def ckl_rows(root, folder=False):
    rows = {}
    for known_benchmark, vulns in ckl_benchmarks(root):
        if folder and known_benchmark and not vulns:
            raise ValueError("A RHEL 8 benchmark has no checklist rows.")
        for vuln in vulns:
            fields = ckl_rule_fields(vuln)
            if known_benchmark or string(fields.get("rule_ver")).upper().startswith("RHEL-08-"):
                if folder and len(vuln.findall("STATUS")) > 1:
                    raise ValueError("A RHEL 8 checklist row has duplicate status fields.")
                record(rows, fields.get("vuln_num"), vuln.findtext("STATUS"),
                       fields.get("rule_title"), fields.get("severity"))
    return rows


def ckl(raw):
    root = parse_ckl(raw)
    return ckl_asset(root), ckl_rows(root)


def unique_json_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON keys in checklist or selection input.")
    return result


class FolderJSONObject(dict):
    """Defer duplicate-key validation until a document and its RHEL data are selected."""
    def __init__(self, pairs):
        super().__init__()
        self.repeated_fields = {}
        for key, value in pairs:
            if key in self:
                self.repeated_fields.setdefault(key, [self[key]]).append(value)
            self[key] = value


def field_values(data, key):
    if isinstance(data, FolderJSONObject) and key in data.repeated_fields:
        return data.repeated_fields[key]
    return (data.get(key),)


def require_unique(value):
    if isinstance(value, FolderJSONObject) and value.repeated_fields:
        raise ValueError("Duplicate JSON keys in the selected checklist or its RHEL 8 rules.")


def cklb_asset(data):
    asset = data.get("target_data") or {}
    if not isinstance(asset, dict):
        raise ValueError("Invalid CKLB target_data.")
    return asset


def cklb_known(benchmark, folder=False):
    fields = ("stig_name", "display_name", "stig_id", "benchmark_id")
    if not folder:
        return rhel8_benchmark(*(benchmark.get(field) for field in fields))
    return rhel8_benchmark(*(value for field in fields for value in field_values(benchmark, field)
                             if isinstance(value, str)))


def cklb_rhel_rule(rule, folder=False):
    if not folder:
        return string(rule.get("rule_version")).upper().startswith("RHEL-08-")
    return isinstance(rule, dict) and any(isinstance(value, str) and value.strip().upper().startswith("RHEL-08-")
                                          for value in field_values(rule, "rule_version"))


def cklb_benchmarks(data):
    benchmarks = data.get("stigs")
    if not isinstance(benchmarks, list):
        raise ValueError("Expected a STIG Viewer CKLB document with a list of benchmarks.")
    return benchmarks


def cklb_rows(data, folder=False):
    rows = {}
    for benchmark in cklb_benchmarks(data):
        if not isinstance(benchmark, dict):
            raise ValueError("Invalid CKLB benchmark or rules.")
        rules = benchmark.get("rules")
        known_benchmark = cklb_known(benchmark, folder)
        if folder:
            if not known_benchmark and (not isinstance(rules, list) or not any(
                    cklb_rhel_rule(rule, folder=True) for rule in rules)):
                continue
            require_unique(benchmark)
            if known_benchmark and rules == []:
                raise ValueError("A RHEL 8 benchmark has no checklist rows.")
        if not isinstance(rules, list):
            raise ValueError("Invalid CKLB benchmark or rules.")
        for rule in rules:
            if not isinstance(rule, dict):
                if folder and not known_benchmark:
                    continue
                raise ValueError("Invalid CKLB rule.")
            if known_benchmark or cklb_rhel_rule(rule, folder):
                require_unique(rule)
                record(rows, rule.get("group_id"), rule.get("status"), rule.get("rule_title"), rule.get("severity"))
    return rows


def cklb(raw):
    data = json.loads(raw, object_pairs_hook=unique_json_keys)
    if not isinstance(data, dict) or not isinstance(data.get("stigs"), list):
        raise ValueError("Expected a STIG Viewer CKLB document.")
    return cklb_asset(data), cklb_rows(data)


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


def file_identity(metadata):
    return ChecklistFileIdentity(metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns)


def read_folder_document(path):
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("Expected a regular checklist file.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(str(path), flags)
    with os.fdopen(descriptor, "rb") as handle:
        identity = file_identity(metadata)
        if identity != file_identity(os.fstat(handle.fileno())):
            raise ValueError("Checklist changed before it could be read.")
        raw = handle.read(MAX_CHECKLIST_BYTES + 1)
        if identity != file_identity(os.fstat(handle.fileno())):
            raise ValueError("Checklist changed while it was being read.")
    if len(raw) > MAX_CHECKLIST_BYTES:
        raise ValueError("Checklist exceeds the 64 MiB input limit.")
    if path.suffix.lower() == ".ckl":
        root = parse_ckl(raw)
        return root, [ckl_asset(root)], identity
    data = json.loads(raw, object_pairs_hook=FolderJSONObject)
    if not isinstance(data, dict):
        raise ValueError("Expected a STIG Viewer CKLB document.")
    assets = [value for value in field_values(data, "target_data") if isinstance(value, dict)]
    if not assets and not isinstance(data.get("stigs"), list):
        raise ValueError("Expected a STIG Viewer CKLB document with asset data or benchmarks.")
    return data, assets or [cklb_asset(data)], identity


def has_rhel8(document):
    if isinstance(document, ElementTree.Element):
        return any(known or any(string(ckl_rule_fields(vuln).get("rule_ver")).upper().startswith("RHEL-08-")
                                for vuln in vulns)
                   for known, vulns in ckl_benchmarks(document))
    sources = [value for value in field_values(document, "stigs") if isinstance(value, list)]
    if not sources:
        cklb_benchmarks(document)
    for benchmarks in sources:
        for benchmark in benchmarks:
            if not isinstance(benchmark, dict):
                continue
            if cklb_known(benchmark, folder=True):
                return True
            for rules in field_values(benchmark, "rules"):
                if isinstance(rules, list) and any(cklb_rhel_rule(rule, folder=True) for rule in rules):
                    return True
    return False


def dns_name(name):
    return name.rstrip(".").casefold()


def folder_asset_identity(asset):
    reported = [value.strip() if isinstance(value, str) else value for value in field_values(asset, "ip_address")]
    parsed = [canonical_ip(value) if isinstance(value, str) else None for value in reported]
    addresses = {value for value in parsed if value is not None}
    names = {dns_name(value.strip()) for key in ("host_name", "fqdn") for value in field_values(asset, key)
             if isinstance(value, str)}
    return addresses, names - {""}, any(value and address is None for value, address in zip(reported, parsed))


def target_identity(label, endpoint):
    endpoint = string(endpoint)
    names = {dns_name(name) for name in (label, endpoint) if not canonical_ip(name)}
    return canonical_ip(endpoint) or canonical_ip(label), names - {""}


def asset_rank(asset_ips, asset_names, target):
    target_ip, target_names = target
    if asset_ips and target_ip is not None:
        return 2 if target_ip in asset_ips else 0
    return 1 if asset_names & target_names else 0


def finding_selection(rows, configured, auto_enable, approved):
    opened = {ident for ident, (state, _, _) in rows.items() if state == "open"}
    supported_open = opened & configured.keys()
    unsupported_open = sorted(opened - configured.keys())
    selected = supported_open if auto_enable else {
        ident for ident in supported_open if configured[ident] or ident in approved
    }
    return {
        "selection_mode": "all_supported_open" if auto_enable else "configured_switches_and_approvals",
        "enabled": {ident: ident in selected for ident in configured},
        "selected": sorted(selected),
        "held_for_review": sorted(supported_open - selected),
        "unsupported_open": unsupported_open,
        "unsupported_open_titles": {ident: rows[ident][1] for ident in unsupported_open if rows[ident][1]},
        "unsupported_open_categories": {ident: sorted(rows[ident][2]) for ident in unsupported_open if rows[ident][2]},
        "status_counts": dict(Counter(state for state, _, _ in rows.values())),
    }


def select_folder(folder, targets, configured, auto_enable, approved):
    folder = Path(folder).expanduser()
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("The checklist folder must be an existing directory, not a symlink.")
    folder = folder.resolve()
    summary = {
        "files_examined": 0,
        "matched_targets": 0,
        "unmatched_targets": 0,
        "unmatched_files": 0,
        "non_rhel8_files": 0,
        "malformed_files": 0,
        "symlinks_skipped": 0,
        "lower_priority_files": 0,
        "malformed_file_samples": [],
    }
    identities = {label: target_identity(label, endpoint) for label, endpoint in targets.items()}
    by_target = defaultdict(list)
    folder_errors = (OSError, ValueError, TypeError, ElementTree.ParseError, RecursionError)
    for path in sorted(folder.iterdir(), key=lambda item: (item.name.casefold(), item.name)):
        if path.suffix.lower() not in (".ckl", ".cklb"):
            continue
        if path.is_symlink():
            summary["symlinks_skipped"] += 1
            continue
        if path.is_dir():
            continue
        summary["files_examined"] += 1
        try:
            document, assets, identity = read_folder_document(path)
        except folder_errors:
            summary["malformed_files"] += 1
            if len(summary["malformed_file_samples"]) < 10:
                summary["malformed_file_samples"].append(path.name)
            continue
        asset_identities = [folder_asset_identity(entry) for entry in assets]
        matches = [(max(asset_rank(ips, names, target) for ips, names, _ in asset_identities), label)
                   for label, target in identities.items()]
        strongest = max(rank for rank, _ in matches)
        if not strongest:
            summary["unmatched_files"] += 1
            continue
        possible = sorted(label for rank, label in matches if rank == strongest)
        problem = None
        try:
            if not has_rhel8(document):
                summary["non_rhel8_files"] += 1
                continue
        except folder_errors as error:
            problem = str(error)
        if len(possible) > 1:
            raise ValueError("Ambiguous checklist asset in {} matches multiple targets: {}.".format(
                path.name, ", ".join(possible)))
        if any(invalid_ip for _, _, invalid_ip in asset_identities):
            problem = "Checklist has an invalid asset IP."
        by_target[possible[0]].append((strongest, path, identity, problem))

    result = {}
    for label in targets:
        candidates = by_target[label]
        if not candidates:
            summary["unmatched_targets"] += 1
            result[label] = dict(finding_selection({}, configured, auto_enable, approved),
                                 matched=False, checklist_file="", checklist_directory=str(folder), folder_summary=summary)
            continue
        priority = max((rank, identity.modified_ns) for rank, _, identity, _ in candidates)
        best = [(path, identity, problem) for rank, path, identity, problem in candidates
                if (rank, identity.modified_ns) == priority]
        if len(best) != 1:
            raise ValueError("Ambiguous checklist selection for {}. Multiple matching RHEL 8 checklists have "
                             "equal priority and the same newest modification time: {}.".format(
                                 label, ", ".join(path.name for path, _, _ in best)))
        summary["lower_priority_files"] += len(candidates) - 1
        path, identity, problem = best[0]
        try:
            if problem:
                raise ValueError(problem)
            document, assets, actual_identity = read_folder_document(path)
            if actual_identity != identity:
                raise ValueError("Checklist changed between asset matching and rule validation.")
            require_unique(document)
            if isinstance(document, ElementTree.Element):
                rows = ckl_rows(document, folder=True)
            else:
                require_unique(assets[0])
                rows = cklb_rows(document, folder=True)
            if not rows:
                raise ValueError("No RHEL 8 checklist rows with statuses were found.")
        except folder_errors as error:
            raise ValueError("{} ({}): {}".format(label, path.name, error)) from None
        summary["matched_targets"] += 1
        result[label] = dict(finding_selection(rows, configured, auto_enable, approved),
                             matched=True, checklist_file=path.name, checklist_path=str(path),
                             checklist_directory=str(folder), folder_summary=summary)
    return result


def select(options):
    targets = options["targets"]
    single = options.get("single_file", "")
    files = options.get("files", {})
    folder = options.get("folder", "")
    configured = options["configured"]
    auto_enable = options["auto_enable_open"]
    approved = set() if auto_enable else set(options["approved"])
    if not isinstance(targets, dict) or not targets:
        raise ValueError("Checklist selection requires at least one inventory target.")
    if not isinstance(folder, str):
        raise ValueError("The checklist folder path must be text.")
    if folder and (single or files):
        raise ValueError("The checklist folder cannot be combined with stig_ckl_file or stig_ckl_files.")
    if single and (files or len(targets) != 1):
        raise ValueError("stig_ckl_file requires exactly one target and no stig_ckl_files map.")
    if approved - configured.keys():
        raise ValueError("Unknown IDs in stig_ckl_approved_ids: {}".format(", ".join(sorted(approved - configured.keys()))))
    if folder:
        return select_folder(folder, targets, configured, auto_enable, approved)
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
            result[label] = dict(finding_selection(rows, configured, auto_enable, approved), checklist_path=str(path))
        except (OSError, ValueError, TypeError, ElementTree.ParseError) as exc:
            raise ValueError("{}: {}".format(label, exc)) from None
    return result


def preview_lines(selection, targets, preview):
    run_tags = set(preview["run_tags"])
    run_id_tags = {tag.upper() for tag in run_tags}
    run_category_tags = {tag.lower() for tag in run_tags}
    skip_tags = set(preview["skip_tags"])
    skip_id_tags = {tag.upper() for tag in skip_tags}
    skip_named_tags = {tag.lower() for tag in skip_tags}
    if preview["skip_network"]:
        skip_named_tags.add("network")
    run_all = bool(run_tags.intersection({"all", "tagged"}))
    skip_all = bool(skip_tags.intersection({"all", "tagged"}))
    finding_tags = {ident: CATEGORY_TAGS.get(finding["category"])
                    for ident, finding in preview["findings"].items()}
    allowed = {
        ident for group, ids in preview["rule_groups"].items()
        if not skip_all and group not in skip_named_tags
        for ident in ids
        if (run_all or group in run_tags or ident in run_id_tags or finding_tags.get(ident) in run_category_tags)
        and ident not in skip_id_tags and finding_tags.get(ident) not in skip_named_tags
    }
    by_finding = defaultdict(list)
    unmatched = []
    empty = []
    folder_summary = {}
    directory = ""
    sources = []
    for host, result in selection.items():
        endpoint = targets[host]
        label = endpoint if endpoint == host else "{} ({})".format(endpoint, host)
        directory = result.get("checklist_directory", directory)
        folder_summary = result.get("folder_summary", folder_summary)
        if result.get("checklist_path") and not directory:
            prefix = "Checklist file" if len(targets) == 1 else "Checklist file [{}]".format(label)
            sources.append("{}: {}".format(prefix, result["checklist_path"]))
        if not result.get("matched", True):
            unmatched.append(label)
            continue
        selected = allowed.intersection(result["selected"])
        if not selected:
            empty.append(label)
        for ident in selected:
            by_finding[ident].append(label)

    by_hosts = defaultdict(list)
    for ident, hosts in sorted(by_finding.items()):
        by_hosts[tuple(hosts)].append(ident)
    lines = ["Checklist preview — selected Open findings"]
    if directory:
        lines.extend(("", "Checklist folder: " + directory, ""))
    elif sources:
        lines.extend(("", *sources, ""))
    for hosts in sorted(by_hosts, key=lambda group: (-len(group), group)):
        lines.append(", ".join(hosts))
        for ident in by_hosts[hosts]:
            finding = preview["findings"][ident]
            lines.append("  {} [{}]  {}".format(ident, finding["category"], finding["title"]))
    if empty:
        lines.append("No selected Open findings — " + ", ".join(empty))
    if unmatched:
        lines.append("No matching checklist — " + ", ".join(unmatched))
    if folder_summary.get("malformed_files"):
        lines.append("Malformed checklist files skipped: {} ({})".format(
            folder_summary["malformed_files"], ", ".join(folder_summary["malformed_file_samples"])))
    return lines


def validate_preview_inputs(options):
    if not any(options.get(field) for field in ("single_file", "files", "folder")):
        raise ValueError("Set stig_ckl_dir, stig_ckl_file or stig_ckl_files to preview checklist selections.")
    files = options["files"]
    configured = options["configured"]
    if (not isinstance(options["single_file"], str) or not isinstance(options["folder"], str)
            or not isinstance(files, dict) or any(not isinstance(path, str) for path in files.values())
            or not isinstance(configured, dict) or any(not isinstance(value, bool) for value in configured.values())
            or not isinstance(options["auto_enable_open"], bool) or not isinstance(options["allow_unidentified"], bool)):
        raise ValueError("Use one checklist input mode and unquoted boolean flags.")
    approved = options["approved"]
    if not options["auto_enable_open"] and (not isinstance(approved, list)
                                            or any(not isinstance(ident, str) for ident in approved)):
        raise ValueError("Use a list of V-numbers in stig_ckl_approved_ids.")


if __name__ == "__main__":
    try:
        options = json.load(sys.stdin, object_pairs_hook=unique_json_keys)
        if "preview" in options:
            validate_preview_inputs(options)
            print(json.dumps(preview_lines(select(options), options["targets"], options["preview"])))
        else:
            print(json.dumps(select(options)))
    except (KeyError, OSError, ValueError, TypeError, RecursionError) as error:
        sys.exit("Checklist selection failed: {}".format(error))
