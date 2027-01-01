"""Core read-only endpoint inventory and baseline comparison logic."""
from __future__ import annotations
import hashlib
import json
import os
import platform
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_BINARIES = ["/usr/bin/ssh", "/usr/bin/sudo", "/bin/bash", "/usr/bin/passwd"]
DEFAULT_CONFIGS = ["/etc/passwd", "/etc/group", "/etc/sudoers"]

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def collect_processes(proc_root: str = "/proc") -> list[dict[str, Any]]:
    """Collect a limited process inventory from procfs; permission errors are skipped."""
    results = []
    root = Path(proc_root)
    if not root.exists():
        return results
    for entry in root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            status = (entry / "status").read_text(errors="replace")
            fields = {}
            for line in status.splitlines():
                if line.startswith(("Name:", "PPid:", "Uid:")):
                    key, value = line.split(":", 1)
                    fields[key] = value.strip()
            cmdline = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace").strip()
            exe = os.readlink(entry / "exe") if (entry / "exe").exists() else ""
            uid_text = fields.get("Uid", "").split()
            results.append({
                "pid": int(entry.name),
                "ppid": int(fields.get("PPid", "0") or 0),
                "name": fields.get("Name", ""),
                "uid": int(uid_text[0]) if uid_text else None,
                "command": cmdline,
                "executable": exe,
            })
        except (OSError, ValueError, IndexError):
            continue
    return sorted(results, key=lambda x: x["pid"])

def collect_modules(proc_modules: str = "/proc/modules") -> list[dict[str, Any]]:
    modules = []
    try:
        lines = Path(proc_modules).read_text(errors="replace").splitlines()
    except OSError:
        return modules
    for line in lines:
        parts = line.split()
        if len(parts) >= 6:
            modules.append({"name": parts[0], "size": parts[1], "used_by": parts[3], "state": parts[4]})
    return sorted(modules, key=lambda x: x["name"])

def collect_file_metadata(paths: list[str]) -> list[dict[str, Any]]:
    records = []
    for raw in paths:
        p = Path(raw)
        try:
            st = p.stat()
            record = {
                "path": str(p),
                "exists": True,
                "mode": oct(st.st_mode & 0o7777),
                "uid": st.st_uid,
                "gid": st.st_gid,
                "size": st.st_size,
                "sha256": sha256_file(str(p)) if p.is_file() else None,
            }
        except FileNotFoundError:
            record = {"path": str(p), "exists": False}
        except PermissionError:
            record = {"path": str(p), "exists": True, "error": "permission_denied"}
        records.append(record)
    return records

def collect_snapshot(binary_paths: list[str] | None = None, config_paths: list[str] | None = None,
                     proc_root: str = "/proc", modules_path: str = "/proc/modules") -> dict[str, Any]:
    if platform.system() != "Linux" and proc_root == "/proc":
        raise RuntimeError("Live collection requires Linux. Use the included sample snapshot for a demo.")
    binaries = binary_paths if binary_paths is not None else DEFAULT_BINARIES
    configs = config_paths if config_paths is not None else DEFAULT_CONFIGS
    return {
        "schema_version": 1,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "host_platform": platform.platform(),
        "processes": collect_processes(proc_root),
        "kernel_modules": collect_modules(modules_path),
        "critical_binaries": collect_file_metadata(binaries),
        "security_config": collect_file_metadata(configs),
    }

def compare_records(section: str, baseline: list[dict], current: list[dict], key: str) -> list[dict]:
    before = {str(x.get(key)): x for x in baseline}
    after = {str(x.get(key)): x for x in current}
    findings = []
    for ident in sorted(after.keys() - before.keys()):
        findings.append({"section": section, "change": "added", "item": after[ident]})
    for ident in sorted(before.keys() - after.keys()):
        findings.append({"section": section, "change": "removed", "item": before[ident]})
    for ident in sorted(before.keys() & after.keys()):
        if before[ident] != after[ident]:
            findings.append({"section": section, "change": "changed", "item": after[ident],
                             "previous": before[ident]})
    return findings

def compare_snapshots(baseline: dict, current: dict) -> dict[str, Any]:
    findings = []
    for section, key in [("kernel_modules", "name"), ("critical_binaries", "path"),
                         ("security_config", "path"), ("processes", "pid")]:
        findings.extend(compare_records(section, baseline.get(section, []), current.get(section, []), key))
    for f in findings:
        if f["section"] == "kernel_modules" and f["change"] in ("added", "changed"):
            f["severity"] = "high"
            f["reason"] = "Kernel module inventory changed; validate against an approved change record."
        elif f["section"] in ("critical_binaries", "security_config") and f["change"] in ("changed", "removed"):
            f["severity"] = "high"
            f["reason"] = "A monitored security-sensitive file changed or disappeared."
        elif f["section"] == "processes" and f["change"] == "added":
            f["severity"] = "low"
            f["reason"] = "Process appeared since baseline; investigate its command and parent."
        else:
            f["severity"] = "medium"
            f["reason"] = "Inventory drift detected; verify whether it is expected."
    score = min(100, sum({"high": 25, "medium": 10, "low": 3}[f["severity"]] for f in findings))
    return {"schema_version": 1, "summary": {"finding_count": len(findings), "risk_score": score},
            "findings": findings,
            "limitations": ["Changes are investigation leads, not proof of compromise.",
                            "A clean result does not rule out rootkits or other malware.",
                            "Baseline trust and collection permissions affect result quality."]}

def write_report(result: dict, out_dir: str) -> tuple[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "kernelwatch-report.json"
    html_path = out / "kernelwatch-report.html"
    json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    rows = []
    for f in result.get("findings", []):
        item = f.get("item", {})
        label = item.get("name") or item.get("path") or item.get("pid") or "item"
        rows.append(f"<tr><td>{f.get('severity','')}</td><td>{f.get('section','')}</td><td>{f.get('change','')}</td><td>{label}</td><td>{f.get('reason','')}</td></tr>")
    html = """<!doctype html><html><head><meta charset="utf-8"><title>KernelWatch report</title>
<style>body{font:15px system-ui;margin:2rem;color:#202938}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd2da;padding:.55rem;text-align:left}th{background:#edf1f5}.note{background:#fff5dc;padding:1rem}</style></head><body>
<h1>KernelWatch endpoint audit</h1>"""
    html += f"<p>Findings: {result['summary']['finding_count']} | Risk score: {result['summary']['risk_score']}/100</p>"
    html += "<table><tr><th>Severity</th><th>Area</th><th>Change</th><th>Item</th><th>Reason</th></tr>" + "".join(rows) + "</table>"
    html += "<div class='note'><b>Important:</b> Indicators require investigation. This tool cannot prove or rule out rootkit infection.</div></body></html>"
    html_path.write_text(html, encoding="utf-8")
    return str(json_path), str(html_path)
