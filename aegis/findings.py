"""Findings pipeline — normalise raw tool output into findings.

A *finding* is a plain dict::

    {"title": str, "target": str,
     "severity": "Critical" | "High" | "Medium" | "Low" | "Info",
     "evidence": str,          # short snippet from the tool output
     "tool": str}              # nmap | nuclei | nikto | ffuf | sqlmap

Severity scoring rules (deliberately simple, deterministic, and documented
here so a human can audit every score):

- **nmap** (parsed from ``-oX`` XML; closed ports are ignored):
  - every open port → **Info** ("Open port P/tcp (service product version)");
  - cleartext legacy services {telnet, rlogin, rsh, rexec} → **Medium**
    (credentials and data cross the wire unencrypted);
  - ftp → **Low** (plaintext protocol; would rise if anonymous login were
    proven, which this wrapper does not test).
- **nuclei**: the template's own severity passes through
  (critical/high/medium/low/info); ``unknown`` or missing → **Info**.
- **nikto** (JSON ``vulnerabilities`` list):
  - message says the server/banner "appears to be outdated" → **Medium**;
  - everything else → **Low** (hardening/configuration observations).
- **ffuf** (JSON ``results`` list):
  - HTTP 200 on a sensitive path (.env, .git, .aws, admin, backup, config,
    phpinfo.php, wp-admin, server-status, dashboard) → **Medium**;
  - any other HTTP 200 → **Low** (content exists and is reachable);
  - 401/403 → **Info** (exists but access is refused);
  - redirects and everything else → **Info**.
- **sqlmap** (stdout text):
  - each injectable parameter in a run where sqlmap reports injection
    points → **High**;
  - identified back-end DBMS → **Info** (fingerprint only).

Parsers never raise on malformed input — they return what they could parse
(possibly an empty list). On this VM every tool binary is missing, so the
parsers are exercised against saved fixtures under ``tests/fixtures/``
(fixture-tested, not live-tested).
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {name: len(SEVERITIES) - i for i, name in enumerate(SEVERITIES)}

_NUCLEI_SEVERITY = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "info": "Info", "unknown": "Info",
}
_NMAP_CLEARTEXT = {"telnet", "rlogin", "rsh", "rexec"}
_FFUF_SENSITIVE = (".env", ".git", ".aws", "admin", "backup", "config",
                   "phpinfo", "wp-admin", "server-status", "dashboard")


def _finding(title: str, target: str, severity: str, evidence: str,
             tool: str) -> dict:
    return {"title": title, "target": target, "severity": severity,
            "evidence": evidence[:500], "tool": tool}


# --------------------------------------------------------------------------
# nmap XML
# --------------------------------------------------------------------------

def parse_nmap_xml(xml_text: str) -> list[dict]:
    findings: list[dict] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return findings
    for host in root.iter("host"):
        addr_el = host.find("address")
        target = addr_el.get("addr") if addr_el is not None else "unknown"
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port in ports_el.iter("port"):
            state_el = port.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            svc_el = port.find("service")
            service = svc_el.get("name", "unknown") if svc_el is not None else "unknown"
            product = svc_el.get("product", "") if svc_el is not None else ""
            version = svc_el.get("version", "") if svc_el is not None else ""
            portid = port.get("portid", "?")
            proto = port.get("protocol", "tcp")
            label = " ".join(x for x in (service, product, version) if x)
            evidence = f"{portid}/{proto} open — {label}"
            if service in _NMAP_CLEARTEXT:
                findings.append(_finding(
                    f"Cleartext legacy service exposed: {service} on {portid}/{proto}",
                    target, "Medium", evidence, "nmap"))
            elif service == "ftp":
                findings.append(_finding(
                    f"FTP service exposed on {portid}/{proto} (plaintext protocol)",
                    target, "Low", evidence, "nmap"))
            else:
                findings.append(_finding(
                    f"Open port {portid}/{proto} ({service})",
                    target, "Info", evidence, "nmap"))
    return findings


# --------------------------------------------------------------------------
# nuclei JSONL
# --------------------------------------------------------------------------

def parse_nuclei_jsonl(text: str) -> list[dict]:
    findings: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info") or {}
        severity = _NUCLEI_SEVERITY.get(
            str(info.get("severity", "info")).lower(), "Info")
        title = info.get("name") or item.get("template-id") or "nuclei match"
        target = item.get("host") or item.get("matched-at") or "unknown"
        evidence = item.get("matched-at") or ""
        if item.get("extracted-results"):
            evidence = (evidence + " | extracted: "
                        + ", ".join(str(x) for x in item["extracted-results"]))
        findings.append(_finding(str(title), str(target), severity,
                                 evidence, "nuclei"))
    return findings


# --------------------------------------------------------------------------
# nikto JSON
# --------------------------------------------------------------------------

def parse_nikto_json(text: str) -> list[dict]:
    findings: list[dict] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings
    if isinstance(data, dict):
        data = [data]
    for host_block in data if isinstance(data, list) else []:
        target = host_block.get("host") or host_block.get("ip") or "unknown"
        for vuln in host_block.get("vulnerabilities", []) or []:
            msg = str(vuln.get("msg", "")).strip()
            if not msg:
                continue
            severity = "Medium" if "outdated" in msg.lower() else "Low"
            url = str(vuln.get("url", ""))
            findings.append(_finding(msg, str(target), severity,
                                     f"{vuln.get('method', 'GET')} {url} — {msg}",
                                     "nikto"))
    return findings


# --------------------------------------------------------------------------
# ffuf JSON
# --------------------------------------------------------------------------

def parse_ffuf_json(text: str) -> list[dict]:
    findings: list[dict] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings
    for result in data.get("results", []) or []:
        url = str(result.get("url", ""))
        status = result.get("status", 0)
        fuzz = ""
        inp = result.get("input") or {}
        if isinstance(inp, dict):
            fuzz = str(inp.get("FUZZ", ""))
        if status == 200 and any(s in fuzz or s in url for s in _FFUF_SENSITIVE):
            severity, title = "Medium", f"Sensitive path reachable: {url}"
        elif status == 200:
            severity, title = "Low", f"Reachable content discovered: {url}"
        elif status in (401, 403):
            severity, title = "Info", f"Protected path exists (HTTP {status}): {url}"
        else:
            severity, title = "Info", f"Discovered path (HTTP {status}): {url}"
        findings.append(_finding(title, url or "unknown", severity,
                                 f"HTTP {status}, {result.get('length', '?')} bytes",
                                 "ffuf"))
    return findings


# --------------------------------------------------------------------------
# sqlmap stdout
# --------------------------------------------------------------------------

_SQLMAP_PARAM = re.compile(r"Parameter:\s+(\S+)\s+\((\w+)\)")
_SQLMAP_TYPE = re.compile(r"Type:\s+(.+)")


def parse_sqlmap_output(text: str) -> list[dict]:
    findings: list[dict] = []
    confirmed = ("identified the following injection point" in text
                 or "is vulnerable" in text)
    if confirmed:
        for match in _SQLMAP_PARAM.finditer(text):
            param, method = match.group(1), match.group(2)
            tail = text[match.end():match.end() + 400]
            types = _SQLMAP_TYPE.findall(tail)
            evidence = (f"Parameter '{param}' ({method}) injectable"
                        + (f" — types: {', '.join(types)}" if types else ""))
            findings.append(_finding(
                f"SQL injection point: parameter '{param}' ({method})",
                "sqlmap-target", "High", evidence, "sqlmap"))
    dbms = re.search(r"the back-end DBMS is (.+)", text)
    if dbms:
        findings.append(_finding(
            f"Back-end DBMS fingerprinted: {dbms.group(1).strip()}",
            "sqlmap-target", "Info", dbms.group(0).strip(), "sqlmap"))
    return findings


# --------------------------------------------------------------------------
# Dispatch over runner result dicts
# --------------------------------------------------------------------------

_PARSERS = {
    "nmap": lambda r: parse_nmap_xml(r.get("xml", "")),
    "nuclei": lambda r: parse_nuclei_jsonl(r.get("output", "")),
    "nikto": lambda r: parse_nikto_json(r.get("output", "")),
    "ffuf": lambda r: parse_ffuf_json(r.get("output", "")),
    "sqlmap": lambda r: parse_sqlmap_output(r.get("output", "")),
}


def normalize_result(result: dict) -> list[dict]:
    """Findings from one tool result; [] unless the run status is ``ok``."""
    if result.get("status") != "ok":
        return []
    parser = _PARSERS.get(result.get("tool", ""))
    if parser is None:
        return []
    findings = parser(result)
    # sqlmap's parser doesn't know the mission target; stamp it in.
    for f in findings:
        if f["target"] == "sqlmap-target":
            f["target"] = result.get("target", "unknown")
    return findings


def normalize_results(results: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for result in results:
        findings.extend(normalize_result(result))
    findings.sort(key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))
    return findings


def count_by_severity(findings: list[dict]) -> dict:
    counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        counts[f.get("severity", "Info")] = counts.get(f.get("severity", "Info"), 0) + 1
    return counts
