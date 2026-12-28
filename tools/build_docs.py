"""Create the Sigma rules, ATT&CK layer, incident report and visual report from the same source data."""
import hashlib
import json
import sys
import uuid
from html import escape
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from generate import EXPECTED, VICTIM, VICTIM_HOST, VICTIM_IP, generate
from rules import (ADMIN_GROUPS, ENCODED, LOADERS, NO_RECOVERY, NORMAL_PATH, REMOTE_OR_USER_FILE, RISKY_SERVICE, RISKY_TASK,
                   RULES)

ROOT = Path(__file__).parent.parent
BY_ID = {r["id"]: r for r in RULES}


def put(rel, text):
    f = ROOT / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text.strip() + "\n", encoding="utf-8", newline="\n")


# ---------- Sigma: the detections that need only one event ----------
WIN = "    product: windows\n"


def rx(pattern):
    """The rules use forward slashes in Windows paths. Real logs use backslashes."""
    return pattern.replace("://", "<url>").replace("/", r"\\").replace("<url>", "://")


SIGMA = {
    "SOC-004": (WIN + "    category: process_creation", f"""    selection:
        Image|endswith:
            - '\\powershell.exe'
            - '\\pwsh.exe'
        CommandLine|re: '{ENCODED}'
    condition: selection""", "Management tools that run encoded scripts"),
    # The second-last digit is odd when the right to read memory (0x10) is included.
    "SOC-005": (WIN + "    category: process_access", """    selection:
        TargetImage|endswith: '\\lsass.exe'
        GrantedAccess|re: '(?i)[13579bdf][0-9a-f]$'
    filter_main_defender:
        SourceImage|startswith: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\'
        SourceImage|endswith: '\\MsMpEng.exe'
    filter_main_windows:
        SourceImage:
            - 'C:\\Windows\\System32\\wbem\\WmiPrvSE.exe'
            - 'C:\\Windows\\System32\\csrss.exe'
            - 'C:\\Windows\\System32\\wininit.exe'
    condition: selection and not 1 of filter_main_*""", "Other security products and Task Manager"),
    "SOC-006": (WIN + "    service: security", """    selection:
        EventID:
            - 4728
            - 4732
            - 4756
        TargetUserName:
""" + "".join(f"            - '{g}'\n" for g in ADMIN_GROUPS) + """    filter_main_identity_workflow:
        SubjectUserName: 'svc_iam'
    condition: selection and not filter_main_identity_workflow""", "Approved access changes"),
    "SOC-007": (WIN + "    service: security", """    selection:
        EventID: 1102
    condition: selection""", "Planned maintenance"),
    "SOC-008": (WIN + "    service: system", f"""    selection:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
    selection_risky:
        ImagePath|re: '{rx(RISKY_SERVICE)}'
    filter_main_normal_path:
        ImagePath|re: '{rx(NORMAL_PATH)}'
    condition: selection and (selection_risky or not filter_main_normal_path)""", "Software installed outside the normal program folders"),
    "SOC-009": (WIN + "    service: security", f"""    selection:
        EventID: 4698
        TaskContent|re: '{rx(RISKY_TASK)}'
    condition: selection""", "Per-user software updaters"),
    "SOC-018": (WIN + "    category: process_creation", f"""    selection:
        CommandLine|re: '{NO_RECOVERY}'
    condition: selection""", "Backup software maintenance"),
    "SOC-019": (WIN + "    category: process_creation", """    selection_program:
        Image|re: '(?i)^[abd-z]:\\\\'
    selection_loader:
        Image|endswith:
""" + "".join(f"            - '\\{x}'\n" for x in LOADERS) + """    selection_file:
        CommandLine|re: '(?i)(^|[^\\w/-])[abd-z]:\\W'
    filter_main_backup:
        Image: 'E:\\Backup\\agent.exe'
    condition: (selection_program or (selection_loader and selection_file)) and not filter_main_backup""",
                "Portable tools and programs installed on a second drive"),
    "SOC-020": (WIN + "    category: process_creation", f"""    selection:
        Image|endswith: '\\regsvr32.exe'
    selection_file:
        CommandLine|re: '{REMOTE_OR_USER_FILE}'
    filter_main_parent:
        ParentImage|re: '{rx(NORMAL_PATH)}'
    filter_main_no_parent:
        ParentImage: null
    condition: selection and (selection_file or not 1 of filter_main_*)""",
                "Installers that run from a user folder. The lab rule also checks for unusual file types"),
}
for rid, (source, detection, fp) in SIGMA.items():
    r = BY_ID[rid]
    uid = uuid.UUID(bytes=hashlib.sha256(f"soc-siem-lab {rid}".encode()).digest()[:16], version=4)
    put(f"sigma/{rid.lower()}.yml", f"""title: {r['name']}
id: {uid}
status: experimental
description: Detects {r['name'][0].lower() + r['name'][1:] if not r['name'].startswith('LSASS') else r['name']}. Lab rule {rid}.
references:
    - https://attack.mitre.org/techniques/{r['mitre'].replace('.', '/')}/
author: SOC SIEM Lab
date: {r.get('added', '2026-12-27')}
tags:
    - attack.{r['mitre'].lower()}
logsource:
{source}
detection:
{detection}
falsepositives:
    - {fp}
level: {r['sev']}""")

# ---------- ATT&CK Navigator layer ----------
techs = {}
for r in RULES:
    techs.setdefault(r["mitre"], []).append(f"{r['id']} {r['name']}")
put("docs/attack_layer.json", json.dumps({
    "name": "SOC SIEM Lab coverage", "domain": "enterprise-attack", "versions": {"layer": "4.5"},
    "description": "Techniques with a detection in this lab",
    "techniques": [{"techniqueID": t, "score": len(n), "color": "#2E6DA4", "comment": "; ".join(n)}
                   for t, n in techs.items()]}, indent=2))

# ---------- timeline, taken from the generated logs ----------
logs = generate()
got = {r["id"]: sorted(r["fn"](logs)) for r in RULES}


def first(kind, test):
    return next(e["ts"] for e in logs[kind] if test(e))


def ev(code, **m):
    return lambda e: e.get("EventCode") == code and all(e.get(k) == v for k, v in m.items())


ROAST = first("windows", ev(4769, user=VICTIM, ticket_encryption="0x17"))
LATERAL = first("windows", lambda e: e["ts"] > ROAST + 600 and ev(4624, user=VICTIM, dest_host="SRV-01", LogonType=3)(e))
steps = [
    ("SOC-002", first("windows", ev(4625, src_ip="198.51.100.23")), "Password spray against 40 accounts on the VPN from 198.51.100.23."),
    ("SOC-001", first("windows", ev(4625, src_ip="198.51.100.77")), f"60 failed logins against {VICTIM} from 198.51.100.77."),
    ("SOC-003", first("windows", ev(4624, src_ip="198.51.100.77")), f"The same address logs in as {VICTIM}. The account is compromised."),
    ("SOC-004", first("sysmon", lambda e: "-enc" in e.get("command_line", "")), f"Word starts encoded PowerShell on {VICTIM_HOST}."),
    ("SOC-015", first("firewall", lambda e: e["dest_ip"] == "203.0.113.50"), f"{VICTIM_IP} starts calling 203.0.113.50 about every 60 seconds."),
    ("SOC-009", first("windows", ev(4698, user=VICTIM)), "A fake OneDrive task is created to survive a restart."),
    ("SOC-005", first("sysmon", ev(10, source_image="rundll32.exe")), "rundll32.exe opens LSASS memory, where passwords are held."),
    ("SOC-012", first("firewall", lambda e: e["src_ip"] == VICTIM_IP and e["dest_ip"] == "10.0.2.5"), "200 ports on server 10.0.2.5 are scanned."),
    ("SOC-010", first("windows", ev(4769, user=VICTIM, ticket_encryption="0x17")), "RC4 service tickets are requested for 14 service accounts."),
    ("SOC-017", LATERAL, f"{VICTIM} logs in to 12 servers in under four minutes."),
    ("SOC-008", first("windows", ev(7045, user=VICTIM)), "A service that runs from the Temp folder is installed on SRV-05."),
    ("SOC-006", first("windows", ev(4728, user=VICTIM)), "helpdesk2 is added to Domain Admins."),
    ("SOC-014", first("dns", lambda e: e["domain"] == "tunnel.example"), "400 long, unique DNS names are sent to tunnel.example."),
    ("SOC-013", first("firewall", lambda e: e["dest_ip"] == "203.0.113.88"), "SRV-05 (10.0.2.5) sends 2.16 GB to 203.0.113.88."),
    ("SOC-018", first("sysmon", lambda e: "delete shadows" in e.get("command_line", "")), "Shadow copies are deleted on SRV-05."),
    ("SOC-007", first("windows", ev(1102)), "The Windows security log is cleared on SRV-05."),
]
steps.sort(key=lambda s: s[1])
zero = steps[0][1]


def clock(ts):
    m = (ts - zero) // 60
    return f"+{m // 60:02d}:{m % 60:02d}"


login = next(t for i, t, _ in steps if i == "SOC-003")
upload = next(t for i, t, _ in steps if i == "SOC-013")
gap = (upload - login) // 60
rows = "\n".join(f"| {clock(t)} | {text} | {i} | {BY_ID[i]['mitre']} |" for i, t, text in steps)
put("docs/incident_report.md", f"""# Incident report: compromised VPN account leads to data theft

**This incident is simulated.** The logs come from `tools/generate.py`. No real company or person was involved.

| | |
|---|---|
| Severity | Critical |
| First account | {VICTIM} |
| First host | {VICTIM_HOST} ({VICTIM_IP}) |
| Other affected host | SRV-05 (10.0.2.5), plus 11 more servers reached by login |
| Data lost | 2.16 GB sent from SRV-05 to 203.0.113.88 |

## Summary

An attacker guessed the VPN password of {VICTIM}, ran code on {VICTIM_HOST}, collected more credentials and moved to 12 servers.
They added an account to Domain Admins, sent 2.16 GB out of the network, deleted shadow copies and cleared the security log on SRV-05.
There were {gap // 60} hours {gap % 60} minutes between the successful login and the start of the upload.

## Timeline

Times are hours and minutes after the first attack event.

| Time | What happened | Detection | ATT&CK |
|---|---|---|---|
{rows}

## Root cause

The VPN accepted a password alone, with no second factor and no lockout after 60 failures.

## Containment, in order

1. Disable {VICTIM} and helpdesk2, and end their sessions.
2. Isolate {VICTIM_HOST} and SRV-05. Keep them powered on so memory can be collected.
3. Block 198.51.100.23, 198.51.100.77, 203.0.113.50, 203.0.113.88 and tunnel.example.
4. Remove helpdesk2 from Domain Admins, the WinHelperSvc service and the "OneDrive Sync" task.
5. Reset the 14 requested service accounts, and every account that logged in to {VICTIM_HOST}.
6. Check the other 11 servers for the same service, task and network addresses.

## Prevention

- Require multi-factor authentication on the VPN and lock accounts after repeated failures.
- Use AES-only managed service accounts, which makes Kerberoasting far less useful.
- Block workstations from logging in to servers directly.
- Limit outbound traffic from servers to approved destinations.
- Keep one backup copy that domain accounts cannot delete.

## Separate activity, not linked to this incident

- On WS-021 a user opened a program from a USB drive, and it loaded an unknown file with regsvr32 (SOC-019, SOC-020).
- 198.51.100.90 tried 80 SSH passwords on lnx-web01 (SOC-011). No login from that address was seen.
- 198.51.100.61 sent 30 injection and path traversal requests to lnx-web01 (SOC-016). Some returned status 200, so the web application needs checking.
""")

# ---------- case page ----------
data = {
    "real": json.loads((ROOT / "docs/real_results.json").read_text(encoding="utf-8")),
    "rules": {r["id"]: {"name": r["name"], "mitre": r["mitre"]} for r in RULES},
}
sims = "".join(f"""<details name="step"{' open' if n == 0 else ''}><summary><time>{clock(t)}</time><span>{escape(x)}</span></summary>
<div><p><b>{escape(BY_ID[i]['name'])}</b> ({i}, ATT&amp;CK {BY_ID[i]['mitre']}), severity {BY_ID[i]['sev']}</p>
<p>First step for the analyst: {escape(BY_ID[i]['action'][0].lower() + BY_ID[i]['action'][1:])}</p>
<pre tabindex="0" aria-label="Splunk search for {i}"><code>{escape(BY_ID[i]['spl'].replace(' | ', chr(10) + '| '))}</code></pre></div></details>""" for n, (i, t, x) in enumerate(steps))
data["triage"] = [{k: c[k] for k in ("tab", "rule", "recording", "alert", "real", "verdict", "why", "after", "next")}
                  for c in json.loads((Path(__file__).parent / "triage.json").read_text(encoding="utf-8"))]
added = json.loads((ROOT / "docs/added_results.json").read_text(encoding="utf-8"))
s = added["summary"]


def cell(k):
    return f"<td>{s[k]['caught']} caught, {s[k]['false_alerts']} false</td>"


score = (f"<tr><th scope='row'>The same 20 recordings</th>{cell('unseen')}{cell('unseen_with_added')}</tr>"
         f"<tr><th scope='row'>23 fresh recordings</th>{cell('fresh_locked')}{cell('fresh')}</tr>")
fresh = "".join(f"<tr><th scope='row'>{escape(r['name'])}</th><td class='{'good' if r['caught'] else 'bad'}'>{'Caught' if r['caught'] else 'Missed'}</td>"
                f"<td>{escape(r['note'])}</td></tr>" for r in added["fresh"])
where = ("Both rules were run in Splunk and gave the same results as their Python versions." if added["where"].startswith("Splunk")
         else "These figures come from the Python version of each rule. I have not run the two new rules in Splunk yet.")
page = (Path(__file__).parent / "case_page.html").read_text(encoding="utf-8")
put("case/index.html", page.replace("{{STEPS}}", sims).replace("{{ADDED}}", score).replace("{{FRESH}}", fresh).replace("{{WHERE}}", where).replace("{{DATA}}", json.dumps(data).replace("<", "\\u003c")))
passed = sum(got[k] == v for k, v in EXPECTED.items())
print("Sigma rules:", len(SIGMA), "| techniques:", len(techs), "| Python test:", passed, "of", len(RULES))
