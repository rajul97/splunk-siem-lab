"""Create the Sigma rules, ATT&CK layer, incident report and visual report from the same source data."""
import hashlib
import json
import sys
import uuid
from html import escape
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from generate import EXPECTED, VICTIM, VICTIM_HOST, VICTIM_IP, generate
from rules import ALLOW, RULES

ROOT = Path(__file__).parent.parent
BY_ID = {r["id"]: r for r in RULES}


def put(rel, text):
    f = ROOT / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text.strip() + "\n", encoding="utf-8", newline="\n")


# ---------- Sigma: the detections that need only one event ----------
WIN = "    product: windows\n"
SIGMA = {
    "SOC-004": (WIN + "    category: process_creation", """    selection:
        Image|endswith: '\\powershell.exe'
        CommandLine|re: '(?i)\\s-e(nc|ncodedcommand)?\\s+[a-z0-9+/=]{20,}'
    condition: selection""", "Management tools that run encoded scripts"),
    "SOC-005": (WIN + "    category: process_access", """    selection:
        TargetImage|endswith: '\\lsass.exe'
        GrantedAccess:
            - '0x1010'
            - '0x1410'
            - '0x1438'
            - '0x1fffff'
    filter_main_defender:
        SourceImage|endswith: '\\MsMpEng.exe'
    condition: selection and not filter_main_defender""", "Other security products"),
    "SOC-006": (WIN + "    service: security", """    selection:
        EventID:
            - 4728
            - 4732
            - 4756
        TargetUserName:
            - 'Domain Admins'
            - 'Enterprise Admins'
            - 'Administrators'
    filter_main_identity_workflow:
        SubjectUserName: 'svc_iam'
    condition: selection and not filter_main_identity_workflow""", "Approved access changes"),
    "SOC-007": (WIN + "    service: security", """    selection:
        EventID: 1102
    condition: selection""", "Planned maintenance"),
    "SOC-008": (WIN + "    service: system", """    selection:
        Provider_Name: 'Service Control Manager'
        EventID: 7045
        ImagePath|contains:
            - '\\Temp\\'
            - '\\Users\\Public\\'
            - '\\AppData\\'
    condition: selection""", "Installers that unpack to a temporary folder"),
    "SOC-009": (WIN + "    service: security", """    selection:
        EventID: 4698
        TaskContent|contains:
            - '\\Temp\\'
            - '\\Users\\Public\\'
            - '\\AppData\\'
    condition: selection""", "Per-user software updaters"),
    "SOC-018": (WIN + "    category: process_creation", """    selection_vssadmin:
        CommandLine|contains|all:
            - 'vssadmin'
            - 'delete'
            - 'shadows'
    selection_wbadmin:
        CommandLine|contains|all:
            - 'wbadmin'
            - 'delete'
            - 'catalog'
    selection_bcdedit:
        CommandLine|contains|all:
            - 'recoveryenabled'
            - 'no'
    condition: 1 of selection_*""", "Backup software maintenance"),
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
date: 2026-12-27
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

- 198.51.100.90 tried 80 SSH passwords on lnx-web01 (SOC-011). No login from that address was seen.
- 198.51.100.61 sent 30 injection and path traversal requests to lnx-web01 (SOC-016). Some returned status 200, so the web application needs checking.
""")

# ---------- visual report ----------
live_file = ROOT / "results/live.json"
live = json.loads(live_file.read_text(encoding="utf-8")) if live_file.exists() else None
passed = sum(got[k] == v for k, v in EXPECTED.items())
if live:
    status = f"Run in Splunk on {live['when']}: {live['passed']} of {len(live['results'])} detections gave exactly the expected result."
else:
    status = "Not yet run in Splunk. The results below come from the Python test version of each rule."
live_ok = {r["id"]: r["passed"] for r in live["results"]} if live else {}
total = sum(len(v) for v in logs.values())


def result(i):
    if live:
        return "Correct in Splunk" if live_ok.get(i) else "Failed in Splunk"
    return "Correct in Python test" if got[i] == EXPECTED[i] else "Failed in Python test"


tl = "".join(f"<li class='{BY_ID[i]['sev']}'><time>{clock(t)}</time><p>{escape(x)}</p><small>{i} · {BY_ID[i]['mitre']}</small></li>"
             for i, t, x in steps)
rt = "".join(f"<tr><td>{r['id']}</td><td>{escape(r['name'])}</td><td class='{r['sev']}'>{r['sev'].title()}</td>"
             f"<td>{r['mitre']}</td><td>{r['tactic']}</td><td>{escape(', '.join(got[r['id']]))}</td><td>{result(r['id'])}</td></tr>" for r in RULES)
al = "".join(f"<li><b>{escape(v)}</b>: {escape(w)}</li>" for _, v, w in ALLOW)
put("report.html", f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Splunk SOC lab report</title><style>
:root{{--ink:#17212b;--soft:#526170;--line:#d5dce3;--bg:#f6f8fa;--card:#fff;--critical:#b03024;--high:#9a5b00;--medium:#24608f}}
@media(prefers-color-scheme:dark){{:root{{--ink:#e8edf2;--soft:#a3b0bd;--line:#33404c;--bg:#12181e;--card:#1a222a;--critical:#ff8a7d;--high:#f0b04f;--medium:#7fbcf0}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,sans-serif}}
main{{max-width:1080px;margin:auto;padding:40px 20px 64px}}h1{{font-size:34px;line-height:1.2;margin:0 0 8px}}h2{{margin:44px 0 12px;font-size:22px}}
.lead{{color:var(--soft);max-width:68ch;margin:0 0 20px}}.status{{border:1px solid var(--line);background:var(--card);border-radius:8px;padding:14px 16px}}
dl{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}}dl div{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px}}
dt{{color:var(--soft);font-size:14px}}dd{{margin:0;font-size:28px;font-weight:600;font-variant-numeric:tabular-nums}}
ol{{list-style:none;margin:0;padding:0}}ol li{{display:grid;grid-template-columns:72px 1fr auto;gap:16px;padding:10px 0;border-bottom:1px solid var(--line);align-items:baseline}}
ol p{{margin:0}}time{{font-variant-numeric:tabular-nums;font-weight:600}}ol .critical time,td.critical{{color:var(--critical)}}ol .high time,td.high{{color:var(--high)}}ol .medium time,td.medium{{color:var(--medium)}}
td.critical,td.high,td.medium{{font-weight:600}}small{{color:var(--soft)}}.wrap{{overflow-x:auto;border:1px solid var(--line);border-radius:8px;background:var(--card)}}
table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line)}}th{{color:var(--soft)}}tr:last-child td{{border:0}}
@media(max-width:600px){{ol li{{grid-template-columns:64px 1fr}}ol small{{grid-column:2}}}}
</style></head><body><main>
<h1>Splunk SOC lab report</h1>
<p class="lead">A Splunk app that finds one full attack, from a guessed VPN password to data theft, inside a day of normal office activity. All logs are simulated.</p>
<p class="status">{escape(status)}</p>
<dl><div><dt>Log events</dt><dd>{total:,}</dd></div><div><dt>Detections</dt><dd>{len(RULES)}</dd></div>
<div><dt>ATT&amp;CK techniques</dt><dd>{len(techs)}</dd></div><div><dt>Correct in Python test</dt><dd>{passed} of {len(RULES)}</dd></div></dl>
<h2>What the attacker did</h2><p class="lead">Hours and minutes after the first attack event. Colour shows severity: red is critical, amber is high, blue is medium.</p><ol>{tl}</ol>
<h2>Detections</h2><div class="wrap"><table><thead><tr><th>ID</th><th>Detection</th><th>Severity</th><th>ATT&amp;CK</th><th>Tactic</th><th>Found</th><th>Result</th></tr></thead><tbody>{rt}</tbody></table></div>
<h2>Approved activity that must not alert</h2><ul>{al}</ul>
<h2>Limits</h2><p class="lead">The data was written for this lab, so these results do not predict the false positive rate in a real company. The alert limits would need tuning on real logs first.</p>
</main></body></html>""")
print("Sigma rules:", len(SIGMA), "| techniques:", len(techs), "| Python test:", passed, "of", len(RULES))
