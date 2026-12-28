"""The detections: 18 locked before the unseen test, and 2 added after it. Each has the SPL that Splunk runs and a Python twin used for offline tests.

Every SPL search returns: _time, entity (who or what to investigate) and detail.
"""
import re
from collections import defaultdict
from fnmatch import fnmatch
from ipaddress import ip_address, ip_network
from statistics import mean, stdev

ALLOW = [  # kind, value, reason
    ("scanner", "10.0.5.10", "Approved vulnerability scanner"),
    ("multi_host_account", "svc_backup", "Nightly backup account"),
    ("beacon_dest", "203.0.113.10", "Approved software update service"),
    ("identity_admin", "svc_iam", "Approved identity workflow"),
    ("lsass_reader", "C:/ProgramData/Microsoft/Windows Defender/Platform/*/MsMpEng.exe", "Microsoft Defender engine"),
    ("lsass_reader", "C:/Windows/System32/wbem/WmiPrvSE.exe", "Windows management service"),
    ("lsass_reader", "C:/Windows/System32/csrss.exe", "Windows session process"),
    ("lsass_reader", "C:/Windows/System32/wininit.exe", "Windows start-up process"),
    ("other_drive_program", "E:/Backup/agent.exe", "Approved backup agent"),
]
ALLOWED = defaultdict(set)
for _k, _v, _ in ALLOW:
    ALLOWED[_k].add(_v)

SCORE = {"medium": 20, "high": 40, "critical": 60}


def binned(rows, span, keys, value=None):
    """Same idea as SPL: bin _time span=X | stats ... by _time keys."""
    out = defaultdict(list)
    for e in rows:
        out[(e["ts"] // span,) + tuple(e[k] for k in keys)].append(e[value] if value else 1)
    return out


def external(ip):
    return not ip.startswith("10.")


INTERNAL = [ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def internal(ip):
    return any(ip_address(ip) in n for n in INTERNAL)


def allowed(kind, value):
    """Same as the Splunk lookup: ignores upper and lower case, and * matches anything."""
    return any(fnmatch(value.lower(), v.lower()) for v in ALLOWED[kind])


# Windows often leaves the address empty when a login fails on the computer itself, so fall back to its name.
REAL_IP = r"^(?!127\.|::1$)[0-9a-fA-F.:]+$"


def source(e):
    return e["src_ip"] if re.search(REAL_IP, e.get("src_ip") or "") else e["dest_host"]


def r001(l):
    g = binned([e for e in l["windows"] if e["EventCode"] == 4625], 600, ["src_ip", "user"])
    return {k[2] for k, v in g.items() if len(v) >= 20}


def r002(l):
    g = binned([{**e, "source": source(e)} for e in l["windows"] if e["EventCode"] == 4625], 1800, ["source"], "user")
    return {k[1] for k, v in g.items() if len(set(v)) >= 10}


def r003(l):
    fails, hits = defaultdict(list), set()
    for e in l["windows"]:
        key = (e.get("src_ip"), e["user"])
        if e["EventCode"] == 4625:
            fails[key].append(e["ts"])
        elif e["EventCode"] == 4624 and sum(e["ts"] - t < 1800 for t in fails[key]) >= 20:
            hits.add(e["user"])
    return hits


ENCODED = r"(?i)\s[-/]e(c|n[a-z]*)?\s+[a-z0-9+/=]{20,}"


def r004(l):
    return {e["dest_host"] for e in l["sysmon"] if e["EventCode"] == 1
            and e["image"].lower() in ("powershell.exe", "pwsh.exe") and re.search(ENCODED, e["command_line"])}


DUMP = r"(?i)(lsass\S*\.dmp|comsvcs\S*\s+(minidump|#\+?0*24)|procdump.*lsass)"


def r005(l):
    """0x10 is the right to read another process's memory. Checking that bit covers every access code."""
    return {e["dest_host"] for e in l["sysmon"]
            if (e["EventCode"] == 1 and re.search(DUMP, e["command_line"]))
            or (e["EventCode"] == 10 and e["target_image"].lower() == "lsass.exe"
                and int(e["granted_access"], 16) & 0x10 and not allowed("lsass_reader", e["source_path"]))}


ADMIN_GROUPS = ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "DnsAdmins",
                "Account Operators", "Backup Operators", "Server Operators")


def r006(l):
    return {e["user"] for e in l["windows"]
            if e["EventCode"] in (4728, 4732, 4756) and e["group_name"] in ADMIN_GROUPS
            and not allowed("identity_admin", e["user"])}


def r007(l):
    return {e["dest_host"] for e in l["windows"] if e["EventCode"] == 1102}


NORMAL_PATH = (r"(?i)^\W?(/\?\?/)?(%systemroot%|systemroot|system32|c:/windows|c:/program files( \(x86\))?"
               r"|c:/programdata/microsoft/windows defender)/")
RISKY_SERVICE = r"(?i)(/temp/|psexesvc|paexec|remcomsvc|winexesvc)"
RISKY_TASK = r"(?i)(/temp/|%temp%|/users/public/|/appdata/|\bmshta\b|https?://|\s-e(c|n[a-z]*)?\s)"


def r008(l):
    return {e["dest_host"] for e in l["windows"] if e["EventCode"] == 7045
            and (not re.search(NORMAL_PATH, e["service_path"]) or re.search(RISKY_SERVICE, e["service_path"]))}


def r009(l):
    return {e["dest_host"] for e in l["windows"] if e["EventCode"] == 4698 and re.search(RISKY_TASK, e["task_command"])}


def r010(l):
    g = binned([e for e in l["windows"] if e["EventCode"] == 4769 and e["ticket_encryption"] == "0x17"],
               600, ["user"], "service_name")
    return {k[1] for k, v in g.items() if len(set(v)) >= 5}


def r011(l):
    g = binned([e for e in l["linux"] if e["event"] == "ssh_failed"], 600, ["src_ip", "dest_host"])
    return {k[1] for k, v in g.items() if len(v) >= 10}


def r012(l):
    ports = binned(l["firewall"], 300, ["src_ip"], "dest_port")
    hosts = binned([e for e in l["firewall"] if internal(e["dest_ip"])], 300, ["src_ip"], "dest_ip")
    many = {k[1] for g in (ports, hosts) for k, v in g.items() if len(set(v)) >= 50}
    return {ip for ip in many if not allowed("scanner", ip)}


def r013(l):
    g = binned([e for e in l["firewall"] if e["action"] == "allowed" and external(e["dest_ip"])],
               3600, ["src_ip", "dest_ip"], "bytes_out")
    return {k[1] for k, v in g.items() if sum(v) >= 500_000_000}


def r014(l):
    g = binned([e for e in l["dns"] if len(e["query"]) >= 50], 3600, ["src_ip", "domain"], "query")
    return {k[1] for k, v in g.items() if len(set(v)) >= 100}


def r015(l):
    times, hits = defaultdict(list), set()
    for e in l["firewall"]:
        if e["action"] == "allowed" and external(e["dest_ip"]) and e["dest_ip"] not in ALLOWED["beacon_dest"]:
            times[(e["src_ip"], e["dest_ip"])].append(e["ts"])
    for (src, _), ts in times.items():
        ts.sort()
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        if len(ts) >= 50 and 30 <= mean(gaps) <= 3600 and stdev(gaps) / mean(gaps) < 0.2:
            hits.add(src)
    return hits


def r016(l):
    rx = re.compile(r"(?i)(union\s+select|'\s*or\s*'1'='1|\.\./\.\./)")
    g = binned([e for e in l["web"] if rx.search(e["uri"])], 600, ["src_ip"])
    return {k[1] for k, v in g.items() if len(v) >= 5}


def r017(l):
    seen, hits = defaultdict(list), set()
    for e in l["windows"]:
        if e["EventCode"] == 4624 and e["LogonType"] == 3 and e["user"] not in ALLOWED["multi_host_account"]:
            seen[e["user"]].append(e)
            if len({x["dest_host"] for x in seen[e["user"]] if e["ts"] - x["ts"] < 900}) >= 8:
                hits.add(e["user"])
    return hits


NO_RECOVERY = (r"(?i)(vssadmin.*(delete\s+shadows|resize\s+shadowstorage)|wmic.*shadowcopy.*delete"
               r"|win32_shadowcopy.*(delete|remove)|wbadmin.*delete\s+(catalog|systemstatebackup|backup)|recoveryenabled\s+no)")


def r018(l):
    return {e["dest_host"] for e in l["sysmon"] if e["EventCode"] == 1 and re.search(NO_RECOVERY, e["command_line"])}



OTHER_DRIVE = r"(?i)^[abd-z]:/"
LOADERS = ("rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe")
OTHER_DRIVE_FILE = r"(?i)(^|[^\w/-])[abd-z]:\W"


def r019(l):
    """A program on a drive other than C:, or a Windows loader opening a file there."""
    return {e["dest_host"] for e in l["sysmon"] if e["EventCode"] == 1
            and (re.search(OTHER_DRIVE, e.get("image_path", ""))
                 or (e["image"].lower() in LOADERS and re.search(OTHER_DRIVE_FILE, e["command_line"])))
            and not allowed("other_drive_program", e.get("image_path", ""))}


REMOTE_OR_USER_FILE = r"(?i)(scrobj\.dll|https?:|\W(temp|appdata|downloads|public|programdata)\W)"
USUAL_FILE = r"(?i)\.(dll|ocx|ax|acm|cpl|drv|tsp)\b"
HAS_FILE = r"(?i)regsvr32(\.exe)?\W*\s.*\w\.\w"


def r020(l):
    """regsvr32 started by a program outside the normal folders, or given a remote, user-folder or oddly named file."""
    return {e["dest_host"] for e in l["sysmon"] if e["EventCode"] == 1 and e["image"].lower() == "regsvr32.exe"
            and ((e.get("parent_path") and not re.search(NORMAL_PATH, e["parent_path"]))
                 or re.search(REMOTE_OR_USER_FILE, e["command_line"])
                 or (re.search(HAS_FILE, e["command_line"]) and not re.search(USUAL_FILE, e["command_line"])))}


END = " | table _time entity detail"
RULES = [
    dict(id="SOC-001", name="Brute force on one account", sev="medium", mitre="T1110.001", tactic="Credential Access", fn=r001,
         action="Check whether any login succeeded, then reset the password and block the source IP.",
         spl='`soc(windows)` EventCode=4625 | bin _time span=10m | stats count by _time src_ip user | where count>=20 | eval entity=user, detail=count." failed logins from ".src_ip'),
    dict(id="SOC-002", name="Password spray across many accounts", sev="high", mitre="T1110.003", tactic="Credential Access", fn=r002,
         action="Block the source IP and check every targeted account for a successful login.",
         spl=f'`soc(windows)` EventCode=4625 | eval source=if(match(src_ip,"{REAL_IP}"),src_ip,dest_host) | bin _time span=30m | stats dc(user) AS users count by _time source | where users>=10 | eval entity=source, detail=users." accounts tried in ".count." attempts"'),
    dict(id="SOC-003", name="Successful login after many failures", sev="critical", mitre="T1078", tactic="Initial Access", fn=r003,
         action="Treat the account as compromised: disable it, end sessions and review what it did next.",
         spl='`soc(windows)` EventCode IN (4624,4625) | sort 0 _time | streamstats time_window=30m count(eval(EventCode=4625)) AS fails by src_ip user | where EventCode=4624 AND fails>=20 | eval entity=user, detail="Login from ".src_ip." after ".fails." failures"'),
    dict(id="SOC-004", name="Encoded PowerShell command", sev="high", mitre="T1059.001", tactic="Execution", fn=r004,
         action="Decode the command, check the parent process and isolate the host if it is malicious.",
         spl=f'`soc(sysmon)` EventCode=1 image IN ("powershell.exe","pwsh.exe") | regex command_line="{ENCODED}" | eval entity=dest_host, detail=user." ran encoded PowerShell from ".parent_image'),
    dict(id="SOC-005", name="LSASS memory access", sev="critical", mitre="T1003.001", tactic="Credential Access", fn=r005,
         action="Isolate the host and reset credentials of everyone who logged in to it.",
         spl=f'`soc(sysmon)` ((EventCode=10 target_image="lsass.exe") OR EventCode=1) | where (EventCode=1 AND match(command_line,"{DUMP}")) OR (EventCode=10 AND bit_and(tonumber(substr(granted_access,3),16),16)=16) | `drop_allowed(lsass_reader,source_path)` | eval entity=dest_host, detail=if(EventCode=1,"LSASS dump command: ".command_line,source_image." opened LSASS with ".granted_access)'),
    dict(id="SOC-006", name="Account added to an admin group", sev="critical", mitre="T1098", tactic="Persistence", fn=r006,
         action="Confirm a change ticket exists. If not, remove the member and disable both accounts.",
         spl="`soc(windows)` EventCode IN (4728,4732,4756) group_name IN (" + ",".join(f'"{g}"' for g in ADMIN_GROUPS) + ') | `drop_allowed(identity_admin,user)` | eval entity=user, detail="Added ".target_user." to ".group_name'),
    dict(id="SOC-007", name="Windows security log cleared", sev="high", mitre="T1685.005", tactic="Defense Impairment", fn=r007,
         action="Find who cleared it and rebuild the timeline from the copies already in Splunk.",
         spl='`soc(windows)` EventCode=1102 | eval entity=dest_host, detail="Security log cleared by ".user'),
    dict(id="SOC-008", name="Service installed from an unusual path", sev="high", mitre="T1543.003", tactic="Persistence", fn=r008,
         action="Collect the file, stop the service and check the installing account.",
         spl=f'`soc(windows)` EventCode=7045 | where NOT match(service_path,"{NORMAL_PATH}") OR match(service_path,"{RISKY_SERVICE}") | eval entity=dest_host, detail=service_name." runs ".service_path'),
    dict(id="SOC-009", name="Suspicious scheduled task", sev="medium", mitre="T1053.005", tactic="Persistence", fn=r009,
         action="Collect the file, remove the task and check the creating account.",
         spl=f'`soc(windows)` EventCode=4698 | regex task_command="{RISKY_TASK}" | eval entity=dest_host, detail=task_name." runs ".task_command'),
    dict(id="SOC-010", name="Kerberoasting", sev="high", mitre="T1558.003", tactic="Credential Access", fn=r010,
         action="Reset the requested service account passwords and move them to AES encryption.",
         spl='`soc(windows)` EventCode=4769 ticket_encryption="0x17" | bin _time span=10m | stats dc(service_name) AS services by _time user | where services>=5 | eval entity=user, detail="RC4 tickets requested for ".services." services"'),
    dict(id="SOC-011", name="SSH brute force", sev="medium", mitre="T1110.001", tactic="Credential Access", fn=r011,
         action="Block the source IP and allow key-based SSH only.",
         spl='`soc(linux)` event="ssh_failed" | bin _time span=10m | stats count by _time src_ip dest_host | where count>=10 | eval entity=src_ip, detail=count." failed SSH logins on ".dest_host'),
    dict(id="SOC-012", name="Port scan", sev="medium", mitre="T1046", tactic="Discovery", fn=r012,
         action="Identify the scanning host. If it is not an approved scanner, isolate it.",
         spl='`soc(firewall)` | eval inside=if(cidrmatch("10.0.0.0/8",dest_ip) OR cidrmatch("172.16.0.0/12",dest_ip) OR cidrmatch("192.168.0.0/16",dest_ip),dest_ip,null()) | bin _time span=5m | stats dc(dest_port) AS ports dc(inside) AS hosts by _time src_ip | where ports>=50 OR hosts>=50 | `drop_allowed(scanner,src_ip)` | eval entity=src_ip, detail=ports." ports on ".hosts." internal hosts tried in 5 minutes"'),
    dict(id="SOC-013", name="Large upload to an external address", sev="critical", mitre="T1048", tactic="Exfiltration", fn=r013,
         action="Block the destination, isolate the host and find out which data left.",
         spl='`soc(firewall)` action="allowed" | where NOT cidrmatch("10.0.0.0/8",dest_ip) | bin _time span=1h | stats sum(bytes_out) AS bytes by _time src_ip dest_ip | where bytes>=500000000 | eval entity=src_ip, detail=round(bytes/1000000)." MB sent to ".dest_ip'),
    dict(id="SOC-014", name="DNS tunnelling", sev="high", mitre="T1071.004", tactic="Command and Control", fn=r014,
         action="Block the domain and inspect the process making the queries.",
         spl='`soc(dns)` | where len(query)>=50 | bin _time span=1h | stats dc(query) AS queries by _time src_ip domain | where queries>=100 | eval entity=src_ip, detail=queries." long unique queries to ".domain'),
    dict(id="SOC-015", name="Beaconing to an external address", sev="high", mitre="T1071.001", tactic="Command and Control", fn=r015,
         action="Block the destination and find the process that owns the connection.",
         spl='`soc(firewall)` action="allowed" | where NOT cidrmatch("10.0.0.0/8",dest_ip) | `drop_allowed(beacon_dest,dest_ip)` | sort 0 src_ip dest_ip _time | streamstats current=f window=1 last(_time) AS prev by src_ip dest_ip | eval gap=_time-prev | stats min(_time) AS _time count avg(gap) AS avg_gap stdev(gap) AS sd by src_ip dest_ip | where count>=50 AND avg_gap>=30 AND avg_gap<=3600 AND sd/avg_gap<0.2 | eval entity=src_ip, detail=count." connections to ".dest_ip." about every ".round(avg_gap)." seconds"'),
    dict(id="SOC-016", name="Web injection or path traversal", sev="high", mitre="T1190", tactic="Initial Access", fn=r016,
         action="Block the source IP and check whether any request returned data.",
         spl=r'''`soc(web)` | regex uri="(?i)(union\s+select|'\s*or\s*'1'='1|\.\./\.\./)" | bin _time span=10m | stats count by _time src_ip dest_host | where count>=5 | eval entity=src_ip, detail=count." malicious requests to ".dest_host'''),
    dict(id="SOC-017", name="One account logging in to many hosts", sev="high", mitre="T1021.002", tactic="Lateral Movement", fn=r017,
         action="Disable the account and check each host it reached.",
         spl='`soc(windows)` EventCode=4624 LogonType=3 | `drop_allowed(multi_host_account,user)` | sort 0 _time | streamstats time_window=15m dc(dest_host) AS hosts by user | where hosts>=8 | stats max(hosts) AS hosts min(_time) AS _time by user | eval entity=user, detail="Reached ".hosts." hosts in 15 minutes"'),
    dict(id="SOC-018", name="Backup or shadow copy deletion", sev="critical", mitre="T1490", tactic="Impact", fn=r018,
         action="Isolate the host at once: this often comes just before ransomware encryption.",
         spl=f'`soc(sysmon)` EventCode=1 | regex command_line="{NO_RECOVERY}" | eval entity=dest_host, detail=user." ran ".command_line'),
    dict(id="SOC-019", name="Program run from another drive", sev="medium", mitre="T1204.002", tactic="Execution", fn=r019, added="2026-12-28",
         action="Find out whether the drive is a USB stick or an opened disk image, then check what the program started.",
         spl=f'`soc(sysmon)` EventCode=1 | eval program=coalesce(image_path,"") | where match(program,"{OTHER_DRIVE}") OR (lower(image) IN ({",".join(f'"{x}"' for x in LOADERS)}) AND match(command_line,"{OTHER_DRIVE_FILE}")) | `drop_allowed(other_drive_program,program)` | eval entity=dest_host, detail=user." ran ".command_line." from ".parent_image'),
    dict(id="SOC-020", name="Suspicious use of regsvr32", sev="high", mitre="T1218.010", tactic="Stealth", fn=r020, added="2026-12-28",
         action="Isolate the host, collect the file regsvr32 loaded and check what it started next.",
         spl=f'`soc(sysmon)` EventCode=1 image="regsvr32.exe" | eval parent=coalesce(parent_path,"") | where (parent!="" AND NOT match(parent,"{NORMAL_PATH}")) OR match(command_line,"{REMOTE_OR_USER_FILE}") OR (match(command_line,"{HAS_FILE}") AND NOT match(command_line,"{USUAL_FILE}")) | eval entity=dest_host, detail=parent_image." started ".command_line'),
]
for _r in RULES:
    _r["spl"] += END
