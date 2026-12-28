"""Read recorded attack logs from Splunk's public attack_data project and rename the fields to match this lab.

The logs were recorded by the Splunk Threat Research Team while running real attack tools in a test network.
Source: https://github.com/splunk/attack_data (Apache-2.0). They are downloaded, never copied into this repository.
"""
import calendar
import re
import time
from html import unescape

TEXT_EVENT = re.compile(r"(?m)^(?=\d\d/\d\d/\d{4} \d\d:\d\d:\d\d [AP]M\r?$)")
XML_EVENT = re.compile(r"<Event .*?</Event>", re.S)
SSH_FAIL = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\S* (\S+) sshd\S*: error: PAM: Authentication failure for (?:illegal user )?(\S+) from (\S+)")


def slashes(path):
    return path.replace("\\", "/")


def base(path):
    return slashes(path).strip('"').rsplit("/", 1)[-1]


def when(text):
    return calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S"))


def field(text, label, block=None):
    """Value of 'Label:   value' in a plain-text Windows event, optionally inside a named block."""
    if block:
        text = text.split(block + ":", 1)[-1]
    m = re.search(r"(?m)^[ \t]*" + re.escape(label) + r":[ \t]*(\S[^\r\n]*)", text)
    return m[1].strip() if m else ""


def task_command(xml):
    xml = unescape(xml)
    parts = [re.search(rf"<{t}>(.*?)</{t}>", xml, re.S) for t in ("Command", "Arguments")]
    return slashes(" ".join(p[1].strip() for p in parts if p))


def clean_ip(ip):
    return ip.replace("::ffff:", "")


def from_xml(event, add):
    head, _, body = event.partition("</System>")
    code = int(re.search(r"<EventID[^>]*>(\d+)<", head)[1])
    host = re.search(r"<Computer>(.*?)<", head)[1]
    ts = when(re.search(r"SystemTime=['\"]([^'\"]+)", head)[1])
    d = {k: unescape(v) for k, v in re.findall(r"<Data Name=['\"](\w+)['\"]>(.*?)</Data>", body, re.S)}
    if "Sysmon" in head:
        sysmon(code, ts, host, d, add)
    else:
        if code == 1102:
            m = re.search(r"<SubjectUserName>(.*?)<", body)
            d["SubjectUserName"] = m[1] if m else ""
        windows(code, ts, host, d, add)


def sysmon(code, ts, host, d, add):
    if code == 1:
        add("sysmon", ts, EventCode=1, user=d.get("User", ""), dest_host=host, parent_image=base(d.get("ParentImage", "")),
            image=base(d.get("Image", "")), image_path=slashes(d.get("Image", "")),
            parent_path=slashes(d.get("ParentImage", "")), command_line=d.get("CommandLine", ""))
    elif code == 10:
        add("sysmon", ts, EventCode=10, user=d.get("SourceUser", ""), dest_host=host, source_image=base(d["SourceImage"]),
            source_path=slashes(d["SourceImage"]), target_image=base(d["TargetImage"]), granted_access=d["GrantedAccess"].lower())
    elif code == 22:
        q = d.get("QueryName", "").rstrip(".")
        add("dns", ts, src_ip=host, query=q, domain=".".join(q.split(".")[-2:]))


def windows(code, ts, host, d, add):
    if code in (4624, 4625):
        add("windows", ts, EventCode=code, user=d.get("TargetUserName", ""), src_ip=clean_ip(d.get("IpAddress", "")),
            dest_host=host, LogonType=int(d.get("LogonType") or 0))
    elif code in (4728, 4732, 4756):
        add("windows", ts, EventCode=code, user=d["SubjectUserName"], target_user=d["MemberSid"].split("\\")[-1],
            group_name=d["TargetUserName"], dest_host=host)
    elif code == 1102:
        add("windows", ts, EventCode=code, user=d["SubjectUserName"], dest_host=host)
    elif code == 7045:
        add("windows", ts, EventCode=code, user="", dest_host=host, service_name=d["ServiceName"],
            service_path=slashes(d["ImagePath"]))
    elif code == 4698:
        add("windows", ts, EventCode=code, user=d["SubjectUserName"], dest_host=host, task_name=d["TaskName"],
            task_command=task_command(d["TaskContent"]))
    elif code == 4769:
        add("windows", ts, EventCode=code, user=d["TargetUserName"].split("@")[0], src_ip=clean_ip(d["IpAddress"]),
            dest_host=host, service_name=d["ServiceName"], ticket_encryption=d["TicketEncryptionType"].lower())


def from_text(event, add):
    m = re.search(r"EventCode=(\d+)", event)
    if not m:
        return
    code, host = int(m[1]), re.search(r"ComputerName=(\S+)", event)[1]
    ts = calendar.timegm(time.strptime(event[:22], "%m/%d/%Y %I:%M:%S %p"))
    d = {}
    if code in (4624, 4625):
        block = "New Logon" if code == 4624 else "Account For Which Logon Failed"
        d = dict(TargetUserName=field(event, "Account Name", block), LogonType=field(event, "Logon Type"),
                 IpAddress=field(event, "Source Network Address"))
    elif code in (4728, 4732, 4756):
        d = dict(SubjectUserName=field(event, "Account Name", "Subject"), MemberSid=field(event, "Security ID", "Member"),
                 TargetUserName=field(event, "Group Name") or field(event, "Account Name", "Group"))
    elif code == 1102:
        d = dict(SubjectUserName=field(event, "Account Name"))
    elif code == 7045:
        d = dict(ServiceName=field(event, "Service Name"), ImagePath=field(event, "Service File Name"))
    elif code == 4698:
        d = dict(SubjectUserName=field(event, "Account Name"), TaskName=field(event, "Task Name"), TaskContent=event)
    elif code == 4769:
        d = dict(TargetUserName=field(event, "Account Name"), ServiceName=field(event, "Service Name"),
                 IpAddress=field(event, "Client Address"), TicketEncryptionType=field(event, "Ticket Encryption Type"))
    windows(code, ts, host, d, add)


def read(text):
    """Return logs in the same shape as generate(): {"windows": [...], "sysmon": [...], ...}."""
    logs = {k: [] for k in ("windows", "sysmon", "linux", "firewall", "dns", "web")}

    def add(kind, ts, **f):
        logs[kind].append({"ts": ts, **f})

    if "<Event " in text:
        for e in XML_EVENT.findall(text):
            from_xml(e, add)
    elif "LogName=" in text:
        for e in TEXT_EVENT.split(text):
            if e.strip():
                from_text(e, add)
    elif "sshd" in text:
        for ts, host, user, ip in SSH_FAIL.findall(text):
            add("linux", when(ts), event="ssh_failed", user=user, src_ip=ip, dest_host=host)
    else:  # AWS VPC flow logs
        for line in text.splitlines():
            f = line.split()
            if len(f) == 14 and f[13] == "OK":
                add("firewall", int(f[10]), src_ip=f[3], dest_ip=f[4], dest_port=int(f[6]),
                    action="allowed" if f[12] == "ACCEPT" else "blocked", bytes_out=int(f[9]))
    for rows in logs.values():
        rows.sort(key=lambda e: e["ts"])
    return logs
