"""Generate SIMULATED security logs: normal activity, look-alike noise and one attack story.

All external addresses are from the documentation ranges 198.51.100.0/24 and 203.0.113.0/24.
"""
import argparse
import base64
import json
import random
import time
from pathlib import Path

USERS = ["a.shah", "b.jones", "c.evans", "d.price", "e.morgan", "f.ali", "g.hughes", "h.lewis",
         "i.begum", "j.patel", "k.owen", "l.wood", "m.khan", "n.davies", "o.clark", "p.singh",
         "q.reed", "r.thomas", "s.bevan", "t.green", "u.rees", "v.hill", "w.james", "x.li",
         "y.cole", "z.ahmed", "aa.ward", "bb.gray", "cc.bell", "dd.cook", "ee.kaur", "ff.moss",
         "gg.hart", "hh.lane", "ii.nash", "jj.pope", "kk.ross", "ll.shaw", "mm.todd", "nn.webb"]
WORKSTATIONS = {f"WS-{i:03d}": f"10.0.1.{i}" for i in range(1, 41)}
SERVERS = {f"SRV-{i:02d}": f"10.0.2.{i}" for i in range(1, 21)}
HOST_OF = dict(zip(USERS, WORKSTATIONS))
PUBLIC = [f"203.0.113.{i}" for i in range(100, 130)]
VICTIM, VICTIM_HOST = "m.khan", HOST_OF["m.khan"]
VICTIM_IP = WORKSTATIONS[VICTIM_HOST]

# What each detection must report, and nothing else.
EXPECTED = {
    "SOC-001": ["m.khan"], "SOC-002": ["198.51.100.23"], "SOC-003": ["m.khan"],
    "SOC-004": [VICTIM_HOST], "SOC-005": [VICTIM_HOST], "SOC-006": ["m.khan"],
    "SOC-007": ["SRV-05"], "SOC-008": ["SRV-05"], "SOC-009": [VICTIM_HOST],
    "SOC-010": ["m.khan"], "SOC-011": ["198.51.100.90"], "SOC-012": [VICTIM_IP],
    "SOC-013": ["10.0.2.5"], "SOC-014": [VICTIM_IP], "SOC-015": [VICTIM_IP],
    "SOC-016": ["198.51.100.61"], "SOC-017": ["m.khan"], "SOC-018": ["SRV-05"],
    "SOC-019": ["WS-021"], "SOC-020": ["WS-021"],
}


def generate(seed=7, now=None):
    r = random.Random(seed)
    now = int(now or time.time())
    day = now - 23 * 3600
    logs = {k: [] for k in ("windows", "sysmon", "linux", "firewall", "dns", "web")}

    def add(kind, ts, **f):
        logs[kind].append({"ts": int(ts), **f})

    def any_time():
        return r.randint(day, now - 300)

    q = random.Random(f"added {seed}")  # its own stream, so the first attack stays exactly as it was

    def added_time():
        return q.randint(day, now - 300)

    def encoded(cmd):
        return base64.b64encode(cmd.encode("utf-16le")).decode()

    # ---------- normal activity ----------
    for _ in range(4000):
        u = r.choice(USERS)
        net = r.random() < 0.3
        host = r.choice(list(SERVERS)) if net else HOST_OF[u]
        add("windows", any_time(), EventCode=4624, user=u, src_ip=WORKSTATIONS[HOST_OF[u]],
            dest_host=host, LogonType=3 if net else 2)
    for _ in range(250):  # typing mistakes
        u, t = r.choice(USERS), any_time()
        for i in range(r.randint(1, 3)):
            add("windows", t + i * 6, EventCode=4625, user=u, src_ip=WORKSTATIONS[HOST_OF[u]],
                dest_host=HOST_OF[u], LogonType=2)
    for _ in range(1500):
        u = r.choice(USERS)
        add("windows", any_time(), EventCode=4769, user=u, src_ip=WORKSTATIONS[HOST_OF[u]],
            dest_host="SRV-01", service_name=f"svc_{r.choice(['sql','web','file','print'])}",
            ticket_encryption="0x12")
    procs = [("explorer.exe", "chrome.exe", "chrome.exe --type=renderer"),
             ("explorer.exe", "OUTLOOK.EXE", "OUTLOOK.EXE /recycle"),
             ("services.exe", "svchost.exe", "svchost.exe -k netsvcs"),
             ("explorer.exe", "powershell.exe", "powershell.exe Get-ChildItem C:/Reports")]
    for _ in range(4000):
        u = r.choice(USERS)
        parent, image, cmd = r.choice(procs)
        add("sysmon", any_time(), EventCode=1, user=u, dest_host=HOST_OF[u], parent_image=parent,
            image=image, command_line=cmd)
    for _ in range(6000):
        h = r.choice(list(WORKSTATIONS.values()))
        add("firewall", any_time(), src_ip=h, dest_ip=r.choice(PUBLIC), dest_port=r.choice([80, 443, 443, 443]),
            action="allowed", bytes_out=r.randint(500, 400_000))
    for _ in range(5000):
        h = r.choice(list(WORKSTATIONS.values()))
        d = r.choice(["example.com", "example.org", "example.net"])
        add("dns", any_time(), src_ip=h, query=f"{r.choice(['www','mail','api','cdn','login'])}.{d}", domain=d)
    for _ in range(4000):
        add("web", any_time(), src_ip=r.choice(PUBLIC), dest_host="lnx-web01", method="GET",
            uri=r.choice(["/", "/products?id=12", "/about", "/search?q=select+a+gift", "/login"]),
            status=r.choice([200, 200, 200, 304, 404]))
    for _ in range(300):
        add("linux", any_time(), dest_host="lnx-web01", user=r.choice(["deploy", "ops"]),
            src_ip="10.0.1.3", event="ssh_success")

    # ---------- look-alike noise that must NOT alert ----------
    t = any_time()
    for i in range(300):  # approved vulnerability scanner
        add("firewall", t + i // 3, src_ip="10.0.5.10", dest_ip="10.0.2.9", dest_port=1 + i,
            action="blocked", bytes_out=60)
    t = any_time()
    for i, h in enumerate(SERVERS):  # nightly backup account visits every server
        add("windows", t + i * 5, EventCode=4624, user="svc_backup", src_ip="10.0.2.20", dest_host=h, LogonType=3)
    for i in range(30):  # large INTERNAL backup copy
        add("firewall", t + i * 60, src_ip="10.0.2.9", dest_ip="10.0.2.20", dest_port=445,
            action="allowed", bytes_out=80_000_000)
    for i in range(250):  # approved update service polls on a fixed timer
        add("firewall", day + i * 300, src_ip="10.0.1.8", dest_ip="203.0.113.10", dest_port=443,
            action="allowed", bytes_out=900)
    add("windows", any_time(), EventCode=4728, user="svc_iam", target_user="new.admin",
        group_name="Domain Admins", dest_host="SRV-01")  # approved identity workflow
    add("windows", any_time(), EventCode=4728, user="a.shah", target_user="t.green",
        group_name="Finance Readers", dest_host="SRV-01")
    add("windows", any_time(), EventCode=7045, user="SYSTEM", dest_host="SRV-03",
        service_name="Backup Agent", service_path="C:/Program Files/Backup/agent.exe")
    add("windows", any_time(), EventCode=4698, user="SYSTEM", dest_host="WS-004",
        task_name="Updater", task_command="C:/Program Files/Updater/update.exe")
    add("sysmon", any_time(), EventCode=10, user="SYSTEM", dest_host="WS-009",
        source_image="MsMpEng.exe",
        source_path="C:/ProgramData/Microsoft/Windows Defender/Platform/4.18/MsMpEng.exe",
        target_image="lsass.exe", granted_access="0x1410")
    add("sysmon", added_time(), EventCode=1, user="SYSTEM", dest_host="SRV-03", parent_image="services.exe",
        parent_path="C:/Windows/System32/services.exe", image="agent.exe", image_path="E:/Backup/agent.exe",
        command_line="E:/Backup/agent.exe --nightly")  # approved program on a second drive
    add("sysmon", added_time(), EventCode=1, user="SYSTEM", dest_host="WS-012", parent_image="msiexec.exe",
        parent_path="C:/Windows/System32/msiexec.exe", image="regsvr32.exe", image_path="C:/Windows/System32/regsvr32.exe",
        command_line="regsvr32.exe /s C:/Program Files/Viewer/viewer.ocx")  # an installer registers its own file
    for i in range(3):
        add("windows", any_time(), EventCode=4769, user="d.price", src_ip="10.0.1.4", dest_host="SRV-01",
            service_name=f"svc_old{i}", ticket_encryption="0x17")

    # ---------- attack story, spread over the last day ----------
    a = now - r.randint(17 * 3600, 20 * 3600)
    for i in range(80):  # 1. password spray: 40 users, 2 tries each
        add("windows", a + i * 7, EventCode=4625, user=USERS[i % 40], src_ip="198.51.100.23",
            dest_host="VPN-01", LogonType=3)
    a += r.randint(1800, 5400)
    for i in range(60):  # 2. brute force on one account, then a successful login
        add("windows", a + i * 5, EventCode=4625, user=VICTIM, src_ip="198.51.100.77",
            dest_host="VPN-01", LogonType=3)
    add("windows", a + 310, EventCode=4624, user=VICTIM, src_ip="198.51.100.77", dest_host="VPN-01", LogonType=3)
    a += r.randint(900, 2400)
    add("sysmon", a, EventCode=1, user=VICTIM, dest_host=VICTIM_HOST, parent_image="WINWORD.EXE",
        image="powershell.exe",
        command_line="powershell.exe -nop -w hidden -enc " + encoded("Write-Output 'simulated payload'"))
    c2 = a + 30
    for i in range(200):  # 3. command-and-control beacon, 60 s with small jitter
        add("firewall", c2 + i * 60 + r.randint(-4, 4), src_ip=VICTIM_IP, dest_ip="203.0.113.50",
            dest_port=443, action="allowed", bytes_out=r.randint(300, 420))
    add("windows", a + 200, EventCode=4698, user=VICTIM, dest_host=VICTIM_HOST, task_name="OneDrive Sync",
        task_command="C:/Users/Public/sync.exe")
    a += r.randint(900, 2400)
    add("sysmon", a, EventCode=10, user=VICTIM, dest_host=VICTIM_HOST, source_image="rundll32.exe",
        source_path="C:/Windows/System32/rundll32.exe",
        target_image="lsass.exe", granted_access="0x1410")
    a += r.randint(600, 1800)
    for i in range(200):  # 4. internal port scan
        add("firewall", a + i // 2, src_ip=VICTIM_IP, dest_ip="10.0.2.5", dest_port=20 + i,
            action="blocked", bytes_out=60)
    a += r.randint(600, 1800)
    for i in range(14):  # 5. Kerberoasting
        add("windows", a + i * 6, EventCode=4769, user=VICTIM, src_ip=VICTIM_IP, dest_host="SRV-01",
            service_name=f"svc_app{i}", ticket_encryption="0x17")
    a += r.randint(600, 1800)
    for i in range(1, 13):  # 6. lateral movement
        add("windows", a + i * 18, EventCode=4624, user=VICTIM, src_ip=VICTIM_IP,
            dest_host=f"SRV-{i:02d}", LogonType=3)
    a += r.randint(600, 1200)
    add("windows", a, EventCode=7045, user=VICTIM, dest_host="SRV-05", service_name="WinHelperSvc",
        service_path="C:/Windows/Temp/helper.exe")
    add("windows", a + 120, EventCode=4728, user=VICTIM, target_user="helpdesk2",
        group_name="Domain Admins", dest_host="SRV-01")
    a += r.randint(600, 1200)
    for i in range(400):  # 7. DNS tunnelling
        label = "".join(r.choice("abcdef0123456789") for _ in range(48))
        add("dns", a + i * 3, src_ip=VICTIM_IP, query=f"{label}.tunnel.example", domain="tunnel.example")
    a += r.randint(600, 1200)
    for i in range(36):  # 8. data theft
        add("firewall", a + i * 60, src_ip="10.0.2.5", dest_ip="203.0.113.88", dest_port=443,
            action="allowed", bytes_out=60_000_000)
    a += 2400
    add("sysmon", a, EventCode=1, user=VICTIM, dest_host="SRV-05", parent_image="cmd.exe",
        image="vssadmin.exe", command_line="vssadmin.exe delete shadows /all /quiet")
    add("windows", a + 60, EventCode=1102, user=VICTIM, dest_host="SRV-05")
    b = any_time()  # 9. separate attacks on the Linux web server
    for i in range(80):
        add("linux", b + i * 3, dest_host="lnx-web01", user=r.choice(["root", "admin", "test"]),
            src_ip="198.51.100.90", event="ssh_failed")
    b = any_time()
    for i in range(30):
        add("web", b + i * 6, src_ip="198.51.100.61", dest_host="lnx-web01", method="GET",
            uri=r.choice(["/products?id=1' OR '1'='1", "/products?id=1 UNION SELECT user,pass FROM users",
                          "/download?file=../../../../etc/passwd"]), status=r.choice([200, 403, 500]))
    b = added_time()  # 10. separate: a user opens a program from a USB stick, which loads an unknown file
    user = USERS[20]
    add("sysmon", b, EventCode=1, user=user, dest_host=HOST_OF[user], parent_image="explorer.exe",
        parent_path="C:/Windows/explorer.exe", image="photos.exe", image_path="F:/photos.exe", command_line="F:/photos.exe")
    add("sysmon", b + 4, EventCode=1, user=user, dest_host=HOST_OF[user], parent_image="photos.exe",
        parent_path="F:/photos.exe", image="regsvr32.exe", image_path="C:/Windows/System32/regsvr32.exe",
        command_line="regsvr32.exe /s album.dll")
    for rows in logs.values():
        rows.sort(key=lambda e: e["ts"])
    return logs


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True)
    p.add_argument("--seed", type=int, default=7)
    args = p.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for kind, rows in generate(args.seed).items():
        (out / f"{kind}.json").write_text("".join(json.dumps(e) + "\n" for e in rows), encoding="utf-8", newline="\n")
        print(f"{kind:9} {len(rows):6} events")
