"""Run every installed detection inside Splunk and compare the result with the known attacks.

Reads the search text back from Splunk, so it tests what is really installed.
The password is asked for on screen (or read from SPLUNK_PASSWORD) and is never saved.
"""
import argparse
import base64
import getpass
import json
import os
import ssl
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from generate import EXPECTED
from rules import RULES

ROOT = Path(__file__).parent.parent
NS = "/servicesNS/nobody/soc_siem"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="https://localhost:8089")
    p.add_argument("--user", default="admin")
    p.add_argument("--wait", type=int, default=180, help="seconds to wait for all events to be indexed")
    p.add_argument("--wait-alerts", type=int, default=0, help="seconds to wait for the scheduled alerts to fire")
    p.add_argument("--out", default=str(ROOT / "results"))
    a = p.parse_args()
    if urllib.parse.urlsplit(a.url).hostname not in ("localhost", "127.0.0.1"):
        sys.exit("This tool only talks to Splunk on this computer.")
    password = os.environ.get("SPLUNK_PASSWORD") or getpass.getpass(f"Splunk password for {a.user}: ")
    auth = "Basic " + base64.b64encode(f"{a.user}:{password}".encode()).decode()
    ctx = ssl.create_default_context()  # Splunk uses a self-signed certificate on localhost
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    def call(path, data=None):
        body = urllib.parse.urlencode(data).encode() if data else None
        req = urllib.request.Request(a.url + path, data=body, headers={"Authorization": auth})
        https = {"context": ctx} if a.url.startswith("https") else {}
        with urllib.request.urlopen(req, timeout=120, **https) as r:
            return r.read().decode()

    def run(spl):
        q = spl if spl.lstrip().startswith("|") else "search " + spl
        out = call(NS + "/search/jobs/export", {"search": q, "earliest_time": "-25h", "latest_time": "now",
                                                "output_mode": "json", "preview": "0"})
        msgs = [json.loads(x) for x in out.splitlines() if x.strip()]
        for m in msgs:
            for e in m.get("messages", []):
                if e.get("type") in ("ERROR", "FATAL"):
                    raise RuntimeError(e.get("text"))
        return [m["result"] for m in msgs if "result" in m]

    want = sum(sum(1 for _ in f.open(encoding="utf-8")) for f in (ROOT / "soc_siem/samples").glob("*.json"))
    end = time.time() + a.wait
    while True:
        rows = run("index=soc_lab | stats count")
        have = int(rows[0]["count"]) if rows else 0
        if have >= want or time.time() > end:
            break
        time.sleep(3)
    print(f"Events indexed: {have} of {want}")

    def check(r):
        name = f"{r['id']} {r['name']}"
        try:
            saved = json.loads(call(f"{NS}/saved/searches/{urllib.parse.quote(name)}?output_mode=json"))
            found = run(saved["entry"][0]["content"]["search"])
            got, err = sorted({x["entity"] for x in found}), None
        except Exception as e:  # report the failure, do not hide it
            found, got, err = [], [], str(e)
        return {"id": r["id"], "name": r["name"], "expected": EXPECTED[r["id"]], "found": got,
                "detail": found[0]["detail"] if found else "", "error": err,
                "passed": err is None and got == EXPECTED[r["id"]]}

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(check, RULES))
    passed = sum(r["passed"] for r in results)
    fired = None
    if a.wait_alerts:
        # A repeat alert is paused for 24 hours. Splunk remembers that even after setup.ps1 empties the alerts,
        # so end the pause for rules that have no finding.
        have_finding = {r["search_name"] for r in run("index=soc_alerts | stats count by search_name")}
        for r in RULES:
            if f"{r['id']} {r['name']}" not in have_finding:
                name = urllib.parse.quote(f"{r['id']} {r['name']}")
                call(f"{NS}/saved/searches/{name}/suppress", {"expiration": "0"})
        print("Waiting for the scheduled alerts (they run every 5 minutes)...")
        end = time.time() + a.wait_alerts
        while True:
            rows = run("index=soc_alerts | stats dc(search_name) AS n")
            fired = int(rows[0]["n"]) if rows else 0
            if fired >= len(RULES) or time.time() > end:
                break
            time.sleep(10)
        print(f"Scheduled alerts fired: {fired} of {len(RULES)}")
    ok = passed == len(results) and have == want and fired in (None, len(RULES))
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M")
    (out / "live.json").write_text(json.dumps({"when": stamp, "events": have, "events_expected": want,
                                               "passed": passed, "alerts_fired": fired, "results": results}, indent=2), encoding="utf-8")
    for r in results:
        print("PASS" if r["passed"] else "FAIL", r["id"], r["name"], "->", r["error"] or r["found"])
    print(f"\n{passed} of {len(results)} detections correct in Splunk")
    if have != want:
        print("FAIL: event count does not match the sample files")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
