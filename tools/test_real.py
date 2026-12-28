"""Test the detections on recorded attacks from Splunk's public attack_data project.

  python tools/test_real.py                 Python version of each detection, both sets (downloads about 770 MB once)
  python tools/test_real.py --set tuning    only the technique recordings (about 63 MB)
  python tools/test_real.py --splunk        run the real searches inside the local Splunk and save the results

"tuning" recordings were used to improve the detections. "unseen" malware recordings were opened only
after the first 18 detections were committed, and those 18 were not changed afterwards.
Two detections were added later because of what the unseen set missed. Their gain on it is reported separately.
"fresh" malware recordings were chosen by file name and size, and opened only after all 20 detections were committed.
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from real_logs import read
from rules import RULES

ROOT = Path(__file__).parent.parent
CACHE = ROOT / "results" / "attack_data"
CASES = json.loads((Path(__file__).parent / "real_cases.json").read_text(encoding="utf-8"))
SOURCE = f"https://media.githubusercontent.com/media/splunk/attack_data/{CASES['commit']}/datasets/"
INDEX = "soc_real"
LOCKED = {r["id"] for r in RULES if "added" not in r}  # the detections the unseen test was run on


def fetch(item):
    path, digest = item
    f = CACHE / path
    if not (f.exists() and hashlib.sha256(f.read_bytes()).hexdigest() == digest):
        f.parent.mkdir(parents=True, exist_ok=True)
        for attempt in range(5):  # the download server sometimes stops answering
            try:
                with urllib.request.urlopen(SOURCE + path, timeout=30) as r:
                    data = r.read()
                break
            except OSError:
                if attempt == 4:
                    raise
        if hashlib.sha256(data).hexdigest() != digest:
            raise SystemExit(f"Checksum does not match: {path}")
        f.write_bytes(data)


def load(path):
    return read((CACHE / path).read_text(encoding="utf-8", errors="replace"))


def label(path):
    """The Splunk source name. It includes the checksum, so another copy of a file is never mixed in.
    v2: program paths were added to the fields, so recordings loaded by the older version are not reused."""
    return f"{path}#{CASES['sha256'][path][:8]}v2"


def offline(path):
    logs = load(path)
    return path, sum(map(len, logs.values())), {r["id"]: sorted(r["fn"](logs)) for r in RULES}


def first_18(results, out):
    """Only the first 53 recordings and the first 18 detections, so docs/real_results.json keeps its meaning."""
    keep = [{**{k: v for k, v in r.items() if k != "with_added"}, "evidence": [e for e in r["evidence"] if e["rule"] in LOCKED]}
            for r in results if r["set"] != "fresh"]
    files = {f for c in CASES["cases"] if c["set"] != "fresh" for f in c["files"]}
    return keep, sum(n for f, n, _ in out if f in files)


def score(case, found, added=False):
    """Compare what fired with the attack evidence found separately in the raw logs."""
    known = {**case["real"], **(case.get("added", {}) if added else {})}
    real = {(rule, e) for rule, names in known.items() for e in names}
    got = {(rule, e) for rule, names in found.items() for e in names}
    need = {(case["rule"], e) for e in case["real"].get(case["rule"], [])} if "rule" in case else real
    return {"name": case["name"], "set": case["set"], "caught": bool(need & got) and (need <= got or "rule" not in case),
            "correct": sorted(map(list, got & real)), "false_alerts": sorted(map(list, got - real)), "note": case.get("note", "")}


class Splunk:
    def __init__(self, url, user):
        if urllib.parse.urlsplit(url).hostname not in ("localhost", "127.0.0.1"):
            sys.exit("This tool only talks to Splunk on this computer.")
        password = os.environ.get("SPLUNK_PASSWORD") or getpass.getpass(f"Splunk password for {user}: ")
        self.url, self.auth = url, "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.ctx = ssl.create_default_context()  # Splunk uses a self-signed certificate on localhost
        self.ctx.check_hostname, self.ctx.verify_mode = False, ssl.CERT_NONE

    def call(self, path, data=None, raw=None):
        body = raw if raw is not None else urllib.parse.urlencode(data).encode() if data else None
        req = urllib.request.Request(self.url + path, data=body, headers={"Authorization": self.auth})
        with urllib.request.urlopen(req, timeout=300, context=self.ctx) as r:
            return r.read().decode()

    def search(self, spl):
        out = self.call("/servicesNS/nobody/soc_siem/search/jobs/export",
                        {"search": "search " + spl, "earliest_time": "0", "latest_time": "now", "output_mode": "json", "preview": "0"})
        rows = [json.loads(x) for x in out.splitlines() if x.strip()]
        for m in rows:
            for e in m.get("messages", []):
                if e.get("type") in ("ERROR", "FATAL"):
                    raise RuntimeError(e.get("text"))
        return [m["result"] for m in rows if "result" in m]

    def installed(self, rule):
        name = urllib.parse.quote(f"{rule['id']} {rule['name']}")
        saved = json.loads(self.call(f"/servicesNS/nobody/soc_siem/saved/searches/{name}?output_mode=json"))
        return saved["entry"][0]["content"]["search"]


def in_splunk(paths, url, user):
    """Load each recording as its own source, then run every installed search on one source at a time."""
    s = Splunk(url, user)
    try:
        s.call("/services/data/indexes", {"name": INDEX, "maxTotalDataSizeMB": 2048})
    except urllib.error.HTTPError as e:
        if e.code != 409:  # 409: the index already exists
            raise
    searches = {r["id"]: s.installed(r) for r in RULES}
    have = {r["source"]: int(r["count"]) for r in s.search(f"index={INDEX} | stats count by source")}
    want = {}
    for path in paths:
        logs = load(path)
        want[path] = {k: len(v) for k, v in logs.items() if v}
        total = sum(want[path].values())
        if have.get(label(path), 0) == total:
            continue
        if have.get(label(path), 0):
            sys.exit(f"{path} is only partly loaded. Empty the {INDEX} index and run this again.")
        # Move old recordings to recent dates by whole days, so time windows stay the same.
        shift = (int(time.time()) - max(e["ts"] for v in logs.values() for e in v)) // 86400 * 86400
        for kind, rows in logs.items():
            for i in range(0, len(rows), 5000):
                body = "".join(json.dumps({**e, "ts": e["ts"] + shift}) + "\n" for e in rows[i:i + 5000])
                q = urllib.parse.urlencode({"index": INDEX, "sourcetype": f"soc:{kind}", "source": label(path), "host": "attack_data"})
                s.call("/services/receivers/stream?" + q, raw=body.encode())
    goal = sum(sum(v.values()) for v in want.values())
    end = time.time() + 120
    while True:
        have = {r["source"]: int(r["count"]) for r in s.search(f"index={INDEX} | stats count by source")}
        if all(have.get(label(p), 0) == sum(want[p].values()) for p in paths) or time.time() > end:
            break
        time.sleep(3)
    print(f"Events in Splunk: {sum(have.get(label(p), 0) for p in paths)} of {goal}")

    def one(job):
        path, rule = job
        kind = searches[rule].split("`soc(")[1].split(")`")[0]
        if kind not in want[path]:
            return path, rule, {}
        spl = searches[rule].replace(f"`soc({kind})`", f'index={INDEX} sourcetype="soc:{kind}" source="{label(path)}"', 1)
        names = {}
        for r in s.search(spl):
            names.setdefault(r["entity"], set()).add(r["detail"][:200])
        return path, rule, names

    found, detail = {p: {} for p in paths}, {}
    with ThreadPoolExecutor(6) as pool:
        for path, rule, names in pool.map(one, [(p, r) for p in paths for r in searches]):
            found[path][rule] = sorted(names)
            detail.update({(path, rule, entity): text for entity, texts in names.items() for text in [sorted(texts)[:8]]})
    return found, detail, all(have.get(label(p), 0) == sum(want[p].values()) for p in paths)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--set", choices=("tuning", "unseen", "fresh", "all"), default="all")
    p.add_argument("--splunk", action="store_true")
    p.add_argument("--save", action="store_true", help="save the results of the added detections")
    p.add_argument("--url", default="https://127.0.0.1:8089")
    p.add_argument("--user", default="admin")
    a = p.parse_args()
    cases = [c for c in CASES["cases"] if a.set in ("all", c["set"])]
    paths = sorted({f for c in cases for f in c["files"]})
    with ThreadPoolExecutor(6) as pool:
        list(pool.map(fetch, [(f, CASES["sha256"][f]) for f in paths]))
    with ProcessPoolExecutor(4) as pool:
        out = list(pool.map(offline, paths))
    events, python = sum(n for _, n, _ in out), {f: r for f, _, r in out}
    found, detail, ok = python, {}, True
    if a.splunk:
        found, detail, ok = in_splunk([f for f, n, _ in out if n], a.url, a.user)
        for f, n, r in out:
            found.setdefault(f, {})
            for rule in r:
                if found[f].get(rule, []) != r[rule]:
                    ok = False
                    print("DIFFERENT", f, rule, "Splunk:", found[f].get(rule), "Python:", r[rule])
    results = []
    for c in cases:
        merged = {}
        for f in c["files"]:
            for rule, names in found[f].items():
                merged.setdefault(rule, set()).update(names)
        row = score(c, merged if c["set"] == "fresh" else {k: v for k, v in merged.items() if k in LOCKED})
        if c["set"] == "fresh":
            row["locked"] = {k: v for k, v in score(c, {k: v for k, v in merged.items() if k in LOCKED}).items() if k in ("caught", "correct", "false_alerts")}
        else:
            both = score(c, merged, added=True)
            row["with_added"] = {k: both[k] for k in ("caught", "correct", "false_alerts")}
        row["evidence"] = [{"rule": rule, "entity": entity, "details": texts, "correct": [rule, entity] in row.get("with_added", row)["correct"]}
                           for (path, rule, entity), texts in sorted(detail.items()) if path in c["files"]]
        results.append(row)
    summary = {}
    for name in ("tuning", "unseen", "fresh", "tuning_with_added", "unseen_with_added", "fresh_locked"):
        base, _, view = name.partition("_")
        rows = [r[view] if view else r for r in results if r["set"] == base]
        if rows:
            summary[name] = {"recordings": len(rows), "caught": sum(r["caught"] for r in rows),
                             "false_alerts": sum(len(r["false_alerts"]) for r in rows)}
    for r in results:
        print("CAUGHT" if r["caught"] else "missed", f"[{r['set']}]", r["name"], "| false alerts:", r["false_alerts"] or "none")
    print(json.dumps(summary, indent=1), f"\n{events} events read")
    if a.splunk and a.set == "all" and ok:
        first, first_events = first_18(results, out)
        (ROOT / "docs/real_results.json").write_text(json.dumps(
            {"when": time.strftime("%Y-%m-%d %H:%M"), "where": "Splunk Enterprise", "events": first_events,
             "summary": {k: summary[k] for k in ("tuning", "unseen")},
             "before": CASES["before"], "results": first}, indent=1) + "\n", encoding="utf-8", newline="\n")
        print("Saved docs/real_results.json")
    if (a.splunk or a.save) and a.set == "all" and ok:
        fresh = [{"name": r["name"], "caught": r["caught"], "caught_by_first_18": r["locked"]["caught"],
                  "rules": sorted({x[0] for x in r["correct"]}), "false_alerts": r["false_alerts"], "note": r["note"]}
                 for r in results if r["set"] == "fresh"]
        gained = [r["name"] for r in results if r["set"] == "unseen" and r["with_added"]["caught"] > r["caught"]]
        (ROOT / "docs/added_results.json").write_text(json.dumps(
            {"where": "Splunk Enterprise" if a.splunk else "Python version of each detection", "events": events,
             "how_fresh_was_chosen": CASES["fresh_choice"], "summary": summary, "unseen_now_caught": gained, "fresh": fresh},
            indent=1) + "\n", encoding="utf-8", newline="\n")
        print("Saved docs/added_results.json")
    # The result must not get worse than the published one.
    good = all(summary[k]["caught"] >= CASES["published"][k]["caught"]
               and summary[k]["false_alerts"] <= CASES["published"][k]["false_alerts"] for k in summary)
    return 0 if ok and good else 1


if __name__ == "__main__":
    sys.exit(main())
