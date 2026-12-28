"""Check every log line quoted in the alert exercise on the case page against the original recordings.

  python tools/test_real.py     downloads the recordings first
  python tools/test_triage.py
"""
import html
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).parent.parent
CACHE = ROOT / "results" / "attack_data"


def plain(text):
    """Older recordings are plain text. Fields inside a block are named Block.Field, such as Member.Account Name."""
    for x in re.split(r"(?m)^(?=\d\d/\d\d/\d{4} \d\d:\d\d:\d\d [AP]M\r?$)", text):
        code = re.search(r"(?m)^EventCode=(\d+)", x)
        if not code:
            continue
        stamp = time.strptime(x[:22], "%m/%d/%Y %I:%M:%S %p")
        e, block = {"EventID": int(code[1]), "time": time.strftime("%Y-%m-%dT%H:%M:%S", stamp)}, ""
        for line in x.splitlines():
            if m := re.match(r"(\w+)=(.*)", line):
                e[m[1]] = m[2].strip()
            elif m := re.match(r"(\S[^:]*):\s*$", line):
                block = m[1] + "."
            elif m := re.match(r"\s+([^:]+):\s*(\S.*)", line):
                e.setdefault(block + m[1], m[2].strip())
        yield e


def events(path):
    text = (CACHE / path).read_text(encoding="utf-8", errors="replace")
    if "<Event " not in text:
        yield from plain(text)
    for x in re.findall(r"<Event .*?</Event>", text, re.S):
        e = {k: html.unescape(v) for k, v in re.findall(r"<Data Name=['\"](\w+)['\"]>(.*?)</Data>", x, re.S)}
        e["EventID"] = int(re.search(r"<EventID[^>]*>(\d+)", x)[1])
        e["time"] = re.search(r"SystemTime=['\"]([^'\"]+)", x)[1][:19]
        yield e


def matches(e, want):
    return all(re.search(v[3:], str(e.get(k, "")), re.I) if str(v).startswith("re:") else e.get(k) == v for k, v in want.items())


def problems(case):
    logs = list(events(case["file"]))
    for row in case["alert"] + case["after"]:
        want = {"EventID": row["event"], "time": row["time"], **row["log"]}
        if not any(matches(e, want) for e in logs):
            yield f"not in the recording: {want}"
    for c in case["checks"]:
        found = [e for e in logs if matches(e, c["match"])]
        n = len({e.get(c["distinct"], "").lower() for e in found}) if "distinct" in c else len(found)
        if "count" in c and n != c["count"]:
            yield f"{c['claim']}: found {n}"
        if "first" in c and min(e["time"] for e in found) != c["first"]:
            yield f"{c['claim']}: first is {min(e['time'] for e in found)}"


if __name__ == "__main__":
    cases = json.loads((Path(__file__).parent / "triage.json").read_text(encoding="utf-8"))
    real = {r["name"]: r for r in json.loads((ROOT / "docs/real_results.json").read_text(encoding="utf-8"))["results"]}
    bad = 0
    for case in cases:
        errors = list(problems(case))
        if case["rule"] not in {e["rule"] for e in real[case["recording"]]["evidence"]}:
            errors.append(f"{case['rule']} did not fire on this recording")
        print("FAIL" if errors else "ok  ", case["recording"], *errors, sep="\n       " if errors else " ")
        bad += bool(errors)
    print(f"{len(cases) - bad} of {len(cases)} alerts match the recordings")
    sys.exit(bad > 0)
