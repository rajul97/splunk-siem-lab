"""Offline tests. They check the Python twins and the app files, NOT Splunk itself (see verify_live.py)."""
import configparser
import sys
import time
import unittest
import xml.etree.ElementTree as ET
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from generate import EXPECTED, generate
from rules import RULES

APP = Path(__file__).parent.parent / "soc_siem"
# Thresholds were tuned on seeds 0-199, so the test uses seeds never seen during tuning.
SEEDS = range(1000, 1200)


def check_seed(seed):
    # Different seeds and different clock times, so attacks also land across time-bucket edges.
    logs = generate(seed, now=int(time.time()) - seed * 977)
    got = {r["id"]: sorted(r["fn"](logs)) for r in RULES}
    return [(seed, k, v, EXPECTED[k]) for k, v in got.items() if v != EXPECTED[k]]


class Offline(unittest.TestCase):
    def test_every_rule_on_many_seeds(self):
        with ProcessPoolExecutor(max_workers=8) as pool:
            bad = [x for res in pool.map(check_seed, SEEDS) for x in res]
        self.assertEqual(bad, [])

    def test_rules_fail_without_the_attack(self):
        empty = {k: [] for k in ("windows", "sysmon", "linux", "firewall", "dns", "web")}
        for r in RULES:
            self.assertEqual(r["fn"](empty), set(), r["id"])

    def test_dashboards_are_valid_xml(self):
        views = list((APP / "default/data/ui").rglob("*.xml"))
        self.assertGreaterEqual(len(views), 5)
        for v in views:
            ET.parse(v)

    def test_every_rule_is_a_saved_search(self):
        c = configparser.RawConfigParser(strict=True, delimiters=("=",), comment_prefixes=("#",))
        c.optionxform = str
        c.read(APP / "default/savedsearches.conf", encoding="utf-8")
        self.assertEqual(len(c.sections()), len(RULES))
        for r in RULES:
            self.assertEqual(c[f'{r["id"]} {r["name"]}']["search"], r["spl"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
