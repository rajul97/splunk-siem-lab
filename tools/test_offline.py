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

    def test_added_rules_on_edge_cases(self):
        """rule, should it alert, program, parent, command line"""
        sys32 = "C:/Windows/System32/"
        cases = [
            ("SOC-019", True, "D:/calc.exe", "C:/Windows/explorer.exe", r"D:\calc.exe"),
            ("SOC-019", True, "e:/tools/x.exe", "C:/Windows/explorer.exe", r"e:\tools\x.exe"),
            ("SOC-019", True, sys32 + "rundll32.exe", "C:/Windows/explorer.exe", r'rundll32.exe "D:\doc.dll",Start'),
            ("SOC-019", False, sys32 + "notepad.exe", "C:/Windows/explorer.exe", r"notepad.exe D:\notes.txt"),
            ("SOC-019", False, sys32 + "rundll32.exe", "C:/Windows/explorer.exe", r"rundll32.exe C:\Windows\System32\shell32.dll,Control"),
            ("SOC-019", False, "c:/windows/system32/cmd.exe", "C:/Windows/explorer.exe", "cmd.exe"),
            ("SOC-019", False, sys32 + "regsvr32.exe", sys32 + "cmd.exe", 'regsvr32 /s /n /i:"x" a.dll'),
            ("SOC-019", False, "E:/Backup/agent.exe", sys32 + "services.exe", "agent.exe"),
            ("SOC-020", True, sys32 + "regsvr32.exe", "D:/calc.exe", "regsvr32.exe 7533.dll"),
            ("SOC-020", True, sys32 + "regsvr32.exe", sys32 + "cmd.exe", "regsvr32 scrobj.dll"),
            ("SOC-020", True, sys32 + "regsvr32.exe", sys32 + "cmd.exe", r"regsvr32 /s C:\Users\a\AppData\Local\x.dll"),
            ("SOC-020", True, sys32 + "regsvr32.exe", sys32 + "cmd.exe", "regsvr32 /s report.dat"),
            ("SOC-020", False, sys32 + "regsvr32.exe", sys32 + "msiexec.exe", r'regsvr32.exe /s "C:\Program Files\App\a.dll"'),
            ("SOC-020", False, sys32 + "regsvr32.exe", "C:/Program Files (x86)/App/setup.exe", "regsvr32.exe /s a.ocx"),
            ("SOC-020", False, sys32 + "regsvr32.exe", sys32 + "cmd.exe", "regsvr32.exe"),
            ("SOC-020", False, sys32 + "regsvr32.exe", "", "regsvr32.exe /s a.dll"),
        ]
        fn = {r["id"]: r["fn"] for r in RULES}
        for rule, alert, image, parent, command in cases:
            event = dict(ts=0, EventCode=1, user="u", dest_host="PC", image=image.rsplit("/", 1)[-1], image_path=image,
                         parent_image=parent.rsplit("/", 1)[-1], parent_path=parent, command_line=command)
            self.assertEqual(bool(fn[rule]({"sysmon": [event]})), alert, (rule, command))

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
