# Splunk detections, tested on recorded attacks

I wrote 18 detections in Splunk, improved them on 33 recorded attacks, locked them, and then tested them once on 20 malware recordings they had never seen. **They caught 11 of the 20, with one false alert.**

**[Open the interactive case page](https://rajul97.github.io/splunk-lab/)** to see what fired in each recording, and why nine were missed.

[![Case page listing 20 malware recordings, with the nine missed ones in red](docs/screenshots/00_case_page.png)](https://rajul97.github.io/splunk-lab/)

## Results

All results come from Splunk Enterprise 10.9.0.3, except the first version's scores on recordings, which come from the Python version of the same rules.

| Test | First version | Improved version |
|---|---|---|
| **20 unseen malware recordings** | 9 caught, 4 false alerts | **11 caught, 1 false alert** |
| 33 attack recordings used for tuning | 16 caught, 4 false alerts | 29 caught, 1 false alert |
| Simulated day of 27,013 events | 18 of 18 rules correct | 18 of 18 rules correct |

The tuning score is flattering, because I changed the rules while looking at those recordings. The unseen score is the fair one. The rules were committed before the unseen recordings were opened and have not changed since.

The recordings hold 211,286 events and come from Splunk's public [attack_data](https://github.com/splunk/attack_data) project (Apache 2.0). They include Ryuk, REvil, Conti, Clop, LockBit, Olympic Destroyer, Qakbot and Snake. This repository downloads them from a fixed version and checks each file's SHA-256. It does not copy them.

## Real attack or false alert?

[![One alert from the case page with its log lines and the two choices](docs/screenshots/17_triage.png)](https://rajul97.github.io/splunk-lab/#triage)

The case page includes [four alerts to investigate](https://rajul97.github.io/splunk-lab/#triage). Read the log, make your call, then compare it with mine. One alert is wrong, but the computer is infected anyway. `tools/test_triage.py` checks every quoted log line against the original recording.

## What the recorded attacks taught me

The first version was perfect on logs I had generated myself. Then recorded attacks showed these problems:

| Detection | What went wrong | What I changed |
|---|---|---|
| Password spray | Windows often records no address for a failed login, so the alert pointed at nobody | Names the computer when there is no address |
| LSASS memory access | Knew four access codes, and raised an alert for a normal Windows service | Checks the permission to read memory, and skips approved programs by full path |
| New services | Checked three folders, but attack tools ran from the desktop and from `C:\` | Reports any service outside the normal program folders |
| Port scan | Counted ports, so one port tried on 255 computers got through | Counts computers too |
| Backup deletion | Missed shadow copies deleted with WMIC | Covers WMIC and PowerShell too, and more wbadmin commands |

## What an analyst sees

![SOC overview dashboard in Splunk](docs/screenshots/01_overview.png)

This is the simulated day: a guessed VPN password leads to stolen credentials, 12 servers reached, 2.16 GB uploaded and deleted backups. The [incident report](docs/incident_report.md) follows it from start to finish. More screenshots are in [docs/screenshots](docs/screenshots).

```
logs -> index soc_lab -> 18 scheduled searches -> index soc_alerts -> dashboards
                                |
                          allowlist lookup
```

## What is in it

| Part | Where |
|---|---|
| 18 scheduled detections mapped to MITRE ATT&CK | `soc_siem/default/savedsearches.conf` |
| 5 dashboards: overview, findings queue, investigation, authentication, network | `soc_siem/default/data/ui/views` |
| Allowlist for approved scanners, backups and security tools | `soc_siem/lookups/soc_allowlist.csv` |
| Results for every recording, with the alert text | `docs/real_results.json` |
| 7 Sigma rules for use in other SIEMs | `sigma/` |
| Response playbooks | `docs/playbooks.md` |
| Incident report for the simulated attack | `docs/incident_report.md` |
| ATT&CK Navigator layer | `docs/attack_layer.json` |

## Run it

You need Windows, Python 3.10 or later and [Splunk Enterprise](https://www.splunk.com/en_us/download/splunk-enterprise.html), which has a free 60-day trial.

To install Splunk and this lab in one go, download the Windows `.msi` and run `install.ps1 -Msi <path to the .msi>` as administrator. It accepts the Splunk licence terms for you, asks you to choose a password and checks the lab on the simulated day.

If Splunk is already installed:

1. In PowerShell opened as administrator, from this folder: `powershell -ExecutionPolicy Bypass -File .\setup.ps1`
2. Check every detection and alert on the simulated day: `python tools\verify_live.py --wait-alerts 360`
3. Test on the recorded attacks: `python tools\test_real.py --splunk`. The first run downloads about 440 MB.
4. Open http://localhost:8000/app/soc_siem/overview.

Running `setup.ps1` again empties this lab's two indexes, `soc_lab` and `soc_alerts`, and loads fresh logs. The recorded attacks stay in their own index, `soc_real`.

## How it is tested

- `tools/test_offline.py` runs a Python version of each detection on 200 generated days. Each rule must find the attack and nothing else.
- `tools/test_real.py` runs the detections on the 53 recordings. With `--splunk` it runs the installed searches and fails if Splunk and Python disagree.
- `tools/verify_live.py` checks the installed searches and scheduled alerts on the simulated day.
- GitHub runs the first two in Python, and checks the Sigma rules, on every push.

## Limits

- A recording counts as caught when at least one rule gives a correct alert. For the tuning recordings, it must be the rule for that technique. It does not mean every step of the attack was found.
- Correct alerts were confirmed by searching the raw logs separately. Nobody outside the project has reviewed that.
- False alerts are counted per rule and computer. If a rule is right about a computer once, extra alerts there are not counted. In the Olympic Destroyer recording, the LSASS rule also reported Procmon, a normal admin tool.
- Some recordings simulate what a malware family does, without the malware itself.
- The recordings come from test labs. They say little about how many false alerts a busy company would get.
- `tools/real_logs.py` maps the recorded logs to this lab's simple field names. Other sources would need their own mapping.
- No rule covers file encryption, new drivers, file share activity or side-loading yet.
