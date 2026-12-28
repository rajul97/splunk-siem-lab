"""Write the Splunk app folder (soc_siem) from rules.py."""
import csv
import sys
from pathlib import Path
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).parent))
from rules import ALLOW, RULES, SCORE

APP = Path(__file__).parent.parent / "soc_siem"
KINDS = ("windows", "sysmon", "linux", "firewall", "dns", "web")


def put(rel, text):
    f = APP / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(text.strip() + "\n", encoding="utf-8", newline="\n")


def table(rel, header, rows):
    f = APP / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    with f.open("w", encoding="utf-8", newline="") as h:
        w = csv.writer(h, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


put("default/app.conf", """
[install]
is_configured = 1
[ui]
is_visible = 1
label = SOC SIEM Lab
[launcher]
author = SOC SIEM Lab
description = 18 detections, alerts and dashboards on simulated attack data
version = 1.0.0
[package]
id = soc_siem
""")
put("default/indexes.conf", "\n".join(f"""[{n}]
homePath = $SPLUNK_DB/{n}/db
coldPath = $SPLUNK_DB/{n}/colddb
thawedPath = $SPLUNK_DB/{n}/thaweddb
maxTotalDataSizeMB = 1024
""" for n in ("soc_lab", "soc_alerts")))
put("default/inputs.conf", "\n".join(f"""[monitor://$SPLUNK_HOME/etc/apps/soc_siem/samples/{k}.json]
index = soc_lab
sourcetype = soc:{k}
crcSalt = <SOURCE>
disabled = 0
""" for k in KINDS))
put("default/props.conf", "\n".join(f"""[soc:{k}]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\\r\\n]+)
TIME_PREFIX = "ts":\\s*
TIME_FORMAT = %s
MAX_TIMESTAMP_LOOKAHEAD = 12
KV_MODE = json
TRUNCATE = 20000
""" for k in KINDS))
put("default/transforms.conf", """
[soc_allowlist]
filename = soc_allowlist.csv
case_sensitive_match = false
match_type = WILDCARD(value)
max_matches = 1
[soc_rules]
filename = soc_rules.csv
""")
put("default/macros.conf", """
[soc(1)]
args = kind
definition = index=soc_lab sourcetype="soc:$kind$"

[drop_allowed(2)]
args = kind, field
definition = eval allow_kind="$kind$" | lookup soc_allowlist kind AS allow_kind, value AS $field$ OUTPUT reason AS allow_reason | where isnull(allow_reason) | fields - allow_kind allow_reason

[findings]
definition = index=soc_alerts | eval rule_id=mvindex(split(search_name," "),0) | dedup rule_id entity detail | lookup soc_rules rule_id OUTPUT rule_name severity score mitre tactic action
""")
put("metadata/default.meta", """
[]
access = read : [ * ], write : [ admin ]
export = none
""")
table("lookups/soc_allowlist.csv", ["kind", "value", "reason"], ALLOW)
table("lookups/soc_rules.csv", ["rule_id", "rule_name", "severity", "score", "mitre", "tactic", "action"],
      [[r["id"], r["name"], r["sev"], SCORE[r["sev"]], r["mitre"], r["tactic"], r["action"]] for r in RULES])

LEVEL = {"medium": 3, "high": 4, "critical": 5}
put("default/savedsearches.conf", "\n".join(f"""[{r['id']} {r['name']}]
description = {r['mitre']} {r['tactic']}. {r['action']}
search = {r['spl']}
dispatch.earliest_time = -24h
dispatch.latest_time = now
enableSched = 1
cron_schedule = {i % 5}-59/5 * * * *
counttype = number of events
relation = greater than
quantity = 0
alert.track = 1
alert.severity = {LEVEL[r['sev']]}
alert.digest_mode = 1
alert.suppress = 1
alert.suppress.period = 24h
action.summary_index = 1
action.summary_index._name = soc_alerts
""" for i, r in enumerate(RULES)))

# ---------- dashboards ----------
RED, AMBER, BLUE = "#C0392B", "#D68910", "#2E6DA4"


def search(q, earliest="-24h"):
    return f"<search><query>{escape(q)}</query><earliest>{earliest}</earliest><latest>now</latest></search>"


def single(title, q, color=BLUE):
    return (f'<panel><single><title>{title}</title>{search(q)}<option name="drilldown">none</option>'
            f'<option name="colorMode">block</option><option name="rangeColors">["{color}","{color}"]</option>'
            f'<option name="rangeValues">[0]</option><option name="useColors">1</option></single></panel>')


def chart(title, q, kind, extra=""):
    return (f'<panel><chart><title>{title}</title>{search(q)}<option name="charting.chart">{kind}</option>'
            f'<option name="charting.axisTitleX.visibility">collapsed</option>'
            f'<option name="charting.axisTitleY.visibility">collapsed</option>{extra}</chart></panel>')


def grid(title, q, count=20):
    return (f'<panel><table><title>{title}</title>{search(q)}<option name="count">{count}</option>'
            f'<option name="drilldown">none</option></table></panel>')


def rows(*rs):
    return "".join("<row>" + "".join(r) + "</row>" for r in rs)


NOLEGEND = '<option name="charting.legend.placement">none</option>'
STACK = '<option name="charting.chart.stackMode">stacked</option>'
SEVCOL = ('<option name="charting.fieldColors">{"critical":"#C0392B","high":"#D68910","medium":"#2E6DA4"}</option>')


def dash(name, label, body, form=""):
    tag = "form" if form else "dashboard"
    put(f"default/data/ui/views/{name}.xml", f'<{tag} version="1.1"><label>{label}</label>{form}{body}</{tag}>')


dash("overview", "SOC Overview", rows(
    [single("Findings", "`findings` | stats count"),
     single("Critical findings", '`findings` | search severity="critical" | stats count', RED),
     single("Entities at risk", "`findings` | stats dc(entity)", AMBER),
     single("Events collected", "index=soc_lab | stats count")],
    [chart("Findings over time by severity", "`findings` | timechart span=1h count by severity", "column", STACK + SEVCOL),
     chart("Findings by ATT&amp;CK tactic", "`findings` | stats count by tactic | sort - count", "bar", NOLEGEND)],
    [grid("Highest risk first", "`findings` | stats sum(score) AS risk dc(rule_id) AS detections values(rule_name) AS what_happened by entity | sort - risk")],
    [chart("Events by log source", "index=soc_lab | timechart span=1h count by sourcetype", "area", STACK)]))
dash("findings", "Findings Queue", rows(
    [grid("All findings, newest first", '`findings` | sort - _time | eval time=strftime(_time,"%d %b %H:%M") | table time severity rule_id rule_name entity detail mitre action', 50)],
    [grid("Detection coverage", '| inputlookup soc_rules | join type=left rule_id [ search `findings` | stats count AS findings by rule_id ] | fillnull value=0 findings | table rule_id rule_name severity mitre tactic findings', 20)]))
dash("authentication", "Authentication", rows(
    [chart("Logins: success and failure", '`soc(windows)` EventCode IN (4624,4625) | eval result=if(EventCode=4624,"success","failure") | timechart span=30m count by result', "line")],
    [chart("Accounts with most failures", "`soc(windows)` EventCode=4625 | top limit=10 showperc=f user", "bar", NOLEGEND),
     chart("Sources with most failures", "`soc(windows)` EventCode=4625 | top limit=10 showperc=f src_ip", "bar", NOLEGEND)],
    [grid("Admin group changes", '`soc(windows)` EventCode IN (4728,4732,4756) | eval time=strftime(_time,"%d %b %H:%M") | table time user target_user group_name dest_host')]))
dash("network", "Network and Web", rows(
    [chart("Upload volume to external addresses (MB)", '`soc(firewall)` action="allowed" | where NOT cidrmatch("10.0.0.0/8",dest_ip) | eval mb=bytes_out/1000000 | timechart span=1h sum(mb) AS MB', "area", NOLEGEND)],
    [grid("Top external uploads", '`soc(firewall)` action="allowed" | where NOT cidrmatch("10.0.0.0/8",dest_ip) | stats sum(bytes_out) AS bytes count AS connections by src_ip dest_ip | eval MB=round(bytes/1000000,1) | sort 10 - MB | table src_ip dest_ip MB connections', 10),
     grid("Longest DNS names by domain", "`soc(dns)` | eval length=len(query) | stats max(length) AS longest_name dc(query) AS unique_names by domain | sort - longest_name", 10)],
    [chart("Web responses by status", "`soc(web)` | timechart span=1h count by status", "column", STACK)]))
dash("investigate", "Investigate an Entity", rows(
    [grid("Findings for this entity", '`findings` | search entity="$entity$" | sort _time | eval time=strftime(_time,"%d %b %H:%M") | table time severity rule_name detail action')],
    [chart("Activity over time", 'index=soc_lab "$entity$" | timechart span=30m count by sourcetype', "column", STACK)],
    [grid("Raw events", 'index=soc_lab "$entity$" | sort 0 _time | eval time=strftime(_time,"%d %b %H:%M:%S") | table time sourcetype _raw', 20)]),
     '<fieldset submitButton="true" autoRun="true"><input type="text" token="entity"><label>User, host or IP address</label>'
     '<default>m.khan</default></input></fieldset>')
put("default/data/ui/nav/default.xml", """
<nav search_view="search" color="#1F3A5F">
  <view name="overview" default="true" />
  <view name="findings" />
  <view name="investigate" />
  <view name="authentication" />
  <view name="network" />
  <view name="search" />
  <view name="alerts" />
</nav>
""")
print("App written to", APP)
