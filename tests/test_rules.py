"""Test the IISBleed rules against known hit/miss cases.

Checks that every rule format watches the same executables in the same order,
then runs the hit/miss cases through every format that can be run offline:
Sigma (matching logic), classic YARA (Sysmon XML + web shell files),
Elastic EQL, and the CrowdStrike Custom IOA regexes.

YARA-L, CrowdStrike LogScale and SentinelOne queries are checked for list
consistency only; validate them in their own consoles.

Usage:
    pip install pysigma yara-python pyyaml eql tomli
    python tests/test_rules.py
"""
import json
import pathlib
import re
import sys

import eql
import tomli
import yaml
import yara
from sigma.rule import SigmaRule

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
SIGMA = RULES / "sigma/iisbleed_w3wp_spawns_shell_lolbin_recon.yml"
YARA_SYSMON = RULES / "yara/iisbleed_sysmon_w3wp_child.yar"
YARA_WEBSHELL = RULES / "yara/iisbleed_aspx_webshell.yar"
YARAL = RULES / "yara-l/iisbleed_w3wp_spawns_shell_lolbin_or_recon.yaral"
ELASTIC_TOML = RULES / "elastic/iisbleed_w3wp_spawns_shell_lolbin_recon.toml"
ELASTIC_NDJSON = RULES / "elastic/iisbleed_w3wp_spawns_shell_lolbin_recon.ndjson"
ELASTIC_KQL = RULES / "elastic/iisbleed_hunt.kql"
CS_IOA = RULES / "crowdstrike/iisbleed_custom_ioa.json"
CS_LOGSCALE = RULES / "crowdstrike/iisbleed_logscale.query"
S1_S1QL = RULES / "sentinelone/iisbleed_star_s1ql.txt"
S1_PQ = RULES / "sentinelone/iisbleed_powerquery.txt"

W3WP = r"C:\Windows\System32\inetsrv\w3wp.exe"
NET = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
CASES = [
    (W3WP, r"C:\Windows\System32\cmd.exe", True),
    (W3WP, r"C:\Windows\System32\HOSTNAME.EXE", True),
    (W3WP, r"C:\Windows\System32\whoami.exe", True),
    (W3WP, r"C:\Windows\System32\rundll32.exe", True),
    (W3WP, r"C:\Windows\System32\certutil.exe", True),
    (W3WP, NET + r"\MSBuild.exe", True),
    (W3WP, r"C:\Windows\System32\vssadmin.exe", True),
    (W3WP, NET + r"\vbc.exe", False),
    (W3WP, NET + r"\csc.exe", False),
    (r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\whoami.exe", False),
    (W3WP, r"C:\Windows\System32\chat.exe", False),
]

# Web shell fixtures: marker strings only, deliberately non-functional.
WEBSHELL_CASES = [
    ("exec web shell",
     '<%@ Page Language="C#" %>\n// markers: System.Diagnostics.Process ProcessStartInfo '
     'Request.Form cmd.exe', True, "IISBleed_ASPX_WebShell_Process_Exec"),
    ("loader web shell",
     '<%@ Page Language="C#" %>\n// markers: Request.BinaryRead FromBase64String '
     'RijndaelManaged CreateDecryptor Assembly.Load', True, "IISBleed_ASPX_WebShell_Dynamic_Loader"),
    ("normal page",
     '<%@ Page Language="C#" %>\n<form runat="server"><asp:Label ID="Hello" runat="server" />'
     '</form>\n// Request.QueryString used for paging', False, None),
    ("admin page that runs a fixed report tool",
     '<%@ Page Language="C#" %>\n// markers: Process.Start reportgen.exe Request.Form',
     False, None),
]


def sysmon_xml(image, parent, q='"'):
    return (
        f"<Event><EventData>"
        f"<Data Name={q}RuleName{q}>-</Data>"
        f"<Data Name={q}Image{q}>{image}</Data>"
        f"<Data Name={q}FileVersion{q}>1</Data>"
        f"<Data Name={q}CommandLine{q}>x &lt;y&gt;</Data>"
        f"<Data Name={q}User{q} />"
        f"<Data Name={q}ParentProcessId{q}>4</Data>"
        f"<Data Name={q}ParentImage{q}>{parent}</Data>"
        f"</EventData></Event>"
    )


def basename(path):
    return path.split("\\")[-1]


def quoted_exes(text):
    return [e[:-4].lower() for e in re.findall(r"""["']([\w.]+\.exe)["']""", text)]


def regex_group(pattern, text):
    return re.search(pattern, text).group(1).split("|")


class Checker:
    def __init__(self):
        self.failures = 0

    def check(self, ok, label):
        self.failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {label}")


def main():
    c = Checker()

    # ---- Sigma: structure + reference list ----
    sigma_text = SIGMA.read_text()
    SigmaRule.from_yaml(sigma_text)
    children = [
        v[1:-4].lower()
        for v in yaml.safe_load(sigma_text)["detection"]["selection_child"]["Image|endswith"]
    ]

    # ---- Same list, same order, in every format ----
    elastic = tomli.loads(ELASTIC_TOML.read_text())
    eql_query = elastic["rule"]["query"]
    ndjson = json.loads(ELASTIC_NDJSON.read_text())
    cs_rule = json.loads(CS_IOA.read_text())["rules"][0]
    lists = {
        "YARA (Sysmon)": regex_group(r"\\\\\((.*?)\)\\\.exe<", YARA_SYSMON.read_text()),
        "YARA-L": regex_group(r"\\\\\((bash.*?)\)\\\.exe\$", YARAL.read_text()),
        "Elastic EQL": quoted_exes(eql_query.split("process.name :")[1]),
        "Elastic NDJSON": quoted_exes(ndjson["query"].split("process.name :")[1]),
        "Elastic KQL": quoted_exes(ELASTIC_KQL.read_text().split("process.name:")[1]),
        "CrowdStrike IOA": regex_group(r"\\\\\((.*?)\)\\\.exe", cs_rule["fields"]["Image Filename"]),
        "CrowdStrike LogScale": regex_group(r"FileName=/\^\((.*?)\)", CS_LOGSCALE.read_text()),
        "SentinelOne S1QL": quoted_exes(S1_S1QL.read_text().split("TgtProcName")[1]),
        "SentinelOne PowerQuery": quoted_exes(S1_PQ.read_text().split("tgt.process.name")[1]),
    }
    for name, lst in lists.items():
        c.check(lst == children, f"list matches Sigma ({len(lst)} executables): {name}")
    c.check(eql_query.strip() == ndjson["query"].strip(), "Elastic TOML and NDJSON queries identical")

    # ---- Hit/miss cases ----
    yara_sysmon = yara.compile(filepath=str(YARA_SYSMON))
    cs_fields = cs_rule["fields"]
    with eql.parser.elasticsearch_syntax, eql.parser.ignore_missing_functions:
        eql_ast = eql.parse_query(eql_query)

    def eql_hit(parent, image):
        hits = []
        with eql.parser.elasticsearch_syntax:
            engine = eql.PythonEngine()
            engine.add_query(eql_ast)
            engine.add_output_hook(hits.append)
            engine.stream_events([eql.Event("process", 0, {
                "host": {"os": {"type": "windows"}},
                "event": {"type": "start"},
                "process": {"name": basename(image), "parent": {"name": basename(parent)}},
            })])
        return bool(hits)

    for parent, image, expected in CASES:
        results = {
            "sigma": parent.lower().endswith("\\w3wp.exe")
            and any(image.lower().endswith("\\" + x + ".exe") for x in children),
            # both quote styles used by Sysmon XML exports must agree
            "yara (double quotes)": bool(yara_sysmon.match(data=sysmon_xml(image, parent, '"'))),
            "yara (single quotes)": bool(yara_sysmon.match(data=sysmon_xml(image, parent, "'"))),
            "eql": eql_hit(parent, image),
            "crowdstrike": bool(re.fullmatch(cs_fields["Parent Image Filename"], parent, re.I)
                                and re.fullmatch(cs_fields["Image Filename"], image, re.I)),
        }
        bad = [k for k, v in results.items() if v != expected]
        c.check(not bad, f"{'hit ' if expected else 'miss'}  {basename(image)}"
                + (f"  (wrong in: {', '.join(bad)})" if bad else ""))

    # ---- CrowdStrike's own embedded hits/misses ----
    for key, expected in (("hits", True), ("misses", False)):
        for e in cs_rule[key]:
            m = all(re.fullmatch(cs_fields[f], e[f], re.I) for f in cs_fields)
            c.check(m == expected, f"CrowdStrike IOA {'hit ' if expected else 'miss'}:{basename(e['Image Filename'])}")

    # ---- Web shell file rules ----
    yara_ws = yara.compile(filepath=str(YARA_WEBSHELL))
    for label, content, expected, rule_name in WEBSHELL_CASES:
        for enc, data in (("ascii", content.encode()), ("utf-16le", content.encode("utf-16le"))):
            matched = [m.rule for m in yara_ws.match(data=data)]
            ok = (rule_name in matched) if expected else not matched
            c.check(ok, f"web shell {'hit ' if expected else 'miss'}  {label} ({enc})")

    print(f"\n{len(children)} executables watched, {c.failures} failure(s)")
    sys.exit(1 if c.failures else 0)


if __name__ == "__main__":
    main()
