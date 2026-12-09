"""Test the IISBleed Sigma and YARA rules against known hit/miss cases.

Usage:
    pip install pysigma yara-python pyyaml
    python tests/test_rules.py
"""
import pathlib
import re
import sys

import yaml
import yara
from sigma.rule import SigmaRule

ROOT = pathlib.Path(__file__).resolve().parent.parent
SIGMA = ROOT / "rules/sigma/iisbleed_w3wp_spawns_shell_lolbin_recon.yml"
YARA = ROOT / "rules/yara/iisbleed_sysmon_w3wp_child.yar"
YARAL = ROOT / "rules/yara-l/iisbleed_w3wp_spawns_shell_lolbin_or_recon.yaral"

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


def main():
    failures = 0
    sigma_text = SIGMA.read_text()
    SigmaRule.from_yaml(sigma_text)  # validates the rule structure
    children = [
        v[1:-4].lower()
        for v in yaml.safe_load(sigma_text)["detection"]["selection_child"]["Image|endswith"]
    ]

    # The three rule formats must watch the same executables in the same order.
    yara_list = re.search(r"\\\\\((.*?)\)\\\.exe<", YARA.read_text()).group(1).split("|")
    yaral_list = re.search(r"\\\\\((bash.*?)\)\\\.exe\$", YARAL.read_text()).group(1).split("|")
    if not (children == yara_list == yaral_list):
        print("FAIL: executable lists differ between Sigma, YARA and YARA-L")
        failures += 1

    rule = yara.compile(filepath=str(YARA))
    for parent, image, expected in CASES:
        sigma_hit = parent.lower().endswith("\\w3wp.exe") and any(
            image.lower().endswith("\\" + c + ".exe") for c in children
        )
        yara_hits = [bool(rule.match(data=sysmon_xml(image, parent, q))) for q in ('"', "'")]
        ok = sigma_hit == expected and all(h == expected for h in yara_hits)
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {'hit ' if expected else 'miss'}  {image}")

    print(f"\n{len(children)} executables watched, {failures} failure(s)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
