# IISBleed detection rules

Detection rules for the IIS worker process (`w3wp.exe`) spawning a shell, LOLBin or recon tool, for **Sigma**, **Elastic**, **CrowdStrike Falcon**, **SentinelOne**, **Google SecOps (YARA-L)** and **YARA**.

**Severity:** High | **Action:** Detect | **Event type:** Process creation

This fires when the IIS worker process (`w3wp.exe`) starts a command shell, a script host, a Living-Off-The-Land binary (LOLBAS) or a recon tool. That is a classic sign of a web shell or of remote code execution through an IIS application pool.

## Child executables watched (grouped by threat, A–Z within each group)

| Group | Executables |
|-------|-------------|
| **1. Shells & script hosts** | bash, cmd, cscript, powershell, powershell_ise, pwsh, wscript, wsl |
| **2. Proxy / signed-binary execution** | cmstp, control, forfiles, hh, installutil, mavinject, msbuild, msiexec, mshta, msxsl, odbcconf, pcalua, regasm, regsvcs, regsvr32, rundll32, scriptrunner, syncappvpublishingserver, wmic |
| **3. Download & file transfer** | bitsadmin, certreq, certutil, curl, desktopimgdownldr, expand, finger, ftp, makecab, tftp |
| **4. Persistence & defence evasion** | at, bcdedit, icacls, netsh, reg, sc, schtasks, takeown, wevtutil |
| **5. Credential & data access** | cmdkey, diskshadow, esentutl, ntdsutil, vssadmin |
| **6. Discovery / recon** | arp, dsquery, hostname, ipconfig, klist, net, net1, netstat, nltest, nslookup, ping, qprocess, query, quser, qwinsta, route, systeminfo, tasklist, whoami |

**Deliberately excluded:** `csc.exe` and `vbc.exe`. ASP.NET spawns these from `w3wp.exe` when it compiles pages on the fly, so including them would flood you with false positives. Hunt for them separately, e.g. when their command line references a temp folder outside `Temporary ASP.NET Files`.

## Rules

| Platform | File | What it is |
|----------|------|------------|
| **Sigma** | [`rules/sigma/…recon.yml`](rules/sigma/iisbleed_w3wp_spawns_shell_lolbin_recon.yml) | Generic rule. Convert it to Splunk, Microsoft Sentinel, QRadar and others with `sigma-cli` |
| **Elastic** | [`rules/elastic/…recon.toml`](rules/elastic/iisbleed_w3wp_spawns_shell_lolbin_recon.toml) | EQL detection rule in Elastic's `detection-rules` format, with full MITRE mapping |
| | [`rules/elastic/…recon.ndjson`](rules/elastic/iisbleed_w3wp_spawns_shell_lolbin_recon.ndjson) | The same rule, ready to import into Kibana (created disabled) |
| | [`rules/elastic/iisbleed_hunt.kql`](rules/elastic/iisbleed_hunt.kql) | KQL hunting query for Discover |
| **CrowdStrike Falcon** | [`rules/crowdstrike/iisbleed_custom_ioa.json`](rules/crowdstrike/iisbleed_custom_ioa.json) | Custom IOA rule (Process Creation) with built-in hit/miss test values |
| | [`rules/crowdstrike/iisbleed_logscale.query`](rules/crowdstrike/iisbleed_logscale.query) | Falcon LogScale / Next-Gen SIEM hunting query on `ProcessRollup2` |
| **SentinelOne** | [`rules/sentinelone/iisbleed_star_s1ql.txt`](rules/sentinelone/iisbleed_star_s1ql.txt) | S1QL query for a STAR custom detection rule or Deep Visibility |
| | [`rules/sentinelone/iisbleed_powerquery.txt`](rules/sentinelone/iisbleed_powerquery.txt) | PowerQuery for Singularity Data Lake / Event Search |
| **Google SecOps** | [`rules/yara-l/…recon.yaral`](rules/yara-l/iisbleed_w3wp_spawns_shell_lolbin_or_recon.yaral) | YARA-L 2.0 rule on UDM `PROCESS_LAUNCH` events |
| **YARA** | [`rules/yara/iisbleed_aspx_webshell.yar`](rules/yara/iisbleed_aspx_webshell.yar) | Scans IIS web roots for the web shell **files** (command-exec shells and in-memory .NET loaders) |
| | [`rules/yara/iisbleed_sysmon_w3wp_child.yar`](rules/yara/iisbleed_sysmon_w3wp_child.yar) | Hunting only: sweeps Sysmon Event ID 1 logs exported as XML |

The process rules catch a web shell when it **runs**. The YARA web shell rules catch the **file** sitting in the web root, so the two complement each other.

### Deploying

**Elastic:** in Kibana go to **Security → Rules → Detection rules → Import rules** and pick the `.ndjson` file. The rule imports disabled, so review it and turn it on. With Elastic's `detection-rules` repo, use the `.toml` file instead. EQL's `:` operator is case-insensitive.

**CrowdStrike:** in Falcon go to **Endpoint security → Custom IOA rule groups**, create a Windows group, add a **Process Creation** rule and paste the two regex fields from the JSON (`Parent Image Filename`, `Image Filename`). Use the `hits` and `misses` values to test before you enable it. Start with **Monitor**, then move to **Detect** once baselined. Assign the group to a prevention policy covering your IIS servers.

**SentinelOne:** in the console go to **Detect → STAR Custom Rules → New rule**, paste the S1QL query, set severity **High** and start in **Detect** mode. Use the PowerQuery version in Event Search for hunting.

**YARA web shell scan:**

```bash
yara -r rules/yara/iisbleed_aspx_webshell.yar C:\inetpub\wwwroot
```

### Converting the Sigma rule

```bash
pip install sigma-cli
sigma plugin install splunk        # or: microsoft365defender, elasticsearch, ...
sigma convert -t splunk -p sysmon rules/sigma/iisbleed_w3wp_spawns_shell_lolbin_recon.yml
```

### Tuning

- Sigma matching is case-insensitive, so `HOSTNAME.EXE` matches `\hostname.exe`.
- `ping.exe`, `nslookup.exe` and `msiexec.exe` are the most likely to be noisy. Baseline per application pool and exclude on `CommandLine`.
- To catch renamed binaries, add an `OriginalFileName` selection (e.g. `Cmd.Exe`, `PowerShell.EXE`, `RUNDLL32.EXE`) and use `selection_parent and (selection_child or selection_orig)`.
- The YARA-L rule groups alerts by host over 5 minutes. For one alert per event, remove the `match` section and the `outcome` aggregations.

## Test cases


| # | Parent | Child | Expected |
|---|--------|-------|----------|
| 1 | `C:\Windows\System32\inetsrv\w3wp.exe` | `C:\Windows\System32\cmd.exe` | **Hit** |
| 2 | `C:\Windows\System32\inetsrv\w3wp.exe` | `C:\Windows\System32\HOSTNAME.EXE` | **Hit** |
| 3 | `C:\Windows\System32\inetsrv\w3wp.exe` | `C:\Windows\System32\whoami.exe` | **Hit** |
| 4 | `C:\Windows\System32\inetsrv\w3wp.exe` | `C:\Windows\System32\rundll32.exe` | **Hit** |
| 5 | `C:\Windows\System32\inetsrv\w3wp.exe` | `C:\Windows\System32\certutil.exe` | **Hit** |
| 6 | `C:\Windows\System32\inetsrv\w3wp.exe` | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe` | **Hit** |
| 7 | `C:\Windows\System32\inetsrv\w3wp.exe` | `C:\Windows\System32\vssadmin.exe` | **Hit** |
| 8 | `C:\Windows\System32\inetsrv\w3wp.exe` | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe` | Miss (normal ASP.NET compilation) |
| 9 | `C:\Windows\System32\inetsrv\w3wp.exe` | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe` | Miss (normal ASP.NET compilation) |
| 10 | `C:\Windows\System32\cmd.exe` | `C:\Windows\System32\whoami.exe` | Miss (parent isn't IIS) |
| 11 | `C:\Windows\System32\inetsrv\w3wp.exe` | `C:\Windows\System32\chat.exe` | Miss (`at` must match the whole file name) |

Run the tests:

```bash
pip install pysigma yara-python pyyaml eql tomli
python tests/test_rules.py
```

The tests check that **every platform watches the same 70 executables in the same order**, then run the cases above through Sigma, YARA, Elastic EQL and the CrowdStrike IOA regexes. They also run the web shell YARA rules against harmless marker-only samples (ASCII and UTF-16). YARA-L, LogScale and SentinelOne queries are checked for list consistency only, so validate their syntax in each console before going live.

## References

- [LOLBAS Project](https://lolbas-project.github.io/)
- [MITRE ATT&CK T1505.003 – Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [MITRE ATT&CK T1218 – System Binary Proxy Execution](https://attack.mitre.org/techniques/T1218/)

## Author

Derek A. Whigham, [Pinpoint Security](https://pinpointsecurity.org)

## Licence

[MIT](LICENSE)
