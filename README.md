# IISBleed detection rules

Detection rules for the IIS worker process (`w3wp.exe`) spawning a shell, LOLBin or recon tool, in **Sigma**, **YARA-L 2.0** and **YARA** formats.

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

| Format | File | Use it in |
|--------|------|-----------|
| Sigma | [`rules/sigma/iisbleed_w3wp_spawns_shell_lolbin_recon.yml`](rules/sigma/iisbleed_w3wp_spawns_shell_lolbin_recon.yml) | Any SIEM via a Sigma backend (Splunk, Microsoft Sentinel/KQL, Elastic, QRadar and others) |
| YARA-L 2.0 | [`rules/yara-l/iisbleed_w3wp_spawns_shell_lolbin_or_recon.yaral`](rules/yara-l/iisbleed_w3wp_spawns_shell_lolbin_or_recon.yaral) | Google SecOps (Chronicle) on UDM `PROCESS_LAUNCH` events |
| YARA | [`rules/yara/iisbleed_sysmon_w3wp_child.yar`](rules/yara/iisbleed_sysmon_w3wp_child.yar) | Hunting only: sweeps Sysmon Event ID 1 logs exported as XML |

Standard YARA scans file and memory content and cannot see which process started which, so YARA-L is the YARA-family rule to use for live detection.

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

Run the tests (Sigma and YARA; YARA-L needs Google SecOps to validate):

```bash
pip install pysigma yara-python pyyaml
python tests/test_rules.py
```

## References

- [LOLBAS Project](https://lolbas-project.github.io/)
- [MITRE ATT&CK T1505.003 – Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [MITRE ATT&CK T1218 – System Binary Proxy Execution](https://attack.mitre.org/techniques/T1218/)

## Author

Derek A. Whigham, [Pinpoint Security](https://pinpointsecurity.org)

## Licence

[MIT](LICENSE)
