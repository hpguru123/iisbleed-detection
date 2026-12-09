rule IISBleed_Sysmon_w3wp_Child_Shell_LOLBin_Recon
{
    meta:
        author      = "Derek A. Whigham (Pinpoint Security)"
        description = "Hunting: Sysmon EID 1 XML where w3wp.exe spawns a shell, LOLBin or recon tool"
        severity    = "High"
        reference   = "https://lolbas-project.github.io/"
        date        = "2026-12-09"

    strings:
        $evt = /<Data Name=["']Image["']>[^<]*\\(bash|cmd|cscript|powershell|powershell_ise|pwsh|wscript|wsl|cmstp|control|forfiles|hh|installutil|mavinject|msbuild|msiexec|mshta|msxsl|odbcconf|pcalua|regasm|regsvcs|regsvr32|rundll32|scriptrunner|syncappvpublishingserver|wmic|bitsadmin|certreq|certutil|curl|desktopimgdownldr|expand|finger|ftp|makecab|tftp|at|bcdedit|icacls|netsh|reg|sc|schtasks|takeown|wevtutil|cmdkey|diskshadow|esentutl|ntdsutil|vssadmin|arp|dsquery|hostname|ipconfig|klist|net|net1|netstat|nltest|nslookup|ping|qprocess|query|quser|qwinsta|route|systeminfo|tasklist|whoami)\.exe<\/Data>\s*(<Data Name=["'][^"']+["'](\s*\/>|>[^<]*<\/Data>)\s*){0,25}<Data Name=["']ParentImage["']>[^<]*\\w3wp\.exe<\/Data>/ nocase

    condition:
        $evt
}
