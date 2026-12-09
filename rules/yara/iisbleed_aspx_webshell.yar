/*
   IISBleed - companion file-scanning rules.

   The process-creation rules catch the web shell when it RUNS (w3wp.exe
   spawning cmd, PowerShell, LOLBins and so on). These rules catch the web
   shell FILE sitting in an IIS web root before or after it runs.

   Scan the web roots, for example:
     yara -r iisbleed_aspx_webshell.yar C:\inetpub\wwwroot
     yara -r iisbleed_aspx_webshell.yar "C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy"
*/

rule IISBleed_ASPX_WebShell_Process_Exec
{
    meta:
        author      = "Derek A. Whigham (Pinpoint Security)"
        description = "ASP.NET page or handler that takes HTTP request input and starts a shell process - typical IIS web shell"
        severity    = "High"
        reference   = "https://github.com/hpguru123/iisbleed-detection"
        mitre       = "T1505.003"
        date        = "2026-12-09"

    strings:
        // ASP.NET page / handler markers
        $asp1 = "<%@ Page" nocase ascii wide
        $asp2 = "<%@ WebHandler" nocase ascii wide
        $asp3 = "<%@ WebService" nocase ascii wide
        $asp4 = "runat=\"server\"" nocase ascii wide
        $asp5 = "<script runat=" nocase ascii wide

        // Process execution
        $exec1 = "Process.Start" nocase ascii wide
        $exec2 = "ProcessStartInfo" nocase ascii wide
        $exec3 = "System.Diagnostics.Process" nocase ascii wide

        // Attacker-controlled input
        $in1 = "Request.Form" nocase ascii wide
        $in2 = "Request.QueryString" nocase ascii wide
        $in3 = "Request.Params" nocase ascii wide
        $in4 = "Request.Headers" nocase ascii wide
        $in5 = "Request.Cookies" nocase ascii wide
        $in6 = "Request.Item" nocase ascii wide
        $in7 = /Request\s*\[/ nocase ascii wide

        // Shell / script host named in the page
        $sh = /\b(cmd|powershell|pwsh|cscript|wscript|mshta|certutil|rundll32)(\.exe)?\b/ nocase ascii wide

    condition:
        filesize < 500KB
        and any of ($asp*)
        and any of ($exec*)
        and any of ($in*)
        and $sh
}

rule IISBleed_ASPX_WebShell_Dynamic_Loader
{
    meta:
        author      = "Derek A. Whigham (Pinpoint Security)"
        description = "ASP.NET page that decodes request data and loads it as a .NET assembly - in-memory web shell loader (China Chopper / Godzilla / Behinder style)"
        severity    = "High"
        reference   = "https://github.com/hpguru123/iisbleed-detection"
        mitre       = "T1505.003, T1620"
        date        = "2026-12-09"

    strings:
        $asp1 = "<%@ Page" nocase ascii wide
        $asp2 = "<%@ WebHandler" nocase ascii wide
        $asp3 = "runat=\"server\"" nocase ascii wide

        $load1 = "Assembly.Load" nocase ascii wide
        $load2 = ".CreateInstance(" nocase ascii wide
        $load3 = "eval(Request" nocase ascii wide

        $dec1 = "FromBase64String" nocase ascii wide
        $dec2 = "RijndaelManaged" nocase ascii wide
        $dec3 = "CreateDecryptor" nocase ascii wide
        $dec4 = "AesManaged" nocase ascii wide

        $in1 = "Request.Form" nocase ascii wide
        $in2 = "Request.BinaryRead" nocase ascii wide
        $in3 = "Request.InputStream" nocase ascii wide
        $in4 = /Request\s*\[/ nocase ascii wide

    condition:
        filesize < 500KB
        and any of ($asp*)
        and any of ($in*)
        and ( $load3 or ( any of ($load1, $load2) and any of ($dec*) ) )
}
