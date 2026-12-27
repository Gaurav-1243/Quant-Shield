/*
  QuantShield lab YARA rule set.

  Scope: harmless test files used in controlled demonstrations. It is not a
  production malware feed and must not be presented as one.
*/

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test string (harmless standard test file)"
        severity = "critical"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}

rule Suspicious_Encoded_PowerShell
{
    meta:
        description = "Base64 encoded PowerShell command line often used for droppers"
        severity = "high"
    strings:
        $ps = "powershell -enc" ascii wide nocase
        $ps2 = "FromBase64String" ascii wide
    condition:
        any of them
}

rule Suspicious_Reverse_Shell
{
    meta:
        description = "Netcat reverse shell one-liner"
        severity = "high"
    strings:
        $nc = "nc -e /bin/sh"
        $bash = "/dev/tcp/" ascii
    condition:
        any of them
}

rule Suspicious_Cron_Persistence
{
    meta:
        description = "Cron entry downloading and executing a remote payload"
        severity = "medium"
    strings:
        $cron = /\*\/[0-9]+ \* \* \* \* (curl|wget)/
    condition:
        $cron
}
