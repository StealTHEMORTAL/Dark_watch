rule Suspicious_Executable_Strings
{
    meta:
        description = "Detects common malware API patterns in PE files"
        author = "DarkWatch"
        severity = "HIGH"

    strings:
        $s1 = "CreateRemoteThread" ascii
        $s2 = "VirtualAllocEx" ascii
        $s3 = "WriteProcessMemory" ascii
        $s4 = "URLDownloadToFile" ascii
        $s5 = "ShellExecuteA" ascii

    condition:
        3 of them
}

rule Ransomware_Indicators
{
    meta:
        description = "Basic ransomware behavioral indicators"
        severity = "CRITICAL"

    strings:
        $r1 = "Your files have been encrypted" nocase
        $r2 = "bitcoin" nocase
        $r3 = ".encrypted" nocase
        $r4 = "decrypt" nocase
        $r5 = "ransom" nocase

    condition:
        3 of them
}

rule Phishing_HTML
{
    meta:
        description = "Detects phishing HTML patterns"
        severity = "HIGH"

    strings:
        $p1 = "enter your password" nocase
        $p2 = "verify your account" nocase
        $p3 = "seed phrase" nocase
        $p4 = "private key" nocase

    condition:
        2 of them
}
