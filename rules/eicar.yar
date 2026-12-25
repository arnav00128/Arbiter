rule EICAR_Test_File
{
    meta:
        description = "Detects the standard EICAR test string"
        severity = "high"

    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii

    condition:
        $eicar
}

rule Suspicious_Injection_APIs
{
    meta:
        description = "PE references classic remote-injection Win32 APIs (weak signal on its own)"
        severity = "medium"

    strings:
        $mz = "MZ"
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii

    condition:
        $mz at 0 and all of ($a*)
}
