rule APT_2026_09_Spearphish_ISO_Dropper {
    meta:
        description = "Detects APT-2026-09 artefacts: ISO lure, encoded PowerShell, C2 domain"
        incident_id = "APT-2026-09"
    strings:
        $s1 = "Q4_Audit_Invoice" ascii wide nocase
        $s2 = "EncodedCommand"   ascii wide nocase
        $s3 = "tunnel-exfil.net" ascii wide nocase
    condition:
        2 of them
}
