rule Shortcut_Starts_Commands
{
    meta:
        title = "A shortcut that starts a command"
        why = "It looks like a document, but opening it runs a program with hidden instructions."
        severity = "high"
    strings:
        $shell1 = "powershell" ascii wide nocase
        $shell2 = "cmd.exe" ascii wide nocase
        $shell3 = "mshta" ascii wide nocase
        $shell4 = "wscript" ascii wide nocase
        $shell5 = "rundll32" ascii wide nocase
        $what1 = /https?:\/\// ascii wide nocase
        $what2 = /[-\/]w(in(dowstyle)?)?\s+(h(id(den)?)?|1)\b/ ascii wide nocase
        $what3 = /[-\/]e(nc(odedcommand)?|c)?\s+[A-Za-z0-9+\/=]{16}/ ascii wide nocase
        $what4 = /\b(iex|iwr|invoke-\w+|downloadstring|frombase64string|certutil|bitsadmin)\b/ ascii wide nocase
    condition:
        uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and any of ($shell*) and any of ($what*)
}

rule RTF_With_Object
{
    meta:
        title = "An RTF document with an object inside"
        why = "Old holes in Word are attacked with objects that load as soon as the document opens."
        severity = "medium"
    strings:
        $object = "\\objdata" nocase
        $update = "\\objupdate" nocase
        $equation = "4571756174696f6e2e33" nocase
    condition:
        uint32be(0) == 0x7B5C7274 and ($equation or ($object and $update))
}
