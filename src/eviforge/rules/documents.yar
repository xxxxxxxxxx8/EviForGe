rule Shortcut_Starts_Commands
{
    meta:
        title = "A shortcut that starts a command"
        why = "It looks like a document, but opening it runs a program with hidden instructions."
        severity = "high"
    strings:
        $a = "powershell" ascii wide nocase
        $b = "cmd.exe" ascii wide nocase
        $c = "mshta" ascii wide nocase
        $d = "wscript" ascii wide nocase
        $e = "rundll32" ascii wide nocase
    condition:
        uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and any of them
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
