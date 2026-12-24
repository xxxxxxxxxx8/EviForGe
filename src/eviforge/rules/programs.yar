rule Encoded_PowerShell
{
    meta:
        title = "PowerShell with a hidden command"
        why = "The real command is packed in base64, so nobody can read it at a glance."
        severity = "high"
    strings:
        $shell = "powershell" ascii wide nocase
        $short = /-e(nc(odedcommand)?|c)?\s+[A-Za-z0-9+\/=]{30,}/ ascii wide nocase
        $unpack = "FromBase64String" ascii wide nocase
    condition:
        $shell and ($short or $unpack)
}

rule PowerShell_Download
{
    meta:
        title = "PowerShell that downloads and runs something"
        why = "It fetches code from the network and starts it without saving a file."
        severity = "high"
    strings:
        $get1 = "DownloadString(" ascii wide nocase
        $get2 = "DownloadFile(" ascii wide nocase
        $get3 = "Invoke-WebRequest" ascii wide nocase
        $run1 = "Invoke-Expression" ascii wide nocase
        $run2 = /\bIEX\b/ ascii wide nocase
        $run3 = "Start-Process" ascii wide nocase
    condition:
        any of ($get*) and any of ($run*)
}

rule Reverse_Shell
{
    meta:
        title = "A command that hands over control of the computer"
        why = "It connects a command prompt to another machine on the network."
        severity = "critical"
    strings:
        $bash = /bash -i\s*>&\s*\/dev\/tcp\/[^\s]+/ ascii wide
        $nc = /\bnc(at)?\s+(-[a-z]+\s+)*-e\s+\/bin\/(ba)?sh/ ascii wide
        $pipe = /mkfifo\s+\S+;\s*(cat|nc)\b/ ascii wide
        $python = /socket\.socket\(.{0,200}(dup2|pty\.spawn)/s ascii
        $perl = /perl\s+-e\s+['"]use Socket/ ascii
    condition:
        any of them
}

rule Credential_Dumper
{
    meta:
        title = "A tool that steals saved passwords"
        why = "These texts come from programs that read passwords out of the memory of Windows."
        severity = "critical"
    strings:
        $a = "sekurlsa::" ascii wide nocase
        $b = "lsadump::" ascii wide nocase
        $c = "mimikatz" ascii wide nocase
        $d = "kerberos::golden" ascii wide nocase
        $e = "gentilkiwi" ascii wide nocase
    condition:
        2 of them
}

rule Packed_With_UPX
{
    meta:
        title = "A program packed with UPX"
        why = "Packing makes a program smaller, and also hides what is inside it from a quick look."
        severity = "low"
    strings:
        $upx = "UPX!"
        $s0 = "UPX0"
        $s1 = "UPX1"
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and ($upx or all of ($s*))
}

rule Ransom_Note
{
    meta:
        title = "This reads like a ransom note"
        why = "It talks about locked files and asks for a payment."
        severity = "critical"
    strings:
        $locked1 = "files have been encrypted" ascii wide nocase
        $locked2 = "files are encrypted" ascii wide nocase
        $locked3 = "your data has been stolen" ascii wide nocase
        $pay1 = "bitcoin" ascii wide nocase
        $pay2 = ".onion" ascii wide nocase
        $pay3 = "monero" ascii wide nocase
        $pay4 = "decryptor" ascii wide nocase
    condition:
        any of ($locked*) and any of ($pay*)
}

rule Deletes_Backups
{
    meta:
        title = "It deletes the backups of Windows"
        why = "Ransomware does this first, so that nothing can be restored."
        severity = "critical"
    strings:
        $a = /vssadmin(\.exe)?\s+delete\s+shadows/ ascii wide nocase
        $b = /wmic\s+shadowcopy\s+delete/ ascii wide nocase
        $c = /bcdedit.{1,40}recoveryenabled\s+no/ ascii wide nocase
        $d = /wbadmin\s+delete\s+catalog/ ascii wide nocase
    condition:
        any of them
}

rule Eicar_Test
{
    meta:
        title = "The harmless EICAR test file"
        why = "Every virus scanner reacts to it. Someone was testing one."
        severity = "low"
    strings:
        $half1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"
        $half2 = "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        all of them
}
