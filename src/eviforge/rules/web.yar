rule PHP_Web_Shell
{
    meta:
        title = "A PHP web shell"
        why = "The script runs whatever a visitor sends to it, which gives full control over the server."
        severity = "critical"
    strings:
        $php = "<?" ascii
        $run = /\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*(@?\s*(base64_decode|gzinflate|str_rot13|stripslashes)\s*\(\s*)*\$_(GET|POST|REQUEST|COOKIE|SERVER)/ nocase
        $call = /\$_(GET|POST|REQUEST)\s*\[[^\]]{1,40}\]\s*\(/ nocase
    condition:
        $php and ($run or $call)
}

rule Packed_PHP
{
    meta:
        title = "PHP code that unpacks itself"
        why = "Honest code is readable. This one is stored in layers and unpacked while it runs."
        severity = "high"
    strings:
        $php = "<?" ascii
        $layers = /eval\s*\(\s*(gzinflate|gzuncompress|str_rot13|base64_decode)\s*\(/ nocase
    condition:
        $php and $layers
}

rule JSP_Or_ASP_Shell
{
    meta:
        title = "A web shell for Java or .NET"
        why = "The page starts commands that arrive with the request."
        severity = "critical"
    strings:
        $jsp = /Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter/ nocase
        $asp1 = /eval\s*\(?\s*request(\.item)?\s*[\[\(]/ nocase
        $asp2 = /Process\.Start\(.{0,60}Request/ nocase
    condition:
        any of them
}

rule Log4Shell
{
    meta:
        title = "An attempt to use the Log4Shell hole"
        why = "The text makes an old Log4j load code from another server when it writes a log line."
        severity = "high"
    strings:
        $plain = /\$\{jndi:(ldap|ldaps|rmi|dns|iiop):\/\// nocase
        $hidden = /\$\{(\$\{[^}]{0,20}\}|lower:|upper:|::-).{0,40}(ndi|ldap)/ nocase
    condition:
        any of them
}

rule HTML_Smuggling
{
    meta:
        title = "A web page that builds a download by itself"
        why = "The file is hidden in the page and put together in the browser, so no filter sees it pass."
        severity = "high"
    strings:
        $blob = "new Blob(" nocase
        $url = "createObjectURL" nocase
        $save = ".download" nocase
        $data = /['"`][A-Za-z0-9+\/]{2000}/
    condition:
        $blob and $url and $save and $data
}
