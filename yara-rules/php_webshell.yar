rule PHP_Webshell_Backdoor
{
    meta:
        description = "Detects simple PHP webshells that execute system commands from HTTP requests"
        author = "Bensheer"
        date = "2026-12-16"
        mitre_attack = "T1505.003"

    strings:
        $php_tag = "<?php"
        $exec1 = "system($_GET"
        $exec2 = "shell_exec($_POST"
        $exec3 = "eval(base64_decode("
        $exec4 = "passthru($_REQUEST"

    condition:
        $php_tag and any of ($exec*)
}
