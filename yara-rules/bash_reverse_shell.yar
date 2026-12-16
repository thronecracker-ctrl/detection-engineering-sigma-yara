rule Linux_Bash_Reverse_Shell
{
    meta:
        description = "Detects Bash reverse shell scripts using /dev/tcp or netcat"
        author = "Bensheer"
        date = "2026-12-16"
        mitre_attack = "T1059.004"

    strings:
        $shebang = "#!/bin/bash"
        $dev_tcp = "/dev/tcp/"
        $bash_i = "bash -i >&"
        $nc_exec = "nc -e /bin/"

    condition:
        $shebang and any of ($dev_tcp, $bash_i, $nc_exec)
}
