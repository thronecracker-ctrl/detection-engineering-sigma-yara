rule Linux_Base64_Encoded_Payload
{
    meta:
        description = "Detects scripts decoding Base64 payloads directly into a shell"
        author = "Bensheer"
        date = "2026-12-16"
        mitre_attack = "T1027"

    strings:
        $b64_decode = "base64 -d"
        $b64_decode_long = "base64 --decode"
        $pipe_bash = "| bash"
        $pipe_sh = "| sh"

    condition:
        any of ($b64_decode*) and any of ($pipe_*)
}
