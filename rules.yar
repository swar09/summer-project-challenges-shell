rule DetectMimikatz {
    meta:
        description = "Detects mimikatz process name"
    strings:
        $name = "mimikatz"
    condition:
        $name
}

rule DetectEtcShadow {
    meta:
        description = "Detects /etc/shadow path"
    strings:
        $path = "/etc/shadow"
    condition:
        $path
}

rule DetectReverseShell {
    meta:
        description = "Detects reverse shell string"
    strings:
        $str = "reverse_shell"
    condition:
        $str
}