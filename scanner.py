import re
import os

# Rule definitions (mirrors .yar file exactly)
RULES = [
    {
        "rule": "DetectMimikatz",
        "description": "Detects the string mimikatz, commonly associated with credential dumping",
        "strings": [r"mimikatz"],
        "flags": re.IGNORECASE,
    },
    {
        "rule": "DetectEtcShadow",
        "description": "Detects access or reference to /etc/shadow, the Linux password hash file",
        "strings": [r"/etc/shadow"],
        "flags": 0,
    },
    {
        "rule": "DetectReverseShell",
        "description": "Detects reverse_shell, a common indicator in malicious scripts",
        "strings": [r"reverse_shell"],
        "flags": 0,
    },
]

def scan_file(filepath: str):
    if not os.path.exists(filepath):
        print(f"[ERROR] File not found: {filepath}")
        return

    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()

    print(f"\nScanning: {filepath}\n{'─'*50}")
    any_match = False

    for rule in RULES:
        for pattern in rule["strings"]:
            for match in re.finditer(pattern, content, rule["flags"]):
                print(f"[MATCH] Rule      : {rule['rule']}")
                print(f"        Description: {rule['description']}")
                print(f"        Triggered  : '{match.group()}' at offset {match.start()}")
                print()
                any_match = True

    if not any_match:
        print("No matches found.")

if __name__ == "__main__":
    scan_file("sample.txt")