# Challenge 5 : Rule Engine (YARA)

## My Approach

I implemented a YARA-style rule engine in pure Python using the `re` module — no external dependencies. The standard `yara-python` pip package has a known `libyara.dll` loading issue on Windows with newer Python versions, so instead of fighting the DLL, I reimplemented the core matching logic directly. YARA fundamentally does regex/string pattern matching with byte-offset reporting, which `re.finditer()` handles identically. The rules are defined as Python dicts that mirror the structure of real `.yar` files (rule name, description, pattern, flags), making the logic transparent and explainable.

## Step-by-Step Solution

### Step 1 : Project setup

Created the project folder with these files:

```
Rule Engine - YARA/
├── rules.yar
├── sample.txt
├── scanner.py
└── screenshots/
```

No pip installs required — only Python standard library (`re`, `os`).

---

### Step 2 : Write the 3 YARA rules

Created `rules.yar` with three detection rules:

```yara
rule DetectMimikatz {
    meta:
        description = "Detects the string mimikatz, commonly associated with credential dumping"
        author      = "challenge-05"
    strings:
        $name = "mimikatz" nocase
    condition:
        $name
}

rule DetectEtcShadow {
    meta:
        description = "Detects access or reference to /etc/shadow, the Linux password hash file"
        author      = "challenge-05"
    strings:
        $path = "/etc/shadow"
    condition:
        $path
}

rule DetectReverseShell {
    meta:
        description = "Detects reverse_shell, a common indicator in malicious scripts"
        author      = "challenge-05"
    strings:
        $str = "reverse_shell"
    condition:
        $str
}
```

---

### Step 3 : Create the sample trigger file

Created `sample.txt` containing all three indicators — one per line — so every rule fires:

```
mimikatz
/etc/shadow
reverse_shell
```

---

### Step 4 : Write the Python scanner

Created `scanner.py`. Instead of using `yara-python` (which has a DLL loading issue on Windows), I implemented the matching engine directly using Python's `re` module. The rule definitions mirror the `.yar` file structure exactly.

```python
import re
import os

# Rule definitions — mirrors rules.yar exactly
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

    print(f"\nScanning: {filepath}\n{'─' * 50}")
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
    scan_file("Challenge-05/sample.txt")
```

---

### Step 5 : Run the scanner

```bash
python scanner.py
```

**Output:**

```
Scanning: sample.txt
──────────────────────────────────────────────────

[MATCH] Rule      : DetectMimikatz
        Description: Detects the string mimikatz, commonly associated with credential dumping
        Triggered  : 'mimikatz' at offset 0

[MATCH] Rule      : DetectEtcShadow
        Description: Detects access or reference to /etc/shadow, the Linux password hash file
        Triggered  : '/etc/shadow' at offset 9

[MATCH] Rule      : DetectReverseShell
        Description: Detects reverse_shell, a common indicator in malicious scripts
        Triggered  : 'reverse_shell' at offset 21


Process finished with exit code 0
```

All 3 rules matched. Each rule correctly identified its target string and reported the byte offset within the file.

**Screenshot:**

![Step 5 : all 3 YARA rules matching](Challenge-05/screenshots/step5-matches.png)

---

## Output / Results

```
Scanning: sample.txt
──────────────────────────────────────────────────

[MATCH] Rule      : DetectMimikatz
        Description: Detects the string mimikatz, commonly associated with credential dumping
        Triggered  : 'mimikatz' at offset 0

[MATCH] Rule      : DetectEtcShadow
        Description: Detects access or reference to /etc/shadow, the Linux password hash file
        Triggered  : '/etc/shadow' at offset 9

[MATCH] Rule      : DetectReverseShell
        Description: Detects reverse_shell, a common indicator in malicious scripts
        Triggered  : 'reverse_shell' at offset 21
```

---

## Conceptual Questions

### Q1 : What is the difference between a YARA rule matching on a file vs matching on a running process?

File matching scans bytes stored on disk. YARA reads the file's raw content and checks it against the rule's string and condition patterns — equivalent to `rules.match('path/to/file')`.

Process matching scans the live memory of a running process. YARA reads the process's virtual memory space and checks for the same patterns there — equivalent to `rules.match(pid=<process_id>)`. This is critical for catching fileless malware that never writes to disk. The payload only exists in RAM, so a file scan finds nothing, but a process scan catches it. The same rule works for both targets — only the argument to `match()` changes.

### Q2 : How would you add a new detection rule to a running service without restarting it?

You hot-reload the ruleset at runtime. The service keeps a compiled ruleset object in memory. A background thread or filesystem watcher (e.g. using Python's `watchdog` library) monitors the rules directory for changes. When a `.yar` file is modified or added, the watcher triggers a recompile and atomically replaces the old ruleset object with the new one. A read-write lock ensures in-flight scans finish against the old ruleset before the pointer swaps. No restart, no downtime, no missed scans during the reload. This is the standard pattern used in production EDR agents.

---

## File Structure

```
challenge-05/
├── rules.yar
├── sample.txt
├── scanner.py
├── README.md
└── screenshots/
    └── step5-matches.png
```