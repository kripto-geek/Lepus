"""Amass passive enumeration (v3/v4/v5 compatible).

v5 split collection into `engine`/`enum` and presentation into `subs`; calling
`subs` alone only reads an empty index and silently returns zero results.
"""

import re
import subprocess
import tempfile
from pathlib import Path
from shutil import which

from termcolor import colored

TIMEOUT = 130


def _major_version(executable):
    try:
        completed = subprocess.run(
            [executable, "-version"], capture_output=True, text=True, timeout=5
        )
        output = (completed.stdout or "") + (completed.stderr or "")
        match = re.search(r"v?(\d+)\.", output)
        return int(match.group(1)) if match else 0
    except (OSError, subprocess.SubprocessError):
        return 0


def init(domain):
    print(colored("[*]-Searching with Amass...", "yellow"))
    executable = which("amass")
    if not executable:
        print(colored("  \\__ Amass command not found in PATH. Skipping...", "red"))
        return []

    major = _major_version(executable)
    with tempfile.TemporaryDirectory(prefix="lepus-amass-") as directory:
        prefix = str(Path(directory) / "names")
        if major >= 5:
            command = [
                executable, "enum", "-passive", "-d", domain,
                "-oA", prefix, "-timeout", str(TIMEOUT), "-nocolor",
            ]
        else:
            output_file = str(Path(directory) / "names.txt")
            command = [
                executable, "enum", "-passive", "-d", domain,
                "-o", output_file, "-timeout", str(TIMEOUT),
            ]

        try:
            subprocess.run(
                command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            print(colored(
                f"  \\__ Amass timed out after {TIMEOUT}s. Configure passive API keys "
                "in ~/.config/amass/config.yaml to speed it up.", "red",
            ))
            return []
        except Exception as exc:
            print(colored(f"  \\__ Error running Amass: {type(exc).__name__}", "red"))
            return []

        names = set()
        for path in Path(directory).glob("*"):
            if not path.is_file() or path.name.startswith("."):
                continue
            try:
                for line in path.read_text(errors="replace").splitlines():
                    name = line.strip().lower().rstrip(".")
                    if name and (name == domain or name.endswith("." + domain)):
                        names.add(name)
            except OSError:
                continue

        print(colored(
            f"  \\__ Subdomains found: {len(names)} (Amass v{major or '?'} passive)",
            "cyan",
        ))
        return sorted(names)
