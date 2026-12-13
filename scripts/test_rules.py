"""
Checks for the three rule fixes of Sprint 5 in db_analyzer.py (no database needed).

Usage:
    python scripts/test_rules.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from db_analyzer import _stumble, command_intents  # noqa: E402

CASES = [
    # (description, actual, expected)
    ("`crontab -l` only lists cron jobs", command_intents("crontab -l"), {"recon"}),
    ("`crontab -` installs a cron job", "persistence" in command_intents('echo "* * * * * x" | crontab -'), True),
    ("list and install in one line", command_intents("crontab -l ; echo x | crontab -") >= {"recon", "persistence"}, True),
    ("`ls /var/log` only reads", command_intents("ls /var/log 2>/dev/null | wc -l"), frozenset()),
    ("`rm -rf /var/log/*` deletes logs", "cleanup_evasion" in command_intents("rm -rf /var/log/*"), True),
    ("`> /var/log/wtmp` empties a log", "cleanup_evasion" in command_intents("echo > /var/log/wtmp"), True),
    ("`ssh` -> `ps` is not a typo (2 letters)", _stumble("ssh -V", "ps aux", 1.0), None),
    ("`df` -> `ls` is not a typo (2 letters)", _stumble("df -h", "ls", 1.0), None),
    ("`lss` -> `ls` is a typo (1 letter)", _stumble("lss", "ls -la", 1.0) is not None, True),
    ("known typo `sl` -> `ls` still found", _stumble("sl", "ls", 1.0) is not None, True),
]


def main():
    failed = 0
    for text, actual, expected in CASES:
        ok = actual == expected
        failed += not ok
        print(f"{'OK  ' if ok else 'FAIL'} {text}" + ("" if ok else f"  (got {actual!r}, expected {expected!r})"))
    print(f"\n{len(CASES) - failed} of {len(CASES)} checks passed.")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
