"""The docs must not show credentials on a command line, in chat, or printed to the terminal again."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = [ROOT / "SKILL.md", ROOT / "README.md", ROOT / "skill-card.md", *sorted((ROOT / "references").glob("*.md"))]
FORBIDDEN = [
    re.compile(r"--app-key\s+\S"),                       # flag with a value
    re.compile(r"--secret\s+\S"),
    re.compile(r'"--(app-key|secret)"'),                 # flag in a subprocess argument list
    re.compile(r"Client (ID|Secret):\s*\S"),             # chat-style setup messages
    re.compile(r"echo\s+\$PLUTIO_(APP_KEY|SECRET)"),     # printing a secret
    re.compile(r"Write-Host\s+\$env:PLUTIO_(APP_KEY|SECRET)"),
    re.compile(r"PLUTIO_(APP_KEY|SECRET)\s*=\s*\"[^\"]+\""),  # literal values assigned in examples
    re.compile(r"cmdkey\b.*?/pass:"),                    # secret on cmdkey's command line
]
# Lines that name the old syntax on purpose, to tell users it is gone.
ALLOWED = re.compile(r"no longer supported|refuses|pre-2\.0\.0|Don't|❌")


class DocsTest(unittest.TestCase):
    def test_no_secret_bearing_examples(self):
        hits = []
        for doc in DOCS:
            for n, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
                if ALLOWED.search(line):
                    continue
                if any(p.search(line) for p in FORBIDDEN):
                    hits.append(f"{doc.relative_to(ROOT)}:{n}: {line.strip()}")
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
