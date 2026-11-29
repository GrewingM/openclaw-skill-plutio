"""The docs must not show credentials on a command line, in chat, or printed to the terminal again."""
import argparse
import importlib.util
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


def load_parser():
    spec = importlib.util.spec_from_file_location("plutio_cli_docs", ROOT / "scripts" / "plutio-cli.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.build_parser()


def doc_invocations(text):
    """Yield (command, [--options]) for every plutio-cli.py call in the fenced code blocks."""
    for block in re.findall(r"```[a-z]*\n(.*?)```", text, re.S):
        # join bash (\) and PowerShell (`) line continuations
        joined = re.sub(r"[\\`]\s*\n\s*", " ", block)
        for line in joined.splitlines():
            m = re.search(r"(?:plutio-cli\.py|\$CLI\"?|\$cli)\s+(.*)", line)
            if not m:
                continue
            tokens = m.group(1).split("|")[0].split()  # options after a pipe belong to the next program
            cmds = [t for t in tokens if re.fullmatch(r"(list|create|update)-[a-z]+", t)]
            if cmds:
                yield cmds[0], [t.split("=")[0] for t in tokens if t.startswith("--")]


class DocsMatchCliTest(unittest.TestCase):
    def test_every_documented_call_uses_options_the_command_accepts(self):
        parser = load_parser()
        sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        bad, seen = [], 0
        for doc in DOCS:
            for cmd, opts in doc_invocations(doc.read_text(encoding="utf-8")):
                seen += 1
                if cmd not in sub.choices:
                    bad.append(f"{doc.name}: unknown command {cmd}")
                    continue
                allowed = set(sub.choices[cmd]._option_string_actions)
                bad += [f"{doc.name}: {cmd} {o}" for o in opts if o not in allowed]
        self.assertGreater(seen, 10, "the doc parser found too few calls")
        self.assertEqual(bad, [])

    def test_docs_send_nothing_outside_plutio(self):
        for doc in DOCS:
            text = doc.read_text(encoding="utf-8")
            for needle in ("send_message", "matrix.org", "Task Scheduler", "DELETE /"):
                self.assertNotIn(needle, text, f"{doc.name} mentions {needle}")

    def test_every_documented_change_is_previewed_or_confirmed(self):
        for doc in DOCS:
            text = doc.read_text(encoding="utf-8")
            for block in re.findall(r"```[a-z]*\n(.*?)```", text, re.S):
                joined = re.sub(r"[\\`]\s*\n\s*", " ", block)  # bash and PowerShell line continuations
                for line in joined.splitlines():
                    if re.search(r"(plutio-cli\.py|\$CLI\"?|\$cli)\s+(?:\S+\s+)*?(create|update)-task\b", line):
                        self.assertRegex(line, r"--dry-run|--confirm", f"{doc.name}: {line.strip()}")

    def test_skill_does_not_promise_label_updates(self):
        # update-task has no --label-ids, so labels set at creation can only be changed in the UI
        parser = load_parser()
        sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
        self.assertNotIn("--label-ids", sub.choices["update-task"]._option_string_actions)
        text = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("labels cannot", text)

    def test_docs_use_the_api_version_the_cli_uses(self):
        for doc in DOCS:
            self.assertNotRegex(doc.read_text(encoding="utf-8"), r"api\.plutio\.com/v1\.(?!11)\d+", doc.name)


if __name__ == "__main__":
    unittest.main()
