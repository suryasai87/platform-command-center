"""No email address is hard-coded anywhere under src/ (house rule: identities come from parameters)."""
import os
import re

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


def test_no_email_literals_under_src():
    hits = []
    for root, _dirs, files in os.walk(SRC):
        if "__pycache__" in root:
            continue
        for f in files:
            if not f.endswith((".py", ".sql", ".yml", ".yaml", ".json", ".md", ".txt")):
                continue
            path = os.path.join(root, f)
            for n, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
                for m in EMAIL.finditer(line):
                    hits.append(f"{os.path.relpath(path, SRC)}:{n}: {m.group(0)}")
                if "suryasai" in line.lower():
                    hits.append(f"{os.path.relpath(path, SRC)}:{n}: personal name")
    assert not hits, "hard-coded identities:\n" + "\n".join(hits)
