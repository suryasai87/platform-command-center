"""Shipped cost-track code must never hard-code a person's email or user name (house rule)."""
import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
SHIPPED = [os.path.join(ROOT, "src", "collector", "cost"), os.path.join(ROOT, "src", "setup", "genie_space.py")]
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


def _files():
    for p in SHIPPED:
        if os.path.isfile(p):
            yield p
        else:
            for d, _, names in os.walk(p):
                for n in names:
                    if n.endswith(".py"):
                        yield os.path.join(d, n)


def test_no_email_or_personal_name_in_shipped_code():
    files = list(_files())
    assert len(files) >= 8
    for f in files:
        text = open(f, encoding="utf-8").read()
        assert "suryasai" not in text.lower(), f
        hits = [m.group(0) for m in EMAIL.finditer(text)]
        assert not hits, f"{f}: hard-coded email(s) {hits}"
