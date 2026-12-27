"""Task 4: list booking-web and booking-api SBOM components; test version ordering."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "starter"))
from vulntriage.purl import parse_purl, package_name
from vulntriage.versions import compare

def walk(items):
    for item in items:
        yield item
        yield from walk(item.get("components", []))

for app in ("booking-web", "booking-api"):
    doc = json.loads((ROOT / "sboms" / f"{app}.cdx.json").read_text(encoding="utf-8"))
    print(f"\\n{app}:")
    for c in walk(doc.get("components", [])):
        if c.get("purl"):
            p = parse_purl(c["purl"])
            print(f"  {package_name(p)} {p['version'] or '(no version)'}")
        else:
            print(f"  {c.get('name', 'unknown')} {c.get('version') or '(no version)'}")

checks = [
    ("jsreg", "1.10.0", "1.9.3", 1),
    ("jsreg", "2.0.0-rc.1", "2.0.0", -1),
    ("pyreg", "1.10", "1.9.3", 1),
    ("pyreg", "2.0", "2.0.0", 0),
    ("osdeb", "1.2.13-2+deb12u2", "1.2.13-2+deb12u1", 1),
    ("osdeb", "2.6.0~rc1-1", "2.6.0-1", -1),
]
print("\\nSix version checks:")
for eco, a, b, expected in checks:
    got = compare(eco, a, b)
    print(f"  {eco}: {a} vs {b} -> {got} ({'PASS' if got == expected else 'FAIL'})")
