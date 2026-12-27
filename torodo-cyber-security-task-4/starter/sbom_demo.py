"""Task 4: list the components in booking-web and booking-api, then test versions."""
import json
from pathlib import Path\nimport sys\nROOT = Path(__file__).resolve().parent\nsys.path.insert(0, str(ROOT / "starter"))
from vulntriage.purl import parse_purl, package_name
from vulntriage.versions import compare



def walk(items):
    for item in items:
        yield item
        yield from walk(item.get("components", []))

for app in ("booking-web", "booking-api"):
    path = ROOT / "sboms" / f"{app}.cdx.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    print(f"\\n{app}:")
    for component in walk(doc.get("components", [])):
        if component.get("purl"):
            p = parse_purl(component["purl"])
            print(f"  {package_name(p)} {p['version'] or '(no version)'}")
        else:
            print(f"  {component.get('name', 'unknown')} {component.get('version') or '(no version)'}")

print("\\nSix version checks:")
checks = [
    ("jsreg", "1.10.0", "1.9.3", 1),
    ("jsreg", "2.0.0-rc.1", "2.0.0", -1),
    ("pyreg", "1.10", "1.9.3", 1),
    ("pyreg", "2.0", "2.0.0", 0),
    ("osdeb", "1.2.13-2+deb12u2", "1.2.13-2+deb12u1", 1),
    ("osdeb", "2.6.0~rc1-1", "2.6.0-1", -1),
]
for ecosystem, a, b, expected in checks:
    actual = compare(ecosystem, a, b)
    print(f"  {ecosystem}: {a} vs {b} -> {actual} ({'PASS' if actual == expected else 'FAIL'})")
