"""Re-encode edited decoded module sources into the policy bundle files."""
import base64
import importlib
import os
import sys
import zlib

ROOT = sys.argv[1] if len(sys.argv) > 1 else "."
DEC = sys.argv[2] if len(sys.argv) > 2 else "/tmp/dec"  # noqa: S108
sys.path.insert(0, os.path.join(ROOT, "src"))
pol = importlib.import_module("security_analyzer.policy")
index = pol._SOURCE_INDEX
bundles = {}
for name, (rel, _payload, bundle) in index.items():
    bundles.setdefault(bundle, []).append((name, rel))
CHUNK = 100
ORIG = "/tmp/dec_orig"  # noqa: S108
for bundle, items in bundles.items():
    if all(open(os.path.join(DEC, rel), encoding="utf-8").read() == open(os.path.join(ORIG, rel), encoding="utf-8").read() for _, rel in items):  # noqa: SIM115
        continue
    path = os.path.join(ROOT, "src/security_analyzer/policy", bundle + ".py")
    text = open(path, encoding="utf-8").read()  # noqa: SIM115
    head = text[: text.index("SOURCES = ")]
    out = [head, "SOURCES = {\n"]
    for name, rel in items:
        src = open(os.path.join(DEC, rel), encoding="utf-8").read()  # noqa: SIM115
        enc = base64.b85encode(zlib.compress(src.encode("utf-8"), 9)).decode("ascii")
        chunks = [enc[i:i + CHUNK] for i in range(0, len(enc), CHUNK)]
        out.append(f"    {name!r}: ({rel!r},\n        (\n")
        out.extend(f"            {c!r},\n" for c in chunks)
        out.append("        )),\n")
    out.append("}\n")
    open(path, "w", encoding="utf-8").write("".join(out))  # noqa: SIM115
print("rebuilt", {b: len(i) for b, i in bundles.items()})
