"""Check that every relative link and image path in the Markdown files exists, and that English and Chinese pages pair up."""
import pathlib, re, sys
root = pathlib.Path(__file__).resolve().parent.parent
bad = []
for md in [root / "README.md", root / "README.zh-CN.md", *root.glob("docs/**/*.md")]:
    text = md.read_text(encoding="utf-8")
    for target in re.findall(r'\]\(([^)\s]+)\)', text) + re.findall(r'<img src="([^"]+)"', text):
        if re.match(r'^(https?:|mailto:|#)', target):
            continue
        path = target.split("#")[0].split("?")[0]
        if path and not (md.parent / path).resolve().exists():
            bad.append(f"{md.relative_to(root)} → {target}")
en = {p.name for p in (root / "docs").glob("*.md")}
zh = {p.name for p in (root / "docs" / "zh-CN").glob("*.md")}
if en != zh:
    bad.append(f"English and Chinese pages do not match: English only {sorted(en - zh)}, Chinese only {sorted(zh - en)}")
print("\n".join(bad) or "links OK")
sys.exit(1 if bad else 0)
