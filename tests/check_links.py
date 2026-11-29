"""检查所有 Markdown 中的相对链接与图片路径都存在；中英文页面一一对应"""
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
    bad.append(f"中英文页面不对应：仅英文 {sorted(en - zh)}，仅中文 {sorted(zh - en)}")
print("\n".join(bad) or "links OK")
sys.exit(1 if bad else 0)
