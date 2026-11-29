# Contributing

**English** | 中文说明见下方

Thanks for helping make proxy setups leak-proof.

## Ground rules

- **Fail closed.** A change must never let traffic fall back to a direct connection, add `DIRECT` to a proxy group, or put a landing IP on the kill switch allowlist.
- **Edit the source, not the output.** Files in `config/` are generated. Change `profiles/*.toml` or `tools/airtight_gen.py`, then regenerate:

  ```bash
  for p in profiles/*.toml; do n=$(basename "$p" .toml)
    python3 tools/airtight_gen.py "$p" -o "config/topologies/$n.yaml"
    python3 tools/airtight_gen.py "$p" -t mihomo-js -o "config/scripts/$n.js"
    python3 tools/airtight_gen.py "$p" -t shadowrocket -o "config/shadowrocket/$n.conf"
  done
  cp config/topologies/direct.yaml config/mihomo-airtight.yaml
  python3 tools/make_diagrams.py   # only if you changed diagram text
  ```

- **Docs come in pairs.** Every page under `docs/` has a Chinese twin under `docs/zh-CN/`. Update both; CI checks that their links match.
- **UI steps must match the real app.** Name menus exactly as the client shows them, and blur personal data in screenshots.

## Before you open a pull request

```bash
bash tests/test_parsing.sh
python3 tests/test_js_equivalence.py
python3 tests/check_links.py
```

CI also runs shellcheck, `nft -c`, `mihomo -t` on every topology and the Windows PowerShell tests.

## 中文

- **宁断不漏**：任何改动都不能让流量回落直连、在代理组里加入 `DIRECT`，或把落地 IP 放进 kill switch 白名单。
- `config/` 下的文件由生成器产出，请修改 `profiles/*.toml` 或 `tools/airtight_gen.py` 后重新生成（命令见上）。
- `docs/` 与 `docs/zh-CN/` 中英文成对维护，CI 会检查两边链接一致。
- 界面步骤必须与客户端实际显示一致；截图请对个人信息打码。
- 提交前运行上面三条测试命令。
