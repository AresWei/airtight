# Contributing

**English** | 中文说明见下方

Thanks for helping make proxy setups leak-proof.

## Ground rules

- **Fail closed.** A change must never let traffic fall back to a direct connection, add `DIRECT` to a proxy group, or put a landing IP on the kill switch allowlist.
- **Edit the source, not the output.** Files in `config/` are generated. Change `profiles/*.toml` (English) and `profiles/zh-CN/*.toml` (Chinese) together, or `tools/airtight_gen.py`, then regenerate:

  ```bash
  bash tools/regen.sh              # English presets into config/, Chinese into config/zh-CN/
  python3 tools/make_diagrams.py   # only if you changed diagram text
  ```

- **Docs come in pairs.** Every page under `docs/` has a Chinese twin under `docs/zh-CN/`. Update both; CI checks that their links match.
- **UI steps must match the real app.** Name menus exactly as the client shows them, and blur personal data in screenshots.
- **Page colours are tokens.** Each page under `docs/` and `app/ui/` sets them on `:root` with a `prefers-color-scheme: dark` override: use a token, not a literal colour, and check both themes with `node tests/ui/pages.mjs` and `node tests/ui/protect.mjs` (after `node app/build-ui.mjs`).

## Before you open a pull request

```bash
bash tests/test_parsing.sh
python3 tests/test_js_equivalence.py
python3 tests/check_links.py
```

CI also runs shellcheck, `nft -c`, `mihomo -t` on every topology, `concord -t` on every topology and override script, and the Windows PowerShell tests.

## 中文

- **宁断不漏**：任何改动都不能让流量回落直连、在代理组里加入 `DIRECT`，或把落地 IP 放进 kill switch 白名单。
- `config/` 下的文件由生成器产出：请同时修改 `profiles/*.toml`（英文）和 `profiles/zh-CN/*.toml`（中文），或修改 `tools/airtight_gen.py`，然后执行 `bash tools/regen.sh`。
- `docs/` 与 `docs/zh-CN/` 中英文成对维护，CI 会检查两边链接一致。
- 界面步骤必须与客户端实际显示一致；截图请对个人信息打码。
- 页面颜色都是 `:root` 上的变量，并有 `prefers-color-scheme: dark` 的深色覆盖：请用变量而不是写死颜色，并用 `node tests/ui/pages.mjs` 和 `node tests/ui/protect.mjs`（先运行 `node app/build-ui.mjs`）检查两种主题。
- 提交前运行上面三条测试命令。
