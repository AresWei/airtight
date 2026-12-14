"""Glue between the web generator (docs/generate/index.html) and tools/airtight_gen.py.

The page runs this in the browser with Pyodide. Everything happens on the visitor's device:
the profile, the subscription URL and the landing password are never sent anywhere.
tests/test_web_generator.py runs the same functions under CPython.
"""
import json

import airtight_gen as gen


def run(profile_json: str, target: str, lang: str, nodes_json: str = "null", linux: bool = False) -> str:
    """Profile (JSON) → {"ok", "text", "warnings", "notes"} or {"ok": false, "error"}.

    nodes_json: for sing-box, the provider's nodes the page read from a pasted subscription (a Clash
    subscription's proxies or a sing-box one's outbounds); linux: the sing-box config runs on Linux."""
    gen.ZH = lang == "zh"  # messages follow the page language
    try:
        text, warnings, notes = gen.generate(json.loads(profile_json), target, "airtight.toml", lang,
                                             nodes=json.loads(nodes_json), linux=bool(linux))
    except (gen.ProfileError, KeyError, ValueError, TypeError) as e:
        return json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False)
    return json.dumps({"ok": True, "text": text, "warnings": warnings, "notes": notes}, ensure_ascii=False)


def _value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, list):
        return "[" + ", ".join(_value(x) for x in v) + "]"
    return json.dumps(str(v), ensure_ascii=False)  # a JSON string is a valid TOML basic string


def _is_tables(v) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(x, dict) for x in v)


def _table(t: dict, path: str) -> list[str]:
    """Plain keys first, then sub-tables and arrays of tables, as TOML requires."""
    out = [f"{k} = {_value(v)}" for k, v in t.items() if not isinstance(v, dict) and not _is_tables(v)]
    for k, v in t.items():
        if isinstance(v, dict):
            out += ["", f"[{path}{k}]"] + _table(v, f"{path}{k}.")
        elif _is_tables(v):
            for item in v:
                out += ["", f"[[{path}{k}]]"] + _table(item, f"{path}{k}.")
    return out


def to_toml(profile_json: str) -> str:
    """The profile as TOML, so it can be kept and regenerated with tools/airtight_gen.py."""
    out = ["# Made with https://areswei.github.io/airtight/generate/",
           "# Regenerate: python3 tools/airtight_gen.py airtight.toml -t mihomo-js -o airtight.js"]
    return "\n".join(out + _table(json.loads(profile_json), "")) + "\n"
