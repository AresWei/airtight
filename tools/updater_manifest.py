#!/usr/bin/env python3
"""Write latest.json, the file the app's updater reads, from the signed release files in a folder.

  python3 tools/updater_manifest.py DIST TAG OWNER/REPO NOTES_FILE > DIST/latest.json

Each updater file (the Windows setup .exe, the macOS .app.tar.gz, the Linux .AppImage) sits next to
its .sig, made by `tauri build` with the updater's private key. The signature goes in as is; the
app checks it against the public key built into it before installing anything.
"""
import json
import os
import sys
from datetime import datetime, timezone

# which file serves which system (macOS is one universal build for both chips)
KINDS = [
    ("-setup.exe", ["windows-x86_64"]),
    (".app.tar.gz", ["darwin-x86_64", "darwin-aarch64"]),
    (".AppImage", ["linux-x86_64"]),
]


def manifest(dist, tag, repo, notes):
    platforms = {}
    for name in sorted(os.listdir(dist)):
        for suffix, keys in KINDS:
            sig = os.path.join(dist, name + ".sig")
            if name.endswith(suffix) and os.path.isfile(sig):
                with open(sig, encoding="utf-8") as f:
                    signature = f.read().strip()
                for k in keys:
                    if k in platforms:
                        raise SystemExit(f"two files for {k}: {platforms[k]['url']} and {name}")
                    platforms[k] = {"signature": signature, "url": f"https://github.com/{repo}/releases/download/{tag}/{name}"}
    if not platforms:
        raise SystemExit("no signed updater files found")
    return {
        "version": tag.lstrip("v"),
        "notes": notes,
        "pub_date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platforms": platforms,
    }


if __name__ == "__main__":
    dist, tag, repo, notes_file = sys.argv[1:5]
    with open(notes_file, encoding="utf-8") as f:
        notes = f.read().strip()
    print(json.dumps(manifest(dist, tag, repo, notes), indent=2, ensure_ascii=False))
