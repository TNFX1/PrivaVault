#!/usr/bin/env python3
"""Regenerate the README images from the real app (debug build), dark theme, English and Turkish.

Usage:  cargo build -p privavault && python3 tests/gui/screenshots.py   (run it on Xvfb, see CLAUDE.md)
Shoots the open vault and the locked vault's password screen into target/readme-shots/<lang>/, then
frames them in the PrivaApps style with ~/Projeler/PrivaApps-extras/readme-images/apps.mjs, which writes
docs/images/readme-*.webp (the README already points at those). Only the app's own page is captured
(WebKit inspector), never the desktop. Sample files are random bytes in a temp folder.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from e2e import BIN, ROOT, App, shot  # noqa: E402

PW = "correct horse battery staple ocean"
SHOTS = ROOT / "target" / "readme-shots"
FRAME = Path.home() / "Projeler" / "PrivaApps-extras" / "readme-images" / "apps.mjs"
LANGS = {"en": ("en_US.UTF-8", "Personal documents", "~/Documents"), "tr": ("tr_TR.UTF-8", "Kişisel belgeler", "~/Belgeler")}


def main():
    if not BIN.exists():
        sys.exit("build first: cargo build -p privavault")
    for lang, (locale, name, folder) in LANGS.items():
        os.environ["LANG"] = os.environ["LC_ALL"] = locale  # the UI follows the system language
        capture(SHOTS / lang, name, folder)
    subprocess.run(["node", str(FRAME), "vault", str(SHOTS)], check=True)
    print("wrote docs/images/readme-*.webp")


def capture(out, vault_name, folder):
    work = Path(tempfile.mkdtemp(prefix="pv-shots-", dir=ROOT / "target"))
    (work / "out").mkdir()
    (work / "config/privavault").mkdir(parents=True)
    (work / "config/privavault/settings.json").write_text(json.dumps({"onboarding_done": True, "theme": "dark"}))
    d = work / "data"
    files = {
        "Tax 2025/receipts.zip": 2_300_000, "Tax 2025/return-2025.pdf": 178_000,
        "Photos/Istanbul trip/IMG_2041.heic": 3_000_000, "Photos/Istanbul trip/IMG_2042.heic": 2_800_000,
        "passport-scan.pdf": 625_000, "recovery-codes.txt": 1_200,
    }
    for rel, size in files.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_bytes(os.urandom(size))

    app = App(work, [d / "Tax 2025", d / "Photos", d / "passport-scan.pdf", d / "recovery-codes.txt"])
    out.mkdir(parents=True, exist_ok=True)
    try:
        app.wait('document.querySelectorAll("#selList .name").length === 4', what="selection")
        app.type("encPw", PW)
        app.type("encPw2", PW)
        # The save dialog would suggest "vault-<date>"; name it like a user would.
        app.js(f'suggestedName = () => {json.dumps(vault_name)}; return 1;')
        app.click("btnEncrypt")
        app.wait('!document.getElementById("encResult").hidden', 120, "locked")
        app.second_instance(next((work / "out").glob("*.pvault")))
        app.wait('!document.getElementById("pickedVault").hidden', what="vault picked")
        # the picked vault shows its folder: put a generic one there, never this machine's path
        app.js(f'const m = document.getElementById("pickedMeta"); m.textContent = m.textContent.replace(/ · .*$/, " · " + {json.dumps(folder)}); return 1;')
        shot(app, out, "locked")
        app.type("openPw", PW)
        app.click("btnUnlock")
        app.wait('!document.getElementById("vaultPane").hidden', 60, "vault open")
        shot(app, out, "vault")
        print("shot", out)
    finally:
        app.close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
