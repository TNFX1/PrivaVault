# PrivaVault

Offline file encryption for Linux and Windows. Built with Tauri 2 and Rust (MIT license). Current release: 2.6.1.

## Layout

- `crates/privavault-core/`: crypto and file formats.
  - v3 vault format (default for new vaults since 2.6, `src/v3.rs`): a random file key wrapped in key slots (password slot: scrypt + optional keyfile digest; recipient slot: X25519 like age), AES-256-GCM STREAM over `file data ‖ manifest ‖ length`, per-file deflate, optional Reed-Solomon error correction (`src/ecc.rs`). `src/recipient.rs`: `pv1…` public keys and the identity file (a small v3 vault). `src/passphrase.rs`: EFF wordlist generator.
  - v2 vault format (2.0–2.5): scrypt, then HKDF, then AES-256-GCM in STREAM mode with 64 KiB chunks. Read and edited; an edited v2 vault is written as v3.
  - v1 vaults (from the Electron 1.x app) can only be read; they are never written.
  - Tests include real 1.4.0 fixtures.
  - `src/notes.rs`: notes stored as top-level `.txt` entries. `src/parts.rs`: split vaults (`name.pvault.001…`), read through `VaultFile`; read-only.
- `src-tauri/`: Tauri commands. Output paths come only from dialogs opened on the Rust side.
  - `src-tauri/src/cli.rs`: terminal commands (`privavault lock|open|list|check`), Unix only, run from `main.rs` before the window starts.
- `fuzz/`: cargo-fuzz targets (`open_vault`, `entry_name`), outside the workspace; weekly CI job in `.github/workflows/fuzz.yml`. Locally without nightly: build with `RUSTC_BOOTSTRAP=1` and the sancov `RUSTFLAGS` cargo-fuzz uses.
- `ui/`: static HTML, CSS and JS. Strict CSP; no `innerHTML`. English and Turkish.
- `packaging/`: desktop file (`StartupWMClass=com.privavault.app`), MIME type, metainfo, Arch PKGBUILD, AUR package, Flatpak manifest.
- `tools/release/`: `make_manifest.py` (updater `latest.json`), `aur.sh`, `flatpak.sh`
- `docs/`: architecture, security audit, building guide, changelog
- Logo: `assets/logo.svg` is the source. Regenerate the app icons with `.tools/bin/cargo-tauri icon <1024px png>`, then copy back only the files already tracked in `src-tauri/icons/`.

## Commands

- `cargo test --workspace`: Rust tests
- `node --test tests/ui/ui.test.js`: UI tests. Pass the file itself; a directory argument fails on Node 22, which CI uses.
- `python3 tests/gui/e2e.py`: end-to-end GUI checks over the WebKitGTK remote inspector
- `cargo build -p privavault && python3 tests/gui/screenshots.py`: retake the README images (dark, English and Turkish), framed in the PrivaApps style by `~/Projeler/PrivaApps-extras/readme-images/apps.mjs` into `docs/images/readme-*.webp`. Run it on Xvfb (`Xvfb :99 &`, then `env -u WAYLAND_DISPLAY DISPLAY=:99 GDK_BACKEND=x11`).
- The Tauri CLI and cargo-audit live in `.tools/bin/` (gitignored).
- AppImage: `cargo tauri build --bundles appimage --config ../packaging/linux/appimage.tauri.json`

## Releases

- Pushing a `v*` tag runs CI: tests, bundles (deb, rpm, AppImage, Arch package, Windows setup and portable), signing, `latest.json`, and the final publish step (`gh release create`). That step fails if a release with the same tag already exists.
- Release assets are installable files only: no `SHA256SUMS*.txt` and no `-debug` packages.
- Updater signing key backup: `~/.config/privavault-signing/`. Losing it means no more in-app updates.
- Check CI through the workflow badge or `releases.atom`. Unauthenticated REST API calls are limited to 60 per hour.
- The in-app update check is opt-in and off by default. It is hidden when running as a Flatpak.

## Conventions

- No Claude or AI attribution in commits or PRs (no `Co-Authored-By: Claude`, no "Generated with Claude Code").
- Commit only when asked, and push only when asked.
- Do not prepare Flathub submissions: Flathub's generative-AI policy forbids them.
- Take screenshots from the page through the inspector (`Page.snapshotRect`), never from the whole screen.

## Open items

- Native dialogs, drag and drop, and notifications are not covered by automated tests.
- The Windows build has never been run by hand (CI only), and the installer is unsigned.
- There has been no independent crypto review.
- Right-click menus: the owner tried them on Linux and they work (2026-11-28). The Windows installer hook (`packaging/windows/hooks.nsh`) is only built in CI, never clicked by hand.
- GUI e2e on a Turkish desktop: run it with `LANG=en_US.UTF-8` (it matches English texts); headless with Xvfb (`DISPLAY=:N GDK_BACKEND=x11`, no `WAYLAND_DISPLAY`).
