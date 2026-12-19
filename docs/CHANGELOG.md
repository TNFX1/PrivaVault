# Changelog

## 2.6.1 — 2026-12-19

- Releases include a `.flatpak` bundle (any Linux distro, sandboxed: no network, files only through the
  file chooser and drag and drop). Install with `flatpak install --user ./PrivaVault_*_x86_64.flatpak`.
- A wrong password when changing an open vault asks again instead of closing the dialog, so an edited
  note is no longer lost.
- Note titles with `: < > " | ? *` are stored with `-` in their place, so the note opens on Windows too.
- The unlock screen no longer keeps an old "wrong password" message after the vault is locked again.
- An empty file shows as `0 B`, like the other sizes.

## 2.6.0 — 2026-11-29

New vault format (3). Vaults made by 2.6 don't open in older versions; every older vault still opens,
and one you change is saved in the new format (the app says so first).

- **Send a vault without sharing a password.** Settings → *My key* creates your key (protected by its own
  password) and shows your public key to send to people. On the Lock screen, paste people's public keys:
  each of them opens the vault with their own key. The password becomes optional; *I can open it too*
  adds your own key. A vault can have a password and keys at the same time.
- **Keyfile (optional).** *Use a keyfile too* locks the vault to the password **and** one file of your
  choice. Without that exact file it doesn't open. Off unless you turn it on.
- **Passphrase generator.** *Generate* on the Lock screen fills in five random words
  (EFF wordlist, about 64 bits).
- **Compression.** Files are compressed before they are encrypted (on by default; photos and videos that
  don't shrink are stored as they are). Single files still open and preview without unpacking the rest.
- **Protect against damage.** Optional error correction (about 6 % larger) repairs small damage, e.g. on an
  old USB stick. *Check vault* reports repairs and offers *Save a repaired copy…*.
- Changing a password no longer re-encrypts the whole vault, only its key slots.
- Command line: `--keyfile`, `--to PUBLIC_KEY`, `--no-compress`, `--ecc`.

## 2.5.3 — 2026-11-28

Same as 2.5.2, which was never published: the release build stopped because two libraries (cookie, url) had new security advisories. Both are updated.

## 2.5.2 — 2026-11-28

- Open vault: files are shown as a folder tree. Click a folder to fold or unfold it; vaults with more
  than 50 entries open folded. Searching still shows a flat list with each file's folder.
- Open a vault: a tip about double-clicking `.pvault` files, and the picked vault shows its folder
  instead of the full path twice.
- Lock files: the list of picked files now sits under the drop area, so the password fields and the
  *Lock into vault* button stay in view.
- English counts read "1 file" instead of "1 files".
- Turkish: "öğe" spelled the same everywhere, and the vault prompts use the same polite form as the rest.

## 2.5.1 — 2026-11-18

(2.5.0 was tagged but never published: CI stopped at the formatting check.)


- Notes: write a note into a new or open vault, and edit text files in an open vault. The text stays
  in memory and is stored encrypted as a top-level `.txt` file (no format change).
- Split vaults: save a vault as `name.pvault.001`, `.002`, … (25 MB to 4 GB in the app,
  `privavault lock --split SIZE` on the command line). Any part opens the whole vault. The parts are a
  plain byte split (no format change); split vaults are read-only.
- Right-click menu: *Lock with PrivaVault* in Dolphin (KIO service menu), GNOME Files
  (nautilus-python extension) and Windows Explorer (installer registers it for the current user).

## 2.4.0 — 2026-11-14

- Command line on Linux: `privavault lock|open|list|check`, using the same program as the app.
  The password is read without echo, or from stdin for scripts.
- Fuzzing: stable robustness tests run with `cargo test` (mutated, truncated and random vaults,
  hostile entry names), plus cargo-fuzz targets in `fuzz/` run weekly in CI.

## 2.3.1 — 2026-11-13

- The window no longer has a minimum size, so it fits small tiles in tiling window managers
  such as Hyprland and Sway instead of being cropped.

## 2.3.0 — 2026-11-08

### Vaults
- Add files to an open vault and remove files or folders from it. The vault is rewritten with a fresh
  salt and nonce next to the old file and replaces it only when complete; 1.x vaults come out as v2.
- Change a vault's password. The current password is asked for (and checked) before anything is
  written, so a typo can't re-key a vault by accident.
- Check vault: decrypts and authenticates every byte without writing anything.
- Preview images and text files from the vault in memory, without saving them to disk.
- Optionally delete the originals after locking — only after the new vault reopens and passes the
  check; files that aren't in the vault and folders that aren't empty are kept.

## 2.2.1 — 2026-11-08

(Includes everything prepared as 2.2.0, which was never published: GitHub's release downloads
failed while the Windows installer was being built. The release workflow now retries those downloads
and caches the installer toolchain.)

### Updates
- One-click updates: when a new version is found (only if you turned on "Check for updates" or pressed
  *Check now*), *Update now* downloads and installs it, then restarts PrivaVault.
  - Windows installer, AppImage, `.deb` and `.rpm`: installed in place (Linux packages ask for your
    password through the system dialog).
  - Arch Linux / CachyOS package: installed with `pacman -U` after the system password prompt.
  - Windows portable and unknown installs: *What's new* opens the release page as before.
- Every update is checked against PrivaVault's signing key (minisign, bound to the version number)
  before anything is installed; a modified or replayed package is refused and nothing changes.
- New *Check now* button in Settings. Automatic checking stays off by default.

### Releases
- Release pages now carry only installable files plus `latest.json` (the signed update manifest); no
  checksum text files or debug packages.

## 2.1.0 — 2026-11-07

(Includes the fixes prepared as 2.0.1, which was never published because its Linux AppImage build failed.)

### Interface
- Sidebar: a *Protection* summary (cipher, password-protection strength, auto-lock) with a shortcut to
  Settings, and *This session* — what you locked, opened and extracted, kept in memory only and forgotten
  when you quit.
- Keyboard shortcuts: Ctrl+N lock files, Ctrl+O open a vault, Ctrl+L lock the open vault, Ctrl+, settings.
- Motion that follows your actions: the navigation marker slides, screens fade in, the lock on the dial
  closes when files are added, new rows slide in, the success check mark draws itself, and the password
  form shakes on a wrong password. Turned off when the system asks for reduced motion.

### Packaging
- Fixed: the Linux AppImage build failed (`.desktop file is missing a Categories= key`).

### Linux
- Fixed: with the theme set to "System", the app showed the light theme on a dark KDE Plasma (or GNOME)
  desktop. The preference is now read from the XDG Desktop Portal and follows live changes.
- Fixed: KDE showed a generic Wayland logo instead of the PrivaVault icon in the title bar and task
  manager. The desktop entry is now named after the Wayland app id (`com.privavault.app.desktop`).
- Docs: uninstall guides for Linux and Windows (program, settings and leftover check); the data-location
  tables now list the WebView engine's own data folder.
- New: a ready-made Arch Linux / CachyOS package (`.pkg.tar.zst`) is attached to every release —
  install with `sudo pacman -U`, no compiling.

## 2.0.0 — 2026-11-07

A rework of PrivaVault as a cross-platform (Linux + Windows) app with a new, safer vault format.
See `docs/PROJECT_AUDIT.md` and `docs/SECURITY_AUDIT.md` for the reasoning.

### Security
- Fixed: vault entry names could inject HTML/script into the app (stored XSS).
- Fixed: the app loaded a script from a CDN at runtime; all assets are now bundled and a strict CSP applies.
- Fixed: decrypted archives were written to the temp directory; nothing is written to temp anymore.
- Fixed: plaintext was released before integrity was verified; every byte is now authenticated first.
- Fixed: a crafted vault header could freeze the app (unbounded PBKDF2 iterations).
- Fixed: extraction could follow unsafe paths if the ZIP library missed them; own path validation added.
- Changed: the GitHub update check is now opt-in and off by default (was: every launch, undisclosed).
- New vault format v2: scrypt (128–512 MiB), HKDF key separation, AES-256-GCM in authenticated 64 KiB
  chunks (STREAM), authenticated header. v1 vaults remain readable; v2 is not readable by 1.x.

### Platforms
- Linux is a first-class target: Wayland/KDE Plasma integration, XDG paths, native portal dialogs,
  `.pvault` MIME type, AppImage/.deb/.rpm and an Arch PKGBUILD.
- Windows: per-user NSIS installer and portable exe (built in CI).
- Electron replaced by Tauri 2; the crypto engine is now a Rust library with 31 tests.

### App
- New interface: sidebar navigation, light/dark/system theme, welcome screen, vault browser with filter,
  per-file extraction without decrypting the whole vault, accurate error messages, progress with speed
  and time left, cancel.
- Settings are saved (theme, language, protection strength, extension, notifications, auto-lock).
- Open vaults auto-lock after inactivity (default 10 minutes).
- Extraction never overwrites existing files; failed or cancelled operations leave no partial files.
- Closing the window quits instead of hiding to the tray.
- Removed: confetti.

### Quality
- 40 Rust tests (RFC 7914 KDF vectors, GCM cross-check, real 1.4.0 vaults, tampering, traversal,
  cancellation, permissions), 8 UI tests, and a 40-check end-to-end test that drives the real window.
- Throughput ≈ 630 MiB/s encrypt / 660 MiB/s decrypt (release build, NVMe, incl. fsync).

## 1.4.0
- English localisation, ZIP extraction support (Electron version).
