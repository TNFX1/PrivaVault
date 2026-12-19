<div align="center">
  <img src="assets/logo.svg" alt="PrivaVault logo" width="112">
  <h1>PrivaVault</h1>
  <p><b>Offline file encryption for Linux and Windows.</b><br>
  Lock files and folders into a password-protected vault on your own computer.<br>
  No account, no cloud, no telemetry.</p>
  <p>
    <a href="https://github.com/TNFX1/PrivaVault/releases"><img src="https://img.shields.io/github/v/release/TNFX1/PrivaVault?color=2f5bea&label=release" alt="Latest release"></a>
    <a href="https://github.com/TNFX1/PrivaVault/actions/workflows/build.yml"><img src="https://github.com/TNFX1/PrivaVault/actions/workflows/build.yml/badge.svg" alt="CI"></a>
    <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-2f5bea" alt="Linux and Windows">
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2f5bea" alt="MIT license"></a>
    <a href="https://tnfx1.github.io/#vault"><img src="https://img.shields.io/badge/website-tnfx1.github.io-2f5bea" alt="Website"></a>
  </p>
  <p>
    <a href="#install">Install</a> ·
    <a href="#how-your-files-are-protected">Security</a> ·
    <a href="#build-from-source">Build</a> ·
    <a href="#faq">FAQ</a> ·
    <a href="#türkçe">Türkçe</a>
  </p>
  <p>Part of the <a href="https://tnfx1.github.io">PrivaApps</a> family with <a href="https://github.com/TNFX1/PrivaBlock">PrivaBlock</a> and <a href="https://github.com/TNFX1/PrivaClean">PrivaClean</a>.</p>
</div>

<p align="center"><img src="docs/images/readme-vault.webp" width="100%" alt="PrivaVault locks files in an encrypted vault: an unlocked vault in the dark theme with folders and files, Save buttons, and a sidebar showing the protection settings and this session's activity"></p>

## What it does

**Lock files.** Pick files and folders, or drag them onto the window. Choose a password, and PrivaVault
writes everything into one encrypted `.pvault` file. Your originals stay where they are unless you ask PrivaVault to delete them.

**Open a vault.** Unlocking shows the contents straight away as a folder tree, without decrypting everything first. Save
a single file, extract the whole vault into a new folder, or export a plain ZIP. Images and text files
can be previewed in memory without being written to disk.

**Edit a vault.** Add files to an open vault or remove them, and change its password. The vault is
rewritten next to the old file and replaces it only when complete. *Check vault* decrypts and
authenticates every byte without writing anything.

**Write notes.** Type a note (recovery codes, account details, anything short) straight into a new
or open vault. It is kept in memory only and stored encrypted as a `.txt` file, so any PrivaVault
version extracts it as an ordinary text file. Text files in an open vault can be edited the same way.

**Split big vaults.** Save a vault as `name.pvault.001`, `.002`, … of 25 MB to 4 GB for e-mail, upload
or FAT32 limits. Open any part to open the whole vault. The parts are a plain byte split of a normal
vault (`cat name.pvault.0* > name.pvault` joins them); split vaults are read-only.

**Right-click to lock.** *Lock with PrivaVault* in Dolphin (KDE), GNOME Files (with `nautilus-python`)
and Windows Explorer opens the app with the selected files and folders.

**See how you're protected.** The sidebar sums up the cipher, the password-protection strength and the
auto-lock time, and lists what you locked, opened and extracted in this session. That list is kept in
memory only and forgotten when you quit.

**Stay offline.** Nothing leaves your computer. The sidebar always shows the network status. The only
optional request is an update check, and it stays off until you turn it on or press *Check now*.

**Update in one click.** When a new version is found, *Update now* downloads it, checks it against
PrivaVault's signature and installs it (Windows installer, AppImage, `.deb`, `.rpm` and the Arch
package). A modified package is refused before anything is installed.

**Send a vault without sharing a password.** Create *My key* in Settings and send people your public key
(`pv1…`). Paste someone's public key on the Lock screen and only they can open the vault, with their own
key. A vault can have a password, people's keys, or both.

**Keyfile (optional).** Lock a vault to a password *and* a file of your choice, such as a photo on a USB
stick. Without that exact file it doesn't open, even with the right password. Off unless you turn it on.

**Strong passwords in one click.** *Generate* fills in five random words from the EFF wordlist
(about 64 bits), easy to type and hard to guess.

**Smaller vaults.** Files are compressed before they are encrypted (on by default). Photos and videos
that don't shrink are stored as they are.

**Protect against damage.** Optional error correction (vault about 6 % larger) repairs small damage,
for example on an old USB stick. *Check vault* tells you what was repaired and saves a repaired copy.

**Open your older vaults.** Every vault made by PrivaVault 1.x and 2.x opens in 2.6. Vaults made by 2.6
need 2.6 or later.

<img src="docs/images/readme-before-after.webp" width="100%" alt="Unlocked, you see your files; locked, nobody does: the same vault open with its files listed, and locked, asking for the password">

The theme follows your system, or you can pick light or dark in Settings. The interface is available in
English and Turkish. Keyboard shortcuts: <kbd>Ctrl</kbd>+<kbd>N</kbd> lock files, <kbd>Ctrl</kbd>+<kbd>O</kbd>
open a vault, <kbd>Ctrl</kbd>+<kbd>L</kbd> lock the open vault, <kbd>Ctrl</kbd>+<kbd>,</kbd> settings.

## How your files are protected

| | |
| --- | --- |
| **Password → key** | scrypt with 128 MiB of memory by default (up to 512 MiB). Each password guess costs an attacker that much memory and time. An optional keyfile is mixed in as a second factor. |
| **People's keys** | X25519 key agreement, built like age's recipients: the vault's random file key is wrapped for each person's public key. |
| **Encryption** | AES-256-GCM in authenticated 64 KiB chunks (the STREAM construction). Each chunk is verified *before* any of it is written to disk. |
| **Tampering** | Edited, reordered, truncated or extended vaults are detected. A damaged vault releases no data. |
| **Damage** | Optional Reed-Solomon error correction repairs up to 4 bad bytes in every 136; repaired data is still authenticated. |
| **No leftovers** | Nothing decrypted goes to a temp folder. Unfinished outputs are removed if something fails or you cancel. |
| **Hostile vaults** | File names like `../../.bashrc` or absolute paths are shown, marked and never extracted. Names are always displayed as plain text. |
| **Memory** | Keys are wiped when you lock the vault, when it auto-locks after 10 idle minutes, or when you quit. |

There is **no password recovery**. If you lose the password, nobody can open the vault, including the
developers.

PrivaVault uses established, reviewed primitives from the RustCrypto project and invents no cryptography.
It has **not** had an independent security audit. The threat model, design rationale and known
limitations are in [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md).

### What changed from 1.x

| | 1.x (Electron) | 2.0 (Tauri + Rust) |
| --- | --- | --- |
| Platforms | Windows | Linux (Wayland/KDE, GNOME, X11) and Windows |
| Key derivation | PBKDF2, 100k iterations | scrypt, 128–512 MiB |
| Integrity check | after decrypting everything to `/tmp` | per chunk, before anything is written |
| Listing a vault | full decrypt to a temp file | instant (only the encrypted index is read) |
| Network | GitHub request on every start, CDN script | none unless you enable the update check |
| Download size | ~100 MB | ~4 MB (.deb), ~8 MB binary |

## Install

| System | Get it | Guide |
| --- | --- | --- |
| Arch Linux, CachyOS, Manjaro | `privavault-…-x86_64.pkg.tar.zst` from [Releases](https://github.com/TNFX1/PrivaVault/releases), then in that folder `sudo pacman -U ./privavault-*.pkg.tar.zst` | [Linux](docs/LINUX_SETUP.md) |
| Debian, Ubuntu 22.04+ | `.deb` from [Releases](https://github.com/TNFX1/PrivaVault/releases) | [Linux](docs/LINUX_SETUP.md) |
| Fedora, openSUSE | `.rpm` from Releases | [Linux](docs/LINUX_SETUP.md) |
| Any Linux | `.AppImage` from Releases | [Linux](docs/LINUX_SETUP.md) |
| Any Linux, sandboxed | `.flatpak` from Releases, then `flatpak install --user ./PrivaVault_*_x86_64.flatpak` | [Linux](docs/LINUX_SETUP.md#flatpak-any-distro-sandboxed) |
| Windows 10 / 11 | `PrivaVault_x64-setup.exe` (installer) or `PrivaVault-Portable.exe` | [Windows](docs/WINDOWS_SETUP.md) |

To remove PrivaVault, see the *Uninstall* section of the
[Linux](docs/LINUX_SETUP.md#uninstall) or [Windows](docs/WINDOWS_SETUP.md#uninstall) guide — your vaults
are never deleted.

On Linux, `.pvault` files open from your file manager, and a second double-click goes to the window
that's already running. File dialogs are your desktop's own (through the XDG portal).

### Command line (Linux)

The same `privavault` program works from a terminal. The password is asked without echo (or read
from the first line of stdin, for scripts):

```bash
privavault lock notes/ photos/ -o private.pvault   # --strength high|maximum, --force to replace
privavault lock videos/ --split 2G                 # videos.pvault.001, .002, …
privavault list private.pvault
privavault check private.pvault                    # decrypt and verify everything, write nothing
privavault open private.pvault -d ~/Desktop        # extracts into a new folder, never overwrites
```

## Performance

Measured on the development machine (x86-64, NVMe, release build), including disk writes and `fsync`:

| Operation | Result |
| --- | --- |
| Encrypt 1 GiB | 1.63 s (≈ 630 MiB/s) |
| Decrypt 1 GiB | 1.56 s (≈ 660 MiB/s) |
| Unlock (scrypt, Standard) | ≈ 0.3 s |

Memory use stays flat regardless of file size. Reproduce with
`cargo run --release -p privavault-core --example bench -- 1024`.

## Build from source

```bash
git clone https://github.com/TNFX1/PrivaVault.git && cd PrivaVault
cargo run -p privavault          # start the app (debug build)
```

On Linux you need the WebKitGTK 4.1 development files (Arch: `webkit2gtk-4.1`; Debian/Ubuntu:
`libwebkit2gtk-4.1-dev`). Release bundles, Windows requirements and packaging are covered in
[docs/BUILDING.md](docs/BUILDING.md).

### Tests

```bash
cargo test --workspace           # 68 tests: crypto, both vault formats, tampering, fuzz-style robustness, notes, split vaults, paths, CLI
node --test tests/ui/ui.test.js             # UI: translations, CSP rules, XSS regression
python3 tests/gui/e2e.py         # 56 end-to-end checks against the real app window (Linux desktop)
```

`tests/gui/update_e2e.py` checks one-click updates against a local fake release (a tampered package
must be refused), and `tests/gui/screenshots.py` regenerates the screenshots in this README.

The v1 compatibility tests use vaults produced by the original 1.4.0 JavaScript code
([tools/v1-fixtures](tools/v1-fixtures)). CI runs the Rust and UI tests on Ubuntu and Windows, and fuzzes
the vault parsers weekly ([fuzz](fuzz), `cargo +nightly fuzz run open_vault`).

## Project layout

```
crates/privavault-core   vault formats, encryption, safe extraction (Rust library, no GUI)
src-tauri                desktop app: commands, settings, platform integration (Tauri 2)
ui                       interface: HTML, CSS, JS, bundled font (no network, strict CSP)
packaging                Linux desktop entry, MIME type, AppStream metadata, Arch PKGBUILD, AUR, Flatpak
tests                    UI and end-to-end GUI tests
fuzz                     coverage-guided fuzz targets for the vault parsers (cargo-fuzz)
tools                    v1 test fixtures, release helpers (updater manifest, AUR, Flatpak)
docs                     architecture, security audit, setup and build guides
```

Further reading: [Architecture](docs/ARCHITECTURE.md) · [Project audit](docs/PROJECT_AUDIT.md) ·
[Changelog](docs/CHANGELOG.md)

## FAQ

**I forgot my password. Can it be reset?**
No. There is no backdoor and no recovery key. Keep the password in a password manager.

**Can older versions open vaults made by 2.6?**
No. 2.6 writes a new format (3), and it opens all older ones. A 1.x or 2.x vault you change in 2.6 is
saved in the new format; the app tells you before.

**What if I lose my keyfile or my key?**
Then the vault opens only another way it was locked with (for example by someone else's key). Keep a
copy of the keyfile, and use *Back up my key…* in Settings.

**Does locking delete my original files?**
Only if you tick *Delete the originals after locking*, and only after the new vault reopens and passes the check. On SSDs and copy-on-write filesystems such as
Btrfs, deleting a file does not erase it from the disk. Full-disk encryption covers that case.

**Is there a size limit?**
No practical one. Files are processed in small chunks with constant memory use.

**Does it work on Wayland?**
Yes, natively. That includes KDE Plasma (window icon, portal dialogs, notifications) and NVIDIA GPUs,
where a known WebKitGTK rendering issue is worked around automatically.

## Türkçe

Türkçe tanıtım ve indirme sayfası: [tnfx1.github.io/tr.html](https://tnfx1.github.io/tr.html#vault)

PrivaVault, dosya ve klasörlerinizi kendi bilgisayarınızda parolayla korunan tek bir kasa dosyasına
şifreleyen, tamamen çevrimdışı bir uygulamadır. Hesap, bulut ve telemetri yoktur. Linux (KDE Plasma ve
Wayland dahil) ile Windows'ta çalışır. Arayüz Türkçedir; tema sisteme uyar ya da Ayarlar'dan açık veya
koyu seçilebilir.

<img src="docs/images/readme-tr-vault.webp" width="100%" alt="PrivaVault dosyaları şifreli kasaya kilitler: koyu temada açık bir kasa, klasörler ve dosyalar, Kaydet düğmeleri ve koruma ayarlarını gösteren kenar çubuğu">

* **Dosyaları kilitle:** Dosya ve klasörleri seçin ya da pencereye sürükleyin, parola belirleyin. Siz
  istemedikçe orijinal dosyalarınıza dokunulmaz.
* **Kasa aç:** İçerik anında bir klasör ağacı olarak listelenir. Tek bir dosyayı kaydedebilir, hepsini yeni bir klasöre çıkarabilir
  veya ZIP olarak kaydedebilirsiniz. Resim ve metin dosyaları diske yazılmadan önizlenebilir.
* **Kasayı düzenle:** Açık kasaya dosya ekleyin veya çıkarın, parolasını değiştirin. *Kasayı denetle* her
  baytı hiçbir şey yazmadan doğrular. İsterseniz kilitledikten sonra orijinaller silinir (yalnızca yeni
  kasa açılıp denetimden geçtikten sonra).
* **Notlar:** Yeni ya da açık bir kasaya doğrudan not yazın (kurtarma kodları, hesap bilgileri…). Not
  yalnızca bellekte tutulur, kasada şifreli bir `.txt` dosyası olarak saklanır; açık kasadaki metin
  dosyaları da aynı şekilde düzenlenebilir.
* **Parçalara bölme:** Büyük kasaları e-posta, yükleme ya da FAT32 sınırları için 25 MB–4 GB'lık
  `ad.pvault.001`, `.002`… parçaları olarak kaydedin. Kasayı açmak için herhangi bir parçayı seçmeniz
  yeterli; parçalı kasalar salt okunurdur.
* **Sağ tık menüsü:** Dolphin, GNOME Dosyalar (`nautilus-python` ile) ve Windows Gezgini'nde
  *PrivaVault ile kilitle*.
* **Koruma:** scrypt (128–512 MiB) ve kimliği doğrulanmış 64 KiB parçalarda AES-256-GCM. Her parça diske
  yazılmadan önce doğrulanır.
* **Parola paylaşmadan gönder:** Ayarlar → *Anahtarım* ile anahtarını oluştur, açık anahtarını (`pv1…`)
  paylaş. Kilitleme ekranına birinin açık anahtarını yapıştırırsan kasayı yalnızca o kişi kendi
  anahtarıyla açar. Kasada parola, anahtarlar ya da ikisi birden olabilir.
* **Anahtar dosyası (isteğe bağlı):** Kasayı parolaya *ve* seçtiğin bir dosyaya kilitle. O dosyanın
  aynısı olmadan doğru parolayla bile açılmaz. Sen açmadıkça kapalıdır.
* **Tek tıkla güçlü parola:** *Oluştur* düğmesi EFF listesinden rastgele beş kelime yazar.
* **Sıkıştırma:** Dosyalar şifrelenmeden önce sıkıştırılır (varsayılan açık); küçülmeyen fotoğraf ve
  videolar olduğu gibi saklanır.
* **Bozulmaya karşı koruma:** İsteğe bağlı hata düzeltme (kasa yaklaşık %6 büyür) eski USB bellekler
  gibi yerlerdeki küçük hasarları onarır.
* **Parola kurtarma yoktur.** Parolayı unutursanız kasa hiç kimse tarafından açılamaz.
* **Kenar çubuğu:** Şifreleme, parola koruması ve otomatik kilit özeti; bu oturumda kilitlediğiniz, açtığınız
  ve çıkardığınız dosyaların listesi (yalnızca bellekte tutulur, çıkışta unutulur).
* **Tek tıkla güncelleme:** Güncelleme denetimi varsayılan olarak kapalıdır. Yeni sürüm bulunduğunda
  *Şimdi güncelle* paketi indirir, PrivaVault imzasıyla doğrular ve kurar.
* 1.x ve 2.x kasaları 2.6'da açılır; 2.6 ile yapılan kasalar için 2.6 veya üstü gerekir.
* **Komut satırı (Linux):** `privavault lock`, `open`, `list`, `check`; bölmek için `lock --split 2G`,
  ayrıca `--keyfile`, `--to`, `--ecc`, `--no-compress` (ayrıntı: `privavault help`).

<img src="docs/images/readme-tr-before-after.webp" width="100%" alt="Açıkken dosyalarını görürsün, kilitliyken kimse göremez: aynı kasa açıkken dosyalarıyla, kilitliyken parola isterken">

Kurulum için yukarıdaki [Install](#install) tablosuna, ayrıntılar için `docs/` klasörüne bakın.

## License

MIT, see [LICENSE](LICENSE). The bundled IBM Plex Sans font is licensed under the SIL Open Font
License ([ui/fonts/LICENSE-OFL.txt](ui/fonts/LICENSE-OFL.txt)). The passphrase generator uses the
[EFF large wordlist](https://www.eff.org/dice) (CC BY 3.0 US).

*Provided as is, without warranty. Keep backups of important files, and keep your passwords safe.*
