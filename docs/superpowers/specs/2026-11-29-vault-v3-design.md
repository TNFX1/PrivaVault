# Vault format v3 and five new features — design

Date: 2026-11-29. Status: waiting for the owner's approval.

## Why

The owner compared PrivaVault with other encryption apps (Cryptomator, VeraCrypt, Picocrypt, 7-Zip,
AxCrypt, age, Kryptor) and picked five features they have and PrivaVault lacks:

1. A passphrase generator (ordinary users pick weak passwords).
2. An optional keyfile as a second factor. **Owner's rule: a user option, never required.**
3. Compression (vaults store files raw today).
4. Error correction, so a few flipped bytes on an old USB stick don't lose files.
5. Sending a vault to someone without sharing a password (public-key recipients).

Features 2–5 change the file format, so they come together in one new format, v3.

## Phases (owner approved the split)

- **Phase 1 (release 2.6.0):** features 1–4 and the v3 format, with key slots designed so phase 2 only
  adds a slot type.
- **Phase 2 (release 2.7.0):** feature 5. It gets its own short design round before building (key file
  handling, UI, sharing flow); this document fixes only what phase 1 must leave room for.

## Goals

- New vaults are v3. v1 and v2 vaults keep opening; v2 vaults are still editable (rewritten as v3
  only if the user changes them, see below).
- Opening, listing, single-file save, preview, notes, split parts and *Check vault* keep working on v3,
  with the same "verify before release, nothing decrypted to disk" guarantees.
- Each new option is visible and explained in plain words on the Lock screen, in English and Turkish.

## Non-goals

- Mounting a vault as a drive, hidden/decoy vaults (considered, not picked).
- Writing v2 vaults any more (no "compatible with old versions" switch).
- A password manager, cloud sync, or storing passwords.

## Anti-goals (failure even if it works)

- Inventing cryptography. Use reviewed primitives (RustCrypto, `age`'s X25519 recipients in phase 2).
- A keyfile becoming mandatory, or silently required: a vault that needs one must say so before the
  password is typed.
- Any decrypted byte going to a temp file, or any network use.
- Compression breaking single-file extraction or preview.

## Approaches considered

- **A. One new format v3 with flags and key slots (chosen).** One format change; all features fit the
  existing chunked, random-access design.
- B. Keep v2 and add layers (an outer error-correction wrapper, a separate `.age` file for sending).
  Less format work, but features don't combine, and fast listing / single-file extraction break.
  Rejected.

## Format v3 (decided)

Same idea as v2 (header, then AES-256-GCM STREAM chunks over `manifest ‖ file data`), with these changes:

- **Random file key.** Payload and key-check keys derive (HKDF) from a random 32-byte *file key*, not
  from the password. The header carries one or more **key slots**; each slot wraps the file key.
  Changing the password rewrites only the header (fast), not the whole vault.
- **Slot type 1, password:** `scrypt(password, salt)` (same parameters and bounds as v2); if the keyfile
  flag is set on the slot, the slot key is `HKDF(scrypt_out, salt = SHA-256(keyfile bytes))`. The slot
  key wraps the file key with AES-256-GCM (AAD = header fields before the slots). Phase 1 writes exactly
  one slot of type 1.
- **Slot type 2 (phase 2):** an `age` X25519 recipient stanza wrapping the file key. Phase 1 readers
  reject unknown slot types with a clear "made by a newer PrivaVault" error; the slot list format must
  allow several slots.
- **Header flags:** keyfile required (per slot), compression, error correction. All authenticated.
- **Manifest:** each entry gains `stored_size` and `codec` (`none` | `deflate`). File data in the
  plaintext stream is the stored (possibly compressed) bytes, one entry after another, so an entry is
  still one contiguous byte range.
- **Error correction:** when on, the whole file after a short fixed preamble (magic + version + ECC
  flag, stored three times) is Reed-Solomon encoded on disk in fixed blocks (target: 128 data + 8 parity
  bytes, about 6 % larger, up to 4 bad bytes per block repaired). The mapping from logical offset to
  disk offset is fixed, so random access and byte-split parts still work. Repairs happen while reading;
  authentication still runs on the repaired bytes.

## Features (decided)

1. **Passphrase generator.** On the Lock screen and *Change password*: a *Generate* button that fills
   both password fields with 5 words joined by `-` from the EFF large wordlist (7776 words, ~64 bits),
   shows it in plain text once, with *Copy*. Words are picked with the OS random generator. A Turkish
   list is added only if one with a clear free license exists (builder checks; otherwise English only).
2. **Keyfile (optional).** Lock screen: *Use a keyfile too* checkbox, **off by default**. Choosing a file
   shows its name; a warning says the vault cannot be opened without that exact, unchanged file. Opening a
   vault whose slot needs a keyfile shows a *Keyfile* picker next to the password field before unlock.
   *Change password* can add or remove the keyfile. CLI: `--keyfile PATH`.
3. **Compression.** On by default; Lock screen checkbox *Compress files*. Each file is deflated
   (existing `flate2` / zlib-rs dependency, no new crate); if the result is not smaller, it is stored raw.
   Already-compressed types are not skipped by name; the size test decides.
4. **Error correction.** Lock screen checkbox *Protect against damage (vault about 6 % larger)*, **off by
   default**. *Check vault* reports how many bytes were repaired and offers *Save a repaired copy*.

## Editing existing vaults

- Adding/removing files or notes rewrites the vault (as today). A v2 vault being rewritten becomes v3
  with compression on and the other options off; the UI says "This vault will be saved in the new format;
  PrivaVault before 2.6 can't open it" once, before the first change.
- Split vaults stay read-only.

## Constraints

- Rust core in `crates/privavault-core`, Tauri commands in `src-tauri`, UI in `ui/` (strict CSP, no
  `innerHTML`). English and Turkish strings.
- Existing tests, v1 fixtures and v2 vaults must keep passing/opening; add v3 fixtures.
- The fuzz targets (`open_vault`, `entry_name`) must cover v3 headers, slots and ECC decoding.
- Bounds-check every header field before work (as v2 does), including slot count and slot sizes.

## Left to the builder

- Exact byte layout of the v3 header and slot list, and the Reed-Solomon crate (it must correct
  errors, not only erasures).
- Deflate level; how the repaired-copy flow is worded.
- Where the generator's wordlist lives (embedded at build time is expected).
- Updating `docs/SECURITY_AUDIT.md`, `docs/ARCHITECTURE.md`, README and CHANGELOG for v3.

## Addendum (2026-11-29): feature 5 joins this release

The owner asked for all five features in one release (2.6.0), so phase 2 moves here. Decisions (owner
delegated them):

- **Slot type 2, recipient (X25519).** Same construction as age's X25519 recipient, with our AEAD:
  ephemeral key pair per slot, `shared = X25519(eph, recipient)`, `wrap = HKDF-SHA256(shared, salt =
  eph_pub ‖ recipient_pub, info "PrivaVault v3 x25519")`, file key wrapped with AES-256-GCM (random
  nonce, aad = preamble[..10] ‖ fixed). Body: `eph_pub 32 ‖ nonce 12 ‖ wrapped 48` (92 bytes). The slot
  does not name the recipient; opening tries every type-2 slot. Crate: `x25519-dalek` (RustCrypto/dalek).
- **Public key text:** `pv1` + lowercase hex of `public key ‖ first 4 bytes of SHA-256(public key)`
  (75 characters); the checksum catches typos when pasted from a chat.
- **My key (identity):** created in Settings. The secret key is stored as a small v3 vault
  (`identity.pvault` in the app's data folder) protected by a password the user picks, so it reuses the
  same scrypt + AES-GCM protection. Settings shows the public key with *Copy*, and offers *Back up my
  key…* (save a copy) and *Import a key…*. No key exists until the user creates one.
- **Locking:** the Lock screen gets *Who can open it?*: *Anyone with the password* (default) and/or
  *People's keys* (paste one or more public keys, one per line). With keys, the password is optional;
  *I can open it too* (on by default when I have a key) adds my own public key. At least one way in is
  required.
- **Opening:** if a vault has recipient slots and I have a key, the unlock screen offers *Open with my
  key* (asks for my key's password). A vault with only recipient slots shows only that option.
- **Change password** keeps recipient slots as they are.
