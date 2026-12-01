# 3DS Decryptor

A Windows app that unpacks and decrypts your own 3DS game dumps (`.3ds` / `.cci` / `.cia` / `.cxi`, bare or inside `.zip` / `.7z` / `.rar` archives) so they run in any emulator (Azahar, Lime3DS, Citra forks, Panda3DS…).

> **Legal:** for games and keys you legally own and dumped yourself. No games, firmware or Nintendo keys are included. You are solely responsible for complying with the laws where you live. The authors accept no liability for misuse. Read the full [DISCLAIMER](DISCLAIMER.md) before use. Not affiliated with Nintendo.

## Use

1. Download `3DS-Decryptor.exe` from [Releases](https://github.com/AMEDEOMIRO/3ds-decryptor/releases/latest) and run it (or build it yourself, see below). Windows SmartScreen may warn because the exe is unsigned: click *More info → Run anyway*.
2. **AES keys**: pick the `aes_keys.txt` dumped from your own 3DS (for example with GodMode9 → *Build support files*). The app finds it on its own if it's next to the exe or in an emulator's `sysdata` folder. No keys ship with this app.
3. **Seed DB** (optional): `seeddb.bin`, needed only for newer eShop titles that use seed crypto.
4. Drop zips or ROMs on the window (or click **Browse files**). For password-protected zips (ZipCrypto or AES), enter the password.
5. Click **Decrypt all**. Decrypted games go to the output folder (default `Documents\3DS Decrypted`).

Notes:
- `.3ds`/`.cci` come out as decrypted cartridge images; `.cia` come out as decrypted CIAs, with TMD hashes updated.
- Every decryption is checked against the game's own SHA-256 hashes, so a wrong key is reported with the slot that's wrong and no broken file is written.
- Archives: `.zip` (incl. Deflate64 and AES), `.7z`, `.rar` (solid, password-protected, encrypted headers, multi-part: add part 1), `.tar`/`.gz`/`.xz`/`.bz2`, and archives nested inside archives. Extraction uses the bundled 7-Zip engine.
- System titles that use the fixed system key work if your key file has a `fixedSystemKey=` line.

## License

MIT (see [LICENSE](LICENSE)), except the bundled 7-Zip files below.

## Third-party

`vendor/7zip/` holds 7z.exe and 7z.dll from 7-Zip 26.04 by Igor Pavlov (GNU LGPL, with the unRAR restriction). The license is in `vendor/7zip/License.txt`.

## Develop

```bash
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python app.py                    # run from source
.venv\Scripts\python -m tests.test_roundtrip   # synthetic round-trip tests
build.bat                                      # build dist\3DS Decryptor.exe
```
