"""Turns an input (an archive or a bare ROM) into decrypted ROM files in an output folder."""
import os

from .archive import ARCHIVE_EXTS, extract_member, is_secondary_volume, list_members
from .cia import decrypt_cia, is_cia
from .keys import KeyStore, SeedDB
from .ncch import CHUNK, DecryptError, Progress, decrypt_ncch, decrypt_ncsd

ROM_EXTS = {".3ds", ".cci", ".cia", ".cxi", ".app", ".ncch"}
INPUT_EXTS = ROM_EXTS | ARCHIVE_EXTS
MAX_NESTING = 3


def _unique(path: str) -> str:
    if not os.path.exists(path):
        return path
    stem, ext = os.path.splitext(path)
    n = 1
    while os.path.exists(f"{stem} ({n}){ext}"):
        n += 1
    return f"{stem} ({n}){ext}"


def _ext(name: str) -> str:
    return os.path.splitext(name)[1].lower()


def decrypt_file_inplace(path: str, keys: KeyStore, seeddb: SeedDB | None, progress: Progress, log) -> str:
    """Detects the format by its magic and decrypts in place. Returns a short format name."""
    with open(path, "r+b") as f:
        head = f.read(0x200)
        if head[0x100:0x104] == b"NCSD":
            n = decrypt_ncsd(f, keys, seeddb, progress, log)
            return f"3DS cartridge image, {n} partition(s) decrypted"
        if head[0x100:0x104] == b"NCCH":
            decrypt_ncch(f, 0, keys, seeddb, progress, log)
            return "NCCH executable"
        if is_cia(head):
            n = decrypt_cia(f, keys, seeddb, progress, log)
            return f"CIA, {n} content(s) decrypted"
    raise DecryptError("Unrecognised file: not a 3DS cartridge image, CIA or NCCH.")


def _remove(path: str):
    try:
        os.remove(path)
    except OSError:
        pass


def _finish(part: str, final: str, keys, seeddb, progress, log) -> str:
    if keys is None:  # extract-only mode
        final = _unique(final)
        os.replace(part, final)
        log(f"  ✓ Extracted (not decrypted: no AES keys) → {os.path.basename(final)}")
        return final
    try:
        kind = decrypt_file_inplace(part, keys, seeddb, progress, log)
    except BaseException:
        _remove(part)
        raise
    final = _unique(final)
    os.replace(part, final)
    log(f"  ✓ {kind} → {os.path.basename(final)}")
    return final


def _process_archive(path, out_dir, keys, seeddb, password, progress, log, depth) -> list[str]:
    members = list_members(path, password)
    roms = [(m, s) for m, s in members if _ext(m) in ROM_EXTS]
    nested = [(m, s) for m, s in members
              if _ext(m) in ARCHIVE_EXTS and not is_secondary_volume(m) and depth < MAX_NESTING]
    if not roms and not nested:
        raise DecryptError(f"'{os.path.basename(path)}' contains no 3DS game (.3ds/.cci/.cia/.cxi).")
    passes = 2 if keys else 1  # extract (+ decrypt)
    progress.total += sum(s * passes for _, s in roms) + sum(s for _, s in nested)

    outputs = []
    for member, _ in roms:
        name = os.path.basename(member.replace("\\", "/"))
        log(f"  Extracting {name}…")
        part = _unique(os.path.join(out_dir, name + ".part"))
        try:
            extract_member(path, member, part, password, progress.add)
        except BaseException:
            _remove(part)
            raise
        outputs.append(_finish(part, os.path.join(out_dir, name), keys, seeddb, progress, log))

    for member, _ in nested:
        name = os.path.basename(member.replace("\\", "/"))
        log(f"  Opening inner archive {name}…")
        tmp = _unique(os.path.join(out_dir, f".{name}.tmp{_ext(name)}"))
        try:
            extract_member(path, member, tmp, password, progress.add)
            outputs += _process_archive(tmp, out_dir, keys, seeddb, password, progress, log, depth + 1)
        finally:
            _remove(tmp)
    return outputs


def process(path: str, out_dir: str, keys: KeyStore | None, seeddb: SeedDB | None = None,
            password: str | None = None, on_progress=None, log=print) -> list[str]:
    os.makedirs(out_dir, exist_ok=True)
    progress = Progress(on_progress, 0)
    ext = _ext(path)

    if ext in ARCHIVE_EXTS:
        if is_secondary_volume(path):
            raise DecryptError("This is a later part of a multi-part archive: add part 1 instead.")
        return _process_archive(path, out_dir, keys, seeddb, password, progress, log, 0)

    if ext not in ROM_EXTS:
        raise DecryptError(f"Unsupported file type '{ext}'.")
    if keys is None:
        raise DecryptError("This is a bare ROM, so there is nothing to extract: add aes_keys.txt to decrypt it.")
    progress.total = os.path.getsize(path) * 2
    name = os.path.basename(path)
    part = _unique(os.path.join(out_dir, name + ".part"))
    log(f"  Copying {name}…")
    try:
        with open(path, "rb") as src, open(part, "wb") as dst:
            while data := src.read(CHUNK):
                dst.write(data)
                progress.add(len(data))
    except BaseException:
        _remove(part)
        raise
    return [_finish(part, os.path.join(out_dir, name), keys, seeddb, progress, log)]
