"""Archive extraction through the bundled 7-Zip (zip incl. Deflate64/AES, 7z, rar incl. solid/locked/multi-part, tar, gz…)."""
import os
import re
import subprocess
import sys

from .ncch import CHUNK, DecryptError

ARCHIVE_EXTS = {".zip", ".7z", ".rar", ".001", ".tar", ".gz", ".tgz", ".xz", ".bz2", ".zst"}
NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
_NO_PASSWORD = "__no_password_given__"  # keeps 7-Zip from prompting on encrypted archives


def seven_zip() -> str:
    roots = [getattr(sys, "_MEIPASS", ""), os.path.dirname(os.path.dirname(os.path.abspath(__file__)))]
    for root in roots:
        for sub in ("7zip", os.path.join("vendor", "7zip")):
            p = os.path.join(root, sub, "7z.exe")
            if os.path.isfile(p):
                return p
    for p in (r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"):
        if os.path.isfile(p):
            return p
    raise DecryptError("7-Zip engine (7z.exe) not found next to the app.")


def is_secondary_volume(path: str) -> bool:
    """True for part2+ of a multi-part archive (opening part 1 reads them all)."""
    name = os.path.basename(path).lower()
    if m := re.search(r"\.part(\d+)\.rar$", name):
        return int(m.group(1)) != 1
    if re.search(r"\.r\d\d$", name):
        return True
    if m := re.search(r"\.(\d{3})$", name):
        return int(m.group(1)) != 1
    return False


def _error(stderr: str, password: str | None) -> DecryptError:
    s = stderr.lower()
    if "wrong password" in s or "can not open encrypted archive" in s or "encrypted" in s and "password" in s:
        return DecryptError("Wrong archive password." if password else
                            "This archive is password-protected: enter its password first.")
    if "missing volume" in s or "unexpected end of archive" in s:
        return DecryptError("Archive is incomplete: a part of the multi-part archive is missing or truncated.")
    if "data error" in s or "crc failed" in s:
        return DecryptError("Archive is corrupt (CRC/data error). Re-download it.")
    lines = [l.strip() for l in stderr.splitlines() if l.strip()]
    return DecryptError("Could not open archive: " + (lines[-1] if lines else "unknown 7-Zip error"))


def list_members(path: str, password: str | None) -> list[tuple[str, int]]:
    """Returns (member path, uncompressed size) for every file in the archive."""
    r = subprocess.run([seven_zip(), "l", "-slt", "-ba", "-sccUTF-8", f"-p{password or _NO_PASSWORD}", path],
                       capture_output=True, stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    out = r.stdout.decode("utf-8", "replace")
    if r.returncode != 0:
        raise _error(out + r.stderr.decode("utf-8", "replace"), password)
    members = []
    for block in re.split(r"\r?\n\r?\n", out):
        fields = dict(re.findall(r"^(\w[\w ]*?) = (.*)$", block, re.M))
        if "Path" not in fields or fields.get("Folder") == "+" or "D" in fields.get("Attributes", "")[:1]:
            continue
        members.append((fields["Path"].strip(), int(fields.get("Size") or 0)))
    return members


def extract_member(path: str, member: str, dest: str, password: str | None, on_bytes=None):
    """Streams one member to ``dest``."""
    cmd = [seven_zip(), "e", "-so", "-spd", "-r-", "-sccUTF-8", f"-p{password or _NO_PASSWORD}", path, member]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                         creationflags=NO_WINDOW)
    written = 0
    try:
        with open(dest, "wb") as f:
            while data := p.stdout.read(CHUNK):
                f.write(data)
                written += len(data)
                if on_bytes:
                    on_bytes(len(data))
    except BaseException:
        p.kill()
        raise
    finally:
        p.stdout.close()
    err = p.stderr.read().decode("utf-8", "replace")
    p.wait()
    if p.returncode != 0:
        raise _error(err, password)
    if written == 0:
        raise DecryptError(f"7-Zip produced no data for '{member}'.")
