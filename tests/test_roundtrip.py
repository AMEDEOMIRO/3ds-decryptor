"""Round-trip test: builds synthetic encrypted 3DS images with random (fake) keys and decrypts them.

Run:  .venv\\Scripts\\python -m tests.test_roundtrip
"""
import hashlib
import os
import struct
import subprocess
import tempfile

import pyzipper
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ctrdecrypt import DecryptError, KeyError3DS, KeyStore, SeedDB, process
from ctrdecrypt.archive import extract_member, list_members, seven_zip
from ctrdecrypt.keys import scramble
from ctrdecrypt.ncch import ctr_bytes

R = os.urandom
KEYX = {s: R(16) for s in (0x2C, 0x25, 0x18, 0x1B, 0x3D)}
COMMON = {i: R(16) for i in range(6)}


def write_keys(path, keyx=KEYX):
    with open(path, "w") as f:
        for s, k in keyx.items():
            f.write(f"slot0x{s:02X}KeyX={k.hex().upper()}\n")
        for i, k in COMMON.items():
            f.write(f"common{i}={k.hex().upper()}\n")


def build_ncch(method: int, seed: bytes | None, fixed: bytes | None = None):
    """Returns (plain_ncch, encrypted_ncch, program_id)."""
    keyy, pid = R(16), R(8)
    if fixed:
        pid = pid[:4] + (0x00040010).to_bytes(4, "little")  # system title
    exh = R(0x800)
    code, icon = R(0x400), R(0x200)
    exefs_hdr = bytearray(0x200)
    exefs_hdr[0:8] = b".code".ljust(8, b"\0")
    struct.pack_into("<II", exefs_hdr, 8, 0, len(code))
    exefs_hdr[16:24] = b"icon".ljust(8, b"\0")
    struct.pack_into("<II", exefs_hdr, 24, 0x400, len(icon))
    exefs_hdr[0x200 - 0x20:0x200] = hashlib.sha256(code).digest()
    exefs_hdr[0x200 - 0x40:0x200 - 0x20] = hashlib.sha256(icon).digest()
    exefs = bytes(exefs_hdr) + code + icon
    romfs = R(0x2000)

    h = bytearray(0x200)
    h[0:16] = keyy
    h[0x100:0x104] = b"NCCH"
    struct.pack_into("<I", h, 0x104, (0x1200 + len(romfs)) // 0x200)
    h[0x108:0x110] = pid
    struct.pack_into("<H", h, 0x112, 2)
    h[0x118:0x120] = pid
    h[0x160:0x180] = hashlib.sha256(exh[:0x400]).digest()
    struct.pack_into("<I", h, 0x180, 0x400)
    flags = bytearray([0, 0, 0, method, 1, 3, 0, 0])
    program_id = int.from_bytes(pid, "little")
    if seed:
        flags[7] |= 0x20
        h[0x114:0x118] = hashlib.sha256(seed + pid).digest()[:4]
    if fixed:
        flags[7] |= 0x01
    h[0x188:0x190] = flags
    struct.pack_into("<III", h, 0x1A0, 0xA00 // 0x200, len(exefs) // 0x200, 1)
    struct.pack_into("<III", h, 0x1B0, 0x1200 // 0x200, len(romfs) // 0x200, 1)
    h[0x1C0:0x1E0] = hashlib.sha256(exefs_hdr).digest()
    h[0x1E0:0x200] = hashlib.sha256(romfs[:0x200]).digest()
    plain = bytes(h) + exh + exefs + romfs

    slot = {0: 0x2C, 1: 0x25, 0x0A: 0x18, 0x0B: 0x1B}[method]
    k1 = scramble(KEYX[0x2C], keyy)
    k2 = scramble(KEYX[slot], hashlib.sha256(keyy + seed).digest()[:16] if seed else keyy)
    if fixed:
        k1 = k2 = fixed
    ctr = lambda t: int.from_bytes(pid[::-1] + bytes([t]) + bytes(7), "big")
    enc = bytes(h) + ctr_bytes(exh, k1, ctr(1))
    e2 = ctr(2)
    enc += ctr_bytes(exefs_hdr, k1, e2) + ctr_bytes(code, k2, e2 + 0x20) + ctr_bytes(icon, k1, e2 + 0x60)
    enc += ctr_bytes(romfs, k2, ctr(3))
    expected = bytearray(plain)
    expected[0x188 + 3] = 0
    expected[0x188 + 7] = 0x04
    return bytes(expected), enc, program_id


def build_ncsd(ncch: bytes) -> bytes:
    h = bytearray(0x4000)
    h[0x100:0x104] = b"NCSD"
    struct.pack_into("<I", h, 0x104, (0x4000 + len(ncch)) // 0x200)
    struct.pack_into("<II", h, 0x120, 0x4000 // 0x200, len(ncch) // 0x200)
    return bytes(h) + ncch


def build_cia(ncch: bytes, program_id: int) -> bytes:
    tid = program_id.to_bytes(8, "big")
    title_key = R(16)
    ck = scramble(KEYX[0x3D], COMMON[1])
    enc_tk = Cipher(algorithms.AES(ck), modes.CBC(tid + bytes(8))).encryptor().update(title_key)
    tik = bytearray(0x140 + 0x210)
    struct.pack_into(">I", tik, 0, 0x010004)
    tik[0x140 + 0x7F:0x140 + 0x8F] = enc_tk
    tik[0x140 + 0x9C:0x140 + 0xA4] = tid
    tik[0x140 + 0xB1] = 1
    tmd = bytearray(0x140 + 0xC4 + 0x900 + 0x30)
    struct.pack_into(">I", tmd, 0, 0x010004)
    th = 0x140
    tmd[th + 0x4C:th + 0x54] = tid
    struct.pack_into(">H", tmd, th + 0x9E, 1)
    struct.pack_into(">HH", tmd, th + 0xC4, 0, 1)
    struct.pack_into(">IHHQ", tmd, th + 0x9C4, 0, 0, 1, len(ncch))
    content = Cipher(algorithms.AES(title_key), modes.CBC(bytes(16))).encryptor().update(ncch)
    hdr = bytearray(0x2020)
    struct.pack_into("<IHHIIIIQ", hdr, 0, 0x2020, 0, 0, 0, len(tik), len(tmd), 0, len(content))
    hdr[0x20] = 0x80
    pad = lambda b: b + bytes((-len(b)) % 64)
    return pad(bytes(hdr)) + pad(bytes(tik)) + pad(bytes(tmd)) + content


def main():
    tmp = tempfile.mkdtemp(prefix="3dsdec_test_")
    keys_path = os.path.join(tmp, "aes_keys.txt")
    write_keys(keys_path)
    keys = KeyStore.load(keys_path)
    seed = R(16)
    out = os.path.join(tmp, "out")

    # 1. NCSD, original crypto, plain zip
    plain, enc, _ = build_ncch(0x00, None)
    zp = os.path.join(tmp, "game1.zip")
    with pyzipper.ZipFile(zp, "w") as z:
        z.writestr("Game One (USA).3ds", build_ncsd(enc))
    [o] = process(zp, out, keys, log=lambda m: None)
    assert open(o, "rb").read() == build_ncsd(plain), "NCSD decrypt mismatch"
    print("PASS  .zip -> .3ds (original crypto)")

    # 1b. No keys: archive is only extracted, ROM left as-is; bare ROMs are refused
    raw_out = os.path.join(tmp, "raw")
    [o] = process(zp, raw_out, None, log=lambda m: None)
    assert open(o, "rb").read() == build_ncsd(enc), "extract-only output changed the ROM"
    try:
        process(o, raw_out, None, log=lambda m: None)
        raise AssertionError("bare ROM accepted without keys")
    except DecryptError:
        pass
    print("PASS  no keys: .zip extracted only")

    # 2. NCSD, New 3DS 9.6 crypto + seed, AES password zip
    plain, enc, pid = build_ncch(0x0B, seed)
    seeddb_path = os.path.join(tmp, "seeddb.bin")
    with open(seeddb_path, "wb") as f:
        f.write(struct.pack("<I", 1) + bytes(12) + struct.pack("<Q", pid) + seed + bytes(8))
    zp = os.path.join(tmp, "game2.zip")
    with pyzipper.AESZipFile(zp, "w", encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"hunter2")
        z.writestr("sub/Game Two.3ds", build_ncsd(enc))
    try:
        process(zp, out, keys, SeedDB.load(seeddb_path), "wrong", log=lambda m: None)
        raise AssertionError("wrong password accepted")
    except Exception as e:
        assert "password" in str(e).lower(), e
    [o] = process(zp, out, keys, SeedDB.load(seeddb_path), "hunter2", log=lambda m: None)
    assert open(o, "rb").read() == build_ncsd(plain), "seed NCSD decrypt mismatch"
    print("PASS  AES-locked .zip -> .3ds (9.6 crypto + seed)")

    # 3. CIA with 7.x crypto
    plain, enc, pid = build_ncch(0x01, None)
    cp = os.path.join(tmp, "game3.cia")
    with open(cp, "wb") as f:
        f.write(build_cia(enc, pid))
    [o] = process(cp, out, keys, log=lambda m: None)
    data = open(o, "rb").read()
    content_off = len(data) - len(plain)
    assert data[content_off:] == plain, "CIA content mismatch"
    tmd_off = 0x2040 + 0x380
    rec = tmd_off + 0x140 + 0x9C4
    assert struct.unpack_from(">H", data, rec + 6)[0] & 1 == 0
    assert data[rec + 0x10:rec + 0x30] == hashlib.sha256(plain).digest()
    print("PASS  .cia (7.x crypto) -> decrypted .cia with fixed TMD hashes")

    # 5. Password-locked .7z (encrypted headers) holding a Deflate64 .zip holding a .cia
    sz = seven_zip()
    stage = os.path.join(tmp, "stage")
    os.makedirs(stage)
    plain3, enc3, pid3 = build_ncch(0x0A, None)
    with open(os.path.join(stage, "Game Five.cia"), "wb") as f:
        f.write(build_cia(enc3, pid3))
    run = lambda *a: subprocess.run([sz, *a], cwd=stage, capture_output=True, check=True)
    run("a", "-tzip", "-mm=Deflate64", "inner.zip", "Game Five.cia")
    run("a", "-t7z", "-psecret", "-mhe=on", os.path.join(tmp, "game5.7z"), "inner.zip")
    [o] = process(os.path.join(tmp, "game5.7z"), out, keys, None, "secret", log=lambda m: None)
    assert open(o, "rb").read().endswith(plain3), "nested 7z/zip CIA mismatch"
    assert not [n for n in os.listdir(out) if n.endswith((".tmp.zip", ".part"))], "temp files left behind"
    try:
        process(os.path.join(tmp, "game5.7z"), out, keys, log=lambda m: None)
        raise AssertionError("locked 7z opened without password")
    except DecryptError as e:
        assert "password" in str(e).lower(), e
    print("PASS  locked .7z -> Deflate64 .zip -> .cia (New 3DS 9.3 crypto)")

    # 6. RAR variants (sample archives from the rarfile project), if available
    samples = os.environ.get("RAR_SAMPLES")
    if samples:
        for name, pw in (("rar3-solid.rar", None), ("rar5-psw.rar", "password"),
                         ("rar5-hpsw.rar", "password"), ("rar5-vols.part1.rar", None)):
            arc = os.path.join(samples, name)
            members = list_members(arc, pw)
            assert members, name
            m, size = max(members, key=lambda x: x[1])
            dest = os.path.join(tmp, "rar.bin")
            extract_member(arc, m, dest, pw)
            assert os.path.getsize(dest) == size, f"{name}: size mismatch"
        print("PASS  .rar: solid, password, encrypted headers, multi-part")
    else:
        print("SKIP  .rar samples (set RAR_SAMPLES to rarfile's test/files)")

    # 7. System title with the fixed system key
    fixed = R(16)
    with open(keys_path, "a") as f:
        f.write(f"fixedSystemKey={fixed.hex()}\n")
    plain, enc, _ = build_ncch(0x00, None, fixed)
    p7 = os.path.join(tmp, "system.cxi")
    with open(p7, "wb") as f:
        f.write(enc)
    [o] = process(p7, out, KeyStore.load(keys_path), log=lambda m: None)
    assert open(o, "rb").read() == plain, "fixed-key NCCH mismatch"
    print("PASS  system title (fixed system key)")

    # 4. Wrong keys are detected and leave no output behind
    bad = dict(KEYX)
    bad[0x2C] = R(16)
    write_keys(keys_path, bad)
    before = set(os.listdir(out))
    try:
        process(os.path.join(tmp, "game1.zip"), out, KeyStore.load(keys_path), log=lambda m: None)
        raise AssertionError("wrong key accepted")
    except KeyError3DS:
        pass
    assert set(os.listdir(out)) == before
    print("PASS  wrong key rejected, no partial file left")
    print("All tests passed.")


if __name__ == "__main__":
    main()
