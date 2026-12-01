"""In-place decryption of CIA installables (title-key layer + inner NCCH crypto)."""
import hashlib
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .keys import KeyStore, SeedDB
from .ncch import CHUNK, DecryptError, Progress, decrypt_ncch

SIG_SIZES = {  # signature type -> (signature size, padding)
    0x010000: (0x200, 0x3C), 0x010001: (0x100, 0x3C), 0x010002: (0x3C, 0x40),
    0x010003: (0x200, 0x3C), 0x010004: (0x100, 0x3C), 0x010005: (0x3C, 0x40),
}


def _align(v: int, a: int = 64) -> int:
    return (v + a - 1) // a * a


def _sig_block(data: bytes) -> int:
    (sig_type,) = struct.unpack_from(">I", data, 0)
    if sig_type not in SIG_SIZES:
        raise DecryptError(f"Unknown signature type 0x{sig_type:X}.")
    size, pad = SIG_SIZES[sig_type]
    return 4 + size + pad


class CiaLayout:
    def __init__(self, f):
        f.seek(0)
        head = f.read(0x2020)
        (hdr_size, _type, _ver, cert_size, tik_size, tmd_size, _meta_size,
         content_size) = struct.unpack_from("<IHHIIIIQ", head, 0)
        if hdr_size != 0x2020:
            raise DecryptError("Not a CIA file.")
        self.bitmap = head[0x20:0x2020]
        self.tik_off = _align(_align(hdr_size) + cert_size)
        self.tik_size = tik_size
        self.tmd_off = _align(self.tik_off + tik_size)
        self.tmd_size = tmd_size
        self.content_off = _align(self.tmd_off + tmd_size)
        self.content_size = content_size

    def has_index(self, idx: int) -> bool:
        return bool(self.bitmap[idx // 8] & (0x80 >> (idx % 8)))


def is_cia(head: bytes) -> bool:
    return len(head) >= 4 and struct.unpack_from("<I", head, 0)[0] == 0x2020


def decrypt_cia(f, keys: KeyStore, seeddb: SeedDB | None = None,
                progress: Progress | None = None, log=print) -> int:
    """Decrypt a CIA in place. Returns the number of contents processed."""
    lay = CiaLayout(f)

    f.seek(lay.tik_off)
    tik = f.read(lay.tik_size)
    td = tik[_sig_block(tik):]
    enc_title_key = td[0x7F:0x8F]
    title_id = td[0x9C:0xA4]
    common_index = td[0xB1]
    ck = keys.common_key(common_index)
    title_key = Cipher(algorithms.AES(ck), modes.CBC(title_id + bytes(8))).decryptor().update(enc_title_key)
    log(f"  Title {title_id.hex().upper()} (common key {common_index})")

    f.seek(lay.tmd_off)
    tmd = bytearray(f.read(lay.tmd_size))
    th = _sig_block(tmd)
    (count,) = struct.unpack_from(">H", tmd, th + 0x9E)
    chunks = th + 0x9C4

    pos = lay.content_off
    done = 0
    for i in range(count):
        rec = chunks + i * 0x30
        cid, idx, ctype, size = struct.unpack_from(">IHHQ", tmd, rec)
        if not lay.has_index(idx):
            continue
        if ctype & 0x01:
            dec = Cipher(algorithms.AES(title_key), modes.CBC(idx.to_bytes(2, "big") + bytes(14))).decryptor()
            p, end = pos, pos + size
            while p < end:
                n = min(CHUNK, end - p)
                f.seek(p)
                data = f.read(n)
                if len(data) != n:
                    raise DecryptError("CIA is truncated (bad dump or incomplete download).")
                f.seek(p)
                f.write(dec.update(data))
                p += n
                if progress:
                    progress.add(n)
            ctype &= ~0x01
            struct.pack_into(">H", tmd, rec + 6, ctype)
            f.seek(pos)
            head = f.read(0x200)
            if head[0x100:0x104] != b"NCCH" and title_id[:2] == b"\x00\x04":  # 3DS (not DSiWare) content
                raise DecryptError("Title key decryption failed: common key / slot0x3DKeyX in your key file is wrong.")
        else:
            f.seek(pos)
            head = f.read(0x200)

        if head[0x100:0x104] == b"NCCH":
            log(f"  Content {idx} ({cid:08x}): decrypting NCCH…")
            decrypt_ncch(f, pos, keys, seeddb, progress, log)

        # Content hash must match the new plaintext for emulators that verify on install.
        sha = hashlib.sha256()
        f.seek(pos)
        left = size
        while left:
            data = f.read(min(CHUNK, left))
            sha.update(data)
            left -= len(data)
        tmd[rec + 0x10:rec + 0x30] = sha.digest()
        pos += size
        done += 1

    # Refresh the content info record hashes and the TMD header hash.
    infos = th + 0xC4
    for i in range(64):
        off_idx, cmd_count = struct.unpack_from(">HH", tmd, infos + i * 0x24)
        if not cmd_count:
            continue
        span = tmd[chunks + off_idx * 0x30:chunks + (off_idx + cmd_count) * 0x30]
        tmd[infos + i * 0x24 + 4:infos + i * 0x24 + 0x24] = hashlib.sha256(span).digest()
    tmd[th + 0xA4:th + 0xC4] = hashlib.sha256(tmd[infos:infos + 0x900]).digest()
    f.seek(lay.tmd_off)
    f.write(tmd)
    return done
