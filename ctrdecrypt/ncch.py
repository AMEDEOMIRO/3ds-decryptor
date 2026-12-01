"""In-place decryption of NCSD (.3ds/.cci) and NCCH (.cxi/.app) images."""
import hashlib
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .keys import CRYPTO_METHOD_SLOTS, KeyError3DS, KeyStore, SeedDB

CHUNK = 8 * 1024 * 1024

TYPE_EXHEADER, TYPE_EXEFS, TYPE_ROMFS = 1, 2, 3

FLAG_FIXED_KEY = 0x01
FLAG_NO_CRYPTO = 0x04
FLAG_SEED = 0x20


class DecryptError(Exception):
    pass


class Progress:
    """Tracks bytes processed against a total and reports a 0..1 fraction."""

    def __init__(self, callback=None, total: int = 1):
        self.callback = callback
        self.total = total
        self.done = 0

    def add(self, n: int):
        self.done += n
        if self.callback:
            self.callback(min(self.done / max(self.total, 1), 1.0))


def ctr_cipher(key: bytes, counter: int):
    return Cipher(algorithms.AES(key), modes.CTR((counter & ((1 << 128) - 1)).to_bytes(16, "big"))).decryptor()


def ctr_inplace(f, offset: int, size: int, key: bytes, counter: int, progress: Progress | None = None):
    """AES-CTR the region [offset, offset+size) of an open r+b file. Region must be 16-aligned in its stream."""
    dec = ctr_cipher(key, counter)
    pos, end = offset, offset + size
    while pos < end:
        n = min(CHUNK, end - pos)
        f.seek(pos)
        data = f.read(n)
        if len(data) != n:
            raise DecryptError("File is truncated (bad dump or incomplete download).")
        f.seek(pos)
        f.write(dec.update(data))
        pos += n
        if progress:
            progress.add(n)


def ctr_bytes(data: bytes, key: bytes, counter: int) -> bytes:
    return ctr_cipher(key, counter).update(data)


class NcchHeader:
    def __init__(self, raw: bytes):
        if raw[0x100:0x104] != b"NCCH":
            raise DecryptError("Not an NCCH partition (missing NCCH magic).")
        self.raw = bytearray(raw)
        self.keyy = bytes(raw[0:16])
        self.partition_id = bytes(raw[0x108:0x110])
        self.seed_check = bytes(raw[0x114:0x118])
        (self.version,) = struct.unpack_from("<H", raw, 0x112)
        (self.program_id,) = struct.unpack_from("<Q", raw, 0x118)
        self.exheader_hash = bytes(raw[0x160:0x180])
        (self.exheader_size,) = struct.unpack_from("<I", raw, 0x180)
        self.flags = bytearray(raw[0x188:0x190])
        self.media_unit = 0x200 << self.flags[6]
        mu = self.media_unit
        exefs_off, exefs_size, exefs_hash_size = struct.unpack_from("<III", raw, 0x1A0)
        romfs_off, romfs_size, romfs_hash_size = struct.unpack_from("<III", raw, 0x1B0)
        self.exefs = (exefs_off * mu, exefs_size * mu, exefs_hash_size * mu)
        self.romfs = (romfs_off * mu, romfs_size * mu, romfs_hash_size * mu)
        self.exefs_hash = bytes(raw[0x1C0:0x1E0])
        self.romfs_hash = bytes(raw[0x1E0:0x200])

    @property
    def encrypted(self) -> bool:
        return not (self.flags[7] & FLAG_NO_CRYPTO)

    def counter(self, section: int) -> int:
        c = bytearray(16)
        if self.version in (0, 2):
            c[0:8] = self.partition_id[::-1]
            c[8] = section
        elif self.version == 1:
            c[0:8] = self.partition_id
            x = {TYPE_EXHEADER: 0x200, TYPE_EXEFS: self.exefs[0], TYPE_ROMFS: self.romfs[0]}[section]
            c[12:16] = x.to_bytes(4, "big")
        else:
            raise DecryptError(f"Unsupported NCCH version {self.version}.")
        return int.from_bytes(c, "big")


def _ncch_keys(h: NcchHeader, keys: KeyStore, seeddb: SeedDB | None):
    if h.flags[7] & FLAG_FIXED_KEY:
        if (h.program_id >> 32) & 0x10:  # system title: fixed system key
            if keys.fixed_system is None:
                raise KeyError3DS("This is a system title that uses the fixed system key: "
                                  "add a 'fixedSystemKey=' line to your key file.")
            return keys.fixed_system, keys.fixed_system
        zero = bytes(16)  # fixed zero key (dev/homebrew titles)
        return zero, zero
    primary = keys.normal_key(0x2C, h.keyy)
    method = h.flags[3]
    if method not in CRYPTO_METHOD_SLOTS:
        raise DecryptError(f"Unknown NCCH crypto method 0x{method:02X}.")
    keyy2 = h.keyy
    if h.flags[7] & FLAG_SEED:
        seed = seeddb.get(h.program_id, h.seed_check) if seeddb else None
        if seed is None:
            raise DecryptError(f"Title {h.program_id:016X} uses seed crypto: add a seeddb.bin containing its seed.")
        keyy2 = hashlib.sha256(h.keyy + seed).digest()[:16]
    secondary = keys.normal_key(CRYPTO_METHOD_SLOTS[method], keyy2)
    return primary, secondary


def decrypt_ncch(f, base: int, keys: KeyStore, seeddb: SeedDB | None = None,
                 progress: Progress | None = None, log=print) -> bool:
    """Decrypt the NCCH at ``base`` in place. Returns False if it was already decrypted."""
    f.seek(base)
    h = NcchHeader(f.read(0x200))
    if not h.encrypted:
        log(f"  Partition {h.program_id:016X} is already decrypted.")
        return False
    key1, key2 = _ncch_keys(h, keys, seeddb)

    # ExHeader: verify the key before touching anything.
    if h.exheader_size:
        f.seek(base + 0x200)
        exh = ctr_bytes(f.read(0x800), key1, h.counter(TYPE_EXHEADER))
        if hashlib.sha256(exh[:0x400]).digest() != h.exheader_hash:
            raise KeyError3DS("ExHeader hash mismatch: slot0x2CKeyX in your key file is wrong.")
        f.seek(base + 0x200)
        f.write(exh)
        if progress:
            progress.add(0x800)

    # ExeFS: header and icon/banner use the primary key, everything else (.code) the secondary.
    exefs_off, exefs_size, exefs_hash_size = h.exefs
    if exefs_size:
        start = base + exefs_off
        ctr = h.counter(TYPE_EXEFS)
        f.seek(start)
        hdr = ctr_bytes(f.read(0x200), key1, ctr)
        if exefs_hash_size == 0x200 and hashlib.sha256(hdr).digest() != h.exefs_hash:
            raise KeyError3DS("ExeFS hash mismatch: slot0x2CKeyX in your key file is wrong.")
        f.seek(start)
        f.write(hdr)
        for i in range(10):
            name = hdr[i * 16:i * 16 + 8].rstrip(b"\0")
            off, size = struct.unpack_from("<II", hdr, i * 16 + 8)
            if not name or not size:
                continue
            key = key1 if name in (b"icon", b"banner") else key2
            rel = 0x200 + off
            ctr_inplace(f, start + rel, size, key, ctr + rel // 16, progress)
            f.seek(start + rel)
            want = hdr[0x200 - 0x20 * (i + 1):0x200 - 0x20 * i]
            if hashlib.sha256(f.read(size)).digest() != want:
                raise KeyError3DS(f"ExeFS '{name.decode(errors='replace')}' hash mismatch: "
                                  f"the KeyX for this game's crypto (method 0x{h.flags[3]:02X}) is wrong"
                                  + (" or the seed is wrong." if h.flags[7] & FLAG_SEED else "."))

    # RomFS: secondary key. Check the hashed superblock first.
    romfs_off, romfs_size, romfs_hash_size = h.romfs
    if romfs_size and not (h.flags[7] & 0x02):
        start = base + romfs_off
        ctr = h.counter(TYPE_ROMFS)
        if romfs_hash_size:
            f.seek(start)
            sb = ctr_bytes(f.read(romfs_hash_size), key2, ctr)
            if hashlib.sha256(sb).digest() != h.romfs_hash:
                raise KeyError3DS("RomFS hash mismatch: the KeyX for this game's crypto is wrong.")
        ctr_inplace(f, start, romfs_size, key2, ctr, progress)

    h.flags[3] = 0
    h.flags[7] = (h.flags[7] & ~(FLAG_FIXED_KEY | FLAG_SEED)) | FLAG_NO_CRYPTO
    f.seek(base + 0x188)
    f.write(bytes(h.flags))
    return True


def decrypt_ncsd(f, keys: KeyStore, seeddb: SeedDB | None = None,
                 progress: Progress | None = None, log=print) -> int:
    """Decrypt every partition of an NCSD (.3ds/.cci) image in place. Returns partitions decrypted."""
    f.seek(0)
    hdr = f.read(0x200)
    if hdr[0x100:0x104] != b"NCSD":
        raise DecryptError("Not an NCSD image.")
    mu = 0x200 << hdr[0x188 + 6]
    count = 0
    for i in range(8):
        off, size = struct.unpack_from("<II", hdr, 0x120 + i * 8)
        if not size:
            continue
        log(f"  Partition {i}: decrypting…")
        if decrypt_ncch(f, off * mu, keys, seeddb, progress, log):
            count += 1
    return count
