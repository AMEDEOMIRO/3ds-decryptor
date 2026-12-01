"""AES key handling for 3DS content.

No Nintendo key material ships with this program. Keys are read from a
Citra/Azahar-style ``aes_keys.txt`` that the user dumps from their own console.
"""
import hashlib
import re
import struct

MASK128 = (1 << 128) - 1

# Key-scrambler constant. Public (it is in the source of every open 3DS emulator);
# used only when the key file does not provide its own "generator=" line.
DEFAULT_GENERATOR = 0x1FF9E9AAC5FE0408024591DC5D52768A

# NCCH crypto method byte -> keyslot of the secondary KeyX
CRYPTO_METHOD_SLOTS = {0x00: 0x2C, 0x01: 0x25, 0x0A: 0x18, 0x0B: 0x1B}
SLOT_NAMES = {0x2C: "original (slot 0x2C)", 0x25: "7.x (slot 0x25)",
              0x18: "New 3DS 9.3 (slot 0x18)", 0x1B: "New 3DS 9.6 (slot 0x1B)",
              0x3D: "common (slot 0x3D)"}


class KeyError3DS(Exception):
    pass


def _rol128(v: int, n: int) -> int:
    n %= 128
    return ((v << n) | (v >> (128 - n))) & MASK128


def scramble(keyx: bytes, keyy: bytes, generator: int = DEFAULT_GENERATOR) -> bytes:
    """3DS hardware key scrambler: NormalKey = ((KeyX <<< 2) ^ KeyY) + C <<< 87."""
    x = int.from_bytes(keyx, "big")
    y = int.from_bytes(keyy, "big")
    return _rol128(((_rol128(x, 2) ^ y) + generator) & MASK128, 87).to_bytes(16, "big")


class KeyStore:
    _line = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*([0-9A-Fa-f]{32})\s*$")

    def __init__(self):
        self.keyx: dict[int, bytes] = {}
        self.common_y: dict[int, bytes] = {}
        self.generator = DEFAULT_GENERATOR
        self.fixed_system: bytes | None = None
        self.path = None

    @classmethod
    def load(cls, path: str) -> "KeyStore":
        ks = cls()
        ks.path = path
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = cls._line.match(line)
                if not m:
                    continue
                name, value = m.group(1).lower(), bytes.fromhex(m.group(2))
                if name == "generator":
                    ks.generator = int.from_bytes(value, "big")
                elif name in ("fixedsystemkey", "fixedsyskey", "fixedkeysystem"):
                    ks.fixed_system = value
                elif mm := re.fullmatch(r"slot0x([0-9a-f]{2})keyx", name):
                    ks.keyx[int(mm.group(1), 16)] = value
                elif mm := re.fullmatch(r"(?:common|slot0x3dkeyy)(\d)", name):
                    ks.common_y[int(mm.group(1))] = value
        if not ks.keyx:
            raise KeyError3DS("No KeyX entries found in the key file.")
        return ks

    def summary(self) -> str:
        slots = ", ".join(f"0x{s:02X}" for s in sorted(self.keyx))
        return f"KeyX slots: {slots}; common keys: {len(self.common_y)}"

    def normal_key(self, slot: int, keyy: bytes) -> bytes:
        if slot not in self.keyx:
            raise KeyError3DS(f"Key file is missing slot0x{slot:02X}KeyX "
                              f"({SLOT_NAMES.get(slot, 'unknown')}).")
        return scramble(self.keyx[slot], keyy, self.generator)

    def common_key(self, index: int) -> bytes:
        if index not in self.common_y:
            raise KeyError3DS(f"Key file is missing common{index} (slot0x3DKeyY{index}).")
        return self.normal_key(0x3D, self.common_y[index])


class SeedDB:
    """seeddb.bin: u32 count, 12 bytes pad, then 0x20-byte entries (u64 title id, 16-byte seed, pad)."""

    def __init__(self, seeds: dict[int, bytes] | None = None):
        self.seeds = seeds or {}

    @classmethod
    def load(cls, path: str) -> "SeedDB":
        with open(path, "rb") as f:
            data = f.read()
        (count,) = struct.unpack_from("<I", data, 0)
        seeds = {}
        for i in range(count):
            off = 0x10 + i * 0x20
            if off + 0x18 > len(data):
                break
            (tid,) = struct.unpack_from("<Q", data, off)
            seeds[tid] = data[off + 8:off + 0x18]
        return cls(seeds)

    def get(self, title_id: int, check: bytes) -> bytes | None:
        seed = self.seeds.get(title_id)
        if seed is None:
            return None
        verify = hashlib.sha256(seed + title_id.to_bytes(8, "little")).digest()[:4]
        return seed if verify == check else None
