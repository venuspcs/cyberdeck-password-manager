"""Password and passphrase generator."""

from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
AMBIGUOUS = "O0Il1|`'\""

# Compact diceware-style word list for offline passphrase generation.
WORDS = [
    "acorn", "amber", "anchor", "apple", "april", "arbor", "arrow", "atlas",
    "badge", "baker", "barn", "beacon", "berry", " Birch".strip(), "blade", "bloom",
    "cabin", "cable", "cactus", "camel", "canal", "candle", "canyon", "cedar",
    "delta", "denim", "desert", "drift", "drum", "dune", "dusk", "eagle",
    "ember", "fable", "falcon", "fern", "flint", "flora", "forge", "frost",
    "galaxy", "garden", "ginger", "glacier", "grove", "harbor", "hazel", "heron",
    "ivory", "jade", "jasper", "juniper", "karma", "kayak", "kernel", "kite",
    "lagoon", "lantern", "lark", "lemon", "linen", "lotus", "lunar", "maple",
    "marble", "meadow", "meteor", "mint", "mist", "moss", "nectar", "nickel",
    "oasis", "ocean", "olive", "onyx", "orbit", "otter", "oxide", "paddle",
    "pebble", "pepper", "pine", "pixel", "plaza", "plume", "pond", "prairie",
    "quartz", "quest", "quill", "radar", "raven", "reef", "ridge", "river",
    "sable", "sage", "sailor", "satin", "shadow", "sierra", "silver", "solar",
    "spark", "spruce", "stone", "storm", "summit", "sunset", "talon", "timber",
    "topaz", "torch", "trail", "tulip", "umber", "valley", "velvet", "violet",
    "walnut", "willow", "winter", "wolf", "xenon", "yacht", "yellow", "zephyr",
]


@dataclass
class GeneratorOptions:
    length: int = 20
    lower: bool = True
    upper: bool = True
    digits: bool = True
    symbols: bool = True
    exclude_ambiguous: bool = True
    passphrase: bool = False
    words: int = 6
    separator: str = "-"


def _alphabet(opts: GeneratorOptions) -> str:
    chars = ""
    if opts.lower:
        chars += LOWER
    if opts.upper:
        chars += UPPER
    if opts.digits:
        chars += DIGITS
    if opts.symbols:
        chars += SYMBOLS
    if opts.exclude_ambiguous:
        chars = "".join(c for c in chars if c not in AMBIGUOUS)
    if not chars:
        raise ValueError("Select at least one character set")
    return chars


def generate_password(opts: GeneratorOptions | None = None) -> str:
    opts = opts or GeneratorOptions()
    if opts.passphrase:
        return generate_passphrase(opts.words, opts.separator)
    alphabet = _alphabet(opts)
    length = max(8, min(128, opts.length))
    # Guarantee one character from each selected set.
    required: list[str] = []
    pools = []
    if opts.lower:
        pools.append("".join(c for c in LOWER if c in alphabet))
    if opts.upper:
        pools.append("".join(c for c in UPPER if c in alphabet))
    if opts.digits:
        pools.append("".join(c for c in DIGITS if c in alphabet))
    if opts.symbols:
        pools.append("".join(c for c in SYMBOLS if c in alphabet))
    for pool in pools:
        if pool:
            required.append(secrets.choice(pool))
    remaining = [secrets.choice(alphabet) for _ in range(length - len(required))]
    chars = required + remaining
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(words: int = 6, separator: str = "-") -> str:
    count = max(3, min(12, words))
    chosen = [secrets.choice(WORDS) for _ in range(count)]
    return separator.join(chosen)


def estimate_entropy(password: str) -> float:
    if not password:
        return 0.0
    pool = 0
    if any(c in LOWER for c in password):
        pool += 26
    if any(c in UPPER for c in password):
        pool += 26
    if any(c in DIGITS for c in password):
        pool += 10
    if any(c in SYMBOLS or (not c.isalnum()) for c in password):
        pool += 32
    if pool == 0:
        pool = 26
    return len(password) * math.log2(pool)


def strength_label(password: str) -> str:
    bits = estimate_entropy(password)
    if bits < 40:
        return "Weak"
    if bits < 60:
        return "Fair"
    if bits < 80:
        return "Strong"
    return "Excellent"
