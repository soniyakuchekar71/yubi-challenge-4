"""Text normalisation that defeats common obfuscation (leetspeak, spaced letters,
stretched letters, light misspellings) before rules run.

Pure functions, no global mutable state apart from bounded LRU caches, so the
output is deterministic for a given input.
"""
from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_SANDWICHED_LEET = re.compile(r"[a-z][0-9@$][a-z]")
_SPACED_LETTERS = re.compile(r"\b(?:[a-z][ .\-_*]){3,}[a-z]\b")
_DOTTED_LETTERS = re.compile(r"(?:[a-z][.\-_*]){3,}[a-z]")  # also catches st.u.p.i.d (no word boundary)
_STRETCH = re.compile(r"([a-z])\1{2,}")
_NON_ALNUM = re.compile(r"[^a-z0-9₹ ]+")
_WS = re.compile(r"\s+")
_TOKEN = re.compile(r"[a-z0-9@$]+")

# Words the spell-fixer is allowed to snap tokens onto, and benign look-alikes
# that must never be snapped (edit-distance neighbours of lexicon words).
SPELLFIX_LEXICON = frozenset({
    "arrest", "arrested", "arresting", "police", "prison", "lawsuit", "warrant",
    "kidnap", "bastard", "idiot", "stupid", "useless", "worthless", "humiliate",
    "shameless", "regret", "threaten", "harass",
})
BENIGN_NEIGHBOURS = frozenset({
    "policy", "policies", "warranty", "idiom", "idiots", "persons", "prisoner",
    "arrears", "arrange", "arranged", "regrets", "regards",
})

_DIGIT_WORDS = {
    "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
    "six": "6", "seven": "7", "eight": "8", "nine": "9",
    "shunya": "0", "ek": "1", "do": "2", "teen": "3", "char": "4", "paanch": "5",
    "chhe": "6", "saat": "7", "aath": "8", "nau": "9",
}


def _fix_leet_token(m: re.Match) -> str:
    tok = m.group(0)
    return tok.translate(_LEET) if _SANDWICHED_LEET.search(tok) else tok


def normalize(text: str) -> str:
    """Canonical lowercase form: accents stripped, spaced/leet/stretched letters
    collapsed, apostrophes removed, punctuation -> single spaces."""
    s = unicodedata.normalize("NFKD", text)
    s = "".join(c for c in s if not unicodedata.combining(c)).lower()
    s = s.replace("'", "").replace("\u2019", "")
    s = _DOTTED_LETTERS.sub(lambda m: re.sub(r"[.\-_*]", "", m.group(0)), s)
    s = _SPACED_LETTERS.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group(0)), s)
    if _SANDWICHED_LEET.search(s):
        s = _TOKEN.sub(_fix_leet_token, s)
    s = _STRETCH.sub(r"\1", s)
    s = _NON_ALNUM.sub(" ", s)
    return _WS.sub(" ", s).strip()


@lru_cache(maxsize=200_000)
def _edit_distance_le1(a: str, b: str) -> bool:
    """True iff Damerau (OSA) distance between a and b is <= 1."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        return len(diffs) == 2 and diffs[1] == diffs[0] + 1 and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]]
    short, long_ = (a, b) if la < lb else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1:]


@lru_cache(maxsize=200_000)
def _snap(token: str) -> str:
    if len(token) < 5 or token in SPELLFIX_LEXICON or token in BENIGN_NEIGHBOURS or not token.isalpha():
        return token
    for word in sorted(SPELLFIX_LEXICON):
        # Only long lexicon words are eligible: short ones (idiot/idiom) are too ambiguous.
        if len(word) >= 6 and abs(len(word) - len(token)) <= 1 and word[0] == token[0] and _edit_distance_le1(token, word):
            return word
    return token


def spellfix(norm_text: str) -> str:
    """Snap near-miss tokens (edit distance 1) onto long (>=6 char) threat-lexicon words onto the threat lexicon."""
    return " ".join(_snap(t) for t in norm_text.split(" "))


def canonical(text: str) -> str:
    """normalize() + spellfix(): the form all language rules operate on."""
    return spellfix(normalize(text))


def spoken_digits_to_numerals(text: str) -> str:
    """Replace runs (>=4) of spelled-out digits ('one two three four') by numerals."""
    toks = text.lower().split()
    out: list[str] = []
    run: list[str] = []

    def flush() -> None:
        nonlocal run
        if len(run) >= 4:
            out.append("".join(_DIGIT_WORDS[w] for w in run))
        else:
            out.extend(run)
        run = []

    for tok in toks:
        key = tok.strip(".,;:!?")
        if key in _DIGIT_WORDS:
            run.append(key)
        else:
            flush()
            out.append(tok)
    flush()
    return " ".join(out)


_LONG_DIGITS = re.compile(r"\d[\d \-]{4,}\d")


def redact(snippet: str, limit: int = 160) -> str:
    """Mask long digit runs so audit evidence never stores raw identifiers."""
    s = _LONG_DIGITS.sub(lambda m: "[REDACTED-NUM]" if sum(c.isdigit() for c in m.group(0)) >= 6 else m.group(0), snippet)
    s = re.sub(r"\b[A-Za-z]{5}\d{4}[A-Za-z]\b", "[REDACTED-PAN]", s)
    return s if len(s) <= limit else s[: limit - 1] + "…"
