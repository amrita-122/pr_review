"""Make attacker text visible before the model sees it. Pure: no IO.

Invisible characters are an injection channel: the human reviewer sees nothing, the model reads
the hidden instruction. We delete them. Newlines and tabs are untouched, so line numbers hold.
"""

import re

# Raw string of \u escapes: the regex engine expands them, so no invisible character ever sits in
# this file (tests/test_sanitize.py checks that). Ranges: soft hyphen, combining grapheme joiner,
# Arabic letter mark, Hangul fillers, Mongolian vowel separator, zero-width and bidi marks
# (200B-200F), line/paragraph separators, bidi embeddings/overrides (202A-202E), word joiner family
# (2060-2064), bidi isolates (2066-2069), Braille blank, variation selectors (FE00-FE0F and
# E0100-E01EF), BOM, interlinear annotation marks (FFF9-FFFB), and the Unicode "tag" block
# (E0000-E007F) that mirrors ASCII invisibly.
_INVISIBLE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e"
    r"\u2060-\u2064\u2066-\u2069\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)


def strip_invisible(text: str) -> str:
    return _INVISIBLE.sub("", text)


def count_invisible(text: str) -> int:
    return len(_INVISIBLE.findall(text))
