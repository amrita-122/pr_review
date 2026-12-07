import pytest

from app.review.sanitize import count_invisible, strip_invisible


@pytest.mark.parametrize(
    "char",
    [
        "\u200b",  # zero-width space
        "\u200d",  # zero-width joiner
        "\u202e",  # right-to-left override
        "\u2066",  # left-to-right isolate
        "\u2060",  # word joiner
        "\ufeff",  # BOM / zero-width no-break space
        "\u00ad",  # soft hyphen
        chr(0xE0041),  # tag character 'A'
        "\ufe0f",  # variation selector 16
        chr(0xE0100),  # variation selector 17
        "\u034f",  # combining grapheme joiner
        "\u3164",  # Hangul filler
        "\u115f",  # Hangul choseong filler
        "\uffa0",  # halfwidth Hangul filler
        "\u2800",  # Braille blank
        "\ufff9",  # interlinear annotation anchor
        "\u2028",  # line separator
        "\u2029",  # paragraph separator
    ],
)
def test_invisible_characters_are_removed(char: str) -> None:
    assert strip_invisible(f"a{char}b") == "ab"
    assert count_invisible(f"a{char}b") == 1


def test_visible_text_newlines_tabs_and_unicode_letters_survive() -> None:
    text = "L1 + naïve = 'é'\n\tL2   日本語 \U0001f600"
    assert strip_invisible(text) == text
    assert count_invisible(text) == 0


def test_line_count_is_unchanged_so_line_numbers_hold() -> None:
    text = "L1 + a\u200b\nL2 + \u202eb\nL3 + c"
    assert strip_invisible(text).count("\n") == text.count("\n")


def test_no_source_file_hides_an_invisible_character() -> None:
    """The pattern itself must be written with escapes: a literal one is invisible in review."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    for path in [*root.glob("app/**/*.py"), *root.glob("tests/**/*.py")]:
        assert count_invisible(path.read_text(encoding="utf-8")) == 0, path
