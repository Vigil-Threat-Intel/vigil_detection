"""List the typosquatting labels that are dictionary words.

Reads ``src/data/brands_typosquats.yaml`` and word lists (one word per line),
writes ``src/data/common_word_labels.yaml``. Run from the project root, after
``generate_typosquats.py``.
"""

import argparse
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.engine.rules_brand import COMMON_WORDS_FILE, load_typosquat_index, variant_label

DEFAULT_WORDLISTS = ("/usr/share/dict/american-english", "/usr/share/dict/british-english")


def read_words(paths: list[str]) -> set[str]:
    """Return the lowercase entries of the word lists, which excludes proper nouns."""
    words: set[str] = set()
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            words.update(w for w in map(str.strip, fh) if w.isalpha() and w.islower())
    return words


def main() -> None:
    """Intersect the variant labels with the word lists and write the YAML file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wordlists", nargs="*", default=DEFAULT_WORDLISTS)
    words = read_words(parser.parse_args().wordlists)

    labels = {
        variant_label(variant, match)
        for variant, match in load_typosquat_index().items()
        if match.technique != "tld_swap"
    }
    common = sorted(labels & words)
    with COMMON_WORDS_FILE.open("w", encoding="utf-8") as fh:
        yaml.safe_dump({"version": 1, "labels": common}, fh)
    print(f"{len(common)} common word labels")


if __name__ == "__main__":
    main()
