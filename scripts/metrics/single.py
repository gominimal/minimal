#!/usr/bin/env python3
"""Check that each internal listed in `metrics/single.toml` has one implementation.

Each `[[item]]` names the file that holds the implementation (`owner`) and
one or more `markers`: regular expressions that match the code an
implementation of the item is made of. The check reads every Rust file
under `crates/*/src` outside its tests, and finds each file where a marker
of an item matches, limited to the path prefixes in the item's `within`
when it has one. A file other than the owner is a second
implementation. It passes only when the item lists it under `[[item.copy]]`
with a `reason`. The check reports:

- a second implementation that the item does not list, or lists with an
  empty reason, with the owner and the place of each implementation;
- an owner where no marker of its item matches, because the entry no
  longer names the implementation;
- a listed copy where no marker of its item matches, because the copy is
  gone and its entry is stale.

A marker matches across lines (`re.M`). Code under `#[cfg(test)]` is not
read, and neither is a file under a `tests` directory, a `tests.rs` file,
or a file that only a `#[cfg(test)] mod x;` declaration reaches.

Standalone: `python3 scripts/metrics/single.py [--rules F] [--root D]`.
Exit 0 clean, 2 findings, 1 for an unreadable input; stdlib only.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parts import drop_tests, strip  # noqa: E402

GATE_EXIT = 2


def load_rules(path: Path) -> list[dict]:
    with path.open("rb") as fh:
        rules = tomllib.load(fh)
    if rules.get("schema") != 1:
        raise SystemExit(f"{path}: unsupported schema {rules.get('schema')!r}")
    items = rules.get("item", [])
    for item in items:
        for key in ("name", "owner"):
            if not isinstance(item.get(key), str) or not item[key]:
                raise SystemExit(f"{path}: an [[item]] has no `{key}`")
        if not item.get("markers"):
            raise SystemExit(f"{path}: item {item['name']!r} has no `markers`")
        item["patterns"] = [re.compile(marker, re.M) for marker in item["markers"]]
        for copy in item.get("copy", []):
            if not isinstance(copy.get("path"), str):
                raise SystemExit(f"{path}: a copy of {item['name']!r} has no `path`")
    return items


def test_regions(src: str) -> tuple[list[bool], set[str]]:
    """Per offset of `src`, whether it is inside a test-only item, and the test-only `mod x;` names."""
    stripped = strip(src)
    # A blanked literal or comment is marked, so that drop_tests's own blanking stays distinguishable.
    marked = "".join(
        "\x01" if s == " " and not o.isspace() else s for s, o in zip(stripped, src)
    )
    dropped, test_mods = drop_tests(marked)
    return [m != " " and d == " " for m, d in zip(marked, dropped)], test_mods


def child_paths(path: Path, name: str) -> list[Path]:
    """The places the file of `mod name;` declared in `path` can be."""
    base = path.parent if path.name in ("lib.rs", "main.rs", "mod.rs") else path.with_suffix("")
    return [base / f"{name}.rs", base / name]


TEST_MOD = re.compile(r"#\s*\[\s*cfg\s*\([^\]]*\btest\b[^\]]*\]\s*(?:pub\s*(?:\([^)]*\)\s*)?)?mod\s+\w+\s*;")


class Source:
    """One Rust file, with its test-only offsets worked out on first use."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._mask: list[bool] | None = None
        self._test_mods: set[str] = set()

    def _work_out(self) -> None:
        if self._mask is None:
            self._mask, self._test_mods = test_regions(self.text)

    def in_tests(self, offset: int) -> bool:
        self._work_out()
        return self._mask[offset]

    def test_mods(self) -> set[str]:
        if TEST_MOD.search(self.text) is None:
            return set()
        self._work_out()
        return self._test_mods


def sources(root: Path) -> dict[str, Source]:
    """Every non-test Rust source under `crates/*/src`, by its path from `root`."""
    files = sorted(
        p
        for p in (root / "crates").glob("*/src/**/*.rs")
        if "tests" not in p.relative_to(root).parts and p.name != "tests.rs"
    )
    read = {path: Source(path.read_text(errors="replace")) for path in files}
    skipped = [child for path, source in read.items() for name in source.test_mods() for child in child_paths(path, name)]
    return {
        str(path.relative_to(root)): source
        for path, source in read.items()
        if not any(path == s or s in path.parents for s in skipped)
    }


def places(item: dict, files: dict[str, Source]) -> dict[str, int]:
    """Each file where a marker of `item` matches outside tests, with the line of its first match."""
    found: dict[str, int] = {}
    within = item.get("within") or [""]
    for rel, source in files.items():
        if not any(rel.startswith(prefix) for prefix in within):
            continue
        for pattern in item["patterns"]:
            for match in pattern.finditer(source.text):
                if not source.in_tests(match.start()):
                    line = source.text.count("\n", 0, match.start()) + 1
                    found[rel] = min(found.get(rel, line), line)
                    break
    return found


def check(root: Path, items: list[dict]) -> list[str]:
    """One block of lines for each item with a finding: the item, then each implementation found."""
    files = sources(root)
    blocks: list[str] = []
    for item in items:
        owner = item["owner"]
        found = places(item, files)
        reasons = {copy["path"]: str(copy.get("reason", "")).strip() for copy in item.get("copy", [])}
        rows, failed = [], False
        if owner in found:
            rows.append(f"  {owner}:{found[owner]}: the owner")
        else:
            rows.append(f"  {owner}: the owner, and no implementation is found there")
            failed = True
        for where in sorted(set(found) | set(reasons)):
            if where == owner:
                continue
            if where not in found:
                rows.append(f"  {where}: listed as a copy, and no implementation is found there. Remove its entry.")
                failed = True
            elif where not in reasons:
                rows.append(f"  {where}:{found[where]}: a second implementation, with no reason listed")
                failed = True
            elif not reasons[where]:
                rows.append(f"  {where}:{found[where]}: a second implementation, listed with an empty reason")
                failed = True
            else:
                rows.append(f"  {where}:{found[where]}: a copy, listed with its reason")
        if failed:
            blocks.append("\n".join([f"{item['name']}:", *rows]))
    return blocks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--rules", type=Path)
    args = parser.parse_args(argv)
    rules = args.rules or args.root / "metrics" / "single.toml"
    try:
        items = load_rules(rules)
    except (OSError, tomllib.TOMLDecodeError, re.error) as error:
        print(f"{rules}: {error}", file=sys.stderr)
        return 1
    blocks = check(args.root, items)
    for block in blocks:
        print(block)
    if blocks:
        print(f"Each second implementation needs a reason in {rules}, or the code must use the owner.")
    return GATE_EXIT if blocks else 0


if __name__ == "__main__":
    sys.exit(main())
