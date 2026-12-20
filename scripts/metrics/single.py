#!/usr/bin/env python3
"""One-implementation check over the items `metrics/single.toml` lists.

For each item it searches the non-test Rust source under the item's `sites`
for the item's `pattern`. A match outside the item's `owner` file is a second
implementation. A `[[item.kept]]` entry explains a second implementation in
the file it names, with a reason, and only when `metrics/layers.toml` forbids
that file's crate from depending on the owner's crate. Every other second
implementation is reported with its place.

Standalone: `python3 scripts/metrics/single.py [--root DIR] [--rules F]
[--layers F]`. Exit 0 when every item has one implementation, 2 when an item
has an unexplained second one or a table entry is wrong, 1 for an unreadable
input. Stdlib only.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

GATE_EXIT = 2


def without_comments(text: str, blank_strings: bool = False) -> str:
    """The text with each comment blanked to spaces, and each string too when asked."""

    def literal(chunk: str) -> str:
        return re.sub(r"[^\n]", " ", chunk) if blank_strings else chunk

    raw_string = re.compile(r'b?r(#*)"')
    char = re.compile(r"'(\\.[^']*|[^\\'])'")
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        elif (m := raw_string.match(text, i)) and (
            i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")
        ):
            end = text.find('"' + m.group(1), m.end())
            j = n if end < 0 else end + 1 + len(m.group(1))
            out.append(literal(text[i:j]))
            i = j
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(literal(text[i : j + 1]))
            i = j + 1
        elif c == "'" and (m := char.match(text, i)):
            out.append(literal(m.group(0)))
            i = m.end()
        else:
            out.append(c)
            i += 1
    return "".join(out)


ATTRIBUTE = re.compile(r"\s*#\[[^\]]*\]")
TEST_ATTRIBUTE = re.compile(r"\s*#\[cfg\(test\)\]")
MOD_DECL = re.compile(r"\s*(pub(\([^)]*\))?\s+)?mod\s+(\w+)\s*;")


def source_lines(path: Path, test_mods: list[str] | None = None):
    """Yields (number, code) for each line outside the file's test items, comments removed.

    A test item is the item after a `#[cfg(test)]`, with any other attributes
    between them. Each `mod name;` among them is added to `test_mods`.
    """
    text = path.read_text(errors="replace")
    code_lines = without_comments(text).split("\n")
    bare_lines = without_comments(text, blank_strings=True).split("\n")
    item_depth, opened, depth, in_test = None, False, 0, False
    for number, (code, bare) in enumerate(zip(code_lines, bare_lines), 1):
        before = depth
        depth += bare.count("{") - bare.count("}")
        rest = code
        if item_depth is None:
            while m := ATTRIBUTE.match(rest):
                in_test = in_test or bool(TEST_ATTRIBUTE.match(rest))
                rest = rest[m.end() :]
            if not rest.strip():
                if not in_test:
                    yield number, code
                continue
            if in_test:
                in_test, item_depth, opened = False, before, False
                m = MOD_DECL.match(rest)
                if m and test_mods is not None:
                    test_mods.append(m.group(3))
        if item_depth is not None:
            opened = opened or depth > item_depth or "{" in bare
            if depth <= item_depth and (opened or ";" in bare):
                item_depth = None
            continue
        yield number, code


def test_module_paths(path: Path) -> list[Path]:
    """The files and directories of the modules this file declares under `#[cfg(test)]`."""
    names: list[str] = []
    for _ in source_lines(path, names):
        pass
    here = path.parent if path.name in ("mod.rs", "lib.rs", "main.rs") else path.with_suffix("")
    return [p for name in names for p in (here / (name + ".rs"), here / name)]


def non_test_sources(root: Path, sites: list[str]) -> list[Path]:
    """The Rust files under `sites` that are not tests, benches, examples or build output."""
    skipped = {"tests", "benches", "examples", "target", "testdata"}
    paths = sorted({p for site in sites for p in (root / site).rglob("*.rs")})
    test_only = [t for path in paths for t in test_module_paths(path)]
    kept = []
    for path in paths:
        parts = path.relative_to(root).parts
        if path.name == "tests.rs" or skipped.intersection(parts):
            continue
        if any(path == t or t in path.parents for t in test_only):
            continue
        kept.append(path)
    return kept


def crate_of(root: Path, rel: str) -> str | None:
    """The package name of the crate that holds `rel`, from the nearest `Cargo.toml` above it."""
    here = (root / rel).parent
    while root in here.parents or here == root:
        manifest = here / "Cargo.toml"
        if manifest.is_file():
            with manifest.open("rb") as fh:
                package = tomllib.load(fh).get("package", {})
            if "name" in package:
                return package["name"]
        if here == root:
            break
        here = here.parent
    return None


def may_depend(layers: dict, src: str | None, dst: str | None) -> bool:
    """Whether `layers.toml` lets crate `src` depend on crate `dst`."""
    if src is None or dst is None:
        return True
    if src == dst:
        return True
    layer_of = {crate: layer for layer, crates in layers["layers"].items() for crate in crates}
    src_layer, dst_layer = layer_of.get(src), layer_of.get(dst)
    if src_layer is None or dst_layer is None:
        return True
    if dst_layer in layers["allowed"].get(src_layer, []):
        return True
    return any(e.get("from") == src and e.get("to") == dst for e in layers.get("exception", []))


def check(root: Path, rules: dict, layers: dict) -> list[str]:
    """One line per finding, each naming its item and its place."""
    findings: list[str] = []
    for item in rules.get("item", []):
        name = item.get("name", "?")
        owner = item.get("owner", "")
        missing = [key for key in ("name", "owner", "pattern", "sites") if not item.get(key)]
        if missing:
            findings.append(f"{name}: the table entry has no {', '.join(missing)}")
            continue
        pattern = re.compile(item["pattern"])
        owner_crate = crate_of(root, owner)
        kept: dict[str, str] = {}
        for entry in item.get("kept", []):
            path, reason = entry.get("path", ""), entry.get("reason", "").strip()
            if not reason:
                findings.append(f"{name}: the kept copy in {path} has no reason")
            elif may_depend(layers, crate_of(root, path), owner_crate):
                findings.append(
                    f"{name}: the kept copy in {path} is in a crate that may depend on "
                    f"{owner_crate}, so it should call {owner}"
                )
            else:
                kept[path] = reason
        owner_found = False
        for path in non_test_sources(root, item["sites"]):
            rel = path.relative_to(root).as_posix()
            for number, code in source_lines(path):
                if not pattern.search(code):
                    continue
                if rel == owner:
                    owner_found = True
                elif rel not in kept:
                    findings.append(f"{name}: {rel}:{number}: {code.strip()}")
        if not owner_found:
            findings.append(f"{name}: no implementation in its owner {owner}")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    here = Path(__file__).resolve().parent
    parser.add_argument("--root", type=Path, default=here.parent.parent)
    parser.add_argument("--rules", type=Path)
    parser.add_argument("--layers", type=Path)
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        with (args.rules or root / "metrics/single.toml").open("rb") as fh:
            rules = tomllib.load(fh)
        with (args.layers or root / "metrics/layers.toml").open("rb") as fh:
            layers = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as error:
        print(f"single: cannot read a table: {error}", file=sys.stderr)
        return 1
    if rules.get("schema") != 1:
        print(f"single: unsupported schema {rules.get('schema')!r}", file=sys.stderr)
        return 1
    findings = check(root, rules, layers)
    failed = {line.split(":", 1)[0] for line in findings}
    for item in rules.get("item", []):
        name = item.get("name", "?")
        print(f"{'FAIL' if name in failed else 'pass'} {name}")
    for line in findings:
        print(line)
    return GATE_EXIT if findings else 0


if __name__ == "__main__":
    sys.exit(main())
