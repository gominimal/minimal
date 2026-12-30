#!/usr/bin/env python3
"""Import check between the named parts of the daemon.

A part is a top-level module of the daemon's library crate: `net`, `audit`,
`box_runtime`. The check reads every `crate::`, `super::` and `self::` path
in the crate's source outside its tests, resolves it to the part it names,
and builds the graph of imports between parts. It reports two findings:

- a named part (`[named]` in `metrics/parts.toml`) in the largest import
  cycle, that is the largest strongly connected component of that graph;
- an import from a part listed in `[box_running].kept_from` into a part that
  creates, runs or ends boxes (`[box_running].parts`).

Code under `#[cfg(test)]` or `#[cfg(all(test, ...))]` is not read, and
neither is a file that only such a `mod` declaration reaches. The binary's
`main.rs` is a separate crate and is not read. A cycle finding names the
named part and, for each import between it and another part of the cycle,
the first file and line. A forbidden import finding names both parts and
the file and line of every import between them.

Standalone: `python3 scripts/metrics/parts.py [--rules F] [--root F]
[--json]`. Exit 0 clean, 2 findings, 1 for a crash or an unreadable input;
stdlib only.
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
import sys
import tomllib
from pathlib import Path

GATE_EXIT = 2

TOKEN = re.compile(
    r"(?P<vis>\bpub\s*\(\s*in\s[^)]*\))"
    r"|(?P<use>\buse\b)"
    r"|(?P<mod>\bmod\s+(?P<name>\w+)\s*(?P<end>[{;]))"
    r"|(?P<open>\{)"
    r"|(?P<close>\})"
    r"|(?P<path>(?<![\w$])(?:crate|super|self)\b(?:\s*::\s*\w+)+)"
)
CFG = re.compile(r"#\s*\[\s*cfg\s*\(")


def load_rules(path: Path) -> dict:
    with path.open("rb") as fh:
        rules = tomllib.load(fh)
    if rules.get("schema") != 1:
        raise SystemExit(f"{path}: unsupported parts schema {rules.get('schema')!r}")
    if not isinstance(rules.get("root"), str):
        raise SystemExit(f"{path}: `root` is missing. Set it to the crate root file.")
    named = rules.get("named", {})
    for name in rules.get("box_running", {}).get("kept_from", []):
        if name not in named:
            raise SystemExit(f"{path}: [box_running].kept_from names {name!r}, which is not in [named]")
    return rules


def strip(src: str) -> str:
    """The source with comments and string and char literals blanked; newlines stay."""
    out = list(src)
    i, n = 0, len(src)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif (m := re.compile(r"b?r(#*)\"").match(src, i)) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            close = '"' + m.group(1)
            j = src.find(close, m.end())
            j = n if j < 0 else j + len(close)
            blank(i, j)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(i, j + 1)
            i = j + 1
        elif c == "'":
            if src.startswith("\\", i + 1):
                j = src.find("'", i + 3)
                j = n if j < 0 else j
                blank(i, j + 1)
                i = j + 1
            elif i + 2 < n and src[i + 2] == "'":
                blank(i, i + 3)
                i += 3
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def _split_args(text: str) -> list[str]:
    args, depth, cur = [], 0, ""
    for c in text:
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        if c == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += c
    args.append(cur.strip())
    return args


def _test_only(predicate: str) -> bool:
    predicate = predicate.strip()
    if predicate == "test":
        return True
    m = re.fullmatch(r"all\s*\((.*)\)", predicate, re.S)
    return bool(m) and any(_test_only(a) for a in _split_args(m.group(1)))


def _matching(text: str, i: int, opener: str, closer: str) -> int:
    """The index after the bracket that closes the one at `i`."""
    depth = 0
    for j in range(i, len(text)):
        if text[j] == opener:
            depth += 1
        elif text[j] == closer:
            depth -= 1
            if depth == 0:
                return j + 1
    return len(text)


def _item_end(text: str, i: int) -> int:
    """The end of the item, field, arm or statement that starts at `i`."""
    depth, where = 0, False
    j = i
    while j < len(text):
        c = text[j]
        if c == "{" and depth == 0:
            return _matching(text, j, "{", "}")
        if c in "([":
            depth += 1
        elif c in ")]":
            if depth == 0:
                return j
            depth -= 1
        elif c == "<" and text[j - 1] != "<":
            depth += 1
        elif c == ">" and text[j - 1] not in "-=" and depth > 0:
            depth -= 1
        elif c == "}" and depth == 0:
            return j
        elif c == ";" and depth == 0:
            return j + 1
        elif c == "," and depth == 0 and not where:
            return j + 1
        elif text.startswith("where", j) and not text[j - 1].isalnum() and not text[j + 5 : j + 6].isalnum():
            where = True
        j += 1
    return j


def drop_tests(text: str) -> tuple[str, set[str]]:
    """The stripped text with test-only items blanked, and the test-only `mod x;` names."""
    out = list(text)
    test_mods: set[str] = set()
    for m in CFG.finditer(text):
        close = _matching(text, m.end() - 1, "(", ")")
        if not _test_only(text[m.end() : close - 1]):
            continue
        j = _matching(text, m.start() + text[m.start() :].index("["), "[", "]")
        while True:
            k = len(text) - len(text[j:].lstrip())
            if text.startswith("#", k):
                j = _matching(text, text.index("[", k), "[", "]")
            else:
                j = k
                break
        if text.startswith("use", j) and not text[j + 3 : j + 4].isalnum():
            end = text.find(";", j) + 1 or len(text)
        else:
            end = _item_end(text, j)
        decl = re.match(r"(?:pub\s*(?:\([^)]*\))?\s*)?mod\s+(\w+)\s*;", text[j:end])
        if decl:
            test_mods.add(decl.group(1))
        for k in range(m.start(), end):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out), test_mods


def expand_use(tree: str) -> list[str]:
    """Every path a `use` tree names, with `self` inside a group folded into its prefix."""
    tree = re.sub(r"\s+", "", re.sub(r"\s+as\s+\w+", "", tree))
    paths: list[str] = []

    def walk(prefix: str, node: str) -> None:
        brace = node.find("{")
        if brace < 0:
            if node in ("self", ""):
                paths.append(prefix.rstrip(":"))
            else:
                paths.append(prefix + node)
            return
        head = prefix + node[:brace]
        inner = node[brace + 1 : node.rfind("}")]
        depth, cur = 0, ""
        for c in inner + ",":
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            if c == "," and depth == 0:
                if cur:
                    walk(head, cur)
                cur = ""
            else:
                cur += c

    walk("", tree)
    return [p for p in paths if p]


def resolve(path: str, module: list[str]) -> list[str] | None:
    """The absolute module path that a `crate::`, `super::` or `self::` path names."""
    segs = [s for s in re.split(r"\s*::\s*", path.strip()) if s]
    if not segs or segs[0] not in ("crate", "super", "self"):
        return None
    if segs[0] == "crate":
        here, segs = [], segs[1:]
    else:
        here = list(module)
        while segs and segs[0] in ("super", "self"):
            if segs.pop(0) == "super":
                if not here:
                    return None
                here.pop()
    return here + segs


def scan_file(text: str, module: list[str], on_path, on_mod) -> None:
    """Walk one stripped file, calling `on_path(target, offset, here)` and `on_mod(name, here, inline)`.

    `here` is the module path at that point, inline `mod x { ... }` blocks included.
    `inline` is true for a `mod x { ... }` block and false for a `mod x;` declaration.
    """
    stack: list[str | None] = []
    pos = 0
    while (m := TOKEN.search(text, pos)) is not None:
        pos = m.end()
        here = module + [name for name in stack if name]
        if m.group("use"):
            end = text.find(";", m.end())
            end = len(text) if end < 0 else end
            for p in expand_use(text[m.end() : end]):
                on_path(resolve(p, here), m.start(), here)
            pos = end + 1
        elif m.group("mod"):
            inline = m.group("end") == "{"
            on_mod(m.group("name"), here, inline)
            if inline:
                stack.append(m.group("name"))
        elif m.group("open"):
            stack.append(None)
        elif m.group("close"):
            if stack:
                stack.pop()
        elif m.group("path"):
            on_path(resolve(m.group("path"), here), m.start(), here)


def child_file(parent: Path, parent_is_dir_owner: bool, name: str) -> Path | None:
    base = parent.parent if parent_is_dir_owner else parent.parent / parent.stem
    for cand in (base / f"{name}.rs", base / name / "mod.rs"):
        if cand.is_file():
            return cand
    return None


def path_attr(raw: str, decl_offset: int) -> str | None:
    """The `#[path = "..."]` value written right before the declaration at `decl_offset`."""
    before = raw[:decl_offset].rstrip()
    m = re.search(r'#\s*\[\s*path\s*=\s*"([^"]*)"\s*\]$', before)
    return m.group(1) if m else None


def analyse(root: Path, rules: dict, shown_from: Path | None = None) -> dict:
    """The part graph of the crate at `root` and the findings against `rules`."""
    named: dict[str, str] = rules.get("named", {})
    running = rules.get("box_running", {})
    running_parts = set(running.get("parts", []))
    kept_from = [named[k] for k in running.get("kept_from", [])]

    sites: dict[tuple[str, str], list[str]] = {}
    parts: set[str] = set()
    files: list[tuple[Path, list[str], bool]] = [(root, [], True)]
    seen: set[Path] = set()

    def show(p: Path) -> str:
        if shown_from is not None:
            try:
                return p.resolve().relative_to(shown_from.resolve()).as_posix()
            except ValueError:
                pass
        return p.as_posix()

    while files:
        path, module, owns_dir = files.pop()
        if path in seen:
            continue
        seen.add(path)
        raw = path.read_text(encoding="utf-8")
        text, test_mods = drop_tests(strip(raw))
        starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]
        refs: list[tuple[list[str], int, list[str]]] = []

        def on_path(target, offset, here, refs=refs):
            if target and here:
                refs.append((target, offset, here))

        def on_mod(name, here, inline, path=path, owns_dir=owns_dir, raw=raw, text=text, test_mods=test_mods):
            if name in test_mods:
                return
            if not here:
                parts.add(name)
            if inline:
                return
            decl = re.search(rf"\bmod\s+{name}\s*;", text)
            attr = path_attr(raw, decl.start()) if decl else None
            if attr is not None:
                child = path.parent / attr
                child = child if child.is_file() else None
            else:
                child = child_file(path, owns_dir and len(here) == len(module), name)
            if child is not None and len(here) == len(module):
                files.append((child, here + [name], child.name == "mod.rs"))

        scan_file(text, module, on_path, on_mod)
        for target, offset, here in refs:
            line = bisect.bisect_right(starts, offset)
            a, b = here[0], target[0]
            if a != b:
                sites.setdefault((a, b), []).append(f"{show(path)}:{line}")

    edges = {k: sorted(set(v), key=_site_key) for k, v in sites.items() if k[0] in parts and k[1] in parts}
    cycles = _sccs(parts, edges)
    largest = max((len(c) for c in cycles), default=0)
    biggest = [c for c in cycles if len(c) == largest]
    by_module = {m: n for n, m in named.items()}

    in_cycle = []
    for comp in biggest:
        for part in sorted(set(comp) & set(by_module)):
            imports = [
                {"from": a, "to": b, "sites": s}
                for (a, b), s in sorted(edges.items())
                if a in comp and b in comp and part in (a, b)
            ]
            in_cycle.append({"part": part, "name": by_module[part], "cycle": comp, "imports": imports})

    forbidden = [
        {"from": a, "from_name": by_module.get(a, a), "to": b, "sites": s}
        for (a, b), s in sorted(edges.items())
        if a in kept_from and b in running_parts
    ]
    return {
        "parts": sorted(parts),
        "edges": [{"from": a, "to": b, "sites": s} for (a, b), s in sorted(edges.items())],
        "largest_cycle": biggest,
        "named_in_cycle": in_cycle,
        "forbidden": forbidden,
        "missing": sorted(set(named.values()) - parts) + sorted(running_parts - parts),
    }


def _site_key(site: str) -> tuple[str, int]:
    f, _, line = site.rpartition(":")
    return f, int(line)


def _sccs(nodes: set[str], edges: dict[tuple[str, str], list[str]]) -> list[list[str]]:
    """Strongly connected components of two or more parts, each sorted."""
    succ: dict[str, list[str]] = {n: [] for n in nodes}
    for a, b in edges:
        succ[a].append(b)
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on: set[str] = set()
    out: list[list[str]] = []
    counter = 0

    def visit(v: str) -> None:
        nonlocal counter
        index[v] = low[v] = counter
        counter += 1
        stack.append(v)
        on.add(v)
        for w in sorted(succ[v]):
            if w not in index:
                visit(w)
                low[v] = min(low[v], low[w])
            elif w in on:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            comp = []
            while True:
                w = stack.pop()
                on.discard(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                out.append(sorted(comp))

    sys.setrecursionlimit(max(1000, 4 * len(nodes) + 100))
    for n in sorted(nodes):
        if n not in index:
            visit(n)
    return sorted(out)


def render(result: dict) -> str:
    lines: list[str] = []
    for f in result["named_in_cycle"]:
        lines.append(
            f"parts: `{f['part']}` ({f['name']}) is in the daemon's largest import cycle, "
            f"with {len(f['cycle'])} parts: " + ", ".join(f"`{p}`" for p in f["cycle"])
        )
        for imp in f["imports"]:
            more = len(imp["sites"]) - 1
            tail = f" (and {more} more)" if more else ""
            lines.append(f"  {imp['sites'][0]}: `{imp['from']}` imports `{imp['to']}`{tail}")
    for f in result["forbidden"]:
        lines.append(
            f"parts: `{f['from']}` ({f['from_name']}) imports `{f['to']}`, "
            "a part that creates, runs or ends boxes"
        )
        for site in f["sites"]:
            lines.append(f"  {site}: `{f['from']}` imports `{f['to']}`")
    for part in result["missing"]:
        lines.append(f"parts: `{part}` is named in metrics/parts.toml, but the crate has no top-level module with that name")
    if not lines:
        lines.append("parts: no named part is in the largest import cycle, and networking imports no box part")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--rules", type=Path, default=Path("metrics/parts.toml"))
    ap.add_argument("--root", type=Path, help="the crate root file; default: `root` in the rules")
    ap.add_argument("--json", action="store_true", help="print the analysis as JSON")
    args = ap.parse_args(argv)
    try:
        rules = load_rules(args.rules)
        root = args.root or Path(rules["root"])
        result = analyse(root, rules, shown_from=Path.cwd())
    except (OSError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(f"parts: cannot read the inputs: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True) if args.json else render(result))
    failed = result["named_in_cycle"] or result["forbidden"] or result["missing"]
    return GATE_EXIT if failed else 0


if __name__ == "__main__":
    sys.exit(main())
