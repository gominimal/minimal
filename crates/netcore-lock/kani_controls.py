#!/usr/bin/env python3
"""Runs the Kani harnesses that controls name on the copies of a cut. Needs Python 3.11 or later, and Kani.

    kani_controls.py --cut-dir CUT --run-dir RUN --checkout DIR [--checkout DIR ...]
                     [--only ID,ID] [--time SECONDS] [--memory SIZE]

CUT is a directory controls.py --cut wrote: one changed copy of the crate's src for each live control, and
copies.tsv. For each control of the cut that names Kani harnesses (its kani field in controls.toml beside this
script), and each harness, the copy's files are put over crates/netcore/src of a checkout, the one harness is run
there (--harness NAME --exact, with the pairing's features), its output is written to
RUN/<the copy's directory>/kani/<harness>.txt, and the checkout's files are put back as they were.

A checkout is a working tree of the repository at the commit the cut was made from: its crates/netcore/src must
have the cut's tree hash before each run, or nothing is run in it. One harness runs at a time in a checkout; give
several checkouts to run several at once. Nothing is run in the tree this script is in unless it is named.

The run directory gets the cut's copies.tsv before anything runs, which is what binds the run to its cut for
controls.py --judge-kani, and KANI-VERSION.txt, what cargo kani says its version is. An output file that
exists is never overwritten: a run is made in a fresh directory.

This script judges nothing. controls.py --judge-kani RUN --cut-dir CUT reads the outputs into a run file, and
controls.py --check binds it.
"""
import concurrent.futures
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))


def options(arguments):
    """{flag: [values]} for the flags this script takes; anything else ends it with the usage."""
    known = {"--cut-dir", "--run-dir", "--checkout", "--only", "--time", "--memory"}
    found = {}
    index = 0
    while index < len(arguments):
        if arguments[index] not in known or index + 1 >= len(arguments):
            sys.exit(__doc__)
        found.setdefault(arguments[index], []).append(arguments[index + 1])
        index += 2
    return found


def tree_hash(src):
    """The crate's tree as controls.py names it: over the names and contents of src/*.rs."""
    digest = hashlib.sha256()
    for name in sorted(os.listdir(src)):
        if name.endswith(".rs"):
            with open(os.path.join(src, name), "rb") as file:
                digest.update(name.encode() + b"\0" + hashlib.sha256(file.read()).digest())
    return digest.hexdigest()[:16]


def log_name(harness):
    """As controls.py's kani_log names it."""
    return re.sub(r"[^A-Za-z0-9]+", "_", harness) + ".txt"


def one(checkout, tree, job, cut, run, command, seconds, memory):
    """Runs one harness on one copy in checkout. Returns (control, harness, what happened)."""
    control, directory, harness, features = job
    src = os.path.join(checkout, "crates", "netcore", "src")
    out = os.path.join(run, directory, "kani", log_name(harness))
    if os.path.exists(out):
        return control, harness, "skipped: %s exists" % out
    if tree_hash(src) != tree:
        return control, harness, "not run: %s is not the tree %s the cut was made from" % (src, tree)
    copy = os.path.join(cut, directory, "src")
    kept = {}
    try:
        for name in sorted(os.listdir(copy)):
            if not name.endswith(".rs"):
                continue
            with open(os.path.join(copy, name), "rb") as file:
                new = file.read()
            path = os.path.join(src, name)
            with open(path, "rb") as file:
                old = file.read()
            if new != old:
                kept[path] = old
                with open(path, "wb") as file:
                    file.write(new)
        run_it = command + (["--features", features] if features else []) + ["--harness", harness, "--exact"]
        if memory and shutil.which("systemd-run"):
            run_it = ["systemd-run", "--user", "--scope", "--quiet", "-p", "MemoryMax=" + memory,
                      "-p", "MemorySwapMax=0"] + run_it
        try:
            done = subprocess.run(run_it, cwd=os.path.join(checkout, "crates", "netcore"), capture_output=True,
                                  text=True, timeout=seconds, check=False)
            text, ended = done.stdout + done.stderr, "exit %d" % done.returncode
        except subprocess.TimeoutExpired as late:
            text = "".join(part.decode(errors="replace") if isinstance(part, bytes) else part or ""
                           for part in (late.stdout, late.stderr))
            ended = "stopped after %d s" % seconds
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "x", encoding="utf-8") as file:
            file.write(text + "\n# kani_controls.py: %s\n" % ended)
        return control, harness, ended
    finally:
        for path, old in kept.items():
            with open(path, "wb") as file:
                file.write(old)


def main():
    given = options(sys.argv[1:])
    for flag in ("--cut-dir", "--run-dir", "--checkout"):
        if flag not in given:
            sys.exit(__doc__)
    cut, run = os.path.abspath(given["--cut-dir"][0]), os.path.abspath(given["--run-dir"][0])
    checkouts = [os.path.abspath(path) for path in given["--checkout"]]
    only = set(given["--only"][0].split(",")) if "--only" in given else None
    seconds = int(given.get("--time", ["900"])[0])
    memory = given.get("--memory", [""])[0]
    # The verifier is not an option: a run is of cargo kani as it is on the PATH, and KANI-VERSION.txt says which.
    command = ["cargo", "kani"]
    with open(os.path.join(cut, "copies.tsv"), encoding="utf-8") as file:
        copies_text = file.read()
    head = copies_text.split("\n", 1)[0]
    if " tree " not in head:
        sys.exit("kani_controls.py: %s/copies.tsv names no tree" % cut)
    tree = head.rsplit(" tree ", 1)[1].strip()
    with open(os.path.join(HERE, "controls.toml"), "rb") as file:
        controls = {control["id"]: control for control in tomllib.load(file)["control"]}
    jobs = []
    for line in copies_text.split("\n"):
        if not line or line.startswith("#"):
            continue
        control, directory = line.split("\t")[:2]
        table = controls.get(control, {})
        if table.get("state") != "live" or (only is not None and control not in only):
            continue
        for entry in table.get("kani", []):
            harness, _, features = entry.partition(" ")
            jobs.append((control, directory, harness, features))
    if not jobs:
        sys.exit("kani_controls.py: no live control of the cut names a Kani harness; nothing run")
    os.makedirs(run, exist_ok=True)
    bound = os.path.join(run, "copies.tsv")
    if os.path.exists(bound):
        with open(bound, encoding="utf-8") as file:
            if file.read() != copies_text:
                sys.exit("kani_controls.py: %s is of another cut; a run is made in a fresh directory" % bound)
    else:
        with open(bound, "w", encoding="utf-8") as file:
            file.write(copies_text)
    version = subprocess.run(command + ["--version"], capture_output=True, text=True, check=False)
    with open(os.path.join(run, "KANI-VERSION.txt"), "w", encoding="utf-8") as file:
        file.write(((version.stdout + version.stderr).strip().split("\n") or ["unknown"])[0] + "\n")
    queues = [jobs[index::len(checkouts)] for index in range(len(checkouts))]

    def drain(index):
        return [one(checkouts[index], tree, job, cut, run, command, seconds, memory) for job in queues[index]]

    results = []
    with concurrent.futures.ThreadPoolExecutor(len(checkouts)) as pool:
        for part in pool.map(drain, range(len(checkouts))):
            results.extend(part)
    for control, harness, ended in results:
        print("%-18s %-64s %s" % (control, harness, ended))
    print("kani_controls.py: %d runs in %s; read them with controls.py --judge-kani %s --cut-dir %s"
          % (len(results), run, run, cut))
    return 0 if all(ended.startswith("exit ") for _, _, ended in results) else 1


if __name__ == "__main__":
    if sys.version_info < (3, 11):
        sys.exit("kani_controls.py needs Python 3.11 or later.")
    sys.exit(main())
