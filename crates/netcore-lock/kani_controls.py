#!/usr/bin/env python3
"""Runs the Kani harnesses that controls name on the copies of a cut. Needs Python 3.11 or later, and Kani.

    kani_controls.py --cut-dir CUT --run-dir RUN --checkout DIR [--checkout DIR ...]
                     [--only ID,ID] [--time SECONDS] [--memory SIZE]

CUT is a directory controls.py --cut wrote: one changed copy of the crate's src for each live control, and
copies.tsv. For each control of the cut that names Kani harnesses (its kani field in controls.toml beside this
script), and each harness, the copy's files are put over crates/netcore/src of a checkout, the one harness is run
there (--harness NAME --exact, with the pairing's features), its output is written to
RUN/<the copy's directory>/kani/<harness>.txt, and the checkout's files are put back as they were. The pairing,
the output's file name and the tree hash are controls.py's own (kani_pairs, kani_log, tree_hash), the names the
judge reads the run by; a kani field kani_pairs refuses is refused here, before anything runs.

A checkout is a working tree of the repository at the commit the cut was made from: its crates/netcore/src must
have the cut's tree hash before each run, or nothing is run in it. One harness runs at a time in a checkout; give
several checkouts to run several at once. Nothing is run in the tree this script is in unless it is named.

The run directory gets the cut's copies.tsv before anything runs, which is what binds the run to its cut for
controls.py --judge-kani, and KANI-VERSION.txt, what cargo kani says its version is. An output file that
exists is never overwritten: a run is made in a fresh directory. A run directory is continued only by the same
cut and the same cargo kani; another is refused. A checkout is named once (two paths to one tree are refused),
and a control whose harnesses would share an output file is refused. A run that outlives --time is killed with
every process it started. A control whose evidence digest (controls.py) is not the one the cut wrote beside its
copy is refused, before any run or any output kept from one: its pairing, or its edits, changed after the cut, so
what would run is not what the cut is of. Each checkout is held by this run alone (a lock on its
crates/netcore/src) from before its tree is checked until the run ends; a checkout another run holds is refused.
The script exits 1 unless every run ended by an exit of its own: a run past --time, or
one ended by a signal (an out-of-memory kill under --memory, say), is written down as such and fails it.

This script judges nothing. controls.py --judge-kani RUN --cut-dir CUT reads the outputs into a run file, and
controls.py --check binds it.
"""
import concurrent.futures
import fcntl
import importlib.util
import os
import shutil
import signal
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


def stop(process):
    """Kills the process group a run leads (started with start_new_session), every process in it."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def one(gate, checkout, tree, job, cut, run, command, seconds, memory):
    """Runs one harness on one copy in checkout. Returns (control, harness, what happened)."""
    control, directory, harness, features = job
    src = os.path.join(checkout, "crates", "netcore", "src")
    out = os.path.join(run, directory, "kani", gate.kani_log(harness))
    if os.path.exists(out):
        return control, harness, "skipped: %s exists" % out
    if gate.tree_hash(src) != tree:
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
        # In a session of its own, so that a run that outlives --time is ended whole: cargo, the compiler and the
        # verifier under it (systemd-run --scope runs the command in its own process, so it leads the group too), and
        # all of it gone before the checkout's files are put back or the next job starts in it.
        process = subprocess.Popen(run_it, cwd=os.path.join(checkout, "crates", "netcore"), stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, errors="replace", start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=seconds)
            # A negative status is a signal (an out-of-memory kill under --memory is SIGKILL): not an end of the
            # run, so it is not written as an exit, and the script fails as for a run past --time.
            ended = ("exit %d" % process.returncode if process.returncode >= 0
                     else "killed by signal %d" % -process.returncode)
        except subprocess.TimeoutExpired:
            stop(process)
            stdout, stderr = process.communicate()
            ended = "stopped after %d s" % seconds
        except BaseException:
            stop(process)
            process.communicate()
            raise
        text = (stdout or "") + (stderr or "")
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
    # controls.py, loaded by its path so that no other file answers the import: its evidence digest, and the names
    # the judge reads a run by (tree_hash, kani_log, kani_pairs), so that the runner and the judge cannot drift
    # apart. Loaded first: controls.py starts itself again isolated (-I -B) when it is not, and with it this script, before
    # anything here is held or written.
    spec = importlib.util.spec_from_file_location("kani_controls_evidence", os.path.join(HERE, "controls.py"))
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    for flag in ("--cut-dir", "--run-dir", "--checkout"):
        if flag not in given:
            sys.exit(__doc__)
    cut, run = os.path.abspath(given["--cut-dir"][0]), os.path.abspath(given["--run-dir"][0])
    checkouts = [os.path.abspath(path) for path in given["--checkout"]]
    # Two queues in one working tree would put copies over each other's files, and put back each other's edits:
    # a checkout is named once, by whatever path, its crates/netcore/src being the same directory.
    seen = {}
    for checkout in checkouts:
        src = os.path.join(checkout, "crates", "netcore", "src")
        if not os.path.isdir(src):
            sys.exit("kani_controls.py: %s has no crates/netcore/src; nothing run" % checkout)
        status = os.stat(src)
        key = (status.st_dev, status.st_ino)
        if key in seen:
            sys.exit("kani_controls.py: --checkout %s and --checkout %s are one working tree (%s); nothing run"
                     % (seen[key], checkout, os.path.realpath(src)))
        seen[key] = checkout
    # Each checkout is this run's alone until it ends: a second runner in the same tree would put its copy over
    # ours and could put ours back as the files it keeps. The lock is on the directory the copies are put in, held
    # by the open descriptor for the life of the process, and taken before anything reads the tree.
    held = []
    for checkout in checkouts:
        descriptor = os.open(os.path.join(checkout, "crates", "netcore", "src"), os.O_RDONLY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("kani_controls.py: %s is in use by another kani_controls.py; nothing run" % checkout)
        held.append(descriptor)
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
    jobs, changed = [], []
    for line in copies_text.split("\n"):
        if not line or line.startswith("#"):
            continue
        control, directory, digest = (line.split("\t") + [""])[:3]
        table = controls.get(control, {})
        if table.get("state") != "live" or (only is not None and control not in only):
            continue
        if not table.get("kani"):
            continue
        pairs = gate.kani_pairs(table)
        if pairs is None:
            sys.exit("kani_controls.py: %s's kani field is one controls.py's kani_pairs refuses (not a list of full "
                     "names, a harness named twice, or two harnesses whose outputs would be one file); nothing run"
                     % control)
        if gate.evidence(table) != digest:
            changed.append(control)
        for harness, features in pairs:
            jobs.append((control, directory, harness, features))
    if not jobs:
        sys.exit("kani_controls.py: no live control of the cut names a Kani harness; nothing run")
    outputs = {}
    for control, directory, harness, _ in jobs:
        other = outputs.setdefault((directory, gate.kani_log(harness)), harness)
        if other != harness:
            sys.exit("kani_controls.py: %s names %s and %s, whose outputs would be one file, %s; nothing run"
                     % (control, other, harness, gate.kani_log(harness)))
    if changed:
        sys.exit("kani_controls.py: %s changed after the cut (its evidence digest is not the one copies.tsv names): "
                 "cut again; nothing run" % ", ".join(changed[:5] + (["..."] if len(changed) > 5 else [])))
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
    said = ((version.stdout + version.stderr).strip().split("\n")[0] or "unknown") + "\n"
    # The outputs already in the directory are kept and skipped, so the version they were made with stays the
    # one the directory names: a continuation by another Kani is refused, not written over it.
    kept = os.path.join(run, "KANI-VERSION.txt")
    if os.path.exists(kept):
        with open(kept, encoding="utf-8", errors="replace") as file:
            before = file.read()
        if before != said:
            sys.exit("kani_controls.py: %s says %r; cargo kani now says %r: a run is made in a fresh directory"
                     % (kept, before.strip(), said.strip()))
    else:
        with open(kept, "w", encoding="utf-8") as file:
            file.write(said)
    queues = [jobs[index::len(checkouts)] for index in range(len(checkouts))]

    def drain(index):
        return [one(gate, checkouts[index], tree, job, cut, run, command, seconds, memory) for job in queues[index]]

    results = []
    with concurrent.futures.ThreadPoolExecutor(len(checkouts)) as pool:
        for part in pool.map(drain, range(len(checkouts))):
            results.extend(part)
    for control, harness, ended in results:
        print("%-18s %-64s %s" % (control, harness, ended))
    print("kani_controls.py: %d runs in %s; read them with controls.py --judge-kani %s --cut-dir %s"
          % (len(results), run, run, cut))
    # An output already in the directory is a harness an earlier pass of this run ended: a continued run whose new
    # harnesses each ended by an exit of their own is done.
    return 0 if all(ended.startswith(("exit ", "skipped: ")) for _, _, ended in results) else 1


if __name__ == "__main__":
    if sys.version_info < (3, 11):
        sys.exit("kani_controls.py needs Python 3.11 or later.")
    sys.exit(main())
