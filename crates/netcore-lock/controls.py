#!/usr/bin/env python3
"""The generator of netcore's negative controls. Needs Python 3.11 or later. File work only: no Verus, no
compiler. Verus runs of the copies are the lab's. Paths are relative to this file: the crate is ../netcore/src
(--crate), the headers headers/<module>.md, the results results/. See README.md.

    controls.py --check   [--crate SRC] [--verus-script PATH]  the file's own rules, against the crate (default:
                                                         placed) and the runs it names
    controls.py --cut DIR [--crate SRC] [--only ID,ID]   one changed copy per live verus control: DIR/<dir>/src
    controls.py --judge RUNDIR --cut-dir DIR --rlimit R --seed S|default [--crate SRC] [--run-id ID] [--rejudge TAG]
                                                         reads RUNDIR/<dir>/{jq.json,eq.txt}; writes results/<id>.tsv
                                                         (--rejudge keeps an existing one as <id>.before-TAG.tsv)
    controls.py --judge-kani RUNDIR --cut-dir DIR [--run-id ID]
                                                         reads RUNDIR/<dir>/kani/<harness>.txt for each harness a live
                                                         control names; writes results/<id>.tsv (default kani-<n>)
    controls.py --confirm RUN                            confirmed = RUN where the run's places are within fail_in
    controls.py --format                                 controls.toml written again in the writer's layout
    controls.py --digests                                the runs that count, and each control's id, state, fail_in,
                                                         confirmed and canonical digest, as JSON (statements.py's lock)
    controls.py --lists OUT [--run RUN[,RUN]] [--crate SRC]  one Markdown list per module, from the file and the
                                                         results (default: the runs the file names)

The file: controls.toml beside this script. A control's edits are its `edit` tables (file, text, replacement),
applied in order; every live control has at least one, and each text occurs exactly once in the
VERIFIED part of its file (before the first line-start `#[cfg(test)]` or `#[cfg(kani)]`) after the edits before it
are applied. A non-live control may have edits (the text it had) or none. A verdict is `accepted` only when the run printed its
summary with a verified count above 0 and 0 errors; no summary, a compiler error or 0 verified is `not_compiled`.
A fail_in name may be `fn`, `Impl::fn` or `module::fn` (module = the file's stem). A place answers to a name when
the name is its function's, its `Impl::fn` or its `module::fn`; --check refuses a live control's name that no
function, or more than one, of the verified part of the crate answers to.
An error whose first line is Verus's resource-limit message (RLIMIT: `error: <kind>: resource limit (rlimit)
exceeded`, then optionally `; ...`) is `cost`: recorded with its function and
the function's rlimit total in the run, it does not count against fail_in; a control whose only errors are cost is
`not_judged`, never rejected. Any other error is a place, whatever words its message holds.
The enclosing function of each observed place is computed from that control's own copy by scan.py.

The runs that count are the file's top-level `runs`, each results/<run>.tsv. --check requires of them: each names
the crate's tree as it is; every live verus control has exactly one row, on that tree, whose `evidence` is the
control's evidence digest as it is and whose places are a rejection within its fail_in; no row is of another
control; and every theorem the index in src/lib.rs cites (statements.py --index) is the place of some live control's
rejection. A control's evidence text is what determines its run and its judgement: its edits (file, text,
replacement, in order), its fail_in and its kind, and for a kani or unit control its harness or test, as JSON with
sorted keys and no spaces; its prose (clause, what, reason), its state and `confirmed` are not in it. Its canonical
text, which the lock holds the digest of, is its whole parsed table but `confirmed` (which names a run, so is written
after it), each field at its default left out, written the same way. Each digest is the sha256 of its text in UTF-8.
--judge writes places and costs sorted by file, line and name.

A live verus control may also name Kani harnesses its edits must fail (--cut copies no other kind, so no other
kind's pairing can be run): `kani`, a list of a harness's full name each, then optionally a space and the cargo
features it needs (`kani-full` for a harness outside the default set). The Kani runs that count are the file's
top-level `kani_runs`. --check requires of them: each names the crate's tree as it is; every such control has one
row for each harness it names, on that tree, of the control's evidence digest as it is, run with those features,
whose verdict is FAILED with a failed check named; no row is of another pairing; and each harness is one the
list beside the lane's script names (scripts/kani-netcore-harnesses.txt), in a set its features reach. The `kani`
field is part of the control's evidence text, so a changed pairing unbinds both its Kani rows and its Verus row.
The copies a Kani run runs are the cut's (--cut), and the run is bound to its cut as a Verus run is.

A field left out has its value in DEFAULTS, for every reader alike: a control with no `confirmed` is `seeded`.
--confirm and --format write the file from its parsed tables (dump): the comment lines at its head, `runs`, then
each table's fields one to a line in ORDER, none at its default, no blank line, each edit table inline on a line
of its own; a text that does not read back as the same tables is not written.
"""
import sys

if not (sys.flags.isolated and sys.dont_write_bytecode):
    # As in statements.py: nothing beside this script or in the environment may answer an import.
    import posix

    posix.execv(sys.executable, [sys.executable, "-I", "-B"] + sys.argv)

if sys.version_info < (3, 11):
    sys.exit('controls.py needs Python 3.11 or later.')
import hashlib, importlib.util, json, os, re, shutil, subprocess, tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
FILE = HERE + '/controls.toml'
PLACED = os.path.normpath(os.path.join(HERE, '..', 'netcore', 'src'))  # the crate, beside this one
KEYS = {'id', 'module', 'edit', 'clause', 'what', 'fail_in', 'state', 'reason', 'confirmed', 'kind',
        'harness', 'test', 'kani'}
STATES = {'live', 'accepted', 'retired', 'not_cuttable', 'compiler'}
KINDS = {'verus', 'kani', 'unit'}
# A field left out of a table has this value; the canonical text leaves out a field that has it.
DEFAULTS = {'kind': 'verus', 'clause': '', 'what': '', 'confirmed': 'seeded'}
# The order dump writes a table's fields in.
ORDER = ['id', 'module', 'kind', 'clause', 'what', 'fail_in', 'state', 'reason', 'confirmed', 'harness', 'test', 'kani',
         'edit']
# The columns of a run file, in order.
COLUMNS = ['id', 'text', 'evidence', 'verdict', 'verified', 'errors', 'places', 'cost', 'note']
# The columns of a Kani run file: one row for each harness a control names.
KANI_COLUMNS = ['id', 'text', 'evidence', 'harness', 'features', 'verdict', 'failed']
# The cargo features a harness outside the default set needs (scripts/kani.sh runs those sets with it).
KANI_FEATURES = 'kani-full'
# Verus's message for an error that is the solver's resource limit, as the whole first line of the error: the kind
# of query (the saved outputs hold `function body check` and `while loop`), then the limit, then Verus's advice.
RLIMIT = re.compile(r'error: [A-Za-z]+(?: [A-Za-z]+)*: resource limit \(rlimit\) exceeded(?:; .*)?')
# What a run file's `cost` numbers are.
COST = ('# cost: each number is the function\'s `rlimit` in the verifier\'s per-function breakdown of this run '
        '(times-ms.smt.smt-run-module-times[].function-breakdown): its total over its queries, not the count at '
        'which the solver gave up')
HEADERS = HERE + '/headers'
MARK = re.compile(r'^#\[cfg\((?:test|kani)\)\]', re.M)


def split(t):
    m = MARK.search(t)
    return (t, '') if m is None else (t[:m.start()], t[m.start():])


def load_doc():
    return tomllib.load(open(FILE, 'rb'))


def load_file():
    return load_doc()['control']


def field(c, k):
    """A control's field, or its default when left out."""
    return c.get(k, DEFAULTS.get(k))


def normal(doc):
    """The parsed file with each field at its default left out: two texts that read as the same tables are equal."""
    return dict(doc, control=[{k: v for k, v in c.items() if not (k in DEFAULTS and v == DEFAULTS[k])}
                              for c in doc.get('control', [])])


def head_of(text):
    """The comment lines at the head of the file."""
    lines = text.split('\n')
    return [l for l in lines[:next((i for i, l in enumerate(lines) if l.strip() and not l.startswith('#')), 0)]
            if l.startswith('#')]


def dump(doc, head):
    """The file's text for the parsed `doc`, under the comment lines `head`; refused unless it reads back as `doc`."""
    value = lambda v: json.dumps(v, ensure_ascii=False)
    inline = lambda e: '{%s}' % ', '.join('%s = %s' % (k, value(e[k])) for k in
                                          [k for k in ('file', 'text', 'replacement') if k in e] + sorted(
                                              set(e) - {'file', 'text', 'replacement'}))
    out = list(head) + ['runs = %s' % value(doc.get('runs', []))]
    out += ['kani_runs = %s' % value(doc['kani_runs'])] if 'kani_runs' in doc else []
    for c in doc.get('control', []):
        out.append('[[control]]')
        for k in ORDER + sorted(set(c) - set(ORDER)):
            if k not in c or k in DEFAULTS and c[k] == DEFAULTS[k]:
                continue
            if k == 'edit' and isinstance(c[k], list) and len(c[k]) > 1:
                out += ['edit = ['] + ['  %s,' % inline(e) for e in c[k]] + [']']
            elif k == 'edit' and isinstance(c[k], list):
                out.append('edit = [%s]' % ', '.join(inline(e) for e in c[k]))
            else:
                out.append('%s = %s' % (k, value(c[k])))
    text = '\n'.join(out) + '\n'
    if normal(tomllib.loads(text)) != normal(doc):
        sys.exit('the writer does not write the tables it read; nothing written')
    return text


def canonical(c):
    """The control's canonical text: its table but `confirmed`, fields at their default left out, as JSON."""
    kept = {k: v for k, v in c.items() if k != 'confirmed' and not (k in DEFAULTS and v == DEFAULTS[k])}
    return json.dumps(kept, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def digest(c):
    return hashlib.sha256(canonical(c).encode('utf-8')).hexdigest()


def evidence_text(c):
    """What a run of the control is evidence of: its edits in order, where it must fail, its kind, and for a kani or
    unit control its harness or test; as JSON, as canonical writes it. Its prose is not in it."""
    kept = {'edit': c.get('edit', []), 'fail_in': c.get('fail_in', []), 'kind': field(c, 'kind')}
    kept.update({k: c[k] for k in ('harness', 'test') if k in c and kept['kind'] != 'verus'})
    # the Kani harnesses its edits must fail, when it names any: a changed pairing is other evidence
    kept.update({'kani': c['kani']} if c.get('kani') else {})
    return json.dumps(kept, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def evidence(c):
    return hashlib.sha256(evidence_text(c).encode('utf-8')).hexdigest()


def kani_pairs(c):
    """The Kani harnesses a control's edits must fail, as [(harness, features)]: each entry of its kani field is a
    harness's full name, then optionally a space and the cargo features the harness needs. None when the field is
    not such a list, names a harness twice, or names two harnesses whose outputs would be one file (kani_log): the
    runner would skip the second, and the judge would read the first's verdict for both."""
    entries = c.get('kani', [])
    if not (isinstance(entries, list) and all(isinstance(e, str) for e in entries)):
        return None
    pairs = []
    for e in entries:
        m = re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)(?: ([a-z][a-z0-9-]*))?', e)
        if not m:
            return None
        pairs.append((m.group(1), m.group(2) or ''))
    names = [h for h, _ in pairs]
    return pairs if len(set(names)) == len({kani_log(h) for h in names}) == len(pairs) else None


def kani_listed(script):
    """({harness: its set}, None) from the list of netcore's Kani harnesses, which is beside the lane's Verus script
    (scripts/kani-netcore-harnesses.txt: set, cover, name), or (None, why)."""
    beside_script = script or os.path.normpath(os.path.join(HERE, '..', '..', 'scripts', 'verus.sh'))
    path = os.path.join(os.path.dirname(os.path.abspath(beside_script)), 'kani-netcore-harnesses.txt')
    try:
        lines = open(path, encoding='utf-8').read().split('\n')
    except OSError as e:
        return None, 'cannot read %s: %s' % (path, e)
    rows = [l.split() for l in lines if l and not l.startswith('#')]
    return {r[2]: r[0] for r in rows if len(r) == 3}, None


def kani_log(harness):
    """The file a run keeps a harness's output in, under the control's directory: kani/<this>."""
    return re.sub(r'[^A-Za-z0-9]+', '_', harness) + '.txt'


def read_run(run):
    """(the comment lines at the head of results/RUN.tsv, its rows as {column: value})."""
    head, rows, columns = [], [], None
    for line in open(HERE + '/results/%s.tsv' % run, encoding='utf-8'):
        line = line.rstrip('\n')
        if line.startswith('#') and columns is None:
            head.append(line)
            continue
        cells = line.split('\t')
        if columns is None:
            columns = cells
        elif len(cells) != len(columns):
            sys.exit('results/%s.tsv: a row of %d cells under %d columns: %s' % (run, len(cells), len(columns), cells[0]))
        else:
            rows.append(dict(zip(columns, cells)))
    return head, rows


def run_tree(head):
    m = re.match(r'# run [^;]*; tree ([0-9a-f]+);', head[0]) if head else None
    return m.group(1) if m else None


def run_verifier(head):
    """(the Verus version, the --rlimit) a run's header names, or (None, None)."""
    m = re.match(r'# run [^;]*; tree [0-9a-f]+; verifier Verus (\S+); flags[^:]*: --rlimit ([0-9.]+),', head[0]) \
        if head else None
    return (m.group(1), m.group(2)) if m else (None, None)


def lane_pins(script):
    """(the Verus version, the --rlimit) the lane runs at, as scripts/verus.sh pins them, or (None, why)."""
    path = script or os.path.normpath(os.path.join(HERE, '..', '..', 'scripts', 'verus.sh'))
    try:
        text = open(path, encoding='utf-8').read()
    except OSError as e:
        return None, 'cannot read %s: %s' % (path, e)
    version = re.search(r'^VERUS_VERSION="([^"]+)"$', text, re.M)
    rlimit = re.search(r'^VERUS_RLIMIT="\$\{VERUS_RLIMIT:-([0-9.]+)\}"$', text, re.M)
    if not (version and rlimit):
        return None, '%s pins no VERUS_VERSION or no lane VERUS_RLIMIT this script reads' % path
    return (version.group(1), rlimit.group(1)), None


def place_text(p):
    f, ln, fn, imp = p[:4]
    return '%s:%s %s%s' % (f, ln, (imp + '::') if imp else '', fn) + (' rlimit %s' % p[4] if len(p) > 4 else '')


def by_place(p):
    """The order of places and costs: file, line, name."""
    return (p[0], int(p[1]), (p[3] + '::' if p[3] else '') + p[2])


def edits(c):
    es = c.get('edit', [])
    ok = isinstance(es, list) and all(isinstance(e, dict) and set(e) == {'file', 'text', 'replacement'}
                                     and all(isinstance(e[k], str) for k in e) for e in es)
    return ([(e['file'], e['text'], e['replacement']) for e in es] if ok else []), ok


def dirname(cid):
    return re.sub(r'[^A-Za-z0-9._-]', '_', cid.replace(':', '__').replace('/', '--').replace("'", 'p'))


def answers(name, file, imp, fn):
    """Whether the function `fn` of `file` (in `impl imp`, or '' for none) answers to the fail_in name `name`."""
    return name in (fn, '%s::%s' % (imp, fn) if imp else None, '%s::%s' % (file[:-3], fn))


def within(fail_in, places):
    """Whether every place (file, line, fn, impl) answers to a name of fail_in; False when there is no place."""
    return bool(places) and all(any(answers(n, f, imp, fn) for n in fail_in) for f, ln, fn, imp in places)


def functions(crate):
    """Every function of the verified part of each file of the crate, by scan.py: [(file, impl, fn)]."""
    items_of = beside('scan').items_of
    return [(f, imp, fn) for f in sorted(os.listdir(crate)) if f.endswith('.rs')
            for _, _, _, fn, _, imp in items_of(split(open(crate + '/' + f).read())[0])]


def tree_hash(src):
    h = hashlib.sha256()
    for f in sorted(os.listdir(src)):
        if f.endswith('.rs'):
            h.update(f.encode() + b'\0' + hashlib.sha256(open(src + '/' + f, 'rb').read()).digest())
    return h.hexdigest()[:16]


def apply(c, crate):
    """-> ({file: new text}, problem or None)."""
    es, ok = edits(c)
    if not ok:
        return None, 'an edit table that is not exactly file, text and replacement (all text)'
    heads = {}
    for f, t, r in es:
        if f not in heads:
            if not os.path.exists(crate + '/' + f):
                return None, '%s: no such file' % f
            heads[f] = list(split(open(crate + '/' + f).read()))
        n = heads[f][0].count(t)
        if n != 1:
            return None, '%s: the text occurs %d times in the verified part' % (f, n)
        heads[f][0] = heads[f][0].replace(t, r, 1)
    return {f: h + tl for f, (h, tl) in heads.items()}, None


def theorems(crate, script):
    """The theorems the index in src/lib.rs cites, as statements.py resolves them: {(file, name)}."""
    done = subprocess.run([sys.executable, '-I', '-B', HERE + '/statements.py', '--index', '--crate',
                           os.path.dirname(os.path.abspath(crate))] + (['--verus-script', script] if script else []),
                          capture_output=True, text=True)
    if done.returncode != 0:
        return None, done.stdout[:2000] + done.stderr[:2000]
    return {(i['file'][len('src/'):], i['name']) for i in json.loads(done.stdout) if i['kind'] == 'proof'}, None


def check(crate, script=None, bind=True):
    """The file's own rules against the crate; with `bind`, also the runs that count (--cut makes a new run, so it
    asks for the rules alone)."""
    doc = load_doc()
    cs = doc.get('control', [])
    bad = []
    seen = {}
    fns = functions(crate)
    unk = set(doc) - {'runs', 'kani_runs', 'control'}
    if unk:
        bad.append('the file: unknown top-level keys %s' % sorted(unk))
    runs = doc.get('runs')
    if not (isinstance(runs, list) and runs and all(isinstance(r, str) and re.fullmatch(r'[A-Za-z0-9._-]+', r)
                                                     for r in runs)):
        bad.append('the file: `runs` is not a list of the run files that count, by name')
        runs = []
    for c in cs:
        cid = c.get('id', '?')
        unk = set(c) - KEYS
        if unk:
            bad.append('%s: unknown keys %s' % (cid, sorted(unk)))
        if 'id' not in c:
            bad.append('a table with no id')
        if cid in seen:
            bad.append('%s: id not unique' % cid)
        seen[cid] = 1
        st = c.get('state')
        if st not in STATES:
            bad.append('%s: state %r' % (cid, st))
        kind = field(c, 'kind')
        if kind not in KINDS:
            bad.append('%s: kind %r' % (cid, kind))
        if kind == 'kani' and not c.get('harness'):
            bad.append('%s: kani control with no harness' % cid)
        if kind == 'unit' and not c.get('test'):
            bad.append('%s: unit control with no test' % cid)
        if st != 'live' and not c.get('reason'):
            bad.append('%s: %s with no reason' % (cid, st))
        if st == 'live':
            if kind == 'verus' and not c.get('fail_in'):
                bad.append('%s: live verus control with an empty fail_in' % cid)
            for name in c.get('fail_in', []) if kind == 'verus' else []:
                found = ['%s::%s' % (imp or f[:-3], fn) for f, imp, fn in fns if answers(name, f, imp, fn)]
                if len(found) != 1:
                    bad.append('%s: fail_in name %r answers to %d functions of the crate%s' % (
                        cid, name, len(found), ': ' + ', '.join(found) + '; name one as Impl::fn or module::fn'
                        if found else ''))
            if not c.get('edit'):
                bad.append('%s: live control with no edit' % cid)
            else:
                _, why = apply(c, crate)
                if why:
                    bad.append('%s: %s' % (cid, why))
        if not isinstance(field(c, 'confirmed'), str):
            bad.append('%s: confirmed is not text' % cid)
        if 'kani' in c and (not kani_pairs(c) or st != 'live'):
            bad.append('%s: kani is not a list of harnesses (a full name each, then optionally its features), each '
                       'once and to an output file of its own, on a live control' % cid)
        if 'kani' in c and kind != 'verus':
            bad.append('%s: kani on a %s control: --cut copies only verus controls, so only their pairings can be run'
                       % (cid, kind))
    # The runs that count: on this tree, one row for each live verus control, of its text as it is, a rejection
    # within its fail_in; and every theorem the index cites is the place of one of those rejections.
    tree = tree_hash(crate)
    pins, pins_why = lane_pins(script) if bind else (None, None)
    rows = {}
    for run in runs if bind else []:
        if not os.path.isfile(HERE + '/results/%s.tsv' % run):
            bad.append('%s: no results/%s.tsv' % (run, run))
            continue
        head, rs = read_run(run)
        if run_tree(head) != tree:
            bad.append('%s: names the tree %s; the crate is %s' % (run, run_tree(head), tree))
        # A run made with another Verus, or at a looser limit than the lane's, does not stand for the lane.
        if pins is None:
            bad.append('%s: the lane\'s pins: %s' % (run, pins_why))
        elif run_verifier(head) != pins:
            bad.append('%s: names Verus %s at --rlimit %s; the lane pins Verus %s at --rlimit %s'
                       % ((run,) + run_verifier(head) + pins))
        for r in rs:
            if r.get('id') in rows:
                bad.append('%s: a second row of %s (one is in %s)' % (run, r.get('id'), rows[r['id']][0]))
            rows[r.get('id')] = (run, r)
    bound = {c.get('id'): c for c in cs if bind and c.get('state') == 'live' and field(c, 'kind') == 'verus'}
    hit = set()
    for cid, c in bound.items():
        if cid not in rows:
            bad.append('%s: live, and no row in the runs that count' % cid)
            continue
        run, r = rows[cid]
        if r.get('text') != 'tree %s' % tree:
            bad.append('%s: its row in %s is on %r; the crate is tree %s' % (cid, run, r.get('text'), tree))
        if r.get('evidence') != evidence(c):
            bad.append('%s: its row in %s is of other evidence than the control (%s; edits, fail_in, kind or kani); it is %s'
                       % (cid, run, r.get('evidence'), evidence(c)))
        ps = places_of(r.get('places', ''))
        if r.get('verdict') != 'rejected_within' or not within(c.get('fail_in', []), ps):
            bad.append('%s: its row in %s is not a rejection within its fail_in (%s)' % (cid, run, r.get('verdict')))
        hit |= {(f, fn) for f, ln, fn, imp in ps if not imp}
    for cid in sorted(set(rows) - set(bound), key=str):
        bad.append('%s: a row in %s, and no live verus control of that id' % (cid, rows[cid][0]))
    # The Kani runs that count: for every live control that names Kani harnesses, one row for each, on this tree, of
    # the control's evidence as it is, with the verdict FAILED: the harness sees the defect. A harness the list of
    # the crate's harnesses does not name, or names in a set its features do not reach, cannot have been run.
    kani_runs = doc.get('kani_runs', [])
    if not (isinstance(kani_runs, list) and all(isinstance(r, str) and re.fullmatch(r'[A-Za-z0-9._-]+', r)
                                               for r in kani_runs)):
        bad.append('the file: kani_runs is not a list of the Kani run files that count, by name')
        kani_runs = []
    paired = {(c.get('id'), h): (c, f) for c in cs if bind and c.get('state') == 'live'
              for h, f in (kani_pairs(c) or [])}
    if paired:
        listed, why = kani_listed(script)
        if listed is None:
            bad.append('the list of Kani harnesses: %s' % why)
        for (cid, h), (c, f) in sorted(paired.items()):
            if f not in ('', KANI_FEATURES):
                bad.append('%s: %s with the features %r; the lane knows %r' % (cid, h, f, KANI_FEATURES))
            elif listed is not None and h not in listed:
                bad.append('%s: %s is not a harness the list of the crate\'s harnesses names' % (cid, h))
            elif listed is not None and listed[h] != 'default' and f != KANI_FEATURES:
                bad.append('%s: %s is in the set %r, which runs only with the features %s'
                           % (cid, h, listed[h], KANI_FEATURES))
        if not kani_runs:
            bad.append('the file: %d controls name Kani harnesses, and kani_runs names no run'
                       % len({cid for cid, _ in paired}))
    krows = {}
    for run in kani_runs if bind else []:
        if not os.path.isfile(HERE + '/results/%s.tsv' % run):
            bad.append('%s: no results/%s.tsv' % (run, run))
            continue
        head, rs = read_run(run)
        if run_tree(head) != tree:
            bad.append('%s: names the tree %s; the crate is %s' % (run, run_tree(head), tree))
        for r in rs:
            key = (r.get('id'), r.get('harness'))
            if key in krows:
                bad.append('%s: a second row of %s for %s (one is in %s)' % (run, key[0], key[1], krows[key][0]))
            krows[key] = (run, r)
    for key, (c, f) in sorted(paired.items()):
        if not kani_runs:
            break
        if key not in krows:
            bad.append('%s: no row for %s in the Kani runs that count' % key)
            continue
        run, r = krows[key]
        if r.get('text') != 'tree %s' % tree:
            bad.append('%s: its row for %s in %s is on %r; the crate is tree %s' % (key + (run, r.get('text'), tree)))
        if r.get('evidence') != evidence(c):
            bad.append('%s: its row for %s in %s is of other evidence than the control' % (key + (run,)))
        if r.get('features', '') != f:
            bad.append('%s: its row for %s in %s was run with the features %r, not %r'
                       % (key + (run, r.get('features', ''), f)))
        if r.get('verdict') != 'FAILED':
            bad.append('%s: %s in %s is %s, not FAILED: the run does not show the harness seeing the edit'
                       % (key + (run, r.get('verdict'))))
        elif not r.get('failed', '').strip():
            bad.append('%s: %s in %s is FAILED with no failed check named: a verifier that stopped (out of memory, '
                       'say) is not the harness seeing the edit' % (key + (run,)))
    for key in sorted(set(krows) - set(paired), key=str):
        bad.append('%s: a row for %s in %s, and no live control pairs them' % (key + (krows[key][0],)))
    named, why = theorems(crate, script) if bind else (set(), None)
    if named is None:
        bad.append('statements.py --index does not read the crate: %s' % why)
    for f, name in sorted(named or ()):
        if (f, name) not in hit:
            bad.append('%s: a theorem the index cites, and the place of no live control\'s recorded rejection' % name)
    live = sum(1 for c in cs if c.get('state') == 'live')
    print('--check: %d controls, %d live; crate %s (tree %s); runs %s: %s' % (
        len(cs), live, crate, tree, ', '.join(runs + kani_runs) if bind else 'not read',
        'clean' if not bad else '%d problems' % len(bad)))
    for b in bad:
        print('  ' + b)
    return not bad


def cut(out, crate, only=None):
    if not check(crate, bind=False):
        sys.exit('--cut: the file does not pass --check; nothing written')
    os.makedirs(out, exist_ok=True)
    rows = []
    for c in load_file():
        if c['state'] != 'live' or field(c, 'kind') != 'verus':
            continue
        if only is not None and c['id'] not in only:
            continue
        new, why = apply(c, crate)
        d = out + '/' + dirname(c['id'])
        if os.path.exists(d):
            sys.exit('--cut: %s exists; refused (nothing is overwritten)' % d)
        shutil.copytree(crate, d + '/src')
        for f, t in new.items():
            open(d + '/src/' + f, 'w').write(t)
        rows.append((c['id'], dirname(c['id']), evidence(c)))
    with open(out + '/copies.tsv', 'w') as w:
        w.write('# crate %s tree %s\n' % (crate, tree_hash(crate)))
        for row in rows:
            w.write('\t'.join(row) + '\n')
    print('--cut: %d copies in %s' % (len(rows), out))


def beside(name):
    """The module `name`.py beside this script, loaded by its path: the search path is not changed, so no other
    file beside this script can answer a later import."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def where_fn():
    return beside('scan').where


def bound_cut(rundir, cutdir, flag):
    """The copies of the cut a run directory is of, [(control id, directory, evidence digest)], and the cut's first
    line. Refused unless the cut names a digest for every copy and the run directory holds the cut's own copies.tsv."""
    cut_text = open(cutdir + '/copies.tsv').read()
    copies = [l.split('\t') for l in cut_text.split('\n') if l and not l.startswith('#')]
    # each copy's evidence digest, as the cut wrote it: what the run ran. A cut that names none (one made before
    # --cut wrote them, or by hand) is not judged: today's controls.toml is not what that run ran.
    bare = [row[0] for row in copies if len(row) != 3 or not row[2]]
    if bare:
        sys.exit(flag + ': %s/copies.tsv names no evidence digest for %s: cut again (--cut writes them)'
                 % (cutdir, ', '.join(bare[:5]) + (' ...' if len(bare) > 5 else '')))
    copies = [tuple(row) for row in copies]
    # the run must be of this cut. Verus's output names no source, so the run says it: the runner copies the cut's
    # copies.tsv (the tree, and each copy's evidence digest) into the run directory before it runs, and a run
    # directory that holds none, or another's, is refused. Without this, a run of an earlier cut with the same
    # control ids would be judged under this cut's tree and digests, its places named in this cut's source.
    try:
        ran = open(rundir + '/copies.tsv').read()
    except OSError:
        sys.exit(flag + ': %s holds no copies.tsv: the run does not say which cut it ran (the runner copies the '
                 'cut\'s copies.tsv into the run directory before it runs)' % rundir)
    if ran != cut_text:
        sys.exit(flag + ': %s/copies.tsv is not %s/copies.tsv: the run is of another cut' % (rundir, cutdir))
    return copies, cut_text.split('\n', 1)[0]


def judge(rundir, cutdir, crate, run_id, rejudge=None, rlimit=None, seed=None):
    where = where_fn()
    cs = {c['id']: c for c in load_file()}
    copies, head = bound_cut(rundir, cutdir, '--judge')
    cut_tree = head.rsplit(' tree ', 1)[1].strip() if ' tree ' in head else '?'
    # a run names only what it was on: the crate's tree (copies.tsv's header, the cut: observed), the verifier's
    # version (every copy's own JSON: observed) and the flags the run was given (stated: Verus writes neither)
    if not rlimit or not seed:
        sys.exit('--judge: --rlimit and --seed are required: the flags the run was given (--seed default: no seed flag)')
    vers = set()
    for cid, d, _ in copies:
        try:
            vers.add(json.load(open(rundir + '/' + d + '/jq.json'))['verus']['version'])
        except Exception:
            vers.add(None)
    if len(vers) != 1 or None in vers:
        sys.exit('--judge: the copies do not all name one verifier version: %s' % sorted(map(str, vers)))
    version = vers.pop()
    text_id = 'tree %s' % cut_tree
    header = ('# run %%s; tree %s; verifier Verus %s; flags the run was given (stated, not read from an output): '
              '--rlimit %s, %s' % (cut_tree, version, rlimit,
                                   'no seed flag (Verus\'s default seed)' if seed == 'default' else '--seed %s' % seed))
    if not run_id:
        n = [int(m.group(1)) for f in os.listdir(HERE + '/results') for m in [re.match(r'^run-(\d+)\.tsv$', f)] if m]
        run_id = 'run-%d' % (max(n, default=0) + 1)
    os.makedirs(HERE + '/results', exist_ok=True)
    outp = HERE + '/results/%s.tsv' % run_id
    if os.path.exists(outp) and rejudge:
        # a re-judge reads the same run: a kept file whose header already has this form must name the same tree,
        # verifier and flags, or the re-judge is refused
        import glob
        for old in glob.glob(HERE + '/results/%s.before-*.tsv' % run_id) + [outp]:
            h = open(old).readline().rstrip('\n')
            if '; verifier ' in h and h.split('; ', 1)[1] != (header % run_id).split('; ', 1)[1]:
                sys.exit('--judge: %s names another run: %s' % (old, h))
    if os.path.exists(outp):
        if not rejudge:
            sys.exit('--judge: %s exists; refused (--rejudge TAG keeps it as <run>.before-TAG.tsv and writes anew)' % outp)
        kept = HERE + '/results/%s.before-%s.tsv' % (run_id, rejudge)
        if os.path.exists(kept):
            sys.exit('--judge: %s exists; refused' % kept)
        os.rename(outp, kept)
    lines, fails, unknown = [], [], []
    for cid, d, control in copies:
        c = cs.get(cid)
        jq, eq = rundir + '/' + d + '/jq.json', rundir + '/' + d + '/eq.txt'
        if not os.path.exists(eq):
            lines.append((cid, control, 'not_run', '', '', '', '', 'no Verus output'))
            fails.append(cid)
            continue
        err = open(eq, errors='replace').read()
        vr = None
        try:
            vr = json.load(open(jq))['verification-results']
        except Exception:
            m = re.search(r'verification results:: (\d+) verified, (\d+) errors', err)
            if m:
                vr = {'verified': int(m.group(1)), 'errors': int(m.group(2))}
        compiler = re.search(r'^error\[E\d+\]', err, re.M) is not None
        places, costs = [], []
        breakdown = {}
        try:
            for m in json.load(open(jq))['times-ms']['smt']['smt-run-module-times']:
                for x in m['function-breakdown']:
                    breakdown[x['function']] = x.get('rlimit')
        except Exception:
            pass
        for msg, f, ln in re.findall(r'^(error(?:\[\w+\])?: .+)\n\s+--> src/(\w+\.rs):(\d+)', err, re.M):
            fn, kind, imp, span, note = where(cutdir + '/' + d + '/src/' + f, int(ln))
            if RLIMIT.fullmatch(msg):
                # the solver's resource limit is cost, not a place: recorded with its function and rlimit total
                full = 'lib::%s::%s%s' % (f[:-3], (imp + '::') if imp else '', fn)
                costs.append((f, ln, fn, imp, breakdown.get(full)))
            else:
                if 'rlimit' in msg.lower():
                    unknown.append((cid, msg))
                places.append((f, ln, fn, imp))
        places.sort(key=by_place)
        costs.sort(key=by_place)
        if vr is None or vr['verified'] == 0 or compiler:
            verdict = 'not_compiled'
        elif vr['errors'] == 0:
            verdict = 'accepted'
        elif not places:
            verdict = 'not_judged'   # its only errors are cost
        else:
            verdict = 'rejected'
        inside = within(c.get('fail_in', []) if c else [], places)
        tag = verdict if verdict != 'rejected' else ('rejected_within' if inside else 'rejected_elsewhere')
        if tag != 'rejected_within':
            fails.append(cid)
        note = ''
        if c and field(c, 'confirmed') == 'seeded':
            note = 'SEEDED fail_in, never run before: confirmed only after these places are read'
        lines.append((cid, control, tag, str(vr['verified']) if vr else '', str(vr['errors']) if vr else '',
                      '; '.join(place_text(p) for p in places), '; '.join(place_text(p) for p in costs), note))
    # what the run directory says of itself, copied as written: read from a file, not stated here
    info = rundir + '/RUN-INFO.txt'
    run_info = (['# run-info (RUN-INFO.txt in the run directory, as written): ' + l.rstrip()
                 for l in open(info, encoding='utf-8', errors='replace') if l.strip()] if os.path.isfile(info)
                else ['# run-info: none: the run directory holds no RUN-INFO.txt'])
    with open(outp, 'w') as w:
        w.write(header % run_id + '\n')
        w.write('\n'.join(run_info) + '\n')
        w.write('# evidence: the sha256 of each control\'s evidence text (controls.py), as the cut wrote it\n')
        w.write(COST + '\n')
        w.write('\t'.join(COLUMNS) + '\n')
        for cid, k, v, a, b, p, co, n in lines:
            w.write('\t'.join([cid, text_id, k, v, a, b, p, co, n]) + '\n')
    import collections
    print('--judge: %s: %s' % (outp, dict(collections.Counter(l[2] for l in lines))))
    for cid in fails:
        l = next(x for x in lines if x[0] == cid)
        print('  %s: %s %s/%s at %s' % (cid, l[2], l[3], l[4], l[5] or '-'))
    for cid, msg in unknown:
        print('  %s: a place whose message names the resource limit but is not its message: %s' % (cid, msg))
    return not fails


def judge_kani(rundir, cutdir, run_id):
    """Reads a Kani run of the cut's copies into results/<run_id>.tsv: for each live control that names Kani
    harnesses, and each harness, the last verdict Kani printed in RUNDIR/<dir>/kani/<harness file> (kani_log).
    FAILED with a failed check named is the harness seeing the edit; SUCCESSFUL, no verdict, or no file is said as
    it is and binds nothing. FAILED with no failed check is not_judged: Kani says FAILED when the verifier stops
    with no result for any property (CBMC out of memory, say), which is not a check seeing the edit. A run the
    runner did not see end by an exit of its own (its last line `# kani_controls.py: exit N`: stopped past --time,
    killed by a signal, or no such line) is interrupted, whatever it printed before. A control whose evidence digest
    is not the one the cut wrote is refused: its pairing (the harnesses, their features) is read from controls.toml,
    and one changed after the cut is not what ran."""
    cs = {c['id']: c for c in load_file()}
    copies, head = bound_cut(rundir, cutdir, '--judge-kani')
    cut_tree = head.rsplit(' tree ', 1)[1].strip() if ' tree ' in head else '?'
    version = rundir + '/KANI-VERSION.txt'
    said = open(version, encoding='utf-8', errors='replace').readline().strip() if os.path.isfile(version) else ''
    if not run_id:
        n = [int(m.group(1)) for f in os.listdir(HERE + '/results') for m in [re.match(r'^kani-(\d+)\.tsv$', f)] if m]
        run_id = 'kani-%d' % (max(n, default=0) + 1)
    outp = HERE + '/results/%s.tsv' % run_id
    if os.path.exists(outp):
        sys.exit('--judge-kani: %s exists; refused (nothing is overwritten)' % outp)
    changed = [cid for cid, _, control in copies
               if cs.get(cid) and cs[cid].get('state') == 'live' and kani_pairs(cs[cid]) and evidence(cs[cid]) != control]
    if changed:
        sys.exit('--judge-kani: %s changed after the cut (its evidence digest is not the one copies.tsv names): its '
                 'pairing now is not what ran; nothing written' % ', '.join(changed[:5] + (['...'] if len(changed) > 5 else [])))
    lines = []
    for cid, d, control in copies:
        c = cs.get(cid)
        for harness, features in (kani_pairs(c) or []) if c and c.get('state') == 'live' else []:
            log = rundir + '/' + d + '/kani/' + kani_log(harness)
            if not os.path.isfile(log):
                lines.append((cid, control, harness, features, 'not_run', ''))
                continue
            text = open(log, encoding='utf-8', errors='replace').read()
            verdicts = re.findall(r'VERIFICATION:- (\w+)', text)
            failed = re.search(r'(?m)^Failed Checks: (.*)$', text)
            checks = re.sub(r'\s+', ' ', failed.group(1)).strip()[:140] if failed else ''
            verdict = verdicts[-1] if verdicts else 'no_verdict'
            ends = re.findall(r'(?m)^# kani_controls\.py: (.*)$', text)
            if not ends or not re.fullmatch(r'exit \d+', ends[-1]):
                verdict = 'interrupted'
            lines.append((cid, control, harness, features, 'not_judged' if verdict == 'FAILED' and not checks
                          else verdict, checks))
    if not lines:
        sys.exit('--judge-kani: no live control of the cut names a Kani harness; nothing written')
    with open(outp, 'w') as w:
        # the version line as cargo kani printed it, which already names Kani (`Kani Rust Verifier 0.68.0 ...`)
        w.write('# run %s; tree %s; verifier %s\n' % (
            run_id, cut_tree, (said + ' (KANI-VERSION.txt in the run directory, as written)') if said
            else 'Kani, version unknown: the run directory holds no KANI-VERSION.txt'))
        w.write('# evidence: the sha256 of each control\'s evidence text (controls.py), as the cut wrote it\n')
        w.write('# verdict: the last verdict Kani printed for the harness on the control\'s copy; FAILED is the '
                'harness seeing the edit, and is written only with a failed check named (not_judged otherwise), of a run that '
                'ended by an exit of its own (interrupted otherwise)\n')
        w.write('\t'.join(KANI_COLUMNS) + '\n')
        for cid, control, harness, features, verdict, failed in lines:
            w.write('\t'.join([cid, 'tree %s' % cut_tree, control, harness, features, verdict, failed]) + '\n')
    import collections
    print('--judge-kani: %s: %s' % (outp, dict(collections.Counter(l[4] for l in lines))))
    for cid, _, harness, _, verdict, _ in lines:
        if verdict != 'FAILED':
            print('  %s: %s: %s' % (cid, harness, verdict))
    if any(l[4] == 'interrupted' for l in lines):
        print('  interrupted: the runner did not see the run end by an exit of its own (past --time, a signal, or no '
              'end line); run the pairing again in a fresh run directory, with a longer --time or more --memory')
    return all(l[4] == 'FAILED' for l in lines)


def places_of(cell):
    """The places of a run file's `places` cell, `file:line fn` or `file:line Impl::fn` each: [(file, line, fn, impl)]."""
    out = []
    for p in cell.split('; ') if cell else []:
        m = re.fullmatch(r'(\w+\.rs):(\d+) (?:(\w+)::)?(\w+|\(outside any fn\))', p)
        if not m:
            sys.exit('a place this script did not write: %r' % p)
        out.append((m.group(1), int(m.group(2)), m.group(4), m.group(3) or ''))
    return out


def confirm(run):
    """For each live control rejected within its fail_in in RUN: a control confirmed by an earlier run keeps that
    run when RUN observed exactly the functions of its fail_in (every place answers to a name of fail_in, and every
    name to a place): the runs agree; otherwise it is confirmed by RUN. A control still `seeded` stays `seeded` (its
    places are read first). A control not rejected within fail_in is left as it is and listed."""
    import collections
    res = {r['id']: (r['verdict'], places_of(r['places'])) for r in read_run(run)[1]}
    doc = load_doc()
    cs = {c['id']: c for c in doc['control']}
    want, tally, left = {}, collections.Counter(), []
    for cid, c in cs.items():
        if c['state'] != 'live' or cid not in res:
            continue
        v, fns = res[cid]
        if v != 'rejected_within':
            left.append((cid, v))
            continue
        old = field(c, 'confirmed')
        if old == 'seeded':
            tally['stays seeded'] += 1
            continue
        names = c.get('fail_in', [])
        if within(names, fns) and all(any(answers(n, f, imp, fn) for f, ln, fn, imp in fns) for n in names):
            tally['agrees with ' + old] += 1
            continue
        want[cid] = run
        tally['now ' + run] += 1
    for cid, r in want.items():
        cs[cid]['confirmed'] = r
    text = dump(doc, head_of(open(FILE, encoding='utf-8').read()))
    open(FILE, 'w', encoding='utf-8').write(text)
    print('--confirm %s: %s; not within fail_in, left as they are: %d' % (run, dict(tally), len(left)))
    for cid, v in left:
        print('  %s: %s' % (cid, v))


def format_file():
    """Writes controls.toml again in dump's layout. Every control's canonical digest is the same before and after."""
    text = open(FILE, encoding='utf-8').read()
    doc = tomllib.loads(text)
    new = dump(doc, head_of(text))
    if [digest(c) for c in tomllib.loads(new)['control']] != [digest(c) for c in doc['control']]:
        sys.exit('--format: a control\'s digest would change; nothing written')
    open(FILE, 'w', encoding='utf-8').write(new)
    print('--format: %s: %d controls, %s' % (FILE, len(doc['control']), 'unchanged' if new == text else 'written'))


def lists(outdir, run, crate=PLACED):
    import collections
    doc = load_doc()
    cs = doc['control']
    run = run or ','.join(doc.get('runs', []))
    res = {r['id']: r for r1 in (run.split(',') if run else []) for r in read_run(r1)[1]}
    crate_modules = {f[:-3] for f in os.listdir(crate) if f.endswith('.rs')}
    by = collections.defaultdict(list)
    nomod = []
    for c in cs:
        if c['module'] not in crate_modules:
            if c['state'] == 'live':
                sys.exit('--lists: refused: live control %s has module %r, not a crate module' % (c['id'], c['module']))
            nomod.append(c)
        else:
            by[c['module']].append(c)
    missing = sorted(m for m in by if not os.path.exists(HEADERS + '/%s.md' % m))
    if nomod and not os.path.exists(HEADERS + '/other.md'):
        missing.append('other (the list of non-live tables of no crate module: %d)' % len(nomod))
    if missing:
        print('--lists: refused: no header file in %s for: %s' % (HEADERS, ', '.join(
            '%s (%d tables, %d live)' % (m, len(by[m]), sum(1 for c in by[m] if c['state'] == 'live')) for m in missing)))
        sys.exit(1)
    os.makedirs(outdir, exist_ok=True)
    cell = lambda s: s.replace('|', '\\|').replace('\n', '\\n')
    for mod, rows in sorted(by.items()):
        h = HEADERS + '/%s.md' % mod
        L = ['# Negative controls: `%s`' % mod, '', open(h).read().strip(), '',
             'Generated by controls.py --lists from controls.toml%s. Do not edit; edit the file of record.' % (
                 ' and ' + ', '.join('results/%s.tsv' % r1 for r1 in run.split(',')) if run else ''), '']
        live = [c for c in rows if c['state'] == 'live']
        other = [c for c in rows if c['state'] != 'live']
        if live:
            L += ['| Id | Clause | What is broken | Text | Replacement | Must fail in | Last run rejected it at |',
                  '|---|---|---|---|---|---|---|']
            for c in live:
                es, _ = edits(c)
                r = res.get(c['id'])
                L.append('| %s | %s | %s | %s | %s | %s | %s |' % (
                    cell(c['id']), cell(field(c, 'clause')), cell(field(c, 'what')),
                    '<br>'.join('`%s`: `%s`' % (f, cell(t)) for f, t, _ in es),
                    '<br>'.join('`%s`' % cell(x) for _, _, x in es),
                    ', '.join('`%s`' % x for x in c.get('fail_in', [])),
                    cell('%s: %s' % (r['verdict'], r['places'])) if r else 'not in the run'))
            L.append('')
        if other:
            L += ['| Id | State | Reason |', '|---|---|---|']
            for c in other:
                L.append('| %s | %s | %s |' % (cell(c['id']), c['state'], cell(c.get('reason', ''))))
            L.append('')
        open(outdir + '/controls-%s.md' % mod, 'w').write('\n'.join(L))
    if nomod:
        L = ['# Negative controls of no crate module', '', open(HEADERS + '/other.md').read().strip(), '',
             'Generated by controls.py --lists from controls.toml. Do not edit; edit the file of record.', '',
             '| Id | State | Reason |', '|---|---|---|']
        for c in sorted(nomod, key=lambda c: c['id']):
            L.append('| %s | %s | %s |' % (cell(c['id']), c['state'], cell(c.get('reason', ''))))
        open(outdir + '/other.md', 'w').write('\n'.join(L) + '\n')
    print('--lists: %d modules in %s%s' % (len(by), outdir, '; other.md: %d tables' % len(nomod) if nomod else ''))


def main(a):
    opt = lambda k, d=None: a[a.index(k) + 1] if k in a else d
    crate = opt('--crate', PLACED)
    if '--check' in a:
        sys.exit(0 if check(crate, opt('--verus-script')) else 1)
    if '--cut' in a:
        return cut(opt('--cut'), crate, set(opt('--only').split(',')) if '--only' in a else None)
    if '--judge' in a:
        sys.exit(0 if judge(opt('--judge'), opt('--cut-dir'), crate, opt('--run-id'), opt('--rejudge'),
                            opt('--rlimit'), opt('--seed')) else 1)
    if '--judge-kani' in a:
        sys.exit(0 if judge_kani(opt('--judge-kani'), opt('--cut-dir'), opt('--run-id')) else 1)
    if '--confirm' in a:
        return confirm(opt('--confirm'))
    if '--format' in a:
        return format_file()
    if '--digests' in a:
        doc = load_doc()
        json.dump({'runs': doc.get('runs'), 'kani_runs': doc.get('kani_runs', []), 'control': [
            {'id': c.get('id'), 'state': c.get('state'), 'fail_in': c.get('fail_in', []),
             'confirmed': field(c, 'confirmed'), 'digest': digest(c)} for c in doc.get('control', [])]}, sys.stdout)
        return
    if '--lists' in a:
        return lists(opt('--lists'), opt('--run'), crate)
    print(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
