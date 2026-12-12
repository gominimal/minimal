---
title: CLI output style
description: "How min writes text for a person: result lines, errors with next steps, notes that print once, symbols and colour, and exit codes. The -o json, jsonl and yaml output never changes."
---

# CLI output style

This page is the style guide for the text that `min` prints for a person:
warnings, errors, hints, prompts, progress and status lines. Every change to
that text follows it. AGENTS.md ("User-facing text") gives the test that
each message must pass, and this page gives the shape of the message.

The guide covers human text only. **The output of `-o json`, `-o jsonl`
and `-o yaml` does not change.** Each `min/v1/*` schema stays as it is, and
so does a value that a command prints on stdout for a script to read. The
error object of a failed machine-mode run is part of that contract, so it
stays as well.

The code that applies the rules is the `human_output` module of the
`minimal` crate. It writes stderr only.

## 1. Result first, one line

A command that does something ends with one line that says what happened.
Detail goes after that line, never before it.

```text
✓ Started web  session · web.min.internal
✗ fail exited with code 3  0.1 s · box web-fail
```

The name the line is about is bold, and the detail after it is dim.

Bad: four lines of DNS and loadout progress before the result.

Bad: no result line after a successful export.

## 2. Say it once

A note a command repeats on every run prints at most once a day for each
project, or moves to `-v`. Host state goes in `min doctor` and
`min host show`, not in every listing. Host state means the proxy, the DNS
and the resource pool.

Bad: the same deprecation hint on every command, `min box list` included.
Good: the hint prints on the first command of the day in this project.

A daily note never prints before an interactive shell. The shell's first
paint wipes the lines printed before it, so nobody can read a note there.
On an interactive start or attach, the note goes to a surface that stays.
Examples are `min box list`, `min doctor` and a notice inside the box. A
command marks a note shown only where the person can read it.

## 3. Check before you narrate

Check names, entries and flags before any notice prints. A command that
fails prints only its error.

Bad: an invalid box name prints the credential question and
`Applying loadouts` before the error that refuses the name.

## 4. One shape for problems

`error:` says what failed, in one sentence. The sentence starts with a
capital letter, unless its first word is a name, a path, a command or a
flag, which keeps its own case. It ends with a full stop, or with a colon
when the lines under it finish it. Lines that list what the command found
come next, indented two spaces. After them come at most two `→` lines,
indented two spaces. Each one is a command you can paste, quoted as the
shell reads it, and a few words on what it does.
A refusal whose remedies the architecture fixes may give three `→` lines.
The held-name refusal is one: it names the command that goes back into the
box that has the name, `min box rm`, and `--name`.

```text
error: ~/notes/minimal.toml has no task named nosuch.
  Tasks: build, fail, greet
error: No minimal.toml in ~/notes or any folder above it.
  → min init    create one here
```

Bad: one problem with several wordings, some capitalised with backticks and
others lowercase with quotes and semicolons. Bad: a hint that sends you to a
command that does not help.

The `human_errors` module of the `minimal` crate holds this text for the
errors it knows. A run with `-o json`, `-o jsonl` or `-o yaml` never prints
it. The `message` of its error object stays the error's own text, so a
reworded error leaves the machine output as it was.

A usage mistake that the argument parser refuses, such as a command that
`min` does not have, gets the same shape in place of the parser's usage
block, and still ends with exit code 2.

## 5. The person's words

Write box, entry, project and task. Put names before ids. In prose an id is
short, and in JSON it is full. Never name an internal component.

Bad: activation, blueprint, derived, authorities, injection, `Reason: exit`.

## 6. Ask only when you wait for the answer

On a terminal, a command can ask before it removes something or reads a
file. Without a terminal, or with `--no-input`, it never asks. The question
becomes an immediate error instead. The error names the flag that answers
it, such as `--yes` or `--force`, and the command exits 2. This is design
principle 3, "No hidden prompts", in the
[architecture](https://github.com/gominimal/arch/blob/main/architecture.md#design-principles).

Bad: `min init` piped prints `Continue? [Y/n]` and goes on without an
answer.

## 7. Symbols and colour on a terminal only

On a terminal, the status mark has a colour: a green `✓`, a red `✗` or a
yellow `!`. Secondary text shows dim. Piped or redirected output keeps the
same words, with no symbol and no colour:

| Where stderr goes | Example |
|-------------------|---------|
| A terminal | `✓ Started web`, with a green `✓` |
| A terminal, with `NO_COLOR` set or `TERM=dumb` | `✓ Started web`, with no colour |
| A pipe or a file | `Started web` |

`NO_COLOR` turns off colour and nothing else, as [no-color.org](https://no-color.org/)
defines it. An empty `NO_COLOR` counts as unset. The architecture also gives
a global `--no-color` flag. `min` does not take it yet
([#4200](https://github.com/gominimal/minimal/issues/4200)). The `error:`
label and the `→` of a next step print in every mode, because they are words
and structure, not status marks.

A pipe drops the `✗`, so the words of a failure line say it failed on
their own. Write `fail exited with code 3`, not `fail: 3`.

## 8. Exit codes follow the architecture

The [exit-code table](https://github.com/gominimal/arch/blob/main/architecture.md#exit-codes)
in the architecture says which code each kind of problem returns. A message
never decides its own code. Where a command returns a code the table does not
give it, fix the command, not the table. Propose a change to the table in
gominimal/arch, as [gominimal/arch#220](https://github.com/gominimal/arch/issues/220)
does for an interrupted command and a declined confirmation.

## Notes that print once a day

`min` keeps the day it last printed each such note, for each project, in
`notes-shown.json` in its state directory (`$XDG_STATE_HOME/minimal`, or the
`--minimal-dir` directory). The file holds only the current day's entries.
When `min` cannot read or write it, the note prints, and the command goes
on. To see a note again, delete the file.

## Checking that the JSON stays the same

The tests named `json_output_fixture_*` in the `minimal` crate render
`-o json` and `-o jsonl` output from fixed inputs. Each compares the output,
byte for byte, with its file in `crates/minimal/tests/fixtures/json/`. A change to
human text must leave them passing. To pin another machine output, add a
test of the same kind with a new file name. Run it once with
`MIN_BLESS_JSON_FIXTURES=1` to write the file. The variable writes a missing
file only and never rewrites one that exists. Changing an existing file
changes a schema: make that change by hand, and have it reviewed on its own.
