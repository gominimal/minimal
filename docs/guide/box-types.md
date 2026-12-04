---
description: Define your own kind of box in minimal.toml with [box_types], and start entries of that type.
---

# Box types

A Box Type is a kind of box. It gives every entry of the type its settings, and
it can hold limits for its entries. Minimal comes with built-in types, such as
`session` and `task`. You define your own in `minimal.toml`, under
`[box_types.<name>]`.

## Define a type

Say every CI run of a Rust project needs the Rust toolchain, and must never
get your personal [loadouts](../reference/loadouts.md). Define a type `ci` that builds on
`task`:

```toml
[box_types.ci]
extends = "task"
description = "A CI run without personal loadouts"

[box_types.ci.defaults]
packages = ["rustc", "cargo"]
loadout_mode = "sealed"

[box_types.ci.constraints]
loadout_mode = "sealed"
```

- `extends` names the type `ci` builds on. Every type reaches a built-in type
  through its `extends`: that built-in type decides how its boxes start.
- `defaults` is what every entry of the type gets, unless the entry sets the
  same key.
- `constraints` is what an entry of the type cannot change. Here no entry can
  set `loadout_mode` to `open`.

This release checks only a `loadout_mode` constraint against an entry. A type
can constrain other keys, and `min type show` lists those constraints, but an
entry that breaks one is not refused yet
([#3295](https://github.com/gominimal/minimal/issues/3295)).

Check the type:

```console
$ min type list
$ min type show ci
```

`min type show ci` lists each default and each constraint with the type that
sets it.

## Use the type

An entry names the type with `type`, in a `[boxes.<name>]` table:

```toml
[boxes.check]
type = "ci"
exec = ["cargo", "test"]
```

`[tasks.<name>]` and `[sessions.<name>]` always have the type `task` or
`session`, so an entry of your own type is a `[boxes.<name>]` entry.

See what the entry gets before you run it, then run it:

```console
$ min box spec check
$ min task run check
```

`min box spec check` renders the entry's spec from `minimal.toml`. It shows the
type's defaults and the entry's own keys, each with the layer that set it.
Minimal does not save that render. A box keeps the spec that its creation stored
in its record, and `min box spec <box>` shows it. So an edit to `minimal.toml`
changes the next box, not one that already exists.

An entry that sets `loadout_mode = "open"` falls outside the `ci` constraint,
so `min task run check` refuses it with exit code 3 and names the value the
type admits.

## What can start

How an entry of your type starts depends on the built-in type at the root of
its chain:

| Root | Starts with |
|---|---|
| `session` | `min session start <entry>` or `min box start <entry>` |
| `task` | `min task run <entry>` or `min box start <entry>` |
| `agent`, `service` | Nothing yet: `min box start` refuses the entry ([#3197](https://github.com/gominimal/minimal/issues/3197)) |
| `build`, `container-build` | Nothing yet: `min box start` refuses the entry |

A type whose root is `task` cannot set `env_vars` or `patches` in its
`defaults` yet. Set them on the entry
([#4031](https://github.com/gominimal/minimal/issues/4031)).

The [`[box_types.<name>]` reference](../reference/minimal-dot-toml.md#box-types)
lists every key and rule.
