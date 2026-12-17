# Rust coding standards

These are goals for code in this workspace. An item that says "should" allows
an exception when the code reads better with one. rustfmt, clippy and the
compiler enforce the rest, so this page does not repeat them.

## Style

- Code should prefer iterator chains and `Option` and `Result` combinators to
  manual loops and matches that rebuild the same value. A chain shows the
  data flow in one expression.
- Bindings should be immutable unless the code needs to change them. A
  `Vec` built by `push` in a loop is often a `collect`.
- Code should iterate with `iter`, `enumerate`, `zip`, `windows` or `chunks`
  rather than an index. An index adds a bounds check and an off-by-one risk.
- Parameters should take the cheapest borrow that works: `&str`, `&[T]`,
  `&Path`, or `impl AsRef<Path>` at an API boundary. The caller then needs no
  allocation.
- A clone of a `String`, `Vec` or map to satisfy the borrow checker should
  become a borrow or a change of structure. Cloning an `Arc` or a small value
  is fine.

## Types

- Types should make illegal states unrepresentable: an enum for exclusive
  states rather than flags and options, and a parsed type rather than a
  validated string. Then the compiler rejects the illegal state.
- A domain value should be a newtype rather than a bare primitive. Use
  `nutype` when the type has a simple invariant, so the only constructor
  validates it.
- A map or set whose iteration order reaches a sandbox, a serialized
  artifact, a hash, a diagnostic or a prompt should be a `BTreeMap` or
  `BTreeSet`. Hash order changes from run to run, and a `sort` at one use site
  does not cover the next consumer. A `HashMap` that is only looked up is fine.
- `Display` is for users and `Debug` is for developers. One should not stand
  in for the other.
- Code should use generics or `impl Trait` rather than `dyn Trait`, except for
  heterogeneous collections or real code bloat.
- A type with optional settings should have an owned builder,
  `fn with_x(mut self, x: T) -> Self`, so calls chain without a temporary.

## Errors

- A library crate should return a typed error enum derived with `thiserror`,
  one variant per failure mode, with `#[non_exhaustive]` on public enums.
  Callers can then match on the cause.
- An application crate should use `anyhow::Result` and add `context` at each
  layer boundary, so the report says what the program was doing.
- An error should wrap its source rather than replace it, so `source()` leads
  back to the cause. No string-typed error should cross a crate boundary.
- `unwrap` and `panic!` are for tests and broken invariants. Production code
  should use `expect` with the reason the invariant holds.
- A discarded `Result`, through `let _ =` or `.ok()`, should carry a comment
  that says why, because a silent discard hides a failure.
- Input should be validated at the boundary, and code inside can trust it.

## Async

- No blocking in an async context: use `tokio::fs`, `tokio::time::sleep` and
  `tokio::sync::Mutex`, or move the work to `spawn_blocking`. A blocking call
  stalls every task on that worker thread.
- Code should not call `tokio::task::block_in_place`. It conflicts with
  `hakoniwa`, so use `spawn_blocking` or a dedicated thread.
- Data that does not change after construction should be shared as `Arc<T>`,
  not `Arc<Mutex<T>>`.

## Logging

- Code should log with `tracing`, with structured fields such as
  `tracing::info!(pkg = %name, "building")`. `println!` and `eprintln!` are
  for a CLI's output to the user.

## Conventions

- An `#[allow(...)]` should carry a comment that says why.
- An `unsafe` block should carry a `// SAFETY:` comment that covers every
  invariant the caller must hold.
- `#[must_use]` should mark a return value that is a bug to drop, such as a
  builder.
- Items should be private by default, then `pub(crate)`, then `pub`. A crate
  should expose its public API through `pub use` at its root.
- A test should check behaviour rather than implementation, one concept per
  test. Snapshot-shaped output should use `insta`, and a flow across crates
  belongs in `tests/`.
- Code should not keep dead code, commented-out code, or a TODO without an
  owner.
- A new dependency should come from std, then from the crates already in the
  workspace, then from [blessed.rs](https://blessed.rs). Its version goes in
  `[workspace.dependencies]` in the root `Cargo.toml`, and a crate inherits it
  with `workspace = true`.
