//! The requests a `min` inside a box sends to the host, and the kinds of box
//! that offer each one.
//!
//! The `min` helper in a box writes `<method>%<data>` to the box's socket.
//! Every dispatcher reads the method through [`parse`], so a request that a
//! kind of box serves is one this list offers in that kind.

/// A kind of box that answers in-box `min` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoxKind {
    /// A box that a person starts and works in, hosted by the daemon.
    Session,
    /// The sandbox a task runs in.
    Task,
}

/// One in-box request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InBoxCommand {
    /// Install packages for this box and record them where the box keeps its own.
    AddSession,
    /// Install packages and record them as build packages.
    AddBuild,
    /// Install packages and record them as runtime packages.
    AddRuntime,
    /// Install packages and record them on the running task.
    AddTask,
    /// Install packages without recording them.
    AddTransient,
    /// List the packages whose names are closest to a query.
    Search,
    /// Check the project's packages and stacks.
    Check,
    /// Rebuild one package against cached dependencies.
    PatchedPkg,
    /// Run a task from the project.
    Run,
    /// Build packages from their specs.
    Build,
    /// Write a declared output to a path in the box.
    Materialize,
    /// Publish a port of the box to the host.
    NetExpose,
    /// Publish a port of the box publicly, which this host refuses.
    NetExposePublic,
}

/// How one kind of box offers an in-box request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    /// The kind does not serve the request.
    No,
    /// The kind serves the request, and no `min` command offers it as a
    /// working command.
    Untyped,
    /// The kind serves the request as this `min` command.
    Typed(&'static str),
}

/// Where one in-box request is offered, and how a person asks for it in each
/// kind of box.
///
/// Each kind's `min` helper script has its own usage text and flags, so a
/// request that both kinds serve is still listed per kind, with the `min`
/// command that kind's helper accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InBoxListing {
    /// The request.
    pub command: InBoxCommand,
    /// The method name the helper writes before the first `%`.
    pub method: &'static str,
    /// How a session box offers it.
    pub session: Offer,
    /// How a task's sandbox offers it.
    pub task: Offer,
}

impl InBoxListing {
    /// How a box of `kind` offers this request.
    #[must_use]
    pub const fn offer(&self, kind: BoxKind) -> Offer {
        match kind {
            BoxKind::Session => self.session,
            BoxKind::Task => self.task,
        }
    }

    /// Whether a box of `kind` serves this request.
    #[must_use]
    pub const fn offered_in(&self, kind: BoxKind) -> bool {
        !matches!(self.offer(kind), Offer::No)
    }

    /// The `min` command a person types for this request in a box of `kind`.
    #[must_use]
    pub const fn typed_in(&self, kind: BoxKind) -> Option<&'static str> {
        match self.offer(kind) {
            Offer::Typed(typed) => Some(typed),
            Offer::No | Offer::Untyped => None,
        }
    }
}

const fn listing(
    command: InBoxCommand,
    method: &'static str,
    session: Offer,
    task: Offer,
) -> InBoxListing {
    InBoxListing {
        command,
        method,
        session,
        task,
    }
}

/// Every in-box request, in the order a box lists them.
pub const IN_BOX_COMMANDS: &[InBoxListing] = &[
    listing(
        InBoxCommand::AddSession,
        "add-session",
        Offer::Typed("min add --box <pkg>"),
        Offer::Typed("min add --session <pkg>"),
    ),
    listing(
        InBoxCommand::AddBuild,
        "add-build",
        Offer::Typed("min add --build <pkg>"),
        Offer::Typed("min add --build <pkg>"),
    ),
    listing(
        InBoxCommand::AddRuntime,
        "add-runtime",
        Offer::Typed("min add --runtime <pkg>"),
        Offer::Typed("min add --runtime <pkg>"),
    ),
    listing(
        InBoxCommand::AddTask,
        "add-task",
        Offer::No,
        Offer::Typed("min add --task <pkg>"),
    ),
    listing(
        InBoxCommand::AddTransient,
        "add-transient",
        Offer::Untyped,
        Offer::No,
    ),
    listing(
        InBoxCommand::Search,
        "search",
        Offer::Typed("min package search <query>"),
        Offer::Typed("min package search <query>"),
    ),
    listing(
        InBoxCommand::Check,
        "check",
        Offer::Typed("min check [--fix] [--packages] [--stacks] [<name>...]"),
        Offer::Typed("min check"),
    ),
    listing(
        InBoxCommand::PatchedPkg,
        "patched-pkg",
        Offer::Typed("min package patched-build <pkg>"),
        Offer::Typed("min package patched-build <pkg>"),
    ),
    listing(
        InBoxCommand::Run,
        "run",
        Offer::Typed("min task run <task> [args]"),
        Offer::Typed("min task run <task>"),
    ),
    listing(
        InBoxCommand::Build,
        "build",
        Offer::Typed("min package build <pkg>"),
        Offer::No,
    ),
    listing(
        InBoxCommand::Materialize,
        "materialize",
        Offer::Typed("min materialize -o <path> <output>"),
        Offer::No,
    ),
    listing(
        InBoxCommand::NetExpose,
        "net-expose",
        Offer::Typed("min net expose <port>"),
        Offer::No,
    ),
    listing(
        InBoxCommand::NetExposePublic,
        "net-expose-public",
        Offer::Untyped,
        Offer::No,
    ),
];

impl InBoxCommand {
    /// This request's entry in [`IN_BOX_COMMANDS`].
    ///
    /// # Panics
    ///
    /// Panics if the request has no entry, which the list's own test rules out.
    #[must_use]
    pub fn listing(self) -> &'static InBoxListing {
        IN_BOX_COMMANDS
            .iter()
            .find(|listing| listing.command == self)
            .expect("every in-box command is in IN_BOX_COMMANDS")
    }
}

/// The method names a box of `kind` serves, in list order.
pub fn methods(kind: BoxKind) -> impl Iterator<Item = &'static str> {
    IN_BOX_COMMANDS
        .iter()
        .filter(move |listing| listing.offered_in(kind))
        .map(|listing| listing.method)
}

/// Reads one `<method>%<data>` request line for a box of `kind`.
///
/// # Errors
///
/// Returns the error line to send back when the line has no `%`, or names a
/// method that a box of `kind` does not serve. The line names the commands
/// that box offers.
pub fn parse(line: &str, kind: BoxKind) -> Result<(InBoxCommand, &str), String> {
    line.split_once('%')
        .and_then(|(method, data)| {
            IN_BOX_COMMANDS
                .iter()
                .find(|listing| listing.method == method && listing.offered_in(kind))
                .map(|listing| (listing.command, data))
        })
        .ok_or_else(|| unknown_command(line, kind))
}

/// The error line for a request that a box of `kind` does not serve. It names
/// the `min` commands that box offers.
#[must_use]
pub fn unknown_command(line: &str, kind: BoxKind) -> String {
    let asked = line.split_once('%').map_or(line, |(method, _)| method);
    let offered = IN_BOX_COMMANDS
        .iter()
        .filter_map(|listing| listing.typed_in(kind))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "error: this box has no min command for '{}'. Commands in this box: {offered}",
        asked.escape_debug()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[InBoxCommand] = &[
        InBoxCommand::AddSession,
        InBoxCommand::AddBuild,
        InBoxCommand::AddRuntime,
        InBoxCommand::AddTask,
        InBoxCommand::AddTransient,
        InBoxCommand::Search,
        InBoxCommand::Check,
        InBoxCommand::PatchedPkg,
        InBoxCommand::Run,
        InBoxCommand::Build,
        InBoxCommand::Materialize,
        InBoxCommand::NetExpose,
        InBoxCommand::NetExposePublic,
    ];

    /// The methods the task sandbox's helper script writes to the socket.
    fn task_helper_methods() -> Vec<String> {
        let script = include_str!("min_helper.sh");
        let mut found = Vec::new();
        for line in script.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("__min_rpc \"")
                && let Some((method, _)) = rest.split_once('"')
                && !method.starts_with('$')
            {
                found.push(method.to_string());
            }
            if let Some((_, rest)) = line.split_once("prefix=\"")
                && let Some((method, _)) = rest.split_once('"')
                && !method.starts_with('$')
            {
                found.push(method.to_string());
            }
        }
        found
    }

    #[test]
    fn every_in_box_command_is_in_the_list() {
        for command in ALL {
            assert_eq!(command.listing().command, *command);
            let line = format!("{}%x", command.listing().method);
            for kind in [BoxKind::Session, BoxKind::Task] {
                match parse(&line, kind) {
                    Ok((parsed, data)) => {
                        assert!(command.listing().offered_in(kind));
                        assert_eq!((parsed, data), (*command, "x"));
                    }
                    Err(_) => assert!(!command.listing().offered_in(kind)),
                }
            }
        }
        assert_eq!(IN_BOX_COMMANDS.len(), ALL.len());

        let sent = task_helper_methods();
        assert!(sent.contains(&"search".to_string()), "{sent:?}");
        for method in &sent {
            assert!(
                methods(BoxKind::Task).any(|m| m == method),
                "the task helper sends '{method}', which the list does not offer in a task box"
            );
        }
    }

    #[test]
    fn an_unknown_request_names_the_commands_the_box_offers() {
        let task = parse("garbage-input", BoxKind::Task).unwrap_err();
        assert!(task.starts_with("error: this box has no min command for 'garbage-input'."));
        assert!(task.contains("min add --task <pkg>"), "{task}");
        assert!(task.contains("min add --session <pkg>"), "{task}");
        assert!(!task.contains("--box"), "{task}");
        assert!(!task.contains("min net expose"), "{task}");

        let session = parse("build%x", BoxKind::Task).unwrap_err();
        assert!(session.contains("for 'build'"), "{session}");

        let session = parse("add-task%x", BoxKind::Session).unwrap_err();
        assert!(session.contains("min net expose <port>"), "{session}");
        assert!(session.contains("min add --box <pkg>"), "{session}");
        assert!(!session.contains("--task"), "{session}");
        assert!(!session.contains("--session"), "{session}");
    }
}
