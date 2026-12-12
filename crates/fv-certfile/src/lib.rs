//! A model's answers as a file that someone else can check.
//!
//! The checker ([`fv_cert`]) accepts a graph as exactly the reachable set of
//! a model. This writes that graph down, with every step between its
//! states, which named conditions hold in each state, and the verdict on
//! each: a certificate of the answers, as text.
//!
//! Two ways to check a file, by two programs that share no code:
//!
//! * [`verify`], with the model: every state is rebuilt by taking the
//!   recorded step from its parent with the model's own `step`, the graph
//!   is given to the checker, and the file must then be, byte for byte,
//!   the one this crate writes of what the checker accepted.
//! * the `fv-recheck` crate, without the model: the file is held to itself.
//!   The depths are the shortest by its own steps, every state is reached,
//!   and each verdict follows from the states and steps the file lists.
//!
//! What the second does not show is that the steps are the model's. That is
//! the first's to show, and it needs the model.
//!
//! THEOREM (intended, not proved; tested): if [`verify`] returns `Ok`, the
//! text is [`text`] of a graph [`fv_cert::check`] accepted for this model.
//!
//! # The format
//!
//! Lines of fields with a tab between. A state and an action are written
//! as their `Debug` text, which holds no tab and no line end.
//!
//! ```text
//! fv certificate 1
//! model       <name>
//! without     <action, or ->
//! states      <how many>
//! conditions  <how many>
//! c  <number>  <always|sometimes|always_can>  <name>      one a condition
//! n  <number>  <depth>  <parent, or ->  <action, or ->  <bits>  <state>
//! e  <from>  <to>  <action>                               one a step
//! v  <number>  <holds|fails>  <depth, or ->  <path, or ->   one a condition
//! end  <states>  <steps>
//! ```
//!
//! A state's bits say, for each condition in order, whether it holds there
//! (`1`) or not (`0`); `-` when there are no conditions. A path is the
//! actions of one shortest run, with ` ; ` between, from the initial state:
//! the one with no parent, which stands wherever its order puts it.
//! For an `always` that fails it ends where the condition does not hold;
//! for a `sometimes` that holds, where it does; for an `always_can` that
//! fails, in a state from which no state where it holds can be reached.

use fv_cert::{CertError, Certified, check};
use fv_model::{Expectation, Graph, Model, Node, Property};
use std::fmt::Write as _;

fn shown<T: std::fmt::Debug>(value: &T) -> String {
    format!("{value:?}")
}

fn path_of<A: std::fmt::Debug>(path: &[A]) -> String {
    if path.is_empty() {
        return "-".to_owned();
    }
    let actions: Vec<String> = path.iter().map(shown).collect();
    actions.join(" ; ")
}

/// The certificate of a graph the checker accepted, with the verdict on
/// each property, as text.
#[must_use]
pub fn text<M: Model>(name: &str, certified: &Certified<M>, properties: &[Property<M>]) -> String {
    let (model, nodes) = (certified.model(), certified.nodes());
    let mut out = String::from("fv certificate 1\n");
    let _ = writeln!(out, "model\t{name}");
    let without = certified.without().map_or_else(|| "-".to_owned(), shown);
    let _ = writeln!(out, "without\t{without}");
    let _ = writeln!(out, "states\t{}", nodes.len());
    let _ = writeln!(out, "conditions\t{}", properties.len());
    for (number, property) in properties.iter().enumerate() {
        let kind = match property.expectation {
            Expectation::Always => "always",
            Expectation::Sometimes => "sometimes",
            Expectation::AlwaysCan => "always_can",
        };
        let _ = writeln!(out, "c\t{number}\t{kind}\t{}", property.name);
    }
    for (number, node) in nodes.iter().enumerate() {
        let (parent, action) = node.parent.as_ref().map_or_else(
            || ("-".to_owned(), "-".to_owned()),
            |(parent, action)| (parent.to_string(), shown(action)),
        );
        let mut bits: String = properties
            .iter()
            .map(|property| {
                if (property.condition)(model, &node.state) {
                    '1'
                } else {
                    '0'
                }
            })
            .collect();
        if bits.is_empty() {
            bits.push('-');
        }
        let _ = writeln!(
            out,
            "n\t{number}\t{}\t{parent}\t{action}\t{bits}\t{:?}",
            node.depth, node.state
        );
    }
    let mut steps = 0_usize;
    let mut actions = Vec::new();
    for (from, node) in nodes.iter().enumerate() {
        actions.clear();
        model.actions(&node.state, &mut actions);
        actions.sort();
        actions.dedup();
        for action in &actions {
            if certified.without() == Some(action) {
                continue;
            }
            let Some(next) = model.step(&node.state, action) else {
                continue;
            };
            // The checker has shown every such state to be among the nodes.
            if let Ok(to) = nodes.binary_search_by(|other| other.state.cmp(&next)) {
                let _ = writeln!(out, "e\t{from}\t{to}\t{action:?}");
                steps = steps.saturating_add(1);
            }
        }
    }
    for (number, property) in properties.iter().enumerate() {
        let condition = property.condition;
        let (holds, witness) = match property.expectation {
            Expectation::Always => {
                let broken = certified.judge(condition);
                (broken.is_none(), broken)
            }
            Expectation::Sometimes => {
                let reached = certified.judge(|model, state| !condition(model, state));
                (reached.is_some(), reached)
            }
            Expectation::AlwaysCan => {
                let trapped = certified.trap(condition);
                (trapped.is_none(), trapped)
            }
        };
        let (depth, path) = witness.map_or_else(
            || ("-".to_owned(), "-".to_owned()),
            |found| (found.depth.to_string(), path_of(&found.path)),
        );
        let verdict = if holds { "holds" } else { "fails" };
        let _ = writeln!(out, "v\t{number}\t{verdict}\t{depth}\t{path}");
    }
    let _ = writeln!(out, "end\t{}\t{steps}", nodes.len());
    out
}

/// One `n` line, as read.
struct Line<'a> {
    depth: usize,
    parent: Option<(usize, &'a str)>,
    state: &'a str,
}

/// The `n` lines of a certificate, in order, and its `without` line.
fn lines(text: &str) -> Result<(Vec<Line<'_>>, &str), String> {
    let mut found = Vec::new();
    let mut without = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["without", action] => without = Some(*action),
            ["n", number, depth, parent, action, _bits, state] => {
                if number.parse() != Ok(found.len()) {
                    return Err(format!("state {number} is not where its number says"));
                }
                let depth = depth
                    .parse()
                    .map_err(|_| format!("state {number}: a depth that is no number"))?;
                let parent = match (*parent, *action) {
                    ("-", "-") => None,
                    (parent, action) => Some((
                        parent
                            .parse()
                            .map_err(|_| format!("state {number}: a parent that is no number"))?,
                        action,
                    )),
                };
                found.push(Line {
                    depth,
                    parent,
                    state,
                });
            }
            _ => {}
        }
    }
    let without = without.ok_or("the certificate does not say what it was reached without")?;
    Ok((found, without))
}

/// A graph, and the action it was reached without.
type Claimed<M> = (
    Graph<<M as Model>::State, <M as Model>::Action>,
    Option<<M as Model>::Action>,
);

/// A state rebuilt, and the parent and action it was rebuilt by.
type Built<M> = (<M as Model>::State, Option<(usize, <M as Model>::Action)>);

/// The graph a certificate claims, rebuilt with the model: each state by
/// taking the recorded step from its parent. Nothing of a state is read
/// from the file but its text, to compare.
///
/// # Errors
/// A state that the model's step from its parent does not give, or that
/// has no such parent.
pub fn graph<M: Model>(model: &M, text: &str) -> Result<Claimed<M>, String> {
    let (read, without_text) = lines(text)?;
    let mut states: Vec<Option<Built<M>>> = Vec::new();
    states.resize_with(read.len(), || None);
    // Shallowest first: a state's parent is one level above it.
    let mut order: Vec<usize> = (0..read.len()).collect();
    order.sort_by_key(|at| read.get(*at).map_or(0, |line| line.depth));
    let mut without = None;
    let mut actions = Vec::new();
    for at in order {
        let Some(line) = read.get(at) else {
            continue;
        };
        let built = match line.parent {
            None => (model.init(), None),
            Some((parent, action_text)) => {
                let Some(Some((from, _))) = states.get(parent) else {
                    return Err(format!("state {at}: its parent {parent} is not above it"));
                };
                actions.clear();
                model.actions(from, &mut actions);
                let action = actions
                    .iter()
                    .find(|action| shown(action) == action_text)
                    .ok_or_else(|| format!("state {at}: its parent has no action {action_text}"))?;
                let next = model
                    .step(from, action)
                    .ok_or_else(|| format!("state {at}: its parent does not take {action_text}"))?;
                (next, Some((parent, action.clone())))
            }
        };
        if shown(&built.0) != line.state {
            return Err(format!("state {at} is not the state the model gives there"));
        }
        if let Some(slot) = states.get_mut(at) {
            *slot = Some(built);
        }
    }
    let mut nodes = Vec::new();
    for (line, built) in read.iter().zip(states) {
        let Some((state, parent)) = built else {
            return Err("a state was not rebuilt".to_owned());
        };
        // The action left out is found by its text among the actions of
        // the states. One that no state has is left out of nothing.
        if without.is_none() && without_text != "-" {
            actions.clear();
            model.actions(&state, &mut actions);
            without = actions
                .iter()
                .find(|action| shown(action) == without_text)
                .cloned();
        }
        nodes.push(Node {
            state,
            parent,
            depth: line.depth,
        });
    }
    Ok((Graph { nodes }, without))
}

/// Why a certificate is not one of this model.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused<A> {
    /// The file could not be rebuilt into a graph with the model.
    Unbuilt(String),
    /// The checker refuses the graph the file claims.
    Graph(CertError<A>),
    /// The graph is the reachable set, and the file says something else of
    /// it than this crate writes: the first line that differs, from 1.
    Differs(usize),
}

/// Checks a certificate with the model: the graph it claims is rebuilt and
/// given to the checker, and the whole text must be the one [`text`] writes
/// of what the checker accepted.
///
/// # Errors
/// Why the file is not that.
pub fn verify<M: Model + Clone>(
    model: &M,
    name: &str,
    properties: &[Property<M>],
    given: &str,
) -> Result<Certified<M>, Refused<M::Action>> {
    let (claimed, without) = graph(model, given).map_err(Refused::Unbuilt)?;
    let certified = check(model.clone(), without, claimed).map_err(Refused::Graph)?;
    let ours = text(name, &certified, properties);
    if ours == given {
        return Ok(certified);
    }
    let first = ours
        .lines()
        .zip(given.lines())
        .position(|(ours, theirs)| ours != theirs)
        .unwrap_or_else(|| ours.lines().count().min(given.lines().count()));
    Err(Refused::Differs(first.saturating_add(1)))
}
