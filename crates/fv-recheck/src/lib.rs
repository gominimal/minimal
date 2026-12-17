//! A second checker of a certificate file, without the model.
//!
//! It reads the file a first checker wrote (the format is described where
//! it is written, in `fv-certfile`) and holds it to itself: the states and
//! the steps the file lists must give the depths, and the verdicts, that
//! the file states. It shares no code with the first checker and depends
//! on nothing.
//!
//! What it checks:
//!
//! * the file is whole: its counts are the counts of its lines, every
//!   number names a state or a condition there is, and it ends with `end`;
//! * no two states have the same text, and no state takes one action to
//!   two states;
//! * one state has no parent, the initial one, and it is at depth 0;
//!   every other state's parent is one level above it and takes the
//!   recorded action to it;
//! * every state's depth is the length of the shortest run to it by the
//!   file's steps, and every state is reached;
//! * each verdict follows: an `always` holds exactly when its bit is set
//!   in every state; a `sometimes` when it is set in some; an `always_can`
//!   when from every state a state with it set can be reached. Where a
//!   verdict gives a depth and a run, the run is a real one of that length
//!   by the file's steps, it ends in a state of the kind the verdict is
//!   about, and no state of that kind is shallower.
//!
//! What it cannot check: that the steps are the model's. For that the
//! first checker rebuilds every state with the model.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// What a certificate that passes says.
#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    /// The model's name, as the file gives it.
    pub model: String,
    /// How many states.
    pub states: usize,
    /// How many steps.
    pub steps: usize,
    /// Each condition: its name, its kind, and whether it holds.
    pub verdicts: Vec<(String, String, bool)>,
}

struct State<'a> {
    depth: usize,
    parent: Option<(usize, &'a str)>,
    bits: &'a str,
    text: &'a str,
}

fn number(text: &str, what: &str) -> Result<usize, String> {
    text.parse()
        .map_err(|_| format!("{what} is no number: {text:?}"))
}

/// Checks a certificate against itself.
///
/// # Errors
/// The first thing in the file that does not follow from the rest of it.
#[allow(clippy::too_many_lines)]
pub fn recheck(text: &str) -> Result<Summary, String> {
    let mut lines = text.lines();
    if lines.next() != Some("fv certificate 1") {
        return Err("not a certificate of the form this reads".to_owned());
    }
    let mut model = None;
    let (mut said_states, mut said_conditions, mut ended) = (None, None, None);
    let mut conditions: Vec<(&str, &str)> = Vec::new();
    let mut states: Vec<State<'_>> = Vec::new();
    let mut steps: BTreeMap<(usize, &str), usize> = BTreeMap::new();
    let mut verdicts: Vec<(bool, Option<usize>, &str)> = Vec::new();
    for line in lines {
        if ended.is_some() {
            return Err("a line after the end".to_owned());
        }
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["model", name] => model = Some((*name).to_owned()),
            ["without", _] => {}
            ["states", count] => said_states = Some(number(count, "the count of states")?),
            ["conditions", count] => {
                said_conditions = Some(number(count, "the count of conditions")?);
            }
            ["c", at, kind, name] => {
                if number(at, "a condition's number")? != conditions.len()
                    || !["always", "sometimes", "always_can"].contains(kind)
                {
                    return Err(format!("condition {at} is out of place or of no kind"));
                }
                conditions.push((kind, name));
            }
            ["n", at, depth, parent, action, bits, state] => {
                if number(at, "a state's number")? != states.len() {
                    return Err(format!("state {at} is out of place"));
                }
                let parent = match (*parent, *action) {
                    ("-", "-") => None,
                    (parent, action) => Some((number(parent, "a parent")?, action)),
                };
                states.push(State {
                    depth: number(depth, "a depth")?,
                    parent,
                    bits,
                    text: state,
                });
            }
            ["e", from, to, action] => {
                let (from, to) = (number(from, "a step's start")?, number(to, "a step's end")?);
                if steps.insert((from, action), to).is_some() {
                    return Err(format!("state {from} takes {action} twice"));
                }
            }
            ["v", at, verdict, depth, path] => {
                if number(at, "a verdict's number")? != verdicts.len() {
                    return Err(format!("verdict {at} is out of place"));
                }
                let holds = match *verdict {
                    "holds" => true,
                    "fails" => false,
                    _ => return Err(format!("verdict {at} is neither holds nor fails")),
                };
                let depth = if *depth == "-" {
                    None
                } else {
                    Some(number(depth, "a verdict's depth")?)
                };
                verdicts.push((holds, depth, path));
            }
            ["end", count, edges] => {
                ended = Some((
                    number(count, "the end's states")?,
                    number(edges, "the end's steps")?,
                ));
            }
            _ => return Err(format!("a line of no known form: {line:?}")),
        }
    }
    let count = states.len();
    if ended != Some((count, steps.len())) || said_states != Some(count) {
        return Err("the counts are not the counts of the lines, or there is no end".to_owned());
    }
    if said_conditions != Some(conditions.len()) || verdicts.len() != conditions.len() {
        return Err("the conditions and the verdicts are not as many as is said".to_owned());
    }
    let width = conditions.len();
    let mut seen = BTreeSet::new();
    for (at, state) in states.iter().enumerate() {
        if !seen.insert(state.text) {
            return Err(format!("state {at} is there twice"));
        }
        let plain = state.bits.bytes().all(|bit| bit == b'0' || bit == b'1');
        let fits = if width == 0 {
            state.bits == "-"
        } else {
            plain && state.bits.len() == width
        };
        if !fits {
            return Err(format!(
                "state {at}: its bits are not one for each condition"
            ));
        }
        match state.parent {
            None if state.depth == 0 => {}
            Some((parent, action)) => {
                let above = states.get(parent).map(|parent| parent.depth);
                if above.and_then(|depth| depth.checked_add(1)) != Some(state.depth)
                    || steps.get(&(parent, action)) != Some(&at)
                {
                    return Err(format!(
                        "state {at}: its parent is not one level above, or does not step to it"
                    ));
                }
            }
            None => {
                return Err(format!(
                    "state {at}: it has no parent and is not at depth 0"
                ));
            }
        }
    }
    if count == 0 {
        return Err("no states".to_owned());
    }
    // The shortest run to each state, by the steps alone.
    let mut least: Vec<Option<usize>> = vec![None; count];
    let mut back: Vec<Vec<usize>> = vec![Vec::new(); count];
    // The states are in the order of their kind, not of their depth: the
    // initial one is the one with no parent, wherever it stands.
    let initial: Vec<usize> = (0..count)
        .filter(|at| states.get(*at).is_some_and(|state| state.parent.is_none()))
        .collect();
    let [start] = initial.as_slice() else {
        return Err(format!("{} states have no parent; one must", initial.len()));
    };
    let start = *start;
    let mut queue = VecDeque::from([start]);
    if let Some(first) = least.get_mut(start) {
        *first = Some(0);
    }
    for ((from, _), to) in &steps {
        let (Some(_), Some(into)) = (states.get(*from), back.get_mut(*to)) else {
            return Err(format!(
                "a step from {from} to {to} names a state there is not"
            ));
        };
        into.push(*from);
    }
    while let Some(at) = queue.pop_front() {
        let here = least.get(at).copied().flatten().unwrap_or(0);
        for (_, to) in steps
            .range((at, "")..)
            .take_while(|((from, _), _)| *from == at)
        {
            if let Some(slot @ None) = least.get_mut(*to) {
                *slot = Some(here.saturating_add(1));
                queue.push_back(*to);
            }
        }
    }
    for (at, (state, found)) in states.iter().zip(&least).enumerate() {
        if *found != Some(state.depth) {
            return Err(format!(
                "state {at} is said to be at depth {}, and its shortest run is {found:?}",
                state.depth
            ));
        }
    }
    let bit = |at: usize, which: usize| {
        states
            .get(at)
            .is_some_and(|state| state.bits.as_bytes().get(which) == Some(&b'1'))
    };
    let mut summary = Vec::new();
    for (which, ((kind, name), (holds, depth, path))) in
        conditions.iter().zip(&verdicts).enumerate()
    {
        // The states the verdict's run must end in, if there are any.
        let ends: Vec<usize> = match *kind {
            "always" => (0..count).filter(|at| !bit(*at, which)).collect(),
            "sometimes" => (0..count).filter(|at| bit(*at, which)).collect(),
            _ => {
                // From which states a state with the bit set is in reach:
                // backwards from those states over the steps.
                let mut reaches = vec![false; count];
                let mut todo: Vec<usize> = (0..count).filter(|at| bit(*at, which)).collect();
                while let Some(at) = todo.pop() {
                    if let Some(slot @ false) = reaches.get_mut(at) {
                        *slot = true;
                        todo.extend(back.get(at).into_iter().flatten().copied());
                    }
                }
                (0..count)
                    .filter(|at| reaches.get(*at) == Some(&false))
                    .collect()
            }
        };
        let should_hold = if *kind == "sometimes" {
            !ends.is_empty()
        } else {
            ends.is_empty()
        };
        if *holds != should_hold {
            return Err(format!("{name}: the verdict is not what the states give"));
        }
        let shallowest = ends
            .iter()
            .filter_map(|at| states.get(*at).map(|state| state.depth))
            .min();
        if *depth != shallowest {
            return Err(format!(
                "{name}: the depth given is {depth:?}, and the shallowest such state is at {shallowest:?}"
            ));
        }
        if let Some(depth) = depth {
            let mut at = start;
            let actions: Vec<&str> = if *path == "-" {
                Vec::new()
            } else {
                path.split(" ; ").collect()
            };
            for action in &actions {
                at = *steps
                    .get(&(at, action))
                    .ok_or_else(|| format!("{name}: its run takes a step there is not"))?;
            }
            if actions.len() != *depth || !ends.contains(&at) {
                return Err(format!(
                    "{name}: its run is not one of that length to such a state"
                ));
            }
        } else if *path != "-" {
            return Err(format!("{name}: a run with no depth"));
        }
        summary.push(((*name).to_owned(), (*kind).to_owned(), *holds));
    }
    Ok(Summary {
        model: model.ok_or("the certificate names no model")?,
        states: count,
        steps: steps.len(),
        verdicts: summary,
    })
}
