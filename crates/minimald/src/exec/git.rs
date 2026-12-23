//! `git-receive-pack` and `git-upload-pack` against a box's workspace.

use super::git_dir::{OwnGitDir, Refusal};
use super::git_sandbox::{self, GitExec};
use super::*;

/// Receives a push, with the variables of [`OwnGitDir::env`].
///
/// The workspace is a non-bare repo with the pushed branch typically checked out, and stock git
/// refuses that ref update before any hook runs. `ignore` accepts it and the post-receive hook syncs
/// the worktree. `updateInstead` would reject the whole push on a dirty worktree.
pub(super) const RECEIVE_PACK: &str = r#"git -c core.hooksPath="$OWN_GIT_DIR/hooks" -c receive.denyCurrentBranch=ignore receive-pack "$OWN_GIT_DIR""#;

/// Serves a fetch, with the variables of [`OwnGitDir::env`].
pub(super) const UPLOAD_PACK: &str = r#"git upload-pack "$OWN_GIT_DIR""#;

/// Takes over the box's HEAD, with the variables of [`OwnGitDir::env`]. The box may have switched
/// branches while the pack arrived. Git reads HEAD after this hook, to refuse a push that deletes
/// the branch checked out there.
const PRE_RECEIVE: &str = r#"#!/bin/sh
# The box can put a link or a FIFO at HEAD at any moment, so the open
# follows no link and does not wait, and the read is one block.
if dd if="$BOX_GIT_DIR/HEAD" of="$OWN_GIT_DIR/HEAD.new" iflag=nofollow,nonblock \
    bs=4096 count=1 2>/dev/null && [ -s "$OWN_GIT_DIR/HEAD.new" ]; then
    mv -f "$OWN_GIT_DIR/HEAD.new" "$OWN_GIT_DIR/HEAD"
fi
exit 0
"#;

/// Checks a pushed branch out in the box's worktree, with the variables of [`OwnGitDir::env`].
const POST_RECEIVE: &str = r#"#!/bin/sh
unset GIT_DIR GIT_WORK_TREE GIT_QUARANTINE_PATH
"$OWN_GIT_DIR/hooks/pre-receive" </dev/null
# The box may have split its index since, too.
for shared in "$BOX_GIT_DIR"/sharedindex.*; do
    [ -e "$shared" ] && ln -sf "$shared" "$OWN_GIT_DIR/"
done
g() { git --git-dir="$OWN_GIT_DIR" --work-tree="$BOX_WORK_TREE" "$@"; }
# HEAD is the one file git would replace in a directory the box does not
# read, so a moved HEAD is put in the box's repository here. The lock is
# git's own. `conv=excl` creates it, and refuses anything that is there:
# a file, a link or a FIFO. `mv -T` replaces a link at HEAD, where `mv`
# would move the file into a directory the link names.
publish_head() {
    lock=$BOX_GIT_DIR/HEAD.lock
    dd if=/dev/null of="$lock" conv=excl 2>/dev/null || return 1
    dd if="$OWN_GIT_DIR/HEAD" of="$lock" oflag=nofollow,nonblock 2>/dev/null &&
        mv -fT "$lock" "$BOX_GIT_DIR/HEAD" && return 0
    # The lock is this hook's: left there, it would stop git in the box.
    rm -f "$lock"
    return 1
}
# Prints something when going from commit $1 to $2 takes away a nested
# repository that the worktree still has. The comparison below does not
# look inside one, and the checkout would delete it, edits included.
lost_nested() {
    g -c core.quotePath=off diff-tree -r --no-renames --ignore-submodules=none "$1" "$2" |
        while IFS='	' read -r change path; do
            case "$change" in
            ":160000 160000 "*) ;;
            ":160000 "*)
                # Git still quotes a name with a quote, a tab, a newline or
                # a backslash; take it as there.
                case "$path" in \"*) echo lost ;; esac
                [ -e "$BOX_WORK_TREE/$path/.git" ] && echo lost
                ;;
            esac
        done
}
# The branch currently checked out in the worktree, and
# whether HEAD resolves to a commit (`born`). The first push
# into a fresh workspace has no commit on HEAD, so the first
# pushed branch that checks out cleanly populates the
# worktree and becomes HEAD. After that, a push to any branch
# other than the checked-out one must not move HEAD or touch
# the worktree. post-receive runs after the refs moved, so a
# first push that includes HEAD's own branch already reads as
# born, and that branch is the one checked out.
cur=$(g symbolic-ref -q HEAD)
born=
detached_moved=
g rev-parse -q --verify HEAD >/dev/null && born=yes

# The hash that stands for no commit is all zeros, as long as the
# repository's other hashes.
none() { case "$1" in *[!0]*) return 1 ;; esac; }
while read -r old new ref; do
    case "$ref" in refs/heads/*) ;; *) continue ;; esac
    # A deleted branch (new = zeros) has nothing to check out.
    # Deleting the CURRENT branch never reaches here: git's own
    # receive.denyDeleteCurrent refuses it during receive-pack.
    none "$new" && continue
    branch=${ref#refs/heads/}

    # A push to a branch that is not the one checked out
    # leaves HEAD and the worktree alone: the ref itself has
    # already moved in receive-pack, so there is nothing more
    # to do. Only on the still-unborn first push does the
    # hook check out the first arriving branch.
    # A detached HEAD (`cur` empty) matches no branch, so
    # every push lands here; note it for the message below.
    if [ "$ref" != "$cur" ] && [ -n "$born" ]; then
        [ -z "$cur" ] && detached_moved=yes
        continue
    fi

    if none "$old"; then
        # Previously-unborn branch: nothing tracked, so tracked
        # dirtiness cannot exist — but uploaded/untracked files
        # may collide with the pushed tree, and -f would
        # silently clobber them. -B pins the branch at the
        # pushed tip and checks it out; WITHOUT -f, git refuses
        # to overwrite untracked files (its stderr names them),
        # and we surface the skip like the dirty case below.
        if g checkout -q -B "$branch" "$new"; then
            publish_head ||
                echo "could not switch the remote worktree to $branch; run git switch $branch in the box" >&2
            # HEAD is born now: later refs in this same push
            # are other branches and must not move it.
            cur=$ref
            born=yes
        else
            echo "remote worktree has local files the push would overwrite; skipping checkout of $branch" >&2
        fi
        continue
    fi

    # Dirtiness is measured against the PRE-push tip ($old):
    # post-receive runs after the ref has already moved, so a
    # plain `diff --cached` (index vs the NEW tip) would flag
    # the pushed delta itself and skip every checkout.
    # Git compares a nested repository in the worktree by running
    # `git status` inside it, with the configuration the box gave it.
    # Only the option stops that: the box's .gitmodules overrides the
    # setting. The index alone (`--cached`) opens no nested repository.
    if ! g diff --ignore-submodules=all --quiet "$old" ||
        ! g diff --cached --quiet "$old"; then
        echo "remote worktree has uncommitted changes; skipping checkout of $branch" >&2
        continue
    fi
    if [ -n "$(lost_nested "$old" "$new")" ]; then
        echo "the push removes a git repository nested in the remote worktree; skipping checkout of $branch" >&2
        continue
    fi
    g checkout -qf "$branch"
done

# A detached HEAD stays detached, as with plain git; say so
# once, so the pusher knows the worktree did not change.
if [ -n "$detached_moved" ]; then
    echo "remote worktree HEAD is detached; moved refs without checking out (run git switch <branch> in the box)" >&2
fi
"#;

/// Writes the [`PRE_RECEIVE`] and [`POST_RECEIVE`] hooks into the hooks directory `hooks`.
pub(super) fn write_hooks(hooks: &std::path::Path) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    for (name, text) in [("pre-receive", PRE_RECEIVE), ("post-receive", POST_RECEIVE)] {
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o755)
            .open(hooks.join(name))?
            .write_all(text.as_bytes())?;
    }
    Ok(())
}

/// Makes the git directory for one command on the box's repository, and lets `prepare` add to it.
async fn own_git_dir(
    work_tree: std::path::PathBuf,
    prepare: impl FnOnce(&OwnGitDir) -> io::Result<()> + Send + 'static,
) -> Result<OwnGitDir, Refusal> {
    crate::traced::spawn_blocking(move || {
        let own = OwnGitDir::create_for_sandbox(&work_tree)?;
        prepare(&own)?;
        Ok(own)
    })
    .await
    .unwrap_or_else(|e| Err(Refusal::Host(io::Error::other(e))))
}

async fn sandbox_host(serv: &ServerStateHandle) -> git_sandbox::Host {
    let ctx = serv.daemon_context().await;
    git_sandbox::Host {
        base: ctx.tasks_base_dir(),
        daemon_id: ctx.daemon_id(),
    }
}

/// Tells the client why its `service` was refused, and ends the channel.
async fn refuse(channel: &Channel<Msg>, service: &str, refusal: &Refusal) {
    tracing::warn!(error = %refusal, "{service} refused");
    let _ = channel
        .extended_data(1, format!("{refusal}\n").as_bytes())
        .await;
    let _ = channel.exit_status(1).await;
    let _ = channel.eof().await;
    let _ = channel.close().await;
}

/// Serves `git-receive-pack min://<session>` on channel `id`.
///
/// Runs in a `git_receive` span that adopts the client's `TRACEPARENT`, so a push is one trace
/// with the CLI's.
pub(super) async fn handle_git_receive(
    ident: &str,
    serv: ServerStateHandle,
    conn: ConnectionHandle,
    id: ChannelId,
    session: &mut Session,
    channel: Channel<Msg>,
    config: ChannelConfig,
) -> Result<(), ConnectionError> {
    let box_pred = {
        match config.env_vars.get(MINIMAL_SESSION_ID_ENV) {
            Some(id_str) => match BoxId::parse_str(id_str) {
                Ok(id) => BoxKeyPredicate::Id(id),
                Err(_e) => {
                    tracing::warn!(
                        value = %id_str,
                        "git-receive-pack rejected on channel {id}: {MINIMAL_SESSION_ID_ENV} is not a uuid",
                    );
                    session.channel_failure(id)?;
                    return Ok(());
                }
            },
            None => match BoxId::parse_str(ident) {
                Ok(id) => BoxKeyPredicate::Id(id),
                Err(_e) => BoxKeyPredicate::Name(ident.to_string()),
            },
        }
    };

    let span = tracing::info_span!(
        "git_receive",
        telemetry = tracing::field::Empty,
        trace_id = tracing::field::Empty,
        span_id = tracing::field::Empty,
        parent_span_id = tracing::field::Empty,
    );
    adopt_client_trace(&span, &config);
    let mngr = serv.box_manager().await;
    let box_handle = match mngr.get_box(box_pred).instrument(span.clone()).await {
        Ok(Some(h)) => h,
        Ok(None) => {
            tracing::warn!("git-receive-pack rejected: unknown session");
            session.channel_failure(id)?;
            return Ok(());
        }
        Err(e) => {
            tracing::warn!(error = %e, "git-receive-pack rejected: lookup failed");
            session.channel_failure(id)?;
            return Ok(());
        }
    };
    session.channel_success(id)?;

    // `traced::spawn` carries the entered span, so the process runs as its child.
    let task = async move {
        let paths = match box_handle.paths().await {
            Ok(paths) => paths,
            // The actor died between resolve and this call. The channel was already acked, so
            // just drop it.
            Err(e) => {
                tracing::warn!(error = %e, "git-receive-pack aborted: session is gone");
                return;
            }
        };

        let dotgit_dir = paths.working.as_utf8_path().join(".git");
        if let Ok(false) = tokio::fs::try_exists(&dotgit_dir).await {
            // No .git directory exists, so this is likely the first push.
            let work_tree = paths.working.as_utf8_path().as_std_path();
            if let Err(e) = git_sandbox::init(work_tree, sandbox_host(&serv).await).await {
                refuse(&channel, "git-receive-pack", &Refusal::Host(e)).await;
                return;
            }
        }
        let own = match own_git_dir(paths.working.as_utf8_path().into(), |own| {
            own.allow_reflogs()?;
            write_hooks(&own.hooks())
        })
        .await
        {
            Ok(own) => own,
            Err(refusal) => {
                refuse(&channel, "git-receive-pack", &refusal).await;
                return;
            }
        };

        let host = sandbox_host(&serv).await;
        let exec_task = ExecTask {
            conn,
            serv,
            box_handle,
            channel_id: id,
            exec: GitExec {
                argv: RECEIVE_PACK,
                work_tree: paths.working.as_utf8_path().into(),
                own: Some(own),
                host,
            },
        };
        exec_task.run(channel).await;
    };
    span.in_scope(|| crate::traced::spawn(task));

    Ok(())
}

pub(super) const NO_REPOSITORY_NOTICE: &str = "session has no repository yet\n";

/// Serves `git-upload-pack min://<session>` on channel `id`.
///
/// Runs in a `git_upload` span that adopts the client's `TRACEPARENT`, so a fetch is one trace
/// with the CLI's.
pub(super) async fn handle_git_upload(
    ident: &str,
    serv: ServerStateHandle,
    conn: ConnectionHandle,
    id: ChannelId,
    session: &mut Session,
    channel: Channel<Msg>,
    config: ChannelConfig,
) -> Result<(), ConnectionError> {
    let box_pred = {
        match config.env_vars.get(MINIMAL_SESSION_ID_ENV) {
            Some(id_str) => match BoxId::parse_str(id_str) {
                Ok(id) => BoxKeyPredicate::Id(id),
                Err(_e) => {
                    tracing::warn!(
                        value = %id_str,
                        "git-upload-pack rejected on channel {id}: {MINIMAL_SESSION_ID_ENV} is not a uuid",
                    );
                    session.channel_failure(id)?;
                    return Ok(());
                }
            },
            None => match BoxId::parse_str(ident) {
                Ok(id) => BoxKeyPredicate::Id(id),
                Err(_e) => BoxKeyPredicate::Name(ident.to_string()),
            },
        }
    };

    let span = tracing::info_span!(
        "git_upload",
        telemetry = tracing::field::Empty,
        trace_id = tracing::field::Empty,
        span_id = tracing::field::Empty,
        parent_span_id = tracing::field::Empty,
    );
    adopt_client_trace(&span, &config);
    let mngr = serv.box_manager().await;
    let lookup = mngr.get_box(box_pred).instrument(span.clone()).await;
    let box_handle = match lookup {
        Ok(Some(h)) => h,
        Ok(None) => {
            span.in_scope(|| tracing::warn!("git-upload-pack rejected: unknown session"));
            session.channel_failure(id)?;
            return Ok(());
        }
        Err(e) => {
            span.in_scope(|| tracing::warn!(error = %e, "git-upload-pack rejected: lookup failed"));
            session.channel_failure(id)?;
            return Ok(());
        }
    };
    session.channel_success(id)?;

    // `traced::spawn` carries the entered span, so the process runs as its child.
    let task = async move {
        let paths = match box_handle.paths().await {
            Ok(paths) => paths,
            Err(e) => {
                tracing::warn!(error = %e, "git-upload-pack aborted: session is gone");
                let _ = channel.close().await;
                return;
            }
        };

        let dotgit_dir = paths.working.as_utf8_path().join(".git");
        if let Ok(false) = tokio::fs::try_exists(&dotgit_dir).await {
            // A read-only request must not create a repository: `git init` would write a `.git`
            // directory on an operation the client believes is read-only, and would turn an
            // uploaded workspace into a repo with an unborn branch.
            tracing::warn!("git-upload-pack rejected: session has no repository");
            let _ = channel
                .extended_data(1, NO_REPOSITORY_NOTICE.as_bytes())
                .await;
            let _ = channel.exit_status(1).await;
            let _ = channel.eof().await;
            let _ = channel.close().await;
            return;
        }

        let own = match own_git_dir(paths.working.as_utf8_path().into(), |_| Ok(())).await {
            Ok(own) => own,
            Err(refusal) => {
                refuse(&channel, "git-upload-pack", &refusal).await;
                return;
            }
        };

        let host = sandbox_host(&serv).await;
        let exec_task = ExecTask {
            conn,
            serv,
            box_handle,
            channel_id: id,
            exec: GitExec {
                argv: UPLOAD_PACK,
                work_tree: paths.working.as_utf8_path().into(),
                own: Some(own),
                host,
            },
        };
        exec_task.run(channel).await;
    };
    span.in_scope(|| crate::traced::spawn(task));

    Ok(())
}
