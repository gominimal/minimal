//! `git-receive-pack` and `git-upload-pack` against a session's
//! workspace.

use super::*;

use crate::box_git::{BoxRepo, REMOVED_ENV, Refusal};

/// Serves `git-receive-pack min://<session>` (a `min` push to a session's
/// workspace) on channel `id`.
///
/// Runs in a `git_receive` span that adopts the client's `TRACEPARENT`: the
/// session lookup and the spawned receive-pack process's work are its
/// children, so a push is one trace with the CLI's (TEL-022).
pub(super) async fn handle_git_receive(
    ident: &str,
    serv: ServerStateHandle,
    conn: ConnectionHandle,
    id: ChannelId,
    session: &mut Session,
    channel: Channel<Msg>,
    config: ChannelConfig,
) -> Result<(), ConnectionError> {
    let session_pred = {
        match config.env_vars.get(MINIMAL_SESSION_ID_ENV) {
            Some(id_str) => match SessionId::parse_str(id_str) {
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
            None => match SessionId::parse_str(ident) {
                Ok(id) => BoxKeyPredicate::Id(id),
                Err(_e) => BoxKeyPredicate::Name(ident.to_string()),
            },
        }
    };

    // The lookup runs in this push's span, so its manager message is not a
    // trace root of its own (as for an exec: see `handle_exec`).
    let span = tracing::info_span!(
        "git_receive",
        telemetry = tracing::field::Empty,
        trace_id = tracing::field::Empty,
        span_id = tracing::field::Empty,
        parent_span_id = tracing::field::Empty,
    );
    adopt_client_trace(&span, &config);
    let mngr = serv.sessions_manager().await;
    let session_handle = match mngr
        .get_session(session_pred)
        .instrument(span.clone())
        .await
    {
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

    // The receive-pack process ends with this channel: request-bounded work,
    // so it runs as the span's child (`traced::spawn` carries the entered
    // span), not as a root of its own.
    let task = async move {
        let paths = match session_handle.paths().await {
            Ok(paths) => paths,
            // The actor died between resolve and this call (raced an
            // abort/destroy); the channel was already acked, so just drop it.
            Err(e) => {
                tracing::warn!(error = %e, "git-receive-pack aborted: session is gone");
                return;
            }
        };

        let working = paths.working.as_utf8_path().as_std_path().to_path_buf();
        // A `.git` of any kind (a directory, a file, a symlink, a dangling
        // one) is the box's; only a workspace with none at all gets a new
        // repository.
        let no_repository = matches!(
            tokio::fs::symlink_metadata(working.join(".git")).await,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        );
        if no_repository {
            // The first push to populate the workspace: create an empty
            // repository for it.
            let mut init = tokio::process::Command::new("git");
            init.arg("init").current_dir(&working);
            for name in pack_drop_env() {
                init.env_remove(name);
            }
            init.envs(crate::box_git::init_env());
            let res = init.output().await;
            if let Err(e) = res {
                tracing::warn!(error = %e, "git init failed");
                channel.close().await.unwrap();
                return;
            }
        }
        let repo = match open_repo(working).await {
            Some(Ok(repo)) => repo,
            Some(Err(refusal)) => {
                tracing::warn!(
                    %refusal,
                    detail = refusal.detail().unwrap_or_default(),
                    "git-receive-pack rejected"
                );
                refuse_repository(&channel, &refusal).await;
                return;
            }
            None => {
                let _ = channel.close().await;
                return;
            }
        };
        let hooks_tmp = TempDir::new().unwrap();
        tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o755)
            .open(hooks_tmp.path().join("post-receive"))
            .await
            .unwrap()
            .write_all(POST_RECEIVE.as_bytes())
            .await
            .unwrap();

        let exec_task = ExecTask {
            conn,
            serv,
            session: session_handle,
            channel_id: id,
            exec: TokioExec {
                // `RECEIVE_PACK_ARGV` says why the current branch is accepted.
                // The hooks path (the post-receive above, and no other hook)
                // and the repository's other settings travel in the
                // environment: see `crate::box_git`.
                argv: RECEIVE_PACK_ARGV.to_string(),
                cwd: paths.working,
                env: pack_env(&repo, hooks_tmp.path().to_str().unwrap()),
                drop_env: pack_drop_env(),
            },
        };
        exec_task.run(channel).await;
        drop(hooks_tmp);
    };
    span.in_scope(|| crate::traced::spawn(task));

    Ok(())
}

/// The line a fetch, clone or ls-remote of a session without a repository
/// leaves on stderr.
pub(super) const NO_REPOSITORY_NOTICE: &str = "session has no repository yet\n";

/// Serves `git-upload-pack min://<session>` (a `min` fetch, clone or
/// ls-remote of a session's workspace) on channel `id`.
///
/// Runs in a `git_upload` span that adopts the client's `TRACEPARENT`, as a
/// push runs in `git_receive`: the session lookup and the spawned pack
/// process's work are its children, so a fetch is one trace with the CLI's
/// (TEL-022) rather than a root `GetSession` of its own.
pub(super) async fn handle_git_upload(
    ident: &str,
    serv: ServerStateHandle,
    conn: ConnectionHandle,
    id: ChannelId,
    session: &mut Session,
    channel: Channel<Msg>,
    config: ChannelConfig,
) -> Result<(), ConnectionError> {
    let session_pred = {
        match config.env_vars.get(MINIMAL_SESSION_ID_ENV) {
            Some(id_str) => match SessionId::parse_str(id_str) {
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
            None => match SessionId::parse_str(ident) {
                Ok(id) => BoxKeyPredicate::Id(id),
                Err(_e) => BoxKeyPredicate::Name(ident.to_string()),
            },
        }
    };

    // The lookup runs in this fetch's span, so its manager message is not a
    // trace root of its own (as for a push: see `handle_git_receive`).
    let span = tracing::info_span!(
        "git_upload",
        telemetry = tracing::field::Empty,
        trace_id = tracing::field::Empty,
        span_id = tracing::field::Empty,
        parent_span_id = tracing::field::Empty,
    );
    adopt_client_trace(&span, &config);
    let mngr = serv.sessions_manager().await;
    let lookup = mngr
        .get_session(session_pred)
        .instrument(span.clone())
        .await;
    let session_handle = match lookup {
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

    // The pack process ends with this channel: request-bounded work, so it
    // runs as the span's child (`traced::spawn` carries the entered span).
    let task = async move {
        let paths = match session_handle.paths().await {
            Ok(paths) => paths,
            Err(e) => {
                tracing::warn!(error = %e, "git-upload-pack aborted: session is gone");
                let _ = channel.close().await;
                return;
            }
        };

        let dotgit_dir = paths.working.as_utf8_path().join(".git");
        if let Ok(false) = tokio::fs::try_exists(&dotgit_dir).await {
            // A read-only request (ls-remote, fetch, clone) must not create
            // a repository in the session workspace: `git init` would write
            // a `.git` directory as the daemon user on an operation the
            // client believes is read-only, and would turn an
            // uploaded/generated workspace into a repo with an unborn
            // branch. Reject instead of initializing.
            tracing::warn!("git-upload-pack rejected: session has no repository");
            let _ = channel
                .extended_data(1, NO_REPOSITORY_NOTICE.as_bytes())
                .await;
            let _ = channel.exit_status(1).await;
            let _ = channel.eof().await;
            let _ = channel.close().await;
            return;
        }
        let working = paths.working.as_utf8_path().as_std_path().to_path_buf();
        let repo = match open_repo(working).await {
            Some(Ok(repo)) => repo,
            Some(Err(refusal)) => {
                tracing::warn!(
                    %refusal,
                    detail = refusal.detail().unwrap_or_default(),
                    "git-upload-pack rejected"
                );
                refuse_repository(&channel, &refusal).await;
                return;
            }
            None => {
                let _ = channel.close().await;
                return;
            }
        };

        let exec_task = ExecTask {
            conn,
            serv,
            session: session_handle,
            channel_id: id,
            exec: TokioExec {
                argv: "git upload-pack .".to_string(),
                cwd: paths.working,
                env: pack_env(&repo, "/dev/null"),
                drop_env: pack_drop_env(),
            },
        };
        exec_task.run(channel).await;
    };
    span.in_scope(|| crate::traced::spawn(task));

    Ok(())
}

/// The receive-pack a push runs in the session's workspace. The pushed
/// branch is usually the one checked out, which stock git refuses before any
/// hook runs; `ignore` accepts it, and [`POST_RECEIVE`] then syncs the work
/// tree (or warns and skips when it is dirty). Not `updateInstead`: that
/// rejects the whole push on a dirty work tree, while the hook's contract is
/// "ref lands, checkout best-effort".
pub(super) const RECEIVE_PACK_ARGV: &str = "git -c receive.denyCurrentBranch=ignore receive-pack .";

/// The post-receive hook of a push: the only hook in the push's hooks path.
pub(super) const POST_RECEIVE: &str = r#"#!/bin/sh
                GIT_DIR_ABS=$(pwd -P)
                WORK_TREE=$(dirname "$GIT_DIR_ABS")
                unset GIT_DIR GIT_WORK_TREE GIT_QUARANTINE_PATH
                g() { git --git-dir="$GIT_DIR_ABS" --work-tree="$WORK_TREE" "$@"; }
                # The settings receive-pack was started with (no system or user
                # configuration, no program the repository names) are in the
                # environment, so every g below inherits them. A diff also
                # leaves submodules out: their repositories are not checked.
                nx="--no-ext-diff --no-textconv --ignore-submodules=all"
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

                zero=0000000000000000000000000000000000000000
                while read -r old new ref; do
                    case "$ref" in refs/heads/*) ;; *) continue ;; esac
                    # A deleted branch (new = zeros) has nothing to check out.
                    # Deleting the CURRENT branch never reaches here: git's own
                    # receive.denyDeleteCurrent refuses it during receive-pack.
                    [ "$new" = "$zero" ] && continue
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

                    if [ "$old" = "$zero" ]; then
                        # Previously-unborn branch: nothing tracked, so tracked
                        # dirtiness cannot exist — but uploaded/untracked files
                        # may collide with the pushed tree, and -f would
                        # silently clobber them. -B pins the branch at the
                        # pushed tip and checks it out; WITHOUT -f, git refuses
                        # to overwrite untracked files (its stderr names them),
                        # and we surface the skip like the dirty case below.
                        if g checkout -q -B "$branch" "$new"; then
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
                    if ! g diff --quiet $nx "$old" || ! g diff --cached --quiet $nx "$old"; then
                        echo "remote worktree has uncommitted changes; skipping checkout of $branch" >&2
                        continue
                    fi
                    g checkout -qf "$branch"
                done

                # A detached HEAD stays detached, as with plain git; say so
                # once, so the pusher knows the worktree did not change.
                if [ -n "$detached_moved" ]; then
                    echo "remote worktree HEAD is detached; moved refs without checking out (run git switch <branch> in the session)" >&2
                fi"#;

/// The environment of a push's or fetch's git in the session's repository:
/// see [`BoxRepo::env`].
fn pack_env(repo: &BoxRepo, hooks_path: &str) -> BTreeMap<String, String> {
    repo.env(hooks_path).into_iter().collect()
}

/// What a push's or fetch's git does not inherit from the daemon: the
/// variables that would move the repository or add settings and programs
/// ([`REMOVED_ENV`]).
fn pack_drop_env() -> BTreeSet<String> {
    REMOVED_ENV.iter().map(|name| (*name).to_owned()).collect()
}

/// Checks the session's repository on the blocking pool; `None` when the
/// check could not run at all.
async fn open_repo(working: std::path::PathBuf) -> Option<Result<BoxRepo, Refusal>> {
    crate::traced::spawn_blocking(move || BoxRepo::open(&working))
        .await
        .ok()
}

/// The line a push or fetch refused for the session's repository leaves on
/// the client's stderr: what was refused, and what to change in the
/// session. Git's own message for a configuration it could not read stays
/// in the daemon's log ([`Refusal::detail`]).
pub(super) fn refusal_notice(refusal: &Refusal) -> String {
    format!(
        "session repository not used: {refusal}; {}\n",
        refusal.remedy()
    )
}

/// Tells the client why the session's repository is not used, and ends the
/// channel.
async fn refuse_repository(channel: &Channel<Msg>, refusal: &Refusal) {
    let notice = refusal_notice(refusal);
    let _ = channel.extended_data(1, notice.as_bytes()).await;
    let _ = channel.exit_status(1).await;
    let _ = channel.eof().await;
    let _ = channel.close().await;
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{POST_RECEIVE, RECEIVE_PACK_ARGV, pack_drop_env, pack_env};
    use crate::box_git::BoxRepo;
    use crate::box_git::test_fixture::{Hostile, RECEIVE_MARKERS, git_available, plain_git, run};

    fn sh_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', r"'\''"))
    }

    /// A push into a workspace whose repository names a program for each
    /// covered setting (hooks, filters, the file-system monitor, the
    /// alternate refs command, housekeeping): the ref lands, the hook checks
    /// the pushed tip out, and no program the repository names runs. A plain
    /// receive-pack into the same repository runs its hooks (the control).
    #[test]
    fn a_push_runs_no_program_the_workspace_repository_names() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let fixture = Hostile::new();
        let hooks = tempfile::tempdir().unwrap();
        let hook = hooks.path().join("post-receive");
        std::fs::write(&hook, POST_RECEIVE).unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        let repo = BoxRepo::open(&fixture.root).unwrap();

        // What `TokioExec` runs: `/bin/sh -c` the argv in the workspace with
        // this environment, less the dropped names. A local push starts
        // receive-pack with the repository variables cleared, so a wrapper
        // sets them as the daemon does.
        let mut script = String::from("#!/bin/sh\n");
        for name in pack_drop_env() {
            script.push_str(&format!("unset {name}\n"));
        }
        for (key, value) in pack_env(&repo, hooks.path().to_str().unwrap()) {
            script.push_str(&format!("export {key}={}\n", sh_quote(&value)));
        }
        script.push_str(&format!(
            "cd {} || exit 1\nexec /bin/sh -c {}\n",
            sh_quote(fixture.root.to_str().unwrap()),
            sh_quote(RECEIVE_PACK_ARGV)
        ));
        let wrapper = fixture.dir.path().join("receive-pack");
        std::fs::write(&wrapper, script).unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::write(fixture.client.join("a.txt"), "v3\n").unwrap();
        let mut commit = plain_git(&fixture.client);
        commit.args(["commit", "-q", "-am", "three"]);
        run(commit);
        let mut push = plain_git(&fixture.client);
        push.args(["push", "-q", "--receive-pack"])
            .arg(&wrapper)
            .arg(&fixture.root)
            .arg("main");
        run(push);
        assert_eq!(
            std::fs::read_to_string(fixture.root.join("a.txt")).unwrap(),
            "v3\n",
            "the hook checked out the pushed tip"
        );
        assert_eq!(fixture.ran(), Vec::<String>::new());

        // Control: plain receive-pack in the same repository runs every
        // program only receive-pack reaches: the alternate refs command, the
        // hooks of a push to another branch and the housekeeping after it,
        // proc-receive for refs/for/ (the push then fails), and
        // push-to-checkout for the branch checked out.
        let push = |refspec: &str| {
            let mut cmd = plain_git(&fixture.client);
            cmd.args(["push", "-q"]).arg(&fixture.root).arg(refspec);
            cmd
        };
        run(push("main:other"));
        let _ = push("main:refs/for/main").output();
        std::fs::write(fixture.client.join("a.txt"), "v4\n").unwrap();
        let mut commit = plain_git(&fixture.client);
        commit.args(["commit", "-q", "-am", "four"]);
        run(commit);
        run(push("main:main"));
        let ran = fixture.ran();
        for marker in RECEIVE_MARKERS {
            assert!(
                ran.iter().any(|m| m == marker),
                "{marker} did not run: {ran:?}"
            );
        }
    }
}
