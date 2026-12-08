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
        let init = {
            let working = working.clone();
            crate::traced::spawn_blocking(move || {
                init_if_absent(&working, crate::box_git::git_supported)
            })
            .await
        };
        match init {
            Ok(Ok(())) => {}
            Ok(Err(InitError::Refused(refusal))) => {
                tracing::warn!(
                    %refusal,
                    detail = refusal.detail().unwrap_or_default(),
                    "git-receive-pack rejected"
                );
                refuse_repository(&channel, &refusal).await;
                return;
            }
            Ok(Err(InitError::Failed(e))) => {
                tracing::warn!(error = %e, "git init failed");
                end_with_notice(&channel, INIT_FAILED_NOTICE).await;
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, "git-receive-pack aborted: git init stopped");
                end_with_notice(&channel, NOT_CHECKED_NOTICE).await;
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
                tracing::warn!("session repository check stopped before it finished");
                end_with_notice(&channel, NOT_CHECKED_NOTICE).await;
                return;
            }
        };
        let hooks_tmp = TempDir::new().unwrap();
        if let Err(e) = write_checked_configs(hooks_tmp.path(), &repo).await {
            tracing::warn!(error = %e, "git-receive-pack aborted: writing its hooks failed");
            end_with_notice(&channel, NOT_CHECKED_NOTICE).await;
            return;
        }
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
                tracing::warn!("session repository check stopped before it finished");
                end_with_notice(&channel, NOT_CHECKED_NOTICE).await;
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
                HOOKS=$(cd "$(dirname "$0")" && pwd -P)
                unset GIT_DIR GIT_WORK_TREE GIT_QUARANTINE_PATH
                # The daemon derived the settings below from the repository's
                # configuration files as it read them before the push, and
                # left those bytes here as checked-<file>. Before each git
                # command the files must still be those bytes (or still be
                # absent), with the same layout: otherwise they may define a
                # driver the settings do not cover, and the hook stops. Git
                # opens them again after this check, so it narrows the window
                # and cannot close it.
                # The box can put a FIFO in place of a file between the -f
                # test and the open, and an open of a FIFO waits for a writer:
                # the read runs in the background and is killed after 10
                # seconds, which counts as changed.
                hash_of() (
                    git -C / hash-object --no-filters --stdin < "$1" &
                    r=$!
                    (sleep 10; kill -9 "$r") >/dev/null 2>&1 &
                    w=$!
                    wait "$r" 2>/dev/null
                    s=$?
                    kill "$w" 2>/dev/null
                    exit "$s"
                )
                same() {
                    if [ -e "$HOOKS/checked-$1" ]; then
                        [ -f "$GIT_DIR_ABS/$1" ] && [ ! -L "$GIT_DIR_ABS/$1" ] &&
                            now=$(hash_of "$GIT_DIR_ABS/$1") &&
                            was=$(hash_of "$HOOKS/checked-$1") && [ "$now" = "$was" ]
                    else
                        [ ! -e "$GIT_DIR_ABS/$1" ] && [ ! -L "$GIT_DIR_ABS/$1" ]
                    fi
                }
                # Nothing under the git directory but hooks (unread: the
                # hooks path is this directory) may be a symlink, a FIFO or a
                # device, and no alternates file may appear: git would follow
                # either to another repository's objects and refs.
                plain() {
                    odd=$(cd "$GIT_DIR_ABS" &&
                        find . -path ./hooks -prune -o ! -type d ! -type f ! -type s -print) &&
                        [ -z "$odd" ] &&
                        [ ! -e "$GIT_DIR_ABS/objects/info/alternates" ]
                }
                unchanged() {
                    same config && same config.worktree &&
                        [ ! -e "$GIT_DIR_ABS/commondir" ] && [ ! -L "$GIT_DIR_ABS/commondir" ] &&
                        [ -d "$WORK_TREE/.git" ] && [ ! -L "$WORK_TREE/.git" ] && plain
                }
                stop() {
                    echo "remote repository configuration changed during the push, so the session's files were not updated. The refs moved: in the session, run git status, and if it lists changes no one made there, run git reset --hard (it discards uncommitted changes)" >&2
                    exit 0
                }
                g() {
                    unchanged || stop
                    git --git-dir="$GIT_DIR_ABS" --work-tree="$WORK_TREE" "$@"
                }
                unchanged || stop
                # The settings receive-pack was started with (no system or user
                # configuration, no program the repository names) are in the
                # environment, so every g below inherits them. A diff never
                # looks into a submodule (its repository is not checked): the
                # work tree diff leaves submodules out, and the index diff
                # compares only the commit each gitlink records, which needs
                # no submodule repository.
                nx="--no-ext-diff --no-textconv"
                # The branch currently checked out in the worktree, and
                # whether HEAD resolves to a commit (`born`). The first push
                # into a fresh workspace has no commit on HEAD, so the first
                # pushed branch that checks out cleanly populates the
                # worktree and becomes HEAD. After that, a push to any branch
                # other than the checked-out one must not move HEAD or touch
                # the worktree. post-receive runs after the refs moved, so a
                # first push that includes HEAD's own branch already reads as
                # born, and that branch is the one checked out.
                # Checked here, in this shell: `stop` inside the command
                # substitution below would end only the substitution.
                unchanged || stop
                cur=$(git --git-dir="$GIT_DIR_ABS" --work-tree="$WORK_TREE" symbolic-ref -q HEAD)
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
                    if ! g diff --quiet $nx --ignore-submodules=all "$old" ||
                        ! g diff --cached --quiet $nx --ignore-submodules=dirty "$old"; then
                        echo "remote worktree differs from the previous tip (with the repository's filters off); skipping checkout of $branch" >&2
                        continue
                    fi
                    g checkout -qf "$branch"
                done

                # A detached HEAD stays detached, as with plain git; say so
                # once, so the pusher knows the worktree did not change.
                if [ -n "$detached_moved" ]; then
                    echo "remote worktree HEAD is detached; moved refs without checking out (run git switch <branch> in the session)" >&2
                fi"#;

/// Leaves the configuration files the push's settings were derived from
/// ([`BoxRepo::checked_configs`]) in the push's hooks directory, as
/// `checked-<file>`, for [`POST_RECEIVE`] to compare the repository's
/// against before each git command it runs.
async fn write_checked_configs(hooks: &std::path::Path, repo: &BoxRepo) -> std::io::Result<()> {
    for (rel, bytes) in repo.checked_configs() {
        tokio::fs::write(hooks.join(format!("checked-{rel}")), bytes).await?;
    }
    Ok(())
}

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

/// The line a push leaves on stderr when the workspace's first repository
/// could not be created; git's own message stays in the daemon's log.
pub(super) const INIT_FAILED_NOTICE: &str = "session repository not created: git init failed; \
                                               run git init in the session, then push again\n";

/// Why a push's workspace got no new repository.
#[derive(Debug)]
enum InitError {
    /// The host's git is not one the daemon uses.
    Refused(Refusal),
    /// `git init` could not be started, or exited with an error: what went
    /// wrong, with git's message, for the daemon's log.
    Failed(String),
}

/// Creates an empty repository for the first push into a workspace with no
/// `.git` at all, once `supported` (the host's git version) allows it: an
/// older git would leave a repository behind that the push is then refused
/// for. A `.git` of any kind (a directory, a file, a symlink, a dangling
/// one) is the box's and is left alone. Blocking.
fn init_if_absent(
    working: &std::path::Path,
    supported: impl FnOnce() -> Result<(), Refusal>,
) -> Result<(), InitError> {
    match std::fs::symlink_metadata(working.join(".git")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Ok(()),
    }
    supported().map_err(InitError::Refused)?;
    init_with(working, std::process::Command::new("git"))
}

/// Runs `git` (`init` is added) in `working` with the daemon's settings,
/// and checks that it succeeded.
fn init_with(working: &std::path::Path, mut init: std::process::Command) -> Result<(), InitError> {
    init.arg("init").current_dir(working);
    for name in REMOVED_ENV {
        init.env_remove(name);
    }
    init.envs(crate::box_git::init_env());
    let out = init
        .output()
        .map_err(|e| InitError::Failed(format!("git init could not run: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(InitError::Failed(format!(
            "git init exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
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
    end_with_notice(channel, &refusal_notice(refusal)).await;
}

/// The line a push or fetch leaves on stderr when the daemon could not
/// finish checking the session's repository or preparing the push (a
/// check that stopped, hooks it could not write); the cause stays in the
/// daemon's log.
pub(super) const NOT_CHECKED_NOTICE: &str =
    "session repository not used: it could not be checked; try again\n";

/// Ends the channel as a refused push or fetch: `notice` on stderr, exit
/// status 1, end of file, close.
async fn end_with_notice(channel: &Channel<Msg>, notice: &str) {
    let _ = channel.extended_data(1, notice.as_bytes()).await;
    let _ = channel.exit_status(1).await;
    let _ = channel.eof().await;
    let _ = channel.close().await;
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use std::path::{Path, PathBuf};

    use super::{
        InitError, POST_RECEIVE, RECEIVE_PACK_ARGV, init_if_absent, init_with, pack_drop_env,
        pack_env,
    };
    use crate::box_git::test_fixture::{Hostile, RECEIVE_MARKERS, git_available, plain_git, run};
    use crate::box_git::{BoxRepo, Refusal};

    fn sh_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', r"'\''"))
    }

    /// A receive-pack for `root` as the daemon starts it, with `hook` as
    /// the post-receive in a hooks directory under `dir`: what `TokioExec`
    /// runs (`/bin/sh -c` the argv in the workspace with the push's
    /// environment, less the dropped names). A local push starts
    /// receive-pack with the repository variables cleared, so a wrapper
    /// sets them as the daemon does.
    fn receive_pack(dir: &Path, root: &Path, hook: &str) -> PathBuf {
        let hooks = dir.join("push-hooks");
        std::fs::create_dir(&hooks).unwrap();
        let post_receive = hooks.join("post-receive");
        std::fs::write(&post_receive, hook).unwrap();
        std::fs::set_permissions(&post_receive, std::fs::Permissions::from_mode(0o755)).unwrap();
        let repo = BoxRepo::open(root).unwrap();
        for (rel, bytes) in repo.checked_configs() {
            std::fs::write(hooks.join(format!("checked-{rel}")), bytes).unwrap();
        }
        let mut script = String::from("#!/bin/sh\n");
        for name in pack_drop_env() {
            script.push_str(&format!("unset {name}\n"));
        }
        for (key, value) in pack_env(&repo, hooks.to_str().unwrap()) {
            script.push_str(&format!("export {key}={}\n", sh_quote(&value)));
        }
        script.push_str(&format!(
            "cd {} || exit 1\nexec /bin/sh -c {}\n",
            sh_quote(root.to_str().unwrap()),
            sh_quote(RECEIVE_PACK_ARGV)
        ));
        let wrapper = dir.join("receive-pack");
        std::fs::write(&wrapper, script).unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
        wrapper
    }

    /// A push into a workspace whose repository names a program for each
    /// covered setting (hooks, filters, the file-system monitor, the
    /// alternate refs command, housekeeping): the ref lands, the hook checks
    /// the pushed tip out, and no program the repository names runs. A plain
    /// receive-pack into the same repository, with alternates added, runs
    /// its hooks and the alternate refs command (the control).
    #[test]
    fn a_push_runs_no_program_the_workspace_repository_names() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let fixture = Hostile::new();
        let wrapper = receive_pack(fixture.dir.path(), &fixture.root, POST_RECEIVE);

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

        // Control: plain receive-pack in the same repository, borrowing
        // objects from another (which the daemon refuses at the check),
        // runs every program only receive-pack reaches: the alternate refs
        // command, the hooks of a push to another branch and the
        // housekeeping after it, proc-receive for refs/for/ (the push then
        // fails), and push-to-checkout for the branch checked out.
        let push = |refspec: &str| {
            let mut cmd = plain_git(&fixture.client);
            cmd.args(["push", "-q"]).arg(&fixture.root).arg(refspec);
            cmd
        };
        fixture.add_alternates();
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

    /// A filter added to the repository's configuration after the daemon
    /// derived its settings (so during the push), and selected for a file
    /// the push changes, stops the hook before any git command: the ref
    /// lands, the work tree stays, and no program runs. The control is the
    /// same hook without the check: its checkout runs the new filter.
    #[test]
    fn a_configuration_changed_during_a_push_stops_the_checkout() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let guard = "unchanged || stop";
        assert!(POST_RECEIVE.contains(guard));
        // `stop` must run in the hook's own shell: in a command
        // substitution its exit would end only the substitution.
        assert!(!POST_RECEIVE.contains("$(g "), "a g call inside $(...)");
        let control = POST_RECEIVE.replace(guard, "true");
        for (hook, guarded) in [(POST_RECEIVE, true), (control.as_str(), false)] {
            let fixture = Hostile::new();
            let wrapper = receive_pack(fixture.dir.path(), &fixture.root, hook);

            let mark = fixture.dir.path().join("mark");
            let config = fixture.root.join(".git/config");
            let mut text = std::fs::read_to_string(&config).unwrap();
            text.push_str(&format!(
                "[filter \"late\"]\n\tclean = {m} filter-clean\n\tsmudge = {m} filter-smudge\n",
                m = mark.display()
            ));
            std::fs::write(&config, text).unwrap();
            let attributes = fixture.root.join(".git/info/attributes");
            let mut text = std::fs::read_to_string(&attributes).unwrap();
            text.push_str("a.txt filter=late\n");
            std::fs::write(&attributes, text).unwrap();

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
            let rev = |cwd: &Path, rev: &str| {
                let mut cmd = plain_git(cwd);
                cmd.args(["rev-parse", rev]);
                run(cmd)
            };
            assert_eq!(
                rev(&fixture.root, "main"),
                rev(&fixture.client, "HEAD"),
                "the push landed (guarded: {guarded})"
            );
            let ran = fixture.ran();
            if guarded {
                assert_eq!(
                    std::fs::read_to_string(fixture.root.join("a.txt")).unwrap(),
                    "v1\n",
                    "the work tree stayed"
                );
                assert_eq!(ran, Vec::<String>::new());
            } else {
                assert!(ran.iter().any(|m| m == "filter-smudge"), "{ran:?}");
            }
        }
    }

    /// A symlink under the git directory, or an alternates file, that
    /// appears after the daemon checked the repository (so during the push)
    /// stops the hook before any git command: the ref lands and the work
    /// tree stays. No program runs either way (receive-pack's alternate refs
    /// command is the daemon's). The control is the same hook without the
    /// check of the entries: its checkout runs.
    #[test]
    fn a_link_or_alternates_added_during_a_push_stops_the_checkout() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let check = " && plain\n";
        assert!(POST_RECEIVE.contains(check));
        let control = POST_RECEIVE.replacen(check, "\n", 1);
        for added in ["link", "alternates"] {
            for (hook, guarded) in [(POST_RECEIVE, true), (control.as_str(), false)] {
                let fixture = Hostile::new();
                let wrapper = receive_pack(fixture.dir.path(), &fixture.root, hook);
                if added == "link" {
                    std::os::unix::fs::symlink(
                        fixture.dir.path().join("other"),
                        fixture.root.join(".git/info/elsewhere"),
                    )
                    .unwrap();
                } else {
                    fixture.add_alternates();
                }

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
                let rev = |cwd: &Path, rev: &str| {
                    let mut cmd = plain_git(cwd);
                    cmd.args(["rev-parse", rev]);
                    run(cmd)
                };
                assert_eq!(
                    rev(&fixture.root, "main"),
                    rev(&fixture.client, "HEAD"),
                    "the push landed ({added}, guarded: {guarded})"
                );
                let a = std::fs::read_to_string(fixture.root.join("a.txt")).unwrap();
                if guarded {
                    assert_eq!(a, "v1\n", "the work tree stayed ({added})");
                } else {
                    assert_eq!(a, "v3\n", "the control checked out ({added})");
                }
                assert_eq!(
                    fixture.ran(),
                    Vec::<String>::new(),
                    "{added}, guarded: {guarded}"
                );
            }
        }
    }

    /// The hook's read of a configuration file the box swapped for a FIFO
    /// ends: an open of a FIFO waits for a writer, which the box never
    /// opens, so the read is killed after its bound and reads as changed.
    /// A regular file reads as `git hash-object` says. The control is a
    /// plain redirect, which is still waiting after the bound.
    #[test]
    fn the_hook_does_not_wait_on_a_fifo() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let start = POST_RECEIVE
            .find("hash_of()")
            .expect("the hook defines hash_of");
        let end = start + POST_RECEIVE[start..].find("same()").expect("then same");
        let hash_of = &POST_RECEIVE[start..end];
        let control = r#"hash_of() { (cd / && git hash-object --no-filters --stdin) < "$1"; }"#;
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("config");
        nix::unistd::mkfifo(
            &fifo,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        let file = dir.path().join("checked-config");
        std::fs::write(&file, "[core]\n").unwrap();
        // Each in a process group of its own, so the control's blocked
        // reader can be killed with it.
        let start_hash = |defs: &str, path: &Path| {
            use std::os::unix::process::CommandExt as _;
            std::process::Command::new("/bin/sh")
                .process_group(0)
                .arg("-c")
                .arg(format!("{defs}\nhash_of \"$1\""))
                .arg("sh")
                .arg(path)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let ended_within = |child: &mut std::process::Child, secs: u64| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    return Some(status);
                }
                if std::time::Instant::now() > deadline {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        };

        let out = start_hash(hash_of, &file).wait_with_output().unwrap();
        let mut expect = plain_git(dir.path());
        expect.args(["hash-object", "--no-filters"]).arg(&file);
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), run(expect));

        let mut read = start_hash(hash_of, &fifo);
        let status = ended_within(&mut read, 30).expect("the read of a FIFO ended");
        assert!(!status.success(), "a FIFO read as {status:?}");

        let mut plain = start_hash(control, &fifo);
        let ended = ended_within(&mut plain, 15);
        // SAFETY: the control's own group, led by a child not yet reaped.
        unsafe { libc::killpg(plain.id() as libc::pid_t, libc::SIGKILL) };
        let _ = plain.wait();
        assert_eq!(ended, None, "the control's plain redirect did not wait");
    }

    /// A push to the checked-out branch while the index stages a different
    /// submodule commit than the old tip records: the hook leaves the
    /// checkout alone, so the staged commit stays, and the push lands. The
    /// control is the same push with the index diff leaving gitlinks out
    /// (`--ignore-submodules=all`): its checkout puts the old commit back.
    #[test]
    fn a_push_keeps_a_staged_submodule_commit() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let (old, staged) = ("1".repeat(40), "2".repeat(40));
        let fixed = "--cached --quiet $nx --ignore-submodules=dirty";
        assert!(POST_RECEIVE.contains(fixed));
        let control = POST_RECEIVE.replace(fixed, "--cached --quiet $nx --ignore-submodules=all");
        for (hook, kept) in [(POST_RECEIVE, true), (control.as_str(), false)] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("workspace");
            let client = dir.path().join("client");
            std::fs::create_dir_all(root.join("sub")).unwrap();
            let git = |cwd: &Path, args: &[&str]| {
                let mut cmd = plain_git(cwd);
                cmd.args(args);
                run(cmd)
            };
            git(&root, &["init", "-q", "-b", "main"]);
            std::fs::write(root.join("a.txt"), "v1\n").unwrap();
            git(&root, &["add", "a.txt"]);
            let gitlink = |commit: &str| format!("160000,{commit},sub");
            git(
                &root,
                &["update-index", "--add", "--cacheinfo", &gitlink(&old)],
            );
            git(&root, &["commit", "-q", "-m", "one"]);
            git(dir.path(), &["clone", "-q", "workspace", "client"]);
            git(&root, &["update-index", "--cacheinfo", &gitlink(&staged)]);

            let wrapper = receive_pack(dir.path(), &root, hook);
            std::fs::write(client.join("a.txt"), "v2\n").unwrap();
            git(&client, &["commit", "-q", "-am", "two"]);
            let mut push = plain_git(&client);
            push.args(["push", "-q", "--receive-pack"])
                .arg(&wrapper)
                .arg(&root)
                .arg("main");
            run(push);
            assert_eq!(
                git(&root, &["rev-parse", "main"]),
                git(&client, &["rev-parse", "HEAD"]),
                "the push landed"
            );
            let index = git(&root, &["ls-files", "-s", "sub"]);
            assert_eq!(index.contains(&staged), kept, "kept {kept}: {index}");
            assert_eq!(
                std::fs::read_to_string(root.join("a.txt")).unwrap(),
                if kept { "v1\n" } else { "v2\n" },
                "the checkout ran only in the control"
            );
        }
    }

    /// A `git init` that exits with an error is a failure, with git's
    /// message for the log, not a repository: the push then says so rather
    /// than going on to report a workspace with no repository. (The control,
    /// a `git init` that succeeds, is the test below.)
    #[test]
    fn a_failed_git_init_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let mut failing = std::process::Command::new("/bin/sh");
        failing.args(["-c", "echo 'fatal: cannot mkdir .git' >&2; exit 128"]);
        let failed = init_with(dir.path(), failing);
        assert!(
            matches!(&failed, Err(InitError::Failed(why)) if why.contains("cannot mkdir")),
            "{failed:?}"
        );
        assert!(!super::INIT_FAILED_NOTICE.contains("cannot mkdir"));
        // The line ends with what to do, as a refusal's does: a push into a
        // workspace with a `.git` runs no `git init` of its own.
        let remedy = format!("{}, then push again\n", Refusal::NoRepository.remedy());
        assert!(super::INIT_FAILED_NOTICE.ends_with(&remedy), "{remedy:?}");
    }

    /// The first push into a workspace with no repository creates one only
    /// once the host's git is one the daemon uses: an old git's refusal
    /// leaves no `.git` behind, so a later fetch still says the session has
    /// no repository. A workspace with a `.git` is not checked or touched.
    #[test]
    fn an_old_git_leaves_no_repository_behind() {
        let dir = tempfile::tempdir().unwrap();
        let old = Refusal::OldGit("git version 2.31.0".to_owned());
        let refused = init_if_absent(dir.path(), || Err(old.clone()));
        assert!(
            matches!(&refused, Err(InitError::Refused(r)) if *r == old),
            "{refused:?}"
        );
        assert!(std::fs::symlink_metadata(dir.path().join(".git")).is_err());
        if !git_available() {
            eprintln!("skipping the control: no git binary in this environment");
            return;
        }
        init_if_absent(dir.path(), || Ok(())).unwrap();
        assert!(dir.path().join(".git").is_dir());
        init_if_absent(dir.path(), || -> Result<(), Refusal> {
            panic!("a workspace with a repository was checked")
        })
        .unwrap();
    }
}
