//! End-to-end tests for the `git-remote-min` helper mode of the `min` binary, driven by a real
//! `git push` against a minimald `TestServer`.

// The in-process daemon's async bodies are deep: rustc's default query depth (128) overflows
// computing their layout.
#![recursion_limit = "256"]
use minimald::test_harness::{TestServer, create_configured_box, skip_without_sandbox};

async fn run_git(cwd: &std::path::Path, args: &[&str]) {
    let out = tokio::process::Command::new("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .await
        .expect("git should be invocable");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr),
    );
}

#[tokio::test]
async fn git_push_through_min_binary_lands_commit_in_workspace() {
    if skip_without_sandbox(
        "git_push_through_min_binary_lands_commit_in_workspace",
        &std::env::temp_dir(),
    ) {
        return;
    }
    // The helper resolves the daemon socket from the default state dir under XDG_STATE_HOME.
    let state_home = tempfile::TempDir::new().unwrap();
    let sock_dir = state_home.path().join("minimal/providers/local-minimald0");
    std::fs::create_dir_all(&sock_dir).unwrap();

    let server = TestServer::new().await;
    server.listen_on_uds(&sock_dir.join("ssh.sock")).await;

    let mut client = server.connect().await;
    let session_id = create_configured_box(&mut client, "git-push-target", "/tmp").await;

    let helpers = tempfile::TempDir::new().unwrap();
    std::os::unix::fs::symlink(
        env!("CARGO_BIN_EXE_min"),
        helpers.path().join("git-remote-min"),
    )
    .unwrap();

    let src_dir = tempfile::TempDir::new().unwrap();
    let src = src_dir.path();
    run_git(src, &["init", "-q", "-b", "main"]).await;
    run_git(src, &["config", "user.email", "t@example.com"]).await;
    run_git(src, &["config", "user.name", "Test"]).await;
    tokio::fs::write(src.join("hello.txt"), b"hi there\n")
        .await
        .unwrap();
    run_git(src, &["add", "hello.txt"]).await;
    run_git(src, &["commit", "-q", "-m", "first commit"]).await;

    let inherited_path = std::env::var("PATH").unwrap_or_default();
    let push = tokio::process::Command::new("git")
        .current_dir(src)
        .env(
            "PATH",
            format!("{}:{inherited_path}", helpers.path().display()),
        )
        .env("MIN_PROVIDER", "local")
        .env("XDG_STATE_HOME", state_home.path())
        .args(["push", &format!("min://{session_id}"), "main"])
        .output()
        .await
        .expect("git push should run");
    assert!(
        push.status.success(),
        "git push failed: stdout={} stderr={}",
        String::from_utf8_lossy(&push.stdout),
        String::from_utf8_lossy(&push.stderr),
    );

    // The worktree path is absolute because SFTP relative paths resolve against the session's
    // home, not its workspace.
    let sftp = client.open_sftp(session_id).await;
    let contents = sftp.read("/workbench/hello.txt").await.unwrap();
    assert_eq!(contents, b"hi there\n");
}

/// `git push <url> <refs>...` from `src`, with the `git-remote-min` helper
/// in `helpers` first on PATH and the daemon socket under `state_home`.
/// Returns the push's stderr, which carries the hook's `remote:` lines.
async fn push_refs(
    src: &std::path::Path,
    helpers: &std::path::Path,
    state_home: &std::path::Path,
    url: &str,
    refs: &[&str],
) -> String {
    let inherited_path = std::env::var("PATH").unwrap_or_default();
    let out = tokio::process::Command::new("git")
        .current_dir(src)
        .env("PATH", format!("{}:{inherited_path}", helpers.display()))
        .env("MIN_PROVIDER", "local")
        .env("XDG_STATE_HOME", state_home)
        .arg("push")
        .arg(url)
        .args(refs)
        .output()
        .await
        .expect("git push should run");
    assert!(
        out.status.success(),
        "git push {refs:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stderr).into_owned()
}

async fn rev_parse(cwd: &std::path::Path, rev: &str) -> String {
    let out = tokio::process::Command::new("git")
        .current_dir(cwd)
        .args(["rev-parse", rev])
        .output()
        .await
        .expect("git rev-parse should run");
    assert!(out.status.success(), "git rev-parse {rev} failed");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[tokio::test]
async fn git_push_of_other_branch_leaves_workspace_on_current_branch() {
    if skip_without_sandbox(
        "git_push_of_other_branch_leaves_workspace_on_current_branch",
        &std::env::temp_dir(),
    ) {
        return;
    }
    let state_home = tempfile::TempDir::new().unwrap();
    let sock_dir = state_home.path().join("minimal/providers/local-minimald0");
    std::fs::create_dir_all(&sock_dir).unwrap();

    let server = TestServer::new().await;
    server.listen_on_uds(&sock_dir.join("ssh.sock")).await;

    let mut client = server.connect().await;
    let session_id = create_configured_box(&mut client, "git-push-other-branch", "/tmp").await;

    let helpers = tempfile::TempDir::new().unwrap();
    std::os::unix::fs::symlink(
        env!("CARGO_BIN_EXE_min"),
        helpers.path().join("git-remote-min"),
    )
    .unwrap();

    let src_dir = tempfile::TempDir::new().unwrap();
    let src = src_dir.path();
    run_git(src, &["init", "-q", "-b", "main"]).await;
    run_git(src, &["config", "user.email", "t@example.com"]).await;
    run_git(src, &["config", "user.name", "Test"]).await;
    tokio::fs::write(src.join("hello.txt"), b"hi there\n")
        .await
        .unwrap();
    run_git(src, &["add", "hello.txt"]).await;
    run_git(src, &["commit", "-q", "-m", "first commit"]).await;
    run_git(src, &["checkout", "-q", "-b", "feature"]).await;
    tokio::fs::write(src.join("feature.txt"), b"feature\n")
        .await
        .unwrap();
    run_git(src, &["add", "feature.txt"]).await;
    run_git(src, &["commit", "-q", "-m", "second commit"]).await;
    let feature_tip = rev_parse(src, "feature").await;

    let session_url = format!("min://{session_id}");
    for remote_ref in ["main", "feature"] {
        push_refs(
            src,
            helpers.path(),
            state_home.path(),
            &session_url,
            &[remote_ref],
        )
        .await;
    }

    let sftp = client.open_sftp(session_id).await;
    let head = sftp.read("/workbench/.git/HEAD").await.unwrap();
    assert_eq!(head, b"ref: refs/heads/main\n");
    let hello = sftp.read("/workbench/hello.txt").await.unwrap();
    assert_eq!(hello, b"hi there\n");
    assert!(sftp.read("/workbench/feature.txt").await.is_err());
    let feature_ref = sftp
        .read("/workbench/.git/refs/heads/feature")
        .await
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&feature_ref).trim(), feature_tip);
}

#[tokio::test]
async fn git_push_of_several_refs_syncs_only_the_current_branch() {
    if skip_without_sandbox(
        "git_push_of_several_refs_syncs_only_the_current_branch",
        &std::env::temp_dir(),
    ) {
        return;
    }
    let state_home = tempfile::TempDir::new().unwrap();
    let sock_dir = state_home.path().join("minimal/providers/local-minimald0");
    std::fs::create_dir_all(&sock_dir).unwrap();

    let server = TestServer::new().await;
    server.listen_on_uds(&sock_dir.join("ssh.sock")).await;

    let mut client = server.connect().await;
    let session_id = create_configured_box(&mut client, "git-push-several-refs", "/tmp").await;

    let helpers = tempfile::TempDir::new().unwrap();
    std::os::unix::fs::symlink(
        env!("CARGO_BIN_EXE_min"),
        helpers.path().join("git-remote-min"),
    )
    .unwrap();
    let url = format!("min://{session_id}");

    let src_dir = tempfile::TempDir::new().unwrap();
    let src = src_dir.path();
    run_git(src, &["init", "-q", "-b", "main"]).await;
    run_git(src, &["config", "user.email", "t@example.com"]).await;
    run_git(src, &["config", "user.name", "Test"]).await;
    tokio::fs::write(src.join("hello.txt"), b"hi there\n")
        .await
        .unwrap();
    run_git(src, &["add", "hello.txt"]).await;
    run_git(src, &["commit", "-q", "-m", "first commit"]).await;
    push_refs(src, helpers.path(), state_home.path(), &url, &["main"]).await;

    tokio::fs::write(src.join("main2.txt"), b"main two\n")
        .await
        .unwrap();
    run_git(src, &["add", "main2.txt"]).await;
    run_git(src, &["commit", "-q", "-m", "main second commit"]).await;
    run_git(src, &["checkout", "-q", "-b", "feature", "HEAD~1"]).await;
    tokio::fs::write(src.join("feature.txt"), b"feature\n")
        .await
        .unwrap();
    run_git(src, &["add", "feature.txt"]).await;
    run_git(src, &["commit", "-q", "-m", "feature commit"]).await;
    let feature_tip = rev_parse(src, "feature").await;

    push_refs(
        src,
        helpers.path(),
        state_home.path(),
        &url,
        &["main", "feature"],
    )
    .await;

    let sftp = client.open_sftp(session_id).await;
    let head = sftp.read("/workbench/.git/HEAD").await.unwrap();
    assert_eq!(head, b"ref: refs/heads/main\n");
    let main2 = sftp.read("/workbench/main2.txt").await.unwrap();
    assert_eq!(main2, b"main two\n");
    assert!(sftp.read("/workbench/feature.txt").await.is_err());
    let feature_ref = sftp
        .read("/workbench/.git/refs/heads/feature")
        .await
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&feature_ref).trim(), feature_tip);
}

#[tokio::test]
async fn git_first_push_of_several_refs_checks_out_only_the_first() {
    if skip_without_sandbox(
        "git_first_push_of_several_refs_checks_out_only_the_first",
        &std::env::temp_dir(),
    ) {
        return;
    }
    let state_home = tempfile::TempDir::new().unwrap();
    let sock_dir = state_home.path().join("minimal/providers/local-minimald0");
    std::fs::create_dir_all(&sock_dir).unwrap();

    let server = TestServer::new().await;
    server.listen_on_uds(&sock_dir.join("ssh.sock")).await;

    let mut client = server.connect().await;
    let session_id = create_configured_box(&mut client, "git-first-push-several", "/tmp").await;

    let helpers = tempfile::TempDir::new().unwrap();
    std::os::unix::fs::symlink(
        env!("CARGO_BIN_EXE_min"),
        helpers.path().join("git-remote-min"),
    )
    .unwrap();

    let src_dir = tempfile::TempDir::new().unwrap();
    let src = src_dir.path();
    run_git(src, &["init", "-q", "-b", "main"]).await;
    run_git(src, &["config", "user.email", "t@example.com"]).await;
    run_git(src, &["config", "user.name", "Test"]).await;
    tokio::fs::write(src.join("hello.txt"), b"hi there\n")
        .await
        .unwrap();
    run_git(src, &["add", "hello.txt"]).await;
    run_git(src, &["commit", "-q", "-m", "first commit"]).await;
    run_git(src, &["checkout", "-q", "-b", "feature"]).await;
    tokio::fs::write(src.join("feature.txt"), b"feature\n")
        .await
        .unwrap();
    run_git(src, &["add", "feature.txt"]).await;
    run_git(src, &["commit", "-q", "-m", "feature commit"]).await;
    let feature_tip = rev_parse(src, "feature").await;

    let url = format!("min://{session_id}");
    push_refs(
        src,
        helpers.path(),
        state_home.path(),
        &url,
        &["main", "feature"],
    )
    .await;

    let sftp = client.open_sftp(session_id).await;
    let head = sftp.read("/workbench/.git/HEAD").await.unwrap();
    assert_eq!(head, b"ref: refs/heads/main\n");
    let hello = sftp.read("/workbench/hello.txt").await.unwrap();
    assert_eq!(hello, b"hi there\n");
    assert!(sftp.read("/workbench/feature.txt").await.is_err());
    let feature_ref = sftp
        .read("/workbench/.git/refs/heads/feature")
        .await
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&feature_ref).trim(), feature_tip);
}

#[tokio::test]
async fn git_push_into_detached_head_moves_ref_and_says_so() {
    if skip_without_sandbox(
        "git_push_into_detached_head_moves_ref_and_says_so",
        &std::env::temp_dir(),
    ) {
        return;
    }
    let state_home = tempfile::TempDir::new().unwrap();
    let sock_dir = state_home.path().join("minimal/providers/local-minimald0");
    std::fs::create_dir_all(&sock_dir).unwrap();

    let server = TestServer::new().await;
    server.listen_on_uds(&sock_dir.join("ssh.sock")).await;

    let mut client = server.connect().await;
    let session_id = create_configured_box(&mut client, "git-push-detached", "/tmp").await;

    let helpers = tempfile::TempDir::new().unwrap();
    std::os::unix::fs::symlink(
        env!("CARGO_BIN_EXE_min"),
        helpers.path().join("git-remote-min"),
    )
    .unwrap();
    let url = format!("min://{session_id}");

    let src_dir = tempfile::TempDir::new().unwrap();
    let src = src_dir.path();
    run_git(src, &["init", "-q", "-b", "main"]).await;
    run_git(src, &["config", "user.email", "t@example.com"]).await;
    run_git(src, &["config", "user.name", "Test"]).await;
    tokio::fs::write(src.join("hello.txt"), b"hi there\n")
        .await
        .unwrap();
    run_git(src, &["add", "hello.txt"]).await;
    run_git(src, &["commit", "-q", "-m", "first commit"]).await;
    let first = rev_parse(src, "main").await;
    push_refs(src, helpers.path(), state_home.path(), &url, &["main"]).await;

    // The detached form is longer than `ref: refs/heads/main\n`, so a plain write replaces it.
    let sftp = client.open_sftp(session_id).await;
    sftp.write("/workbench/.git/HEAD", format!("{first}\n").as_bytes())
        .await
        .unwrap();

    tokio::fs::write(src.join("main2.txt"), b"main two\n")
        .await
        .unwrap();
    run_git(src, &["add", "main2.txt"]).await;
    run_git(src, &["commit", "-q", "-m", "main second commit"]).await;
    let main_tip = rev_parse(src, "main").await;
    let stderr = push_refs(src, helpers.path(), state_home.path(), &url, &["main"]).await;

    assert!(
        stderr.contains("remote worktree HEAD is detached; moved refs without checking out"),
        "push stderr should note the detached HEAD: {stderr}",
    );
    let head = sftp.read("/workbench/.git/HEAD").await.unwrap();
    assert_eq!(String::from_utf8_lossy(&head).trim(), first);
    assert!(sftp.read("/workbench/main2.txt").await.is_err());
    let main_ref = sftp.read("/workbench/.git/refs/heads/main").await.unwrap();
    assert_eq!(String::from_utf8_lossy(&main_ref).trim(), main_tip);
}

/// A fetch-side refusal (a session without a repository) ends `git`: the
/// daemon accepts the channel, says why on stderr and closes it before git
/// has sent anything, while git keeps the helper's stdin open and waits for
/// its stdout to close. The helper must exit, not wait on that stdin.
#[tokio::test]
async fn git_ls_remote_of_a_session_without_a_repository_ends() {
    let state_home = tempfile::TempDir::new().unwrap();
    let sock_dir = state_home.path().join("minimal/providers/local-minimald0");
    std::fs::create_dir_all(&sock_dir).unwrap();

    let server = TestServer::new().await;
    server.listen_on_uds(&sock_dir.join("ssh.sock")).await;

    let mut client = server.connect().await;
    let session_id = create_configured_box(&mut client, "git-no-repo", "/tmp").await;

    let helpers = tempfile::TempDir::new().unwrap();
    std::os::unix::fs::symlink(
        env!("CARGO_BIN_EXE_min"),
        helpers.path().join("git-remote-min"),
    )
    .unwrap();

    let cwd = tempfile::TempDir::new().unwrap();
    let inherited_path = std::env::var("PATH").unwrap_or_default();
    let ls_remote = tokio::process::Command::new("git")
        .current_dir(cwd.path())
        .env(
            "PATH",
            format!("{}:{inherited_path}", helpers.path().display()),
        )
        .env("MIN_PROVIDER", "local")
        .env("XDG_STATE_HOME", state_home.path())
        .args(["ls-remote", &format!("min://{session_id}")])
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(std::time::Duration::from_secs(60), ls_remote)
        .await
        .expect("git ls-remote did not end after the daemon refused it")
        .expect("git ls-remote should run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "git ls-remote of a session without a repository succeeded: {stderr}"
    );
    assert!(
        stderr.contains("session has no repository yet"),
        "the daemon's notice is missing: {stderr}"
    );
}
