//! A real minimald `TestServer` listening on a UDS at the path
//! `minimal::client::resolve_socket_path` expects.

use minimal::GlobalArgs;

/// The socket is at `<tempdir>/providers/local-minimald0/ssh.sock`, where
/// `resolve_socket_path(Some(tempdir), false)` looks without `--provider local-minvmd`.
pub struct TestDaemon {
    // Each integration-test binary compiles this module separately and uses a different subset
    // of it. `expect` would go unfulfilled in the binaries that never read this field.
    #[allow(dead_code)]
    pub server: minimald::test_harness::TestServer,
    temp: tempfile::TempDir,
}

impl TestDaemon {
    pub async fn new() -> Self {
        let server = minimald::test_harness::TestServer::new().await;
        let temp = tempfile::TempDir::new().unwrap();

        let sock_dir = temp.path().join("providers/local-minimald0");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let sock = sock_dir.join("ssh.sock");
        server.listen_on_uds(&sock).await;

        Self { server, temp }
    }

    pub fn global_args(&self) -> GlobalArgs {
        GlobalArgs {
            repo_dir: None,
            minimal_dir: Some(self.temp.path().to_path_buf()),
            config_dir: None,
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        }
    }
}

pub async fn setup() -> (TestDaemon, GlobalArgs) {
    let daemon = TestDaemon::new().await;
    let args = daemon.global_args();
    (daemon, args)
}
