//! A stand-in guest for the tests of the stops that ask the in-VM minimald to shut down. The
//! one-shot RPC client they ask it with is [`vmhost::stop::call_oneshot_blocking`].

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::Path;
    use std::sync::Arc;

    use russh::keys::{Algorithm, PrivateKey, key::safe_rng};

    struct StallingGuest;

    impl russh::server::Handler for StallingGuest {
        type Error = russh::Error;

        async fn auth_none(&mut self, _user: &str) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel: russh::ChannelId,
            _name: &str,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)
        }
    }

    pub(crate) fn spawn_stalling_guest(sock: &Path) {
        let listener = std::os::unix::net::UnixListener::bind(sock).expect("bind guest socket");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("guest runtime");
            rt.block_on(async move {
                let listener =
                    tokio::net::UnixListener::from_std(listener).expect("tokio listener");
                let key =
                    PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).expect("host key");
                let config = Arc::new(russh::server::Config {
                    keys: vec![key],
                    ..Default::default()
                });
                while let Ok((stream, _)) = listener.accept().await {
                    let config = config.clone();
                    tokio::spawn(async move {
                        if let Ok(session) =
                            russh::server::run_stream(config, stream, StallingGuest).await
                        {
                            drop(session.await);
                        }
                    });
                }
            });
        });
    }
}
