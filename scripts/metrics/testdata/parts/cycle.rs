// A daemon crate root for scripts/metrics/parts.py, with every part inline.
// `net`, `server` and `audit` import each other in a cycle of three parts.
// `box_actor` and `box_manager` make a smaller cycle of two. `hooks` imports
// `net` only from its tests, so it stays out of the cycle.

pub mod net {
    use crate::server::Listener;

    pub fn route(_: &Listener) {
        crate::hooks::run();
    }

    #[cfg(test)]
    fn probe() {
        crate::box_runtime::spawn();
    }
}

pub mod server {
    use crate::{audit::Log, net};

    pub struct Listener;

    pub fn serve(log: &Log) {
        net::route(&Listener);
        let _ = log;
    }
}

pub mod audit {
    pub struct Log;

    pub fn record() {
        let _ = "crate::box_runtime::spawn";
        super::net::route(&crate::server::Listener);
    }
}

pub mod hooks {
    pub fn run() {}

    #[cfg(all(test, target_os = "linux"))]
    mod tests {
        use crate::net::route;
    }
}

pub mod env {
    pub fn install() {
        crate::box_runtime::spawn();
    }
}

pub mod box_actor {
    pub fn start() {
        crate::box_manager::track();
    }
}

pub mod box_manager {
    pub fn track() {}

    pub fn restart() {
        crate::box_actor::start();
    }
}

pub mod box_runtime {
    pub fn spawn() {}
}

pub mod build_boxes {}
