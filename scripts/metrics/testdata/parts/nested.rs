// A daemon crate root for scripts/metrics/parts.py, with every part inline.
// `inner` is an inline module inside `net`, so it is not a top-level part.

pub mod net {
    pub mod inner {
        pub fn route() {
            crate::audit::record();
        }
    }
}

pub mod env {}

pub mod audit {
    pub fn record() {}
}

pub mod hooks {}

pub mod box_actor {}

pub mod box_manager {}

pub mod box_runtime {}

pub mod build_boxes {}
