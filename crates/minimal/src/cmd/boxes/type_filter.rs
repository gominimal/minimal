//! The filter a type noun puts on a `min box` verb (BCLI-030).

/// Which entries and boxes a command sees. `min box` sees every one. A type
/// noun, `min session` or `min task`, sees those whose type's built-in root
/// is the noun (BOX-059). The command line sets the filter from the noun
/// typed, and each lookup applies it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TypeFilter {
    root: Option<&'static str>,
}

impl TypeFilter {
    /// `min box`: every entry and every box.
    pub const ANY: Self = Self { root: None };
    /// `min session`.
    pub const SESSION: Self = Self {
        root: Some(boxes::SESSION_BOX_TYPE),
    };
    /// `min task`.
    pub const TASK: Self = Self {
        root: Some(boxes::TASK_BOX_TYPE),
    };

    /// The noun as the person types it: `box`, `session` or `task`.
    #[must_use]
    pub fn noun(self) -> &'static str {
        self.root.unwrap_or("box")
    }

    /// The type noun, or `None` under `min box`.
    #[must_use]
    pub fn type_noun(self) -> Option<&'static str> {
        self.root
    }

    /// `thing` as the noun's messages name it: `entry` under `min box`,
    /// `session entry` under `min session`.
    #[must_use]
    pub fn named(self, thing: &str) -> String {
        match self.root {
            Some(root) => format!("{root} {thing}"),
            None => thing.to_owned(),
        }
    }

    /// Whether the noun covers `entry` of a project's `minimal.toml`.
    #[must_use]
    pub fn admits_entry(self, entry: &mfile::entry::BoxEntry) -> bool {
        self.root.is_none_or(|root| entry.root == Some(root))
    }

    /// Whether the noun covers the box of `record`. A record with no type
    /// is covered by `min box` only.
    #[must_use]
    pub fn admits_box(self, record: &minimald_rpc::BoxListingEntry) -> bool {
        self.root.is_none_or(|root| record.is_of_type_noun(root))
    }
}
