//! PatchPouch: lightweight, safe code hand-off for people who do not use git.
//!
//! The crate is split so the same logic powers the CLI, the guided wizard and
//! the integration tests. See `docs/DESIGN.md` for the format and threat model.

pub mod changes;
pub mod merge;
pub mod model;
pub mod pack;
pub mod project;
pub mod rebase;
pub mod scan;
pub mod send;
pub mod store;
pub mod update;
pub mod util;
pub mod wizard;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const TOOL_NAME: &str = "patchpouch";
