//! App configuration: model, validation and atomic store.
//! No secrets in the config: the login password lives only in session memory.

mod model;
mod store;
mod validate;

// Managed rollout profile; consumed by the config overlay in a follow-up slice.
#[allow(dead_code)]
mod embedded;

#[allow(unused_imports)]
// Theme/Language are re-exported for external access but unused inside lib
pub use model::{AppConfig, ConnectionTest, Language, SaveConfigRequest, Theme};
pub use store::ConfigStore;
pub use validate::ensure_connection_config;
