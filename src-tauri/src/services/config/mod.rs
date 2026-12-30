//! App configuration: model, validation and atomic store.
//! No secrets in the config: the login password lives only in session memory.

mod model;
mod store;
mod validate;

// Managed rollout profile; applied to configs by the store overlay and
// surfaced to the frontend through the embedded_profile_meta command.
pub mod embedded;

#[allow(unused_imports)]
// Theme/Language are re-exported for external access but unused inside lib
pub use model::{AppConfig, ConnectionTest, Language, SaveConfigRequest, Theme};
pub use store::ConfigStore;
pub use validate::ensure_connection_config;
pub(crate) use validate::ConnectionIdentity;
