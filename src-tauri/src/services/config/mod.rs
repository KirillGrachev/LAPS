//! Конфигурация приложения: модель, валидация и атомарное хранилище.
//! Секретов в конфигурации нет: пароль входа живёт только в памяти сессии.

mod model;
mod store;
mod validate;

#[allow(unused_imports)]
// Theme/Language реэкспортируются для внешнего доступа, но unused внутри lib
pub use model::{AppConfig, ConnectionTest, Language, SaveConfigRequest, Theme};
pub use store::ConfigStore;
pub use validate::ensure_connection_config;
