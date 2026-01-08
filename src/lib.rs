//! Rclone crypt remote 互換の暗号化・復号化ライブラリ

pub mod content;
mod error;
mod key;

pub use error::{Error, Result};
pub use key::Key;

#[cfg(test)]
mod tests;
