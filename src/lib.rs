//! Rclone crypt remote 互換の暗号化・復号化ライブラリ

pub mod content;
mod error;
mod key;

pub use content::{
    calculate_encrypted_range, decrypted_size, encrypted_size, DecryptRange, DecryptReader,
    EncryptWriter, FileHeader, FILE_HEADER_SIZE,
};
pub use error::{Error, Result};
pub use key::Key;

#[cfg(test)]
mod tests;

