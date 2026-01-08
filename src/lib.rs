//! Rclone crypt remote 互換の暗号化・復号化ライブラリ

pub mod content;
mod error;
mod key;

pub use content::{
    DecryptReader, ENCRYPTED_FILE_HEADER_SIZE, EncryptWriter, FileHeader, decrypted_size,
    encrypted_size,
};
pub use error::{Error, Result};
pub use key::Key;

#[cfg(test)]
mod tests;
