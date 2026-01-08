//! Rclone crypt remote 互換の暗号化・復号化ライブラリ
//!
//! このライブラリは Rclone の crypt remote と互換性のある
//! ファイル内容の暗号化・復号化機能を提供します。

mod constants;
mod decrypt;
mod encrypt;
mod error;
mod header;
mod key;
mod nonce;
mod size;

#[cfg(test)]
mod tests;

// 公開API
pub use constants::FILE_HEADER_SIZE;
pub use decrypt::{calculate_encrypted_range, DecryptRange, DecryptReader};
pub use encrypt::EncryptWriter;
pub use error::{Error, Result};
pub use header::FileHeader;
pub use key::Key;
pub use size::{decrypted_size, encrypted_size};

