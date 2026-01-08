//! ファイル内容の暗号化・復号化

pub mod constants;
mod decrypt;
mod encrypt;
mod header;
mod nonce;
mod size;

pub use constants::FILE_HEADER_SIZE;
pub use decrypt::{calculate_encrypted_range, DecryptRange, DecryptReader};
pub use encrypt::EncryptWriter;
pub use header::FileHeader;
pub use size::{decrypted_size, encrypted_size};
