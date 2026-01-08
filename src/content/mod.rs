//! ファイル内容の暗号化・復号化

pub mod constants;
mod decrypt;
mod encrypt;
mod header;
mod nonce;
mod size;

#[cfg(test)]
mod tests;

pub use constants::ENCRYPTED_FILE_HEADER_SIZE;
pub use decrypt::DecryptReader;
pub use encrypt::EncryptWriter;
pub use header::FileHeader;
pub use size::{decrypted_size, encrypted_size};
