//! サイズ計算

use super::constants::{
    BLOCK_DATA_SIZE, BLOCK_HEADER_SIZE, BLOCK_SIZE, ENCRYPTED_FILE_HEADER_SIZE,
};
use crate::error::{Error, Result};

/// 暗号化後のファイルサイズを計算する
pub fn encrypted_size(plaintext_size: u64) -> u64 {
    let blocks = plaintext_size / BLOCK_DATA_SIZE as u64;
    let residue = plaintext_size % BLOCK_DATA_SIZE as u64;
    let mut size = ENCRYPTED_FILE_HEADER_SIZE as u64 + blocks * BLOCK_SIZE as u64;
    if residue != 0 {
        size += BLOCK_HEADER_SIZE as u64 + residue;
    }
    size
}

/// 復号後のファイルサイズを計算する
pub fn decrypted_size(encrypted_size: u64) -> Result<u64> {
    if encrypted_size < ENCRYPTED_FILE_HEADER_SIZE as u64 {
        return Err(Error::EncryptedFileTooShort);
    }
    let size = encrypted_size - ENCRYPTED_FILE_HEADER_SIZE as u64;
    let blocks = size / BLOCK_SIZE as u64;
    let residue = size % BLOCK_SIZE as u64;
    let mut decrypted = blocks * BLOCK_DATA_SIZE as u64;
    if residue != 0 {
        if residue <= BLOCK_HEADER_SIZE as u64 {
            return Err(Error::TruncatedBlockHeader);
        }
        decrypted += residue - BLOCK_HEADER_SIZE as u64;
    }
    Ok(decrypted)
}
