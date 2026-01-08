//! ファイルヘッダー

use rand::Rng;

use super::constants::{
    ENCRYPTED_FILE_HEADER_SIZE, ENCRYPTED_FILE_MAGIC, ENCRYPTED_FILE_MAGIC_SIZE,
    ENCRYPTED_FILE_NONCE_SIZE,
};
use crate::error::{Error, Result};

/// 暗号化ファイルのヘッダー
#[derive(Clone, Debug)]
pub struct FileHeader {
    /// nonce (24バイト)
    pub nonce: [u8; ENCRYPTED_FILE_NONCE_SIZE],
}

impl FileHeader {
    /// バイト列からファイルヘッダーをパースする
    ///
    /// # Arguments
    /// * `data` - ヘッダーを含むバイト列 (少なくとも FILE_HEADER_SIZE バイト必要)
    ///
    /// # Returns
    /// パースされたファイルヘッダー
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < ENCRYPTED_FILE_HEADER_SIZE {
            return Err(Error::EncryptedFileTooShort);
        }

        // マジックバイトの確認
        if &data[0..ENCRYPTED_FILE_MAGIC_SIZE] != ENCRYPTED_FILE_MAGIC {
            return Err(Error::BadMagic);
        }

        // nonceの抽出
        let mut nonce = [0u8; ENCRYPTED_FILE_NONCE_SIZE];
        nonce.copy_from_slice(&data[ENCRYPTED_FILE_MAGIC_SIZE..ENCRYPTED_FILE_HEADER_SIZE]);

        Ok(FileHeader { nonce })
    }

    /// セキュアな乱数ソースから新しいファイルヘッダーを生成する
    pub fn generate() -> Self {
        let mut nonce = [0u8; ENCRYPTED_FILE_NONCE_SIZE];
        rand::rng().fill(&mut nonce);
        FileHeader { nonce }
    }

    /// ヘッダーをバイト列にシリアライズする
    pub fn to_bytes(&self) -> [u8; ENCRYPTED_FILE_HEADER_SIZE] {
        let mut result = [0u8; ENCRYPTED_FILE_HEADER_SIZE];
        result[0..ENCRYPTED_FILE_MAGIC_SIZE].copy_from_slice(ENCRYPTED_FILE_MAGIC);
        result[ENCRYPTED_FILE_MAGIC_SIZE..ENCRYPTED_FILE_HEADER_SIZE].copy_from_slice(&self.nonce);
        result
    }
}
