//! 暗号化処理

use crypto_secretbox::{
    XSalsa20Poly1305,
    aead::{Aead, KeyInit},
};

use super::constants::{BLOCK_DATA_SIZE, ENCRYPTED_FILE_NONCE_SIZE};
use super::header::FileHeader;
use super::nonce::increment_nonce;
use crate::key::Key;

/// ストリーミング暗号化用のWriter
pub struct EncryptWriter {
    /// 暗号化用の鍵
    cipher: XSalsa20Poly1305,
    /// 現在のnonce
    nonce: [u8; ENCRYPTED_FILE_NONCE_SIZE],
    /// 内部バッファ (未処理の平文データ)
    buffer: Vec<u8>,
    /// ヘッダーが出力済みかどうか
    header_written: bool,
    /// ファイルヘッダー
    header: FileHeader,
}

impl EncryptWriter {
    /// 新しい EncryptWriter を作成する
    ///
    /// # Arguments
    /// * `header` - ファイルヘッダー
    /// * `key` - 暗号化鍵
    pub fn new(header: &FileHeader, key: &Key) -> Self {
        let cipher = XSalsa20Poly1305::new((&key.data_key).into());

        EncryptWriter {
            cipher,
            nonce: header.nonce,
            buffer: Vec::new(),
            header_written: false,
            header: header.clone(),
        }
    }

    /// 平文データを暗号化する
    ///
    /// # Arguments
    /// * `plaintext` - 平文データ
    ///
    /// # Returns
    /// 暗号化されたデータ (ヘッダーを含む場合がある)
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();

        // 最初の呼び出し時にヘッダーを出力
        if !self.header_written {
            output.extend_from_slice(&self.header.to_bytes());
            self.header_written = true;
        }

        self.buffer.extend_from_slice(plaintext);

        // 完全なブロックを処理
        while self.buffer.len() >= BLOCK_DATA_SIZE {
            let block: Vec<u8> = self.buffer.drain(0..BLOCK_DATA_SIZE).collect();
            let encrypted = self.encrypt_block(&block);
            output.extend_from_slice(&encrypted);
        }

        output
    }

    /// 残りのデータを処理してfinalizeする
    ///
    /// # Returns
    /// 残りの暗号化されたデータ
    pub fn finalize(&mut self) -> Vec<u8> {
        let mut output = Vec::new();

        // ヘッダーがまだ出力されていない場合 (空ファイル)
        if !self.header_written {
            output.extend_from_slice(&self.header.to_bytes());
            self.header_written = true;
        }

        // 残りのバッファを暗号化
        if !self.buffer.is_empty() {
            let block = std::mem::take(&mut self.buffer);
            let encrypted = self.encrypt_block(&block);
            output.extend_from_slice(&encrypted);
        }

        output
    }

    /// 1ブロックを暗号化する (内部用)
    fn encrypt_block(&mut self, block: &[u8]) -> Vec<u8> {
        let nonce = crypto_secretbox::Nonce::from_slice(&self.nonce);
        let encrypted = self
            .cipher
            .encrypt(nonce, block)
            .expect("encryption should not fail");

        // nonceをインクリメント
        increment_nonce(&mut self.nonce);

        encrypted
    }
}
