//! 復号処理

use crypto_secretbox::{
    aead::{Aead, KeyInit},
    XSalsa20Poly1305,
};

use super::constants::{
    BLOCK_DATA_SIZE, BLOCK_HEADER_SIZE, BLOCK_SIZE, FILE_HEADER_SIZE, FILE_NONCE_SIZE,
};
use super::header::FileHeader;
use super::nonce::{add_to_nonce, increment_nonce};
use crate::error::{Error, Result};
use crate::key::Key;

/// 復号後のファイル範囲から、暗号化ファイルの読み取り範囲を計算する結果
#[derive(Debug, Clone)]
pub struct DecryptRange {
    /// 暗号化ファイルで読み取るべき範囲
    pub encrypted_range: std::ops::Range<u64>,
    /// 最初のブロックから破棄すべきバイト数
    pub discard: u64,
    /// 開始ブロック番号 (nonceのインクリメントに使用)
    pub start_block: u64,
}

/// 復号後のファイル範囲から、暗号化ファイルの読み取り範囲を計算する
///
/// # Arguments
/// * `decrypted_range` - 復号後のファイルで読みたい範囲
///
/// # Returns
/// 暗号化ファイルでの読み取り範囲と付随情報
pub fn calculate_encrypted_range(decrypted_range: std::ops::Range<u64>) -> DecryptRange {
    let offset = decrypted_range.start;
    let limit = decrypted_range.end - decrypted_range.start;

    // 必要なブロック番号と、そのブロック内での破棄バイト数
    let start_block = offset / BLOCK_DATA_SIZE as u64;
    let discard = offset % BLOCK_DATA_SIZE as u64;

    // 暗号化ファイルでのオフセット
    let encrypted_offset = FILE_HEADER_SIZE as u64 + start_block * BLOCK_SIZE as u64;

    // 必要なブロック数を計算
    let bytes_in_first_block = BLOCK_DATA_SIZE as u64 - discard;
    let remaining_bytes = limit.saturating_sub(bytes_in_first_block);

    let additional_blocks = remaining_bytes.div_ceil(BLOCK_DATA_SIZE as u64);
    let total_blocks = 1 + additional_blocks;

    let encrypted_length = total_blocks * BLOCK_SIZE as u64;

    DecryptRange {
        encrypted_range: encrypted_offset..(encrypted_offset + encrypted_length),
        discard,
        start_block,
    }
}

/// ストリーミング復号用のReader
pub struct DecryptReader {
    /// 暗号化用の鍵
    cipher: XSalsa20Poly1305,
    /// 現在のnonce
    nonce: [u8; FILE_NONCE_SIZE],
    /// 内部バッファ (未処理の暗号化データ)
    buffer: Vec<u8>,
    /// 復号済みデータバッファ
    decrypted_buffer: Vec<u8>,
    /// 最初のブロックから破棄すべきバイト数
    discard: u64,
    /// 読み取り上限 (残りバイト数)
    limit: Option<u64>,
}

impl DecryptReader {
    /// 新しい DecryptReader を作成する
    ///
    /// # Arguments
    /// * `header` - ファイルヘッダー
    /// * `key` - 暗号化鍵
    /// * `start_block` - 開始ブロック番号
    /// * `discard` - 最初のブロックから破棄すべきバイト数
    /// * `limit` - 読み取り上限バイト数 (None で無制限)
    pub fn new(
        header: &FileHeader,
        key: &Key,
        start_block: u64,
        discard: u64,
        limit: Option<u64>,
    ) -> Self {
        let cipher = XSalsa20Poly1305::new((&key.data_key).into());

        // nonceを開始ブロック分進める
        let mut nonce = header.nonce;
        add_to_nonce(&mut nonce, start_block);

        DecryptReader {
            cipher,
            nonce,
            buffer: Vec::new(),
            decrypted_buffer: Vec::new(),
            discard,
            limit,
        }
    }

    /// 暗号化データを投入して復号する
    ///
    /// # Arguments
    /// * `encrypted_data` - 暗号化されたデータ
    ///
    /// # Returns
    /// 復号されたデータ (データが足りない場合は空のVecを返す)
    pub fn decrypt(&mut self, encrypted_data: &[u8]) -> Result<Vec<u8>> {
        self.buffer.extend_from_slice(encrypted_data);

        // 完全なブロックを処理
        while self.buffer.len() >= BLOCK_SIZE {
            self.decrypt_one_block(BLOCK_SIZE)?;
        }

        // 出力データを取り出す
        let mut output = std::mem::take(&mut self.decrypted_buffer);

        // 最初のブロックからの破棄を適用
        if self.discard > 0 {
            let discard = self.discard.min(output.len() as u64) as usize;
            output.drain(0..discard);
            self.discard -= discard as u64;
        }

        // 上限を適用
        if let Some(ref mut limit) = self.limit {
            if output.len() as u64 > *limit {
                output.truncate(*limit as usize);
                *limit = 0;
            } else {
                *limit -= output.len() as u64;
            }
        }

        Ok(output)
    }

    /// 最後のデータを処理してfinalizeする
    ///
    /// # Returns
    /// 残りの復号されたデータ
    pub fn finalize(&mut self) -> Result<Vec<u8>> {
        // 残りのバッファを処理 (最後の不完全なブロック)
        if !self.buffer.is_empty() {
            let len = self.buffer.len();
            if len <= BLOCK_HEADER_SIZE {
                return Err(Error::TruncatedBlockHeader);
            }
            self.decrypt_one_block(len)?;
        }

        // 出力データを取り出す
        let mut output = std::mem::take(&mut self.decrypted_buffer);

        // 最初のブロックからの破棄を適用
        if self.discard > 0 {
            let discard = self.discard.min(output.len() as u64) as usize;
            output.drain(0..discard);
        }

        // 上限を適用
        if let Some(limit) = self.limit
            && output.len() as u64 > limit
        {
            output.truncate(limit as usize);
        }

        Ok(output)
    }

    /// 1ブロックを復号する (内部用)
    fn decrypt_one_block(&mut self, block_len: usize) -> Result<()> {
        let block: Vec<u8> = self.buffer.drain(0..block_len).collect();

        let nonce = crypto_secretbox::Nonce::from_slice(&self.nonce);
        let decrypted = self
            .cipher
            .decrypt(nonce, block.as_slice())
            .map_err(|_| Error::BadBlock)?;

        self.decrypted_buffer.extend_from_slice(&decrypted);

        // nonceをインクリメント
        increment_nonce(&mut self.nonce);

        Ok(())
    }
}
