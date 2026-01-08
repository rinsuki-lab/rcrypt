//! Rclone crypt remote 互換の暗号化・復号化ライブラリ
//!
//! このライブラリは Rclone の crypt remote と互換性のある
//! ファイル内容の暗号化・復号化機能を提供します。

use crypto_secretbox::{
    aead::{Aead, KeyInit},
    XSalsa20Poly1305,
};
use rand::Rng;
use scrypt::{scrypt, Params as ScryptParams};

// ===== 定数 =====

/// ファイルマジックバイト
const FILE_MAGIC: &[u8; FILE_MAGIC_SIZE] = b"RCLONE\x00\x00";
/// ファイルマジックサイズ
const FILE_MAGIC_SIZE: usize = 8;
/// ファイルnonce サイズ
const FILE_NONCE_SIZE: usize = 24;
/// ファイルヘッダーサイズ (マジック + nonce)
pub const FILE_HEADER_SIZE: usize = FILE_MAGIC_SIZE + FILE_NONCE_SIZE;
/// ブロックヘッダーサイズ (Poly1305 tag)
const BLOCK_HEADER_SIZE: usize = 16;
/// ブロックデータサイズ (64KB)
const BLOCK_DATA_SIZE: usize = 64 * 1024;
/// 暗号化ブロックサイズ (ヘッダー + データ)
const BLOCK_SIZE: usize = BLOCK_HEADER_SIZE + BLOCK_DATA_SIZE;

/// デフォルトのsalt (Rclone互換)
const DEFAULT_SALT: [u8; 16] = [
    0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08, 0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1,
];

// ===== エラー型 =====

/// ライブラリのエラー型
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// 暗号化ファイルが短すぎる
    EncryptedFileTooShort,
    /// 不正なマジックバイト
    BadMagic,
    /// ブロックの復号に失敗 (パスワードが間違っている可能性)
    BadBlock,
    /// ブロックヘッダーが切り詰められている
    TruncatedBlockHeader,
    /// scrypt の鍵導出に失敗
    ScryptError,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::EncryptedFileTooShort => write!(f, "encrypted file is too short"),
            Error::BadMagic => write!(f, "bad magic - not an encrypted file"),
            Error::BadBlock => write!(f, "failed to decrypt block - bad password?"),
            Error::TruncatedBlockHeader => write!(f, "truncated block header"),
            Error::ScryptError => write!(f, "scrypt key derivation failed"),
        }
    }
}

impl std::error::Error for Error {}

/// Result 型エイリアス
pub type Result<T> = std::result::Result<T, Error>;

// ===== 鍵構造体 =====

/// 暗号化・復号化に使用する鍵
///
/// password と password2 (salt) から scrypt を使って導出されます。
#[derive(Clone)]
pub struct Key {
    /// データ暗号化用の鍵 (32バイト)
    pub data_key: [u8; 32],
    /// ファイル名暗号化用の鍵 (32バイト) - 現在未使用
    pub name_key: [u8; 32],
    /// ファイル名暗号化用のtweak (16バイト) - 現在未使用
    pub name_tweak: [u8; 16],
}

impl Key {
    /// password と password2 (salt) から鍵を導出する
    ///
    /// # Arguments
    /// * `password` - 暗号化パスワード
    /// * `password2` - salt として使用される第2パスワード (空の場合はデフォルトsaltを使用)
    ///
    /// # Returns
    /// 導出された鍵構造体
    pub fn new(password: &str, password2: &str) -> Result<Self> {
        let salt = if password2.is_empty() {
            &DEFAULT_SALT[..]
        } else {
            password2.as_bytes()
        };

        let key_size = 32 + 32 + 16; // data_key + name_key + name_tweak
        let mut key_material = vec![0u8; key_size];

        // パスワードが空の場合は全て0の鍵を使用 (テスト用)
        if !password.is_empty() {
            // N=16384 (2^14), r=8, p=1
            // len=32 はパスワードハッシュ用のパラメータで、scrypt関数のoutput長とは別
            let params = ScryptParams::new(14, 8, 1, 32).map_err(|_| Error::ScryptError)?;
            scrypt(password.as_bytes(), salt, &params, &mut key_material)
                .map_err(|_| Error::ScryptError)?;
        }

        let mut data_key = [0u8; 32];
        let mut name_key = [0u8; 32];
        let mut name_tweak = [0u8; 16];

        data_key.copy_from_slice(&key_material[0..32]);
        name_key.copy_from_slice(&key_material[32..64]);
        name_tweak.copy_from_slice(&key_material[64..80]);

        Ok(Key {
            data_key,
            name_key,
            name_tweak,
        })
    }
}

// ===== ファイルヘッダー =====

/// 暗号化ファイルのヘッダー
#[derive(Clone, Debug)]
pub struct FileHeader {
    /// nonce (24バイト)
    pub nonce: [u8; FILE_NONCE_SIZE],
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
        if data.len() < FILE_HEADER_SIZE {
            return Err(Error::EncryptedFileTooShort);
        }

        // マジックバイトの確認
        if &data[0..FILE_MAGIC_SIZE] != FILE_MAGIC {
            return Err(Error::BadMagic);
        }

        // nonceの抽出
        let mut nonce = [0u8; FILE_NONCE_SIZE];
        nonce.copy_from_slice(&data[FILE_MAGIC_SIZE..FILE_HEADER_SIZE]);

        Ok(FileHeader { nonce })
    }

    /// セキュアな乱数ソースから新しいファイルヘッダーを生成する
    pub fn generate() -> Self {
        let mut nonce = [0u8; FILE_NONCE_SIZE];
        rand::rng().fill(&mut nonce);
        FileHeader { nonce }
    }

    /// ヘッダーをバイト列にシリアライズする
    pub fn to_bytes(&self) -> [u8; FILE_HEADER_SIZE] {
        let mut result = [0u8; FILE_HEADER_SIZE];
        result[0..FILE_MAGIC_SIZE].copy_from_slice(FILE_MAGIC);
        result[FILE_MAGIC_SIZE..FILE_HEADER_SIZE].copy_from_slice(&self.nonce);
        result
    }
}

// ===== 復号用の範囲計算 =====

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
    let encrypted_offset =
        FILE_HEADER_SIZE as u64 + start_block * BLOCK_SIZE as u64;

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

// ===== 復号Reader =====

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

// ===== 暗号化Writer =====

/// ストリーミング暗号化用のWriter
pub struct EncryptWriter {
    /// 暗号化用の鍵
    cipher: XSalsa20Poly1305,
    /// 現在のnonce
    nonce: [u8; FILE_NONCE_SIZE],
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

// ===== ユーティリティ関数 =====

/// nonceを1インクリメントする
fn increment_nonce(nonce: &mut [u8; FILE_NONCE_SIZE]) {
    for byte in nonce.iter_mut() {
        let (new_val, overflow) = byte.overflowing_add(1);
        *byte = new_val;
        if !overflow {
            break;
        }
    }
}

/// nonceに値を加算する
fn add_to_nonce(nonce: &mut [u8; FILE_NONCE_SIZE], mut value: u64) {
    let mut carry = 0u16;
    for byte in nonce.iter_mut().take(8) {
        let digit = (value & 0xFF) as u16;
        value >>= 8;
        carry += *byte as u16 + digit;
        *byte = carry as u8;
        carry >>= 8;
    }
    // 残りの桁にcarryを伝搬
    if carry != 0 {
        for byte in nonce.iter_mut().skip(8) {
            let (new_val, overflow) = byte.overflowing_add(carry as u8);
            *byte = new_val;
            if !overflow {
                break;
            }
        }
    }
}

/// 暗号化後のファイルサイズを計算する
pub fn encrypted_size(plaintext_size: u64) -> u64 {
    let blocks = plaintext_size / BLOCK_DATA_SIZE as u64;
    let residue = plaintext_size % BLOCK_DATA_SIZE as u64;
    let mut size = FILE_HEADER_SIZE as u64 + blocks * BLOCK_SIZE as u64;
    if residue != 0 {
        size += BLOCK_HEADER_SIZE as u64 + residue;
    }
    size
}

/// 復号後のファイルサイズを計算する
pub fn decrypted_size(encrypted_size: u64) -> Result<u64> {
    if encrypted_size < FILE_HEADER_SIZE as u64 {
        return Err(Error::EncryptedFileTooShort);
    }
    let size = encrypted_size - FILE_HEADER_SIZE as u64;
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

// ===== テスト =====

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_key_derivation() {
        // パスワード "test" で鍵を導出
        let key = Key::new("test", "").unwrap();
        // 鍵が空でないことを確認
        assert!(key.data_key.iter().any(|&b| b != 0));
    }

    #[test]
    fn test_file_header_roundtrip() {
        let header = FileHeader::generate();
        let bytes = header.to_bytes();
        let parsed = FileHeader::parse(&bytes).unwrap();
        assert_eq!(header.nonce, parsed.nonce);
    }

    #[test]
    fn test_decrypt_rclone_file() {
        // テストファイルを読み込み
        let encrypted_data = fs::read(
            "test/encrypted/c2qapvd1peoffj9r5e7d6ucepd2vdf4tcjujlp6ufrrnhjd0g6l0",
        )
        .expect("Failed to read test file");

        // パスワード "test" で鍵を導出
        let key = Key::new("test", "").unwrap();

        // ヘッダーをパース
        let header = FileHeader::parse(&encrypted_data).unwrap();

        // 復号
        let mut reader = DecryptReader::new(&header, &key, 0, 0, None);
        let decrypted = reader
            .decrypt(&encrypted_data[FILE_HEADER_SIZE..])
            .unwrap();
        let final_data = reader.finalize().unwrap();

        let mut result = decrypted;
        result.extend(final_data);

        // 元ファイルと比較
        let original = fs::read("test/milky-way-nasa.jpg").expect("Failed to read original file");
        assert_eq!(result, original);
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = Key::new("mypassword", "mysalt").unwrap();
        let original_data = b"Hello, World! This is a test of the encryption system.";

        // 暗号化
        let header = FileHeader::generate();
        let mut writer = EncryptWriter::new(&header, &key);
        let mut encrypted = writer.encrypt(original_data);
        encrypted.extend(writer.finalize());

        // 復号
        let parsed_header = FileHeader::parse(&encrypted).unwrap();
        let mut reader = DecryptReader::new(&parsed_header, &key, 0, 0, None);
        let decrypted = reader.decrypt(&encrypted[FILE_HEADER_SIZE..]).unwrap();
        let final_data = reader.finalize().unwrap();

        let mut result = decrypted;
        result.extend(final_data);

        assert_eq!(result, original_data);
    }

    #[test]
    fn test_encrypt_decrypt_large_data() {
        let key = Key::new("password", "salt").unwrap();
        // 複数ブロックにまたがるデータ
        let original_data: Vec<u8> = (0..200_000).map(|i| (i % 256) as u8).collect();

        // 暗号化
        let header = FileHeader::generate();
        let mut writer = EncryptWriter::new(&header, &key);
        let mut encrypted = writer.encrypt(&original_data);
        encrypted.extend(writer.finalize());

        // 復号
        let parsed_header = FileHeader::parse(&encrypted).unwrap();
        let mut reader = DecryptReader::new(&parsed_header, &key, 0, 0, None);
        let decrypted = reader.decrypt(&encrypted[FILE_HEADER_SIZE..]).unwrap();
        let final_data = reader.finalize().unwrap();

        let mut result = decrypted;
        result.extend(final_data);

        assert_eq!(result, original_data);
    }

    #[test]
    fn test_encrypted_size_calculation() {
        // 空ファイル
        assert_eq!(encrypted_size(0), FILE_HEADER_SIZE as u64);

        // 1バイト
        assert_eq!(
            encrypted_size(1),
            FILE_HEADER_SIZE as u64 + BLOCK_HEADER_SIZE as u64 + 1
        );

        // 1ブロック
        assert_eq!(
            encrypted_size(BLOCK_DATA_SIZE as u64),
            FILE_HEADER_SIZE as u64 + BLOCK_SIZE as u64
        );

        // 1ブロック + 1バイト
        assert_eq!(
            encrypted_size(BLOCK_DATA_SIZE as u64 + 1),
            FILE_HEADER_SIZE as u64 + BLOCK_SIZE as u64 + BLOCK_HEADER_SIZE as u64 + 1
        );
    }

    #[test]
    fn test_decrypted_size_calculation() {
        // ヘッダーのみ
        assert_eq!(decrypted_size(FILE_HEADER_SIZE as u64).unwrap(), 0);

        // 1バイト
        assert_eq!(
            decrypted_size(FILE_HEADER_SIZE as u64 + BLOCK_HEADER_SIZE as u64 + 1).unwrap(),
            1
        );

        // 1ブロック
        assert_eq!(
            decrypted_size(FILE_HEADER_SIZE as u64 + BLOCK_SIZE as u64).unwrap(),
            BLOCK_DATA_SIZE as u64
        );
    }
}
