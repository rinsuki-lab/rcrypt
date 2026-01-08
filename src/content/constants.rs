//! ファイル内容の暗号化・復号化に関連する定数

/// 暗号化されたファイルのマジックバイト
pub const ENCRYPTED_FILE_MAGIC: &[u8; ENCRYPTED_FILE_MAGIC_SIZE] = b"RCLONE\x00\x00";
/// 暗号化されたファイルのマジックバイトのサイズ
pub const ENCRYPTED_FILE_MAGIC_SIZE: usize = 8;
/// nonceサイズ
pub const ENCRYPTED_FILE_NONCE_SIZE: usize = 24;
/// 暗号化されたファイルのヘッダーサイズ (マジックバイト + nonce)
pub const ENCRYPTED_FILE_HEADER_SIZE: usize = ENCRYPTED_FILE_MAGIC_SIZE + ENCRYPTED_FILE_NONCE_SIZE;

/// ブロックヘッダーサイズ (Poly1305 tag)
pub const BLOCK_HEADER_SIZE: usize = 16;
/// ブロックデータサイズ (64KB)
pub const BLOCK_DATA_SIZE: usize = 64 * 1024;
/// 暗号化ブロックサイズ (ヘッダー + データ)
pub const BLOCK_SIZE: usize = BLOCK_HEADER_SIZE + BLOCK_DATA_SIZE;
