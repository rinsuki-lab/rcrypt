//! ファイル内容の暗号化・復号化に関連する定数

/// ファイルマジックバイト
pub const FILE_MAGIC: &[u8; FILE_MAGIC_SIZE] = b"RCLONE\x00\x00";
/// ファイルマジックサイズ
pub const FILE_MAGIC_SIZE: usize = 8;
/// ファイルnonce サイズ
pub const FILE_NONCE_SIZE: usize = 24;
/// ファイルヘッダーサイズ (マジック + nonce)
pub const FILE_HEADER_SIZE: usize = FILE_MAGIC_SIZE + FILE_NONCE_SIZE;
/// ブロックヘッダーサイズ (Poly1305 tag)
pub const BLOCK_HEADER_SIZE: usize = 16;
/// ブロックデータサイズ (64KB)
pub const BLOCK_DATA_SIZE: usize = 64 * 1024;
/// 暗号化ブロックサイズ (ヘッダー + データ)
pub const BLOCK_SIZE: usize = BLOCK_HEADER_SIZE + BLOCK_DATA_SIZE;
