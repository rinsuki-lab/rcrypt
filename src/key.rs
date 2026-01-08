//! 鍵導出

use scrypt::{Params as ScryptParams, scrypt};

use crate::error::{Error, Result};

/// Rclone crypt のデフォルトソルト
pub const DEFAULT_SALT: [u8; 16] = [
    0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08, 0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1,
];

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
            // len=32 はパスワードハッシュ用のパラメータで、scrypt関数のoutput長とは別 (これはパスワードハッシュには用いないのでランダムな値でOK)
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
