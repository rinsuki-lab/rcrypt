//! エラー型定義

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
