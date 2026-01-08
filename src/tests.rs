//! テスト

use std::fs;

use crate::content::constants::{BLOCK_DATA_SIZE, BLOCK_HEADER_SIZE, BLOCK_SIZE};
use crate::content::{
    decrypted_size, encrypted_size, DecryptReader, EncryptWriter, FileHeader, FILE_HEADER_SIZE,
};
use crate::key::Key;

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
    let encrypted_data =
        fs::read("test/encrypted/c2qapvd1peoffj9r5e7d6ucepd2vdf4tcjujlp6ufrrnhjd0g6l0")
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
