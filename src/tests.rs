//! テスト

use std::fs;

use crate::content::constants::BLOCK_DATA_SIZE;
use crate::content::{DecryptReader, EncryptWriter, FileHeader, decrypted_size, encrypted_size};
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

    // 元ファイルを読み込み
    let original = fs::read("test/milky-way-nasa.jpg").expect("Failed to read original file");

    // パスワード "test" で鍵を導出
    let key = Key::new("test", "").unwrap();

    // ヘッダーをパース
    let header = FileHeader::parse(&encrypted_data).unwrap();

    // 復号
    let (mut reader, encrypted_range) = DecryptReader::new(&header, &key, 0..original.len() as u64);
    let encrypted_end = (encrypted_range.end as usize).min(encrypted_data.len());
    let decrypted = reader
        .decrypt(&encrypted_data[encrypted_range.start as usize..encrypted_end])
        .unwrap();
    let final_data = reader.finalize().unwrap();

    let mut result = decrypted;
    result.extend(final_data);

    // 元ファイルと比較
    assert_eq!(result, original);
}

#[test]
fn test_decrypt_rclone_file_random_range() {
    use rand::Rng;

    // テストファイルを読み込み
    let encrypted_data =
        fs::read("test/encrypted/c2qapvd1peoffj9r5e7d6ucepd2vdf4tcjujlp6ufrrnhjd0g6l0")
            .expect("Failed to read test file");

    // パスワード "test" で鍵を導出
    let key = Key::new("test", "").unwrap();

    // ヘッダーをパース
    let header = FileHeader::parse(&encrypted_data).unwrap();

    // 元ファイルを読み込み
    let original = fs::read("test/milky-way-nasa.jpg").expect("Failed to read original file");
    let file_size = original.len() as u64;

    // ランダムな位置とサイズでテスト (複数回実行)
    let mut rng = rand::rng();
    for _ in 0..10 {
        let offset = if file_size > 0 {
            rng.random_range(0..file_size)
        } else {
            0
        };
        let max_length = file_size - offset;
        let length = if max_length > 0 {
            rng.random_range(0..=max_length)
        } else {
            0
        };

        // 復号
        let decrypted_range = offset..(offset + length);
        let (mut reader, encrypted_range) = DecryptReader::new(&header, &key, decrypted_range);
        let encrypted_slice =
            &encrypted_data[encrypted_range.start as usize..encrypted_range.end as usize];
        let decrypted = reader.decrypt(encrypted_slice).unwrap();
        let final_data = reader.finalize().unwrap();

        let mut result = decrypted;
        result.extend(final_data);

        // 元ファイルの対応する範囲と比較
        let expected = &original[offset as usize..(offset + length) as usize];
        assert_eq!(
            result, expected,
            "Mismatch at offset {} with length {}",
            offset, length
        );
    }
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
    let (mut reader, encrypted_range) =
        DecryptReader::new(&parsed_header, &key, 0..original_data.len() as u64);
    let encrypted_end = (encrypted_range.end as usize).min(encrypted.len());
    let decrypted = reader
        .decrypt(&encrypted[encrypted_range.start as usize..encrypted_end])
        .unwrap();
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
    let (mut reader, encrypted_range) =
        DecryptReader::new(&parsed_header, &key, 0..original_data.len() as u64);
    let encrypted_end = (encrypted_range.end as usize).min(encrypted.len());
    let decrypted = reader
        .decrypt(&encrypted[encrypted_range.start as usize..encrypted_end])
        .unwrap();
    let final_data = reader.finalize().unwrap();

    let mut result = decrypted;
    result.extend(final_data);

    assert_eq!(result, original_data);
}

#[test]
fn test_encrypted_decrypted_size_and_roundtrip() {
    use rand::Rng;

    let key = Key::new("test", "salt").unwrap();
    let mut rng = rand::rng();

    let max_size = (BLOCK_DATA_SIZE * 2) + 16;
    let original_data: Vec<u8> = (0..max_size).map(|_| rng.random()).collect(); 
    let header = FileHeader::generate();

    for size in 0..=max_size {
        let original_data = &original_data[0..size];
        assert_eq!(original_data.len(), size);

        // 暗号化
        let mut writer = EncryptWriter::new(&header, &key);
        let mut encrypted = writer.encrypt(&original_data);
        encrypted.extend(writer.finalize());

        // encrypted_size関数が正しいかをチェック
        assert_eq!(
            encrypted_size(size as u64),
            encrypted.len() as u64,
            "encrypted_size mismatch for size {}",
            size
        );

        // decrypted_size関数が正しいかをチェック
        assert_eq!(
            decrypted_size(encrypted.len() as u64).unwrap(),
            size as u64,
            "decrypted_size mismatch for size {}",
            size
        );

        // 復号
        let parsed_header = FileHeader::parse(&encrypted).unwrap();
        let (mut reader, encrypted_range) =
            DecryptReader::new(&parsed_header, &key, 0..original_data.len() as u64);
        let encrypted_end = (encrypted_range.end as usize).min(encrypted.len());
        let decrypted = reader
            .decrypt(&encrypted[encrypted_range.start as usize..encrypted_end])
            .unwrap();
        let final_data = reader.finalize().unwrap();

        let mut result = decrypted;
        result.extend(final_data);

        // 最初に生成したデータに戻っているかをチェック
        assert_eq!(
            result, original_data,
            "roundtrip mismatch for size {}",
            size
        );
    }
}

#[test]
fn test_decrypt_rclone_file_with_salt() {
    // salt付きで暗号化されたテストファイルを読み込み
    let encrypted_data =
        fs::read("test/encrypted/697antanr2j8d1ps4kvfkkmspr4o0mefnhctasban58vpau65oqg")
            .expect("Failed to read test file");

    // 元ファイルを読み込み
    let original = fs::read("test/milky-way-nasa.jpg").expect("Failed to read original file");

    // パスワード "test" とsalt "testsalt" で鍵を導出
    let key = Key::new("test", "testsalt").unwrap();

    // ヘッダーをパース
    let header = FileHeader::parse(&encrypted_data).unwrap();

    // 復号
    let (mut reader, encrypted_range) = DecryptReader::new(&header, &key, 0..original.len() as u64);
    let encrypted_end = (encrypted_range.end as usize).min(encrypted_data.len());
    let decrypted = reader
        .decrypt(&encrypted_data[encrypted_range.start as usize..encrypted_end])
        .unwrap();
    let final_data = reader.finalize().unwrap();

    let mut result = decrypted;
    result.extend(final_data);

    // 元ファイルと比較
    assert_eq!(result, original);
}
