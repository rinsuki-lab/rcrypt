use crate::Key;

#[test]
fn test_key_derivation() {
    // パスワード "test" で鍵を導出
    let key = Key::new("test", "").unwrap();
    // 鍵が空でないことを確認
    assert!(key.data_key.iter().any(|&b| b != 0));
}
