//! nonce操作

use super::constants::ENCRYPTED_FILE_NONCE_SIZE;

/// nonceを1インクリメントする
pub fn increment_nonce(nonce: &mut [u8; ENCRYPTED_FILE_NONCE_SIZE]) {
    for byte in nonce.iter_mut() {
        let (new_val, overflow) = byte.overflowing_add(1);
        *byte = new_val;
        if !overflow {
            break;
        }
    }
}

/// nonceに値を加算する
pub fn add_to_nonce(nonce: &mut [u8; ENCRYPTED_FILE_NONCE_SIZE], mut value: u64) {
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
