/// Bytes as text.
pub fn hex(b: &[u8]) -> String {
    b.iter().flat_map(|x| [x >> 4, x & 15]).map(|digit| char::from(b"0123456789abcdef"[usize::from(digit)])).collect()
}

/// Text as bytes.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| char::from(c).to_digit(16);
    let pairs = s.as_bytes().chunks(2);
    pairs.map(|p| if let [a, b] = p { Some((digit(*a)? * 16 + digit(*b)?) as u8) } else { None }).collect()
}
