//! Deterministic mutation cases for the in-process protocol regression suite.
//! Each run starts from synthetic examples. No network or external inputs.
pub fn cases(seeds: &[&[u8]], mut check: impl FnMut(&[u8])) {
    let iterations = std::env::var("MINIMAIL_CASES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(256)
        .clamp(1, 100_000);
    let mut state = 0x43ae26b1u32;
    let mut random = || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state as usize
    };
    for seed in seeds {
        check(seed);
    }
    for i in 0..iterations {
        let mut bytes = seeds[i % seeds.len()].to_vec();
        for _ in 0..=random() % 5 {
            let pos = random() % (bytes.len() + 1);
            let byte = random() as u8;
            match random() % 6 {
                0 => bytes.truncate(pos),
                1 if pos < bytes.len() => bytes[pos] = byte,
                2 if pos < bytes.len() => {
                    bytes.remove(pos);
                }
                3 => bytes.extend_from_slice(b"\r\n"),
                4 => {
                    bytes.splice(pos..pos, std::iter::repeat_n(byte, random() % 512));
                }
                _ => bytes.insert(pos, byte),
            }
        }
        check(&bytes);
    }
}
