#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| minimaild::fuzzing::auth_plain(data));
