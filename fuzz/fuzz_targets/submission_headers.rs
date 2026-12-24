#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| minimaild::fuzzing::headers(data));
