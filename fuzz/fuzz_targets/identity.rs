#![no_main]
libfuzzer_sys::fuzz_target!(|bytes: &[u8]| traffic_guard::cluster::owner::exercise_decoder(bytes));
