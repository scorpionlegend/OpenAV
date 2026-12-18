#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Exercises format identification plus every structural parser through
    // the public analyzer entry points.
    let _ = openav_analyzer::analyze(data, data.len() as u64);
    let _ = openav_analyzer::analyze_with_path(
        data,
        data.len() as u64,
        std::path::Path::new("sample.ps1"),
    );
});
