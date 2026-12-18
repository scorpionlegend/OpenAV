#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let pattern = String::from_utf8_lossy(data).into_owned();
    if let Ok(set) =
        openav_scanner::exclusion::ExclusionSet::new(std::slice::from_ref(&pattern))
    {
        let _ = set.is_excluded(Path::new("C:/Windows/System32/sample.exe"));
        let _ = set.is_excluded(Path::new("home/user/downloads/sample.zip"));
    }
});
