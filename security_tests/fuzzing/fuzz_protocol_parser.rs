#![no_main]

use libfuzzer_sys::fuzz_target;
use rde_security_tests::fixtures::ManagementCommand;

// Module 4: Fuzz externally exposed management protocol parser.
// Run via: `cd security_tests/fuzzing && cargo +nightly fuzz run fuzz_protocol_parser`
fuzz_target!(|data: &[u8]| {
    if let Ok(cmd) = ManagementCommand::parse_untrusted_json(data) {
        // Canonical serialization of any accepted command must never panic.
        let _ = cmd.canonical_payload();
    }
});
