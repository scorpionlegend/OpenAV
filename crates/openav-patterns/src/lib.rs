//! Byte-pattern rule engine for OpenAV.
//!
//! Rules are TOML documents with hex patterns (wildcards allowed) and ASCII
//! strings. Every rule matches against the bounded header the scanner already
//! provides, so patterns cost no extra file reads and never force the whole
//! file into memory.
//!
//! Example:
//!
//! ```toml
//! [[rule]]
//! id = "example"
//! name = "Example.Pattern"
//! severity = "high"
//! classification = "malware"
//! source = "internal"
//! license = "mit"
//! hex = ["4d 5a ?? 00"]
//! ascii = ["CreateRemoteThread"]
//! ```
//!
//! Within a rule, `hex` and `ascii` are each OR-lists, and the two groups are
//! AND-ed: at least one hex pattern (if any are listed) and at least one ASCII
//! string (if any are listed) must match.

pub mod detector;
pub mod matcher;
pub mod rules;

pub use detector::PatternDetector;
pub use matcher::BytePattern;
pub use rules::{PatternRule, PatternRuleSet};
