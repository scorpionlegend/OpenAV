//! Command-line entry point for the evaluation harness.
//!
//! Exit codes: 0 when every sample is classified correctly, 1 when there is
//! at least one false positive or false negative, 2 on usage or I/O errors.

use std::path::PathBuf;
use std::process::ExitCode;

use openav_eval::{Manifest, default_corpus_dir, run};

fn main() -> ExitCode {
    let mut corpus: Option<PathBuf> = None;
    let mut json = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--corpus" => match args.next() {
                Some(value) => corpus = Some(PathBuf::from(value)),
                None => {
                    eprintln!("--corpus needs a path");
                    return ExitCode::from(2);
                }
            },
            "--json" => json = true,
            "-h" | "--help" => {
                println!(
                    "openav-eval: detection-quality harness\n\nUsage: openav-eval [--corpus <dir>] [--json]\n\nDefaults to eval/corpus from the workspace."
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument {other:?}");
                return ExitCode::from(2);
            }
        }
    }

    let corpus = corpus.unwrap_or_else(default_corpus_dir);
    let manifest_text = match std::fs::read_to_string(corpus.join("manifest.toml")) {
        Ok(text) => text,
        Err(error) => {
            eprintln!(
                "cannot read {}: {error}",
                corpus.join("manifest.toml").display()
            );
            return ExitCode::from(2);
        }
    };
    let manifest = match Manifest::parse(&manifest_text) {
        Ok(manifest) => manifest,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let report = match run(&corpus, &manifest) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };

    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(error) => {
                eprintln!("cannot serialize report: {error}");
                return ExitCode::from(2);
            }
        }
    } else {
        print!("{}", report.to_text());
    }

    if report.has_errors() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
