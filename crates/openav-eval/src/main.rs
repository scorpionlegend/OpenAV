//! Command-line entry point for the evaluation harness.
//!
//! Exit codes: 0 when every sample is classified correctly (and no baseline
//! regression was found), 1 on a misclassification or baseline regression,
//! 2 on usage or I/O errors.

use std::path::PathBuf;
use std::process::ExitCode;

use openav_eval::{Baseline, Manifest, default_corpus_dir, run};

fn main() -> ExitCode {
    let mut corpus: Option<PathBuf> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut record_path: Option<PathBuf> = None;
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
            "--baseline" => match args.next() {
                Some(value) => baseline_path = Some(PathBuf::from(value)),
                None => {
                    eprintln!("--baseline needs a path");
                    return ExitCode::from(2);
                }
            },
            "--record-baseline" => match args.next() {
                Some(value) => record_path = Some(PathBuf::from(value)),
                None => {
                    eprintln!("--record-baseline needs a path");
                    return ExitCode::from(2);
                }
            },
            "--json" => json = true,
            "-h" | "--help" => {
                println!(
                    "openav-eval: detection-quality harness\n\nUsage: openav-eval [--corpus <dir>] [--baseline <file>] [--record-baseline <file>] [--json]\n\nDefaults to eval/corpus from the workspace. --baseline gates against regressions; --record-baseline writes the current report."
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

    if let Some(path) = record_path {
        let baseline = Baseline::from_report(&report);
        let text = match baseline.to_json() {
            Ok(text) => text,
            Err(error) => {
                eprintln!("cannot serialize baseline: {error}");
                return ExitCode::from(2);
            }
        };
        if let Err(error) = std::fs::write(&path, text + "\n") {
            eprintln!("cannot write {}: {error}", path.display());
            return ExitCode::from(2);
        }
        println!("recorded baseline in {}", path.display());
    }

    if let Some(path) = baseline_path {
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                eprintln!("cannot read {}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        let baseline = match Baseline::parse(&text) {
            Ok(baseline) => baseline,
            Err(error) => {
                eprintln!("{error}");
                return ExitCode::from(2);
            }
        };
        let regressions = baseline.regressions(&report);
        if !regressions.is_empty() {
            eprintln!("regressions against {}:", path.display());
            for regression in regressions {
                eprintln!("  - {regression}");
            }
            return ExitCode::FAILURE;
        }
        println!("no regressions against {}", path.display());
    }

    if report.has_errors() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
