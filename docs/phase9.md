# Phase 9 - Advanced features (plan)

> **Status: planned.** Nothing in this document is implemented yet. Each
> milestone is finished only when its code compiles, its tests pass, and the
> documentation is updated - the same rule as every earlier phase.

Phase 9 collects the capabilities that go beyond the on-demand engine:
machine-learning-assisted detection, deeper static analysis, behavioral
observation, and finishing the on-access protection layer. The order below is
deliberate: each milestone is useful on its own and none may weaken the
guarantees the engine already makes (never execute scanned files, bounded
memory, advisory findings stay advisory unless explicitly enabled).

## Milestone 1 - Pluggable ML detector interface

Goal: let a machine-learning model participate in scanning through the
existing `Detector` trait without bundling a model or faking one.

- [ ] Define a `ModelDetector` wrapper with a stable feature-vector schema
      derived from existing analyzer facts (header fields, entropy, section
      permissions, script indicators).
- [ ] Feature-gate real model backends behind Cargo features; the default
      build contains no model and no inference dependency.
- [ ] Ship a tiny, fully-documented reference model (logistic regression over
      the feature vector) so the wiring is testable end to end.
- [ ] Guarantee: an absent or failing model degrades to "no findings", never
      to an error that aborts a scan.
- [ ] Tests: feature extraction is deterministic; the reference model scores
      known-good and known-bad fixtures in the expected direction; a broken
      model yields no detections and no panic.
- [ ] Exit criteria: `cargo test --workspace` passes with and without the
      model feature; ML findings carry `DetectorKind` provenance and an
      explanation of the top contributing features.

## Milestone 2 - Evaluation harness for detection quality

Goal: measure before tuning - no threshold or model change without numbers.

- [ ] A benchmark corpus layout: benign set (system binaries, source trees,
      random data) and malicious set (EICAR plus synthetic structural
      samples; no live malware in the repository).
- [ ] A `openav-eval` harness crate that runs the full pipeline over the
      corpus and reports true/false positives and negatives with per-rule
      attribution.
- [ ] Recorded baselines checked into the repository, refreshed only with a
      documented reason.
- [ ] Exit criteria: the harness reproduces the Phase 8 baseline (zero false
      positives on 1,295 benign files) and flags any regression in CI.

## Milestone 3 - Deeper static analysis (safe "sandboxing")

"Sandboxing" here means strict resource isolation of *analysis*, never
execution. Scanned files are still never run.

- [ ] A per-file analysis budget: CPU-time cap, memory cap, and maximum
      number of archive members visited, enforced by the analyzer.
- [ ] Recursive archive inspection with a depth limit and cycle protection.
- [ ] Static script deobfuscation: decode common encodings (base64, hex,
      char-code concatenation) with a bounded output size, feeding the
      existing script indicators.
- [ ] Tests: pathological inputs (zip bombs, deeply nested archives, huge
      scripts) terminate within the budget and return a clean error instead
      of exhausting resources.

## Milestone 4 - Behavioral observation mode

Goal: richer process observation without turning advisory findings into
automatic blocking by default.

- [ ] Record a bounded timeline per process (spawn time, executable,
      command line, parent) instead of only polling snapshots.
- [ ] New rules driven by timeline facts (rapid respawn, dropped-and-run in
      temp, interpreter chain), each with unit tests on synthetic input.
- [ ] Keep enforcement opt-in: `BehaviorEnforcementMode::Advisory` remains
      the default.

## Milestone 5 - On-access protection completion

Goal: make the protection crate actually enforce, per platform, instead of
design-only.

- [ ] Windows: real WFP / minifilter integration or a documented, tested
      ReadDirectoryChangesW-based enforcement path.
- [ ] Linux: fanotify permission events (requires CAP_SYS_ADMIN), with a
      graceful fallback to inotify.
- [ ] macOS: FSEvents-based enforcement path.
- [ ] Integration: protection events feed the behavioral engine and the
      quarantine vault through a single dispatcher.
- [ ] Exit criteria: on each platform, a test file is blocked/quarantined
      before execution in an automated test where the OS permits it, and the
      limitations are documented where it does not.

## Milestone 6 - Release engineering

- [ ] Criterion benchmarks for hashing, signature lookup, analyzer, and
      heuristics, tracked over time.
- [ ] Cross-platform release builds (Windows, Linux, macOS) with checksums
      and signed artifacts.
- [ ] Versioned docs published with each release.

## Non-goals

- Executing scanned files, even in a "sandbox".
- Shipping any model that cannot be reproduced from this repository.
- Automatic blocking based on heuristic or ML findings alone.
- Claiming production antivirus readiness: the development-preview notice
  stays until the on-access milestones are tested across platforms.

## Risks

| Risk | Mitigation |
| --- | --- |
| ML models become opaque or unreproducible | Reference model + documented features; no black-box binaries |
| Analysis budgets break legitimate large archives | Explicit limits, configurable, with clear errors |
| Kernel enforcement needs elevated privileges | Graceful fallback paths plus documented requirements |
| False-positive regressions from new rules | The Milestone 2 harness gates every change |
