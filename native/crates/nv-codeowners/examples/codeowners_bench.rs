//! Timing for one workload: `codeowners_bench WORKLOAD.json REPETITIONS`.
//!
//! The workload is `{"text": "…", "paths": […]}`, written by
//! `native/differential/codeowners-bench.cjs`, which times the TypeScript
//! reference on the same file. Prints one JSON line: the parse and match
//! times of every repetition in microseconds, the rule and owned-path counts,
//! and the process's peak resident memory.

use std::io::{self, Write};
use std::time::Instant;

use nv_codeowners::{owners_of, parse};
use serde_json::{Value, json};

fn peak_resident_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn micros(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let file = args
        .next()
        .ok_or("usage: codeowners_bench WORKLOAD.json REPETITIONS")?;
    let repetitions: usize = args.next().unwrap_or_else(|| "5".to_owned()).parse()?;
    let workload: Value = serde_json::from_str(&std::fs::read_to_string(file)?)?;
    let text = workload
        .get("text")
        .and_then(Value::as_str)
        .ok_or("no text")?;
    let paths: Vec<&str> = workload
        .get("paths")
        .and_then(Value::as_array)
        .ok_or("no paths")?
        .iter()
        .filter_map(Value::as_str)
        .collect();

    let mut parse_us = Vec::with_capacity(repetitions);
    let mut match_us = Vec::with_capacity(repetitions);
    let mut rules_count = 0;
    let mut owned = 0;
    for _ in 0..repetitions {
        let started = Instant::now();
        let rules = parse(text)?;
        parse_us.push(micros(started));
        let started = Instant::now();
        owned = paths
            .iter()
            .filter(|target| !owners_of(&rules, target).is_empty())
            .count();
        match_us.push(micros(started));
        rules_count = rules.len();
    }
    let report = json!({
        "rules": rules_count,
        "paths": paths.len(),
        "owned": owned,
        "parseMicros": parse_us,
        "matchMicros": match_us,
        "peakResidentKib": peak_resident_kib(),
    });
    let mut out = io::stdout().lock();
    writeln!(out, "{report}")?;
    Ok(())
}
