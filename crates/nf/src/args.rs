//! Minimal argv parser shared by every nf command — parity of apps/cli/src/args.ts.
//! Supports `--flag value`, `--flag=value`, boolean flags and repeatable flags.

pub struct ParsedArgs {
    pub positional: Vec<String>,
    /// flag name (without leading dashes) -> collected values, insertion order
    pub flags: Vec<(String, Vec<String>)>,
    /// raw arguments appearing after `--` (forwarded to child runtimes)
    pub extra: Vec<String>,
}

/// Boolean-flag set (apps/cli/src/args.ts + origin/main extension:
/// help, yes, reconfigure, startup, no-startup, no-cross-seed, uninstall).
pub const BOOLEAN_FLAGS: &[&str] = &[
    "json",
    "force",
    "check",
    "private",
    "resume",
    "dataset",
    "no-default-trackers",
    "no-hf-webseed",
    "no-p2p",
    "no-dht",
    "seed",
    "all",
    "publish",
    "dry-run",
    "with-health",
    "scrape",
    "auto",
    "daemon",
    "chat",
    // origin/main (aa0eaf6) extension:
    "help",
    "yes",
    "reconfigure",
    "startup",
    "no-startup",
    "no-cross-seed",
    "uninstall",
    "no-upstream",
    "ui",
    "no-open",
    "hf",
    "zlib",
    "show",
    "reveal",
];

pub fn parse_args(argv: &[String]) -> ParsedArgs {
    let mut positional: Vec<String> = Vec::new();
    let mut flags: Vec<(String, Vec<String>)> = Vec::new();
    let mut extra: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < argv.len() {
        let tok = &argv[i];
        if tok == "--" {
            extra.extend(argv[i + 1..].iter().cloned());
            break;
        }
        if let Some(rest) = tok.strip_prefix("--") {
            if let Some(eq) = rest.find('=') {
                push(&mut flags, rest[..eq].to_string(), rest[eq + 1..].to_string());
                i += 1;
                continue;
            }
            if BOOLEAN_FLAGS.contains(&rest) {
                push(&mut flags, rest.to_string(), "true".to_string());
                i += 1;
                continue;
            }
            match argv.get(i + 1) {
                None => push(&mut flags, rest.to_string(), "true".to_string()),
                Some(val) if val.starts_with("--") => {
                    push(&mut flags, rest.to_string(), "true".to_string())
                }
                Some(val) => {
                    push(&mut flags, rest.to_string(), val.clone());
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        positional.push(tok.clone());
        i += 1;
    }
    ParsedArgs {
        positional,
        flags,
        extra,
    }
}

fn push(flags: &mut Vec<(String, Vec<String>)>, name: String, value: String) {
    for (n, vals) in flags.iter_mut() {
        if *n == name {
            vals.push(value);
            return;
        }
    }
    flags.push((name, vec![value]));
}

/// First value for a flag, or None.
pub fn flag(args: &ParsedArgs, name: &str) -> Option<String> {
    args.flags
        .iter()
        .find(|(n, _)| n == name)
        .and_then(|(_, vals)| vals.first())
        .cloned()
}

/// All values for a repeatable flag.
pub fn flag_all(args: &ParsedArgs, name: &str) -> Vec<String> {
    args.flags
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, vals)| vals.clone())
        .unwrap_or_default()
}

/// Comma-separated `--relays a,ws://b` (also accepts repeated --relay/--relays).
pub fn relay_list(args: &ParsedArgs) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in ["relay", "relays"] {
        for v in flag_all(args, name) {
            for part in v.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
    out
}

/// Boolean flag present (`--name` or `--name=true`; `--name=false` counts as absent).
pub fn has_flag(args: &ParsedArgs, name: &str) -> bool {
    match args.flags.iter().find(|(n, _)| n == name) {
        Some((_, vals)) => vals.last().map(|v| v != "false").unwrap_or(false),
        None => false,
    }
}

/// True when the flag was given at all (parity of `args.flags.get(name) !== undefined`).
pub fn has_flag_entry(args: &ParsedArgs, name: &str) -> bool {
    args.flags.iter().any(|(n, _)| n == name)
}