//! Zero-friction Lab Claim (`nf claim <org>`) — generates or loads a local
//! Publisher Key at `~/.config/nostrface/publisher.key` (chmod 0600) and
//! prints the Lab ID + exact Hugging Face README verification snippet without
//! exposing `nsec` or requiring browser wallet extensions.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::args::{flag, has_flag, ParsedArgs};
use crate::bech32::{decode_secret_key, encode_npub, encode_nsec};
use crate::cli::Res;
use crate::util::write_json_pretty;

const DEFAULT_KEY_NAME: &str = "publisher.key";
const HF_HOST: &str = "huggingface.co";
const NF_HOST: &str = "nostrface.co";

fn is_valid_seg(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_space(s: &str) -> bool {
    let mut parts = s.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(a), Some(b), None) => is_valid_seg(a) && is_valid_seg(b),
        _ => false,
    }
}

pub fn resolve_publisher_key_path(explicit: Option<&str>) -> Res<PathBuf> {
    if let Some(p) = explicit {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Ok(cfg) = std::env::var("NF_CONFIG_DIR") {
        let trimmed = cfg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join(DEFAULT_KEY_NAME));
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| "claim: could not determine home directory; pass --key-file <path>".to_string())?;
    let trimmed = home.trim();
    if trimmed.is_empty() {
        return Err("claim: could not determine home directory; pass --key-file <path>".into());
    }
    Ok(PathBuf::from(trimmed)
        .join(".config")
        .join("nostrface")
        .join(DEFAULT_KEY_NAME))
}

pub fn load_or_create_publisher_key(key_path: &Path) -> Res<([u8; 32], bool)> {
    if key_path.exists() {
        let raw = fs::read_to_string(key_path)
            .map_err(|e| format!("claim: read publisher key {}: {e}", key_path.display()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!("claim: publisher key file {} is empty", key_path.display()).into());
        }
        let sk = decode_secret_key(trimmed)
            .map_err(|e| format!("claim: invalid publisher key in {}: {e}", key_path.display()))?;
        return Ok((sk, false));
    }

    let sk = nf_core::event::generate_secret_key()
        .map_err(|e| format!("claim: generate publisher key: {e}"))?;
    let encoded = encode_nsec(&sk);
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("claim: create config dir {}: {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    fs::write(key_path, format!("{encoded}\n"))
        .map_err(|e| format!("claim: write publisher key {}: {e}", key_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("claim: chmod 0600 {}: {e}", key_path.display()))?;
    }
    Ok((sk, true))
}

pub fn build_claim_snippets(org: &str, space: Option<&str>, lab_id: &str) -> (String, String, String) {
    let (badge, verify_url) = match space {
        Some(sp) if !sp.is_empty() => (
            format!(
                "[![Verified on NostrFace](https://{NF_HOST}/badge/spaces/{sp}.svg?npub={lab_id})](https://{NF_HOST}/spaces)"
            ),
            format!("https://{HF_HOST}/spaces/{sp}/raw/main/README.md"),
        ),
        _ => (
            format!(
                "[![Verified on NostrFace](https://{NF_HOST}/badge/org/{org}.svg?npub={lab_id})](https://{NF_HOST}/search?org={org})"
            ),
            format!("https://{HF_HOST}/{org}/README/raw/main/README.md"),
        ),
    };
    let comment = format!("<!-- nostrface: {lab_id} -->");
    (badge, comment, verify_url)
}

fn check_upstream_claim_readme(verify_url: &str, lab_id: &str) -> Res<bool> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(12)))
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut resp = agent
        .get(verify_url)
        .header("User-Agent", crate::update::USER_AGENT)
        .call()
        .map_err(|e| format!("claim: verify failed: {e}"))?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Ok(false);
    }
    if !(200..300).contains(&status) {
        return Err(format!("claim: verify failed: HTTP {status} from {verify_url}").into());
    }
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("claim: read upstream README: {e}"))?;
    Ok(body.to_lowercase().contains(&lab_id.to_lowercase()))
}

pub fn run_claim(args: &ParsedArgs, out: &mut dyn Write) -> Res<i32> {
    let raw_target = match args.positional.first() {
        Some(s) if !s.trim().is_empty() => s.trim().trim_matches('/'),
        _ => {
            return Err(
                "claim: usage: nf claim <org> [--space <org/space>] [--key-file <path>] [--verify]"
                    .into(),
            )
        }
    };

    let mut space = flag(args, "space")
        .map(|s| s.trim().trim_matches('/').to_string())
        .filter(|s| !s.is_empty());
    let org = if raw_target.contains('/') && space.is_none() {
        space = Some(raw_target.to_string());
        raw_target.split('/').next().unwrap_or("")
    } else {
        raw_target
    };

    if !is_valid_seg(org) {
        return Err(format!("claim: invalid organization name \"{org}\"").into());
    }
    if let Some(ref sp) = space {
        if !is_valid_space(sp) {
            return Err(format!("claim: invalid --space \"{sp}\" (expected <org>/<space>)").into());
        }
    }

    let key_path = resolve_publisher_key_path(flag(args, "key-file").as_deref())?;
    let (sk, created) = load_or_create_publisher_key(&key_path)?;
    let pk_hex = nf_core::event::pubkey_from_secret(&sk);
    let lab_id = encode_npub(&pk_hex).map_err(|e| format!("claim: encode Lab ID: {e}"))?;

    let (badge, comment, verify_url) = build_claim_snippets(org, space.as_deref(), &lab_id);

    let verified = if has_flag(args, "verify") {
        Some(check_upstream_claim_readme(&verify_url, &lab_id)?)
    } else {
        None
    };

    let status_line = if created {
        "Generated new Publisher Key"
    } else {
        "Loaded existing Publisher Key"
    };
    eprintln!("{status_line}: {}", key_path.display());
    eprintln!("Lab ID: {lab_id}");
    eprintln!("\nPaste either line into your Hugging Face README.md:");
    eprintln!("  {badge}");
    eprintln!("  {comment}");
    if let Some(v) = verified {
        if v {
            eprintln!("\nVerified: Lab ID found at {verify_url}");
        } else {
            eprintln!("\nNot yet verified: Lab ID not found at {verify_url}");
        }
    }

    let mut payload = json!({
        "ok": true,
        "org": org,
        "labId": lab_id,
        "pubkeyHex": pk_hex,
        "keyPath": key_path.display().to_string(),
        "created": created,
        "readmeBadge": badge,
        "readmeComment": comment,
        "verifyUrl": verify_url,
        "nextSteps": [
            "Paste the readmeBadge (or readmeComment) line into your Hugging Face README.md.",
            format!("Run `nf claim {org} --verify` to confirm NostrFace sees your Lab ID."),
        ],
    });
    if let Some(ref sp) = space {
        payload["space"] = json!(sp);
    }
    if let Some(v) = verified {
        payload["verified"] = json!(v);
    }

    write_json_pretty(out, &payload);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::parse_args;

    #[test]
    fn claim_creates_and_reuses_publisher_key() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nf-claim-test-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let key_path = dir.join("publisher.key");
        let argv = vec![
            "OpenEvals".to_string(),
            "--space".to_string(),
            "OpenEvals/local-llm-leaderboard".to_string(),
            "--key-file".to_string(),
            key_path.display().to_string(),
        ];
        let parsed = parse_args(&argv);

        let mut out1 = Vec::new();
        let code1 = run_claim(&parsed, &mut out1).expect("first claim");
        assert_eq!(code1, 0);
        let v1: serde_json::Value = serde_json::from_slice(&out1).expect("json1");
        assert_eq!(v1["ok"], true);
        assert_eq!(v1["created"], true);
        assert_eq!(v1["org"], "OpenEvals");
        assert_eq!(v1["space"], "OpenEvals/local-llm-leaderboard");
        let lab_id = v1["labId"].as_str().expect("labId");
        assert!(lab_id.starts_with("npub1"));
        assert!(v1["readmeBadge"]
            .as_str()
            .unwrap()
            .contains(&format!("?npub={lab_id}")));
        assert!(v1["readmeComment"]
            .as_str()
            .unwrap()
            .contains(&format!("<!-- nostrface: {lab_id} -->")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Second run reuses the exact same Publisher Key & Lab ID
        let mut out2 = Vec::new();
        let code2 = run_claim(&parsed, &mut out2).expect("second claim");
        assert_eq!(code2, 0);
        let v2: serde_json::Value = serde_json::from_slice(&out2).expect("json2");
        assert_eq!(v2["created"], false);
        assert_eq!(v2["labId"], v1["labId"]);
        assert_eq!(v2["pubkeyHex"], v1["pubkeyHex"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
