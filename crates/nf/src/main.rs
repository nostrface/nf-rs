fn has_proxy_arg(argv: &[String]) -> bool {
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        if arg == "--nostr-proxy" || arg.starts_with("--nostr-proxy=") {
            return true;
        }
    }
    false
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if !nf::usage::is_help_invocation(&argv) && !has_proxy_arg(&argv) {
        if let Some(cmd) = argv.first().map(|s| s.as_str()) {
            if !matches!(cmd, "upgrade" | "update" | "version" | "--version" | "-V") {
                nf::update::check_passive(nf::update::VERSION, nf::update::FLAVOR);
            }
        }
    }
    std::process::exit(nf::cli::run(argv));
}