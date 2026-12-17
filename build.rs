use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if output.status.success() {
        String::from_utf8(output.stdout)
            .ok()
            .map(|s| s.trim().to_owned())
    } else {
        None
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=NTFS_RECOVER_REVISION");
    let mut refs = vec!["HEAD".to_owned(), "packed-refs".to_owned()];
    refs.extend(git(&["symbolic-ref", "-q", "HEAD"]));
    for reference in refs {
        if let Some(path) = git(&["rev-parse", "--git-path", &reference]) {
            let path = Path::new(&path);
            // A commit can create a loose branch ref after its previous value
            // was packed. In that case Cargo must watch the parent directory.
            if reference == "packed-refs" && !path.exists() {
                continue;
            }
            if let Some(existing) = path.ancestors().find(|candidate| candidate.exists()) {
                println!("cargo:rerun-if-changed={}", existing.display());
            }
        }
    }
    let revision = std::env::var("NTFS_RECOVER_REVISION")
        .ok()
        .or_else(|| git(&["rev-parse", "HEAD"]))
        .filter(|value| {
            (7..=64).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=NTFS_RECOVER_REVISION={revision}");
}
