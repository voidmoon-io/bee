//! `bee auth` — credentials for the forge tools (`gh_*`, `linear_*`).
//!
//! - `bee auth github` shows where the GitHub credential comes from (bee stores none of its own:
//!   it reuses `GH_TOKEN`/`GITHUB_TOKEN` or the gh CLI's login).
//! - `bee auth linear` saves a Linear personal API key to `$XDG_STATE_HOME/bee/auth/linear-api-key`
//!   (0600), read from the terminal without echo or from piped stdin, after checking it against
//!   api.linear.app. `--status` and `--remove` report and delete it.
//!
//! Never prints a credential.

use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;

use clap::{Args, Subcommand};

use bee::forge::{creds, ApiBody, ApiRequest, Service, WorkerRequest, WorkerResponse};

use crate::app::session::{EX_SOFTWARE, EX_USAGE};

#[derive(Args, Debug)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub service: AuthService,
}

#[derive(Subcommand, Debug)]
pub enum AuthService {
    /// Show where the gh_* tools get their GitHub credential.
    Github,
    /// Save, check, or remove the Linear personal API key the linear_* tools use.
    Linear {
        /// Show where the key comes from and check it, without changing anything.
        #[arg(long, conflicts_with = "remove")]
        status: bool,
        /// Delete the saved key.
        #[arg(long)]
        remove: bool,
    },
}

pub fn main(args: AuthArgs) -> ExitCode {
    if let Err(e) = bee::set_non_dumpable() {
        eprintln!("bee auth: warning: could not set non-dumpable: {e}");
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("bee auth: runtime: {e}");
            return ExitCode::from(EX_SOFTWARE);
        }
    };
    match args.service {
        AuthService::Github => rt.block_on(github_status()),
        AuthService::Linear { status: true, .. } => rt.block_on(linear_status()),
        AuthService::Linear { remove: true, .. } => linear_remove(),
        AuthService::Linear { .. } => rt.block_on(linear_save()),
    }
}

/// Run one API call through this binary's own `forge-worker`, the same path the tools use.
async fn call(req: WorkerRequest) -> Result<bee::forge::ApiResponse, String> {
    use tokio::io::AsyncWriteExt;
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate bee: {e}"))?;
    let mut child = tokio::process::Command::new(exe)
        .arg("forge-worker")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run forge-worker: {e}"))?;
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    stdin.write_all(&body).await.map_err(|e| e.to_string())?;
    drop(stdin);
    let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let parsed: WorkerResponse = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    parsed
        .responses
        .into_iter()
        .next()
        .ok_or_else(|| "no response".into())
}

async fn github_status() -> ExitCode {
    let found = match creds::github().await {
        Ok(f) => f,
        Err(e) => {
            eprintln!("bee auth github: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    let req = WorkerRequest {
        github: Some(found.credential),
        linear: None,
        calls: vec![ApiRequest::get(Service::Github, "/user")],
        timeout_secs: Some(15),
    };
    match call(req).await {
        Ok(r) if r.is_success() => {
            let login = r
                .json()
                .and_then(|v| v.get("login"))
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            println!(
                "github: signed in as {login} (credential from {})",
                found.source.describe()
            );
            if let Some(s) = r.scopes {
                println!("scopes: {s}");
            }
            ExitCode::SUCCESS
        }
        Ok(r) => {
            eprintln!(
                "bee auth github: GitHub rejected the credential from {} ({})",
                found.source.describe(),
                r.status
            );
            ExitCode::from(EX_USAGE)
        }
        Err(e) => {
            eprintln!("bee auth github: {e}");
            ExitCode::from(EX_SOFTWARE)
        }
    }
}

/// `Ok(name)` when Linear accepts `cred`.
async fn linear_check(cred: bee::forge::Credential) -> Result<String, String> {
    let req = WorkerRequest {
        github: None,
        linear: Some(cred),
        calls: vec![ApiRequest::post_json(
            Service::Linear,
            "/graphql",
            serde_json::json!({ "query": "query BeeViewer { viewer { name email } organization { name } }" }),
        )],
        timeout_secs: Some(15),
    };
    let r = call(req).await?;
    let body = match &r.body {
        ApiBody::Json(v) => v.clone(),
        _ => serde_json::Value::Null,
    };
    if !r.is_success() || body.get("errors").is_some() {
        return Err(format!("Linear rejected the key ({})", r.status));
    }
    let name = body
        .pointer("/data/viewer/name")
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    let org = body
        .pointer("/data/organization/name")
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    Ok(format!("{name} in {org}"))
}

async fn linear_status() -> ExitCode {
    let found = match creds::linear() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("bee auth linear: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    match linear_check(found.credential).await {
        Ok(who) => {
            println!(
                "linear: signed in as {who} (key from {})",
                found.source.describe()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!(
                "bee auth linear: {e} — key from {}. {}",
                found.source.describe(),
                creds::LINEAR_HINT
            );
            ExitCode::from(EX_USAGE)
        }
    }
}

fn linear_remove() -> ExitCode {
    let Some(path) = creds::linear_key_path() else {
        eprintln!(
            "bee auth linear: cannot locate the state directory (set XDG_STATE_HOME or HOME)"
        );
        return ExitCode::from(EX_USAGE);
    };
    match std::fs::remove_file(&path) {
        Ok(()) => {
            println!("removed {}", path.display());
            ExitCode::SUCCESS
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("no saved key at {}", path.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("bee auth linear: removing {}: {e}", path.display());
            ExitCode::from(EX_SOFTWARE)
        }
    }
}

/// Read one line from the terminal with echo off, or from piped stdin.
fn read_secret(prompt: &str) -> std::io::Result<String> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;
        return Ok(line.trim().to_string());
    }
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let fd = libc::STDIN_FILENO;
    // SAFETY: a zeroed termios is a valid out-parameter for tcgetattr on a terminal fd.
    let mut term: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: fd is a terminal (checked above); term is a valid pointer.
    let have = unsafe { libc::tcgetattr(fd, &mut term) } == 0;
    let saved = term;
    if have {
        term.c_lflag &= !libc::ECHO;
        // SAFETY: restoring/setting attributes on the same terminal fd.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) };
    }
    let mut line = String::new();
    let res = stdin.lock().read_line(&mut line);
    if have {
        // SAFETY: as above.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &saved) };
    }
    eprintln!();
    res.map(|_| line.trim().to_string())
}

async fn linear_save() -> ExitCode {
    let Some(path) = creds::linear_key_path() else {
        eprintln!(
            "bee auth linear: cannot locate the state directory (set XDG_STATE_HOME or HOME)"
        );
        return ExitCode::from(EX_USAGE);
    };
    eprintln!(
        "Create a personal API key in Linear: Settings → Security & access → Personal API keys."
    );
    let key = match read_secret("Paste the key (input hidden): ") {
        Ok(k) if !k.is_empty() => k,
        Ok(_) => {
            eprintln!("bee auth linear: no key entered");
            return ExitCode::from(EX_USAGE);
        }
        Err(e) => {
            eprintln!("bee auth linear: reading the key: {e}");
            return ExitCode::from(EX_SOFTWARE);
        }
    };
    if key.contains(char::is_whitespace) {
        eprintln!("bee auth linear: that does not look like a key (it contains whitespace)");
        return ExitCode::from(EX_USAGE);
    }
    let cred = bee::forge::Credential {
        scheme: if key.starts_with("lin_api_") {
            bee::forge::AuthScheme::Raw
        } else {
            bee::forge::AuthScheme::Bearer
        },
        secret: key.clone(),
    };
    let who = match linear_check(cred).await {
        Ok(w) => w,
        Err(e) => {
            eprintln!("bee auth linear: {e}; nothing saved");
            return ExitCode::from(EX_USAGE);
        }
    };
    if let Err(e) = creds::save_linear_key(&path, &key) {
        eprintln!("bee auth linear: {e}");
        return ExitCode::from(EX_SOFTWARE);
    }
    println!(
        "linear: signed in as {who}; key saved to {} (0600)",
        path.display()
    );
    if std::env::var("LINEAR_API_KEY").is_ok_and(|v| !v.trim().is_empty()) {
        println!("note: LINEAR_API_KEY is set in this environment and takes precedence over the saved key");
    }
    ExitCode::SUCCESS
}
