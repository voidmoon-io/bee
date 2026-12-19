//! 019-http-intercept US1 (T031–T033) — the proxy refuses what is out of scope, unauthenticated,
//! mis-named or drifted, and fails closed when it dies.
//!
//! The real `bee proxy-worker` binary runs in **advisory** mode (no kernel scope; the host tier has
//! no BPF-LSM), driven by the real harness side, against the in-repo `vuln_target` fixture. The kernel
//! half of every guarantee — tool children reach only the proxy, the proxy reaches only the targets —
//! is the VM tier (`http-*` cases in `test/vm/remote-matrix.sh`).

use crate::vuln_target;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bee::intercept::control::{OriginKind, ProxyEventKind, RawTarget, WireCtx};
use bee::intercept::sidecar::{
    Admit, AdmitOutcome, Enforcement, HarnessResolver, InterceptError, Interceptor,
    InterceptorConfig,
};
use bee_core::compiler::HttpScope;
use bee_core::{CompileError, ExecIdentity, Policy, Resolver};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// ── harness ──────────────────────────────────────────────────────────────────────────────────────

struct Names(HashMap<String, Vec<IpAddr>>);

impl Resolver for Names {
    fn project_root(&self) -> &str {
        "/nonexistent/project"
    }
    fn home(&self) -> &str {
        "/nonexistent/home"
    }
    fn resolve_exec(&self, n: &str) -> Result<PathBuf, CompileError> {
        Ok(PathBuf::from(n))
    }
    fn resolve_exec_identity(&self, _: &Path) -> Result<ExecIdentity, CompileError> {
        unreachable!()
    }
    fn resolve_host(&self, h: &str) -> Result<Vec<IpAddr>, CompileError> {
        if let Ok(ip) = h.parse() {
            return Ok(vec![ip]);
        }
        self.0
            .get(h)
            .cloned()
            .ok_or_else(|| CompileError::UnresolvableHost(h.into(), "unknown".into()))
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Compile a `[policy.http]` body against fixed names.
fn scope(body: &str, names: &[(&str, &str)]) -> HttpScope {
    let p = Policy::from_toml(&format!("[policy]\nname = \"t\"\n[policy.http]\n{body}\n")).unwrap();
    let n = Names(
        names
            .iter()
            .map(|(h, a)| (h.to_string(), vec![ip(a)]))
            .collect(),
    );
    p.compile_http(&n, Path::new("/bin/true"))
        .unwrap()
        .unwrap()
        .http_scope
}

struct Proxy {
    icpt: Interceptor,
    _dir: tempfile::TempDir,
}

impl Proxy {
    async fn start(scope: HttpScope, resolver: HarnessResolver) -> Proxy {
        Proxy::start_admitting(scope, resolver, None).await
    }

    /// [`Proxy::start`], with resolve-and-admit through `admit` (026 R9).
    async fn start_admitting(
        scope: HttpScope,
        resolver: HarnessResolver,
        admit: Option<Arc<dyn Admit>>,
    ) -> Proxy {
        Proxy::start_with_options(scope, resolver, admit, None).await
    }

    async fn start_with_options(
        scope: HttpScope,
        resolver: HarnessResolver,
        admit: Option<Arc<dyn Admit>>,
        ca_bundle: Option<PathBuf>,
    ) -> Proxy {
        let dir = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let session = format!("test-{}", std::process::id());
        let sid = session.clone();
        let spawn = Box::new(move || {
            let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_bee"));
            c.args(["proxy-worker", "--session", &sid]);
            Ok(c)
        });
        let icpt = Interceptor::start(
            InterceptorConfig {
                session_id: session,
                project_root: dir.path().to_path_buf(),
                http_scope: scope,
                enforcement: Enforcement::Advisory {
                    reason: "host test".into(),
                },
                resolver,
                admit,
                attribution: None,
                ca_bundle,
            },
            listener,
            spawn,
        )
        .await
        .expect("proxy starts");
        Proxy { icpt, _dir: dir }
    }

    fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.icpt.port()))
    }

    async fn cred(&self, call: &str) -> String {
        self.icpt
            .issue(WireCtx {
                call_id: call.into(),
                turn: 1,
                origin: "tool".into(),
            })
            .await
            .expect("issue")
    }

    /// Wait for an exchange attributed to `call` to land in the store; its status.
    async fn exchange_status(&self, call: &str) -> Option<u16> {
        for _ in 0..100 {
            let got: Option<Option<u16>> = self.icpt.with_store(|s| {
                s.conn()
                    .query_row(
                        "SELECT status FROM exchanges WHERE call_id = ?1",
                        [call],
                        |r| r.get(0),
                    )
                    .ok()
            });
            if let Some(st) = got {
                return st;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        None
    }

    async fn events(&self, call: &str, kind: ProxyEventKind) -> bool {
        for _ in 0..100 {
            let evs = self.icpt.take_events(call);
            if evs.iter().any(|e| e.kind == kind) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }
}

fn names_resolver(names: &[(&str, &str)]) -> HarnessResolver {
    let m: HashMap<String, Vec<IpAddr>> = names
        .iter()
        .map(|(h, a)| (h.to_string(), vec![ip(a)]))
        .collect();
    Arc::new(move |h: &str| m.get(h).cloned().ok_or_else(|| format!("no such host {h}")))
}

fn basic(call: &str, token: &str) -> String {
    bee::provider::media::base64_encode(format!("{call}:{token}").as_bytes())
}

/// One request through the proxy; the full response.
async fn through(proxy: SocketAddr, req: String) -> String {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn get(url: &str, auth: Option<&str>) -> String {
    let host = url.split('/').nth(2).unwrap();
    let mut r = format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(a) = auth {
        r.push_str(&format!("Proxy-Authorization: Basic {a}\r\n"));
    }
    r.push_str("\r\n");
    r
}

fn status(resp: &str) -> u16 {
    resp.split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

// ── T031 ─────────────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_in_scope_request_with_a_credential_is_forwarded_and_recorded() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;
    let tok = p.cred("toolu_a").await;
    let resp = through(
        p.addr(),
        get(
            &format!("http://127.0.0.1:{}/search?q=hi", http.port()),
            Some(&basic("toolu_a", &tok)),
        ),
    )
    .await;
    assert_eq!(status(&resp), 200, "{resp}");
    assert!(resp.contains("Results for hi"));
    assert_eq!(p.exchange_status("toolu_a").await, Some(200));
}

#[tokio::test]
async fn an_out_of_scope_request_is_refused_without_connecting() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let (other, _, other_fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;
    let tok = p.cred("toolu_b").await;
    let resp = through(
        p.addr(),
        get(
            &format!("http://127.0.0.1:{}/", other.port()),
            Some(&basic("toolu_b", &tok)),
        ),
    )
    .await;
    assert_eq!(status(&resp), 403, "{resp}");
    assert!(resp.contains("refused by proxy"), "{resp}");
    assert!(p.events("toolu_b", ProxyEventKind::RefusedOutOfScope).await);
    assert_eq!(
        other_fx
            .counters
            .http_accepts
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no connection reached the out-of-scope destination"
    );
}

#[tokio::test]
async fn a_connect_to_an_out_of_scope_host_is_refused() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;
    let tok = p.cred("toolu_c").await;
    let resp = through(
        p.addr(),
        format!(
            "CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test:443\r\nProxy-Authorization: Basic {}\r\n\r\n",
            basic("toolu_c", &tok)
        ),
    )
    .await;
    assert_eq!(status(&resp), 403, "{resp}");
    assert!(p.events("toolu_c", ProxyEventKind::RefusedOutOfScope).await);
}

#[tokio::test]
async fn missing_wrong_and_revoked_credentials_get_407() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;
    let url = format!("http://127.0.0.1:{}/", http.port());
    let tok = p.cred("toolu_d").await;

    for auth in [
        None,
        Some(basic("toolu_d", "00000000000000000000000000000000")),
        Some(basic("toolu_other", &tok)), // right token, wrong call
    ] {
        let resp = through(p.addr(), get(&url, auth.as_deref())).await;
        assert_eq!(status(&resp), 407, "{resp}");
        assert!(
            resp.to_ascii_lowercase()
                .contains("proxy-authenticate: basic"),
            "{resp}"
        );
    }
    assert!(p.events("", ProxyEventKind::RefusedBadCredential).await);

    // Valid, then revoked when the call ends: the same token no longer works.
    let ok = through(p.addr(), get(&url, Some(&basic("toolu_d", &tok)))).await;
    assert_eq!(status(&ok), 404, "{ok}"); // fixture: unknown route, but it got there
    p.icpt.revoke("toolu_d").await;
    let resp = through(p.addr(), get(&url, Some(&basic("toolu_d", &tok)))).await;
    assert_eq!(status(&resp), 407, "{resp}");
}

#[tokio::test]
async fn an_egress_host_tunnels_and_is_recorded() {
    let (_, https, _fx) = vuln_target::start_with(true);
    let https = https.unwrap();
    let p = Proxy::start(
        scope(
            &format!(
                "targets = [\"app.test:1\"]\negress = [\"egress.test:{}\"]",
                https.port()
            ),
            &[("app.test", "127.0.0.9"), ("egress.test", "127.0.0.1")],
        ),
        names_resolver(&[("egress.test", "127.0.0.1")]),
    )
    .await;
    let tok = p.cred("toolu_e").await;
    let (mut tls, _) = connect_tls(
        p.addr(),
        &format!("egress.test:{}", https.port()),
        "egress.test",
        &basic("toolu_e", &tok),
        None,
    )
    .await;
    tls.write_all(
        b"GET /search?q=tunnel HTTP/1.1\r\nHost: egress.test\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("Results for tunnel"));
    drop(tls);

    // The tunnel is recorded; its content is not (it was never decrypted).
    let mut found = false;
    for _ in 0..100 {
        let n: i64 = p.icpt.with_store(|s| {
            s.conn()
                .query_row(
                    "SELECT COUNT(*) FROM tunnels WHERE call_id = 'toolu_e' AND sni = 'egress.test'",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        });
        if n == 1 {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(found, "tunnel recorded");
}

#[tokio::test]
async fn an_egress_host_is_not_forwarded_or_testable() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(
            &format!(
                "targets = [\"app.test:1\"]\negress = [\"127.0.0.1:{}\"]",
                http.port()
            ),
            &[("app.test", "127.0.0.9")],
        ),
        names_resolver(&[]),
    )
    .await;
    let tok = p.cred("toolu_f").await;
    let resp = through(
        p.addr(),
        get(
            &format!("http://127.0.0.1:{}/", http.port()),
            Some(&basic("toolu_f", &tok)),
        ),
    )
    .await;
    assert_eq!(status(&resp), 403, "{resp}");
    assert!(p.events("toolu_f", ProxyEventKind::RefusedEgressOnly).await);

    // And a model-originated send to it is refused the same way (proxy-control invariant 2).
    let sent = p
        .icpt
        .send(
            RawTarget {
                scheme: "http".into(),
                host: "127.0.0.1".into(),
                port: http.port(),
            },
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", http.port()).into_bytes(),
            WireCtx {
                call_id: "toolu_f2".into(),
                turn: 1,
                origin: "tool".into(),
            },
            OriginKind::Tool,
            None,
            vec![],
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(sent.record.status, None);
    assert!(sent.record.outcome.label().contains("refused_egress_only"));
}

#[tokio::test]
async fn a_websocket_upgrade_gets_501() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;
    let tok = p.cred("toolu_g").await;
    let resp = through(
        p.addr(),
        format!(
            "GET http://127.0.0.1:{0}/ws HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Proxy-Authorization: Basic {1}\r\n\r\n",
            http.port(),
            basic("toolu_g", &tok)
        ),
    )
    .await;
    assert_eq!(status(&resp), 501, "{resp}");
}

#[tokio::test]
async fn dns_drift_is_refused_naming_both_addresses() {
    let (http, _, fx) = vuln_target::start_with(false);
    // Compiled: drift.test → 127.0.0.2. Now: the harness resolves it to 127.0.0.3.
    let p = Proxy::start(
        scope(
            &format!("targets = [\"drift.test:{}\"]", http.port()),
            &[("drift.test", "127.0.0.2")],
        ),
        names_resolver(&[("drift.test", "127.0.0.3")]),
    )
    .await;
    let tok = p.cred("toolu_h").await;
    let resp = through(
        p.addr(),
        get(
            &format!("http://drift.test:{}/", http.port()),
            Some(&basic("toolu_h", &tok)),
        ),
    )
    .await;
    assert_eq!(status(&resp), 502, "{resp}");
    let mut drift = None;
    for _ in 0..100 {
        drift = p
            .icpt
            .take_events("toolu_h")
            .into_iter()
            .find(|e| e.kind == ProxyEventKind::RefusedAddressDrift);
        if drift.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let d = drift.expect("refused_address_drift recorded");
    assert_eq!(d.detail["now_resolves_to"][0], "127.0.0.3");
    assert_eq!(d.detail["compiled"][0], "127.0.0.2");
    assert_eq!(
        fx.counters
            .requests
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no connect was attempted"
    );
}

/// The admission bookkeeping a proxy scope keeps, with its kernel reload counted instead of made
/// (the VM case `proxy-admit-on-resolve` makes it).
struct CountingAdmit {
    admissions: std::sync::Mutex<bee::proxy_scope::Admissions>,
    reloads: std::sync::atomic::AtomicU32,
}

impl Admit for CountingAdmit {
    fn admit(&self, host: &str, addrs: &[IpAddr]) -> Result<AdmitOutcome, String> {
        let mut a = self.admissions.lock().unwrap();
        let (next, admitted) = a.propose(host, addrs)?;
        if !admitted.added.is_empty() || !admitted.evicted.is_empty() {
            self.reloads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *a = next;
        }
        Ok(AdmitOutcome {
            addrs: admitted.answer,
            added: admitted.added,
            evicted: admitted.evicted,
        })
    }
}

// 026 T045/R9: the same move that `dns_drift_is_refused_naming_both_addresses` refuses is admitted
// when bee admits it — one reload, recorded, then the request goes through; the same address again
// reloads nothing; an undeclared name is never resolved into the scope.
#[tokio::test]
async fn a_moved_address_is_admitted_once_then_reached() {
    let (http, _, fx) = vuln_target::start_with(false);
    // Compiled: moved.test → 127.0.0.2. Now it resolves to 127.0.0.1, where the fixture listens.
    let scope = scope(
        &format!("targets = [\"moved.test:{}\"]", http.port()),
        &[("moved.test", "127.0.0.2")],
    );
    let admit = Arc::new(CountingAdmit {
        admissions: std::sync::Mutex::new(bee::proxy_scope::Admissions::new(&scope)),
        reloads: Default::default(),
    });
    let p = Proxy::start_admitting(
        scope,
        names_resolver(&[("moved.test", "127.0.0.1"), ("other.test", "127.0.0.1")]),
        Some(admit.clone()),
    )
    .await;
    for call in ["toolu_a1", "toolu_a2"] {
        let tok = p.cred(call).await;
        let resp = through(
            p.addr(),
            get(
                &format!("http://moved.test:{}/echo", http.port()),
                Some(&basic(call, &tok)),
            ),
        )
        .await;
        assert_eq!(status(&resp), 200, "{resp}");
    }
    assert_eq!(
        admit.reloads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "admitted once; the second lookup found it held"
    );
    assert_eq!(
        p.icpt.with_store(|s| s.admit_count("moved.test")).unwrap(),
        1
    );
    assert_eq!(
        fx.counters
            .requests
            .load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    assert_eq!(
        admit.admit("other.test", &[ip("127.0.0.1")]).unwrap_err(),
        "other.test is not one of this proxy scope's targets or egress hosts"
    );
}

// ── T032: CONNECT host = SNI ─────────────────────────────────────────────────────────────────────

/// CONNECT through the proxy, then a TLS handshake with `sni`. `trust` = the fixture's cert DER (a
/// verifying client); `None` = accept anything.
async fn connect_tls(
    proxy: SocketAddr,
    authority: &str,
    sni: &str,
    auth: &str,
    trust: Option<&[u8]>,
) -> (tokio_rustls::client::TlsStream<TcpStream>, String) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {auth}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.unwrap() == 0 {
            break;
        }
        head.push(b[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    assert_eq!(status(&head), 200, "{head}");
    let cfg = match trust {
        None => bee::intercept::worker::raw::client_config(true, &[b"http/1.1"]),
        Some(der) => {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(der.to_vec()))
                .unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        }
    };
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let tls = tokio_rustls::TlsConnector::from(cfg)
        .connect(name, s)
        .await
        .expect("handshake");
    (tls, head)
}

#[tokio::test]
async fn a_matching_sni_splices_to_the_real_certificate() {
    let (_, https, fx) = vuln_target::start_with(true);
    let https = https.unwrap();
    let p = Proxy::start(
        scope(
            &format!("targets = [\"app.test:{}\"]", https.port()),
            &[("app.test", "127.0.0.1")],
        ),
        names_resolver(&[("app.test", "127.0.0.1")]),
    )
    .await;
    let tok = p.cred("toolu_i").await;
    // A verifying client trusting only the fixture's own cert: the proxy did not interpose.
    let (mut tls, _) = connect_tls(
        p.addr(),
        &format!("app.test:{}", https.port()),
        "app.test",
        &basic("toolu_i", &tok),
        fx.cert_der.as_deref(),
    )
    .await;
    tls.write_all(b"GET /search?q=sni HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    assert!(String::from_utf8_lossy(&buf).contains("Results for sni"));
}

#[tokio::test]
async fn a_mismatched_sni_closes_the_tunnel() {
    let (_, https, fx) = vuln_target::start_with(true);
    let https = https.unwrap();
    let p = Proxy::start(
        scope(
            &format!("targets = [\"app.test:{}\"]", https.port()),
            &[("app.test", "127.0.0.1")],
        ),
        names_resolver(&[("app.test", "127.0.0.1")]),
    )
    .await;
    let tok = p.cred("toolu_j").await;
    let mut s = TcpStream::connect(p.addr()).await.unwrap();
    s.write_all(
        format!(
            "CONNECT app.test:{port} HTTP/1.1\r\nHost: app.test:{port}\r\nProxy-Authorization: Basic {}\r\n\r\n",
            basic("toolu_j", &tok),
            port = https.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = vec![0u8; 19]; // "HTTP/1.1 200 OK\r\n\r\n"
    s.read_exact(&mut head).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("other.test".to_string()).unwrap();
    let cfg = bee::intercept::worker::raw::client_config(true, &[b"http/1.1"]);
    let r = tokio_rustls::TlsConnector::from(cfg).connect(name, s).await;
    assert!(r.is_err(), "the handshake must not complete");
    assert!(
        p.events("toolu_j", ProxyEventKind::RefusedSniMismatch)
            .await
    );
    assert_eq!(
        fx.counters
            .https_accepts
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the mismatched hello never went upstream"
    );
}

// ── T033: fail closed when the worker dies ───────────────────────────────────────────────────────

#[tokio::test]
async fn a_dead_worker_restarts_once_then_fails_closed() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;
    let send = |call: &'static str| {
        let icpt = p.icpt.clone();
        async move {
            icpt.send(
                RawTarget {
                    scheme: "http".into(),
                    host: "127.0.0.1".into(),
                    port: http.port(),
                },
                format!("GET /search?q={call} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", http.port())
                    .into_bytes(),
                WireCtx {
                    call_id: call.into(),
                    turn: 1,
                    origin: "tool".into(),
                },
                OriginKind::Tool,
                None,
                vec![],
                Duration::from_secs(5),
            )
            .await
        }
    };
    assert_eq!(send("before").await.unwrap().record.status, Some(200));

    // First death: exactly one restart, announced.
    let first = p.icpt.worker_pid().await.unwrap();
    p.icpt.kill_worker_for_test().await;
    let mut restarted = false;
    for _ in 0..200 {
        if let Some(pid) = p.icpt.worker_pid().await {
            if pid != first && p.icpt.available().await {
                restarted = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(restarted, "restarted once");
    assert!(p
        .icpt
        .take_notices()
        .iter()
        .any(|n| n.contains("restarting it once")));
    assert_eq!(
        send("after-restart").await.unwrap().record.status,
        Some(200)
    );

    // Second death: no more restarts; HTTP tools are unavailable and so is the proxy port.
    p.icpt.kill_worker_for_test().await;
    for _ in 0..100 {
        if !p.icpt.available().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!p.icpt.available().await);
    assert!(matches!(
        send("dead").await,
        Err(InterceptError::Unavailable(_))
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(p.icpt.worker_pid().await.is_none(), "no second restart");
    assert!(p
        .icpt
        .take_notices()
        .iter()
        .any(|n| n.contains("unavailable for the rest of this session")));
    // A client that tries the proxy now is refused at once rather than left hanging.
    let r = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(p.addr())).await;
    assert!(matches!(r, Ok(Err(_))), "{r:?}");
}

#[tokio::test]
async fn worker_restart_rewrites_ca_bundle_with_fresh_ca() {
    let (_http, https, _fx) = vuln_target::start_with(true);
    let https = https.unwrap();
    let ca_dir = tempfile::tempdir().unwrap();
    let bundle_path = ca_dir.path().join("ca-bundle.pem");
    let sc = scope(
        &format!(
            "targets = [\"app.test:{}\"]\ninspect = [\"app.test\"]\ninsecure_upstream = [\"app.test\"]",
            https.port(),
        ),
        &[("app.test", "127.0.0.1")],
    );
    let p = Proxy::start_with_options(
        sc,
        names_resolver(&[("app.test", "127.0.0.1")]),
        None,
        Some(bundle_path.clone()),
    )
    .await;

    let ca_before = p.icpt.ca_cert_pem().expect("initial session CA");
    let disk_before = std::fs::read_to_string(&bundle_path).expect("initial bundle written");
    assert!(
        disk_before.contains(&ca_before),
        "initial ca-bundle.pem must contain initial CA"
    );

    let first_pid = p.icpt.worker_pid().await.unwrap();
    p.icpt.kill_worker_for_test().await;
    let mut restarted = false;
    for _ in 0..200 {
        if let Some(pid) = p.icpt.worker_pid().await {
            if pid != first_pid && p.icpt.available().await {
                restarted = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(restarted, "proxy worker restarted once");

    let ca_after = p.icpt.ca_cert_pem().expect("restarted session CA");
    assert_ne!(
        ca_before, ca_after,
        "restarted worker mints a fresh ephemeral CA"
    );
    let disk_after = std::fs::read_to_string(&bundle_path).expect("bundle rewritten on restart");
    assert!(
        disk_after.contains(&ca_after),
        "ca-bundle.pem must be rewritten with the restarted worker's CA"
    );
    assert!(
        !disk_after.contains(&ca_before),
        "stale CA from dead worker must be replaced"
    );
}

#[tokio::test]
async fn unattributed_407_events_are_bounded_in_memory() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;

    for _ in 0..270 {
        let resp = through(
            p.addr(),
            get(&format!("http://127.0.0.1:{}/echo", http.port()), None),
        )
        .await;
        assert_eq!(status(&resp), 407);
    }
    // Give the reader loop a moment to drain the last few frames.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let evs = p.icpt.take_events("");
    assert!(!evs.is_empty());
    assert!(
        evs.len() <= 256,
        "unattributed 407 events must stay bounded, got {}",
        evs.len()
    );
}

// ── review of #164 ───────────────────────────────────────────────────────────────────────────────

/// A passthrough tunnel belongs to the credential that opened it: revoking the token closes it,
/// rather than leaving it to move bytes until one side hangs up.
#[tokio::test]
async fn revoking_a_credential_closes_its_open_tunnel() {
    let (_, https, _fx) = vuln_target::start_with(true);
    let https = https.unwrap();
    let p = Proxy::start(
        scope(
            &format!(
                "targets = [\"app.test:1\"]\negress = [\"egress.test:{}\"]",
                https.port()
            ),
            &[("app.test", "127.0.0.9"), ("egress.test", "127.0.0.1")],
        ),
        names_resolver(&[("egress.test", "127.0.0.1")]),
    )
    .await;
    let tok = p.cred("toolu_rv").await;
    let (mut tls, _) = connect_tls(
        p.addr(),
        &format!("egress.test:{}", https.port()),
        "egress.test",
        &basic("toolu_rv", &tok),
        None,
    )
    .await;

    // The tunnel is open and idle: neither side is about to close it.
    let mut b = [0u8; 64];
    let idle = tokio::time::timeout(Duration::from_millis(300), tls.read(&mut b)).await;
    assert!(idle.is_err(), "the tunnel stays open while the call lives");

    p.icpt.revoke("toolu_rv").await;

    // Closed by the proxy: EOF or a reset, promptly, with no help from the client or the upstream.
    let closed = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut b))
        .await
        .expect("the tunnel closes when its credential is revoked");
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");

    let mut outcome = None;
    for _ in 0..100 {
        outcome = p.icpt.with_store(|s| {
            s.conn()
                .query_row(
                    "SELECT outcome FROM tunnels WHERE call_id = 'toolu_rv'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .ok()
        });
        if outcome.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(outcome.as_deref(), Some("credential_revoked"));
    assert!(
        p.events("toolu_rv", ProxyEventKind::RefusedBadCredential)
            .await
    );
}

/// The first-byte timeout comes from `[policy.http.limits]`, and a `504` from it is recorded as a
/// request that was sent — the upstream had it, and may have acted on it.
#[tokio::test]
async fn a_silent_upstream_gets_504_at_the_configured_timeout_and_is_recorded_as_sent() {
    // An upstream that reads the whole request and then never answers.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let (got_tx, got_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut c, _) = silent.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = c.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let _ = got_tx.send(());
        tokio::time::sleep(Duration::from_secs(60)).await;
    });

    let p = Proxy::start(
        scope(
            &format!(
                "targets = [\"127.0.0.1:{port}\"]\n[policy.http.limits]\nresponse_timeout_s = 1"
            ),
            &[],
        ),
        names_resolver(&[]),
    )
    .await;
    assert_eq!(p.icpt.http_scope().limits.response_timeout_s, 1);
    assert_eq!(
        p.icpt.http_scope().limits.connect_timeout_s,
        15,
        "the default stands"
    );
    let tok = p.cred("toolu_slow").await;

    let t0 = std::time::Instant::now();
    let resp = through(
        p.addr(),
        get(
            &format!("http://127.0.0.1:{port}/order"),
            Some(&basic("toolu_slow", &tok)),
        ),
    )
    .await;
    let took = t0.elapsed();
    assert_eq!(status(&resp), 504, "{resp}");
    // The configured 1s, not the default 60s. Said by the proxy rather than measured against an
    // upper bound a slow runner could miss; a timer can only fire late, so the lower bound holds
    // on any machine.
    assert!(resp.contains("within 1s"), "{resp}");
    assert!(took >= Duration::from_millis(900), "{took:?}");
    got_rx.await.expect("the upstream did receive the request");
    assert!(resp.contains("sent upstream"), "{resp}");

    let mut outcome = None;
    for _ in 0..100 {
        outcome = p.icpt.with_store(|s| {
            s.conn()
                .query_row(
                    "SELECT outcome FROM exchanges WHERE call_id = 'toolu_slow'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .ok()
        });
        if outcome.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let outcome = outcome.expect("the exchange is recorded");
    assert!(
        outcome.contains("sent upstream") && outcome.contains("may have been processed"),
        "{outcome}"
    );
}

// ── review of #170 ───────────────────────────────────────────────────────────────────────────────

/// Read one response head (through its blank line) from `s`.
async fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match tokio::time::timeout(Duration::from_secs(20), s.read(&mut b)).await {
            Ok(Ok(1)) => head.push(b[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// Wait for a fresh worker to be serving after the one with pid `first` died.
async fn restarted(p: &Proxy, first: u32) {
    for _ in 0..1000 {
        if p.icpt.worker_pid().await.is_some_and(|pid| pid != first) && p.icpt.available().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the proxy worker was not restarted");
}

/// A request is authenticated when its headers arrive; its body can arrive any time after. A
/// client that sent the headers on a live token, stalled, and sent the body once the call had
/// ended used to have the request forwarded — hours later, if it liked.
#[tokio::test]
async fn a_request_whose_credential_is_revoked_before_its_body_arrives_is_not_forwarded() {
    let (http, _, fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;
    let tok = p.cred("toolu_stall").await;
    let mut s = TcpStream::connect(p.addr()).await.unwrap();
    s.write_all(
        format!(
            "GET http://127.0.0.1:{port}/echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             Proxy-Authorization: Basic {}\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\
             Connection: close\r\n\r\n",
            basic("toolu_stall", &tok),
            port = http.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    // `100 Continue` is sent when the proxy starts reading the body: the headers were accepted
    // on a live credential, and the request is now waiting for a body that is not coming yet.
    let cont = read_head(&mut s).await;
    assert_eq!(status(&cont), 100, "{cont}");

    p.icpt.revoke("toolu_stall").await;

    // Refused on revocation — without waiting for the body.
    let resp = read_head(&mut s).await;
    assert_eq!(status(&resp), 407, "{resp}");
    // The body, sent now, goes nowhere.
    let _ = s.write_all(b"hello").await;
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut rest)).await;
    assert_eq!(
        fx.counters
            .requests
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing reached the target"
    );
    assert!(
        p.events("toolu_stall", ProxyEventKind::RefusedBadCredential)
            .await
    );
}

/// On an inspected tunnel the client's TLS handshake with the proxy had neither a timeout nor a
/// revocation wait: a client that sent its ClientHello and then nothing held a task and a socket
/// for ever, even after its call had ended.
#[tokio::test]
async fn a_stalled_tls_handshake_on_an_inspected_tunnel_ends_with_its_credential() {
    let (_, https, _fx) = vuln_target::start_with(true);
    let https = https.unwrap();
    let ca_dir = tempfile::tempdir().unwrap();
    let p = Proxy::start_with_options(
        scope(
            &format!(
                "targets = [\"app.test:{}\"]\ninspect = [\"app.test\"]\n\
                 insecure_upstream = [\"app.test\"]",
                https.port(),
            ),
            &[("app.test", "127.0.0.1")],
        ),
        names_resolver(&[("app.test", "127.0.0.1")]),
        None,
        Some(ca_dir.path().join("ca-bundle.pem")),
    )
    .await;
    let tok = p.cred("toolu_tls").await;
    let mut s = TcpStream::connect(p.addr()).await.unwrap();
    s.write_all(
        format!(
            "CONNECT app.test:{port} HTTP/1.1\r\nHost: app.test:{port}\r\n\
             Proxy-Authorization: Basic {}\r\n\r\n",
            basic("toolu_tls", &tok),
            port = https.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let head = read_head(&mut s).await;
    assert_eq!(status(&head), 200, "{head}");

    // A ClientHello, and then nothing: the handshake is never finished.
    let cfg = bee::intercept::worker::raw::client_config(true, &[b"http/1.1"]);
    let name = rustls::pki_types::ServerName::try_from("app.test".to_string()).unwrap();
    let mut tls = rustls::ClientConnection::new(cfg, name).unwrap();
    let mut hello = Vec::new();
    tls.write_tls(&mut hello).unwrap();
    s.write_all(&hello).await.unwrap();
    // The proxy's ServerHello: it is in the handshake now, waiting for this client.
    let mut b = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(20), s.read(&mut b))
        .await
        .expect("the proxy answers the ClientHello")
        .unwrap();
    assert_eq!(n, 1);

    p.icpt.revoke("toolu_tls").await;

    // Ended because the credential was revoked: said so, and the socket is closed.
    assert!(
        p.events("toolu_tls", ProxyEventKind::RefusedBadCredential)
            .await,
        "the stalled handshake ends with its credential"
    );
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), s.read_to_end(&mut rest))
        .await
        .expect("the proxy closes the connection")
        .ok();
}

/// Make the worker die between acknowledging the next rule or scope change and the harness
/// recording it: the hook runs there (`acked`), kills the worker, and holds the caller until the
/// restart has either queued behind it for the state gate (what must happen) or already restored
/// the new worker without the change (the bug).
fn die_after_the_next_ack(p: &Proxy) {
    let icpt = p.icpt.clone();
    let restored = Arc::new(std::sync::atomic::AtomicBool::new(false));
    p.icpt.set_replay_hook_for_test(Arc::new(move |step| {
        let (icpt, restored) = (icpt.clone(), restored.clone());
        Box::pin(async move {
            use std::sync::atomic::Ordering::SeqCst;
            match step {
                "acked" => {
                    icpt.kill_worker_for_test().await;
                    for _ in 0..2000 {
                        if icpt.gate_waiters_for_test() > 0 || restored.load(SeqCst) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                "rules" => restored.store(true, SeqCst),
                _ => {}
            }
        })
    }));
}

/// A rule the worker acknowledged is a rule the model was told is active. If the worker then dies
/// before the harness has recorded it, the restarted worker must still get it — it used to be
/// restored from a rule list the rule was not in yet, and the request went straight through while
/// the rule was reported as active.
#[tokio::test]
async fn a_rule_acknowledged_just_before_the_worker_dies_is_restored() {
    let (http, _, fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;
    let tok = p.cred("toolu_ack").await;
    let first = p.icpt.worker_pid().await.unwrap();
    die_after_the_next_ack(&p);

    let rule = p
        .icpt
        .add_rule(
            serde_json::json!({ "path_prefix": "/search" }),
            serde_json::json!("drop"),
        )
        .await
        .expect("the worker acknowledged the rule before it died");
    restarted(&p, first).await;

    let listed = p.icpt.rules_and_holds().0;
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].id, rule);
    let resp = through(
        p.addr(),
        get(
            &format!("http://127.0.0.1:{}/search?q=x", http.port()),
            Some(&basic("toolu_ack", &tok)),
        ),
    )
    .await;
    assert_eq!(status(&resp), 502, "dropped by the restored rule: {resp}");
    assert!(resp.contains(&rule), "{resp}");
    assert_eq!(
        fx.counters
            .requests
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing went past the rule"
    );

    // A second death is final, and leaves no rule listed that nothing enforces.
    p.icpt.kill_worker_for_test().await;
    let mut notices = Vec::new();
    for _ in 0..500 {
        notices.extend(p.icpt.take_notices());
        if notices.iter().any(|n| n.contains("exited again")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let said = notices
        .iter()
        .find(|n| n.contains("exited again"))
        .unwrap_or_else(|| panic!("the stop is announced: {notices:?}"));
    assert!(
        said.contains("No intercept rule is active any more") && said.contains(&rule),
        "{said}"
    );
    assert!(p.icpt.rules_and_holds().0.is_empty());
}

/// A scope narrowing the worker acknowledged (a lease that expired) must survive a restart: the
/// new worker used to be initialised with the scope as recorded *before* the narrowing, and went
/// on serving a target the session no longer held.
#[tokio::test]
async fn a_scope_narrowed_just_before_the_worker_dies_stays_narrowed() {
    let (kept, _, kept_fx) = vuln_target::start_with(false);
    let (dropped, _, dropped_fx) = vuln_target::start_with(false);
    let wide = scope(
        &format!(
            "targets = [\"127.0.0.1:{}\", \"127.0.0.1:{}\"]",
            kept.port(),
            dropped.port()
        ),
        &[],
    );
    let narrow = scope(&format!("targets = [\"127.0.0.1:{}\"]", kept.port()), &[]);
    let p = Proxy::start(wide, names_resolver(&[])).await;
    let tok = p.cred("toolu_scope").await;
    let ask = |port: u16| {
        through(
            p.addr(),
            get(
                &format!("http://127.0.0.1:{port}/search?q=x"),
                Some(&basic("toolu_scope", &tok)),
            ),
        )
    };
    assert_eq!(status(&ask(dropped.port()).await), 200, "in scope at first");
    let first = p.icpt.worker_pid().await.unwrap();
    die_after_the_next_ack(&p);

    p.icpt
        .update_scope(narrow.clone())
        .await
        .expect("the worker acknowledged the narrowing before it died");
    restarted(&p, first).await;

    assert_eq!(p.icpt.http_scope(), narrow);
    let before = dropped_fx
        .counters
        .requests
        .load(std::sync::atomic::Ordering::SeqCst);
    let resp = ask(dropped.port()).await;
    assert_eq!(status(&resp), 403, "no longer a target: {resp}");
    assert_eq!(
        dropped_fx
            .counters
            .requests
            .load(std::sync::atomic::Ordering::SeqCst),
        before,
        "the restarted worker did not serve the target that was taken away"
    );
    assert_eq!(status(&ask(kept.port()).await), 200);
    assert!(
        kept_fx
            .counters
            .requests
            .load(std::sync::atomic::Ordering::SeqCst)
            > 0
    );
}

/// A restarted worker that takes its rules and then stops answering is not a worker to mark
/// available. The credential replay used to shrug off every failed re-issue — one ack timeout
/// each, with every tool call queued behind it — and then call the worker live.
#[tokio::test]
async fn a_restarted_worker_that_stops_answering_is_stopped_not_marked_available() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;
    p.cred("toolu_live").await;

    // Pause the replay once the rules are back and before any credential is.
    let (at_rules_tx, mut at_rules) = tokio::sync::mpsc::unbounded_channel();
    let go = Arc::new(tokio::sync::Semaphore::new(0));
    let permit = go.clone();
    p.icpt.set_replay_hook_for_test(Arc::new(move |step| {
        let (tx, permit) = (at_rules_tx.clone(), permit.clone());
        Box::pin(async move {
            if step == "rules" {
                let _ = tx.send(());
                permit.acquire().await.expect("replay gate").forget();
            }
        })
    }));
    p.icpt.kill_worker_for_test().await;
    tokio::time::timeout(Duration::from_secs(30), at_rules.recv())
        .await
        .expect("the replay reaches its credentials")
        .unwrap();

    // The new worker hangs: alive, and deaf to the control channel.
    let pid = p.icpt.worker_pid().await.expect("the restarted worker") as libc::pid_t;
    // SAFETY: `kill(2)` on the pid of this test's own child process.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);

    // A tool call begins meanwhile: its `issue` queues behind the replay.
    let icpt = p.icpt.clone();
    let issue = tokio::spawn(async move {
        icpt.issue(WireCtx {
            call_id: "toolu_waiting".into(),
            turn: 2,
            origin: "tool".into(),
        })
        .await
    });
    for _ in 0..2000 {
        if p.icpt.gate_waiters_for_test() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(p.icpt.gate_waiters_for_test(), 1, "the issue is waiting");
    go.add_permits(1);

    // One ack timeout later the replay gives up, and the waiting call is told so.
    let waited = tokio::time::timeout(Duration::from_secs(60), issue)
        .await
        .expect("a call waiting on the restart is not left hanging")
        .unwrap();
    assert!(
        matches!(waited, Err(InterceptError::Unavailable(_))),
        "{waited:?}"
    );
    assert!(
        !p.icpt.available().await,
        "a worker that does not answer is never marked available"
    );
    assert!(p.icpt.worker_pid().await.is_none(), "it was stopped");
    let notices = p.icpt.take_notices();
    let said = notices
        .iter()
        .find(|n| n.contains("could not be restored"))
        .unwrap_or_else(|| panic!("the stop is announced: {notices:?}"));
    assert!(
        said.contains("toolu_live") && said.contains("unavailable for the rest of this session"),
        "{said}"
    );
    // Later calls fail at once instead of waiting on a worker that is gone.
    let t0 = std::time::Instant::now();
    let later = p
        .icpt
        .issue(WireCtx {
            call_id: "toolu_later".into(),
            turn: 3,
            origin: "tool".into(),
        })
        .await;
    assert!(matches!(later, Err(InterceptError::Unavailable(_))));
    assert!(t0.elapsed() < Duration::from_secs(4), "no ack timeout");
    let r = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(p.addr())).await;
    assert!(matches!(r, Ok(Err(_))), "the proxy port is closed: {r:?}");
}

/// The worker is started from the binary's path — again at the restart, and for every subagent's
/// proxy — so a binary replaced on disk mid-session pairs this harness with another build's
/// worker. That is refused by name at `hello`, not discovered as frames that do not parse.
#[tokio::test]
async fn a_worker_of_another_protocol_version_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    // What a worker one protocol version back says first.
    let json = br#"{"msg":{"type":"hello","version":1},"segments":[]}"#;
    let mut frame = (json.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(json);
    let hello = dir.path().join("hello.frame");
    std::fs::write(&hello, frame).unwrap();
    let spawn = Box::new(move || {
        let mut c = std::process::Command::new("/bin/sh");
        c.arg("-c")
            .arg("/bin/cat \"$0\"; read -r _line")
            .arg(&hello);
        Ok(c)
    });
    let started = Interceptor::start(
        InterceptorConfig {
            session_id: format!("test-old-{}", std::process::id()),
            project_root: dir.path().to_path_buf(),
            http_scope: scope("targets = [\"127.0.0.1:9\"]", &[]),
            enforcement: Enforcement::Advisory {
                reason: "host test".into(),
            },
            resolver: names_resolver(&[]),
            admit: None,
            attribution: None,
            ca_bundle: None,
        },
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        spawn,
    )
    .await;
    let Err(e) = started else {
        panic!("a worker speaking another protocol version must not be used");
    };
    assert!(
        e.contains("control protocol version 1") && e.contains("different builds"),
        "{e}"
    );
}

// ── traffic marker and pacing ────────────────────────────────────────────────────────────────────

/// The `X-Bee-Session` lines in `text`, lower-cased: forwarding preserves the client's header-name
/// case, so a client that sent `x-bee-session` sees its casing kept with bee's value.
fn marker_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::to_ascii_lowercase)
        .filter(|l| l.starts_with("x-bee-session"))
        .collect()
}

#[tokio::test]
async fn every_request_to_a_target_carries_the_session_marker_once() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(&format!("targets = [\"127.0.0.1:{}\"]", http.port()), &[]),
        names_resolver(&[]),
    )
    .await;
    let want = format!("x-bee-session: test-{}", std::process::id());

    // Forwarded plain HTTP: a value the client sets is replaced, never passed along.
    let tok = p.cred("toolu_mark").await;
    let resp = through(
        p.addr(),
        format!(
            "GET http://127.0.0.1:{port}/echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
             x-bee-session: someone-else\r\nConnection: close\r\n\
             Proxy-Authorization: Basic {}\r\n\r\n",
            basic("toolu_mark", &tok),
            port = http.port()
        ),
    )
    .await;
    assert_eq!(status(&resp), 200, "{resp}");
    assert_eq!(marker_lines(&resp), vec![want.clone()], "{resp}");

    // A model-originated send: the same, and the record holds the request as it was sent.
    let sent = p
        .icpt
        .send(
            RawTarget {
                scheme: "http".into(),
                host: "127.0.0.1".into(),
                port: http.port(),
            },
            format!(
                "GET /echo HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Bee-Session: replayed\r\n\
                 Connection: close\r\n\r\n",
                http.port()
            )
            .into_bytes(),
            WireCtx {
                call_id: "toolu_mark2".into(),
                turn: 1,
                origin: "tool".into(),
            },
            OriginKind::Tool,
            None,
            vec![],
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(sent.record.status, Some(200));
    let ex = p
        .icpt
        .with_store(|s| s.get_exchange(&sent.exchange_id))
        .unwrap()
        .expect("recorded");
    let blob = ex.resp_body.expect("a response body");
    let upstream_saw = p
        .icpt
        .with_store(|s| s.read_blob(&blob))
        .unwrap()
        .expect("its blob");
    let upstream_saw = String::from_utf8_lossy(&upstream_saw);
    assert_eq!(
        marker_lines(&upstream_saw),
        vec![want.clone()],
        "{upstream_saw}"
    );
    assert_eq!(
        marker_lines(&String::from_utf8_lossy(&ex.req_head)),
        vec![want]
    );
}

#[tokio::test]
async fn forwarded_requests_are_paced_at_the_policy_rate() {
    let (http, _, _fx) = vuln_target::start_with(false);
    let p = Proxy::start(
        scope(
            &format!(
                "targets = [\"127.0.0.1:{}\"]\n[policy.http.limits]\nrps = 2",
                http.port()
            ),
            &[],
        ),
        names_resolver(&[]),
    )
    .await;
    let tok = p.cred("toolu_pace").await;
    let url = format!("http://127.0.0.1:{}/echo", http.port());
    let start = std::time::Instant::now();
    // A burst of 2, then 3 more at 2/s: at least 1.5s, where unpaced they take milliseconds.
    for _ in 0..5 {
        let resp = through(p.addr(), get(&url, Some(&basic("toolu_pace", &tok)))).await;
        assert_eq!(status(&resp), 200, "{resp}");
    }
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_millis(1400), "{elapsed:?}");
}
