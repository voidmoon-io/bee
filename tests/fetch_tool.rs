//! Integration tests for `web_fetch` (`--features fetch`) and its compiled-out refusal stub.

use bee::tools::{is_known_tool, registry_for, sec_tool_family};

#[tokio::test]
async fn web_fetch_is_known_and_registered_in_every_build() {
    assert!(is_known_tool("web_fetch"));
    assert_eq!(sec_tool_family("web_fetch"), Some("fetch"));
    let registry = registry_for(&["web_fetch".into()], None);
    assert!(registry.contains("web_fetch"));

    #[cfg(not(feature = "fetch"))]
    {
        let res = registry
            .execute(
                &bee::provider::ToolCall {
                    id: "wf-off".into(),
                    name: "web_fetch".into(),
                    arguments: serde_json::json!({"url": "https://example.com"}),
                    signature: None,
                },
                &bee::sandbox::Sandbox::host(Vec::new()),
            )
            .await;
        assert!(res.is_error);
        assert!(res.content.contains("fetch"), "{}", res.content);
    }
}

#[cfg(feature = "fetch")]
mod live {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpListener};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use bee::fetch::{
        fetch_with_resolver, fetch_with_resolver_and_proxy, AllowedTarget, EnvProxyConfig,
        FetchError, FetchRequest, HostResolver, MAX_REDIRECTS,
    };
    use bee::provider::framing::{frame_tool_result, fresh_nonce};
    use bee::provider::{Provenance, ToolCall};
    use bee::sandbox::Sandbox;
    use bee::tools::{ToolDeps, ToolRegistry};
    use bee_core::Policy;

    struct MapResolver(HashMap<String, Vec<IpAddr>>);

    impl HostResolver for MapResolver {
        fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
            let key = bee_core::pattern::normalize_host(host);
            self.0
                .get(&key)
                .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
                .ok_or_else(|| format!("unknown host '{host}'"))
        }
    }

    fn spawn_http_server<F>(handler: F) -> (SocketAddr, Arc<AtomicUsize>)
    where
        F: Fn(&str) -> (String, Duration) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let handler = Arc::new(handler);

        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let handler = handler.clone();
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let (resp, delay) = handler(path);
                    if !delay.is_zero() {
                        thread::sleep(delay);
                    }
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                });
            }
        });

        (addr, hits)
    }

    fn http_resp(status: &str, content_type: &str, extra_headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n\
             Content-Type: {content_type}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             {extra_headers}\r\n\
             {body}",
            body.len()
        )
    }

    #[tokio::test]
    async fn tool_refuses_loopback_by_default_and_allows_when_policy_names_it() {
        let (addr, hits) = spawn_http_server(|path| {
            assert_eq!(path, "/page");
            let html = "<html><head><title>Test</title><script>evil()</script></head>\
                        <body><h1>Hello World</h1><p>Body &amp; text.</p></body></html>";
            (
                http_resp("200 OK", "text/html; charset=utf-8", "", html),
                Duration::ZERO,
            )
        });

        let sandbox = Sandbox::host(Vec::new());
        let url = format!("http://{addr}/page");

        // 1. Default registry (no policy exception) refuses loopback before connecting.
        let denied_reg = bee::tools::registry_for(&["web_fetch".into()], None);
        assert!(denied_reg.is_parallel_safe("web_fetch"));
        let denied = denied_reg
            .execute(
                &ToolCall {
                    id: "wf-1".into(),
                    name: "web_fetch".into(),
                    arguments: serde_json::json!({ "url": url }),
                    signature: None,
                },
                &sandbox,
            )
            .await;
        assert!(denied.is_error, "{}", denied.content);
        assert!(
            denied.content.contains("non-public"),
            "expected non-public refusal, got: {}",
            denied.content
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "refused loopback target must never receive a connection"
        );

        // 2. Policy explicitly naming `127.0.0.1:<port>` permits the fetch through fetch-worker.
        let policy_toml = format!(
            "[policy]\nname = \"fetch-test\"\n[policy.network]\nallow = [\"127.0.0.1:{}\"]\n",
            addr.port()
        );
        let policy = Policy::from_toml(&policy_toml).unwrap();
        let deps = ToolDeps::default().with_policy(&policy);
        let mut allowed_reg = ToolRegistry::with_deps(Arc::new(deps));
        allowed_reg.register("web_fetch").unwrap();

        let ok = allowed_reg
            .execute(
                &ToolCall {
                    id: "wf-2".into(),
                    name: "web_fetch".into(),
                    arguments: serde_json::json!({ "url": format!("http://{addr}/page") }),
                    signature: None,
                },
                &sandbox,
            )
            .await;
        assert!(!ok.is_error, "{}", ok.content);
        assert_eq!(
            ok.provenance,
            Provenance::Remote {
                source: "web:127.0.0.1".into()
            }
        );
        assert!(ok.content.contains("Hello World"), "{}", ok.content);
        assert!(ok.content.contains("Body & text."), "{}", ok.content);
        assert!(!ok.content.contains("evil()"), "{}", ok.content);

        // Verify framing produces the untrusted-data envelope just like MCP results.
        let framed = frame_tool_result(
            "web_fetch",
            &ok.content,
            ok.is_error,
            &ok.provenance,
            &fresh_nonce(),
        );
        assert!(
            framed.starts_with("<untrusted-data source=\"web:127.0.0.1\" nonce=\""),
            "{framed}"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn hostname_resolving_to_private_address_is_refused_before_connecting() {
        let (addr, hits) = spawn_http_server(|_| {
            (
                http_resp("200 OK", "text/plain", "", "secret"),
                Duration::ZERO,
            )
        });

        let mut map = HashMap::new();
        map.insert(
            "evil.example".to_string(),
            vec!["127.0.0.1".parse().unwrap()],
        );
        let resolver: Arc<dyn HostResolver> = Arc::new(MapResolver(map));

        let req = FetchRequest {
            url: format!("http://evil.example:{}/secret", addr.port()),
            allowed_non_public: Vec::new(),
            max_bytes: None,
            timeout_secs: Some(5),
            max_raw_bytes: None,
            status_only: false,
        };
        let err = fetch_with_resolver(&req, resolver, false)
            .await
            .expect_err("DNS-to-loopback must be refused");
        assert!(matches!(err, FetchError::Refused(_)), "{err:?}");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "server must never be contacted when DNS resolves to non-public IP"
        );
    }

    #[tokio::test]
    async fn redirects_are_bounded_revalidated_per_hop_and_block_dns_ssrf() {
        let (target_addr, target_hits) = spawn_http_server(|_| {
            (
                http_resp("200 OK", "text/plain", "", "internal secret"),
                Duration::ZERO,
            )
        });
        let target_port = target_addr.port();

        let (redir_addr, _) = spawn_http_server(move |path| match path {
            "/ok-redir" => (
                http_resp("302 Found", "text/plain", "Location: /final\r\n", ""),
                Duration::ZERO,
            ),
            "/final" => (
                http_resp("200 OK", "text/plain", "", "reached final"),
                Duration::ZERO,
            ),
            "/to-evil-dns" => (
                http_resp(
                    "302 Found",
                    "text/plain",
                    &format!("Location: http://internal-rebind.example:{target_port}/secret\r\n"),
                    "",
                ),
                Duration::ZERO,
            ),
            "/to-metadata" => (
                http_resp(
                    "302 Found",
                    "text/plain",
                    "Location: http://169.254.169.254/latest/meta-data/\r\n",
                    "",
                ),
                Duration::ZERO,
            ),
            "/loop-a" => (
                http_resp("302 Found", "text/plain", "Location: /loop-b\r\n", ""),
                Duration::ZERO,
            ),
            "/loop-b" => (
                http_resp("302 Found", "text/plain", "Location: /loop-a\r\n", ""),
                Duration::ZERO,
            ),
            p if p.starts_with("/hop/") => {
                let n: usize = p["/hop/".len()..].parse().unwrap_or(0);
                (
                    http_resp(
                        "302 Found",
                        "text/plain",
                        &format!("Location: /hop/{}\r\n", n + 1),
                        "",
                    ),
                    Duration::ZERO,
                )
            }
            _ => (
                http_resp("404 Not Found", "text/plain", "", "nope"),
                Duration::ZERO,
            ),
        });

        let mut map = HashMap::new();
        map.insert(
            "internal-rebind.example".to_string(),
            vec!["127.0.0.1".parse().unwrap()],
        );
        let resolver: Arc<dyn HostResolver> = Arc::new(MapResolver(map));
        let allow = vec![AllowedTarget::new("127.0.0.1", redir_addr.port())];

        // 1. Valid redirect within allowed target succeeds.
        let ok = fetch_with_resolver(
            &FetchRequest {
                url: format!("http://{redir_addr}/ok-redir"),
                allowed_non_public: allow.clone(),
                max_bytes: None,
                timeout_secs: Some(5),
                max_raw_bytes: None,
                status_only: false,
            },
            resolver.clone(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(ok.content, "reached final");
        assert!(ok.final_url.ends_with("/final"));

        // 2. Redirect to hostname resolving to 127.0.0.1 (different port / not named by policy)
        // is refused BEFORE connecting.
        let err = fetch_with_resolver(
            &FetchRequest {
                url: format!("http://{redir_addr}/to-evil-dns"),
                allowed_non_public: allow.clone(),
                max_bytes: None,
                timeout_secs: Some(5),
                max_raw_bytes: None,
                status_only: false,
            },
            resolver.clone(),
            false,
        )
        .await
        .expect_err("redirect to DNS-rebound private IP must fail");
        assert!(matches!(err, FetchError::Refused(_)), "{err:?}");
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);

        // 3. Redirect to cloud metadata IP is refused.
        let err = fetch_with_resolver(
            &FetchRequest {
                url: format!("http://{redir_addr}/to-metadata"),
                allowed_non_public: allow.clone(),
                max_bytes: None,
                timeout_secs: Some(5),
                max_raw_bytes: None,
                status_only: false,
            },
            resolver.clone(),
            false,
        )
        .await
        .expect_err("redirect to metadata IP must fail");
        assert!(matches!(err, FetchError::Refused(_)), "{err:?}");

        // 4. Redirect loop is refused.
        let err = fetch_with_resolver(
            &FetchRequest {
                url: format!("http://{redir_addr}/loop-a"),
                allowed_non_public: allow.clone(),
                max_bytes: None,
                timeout_secs: Some(5),
                max_raw_bytes: None,
                status_only: false,
            },
            resolver.clone(),
            false,
        )
        .await
        .expect_err("redirect loop must fail");
        assert!(
            matches!(err, FetchError::Refused(ref m) if m.contains("loop")),
            "{err:?}"
        );

        // 5. Redirect hop cap is enforced.
        let err = fetch_with_resolver(
            &FetchRequest {
                url: format!("http://{redir_addr}/hop/0"),
                allowed_non_public: allow,
                max_bytes: None,
                timeout_secs: Some(5),
                max_raw_bytes: None,
                status_only: false,
            },
            resolver,
            false,
        )
        .await
        .expect_err("excessive redirects must fail");
        assert!(
            matches!(err, FetchError::Refused(ref m) if m.contains(&MAX_REDIRECTS.to_string())),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn enforces_size_binary_and_timeout_bounds() {
        let (addr, _) = spawn_http_server(|path| match path {
            "/big" => (
                http_resp("200 OK", "text/plain", "", &"a".repeat(2048)),
                Duration::ZERO,
            ),
            "/bin" => (
                http_resp("200 OK", "application/octet-stream", "", "rawbytes"),
                Duration::ZERO,
            ),
            "/slow" => (
                http_resp("200 OK", "text/plain", "", "late"),
                Duration::from_secs(3),
            ),
            _ => (http_resp("200 OK", "text/plain", "", "ok"), Duration::ZERO),
        });

        let resolver: Arc<dyn HostResolver> = Arc::new(MapResolver(HashMap::new()));
        let allow = vec![AllowedTarget::new("127.0.0.1", addr.port())];

        // Size cap truncates cleanly.
        let resp = fetch_with_resolver(
            &FetchRequest {
                url: format!("http://{addr}/big"),
                allowed_non_public: allow.clone(),
                max_bytes: Some(100),
                timeout_secs: Some(5),
                max_raw_bytes: Some(256),
                status_only: false,
            },
            resolver.clone(),
            false,
        )
        .await
        .unwrap();
        assert!(resp.truncated);
        assert_eq!(resp.content.len(), 100);

        // Binary content-type is refused.
        let err = fetch_with_resolver(
            &FetchRequest {
                url: format!("http://{addr}/bin"),
                allowed_non_public: allow.clone(),
                max_bytes: None,
                timeout_secs: Some(5),
                max_raw_bytes: None,
                status_only: false,
            },
            resolver.clone(),
            false,
        )
        .await
        .expect_err("binary content-type must be refused");
        assert!(matches!(err, FetchError::Refused(_)), "{err:?}");

        // Overall timeout cancels stalled responses.
        let err = fetch_with_resolver(
            &FetchRequest {
                url: format!("http://{addr}/slow"),
                allowed_non_public: allow,
                max_bytes: None,
                timeout_secs: Some(1),
                max_raw_bytes: None,
                status_only: false,
            },
            resolver,
            false,
        )
        .await
        .expect_err("stalled response must time out");
        assert!(matches!(err, FetchError::TimedOut(1)), "{err:?}");
    }

    #[tokio::test]
    async fn cross_origin_redirect_cannot_pivot_into_policy_allowed_non_public_target() {
        let (secret_addr, secret_hits) = spawn_http_server(|_| {
            (
                http_resp("200 OK", "text/plain", "", "admin secret"),
                Duration::ZERO,
            )
        });
        let secret_port = secret_addr.port();

        let (origin_addr, _) = spawn_http_server(move |path| match path {
            "/pivot-ip" => (
                http_resp(
                    "302 Found",
                    "text/plain",
                    &format!("Location: http://127.0.0.1:{secret_port}/admin\r\n"),
                    "",
                ),
                Duration::ZERO,
            ),
            "/pivot-host" => (
                http_resp(
                    "302 Found",
                    "text/plain",
                    &format!("Location: http://localhost:{secret_port}/admin\r\n"),
                    "",
                ),
                Duration::ZERO,
            ),
            _ => (
                http_resp("404 Not Found", "text/plain", "", "nope"),
                Duration::ZERO,
            ),
        });

        let mut map = HashMap::new();
        map.insert("localhost".to_string(), vec!["127.0.0.1".parse().unwrap()]);
        let resolver: Arc<dyn HostResolver> = Arc::new(MapResolver(map));

        // Even when BOTH origin and secret endpoints are explicitly listed in `allowed_non_public`,
        // redirecting across origins (different host or port) must never pivot into a non-public
        // target.
        let allow = vec![
            AllowedTarget::new("127.0.0.1", origin_addr.port()),
            AllowedTarget::new("127.0.0.1", secret_port),
            AllowedTarget::new("localhost", secret_port),
        ];

        for path in ["/pivot-ip", "/pivot-host"] {
            let err = fetch_with_resolver(
                &FetchRequest {
                    url: format!("http://{origin_addr}{path}"),
                    allowed_non_public: allow.clone(),
                    max_bytes: None,
                    timeout_secs: Some(5),
                    max_raw_bytes: None,
                    status_only: false,
                },
                resolver.clone(),
                false,
            )
            .await
            .expect_err(&format!("cross-origin pivot via {path} must be refused"));
            assert!(matches!(err, FetchError::Refused(_)), "{path}: {err:?}");
        }
        assert_eq!(
            secret_hits.load(Ordering::SeqCst),
            0,
            "secret target must never be contacted via cross-origin redirect"
        );
    }

    #[tokio::test]
    async fn env_proxy_mismatch_and_no_proxy_still_enforce_dns_ssrf_and_html_dos_safety() {
        let (addr, hits) = spawn_http_server(|path| match path {
            "/unclosed-html" => (
                http_resp(
                    "200 OK",
                    "text/html; charset=utf-8",
                    "",
                    "<html><body><p>ok</p><svg></éé></svg><a title=\"unclosed>tail < end",
                ),
                Duration::ZERO,
            ),
            _ => (
                http_resp("200 OK", "text/plain", "", "internal secret"),
                Duration::ZERO,
            ),
        });

        let mut map = HashMap::new();
        map.insert(
            "rebind.evil.test".to_string(),
            vec!["127.0.0.1".parse().unwrap()],
        );
        let resolver: Arc<dyn HostResolver> = Arc::new(MapResolver(map));

        // 1. Only HTTP_PROXY is set while fetching HTTPS -> scheme mismatch -> must still validate
        // DNS locally and refuse loopback before any connect.
        let http_only_proxy = EnvProxyConfig {
            http_proxy: true,
            https_proxy: false,
            all_proxy: false,
            no_proxy: Vec::new(),
        };
        let err = fetch_with_resolver_and_proxy(
            &FetchRequest {
                url: format!("https://rebind.evil.test:{}/secret", addr.port()),
                allowed_non_public: Vec::new(),
                max_bytes: None,
                timeout_secs: Some(5),
                max_raw_bytes: None,
                status_only: false,
            },
            resolver.clone(),
            &http_only_proxy,
        )
        .await
        .expect_err("scheme-mismatched proxy must not skip DNS SSRF check");
        assert!(matches!(err, FetchError::Refused(_)), "{err:?}");

        // 2. Proxies are set, but NO_PROXY excludes the target host -> direct connect -> must
        // still validate DNS locally and refuse loopback.
        for no_proxy in [vec!["rebind.evil.test".into()], vec!["*".into()]] {
            let bypassed_proxy = EnvProxyConfig {
                http_proxy: true,
                https_proxy: true,
                all_proxy: true,
                no_proxy,
            };
            let err = fetch_with_resolver_and_proxy(
                &FetchRequest {
                    url: format!("http://rebind.evil.test:{}/secret", addr.port()),
                    allowed_non_public: Vec::new(),
                    max_bytes: None,
                    timeout_secs: Some(5),
                    max_raw_bytes: None,
                    status_only: false,
                },
                resolver.clone(),
                &bypassed_proxy,
            )
            .await
            .expect_err("NO_PROXY-excluded host must not skip DNS SSRF check");
            assert!(matches!(err, FetchError::Refused(_)), "{err:?}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 3. Malformed HTML with unclosed '<', unclosed attribute quote, and multi-byte UTF-8
        // closing tag completes cleanly without spinning or panicking.
        let allow = vec![AllowedTarget::new("127.0.0.1", addr.port())];
        let resp = fetch_with_resolver(
            &FetchRequest {
                url: format!("http://{addr}/unclosed-html"),
                allowed_non_public: allow,
                max_bytes: None,
                timeout_secs: Some(5),
                max_raw_bytes: None,
                status_only: false,
            },
            resolver,
            false,
        )
        .await
        .unwrap();
        assert!(resp.content.contains("ok"), "{}", resp.content);
        assert!(resp.content.contains("tail < end"), "{}", resp.content);
    }
}
