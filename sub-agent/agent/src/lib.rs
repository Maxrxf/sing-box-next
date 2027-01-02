mod collect;

use collect::{Collector, Sample, StaticInfo};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(all(feature = "probe", feature = "node"))]
compile_error!("features probe and node are mutually exclusive");
#[cfg(not(any(feature = "probe", feature = "node")))]
compile_error!("build with --features probe or --features node");

#[cfg(feature = "probe")]
const VARIANT: &str = "probe";
#[cfg(feature = "node")]
const VARIANT: &str = "node";
#[cfg(feature = "probe")]
const PROXY_CAPABLE: bool = false;
#[cfg(feature = "node")]
const PROXY_CAPABLE: bool = true;

const VERSION: &str = "v0.2.0-dev";
const DEFAULT_STATE_DIR: &str = "/etc/sub-agent";
const SAMPLE_INTERVAL: Duration = Duration::from_secs(3);
const MAX_PENDING: usize = 28800;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct PanelState {
    panel_url: String,
    node_id: String,
    token: String,
    #[serde(default)]
    variant: String,
}

#[derive(Serialize)]
struct EnrollRequest {
    code: String,
    variant: String,
    #[serde(rename = "static")]
    static_info: StaticInfo,
}

#[derive(Deserialize)]
struct EnrollResponse {
    node_id: String,
    token: String,
    #[serde(default)]
    next_interval_seconds: i64,
}

#[derive(Serialize, Clone)]
struct Event {
    #[serde(rename = "type")]
    kind: String,
    ts: i64,
}

#[derive(Serialize)]
struct ReportRequest<'a> {
    seq: u64,
    samples: &'a [Sample],
    #[serde(skip_serializing_if = "slice_is_empty")]
    events: &'a [Event],
    #[serde(rename = "static", skip_serializing_if = "Option::is_none")]
    static_info: Option<&'a StaticInfo>,
}

fn slice_is_empty<T>(v: &&[T]) -> bool {
    v.is_empty()
}

#[derive(Deserialize)]
struct ReportResponse {
    #[serde(default)]
    next_interval_seconds: i64,
    #[serde(default)]
    #[allow(dead_code)]
    commands: Vec<serde_json::Value>,
}

struct PanelClient {
    base: String,
    agent: ureq::Agent,
}

impl PanelClient {
    fn new(base: &str) -> Self {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(provider)
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .tls_config(tls)
            .build()
            .into();
        Self {
            base: base.trim_end_matches('/').to_string(),
            agent,
        }
    }

    fn enroll(&self, req: &EnrollRequest) -> Result<EnrollResponse, BoxError> {
        let resp: EnrollResponse = self.post_json("/api/v1/enroll", None, req)?;
        if resp.node_id.is_empty() || resp.token.is_empty() {
            return Err("panel returned incomplete enrollment response".into());
        }
        Ok(resp)
    }

    fn report(&self, token: &str, req: &ReportRequest) -> Result<ReportResponse, BoxError> {
        self.post_json("/api/v1/report", Some(token), req)
    }

    fn post_json<T: Serialize, R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        token: Option<&str>,
        body: &T,
    ) -> Result<R, BoxError> {
        let url = format!("{}{}", self.base, path);
        let mut req = self
            .agent
            .post(&url)
            .header("Content-Type", "application/json")
            .header("User-Agent", &format!("sub-agent/{VERSION} ({VARIANT})"));
        if let Some(token) = token {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }
        let mut resp = req.send_json(body)?;
        let status = resp.status().as_u16();
        let mut data = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(1 << 20)
            .read_to_end(&mut data)?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "panel returned {status}: {}",
                String::from_utf8_lossy(&data).trim()
            )
            .into());
        }
        if data.is_empty() {
            return Err("panel returned empty response".into());
        }
        Ok(serde_json::from_slice(&data)?)
    }
}

pub fn main_entry() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(args: &[String]) -> Result<(), BoxError> {
    let Some(cmd) = args.first() else {
        return usage();
    };
    match cmd.as_str() {
        "enroll" => cmd_enroll(&args[1..]),
        "daemon" => cmd_daemon(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "version" | "--version" | "-v" => {
            println!("{VARIANT} {VERSION}");
            Ok(())
        }
        "help" | "--help" | "-h" => usage(),
        other => Err(format!("unknown command {other:?}").into()),
    }
}

fn usage() -> Result<(), BoxError> {
    println!(
        "{VARIANT} {VERSION}\n\nUsage:\n  {VARIANT} enroll --panel https://panel.example.com --code CODE [--state-dir /etc/sub-agent]\n  {VARIANT} daemon [--state-dir /etc/sub-agent]\n  {VARIANT} status [--state-dir /etc/sub-agent]\n  {VARIANT} version"
    );
    Ok(())
}

struct Opts {
    panel: String,
    code: String,
    state_dir: PathBuf,
}

fn parse_opts(args: &[String]) -> Result<Opts, BoxError> {
    let mut opts = Opts {
        panel: String::new(),
        code: String::new(),
        state_dir: PathBuf::from(DEFAULT_STATE_DIR),
    };
    let mut i = 0;
    while i < args.len() {
        let (key, inline) = match args[i].split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (args[i].clone(), None),
        };
        let value = |i: &mut usize| -> Result<String, BoxError> {
            if let Some(v) = &inline {
                return Ok(v.clone());
            }
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("{key} requires a value").into())
        };
        match key.as_str() {
            "--panel" => opts.panel = value(&mut i)?,
            "--code" => opts.code = value(&mut i)?,
            "--state-dir" => opts.state_dir = PathBuf::from(value(&mut i)?),
            other => return Err(format!("unknown flag {other}").into()),
        }
        i += 1;
    }
    Ok(opts)
}

fn cmd_enroll(args: &[String]) -> Result<(), BoxError> {
    let opts = parse_opts(args)?;
    if opts.panel.is_empty() || opts.code.is_empty() {
        return Err("--panel and --code are required".into());
    }
    let base = normalize_panel_url(&opts.panel)?;
    let client = PanelClient::new(&base);
    let col = Collector::new("/");
    let resp = client.enroll(&EnrollRequest {
        code: opts.code,
        variant: VARIANT.to_string(),
        static_info: col.static_info(VARIANT, PROXY_CAPABLE, VERSION),
    })?;
    let state = PanelState {
        panel_url: base,
        node_id: resp.node_id.clone(),
        token: resp.token,
        variant: VARIANT.to_string(),
    };
    save_state(&opts.state_dir, &state)?;
    println!(
        "enrolled node {} ({}), next report in {}s",
        resp.node_id,
        VARIANT,
        clamp_interval(resp.next_interval_seconds)
    );
    Ok(())
}

fn cmd_status(args: &[String]) -> Result<(), BoxError> {
    let opts = parse_opts(args)?;
    let state = load_state(&opts.state_dir)?;
    let mut col = Collector::new("/");
    let _ = col.sample();
    std::thread::sleep(Duration::from_millis(200));
    let sample = col.sample();
    println!(
        "variant: {}\nversion: {}\npanel: {}\nnode: {}\ncpu: {:.1}%\nmemory: {}/{} bytes\nuptime: {}s",
        VARIANT, VERSION, state.panel_url, state.node_id,
        sample.cpu_percent, sample.memory_used, sample.memory_total, sample.uptime_seconds
    );
    Ok(())
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: i32) {
    STOP.store(true, Ordering::SeqCst);
}

fn cmd_daemon(args: &[String]) -> Result<(), BoxError> {
    let opts = parse_opts(args)?;
    let state = load_state(&opts.state_dir)?;
    if !state.variant.is_empty() && state.variant != VARIANT {
        return Err(format!(
            "state was enrolled as {} but binary is {}",
            state.variant, VARIANT
        )
        .into());
    }
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as usize);
        libc::signal(libc::SIGTERM, on_signal as *const () as usize);
    }
    let client = PanelClient::new(&state.panel_url);
    let mut col = Collector::new("/");
    run_daemon(&state, &mut col, &client)
}

fn run_daemon(
    state: &PanelState,
    col: &mut Collector,
    client: &PanelClient,
) -> Result<(), BoxError> {
    let static_info = col.static_info(VARIANT, PROXY_CAPABLE, VERSION);
    let mut pending: Vec<Sample> = vec![col.sample()];
    let mut events: Vec<Event> = vec![Event {
        kind: "boot".to_string(),
        ts: unix_now(),
    }];
    let mut seq: u64 = unix_now().max(0) as u64;
    let mut first_report = true;
    let mut failures: u32 = 0;
    let mut next_report = Instant::now();
    let mut next_sample = Instant::now() + SAMPLE_INTERVAL;

    while !STOP.load(Ordering::SeqCst) {
        let now = Instant::now();
        if now >= next_report {
            seq += 1;
            let req = ReportRequest {
                seq,
                samples: &pending,
                events: &events,
                static_info: if first_report {
                    Some(&static_info)
                } else {
                    None
                },
            };
            match client.report(&state.token, &req) {
                Ok(resp) => {
                    first_report = false;
                    pending.clear();
                    events.clear();
                    failures = 0;
                    next_report = Instant::now()
                        + Duration::from_secs(clamp_interval(resp.next_interval_seconds));
                }
                Err(e) => {
                    failures += 1;
                    next_report = Instant::now() + backoff(failures);
                    eprintln!("report failed: {e}");
                }
            }
        }
        let now = Instant::now();
        if now >= next_sample {
            pending.push(col.sample());
            if pending.len() > MAX_PENDING {
                let excess = pending.len() - MAX_PENDING;
                pending.drain(..excess);
            }
            next_sample = now + SAMPLE_INTERVAL;
        }
        let wake = next_report.min(next_sample);
        let wait = wake.saturating_duration_since(Instant::now());
        std::thread::sleep(wait.min(Duration::from_millis(200)));
    }
    Ok(())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn normalize_panel_url(raw: &str) -> Result<String, BoxError> {
    let raw = raw.trim();
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or("panel must be an http(s) URL")?;
    if scheme != "https" && scheme != "http" {
        return Err("panel must be an http(s) URL".into());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("panel must be an http(s) URL".into());
    }
    let host = authority
        .rsplit('@')
        .next()
        .unwrap_or("")
        .trim_start_matches('[')
        .split(']')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    if scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" {
        return Err("panel URL must use https outside localhost".into());
    }
    let path = rest[authority.len()..]
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/');
    Ok(format!("{scheme}://{authority}{path}"))
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join(".panel.json")
}

fn save_state(dir: &Path, state: &PanelState) -> Result<(), BoxError> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let mut data = serde_json::to_vec_pretty(state)?;
    data.push(b'\n');
    let tmp = dir.join(".panel.json.tmp");
    fs::write(&tmp, &data)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, state_path(dir))?;
    Ok(())
}

fn load_state(dir: &Path) -> Result<PanelState, BoxError> {
    let data = fs::read(state_path(dir)).map_err(|e| format!("read panel state: {e}"))?;
    let state: PanelState = serde_json::from_slice(&data)?;
    if state.panel_url.is_empty() || state.node_id.is_empty() || state.token.is_empty() {
        return Err("panel state is incomplete; run enroll again".into());
    }
    Ok(state)
}

fn clamp_interval(seconds: i64) -> u64 {
    seconds.clamp(3, 300) as u64
}

fn backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(6);
    let seconds = (3u64 << shift).min(300);
    let jitter_ms = unix_now().unsigned_abs() % 1000;
    Duration::from_secs(seconds) + Duration::from_millis(jitter_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as IoRead, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn interval_and_backoff() {
        assert_eq!(clamp_interval(1), 3);
        assert_eq!(clamp_interval(30), 30);
        assert_eq!(clamp_interval(999), 300);
        assert!(backoff(1) >= Duration::from_secs(3));
        assert!(backoff(20) <= Duration::from_secs(301));
    }

    #[test]
    fn normalize_url() {
        assert!(normalize_panel_url("http://example.com").is_err());
        assert_eq!(
            normalize_panel_url("https://panel.example.com/").unwrap(),
            "https://panel.example.com"
        );
        assert_eq!(
            normalize_panel_url("http://127.0.0.1:8787/").unwrap(),
            "http://127.0.0.1:8787"
        );
    }

    #[test]
    fn state_round_trip() {
        let dir = std::env::temp_dir().join(format!("sub-agent-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let state = PanelState {
            panel_url: "https://panel.example.com".into(),
            node_id: "n1".into(),
            token: "secret".into(),
            variant: VARIANT.into(),
        };
        save_state(&dir, &state).unwrap();
        let mode = fs::metadata(state_path(&dir)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(load_state(&dir).unwrap(), state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn panel_client_enroll_and_report() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen2 = seen.clone();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read headers, then body per Content-Length.
                let mut header_end = None;
                let mut content_length = 0usize;
                loop {
                    let n = stream.read(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                            for line in head.lines() {
                                if let Some(v) = line.strip_prefix("content-length:") {
                                    content_length = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if let Some(he) = header_end {
                        if buf.len() >= he + content_length {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                seen2.lock().unwrap().push(text.clone());
                let body = if text.contains("/api/v1/enroll") {
                    r#"{"node_id":"n1","token":"secret","next_interval_seconds":29}"#
                } else {
                    r#"{"next_interval_seconds":3,"commands":[]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(), body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let client = PanelClient::new(&format!("http://{addr}"));
        let mut col = Collector::new("/");
        let enrolled = client
            .enroll(&EnrollRequest {
                code: "code".into(),
                variant: VARIANT.into(),
                static_info: col.static_info(VARIANT, PROXY_CAPABLE, VERSION),
            })
            .unwrap();
        assert_eq!(enrolled.node_id, "n1");
        let samples = vec![col.sample(), col.sample()];
        let resp = client
            .report(
                &enrolled.token,
                &ReportRequest {
                    seq: 1,
                    samples: &samples,
                    events: &[],
                    static_info: None,
                },
            )
            .unwrap();
        assert_eq!(resp.next_interval_seconds, 3);
        server.join().unwrap();
        let seen = seen.lock().unwrap();
        assert!(
            seen[0].contains("\"code\": \"code\""),
            "enroll body: {}",
            seen[0]
        );
        assert!(
            seen[1]
                .to_lowercase()
                .contains("authorization: bearer secret"),
            "report head: {}",
            seen[1]
        );
    }
}
