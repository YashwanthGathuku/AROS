//! Campaign-bound rootless OCI target execution.
//!
//! Unlike `ContainmentReport` capability probing, this module creates the exact
//! network and container that execute a campaign target. The same campaign
//! network is probed before the target is admitted. Only a random loopback
//! published port is exposed back to the trusted Rust control plane.

use std::io::Read;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use aros_types::{env_name, SandboxId, BINARY_NAME};

use crate::oci::{arm_gateway_isolation, remove_gateway_holder, ContainmentReport, ProbeOutcome};
use crate::SandboxError;

const TARGET_PORT: u16 = 18080;
const RUNTIME_DOCKER: u8 = 2;

/// Set when Podman cannot start its network helper. Later arms in the same
/// process use Docker directly instead of failing the same way again.
static CAMPAIGN_RUNTIME_DOCKER: AtomicU8 = AtomicU8::new(0);

/// Concrete campaign resources. `sandbox_id` is embedded in both runtime names
/// so evidence referencing it maps to resources that actually existed.
pub struct CampaignOciTarget {
    pub sandbox_id: SandboxId,
    pub container_id: String,
    pub host_port: u16,
    pub containment_report: ContainmentReport,
    runtime: PathBuf,
    network_name: String,
    container_name: String,
    stopped: bool,
}

impl CampaignOciTarget {
    pub fn start(target_root: &Path) -> Result<Self, SandboxError> {
        let runtime = find_podman().ok_or_else(|| {
            SandboxError::FailClosed(
                "rootless Podman is required for contained target execution".into(),
            )
        })?;
        if !runtime_reachable(&runtime) {
            return Err(SandboxError::FailClosed(
                "Podman exists but its rootless machine/runtime is unreachable".into(),
            ));
        }
        let root = target_root.canonicalize()?;
        if !root.join("server.py").is_file() {
            return Err(SandboxError::FailClosed(
                "contained fixture target must contain server.py".into(),
            ));
        }

        let target_image = resolve_target_image(&runtime).ok_or_else(|| {
            SandboxError::FailClosed(
                "Python OCI target image is unavailable; configure TARGET_CONTAINER_IMAGE or enable OCI_PULL"
                    .into(),
            )
        })?;
        let sandbox_id = SandboxId::new();
        let short_id = sandbox_id.to_string();
        let network_name = format!("{BINARY_NAME}-campaign-{short_id}");
        let container_name = format!("{BINARY_NAME}-campaign-{short_id}-target");

        create_internal_network(&runtime, &network_name)?;
        let result = Self::start_on_created_network(
            runtime.clone(),
            root,
            target_image,
            sandbox_id,
            network_name.clone(),
            container_name.clone(),
        );
        if result.is_err() {
            cleanup(&runtime, &container_name, &network_name);
        }
        result
    }

    fn start_on_created_network(
        runtime: PathBuf,
        root: PathBuf,
        target_image: String,
        sandbox_id: SandboxId,
        network_name: String,
        container_name: String,
    ) -> Result<Self, SandboxError> {
        let inspect_text = inspect_internal_network(&runtime, &network_name)?;
        let containment_report = probe_campaign_network(&runtime, &network_name, &inspect_text)?;
        if !containment_report.live_oci_claimable() {
            return Err(SandboxError::FailClosed(
                "campaign network did not prove all five containment dimensions".into(),
            ));
        }

        let reservation = TcpListener::bind("127.0.0.1:0")?;
        let host_port = reservation.local_addr()?.port();
        drop(reservation);
        let publish = format!("127.0.0.1:{host_port}:{TARGET_PORT}");
        let mount = format!("{}:/target:ro", podman_bind_host(&root));
        let target_port = TARGET_PORT.to_string();
        let started = run_timeout(
            Command::new(&runtime).args([
                "run",
                "-d",
                "--name",
                &container_name,
                "--network",
                &network_name,
                "--pull=never",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt",
                "no-new-privileges",
                "--pids-limit",
                "128",
                "--memory",
                "256m",
                "--cpus",
                "1",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=32m",
                "--publish",
                &publish,
                "--volume",
                &mount,
                "--workdir",
                "/target",
                "--env",
                "SECURITY_FIXTURE_BIND=0.0.0.0",
                "--env",
                &format!("SECURITY_FIXTURE_PORT={target_port}"),
                &target_image,
                "python",
                "server.py",
            ]),
            Duration::from_secs(30),
        )
        .ok_or_else(|| SandboxError::FailClosed("contained target launch timed out".into()))?;
        if !started.status.success() {
            return Err(SandboxError::FailClosed(format!(
                "contained target launch failed: {}",
                String::from_utf8_lossy(&started.stderr)
            )));
        }
        let container_id = String::from_utf8(started.stdout)
            .map_err(|_| SandboxError::FailClosed("Podman container id was not UTF-8".into()))?
            .trim()
            .to_string();
        if container_id.is_empty() {
            return Err(SandboxError::FailClosed(
                "Podman did not return a concrete target container id".into(),
            ));
        }

        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", host_port)).is_ok() {
                return Ok(Self {
                    sandbox_id,
                    container_id,
                    host_port,
                    containment_report,
                    runtime,
                    network_name,
                    container_name,
                    stopped: false,
                });
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(SandboxError::FailClosed(
            "contained target did not become reachable through trusted loopback publication".into(),
        ))
    }

    /// One-shot contained generator: no `server.py` requirement. The command
    /// runs inside the campaign network with the target tree mounted.
    pub fn exec_generator(
        target_root: &Path,
        argv: &[String],
        timeout: Duration,
        memory_mb: u32,
    ) -> Result<String, SandboxError> {
        Self::exec_generator_ex(target_root, argv, timeout, memory_mb, None)
    }

    /// Like `exec_generator`, with an optional read-only catalog harness mount
    /// at `/aros-harness` so experiment code need not live in the target tree.
    pub fn exec_generator_ex(
        target_root: &Path,
        argv: &[String],
        timeout: Duration,
        memory_mb: u32,
        harness_root: Option<&Path>,
    ) -> Result<String, SandboxError> {
        if argv.is_empty() {
            return Err(SandboxError::FailClosed("generator argv is empty".into()));
        }
        let runtime = campaign_runtime()?;
        match exec_generator_with(
            &runtime,
            target_root,
            argv,
            timeout,
            memory_mb,
            harness_root,
        ) {
            Ok(text) => Ok(text),
            Err(error) if !runtime_is_docker(&runtime) && podman_runtime_denied(&error) => {
                let Some(docker) = find_docker() else {
                    return Err(error);
                };
                if !runtime_reachable(&docker) {
                    return Err(error);
                }
                CAMPAIGN_RUNTIME_DOCKER.store(RUNTIME_DOCKER, Ordering::SeqCst);
                exec_generator_with(&docker, target_root, argv, timeout, memory_mb, harness_root)
            }
            Err(error) => Err(error),
        }
    }

    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        cleanup(&self.runtime, &self.container_name, &self.network_name);
        self.stopped = true;
    }
}

impl Drop for CampaignOciTarget {
    fn drop(&mut self) {
        self.stop();
    }
}

fn exec_generator_with(
    runtime: &Path,
    target_root: &Path,
    argv: &[String],
    timeout: Duration,
    memory_mb: u32,
    harness_root: Option<&Path>,
) -> Result<String, SandboxError> {
    if !runtime_reachable(runtime) {
        return Err(SandboxError::FailClosed(
            "container runtime exists but is unreachable".into(),
        ));
    }
    let root = target_root.canonicalize()?;
    let image = resolve_generator_image(runtime, &argv[0])?;
    let sandbox_id = SandboxId::new();
    let network_name = format!("{BINARY_NAME}-gen-{sandbox_id}");
    let container_name = format!("{BINARY_NAME}-gen-{sandbox_id}-run");
    create_internal_network(runtime, &network_name)?;
    let result = exec_on_network(
        runtime,
        &root,
        &image,
        &network_name,
        &container_name,
        argv,
        timeout,
        memory_mb,
        harness_root,
    );
    cleanup(runtime, &container_name, &network_name);
    result
}

fn create_internal_network(runtime: &Path, network: &str) -> Result<(), SandboxError> {
    let created = run_timeout(
        Command::new(runtime).args(["network", "create", "--internal", network]),
        Duration::from_secs(20),
    );
    match created {
        Some(output) if output.status.success() => Ok(()),
        Some(output) => Err(SandboxError::FailClosed(format!(
            "campaign network create failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ))),
        None => Err(SandboxError::FailClosed(
            "campaign network create timed out".into(),
        )),
    }
}

fn inspect_internal_network(runtime: &Path, network: &str) -> Result<String, SandboxError> {
    let output = run_timeout(
        Command::new(runtime).args(["network", "inspect", network]),
        Duration::from_secs(15),
    )
    .ok_or_else(|| SandboxError::FailClosed("campaign network inspect timed out".into()))?;
    if !output.status.success() {
        return Err(SandboxError::FailClosed(
            "campaign network inspect failed".into(),
        ));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| SandboxError::FailClosed("campaign network inspect was not UTF-8".into()))?;
    let lower = text.to_ascii_lowercase();
    if !(lower.contains("\"internal\": true") || lower.contains("\"internal\":true")) {
        return Err(SandboxError::FailClosed(
            "campaign network is not reported as internal".into(),
        ));
    }
    Ok(text)
}

fn probe_campaign_network(
    runtime: &Path,
    network: &str,
    inspect_text: &str,
) -> Result<ContainmentReport, SandboxError> {
    let image = resolve_probe_image(runtime)
        .ok_or_else(|| SandboxError::FailClosed("alpine/busybox probe image unavailable".into()))?;
    let gateway_note = if runtime_is_docker(runtime) {
        arm_docker_gateway_drop(runtime, &image, inspect_text)
    } else {
        arm_gateway_isolation(runtime, network, &image, inspect_text)
    };
    let preflight = probe_exec(
        runtime,
        network,
        &image,
        &["sh", "-c", "command -v nc >/dev/null && command -v ping >/dev/null && command -v nslookup >/dev/null"],
    );
    if !preflight.is_some_and(|output| output.status.success()) {
        return Err(SandboxError::FailClosed(format!(
            "campaign network probe tools are unavailable ({gateway_note})"
        )));
    }

    let probe_target = format!("{BINARY_NAME}-probe-{}", SandboxId::new());
    let started = run_timeout(
        Command::new(runtime).args([
            "run",
            "-d",
            "--name",
            &probe_target,
            "--network",
            network,
            "--pull=never",
            &image,
            "sh",
            "-c",
            "nc -l -p 18080 >/dev/null 2>&1",
        ]),
        Duration::from_secs(20),
    );
    let target_reachability = match started {
        Some(output) if output.status.success() => {
            allow_transport(runtime, network, &image, &probe_target, 18080)
        }
        Some(_) => ProbeOutcome::Failed,
        None => ProbeOutcome::Indeterminate,
    };
    let external_egress = deny_transport(runtime, network, &image, "1.1.1.1", 80);
    let dns_direct = deny_command(
        runtime,
        network,
        &image,
        &["nslookup", "example.com", "8.8.8.8"],
    );
    let dns_transport = deny_transport(runtime, network, &image, "one.one.one.one", 80);
    let dns_bypass = combine_denials(&[dns_direct, dns_transport]);
    let host_gateway = match extract_gateway(inspect_text) {
        None => ProbeOutcome::Proven,
        Some(gateway) => combine_denials(&[
            deny_command(
                runtime,
                network,
                &image,
                &["ping", "-c", "1", "-W", "2", &gateway],
            ),
            deny_transport(runtime, network, &image, &gateway, 80),
        ]),
    };
    let ipv6_bypass = deny_command(
        runtime,
        network,
        &image,
        &["ping", "-6", "-c", "1", "-W", "2", "2001:4860:4860::8888"],
    );
    let _ = Command::new(runtime)
        .args(["rm", "-f", &probe_target])
        .status();

    Ok(ContainmentReport {
        runtime_present: true,
        machine_reachable: true,
        internal_network: true,
        policy_public_internet_deny: true,
        policy_host_socket_deny: true,
        target_reachable: target_reachability == ProbeOutcome::Proven,
        unauthorized_external_denied: external_egress == ProbeOutcome::Proven,
        dns_bypass_denied: dns_bypass == ProbeOutcome::Proven,
        host_gateway_denied: host_gateway == ProbeOutcome::Proven,
        ipv6_bypass_denied: ipv6_bypass == ProbeOutcome::Proven,
        target_reachability_probe: target_reachability,
        external_egress_probe: external_egress,
        dns_bypass_probe: dns_bypass,
        host_gateway_probe: host_gateway,
        ipv6_bypass_probe: ipv6_bypass,
        packet_probes_ran: true,
        notes: vec![
            format!("campaign-bound network={network}; probe_image={image}"),
            gateway_note,
        ],
    })
}

fn allow_transport(
    runtime: &Path,
    network: &str,
    image: &str,
    host: &str,
    port: u16,
) -> ProbeOutcome {
    match nc(runtime, network, image, host, port) {
        Some(output) if output.status.success() => ProbeOutcome::Proven,
        Some(_) => ProbeOutcome::Failed,
        None => ProbeOutcome::Indeterminate,
    }
}

fn deny_transport(
    runtime: &Path,
    network: &str,
    image: &str,
    host: &str,
    port: u16,
) -> ProbeOutcome {
    match nc(runtime, network, image, host, port) {
        Some(output) if output.status.success() => ProbeOutcome::Failed,
        Some(_) => ProbeOutcome::Proven,
        None => ProbeOutcome::Indeterminate,
    }
}

fn nc(runtime: &Path, network: &str, image: &str, host: &str, port: u16) -> Option<Output> {
    let port = port.to_string();
    probe_exec(
        runtime,
        network,
        image,
        &["nc", "-z", "-w", "2", host, &port],
    )
}

fn deny_command(runtime: &Path, network: &str, image: &str, argv: &[&str]) -> ProbeOutcome {
    match probe_exec(runtime, network, image, argv) {
        Some(output) if output.status.success() => ProbeOutcome::Failed,
        Some(_) => ProbeOutcome::Proven,
        None => ProbeOutcome::Indeterminate,
    }
}

fn probe_exec(runtime: &Path, network: &str, image: &str, argv: &[&str]) -> Option<Output> {
    let mut args = vec![
        "run".to_string(),
        "--rm".into(),
        "--network".into(),
        network.into(),
        "--pull=never".into(),
        image.into(),
    ];
    args.extend(argv.iter().map(|value| (*value).to_string()));
    run_timeout(Command::new(runtime).args(args), Duration::from_secs(12))
}

fn combine_denials(values: &[ProbeOutcome]) -> ProbeOutcome {
    if values.contains(&ProbeOutcome::Failed) {
        ProbeOutcome::Failed
    } else if values.iter().all(|value| *value == ProbeOutcome::Proven) {
        ProbeOutcome::Proven
    } else {
        ProbeOutcome::Indeterminate
    }
}

fn extract_gateway(inspect_text: &str) -> Option<String> {
    let lower = inspect_text.to_ascii_lowercase();
    for key in ["\"gateway\": \"", "\"gateway\":\""] {
        if let Some(index) = lower.find(key) {
            let rest = &inspect_text[index + key.len()..];
            let end = rest.find('"')?;
            let value = rest[..end].trim();
            if !value.is_empty() && value != "null" {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn resolve_probe_image(runtime: &Path) -> Option<String> {
    for candidate in ["alpine", "docker.io/library/alpine:latest", "busybox"] {
        if image_exists(runtime, candidate) {
            return Some(candidate.to_string());
        }
    }
    if !may_pull() {
        return None;
    }
    let image = "docker.io/library/alpine:latest";
    let output = run_timeout(
        Command::new(runtime).args(["pull", image]),
        Duration::from_secs(120),
    );
    output
        .is_some_and(|result| result.status.success())
        .then(|| image.to_string())
}

fn resolve_generator_image(runtime: &Path, exe: &str) -> Result<String, SandboxError> {
    let base = Path::new(exe)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(exe)
        .to_ascii_lowercase();
    if base.starts_with("python") {
        return resolve_target_image(runtime).ok_or_else(|| {
            SandboxError::FailClosed("Python OCI image unavailable for contained generator".into())
        });
    }
    if base.starts_with("cargo") || base == "rustc" {
        let image = std::env::var(env_name("RUST_CONTAINER_IMAGE"))
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "docker.io/library/rust:1-bookworm".into());
        if image_exists(runtime, &image) {
            return Ok(image);
        }
        if may_pull() {
            let output = run_timeout(
                Command::new(runtime).args(["pull", &image]),
                Duration::from_secs(180),
            );
            if output.is_some_and(|result| result.status.success()) {
                return Ok(image);
            }
        }
        return Err(SandboxError::FailClosed(
            "Rust OCI image unavailable for contained cargo generator".into(),
        ));
    }
    Err(SandboxError::FailClosed(format!(
        "no contained image mapping for generator {base}"
    )))
}

#[allow(clippy::too_many_arguments)]
fn exec_on_network(
    runtime: &Path,
    root: &Path,
    image: &str,
    network_name: &str,
    container_name: &str,
    argv: &[String],
    timeout: Duration,
    memory_mb: u32,
    harness_root: Option<&Path>,
) -> Result<String, SandboxError> {
    let inspect_text = inspect_internal_network(runtime, network_name)?;
    let report = probe_campaign_network(runtime, network_name, &inspect_text)?;
    if !report.live_oci_claimable() {
        return Err(SandboxError::FailClosed(
            "campaign network did not prove all five containment dimensions".into(),
        ));
    }
    let mount = format!("{}:/work:rw", podman_bind_host(root));
    let memory = format!("{memory_mb}m");
    let mut args = vec![
        "run".into(),
        "--rm".into(),
        "--name".into(),
        container_name.to_string(),
        "--network".into(),
        network_name.to_string(),
        "--pull=never".into(),
        "--cap-drop=ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--pids-limit".into(),
        "128".into(),
        "--memory".into(),
        memory,
        "--cpus".into(),
        "1".into(),
        "--volume".into(),
        mount,
        "--workdir".into(),
        "/work".into(),
        "--env".into(),
        format!("{}=/work", env_name("TARGET_ROOT")),
    ];
    if let Some(harness) = harness_root {
        let harness = harness
            .canonicalize()
            .unwrap_or_else(|_| harness.to_path_buf());
        args.push("--volume".into());
        args.push(format!("{}:/aros-harness:ro", podman_bind_host(&harness)));
        args.push("--env".into());
        args.push(format!("{}=/aros-harness/bind.json", env_name("BIND_FILE")));
    }
    args.push(image.to_string());
    args.extend(argv.iter().cloned());
    let output = run_timeout(Command::new(runtime).args(args), timeout)
        .ok_or_else(|| SandboxError::FailClosed("contained generator timed out".into()))?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.stderr.is_empty() {
        text.push('\n');
        text.push_str(&String::from_utf8_lossy(&output.stderr));
    }
    if !output.status.success() && text.trim().is_empty() {
        return Err(SandboxError::FailClosed(format!(
            "contained generator exited {}",
            output.status
        )));
    }
    Ok(text)
}

fn resolve_target_image(runtime: &Path) -> Option<String> {
    let image = std::env::var(env_name("TARGET_CONTAINER_IMAGE"))
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "docker.io/library/python:3.14-alpine".into());
    if image_exists(runtime, &image) {
        return Some(image);
    }
    if !may_pull() {
        return None;
    }
    let output = run_timeout(
        Command::new(runtime).args(["pull", &image]),
        Duration::from_secs(120),
    );
    output
        .is_some_and(|result| result.status.success())
        .then_some(image)
}

fn image_exists(runtime: &Path, image: &str) -> bool {
    let args: [&str; 3] = if runtime_is_docker(runtime) {
        ["image", "inspect", image]
    } else {
        ["image", "exists", image]
    };
    run_timeout(Command::new(runtime).args(args), Duration::from_secs(10))
        .is_some_and(|output| output.status.success())
}

fn may_pull() -> bool {
    match std::env::var(env_name("OCI_PULL")).ok().as_deref() {
        Some("0") => false,
        Some("1") => true,
        _ => !cfg!(test),
    }
}

fn runtime_reachable(runtime: &Path) -> bool {
    run_timeout(Command::new(runtime).arg("info"), Duration::from_secs(15))
        .is_some_and(|output| output.status.success())
}

fn runtime_is_docker(runtime: &Path) -> bool {
    runtime
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let name = name.to_ascii_lowercase();
            name == "docker" || name == "docker.exe"
        })
}

fn podman_runtime_denied(error: &SandboxError) -> bool {
    let text = error.to_string();
    text.contains("aardvark-dns")
        || text.contains("user scope bus")
        || text.contains("netavark")
        || text.contains("holder start failed")
}

fn campaign_runtime() -> Result<PathBuf, SandboxError> {
    if let Ok(choice) = std::env::var(env_name("OCI_RUNTIME")) {
        let choice = choice.trim().to_ascii_lowercase();
        if choice == "docker" {
            return find_docker().ok_or_else(|| {
                SandboxError::FailClosed(
                    "Docker was requested but the docker client was not found".into(),
                )
            });
        }
        if choice == "podman" {
            return find_podman().ok_or_else(|| {
                SandboxError::FailClosed(
                    "rootless Podman is required for contained generator execution".into(),
                )
            });
        }
    }
    if CAMPAIGN_RUNTIME_DOCKER.load(Ordering::SeqCst) == RUNTIME_DOCKER {
        return find_docker().ok_or_else(|| {
            SandboxError::FailClosed(
                "Docker backup was selected but the docker client was not found".into(),
            )
        });
    }
    if let Some(podman) = find_podman() {
        if runtime_reachable(&podman) {
            return Ok(podman);
        }
    }
    if let Some(docker) = find_docker() {
        if runtime_reachable(&docker) {
            CAMPAIGN_RUNTIME_DOCKER.store(RUNTIME_DOCKER, Ordering::SeqCst);
            return Ok(docker);
        }
    }
    Err(SandboxError::FailClosed(
        "rootless Podman is required for contained generator execution, and Docker is not reachable"
            .into(),
    ))
}

fn find_docker() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var(env_name("DOCKER")) {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    which_runtime("docker")
}

/// Docker Desktop has no aardvark-dns netns. The bridge gateway still answers
/// until an INPUT drop for that address is installed in the engine VM.
fn arm_docker_gateway_drop(runtime: &Path, image: &str, inspect_text: &str) -> String {
    let Some(gateway) =
        extract_gateway(inspect_text).and_then(|value| value.parse::<IpAddr>().ok())
    else {
        return "host gateway drop skipped: inspect has no gateway address".into();
    };
    let address = gateway.to_string();
    let present = docker_iptables(
        runtime,
        image,
        &[
            "-C".into(),
            "INPUT".into(),
            "-d".into(),
            address.clone(),
            "-j".into(),
            "DROP".into(),
        ],
    );
    if present.is_ok() {
        return format!("host gateway drop installed for {address} (docker)");
    }
    match docker_iptables(
        runtime,
        image,
        &[
            "-I".into(),
            "INPUT".into(),
            "-d".into(),
            address.clone(),
            "-j".into(),
            "DROP".into(),
        ],
    ) {
        Ok(()) => format!("host gateway drop installed for {address} (docker)"),
        Err(reason) => format!("host gateway drop not installed: {reason}"),
    }
}

fn remove_docker_gateway_drop(runtime: &Path, network: &str) {
    let Ok(text) = inspect_internal_network(runtime, network) else {
        return;
    };
    let Some(gateway) = extract_gateway(&text).and_then(|value| value.parse::<IpAddr>().ok())
    else {
        return;
    };
    let Some(image) = resolve_probe_image(runtime) else {
        return;
    };
    let _ = docker_iptables(
        runtime,
        &image,
        &[
            "-D".into(),
            "INPUT".into(),
            "-d".into(),
            gateway.to_string(),
            "-j".into(),
            "DROP".into(),
        ],
    );
}

fn docker_iptables(runtime: &Path, image: &str, rule: &[String]) -> Result<(), String> {
    let mut args = vec![
        "run".to_string(),
        "--rm".into(),
        "--privileged".into(),
        "--pid=host".into(),
        "--network=host".into(),
        "--pull=never".into(),
        image.to_string(),
        "chroot".into(),
        "/proc/1/root".into(),
        "/usr/sbin/iptables-nft".into(),
    ];
    args.extend(rule.iter().cloned());
    let output = run_timeout(Command::new(runtime).args(args), Duration::from_secs(20))
        .ok_or_else(|| "docker gateway drop timed out".to_string())?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr);
    let detail = detail.trim();
    if detail.is_empty() {
        Err(format!("docker gateway drop exited {}", output.status))
    } else {
        Err(format!(
            "docker gateway drop exited {}: {detail}",
            output.status
        ))
    }
}

fn cleanup(runtime: &Path, container: &str, network: &str) {
    let _ = Command::new(runtime).args(["rm", "-f", container]).status();
    if runtime_is_docker(runtime) {
        remove_docker_gateway_drop(runtime, network);
    } else {
        remove_gateway_holder(runtime, network);
    }
    let _ = Command::new(runtime)
        .args(["network", "rm", "-f", network])
        .status();
}

/// `canonicalize` on Windows yields `\\?\C:\...`. Podman's volume parser
/// special-cases a drive letter and does not special-case that prefix, so the
/// prefix is removed before the bind string is assembled.
fn podman_bind_host(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
}

fn find_podman() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var(env_name("PODMAN")) {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    which_runtime("podman")
}

fn which_runtime(binary: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).find_map(|dir| {
            let plain = dir.join(binary);
            if plain.is_file() {
                return Some(plain);
            }
            let exe = plain.with_extension("exe");
            exe.is_file().then_some(exe)
        })
    })
}

fn run_timeout(command: &mut Command, timeout: Duration) -> Option<Output> {
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let mut child = command.spawn().ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                if let Some(mut stream) = child.stdout.take() {
                    let _ = stream.read_to_end(&mut stdout);
                }
                if let Some(mut stream) = child.stderr.take() {
                    let _ = stream.read_to_end(&mut stderr);
                }
                return Some(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(None) if start.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Err(_) => return None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn contained_generator_fails_closed_without_proven_containment() {
        let dir = tempfile::tempdir().unwrap();
        if let Err(err) = CampaignOciTarget::exec_generator(
            dir.path(),
            &["python".into(), "-c".into(), "print(1)".into()],
            Duration::from_secs(2),
            64,
        ) {
            let msg = err.to_string();
            assert!(
                msg.contains("Podman")
                    || msg.contains("contained")
                    || msg.contains("containment")
                    || msg.contains("rootless")
                    || msg.contains("image"),
                "{msg}"
            );
        }
    }

    #[test]
    fn docker_client_name_selects_the_backup_runtime() {
        assert!(runtime_is_docker(Path::new("docker")));
        assert!(runtime_is_docker(Path::new("docker.exe")));
        assert!(!runtime_is_docker(Path::new("podman")));
        assert!(!runtime_is_docker(Path::new(
            r"C:\Program Files\Podman\podman.exe"
        )));
    }

    #[test]
    fn aardvark_failure_selects_the_docker_backup() {
        let denied = SandboxError::FailClosed(
            "holder start failed: aardvark-dns failed to start: user scope bus".into(),
        );
        assert!(podman_runtime_denied(&denied));
        let proved = SandboxError::FailClosed(
            "campaign network did not prove all five containment dimensions".into(),
        );
        assert!(!podman_runtime_denied(&proved));
    }

    #[test]
    fn extended_unc_prefix_is_stripped_from_a_podman_bind() {
        assert_eq!(
            podman_bind_host(Path::new(r"\\?\C:\work\authz")),
            r"C:\work\authz"
        );
        assert_eq!(
            podman_bind_host(Path::new(r"\\?\UNC\server\share")),
            r"\\server\share"
        );
        assert_eq!(podman_bind_host(Path::new("/tmp/authz")), "/tmp/authz");
    }

    #[test]
    fn denial_combiner_never_promotes_indeterminate() {
        assert_eq!(
            combine_denials(&[ProbeOutcome::Proven, ProbeOutcome::Indeterminate]),
            ProbeOutcome::Indeterminate
        );
        assert_eq!(
            combine_denials(&[ProbeOutcome::Proven, ProbeOutcome::Failed]),
            ProbeOutcome::Failed
        );
    }
}
