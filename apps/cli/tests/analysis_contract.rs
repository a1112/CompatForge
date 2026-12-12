use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("compatforge-cli-analysis-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn write_json(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_compatforge-cli"))
}

fn success(output: Output) -> Value {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).unwrap()
}

fn error_code(output: Output, expected: &str) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["schemaVersion"], "1");
    assert_eq!(error["error"]["code"], expected);
}

fn session(config: &Path, service: &Path, requests: &[Value]) -> Vec<Value> {
    let mut process = cli()
        .arg("api-session")
        .arg(config)
        .arg(service)
        .arg("--continue-on-error")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = process.stdin.take().unwrap();
    for request in requests {
        writeln!(input, "{request}").unwrap();
    }
    drop(input);
    let output = process.wait_with_output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn existing_cli_and_versioned_session_share_inspection_planning_and_error_codes() {
    let case = Fixture::new();
    let executable = case.0.join("console.exe");
    fs::write(&executable, include_bytes!("../../../tests/fixtures/hello-x86_64.exe")).unwrap();
    let broken = case.0.join("invalid.exe");
    fs::write(&broken, b"ordinary non-PE input").unwrap();

    let mut config: Value =
        serde_json::from_str(include_str!("../../../examples/context-config.linux-arm64.json")).unwrap();
    config["storageRoot"] = json!(case.0.join("storage"));
    let config_file = case.write_json("core.json", &config);
    config["capabilities"]["runtimeProviders"] = json!([]);
    config["runtimeBindings"] = json!([]);
    let without_provider = case.write_json("without-provider.json", &config);
    let service = case.write_json(
        "service.json",
        &json!({"schemaVersion":"1", "serviceRoot":case.0.join("service")}),
    );
    let mut request: Value = serde_json::from_str(include_str!("../../../examples/launch-request.json")).unwrap();
    request["executable"]["path"] = json!(executable);
    request["constraints"]["networkPolicy"] = json!("deny");
    let request_file = case.write_json("launch.json", &request);

    let report = success(cli().arg("inspect").arg(&executable).output().unwrap());
    let plan = success(cli().arg("plan").arg(&config_file).arg(&request_file).output().unwrap());
    assert_eq!(report["architecture"], "x86_64");
    assert_eq!(plan["runtime"]["provider"], "wine");
    assert_eq!(plan["sandbox"]["network"], "deny");

    let inspect_request = |id: &str, path: &Path| json!({"schemaVersion":"1", "requestId":id, "operation":"executables.inspect", "payload":{"path":path}});
    let plan_request = json!({"schemaVersion":"1", "requestId":"plan", "operation":"launch.plan", "payload":request});
    let responses = session(
        &config_file,
        &service,
        &[
            inspect_request("invalid", &broken),
            inspect_request("read", &executable),
            plan_request.clone(),
        ],
    );
    assert_eq!(responses.len(), 3);
    assert_eq!(responses[0]["requestId"], "invalid");
    assert_eq!(responses[0]["error"]["code"], "invalid-executable");
    assert_eq!(responses[1]["result"], report);
    assert_eq!(responses[2]["result"], plan);
    assert_eq!(
        session(&without_provider, &service, &[plan_request])[0]["error"]["code"],
        "provider-unavailable"
    );

    error_code(
        cli().args(["--json-errors", "inspect"]).arg(&broken).output().unwrap(),
        "invalid-executable",
    );
    error_code(
        cli()
            .args(["--json-errors", "plan"])
            .arg(&without_provider)
            .arg(&request_file)
            .output()
            .unwrap(),
        "provider-unavailable",
    );
    let legacy = cli().arg("inspect").arg(&broken).output().unwrap();
    assert_eq!(legacy.status.code(), Some(1));
    assert!(String::from_utf8(legacy.stderr)
        .unwrap()
        .starts_with("compatforge-cli: "));
    assert!(!case.0.join("storage/guest-artifacts").exists());
}
