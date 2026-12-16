"""Local document/schema checks. No probe, provider or installer is executed."""
import copy
import json
import tomllib
from pathlib import Path
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

root = Path(__file__).resolve().parents[2]

def read(file):
    return json.loads((root / file).read_text())

schemas = {name: read(f"schemas/{name}.schema.json")
           for name in ["service-request", "launch-request", "launch-plan"]}
registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas.values())
validators = {key: Draft202012Validator(s, registry=registry) for key, s in schemas.items()}
for value in schemas.values():
    Draft202012Validator.check_schema(value)
checks = []

def check(label, schema, payload, expected):
    valid = validators[schema].is_valid(payload)
    assert valid == expected, (label, valid)
    checks.append({"case": label, "acceptedBySchema": valid})

request = read("examples/launch-request.json")
plan = read("examples/launch-plan.json")
service = read("examples/service-request-applications-list.json")
check("existing local service request", "service-request", service, True)
check("example request, remote permission enabled", "launch-request", request, True)
check("example compiled plan with Wine provider", "launch-plan", plan, True)
assert request["constraints"]["allowRemote"] is True
assert plan["runtime"]["provider"] == "wine"
assert request["requestId"] == plan["requestId"]
for value, expected in [(True, True), (False, True), ("true", False), (None, False)]:
    item = copy.deepcopy(request)
    if value is None:
        del item["constraints"]["allowRemote"]
    else:
        item["constraints"]["allowRemote"] = value
    check("launch.plan allowRemote=" + repr(value), "service-request",
          dict(service, operation="launch.plan", payload=item), expected)
remote = copy.deepcopy(plan)
remote["runtime"]["provider"] = "remote"
remote["translator"] = {"provider": "remote"}
remote["graphics"] = {"backend": "remote"}
remote["process"] = {"executable": "fixture", "arguments": [], "environment": {}, "workingDirectory": "fixture"}
remote.pop("mounts")
remote["lifecycle"].pop("wineserver")
remote["decisionTrace"] = ["synthetic schema-only check"]
check("synthetic remote label in a plan", "launch-plan", remote, True)
check("unregistered remote operation", "service-request", dict(service, operation="remote.launch"), False)
workspace = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]
members = workspace["members"]
assert not any("remote" in name for name in members)
assert "compatforge-runtime-remote" in (root / "docs/architecture/component-model.md").read_text()
selector = (root / "crates/compatforge-orchestrator/src/lib.rs").read_text()
assert "RuntimeKind::Remote && !request.constraints.allow_remote" in selector
assert "available_provider(&capabilities.runtime_providers, kind.as_str())" in selector
assert "MissingRuntimeBinding(runtime_provider.id.clone())" in selector
print(json.dumps({"scope": "Draft 2020-12 schema and static source checks only",
                  "checks": checks, "workspaceMembers": len(members),
                  "remoteNamedCrate": False, "runtimeOrProbeStarted": False,
                  "existingExampleProvider": plan["runtime"]["provider"]}, indent=2))
