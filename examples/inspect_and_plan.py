#!/usr/bin/env python3
"""Inspect a selected PE and preview its plan through the local CompatForge CLI."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path, help="path to compatforge-cli")
    parser.add_argument("context", type=Path, help="caller-owned CoreConfig JSON")
    parser.add_argument("service", type=Path, help="ServiceConfig JSON with a private serviceRoot")
    parser.add_argument("request", type=Path, help="LaunchRequest JSON with an absolute executable.path")
    args = parser.parse_args()
    launch = json.loads(args.request.read_text(encoding="utf-8"))
    executable = launch["executable"]
    if not Path(executable["path"]).is_absolute():
        parser.error("executable.path must be an absolute host path")

    requests = [
        {"schemaVersion": "1", "requestId": "preview-inspection", "operation": "executables.inspect",
         "payload": {"path": executable["path"]}},
        {"schemaVersion": "1", "requestId": "preview-plan", "operation": "launch.plan", "payload": launch},
    ]
    result = subprocess.run(
        [str(args.cli.resolve()), "api-session", str(args.context), str(args.service), "--continue-on-error"],
        input="".join(json.dumps(request) + "\n" for request in requests),
        stdout=subprocess.PIPE, encoding="utf-8", timeout=30, check=False,
    )
    if result.returncode:
        return result.returncode

    responses = [json.loads(line) for line in result.stdout.splitlines()]
    if len(responses) != len(requests) or any(
        response.get(key) != request[key]
        for request, response in zip(requests, responses)
        for key in ("schemaVersion", "requestId", "operation")
    ):
        raise ValueError("unexpected Service API version or response correlation")
    errors = [response for response in responses if "error" in response]
    if errors:
        for error in errors:
            print(json.dumps(error, ensure_ascii=False), file=sys.stderr)
        return 1

    inspection, plan = (response["result"] for response in responses)
    if inspection["architecture"] != executable["architecture"]:
        raise ValueError("LaunchRequest architecture differs from the inspected file")
    if "sha256" in executable and inspection["fileDigest"] != "sha256:" + executable["sha256"].lower():
        raise ValueError("LaunchRequest SHA-256 differs from the inspected file")
    print(json.dumps({"inspection": inspection, "plan": plan}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        sys.exit(f"inspect_and_plan: {error}")
