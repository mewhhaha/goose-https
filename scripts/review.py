"""Package only committed review inputs and a successful matching Actions report."""
import argparse
import io
import json
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
REPO = "mewhhaha/goose-https"
STEPS = {
    "Verify pinned compilers",
    "Direct Wasm64 and wtime-aot x64",
    "DD loopback worker and independent libcurl reference",
    "Verify signed publication and four-worker DD lease ownership",
    "Verify independent policy and time admission, restart and process crashes",
    "Require combined DD isolation and live HTTPS on both guest modes",
    "Verify registered DD HTTP through JS fetch and local DNS",
    "Check stock DD EVP vectors independently",
    "Verify bounded DD WebCrypto bindings",
    "Record unresolved DD HTTP and WebCrypto imports",
}


def validate(report, sha, run):
    expected = dict(headSha=sha, headBranch="main", event="push", status="completed",
                    workflowName="Direct Goose HTTPS", conclusion="success",
                    url=f"https://github.com/{REPO}/actions/runs/{run}")
    if any(report.get(k) != v for k, v in expected.items()):
        raise ValueError("need a successful private main push run for the checked-out commit")
    if sorted(job["name"] for job in report["jobs"]) != ["Linux x64 / fast", "Linux x64 / release"]:
        raise ValueError("missing or unexpected profile")
    for job in report["jobs"]:
        passed = {s["name"] for s in job["steps"] if s["conclusion"] == "success"}
        if job["conclusion"] != "success" or not STEPS <= passed:
            raise ValueError(f"incomplete job {job['name']} missing {STEPS - passed}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("run", type=int)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report = json.loads(subprocess.check_output([
        "gh", "run", "view", str(args.run), "--repo", REPO, "--json",
        "headSha,headBranch,event,status,workflowName,conclusion,url,jobs"]))
    validate(report, sha, args.run)
    archive = subprocess.check_output(["git", "archive", "--format=tar", sha], cwd=ROOT)
    metadata = json.dumps(report, indent=2, sort_keys=True).encode()+b"\n"
    with tarfile.open(fileobj=io.BytesIO(archive)) as src, tarfile.open(args.output, "x:gz") as dst:
        for member in src:
            if member.name == "CI.json":
                raise ValueError("reserved packet name")
            dst.addfile(member, src.extractfile(member) if member.isfile() else None)
        entry = tarfile.TarInfo("CI.json")
        entry.size = len(metadata)
        dst.addfile(entry, io.BytesIO(metadata))
    print(sha, report["url"], args.output)


if __name__ == "__main__":
    main()
