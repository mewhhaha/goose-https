"""The review packet must reject a stale SHA, missing profile or skipped check."""
from copy import deepcopy
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"scripts"))
from review import REPO, STEPS, validate

sha = "a"*40
report = dict(headSha=sha, headBranch="main", event="push", status="completed",
              workflowName="Direct Goose HTTPS", conclusion="success",
              url=f"https://github.com/{REPO}/actions/runs/42", jobs=[
                  dict(name="Linux x64 / "+profile, conclusion="success",
                       steps=[dict(name=name, conclusion="success") for name in sorted(STEPS)])
                  for profile in ("release", "fast")])
validate(report, sha, 42)
for fault in ("stale", "missing", "skipped", "failed", "unrelated"):
    bad = deepcopy(report)
    if fault == "stale":
        bad["headSha"] = "b"*40
    elif fault == "missing":
        bad["jobs"].pop()
    elif fault == "skipped":
        bad["jobs"][1]["steps"][0]["conclusion"] = "skipped"
    elif fault == "failed":
        bad["jobs"][0]["conclusion"] = "failure"
    else:
        bad["url"] += "0"
    try:
        validate(bad, sha, 42)
    except ValueError:
        continue
    raise AssertionError(fault)
print("ok review metadata requires both profiles and matching successful jobs")
