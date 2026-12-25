"""GitHub run and source facts; consumer source is read as data, never imported."""

import json
from pathlib import Path
import re
import subprocess
import urllib.error
import urllib.request

from .contracts import Superseded, digest, require


class HTTPFailure(RuntimeError):
    def __init__(self, status):
        self.status = status
        super().__init__(f"remote request failed (HTTP {status}); no response body disclosed")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        del req, fp, code, msg, headers, newurl
        return None


def json_request(path, headers, value=None, method="GET"):
    body = None if value is None else json.dumps(value, allow_nan=False).encode()
    request = urllib.request.Request(
        "https://api.github.com/" + path,
        data=body,
        method=method,
        headers={
            "User-Agent": "infra-workflows/1.0",
            "Content-Type": "application/json",
            **headers,
        },
    )
    limit = 32 * (1 << 20)
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=180) as remote:
            data = remote.read(limit + 1)
    except urllib.error.HTTPError as error:
        error.close()
        raise HTTPFailure(error.code) from None
    except (OSError, TimeoutError):
        raise RuntimeError("remote request failed; no private diagnostics disclosed") from None
    require(len(data) <= limit, "remote response exceeds limit")
    return json.loads(data)


class GitHub:
    def __init__(self, token):
        require(isinstance(token, str) and token, "GitHub run capability missing")
        self.headers = {
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        self.pull_request_context = None

    def get(self, path):
        return json_request(path, self.headers)

    def run_identity(self, env, implementation_sha, operation, *, workflow_repository, state_repository, config_commit):
        repository = env["GITHUB_REPOSITORY"]
        require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository), "invalid caller repository")
        run = self.get(f"repos/{repository}/actions/runs/{env['GITHUB_RUN_ID']}")
        require(
            str(run["repository"]["id"]) == env["GITHUB_REPOSITORY_ID"]
            and str(run["repository"]["owner"]["id"]) == env["GITHUB_REPOSITORY_OWNER_ID"],
            "caller identity differs",
        )
        require(str(run["run_attempt"]) == env["GITHUB_RUN_ATTEMPT"], "run attempt changed; rerun the complete chain")
        require(
            run["event"] == env["GITHUB_EVENT_NAME"]
            and run["event"] in {"push", "workflow_dispatch", "schedule", "pull_request"},
            "unsupported execution event",
        )
        require(run["head_sha"] == env["INFRA_SOURCE_SHA"], "run source identity differs")
        superseded = False
        if run["event"] == "pull_request":
            event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())
            number = event["number"]
            require(type(number) is int and number > 0, "invalid pull request")
            pr = self.get(f"repos/{repository}/pulls/{number}")
            require(
                operation == "preview"
                and pr["state"] == "open"
                and str(pr["head"]["repo"]["id"]) == env["GITHUB_REPOSITORY_ID"]
                and str(pr["base"]["repo"]["id"]) == env["GITHUB_REPOSITORY_ID"]
                and re.fullmatch(r"[a-f0-9]{40}", pr["head"]["sha"] or "")
                and pr["base"]["ref"] == env["GITHUB_BASE_REF"]
                and env["GITHUB_REF"] == f"refs/pull/{number}/merge",
                "only current same-repository pull requests may preview; apply requires the authorized branch",
            )
            superseded = pr["head"]["sha"] != env["INFRA_SOURCE_SHA"]
            self.pull_request_context = {key: pr.get(key, "") for key in ["title", "body"]}
        else:
            require(
                env["GITHUB_REF"] == "refs/heads/" + run["head_branch"] and operation != "preview",
                "run execution ref differs",
            )
        prefix = f"{workflow_repository}/.github/workflows/infra.yml@"
        workflow_ref = env.get("INFRA_WORKFLOW_REF", "")
        require(
            workflow_ref.startswith(prefix) and bool(workflow_ref.removeprefix(prefix)),
            "shared workflow provenance missing or ambiguous",
        )
        workflows = [w for w in run.get("referenced_workflows", []) if w.get("path", "").startswith(prefix)]
        require(len(workflows) == 1, "shared workflow provenance missing or ambiguous")
        workflow_sha = workflows[0]["sha"]
        require(
            all(
                re.fullmatch(r"[a-f0-9]{40}", value)
                for value in [env["INFRA_SOURCE_SHA"], implementation_sha, workflow_sha, config_commit]
            ),
            "immutable source/product/workflow/config required",
        )
        require(implementation_sha == workflow_sha, "stage product differs from resolved shared workflow")
        require(operation in {"apply", "preview"}, "invalid infrastructure operation")
        # Last, so that a run with any other mismatch stays an ordinary rejection.
        if superseded:
            raise Superseded("the pull request head moved past this run's commit; this preview is superseded")
        identity = dict(
            repository_id=env["GITHUB_REPOSITORY_ID"],
            source_sha=env["INFRA_SOURCE_SHA"],
            implementation_sha=implementation_sha,
            workflow_sha=workflow_sha,
            workflow_repository=workflow_repository,
            state_repository=state_repository,
            config_commit=config_commit,
            run_id=env["GITHUB_RUN_ID"],
            run_attempt=env["GITHUB_RUN_ATTEMPT"],
            operation=operation,
        )
        identity["operation_id"] = digest(identity)[:32]
        return identity

    def pages(self, path):
        for page in range(1, 11):
            values = self.get(path + ("&" if "?" in path else "?") + f"per_page=100&page={page}")
            yield from values
            if len(values) < 100:
                return
        raise RuntimeError("GitHub listing incomplete")

    def write(self, path, body, method="POST"):
        return json_request(path, self.headers, body if isinstance(body, dict) else {"body": body}, method)


def snapshot(root, source_sha, selected=None):
    root = Path(root)

    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args])

    require(git("rev-parse", "HEAD").decode().strip() == source_sha, "checkout differs from run source")
    require(
        not git("status", "--porcelain", "--untracked-files=all", "--ignored"),
        "consumer checkout has unreviewed or ignored files",
    )
    result = {}
    for name in git("ls-files", "-z").decode().split("\0"):
        if not name:
            continue
        if selected is not None and name not in selected:
            continue
        path = root / name
        require(path.is_file() and not path.is_symlink(), "submodules/symlinks need explicit source support")
        try:
            result[name] = path.read_text(encoding="utf-8")
        except UnicodeError:
            raise ValueError("binary source needs an explicit reviewed dependency contract") from None
    require(len(json.dumps(result).encode()) <= 400000, "source closure exceeds review budget; escalation required")
    return result


def source_modes(root, selected=None):
    entries = subprocess.check_output(["git", "-C", str(root), "ls-files", "--stage", "-z"]).decode().split("\0")
    modes = {}
    for entry in filter(None, entries):
        metadata, name = entry.split("\t", 1)
        if selected is not None and name not in selected:
            continue
        mode, _, stage = metadata.split()
        require(mode in {"100644", "100755"} and stage == "0", "unsupported source mode or unmerged index")
        modes[name] = mode
    return modes
