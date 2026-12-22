"""vulns.git operations: clone, fetch, and history walking.

The repository at https://git.kernel.org/pub/scm/linux/security/vulns.git is
the kernel.org CNA's source of truth.  It contains no publication dates inside
the records themselves (the .mbox files carry a canned ``bippy`` date), so the
git history *is* the publication record: the commit that first adds a CVE's
files under ``cve/published/`` is when the CVE was published, a later commit
that moves them to ``cve/rejected/`` is when it was rejected, and any other
touch is a record revision (backports re-generate .json/.dyad/.mbox).

All functions here are streaming and process ``git log --name-status`` output
in chunks, so both the one-time backfill (15k+ commits) and the incremental
``<last-head>..HEAD`` walks stay cheap.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from typing import Iterator, Optional

PRIMARY_URL = "https://git.kernel.org/pub/scm/linux/security/vulns.git"
MIRROR_URL = "https://kernel.googlesource.com/pub/scm/linux/security/vulns"

COMMIT_MARK = "__COMMIT__"


def repo_urls() -> list[str]:
    urls = [PRIMARY_URL]
    env = os.environ.get("KCVT_VULNS_URL")
    if env:
        urls.insert(0, env)
    if MIRROR_URL not in urls:
        urls.append(MIRROR_URL)
    return urls


def _git(repo: str, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", repo, *args],
        capture_output=True,
        text=True,
        check=check,
    )


@dataclass
class FileEvent:
    cve_id: str
    action: str  # A | M | D | R (rename)
    state: str  # published | rejected  (from the path)
    kind: str  # json | dyad | sha1 | cvss | mbox | other | placeholder
    commit: str
    date: str  # ISO 8601 committer date


def vulns_dir(project_dir: str) -> str:
    return os.path.join(project_dir, "vulns")


def is_cloned(path: str) -> bool:
    return os.path.isdir(path) and _git(path, "rev-parse", "--git-dir", check=False).returncode == 0


def clone(project_dir: str, quiet: bool = False) -> str:
    """Clone vulns.git (full history) into <project_dir>/vulns."""
    path = vulns_dir(project_dir)
    if is_cloned(path):
        return path
    os.makedirs(project_dir, exist_ok=True)
    last_err: Optional[subprocess.CalledProcessError] = None
    for url in repo_urls():
        try:
            subprocess.run(
                ["git", "clone", url, path],
                check=True,
                capture_output=not quiet,
                text=True,
            )
            return path
        except subprocess.CalledProcessError as exc:
            last_err = exc
    raise RuntimeError(f"could not clone vulns.git from any of {repo_urls()}: {last_err}")


def head(path: str) -> str:
    return _git(path, "rev-parse", "HEAD").stdout.strip()


def fetch(path: str) -> int:
    """Fetch and fast-forward to origin.  Returns number of new commits."""
    _git(path, "fetch", "origin", check=True)
    remote = _git(path, "rev-parse", "origin/master", check=False)
    if remote.returncode != 0:
        remote = _git(path, "rev-parse", "origin/main", check=True)
    target = remote.stdout.strip()
    count = int(
        _git(path, "rev-list", "--count", f"HEAD..{target}").stdout.strip() or "0"
    )
    if count:
        _git(path, "reset", "--hard", target, check=True)
    return count


def is_ancestor(path: str, old: str, new: str) -> bool:
    proc = _git(path, "merge-base", "--is-ancestor", old, new, check=False)
    return proc.returncode == 0


def walk_events(
    path: str,
    since: Optional[str] = None,
    until: Optional[str] = None,
) -> Iterator[FileEvent]:
    """Stream file events from the repo history, oldest commit first.

    ``since`` (exclusive) makes the walk incremental; without it the entire
    history is walked.  Only paths under cve/published/ and cve/rejected/ are
    yielded (the cve/testing/ fixtures and review/ pipeline are ignored).
    """
    args = ["log", "--reverse", "--name-status", f"--format={COMMIT_MARK}%H %cI"]
    rng = f"{since}..{until}" if until else (f"{since}.." if since else "")
    if rng:
        args.append(rng)
    proc = subprocess.Popen(
        ["git", "-C", path, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1024 * 1024,
    )
    assert proc.stdout is not None
    commit: Optional[tuple[str, str]] = None
    for raw in proc.stdout:
        line = raw.rstrip("\n")
        if line.startswith(COMMIT_MARK):
            sha, date = line[len(COMMIT_MARK) :].split(" ", 1)
            commit = (sha, date)
            continue
        if not line.strip() or commit is None:
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        action = parts[0]
        paths = parts[1:]
        # Rename lines carry the old path too; treat both paths as events.
        for p in paths:
            ev = _parse_path_event(p, action, commit)
            if ev is not None:
                yield ev
    proc.wait()
    if proc.returncode != 0:
        raise RuntimeError(f"git log failed: {proc.stderr.read() if proc.stderr else 'unknown'}")


def _parse_path_event(
    path: str, action: str, commit: tuple[str, str]
) -> Optional[FileEvent]:
    # Canonicalize (rename sources/destinations both flow through here).
    parts = path.split("/")
    if len(parts) < 4:
        return None
    if parts[0] != "cve" or parts[1] not in ("published", "rejected"):
        return None
    state = parts[1]
    name = parts[-1]
    cve_id = name.split(".")[0]
    if not cve_id.startswith("CVE-"):
        # Placeholder / notes files like "CVE-2023-00042" also pass; anything
        # else (README etc.) is ignored.
        return None
    if "." in name:
        kind = name.rsplit(".", 1)[1]
        if kind == name:  # no dot: placeholder file
            kind = "placeholder"
    else:
        kind = "placeholder"
    sha, date = commit
    return FileEvent(
        cve_id=cve_id,
        action=action[0],  # R100 -> R
        state=state,
        kind=kind,
        commit=sha,
        date=date,
    )
