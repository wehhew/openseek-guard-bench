#!/usr/bin/env python3
"""Shared helpers for Linux stress suites. Never logs API key material."""

from __future__ import annotations

import json
import os
import resource
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
STRESS = Path(__file__).resolve().parent
RESULTS_LINUX = ROOT / "results" / "linux"
RESULTS_LINUX.mkdir(parents=True, exist_ok=True)

KEY_ENV_CANDIDATES = (
    "DEEPSEEK_API_KEY",
    "DEEPSEEK",
    "KIMI",
    "GLM",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "OPENSEEK_API_KEY",
)

TMP_ROOT = Path(os.environ.get("OPENSEEK_STRESS_TMP", "/tmp/openseek-linux-stress"))


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int((len(s) - 1) * p)))
    return round(s[idx], 3)


def summarize_ms(vals: list[float]) -> dict[str, float]:
    if not vals:
        return {"n": 0, "p50": 0.0, "p95": 0.0, "max": 0.0, "min": 0.0}
    return {
        "n": len(vals),
        "p50": pct(vals, 0.50),
        "p95": pct(vals, 0.95),
        "max": round(max(vals), 3),
        "min": round(min(vals), 3),
    }


def _remove_readonly(func, path, _exc) -> None:
    try:
        os.chmod(path, stat.S_IWRITE)
    except OSError:
        pass
    func(path)


def rmtree(path: Path) -> None:
    if path.exists() or path.is_symlink():
        shutil.rmtree(path, onexc=_remove_readonly)


def first_existing(candidates: list[Path]) -> Path | None:
    for p in candidates:
        if p.is_file():
            return p.resolve()
    return None


def resolve_guard_native(explicit: str | None = None) -> Path:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return p.resolve()
    env = os.environ.get("GUARD_BIN", "").strip()
    if env and Path(env).is_file():
        return Path(env).resolve()
    base = ROOT / "guard" / "_build" / "native" / "release" / "build"
    found = first_existing([base / "openseek_guard.exe", base / "openseek_guard"])
    if not found:
        raise FileNotFoundError(f"native openseek_guard not found under {base}")
    return found


def resolve_guard_wasm(explicit: str | None = None) -> Path | None:
    if explicit:
        p = Path(explicit)
        return p.resolve() if p.is_file() else None
    p = ROOT / "guard" / "_build" / "wasm" / "release" / "build" / "openseek_guard.wasm"
    return p.resolve() if p.is_file() else None


def resolve_openseek_bin(explicit: str | None = None) -> Path:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return p.resolve()
        raise FileNotFoundError(f"OPENSEEK binary not found: {explicit}")
    env_bin = os.environ.get("OPENSEEK_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin).resolve()
    search_roots: list[Path] = []
    env_dir = os.environ.get("OPENSEEK_DIR", "").strip()
    if env_dir:
        search_roots.append(Path(env_dir))
    search_roots.extend(
        [
            TMP_ROOT / "openseek",
            ROOT / "openseek",
            Path("/tmp/openseek-linux-stress/openseek"),
        ]
    )
    names = ["openseek.exe", "openseek"]
    for root in search_roots:
        for profile in ("release", "debug"):
            for name in names:
                cand = (
                    root
                    / "_build"
                    / "native"
                    / profile
                    / "build"
                    / "moonbitlang"
                    / "openseek"
                    / "cmd"
                    / "openseek"
                    / name
                )
                if cand.is_file():
                    return cand.resolve()
        for name in names:
            cand = root / name
            if cand.is_file():
                return cand.resolve()
    which = shutil.which("openseek")
    if which:
        return Path(which).resolve()
    raise FileNotFoundError(
        "openseek binary not found. Set OPENSEEK_BIN or OPENSEEK_DIR, or pass --openseek-bin."
    )


def resolve_api_key() -> tuple[str | None, str | None]:
    """Return (key, source_env_name). Never print the key."""
    for name in KEY_ENV_CANDIDATES:
        val = os.environ.get(name, "").strip()
        if val:
            return val, name
    return None, None


def redact_env_for_log(env: dict[str, str]) -> dict[str, str]:
    out = {}
    for k, v in env.items():
        if any(tok in k.upper() for tok in ("KEY", "TOKEN", "SECRET", "DEEPSEEK", "PASSWORD")):
            out[k] = "<redacted>" if v else ""
        else:
            out[k] = v
    return out


def git(ws: Path, args: list[str], stdin_bytes: bytes | None = None) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(ws),
        input=stdin_bytes,
        capture_output=True,
        check=True,
    )
    return proc.stdout.decode("utf-8", errors="replace").strip()


def init_repo(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    git(ws, ["init", "-q"])
    git(ws, ["config", "user.email", "stress@example.com"])
    git(ws, ["config", "user.name", "Linux Stress"])
    git(ws, ["config", "core.symlinks", "true"])


def add_os_symlink(ws: Path, link_rel: str, target: str, *, commit: bool = True) -> Path:
    """Create a real working-tree OS symlink and record it as Git mode 120000."""
    fp = ws / link_rel
    fp.parent.mkdir(parents=True, exist_ok=True)
    if fp.exists() or fp.is_symlink():
        fp.unlink()
    os.symlink(target, fp)
    if not fp.is_symlink():
        raise RuntimeError(f"failed to materialize OS symlink: {fp}")
    git(ws, ["add", "--", link_rel])
    if commit:
        git(ws, ["commit", "-q", "-m", f"symlink {link_rel}"])
    mode = git(ws, ["ls-files", "-s", "--", link_rel])
    if not mode.startswith("120000"):
        raise RuntimeError(f"git did not record mode 120000 for {link_rel}: {mode}")
    return fp


def run_guard_eval(
    guard: Path,
    ws: Path,
    req_file: Path,
    extra_flags: list[str] | None = None,
    timeout: float = 30.0,
    wasm: Path | None = None,
) -> tuple[float, int, dict, str]:
    flags = extra_flags or ["--with-repo-allow"]
    if wasm is not None:
        cmd = ["moonrun", "--daemon", str(wasm), *flags, "--eval-ws", str(ws), str(req_file)]
    else:
        cmd = [str(guard), *flags, "--eval-ws", str(ws), str(req_file)]
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    ms = (time.perf_counter() - t0) * 1000.0
    stdout = (proc.stdout or "").strip()
    parsed: dict[str, Any]
    try:
        parsed = json.loads(stdout) if stdout else {"decision": "escalate", "reason": "empty stdout"}
    except json.JSONDecodeError:
        parsed = {"decision": "escalate", "reason": f"invalid json: {stdout[:200]}"}
    return ms, proc.returncode, parsed, proc.stderr


def rss_kb_pid(pid: int) -> int | None:
    status = Path(f"/proc/{pid}/status")
    if not status.is_file():
        return None
    for line in status.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            return int(parts[1])
    return None


def children_maxrss_kb() -> int:
    return int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)


def self_maxrss_kb() -> int:
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


def list_prehook_tmp() -> list[str]:
    tmp = Path("/tmp")
    if not tmp.is_dir():
        return []
    return sorted(str(p) for p in tmp.glob("openseek-prehook-*"))


def list_zombies_and_orphans(needles: tuple[str, ...] = ("openseek", "openseek_guard", "sleep")) -> dict:
    proc = subprocess.run(
        ["ps", "-eo", "pid,ppid,stat,cmd"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    zombies = []
    matches = []
    for line in proc.stdout.splitlines()[1:]:
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        pid, ppid, stat, cmd = parts
        rec = {"pid": int(pid), "ppid": int(ppid), "stat": stat, "cmd": cmd}
        if "Z" in stat:
            zombies.append(rec)
        if any(n in cmd for n in needles):
            matches.append(rec)
    return {"zombies": zombies, "matching": matches, "ps_ok": proc.returncode == 0}


def proc_snapshot_self_children() -> list[dict]:
    me = os.getpid()
    out = []
    proc_root = Path("/proc")
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat_txt = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        # pid (comm) state ppid ...
        rparen = stat_txt.rfind(")")
        rest = stat_txt[rparen + 2 :].split()
        if len(rest) < 2:
            continue
        state, ppid = rest[0], int(rest[1])
        if ppid == me or state == "Z":
            out.append({"pid": int(entry.name), "ppid": ppid, "state": state, "comm": comm})
    return out


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def env_fingerprint() -> dict:
    uname = subprocess.check_output(["uname", "-a"], text=True).strip()
    moon = ""
    try:
        moon = subprocess.check_output(["moon", "version", "--all"], text=True, stderr=subprocess.STDOUT).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        try:
            moon = subprocess.check_output(["moon", "version"], text=True, stderr=subprocess.STDOUT).strip()
        except (subprocess.CalledProcessError, FileNotFoundError):
            moon = "moon-not-found"
    git_v = subprocess.check_output(["git", "--version"], text=True).strip()
    cpu = ""
    try:
        cpu = subprocess.check_output(["bash", "-lc", "lscpu | sed -n 's/^Model name:[[:space:]]*//p' | head -1"], text=True).strip()
    except subprocess.CalledProcessError:
        cpu = ""
    mem = ""
    try:
        mem = subprocess.check_output(["bash", "-lc", "free -h | awk '/Mem:/ {print $2}'"], text=True).strip()
    except subprocess.CalledProcessError:
        mem = ""
    nproc = os.cpu_count()
    return {
        "timestamp": utc_now(),
        "uname": uname,
        "cpu_model": cpu,
        "nproc": nproc,
        "mem_total": mem,
        "git": git_v,
        "python": sys.version.split()[0],
        "moon_version_all": moon,
        "platform": sys.platform,
    }


def proof_pkg_hops(verdict: dict) -> dict:
    """Recover shortest PkgReach hop count encoded in explain() Proof DAG nodes."""
    hops = []
    reach_pairs = []
    for dag in verdict.get("proof_dags") or []:
        proof = dag.get("proof") or {}
        nodes = proof.get("nodes") or {}
        for node in nodes.values():
            head = node.get("head") or {}
            if head.get("rel") == "PkgReach":
                key = head.get("key") or []
                if len(key) == 2:
                    reach_pairs.append((key[0], key[1]))
            if node.get("rel") == "PkgDep":
                pass
        # Reconstruct hop depth: count PkgReach nodes on the unique downstream chain if linear.
        hops.append(len([n for n in nodes.values() if (n.get("head") or {}).get("rel") == "PkgReach"]))
    return {
        "pkg_reach_nodes_per_dag": hops,
        "pkg_reach_pairs": reach_pairs,
        "max_pkg_reach_nodes": max(hops) if hops else 0,
    }


def shortest_pkg_hops(edges: list[tuple[str, str]], src: str, dst: str) -> int | None:
    from collections import defaultdict, deque

    g: dict[str, list[str]] = defaultdict(list)
    for a, b in edges:
        g[a].append(b)
    q = deque([(src, 0)])
    seen = {src}
    while q:
        cur, d = q.popleft()
        if cur == dst:
            return d
        for nxt in g[cur]:
            if nxt not in seen:
                seen.add(nxt)
                q.append((nxt, d + 1))
    return None
