#!/usr/bin/env bash
# Debian 13 / e2-micro. No provider credentials, HTTP requests or user config.
set -euo pipefail
export LC_ALL=C
umask 077
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
if [[ ${here##*/} == scripts && ! -f $here/pocket-agent ]]; then
    here=$(cd -- "$here/../dist/cloud-linux" && pwd -P)
fi
root=/tmp/pocket-agent-verify
# Own the directory exclusively. Never remove an existing run or a link.
mkdir -m 700 -- "$root" || { echo "Cannot reserve $root" >&2; exit 1; }
cleanup() {
    status=$?
    trap - EXIT
    if ! rm -rf -- "$root"; then status=1; fi
    printf 'RESULT exit_code=%d\n' "$status"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

printf '%s\n' '=== Linux / host and package ==='
uname -a
free -m
mkdir "$root/bin" "$root/home" "$root/work" "$root/tmp"
cd -- "$root/bin"
cp -- "$here/pocket-agent" "$here/SHA256SUMS.txt" .
mapfile -t manifest < SHA256SUMS.txt
[[ ${#manifest[@]} == 1 && ${manifest[0]} =~ ^[0-9a-f]{64}'  pocket-agent'$ ]]
sha256sum -c --strict SHA256SUMS.txt
chmod 700 pocket-agent
info=$(file ./pocket-agent)
printf '%s\n' "$info"
[[ $info == *'ELF 64-bit'* && $info == *x86-64* ]]
linkage=$(ldd ./pocket-agent 2>&1 || true)
printf '%s\n' "$linkage"
case "$linkage" in
    *'=>'*) echo 'Unexpected dynamic dependency' >&2; exit 1 ;;
    *'statically linked'*|*'not a dynamic executable'*) ;;
    *) echo 'Cannot confirm static linkage' >&2; exit 1 ;;
esac
printf 'RESULT static=ok bytes=%s sha256=%s\n' "$(stat -c %s pocket-agent)" "${manifest[0]%% *}"

cd -- "$root/work"
env -i PATH="$PATH" LC_ALL=C HOME="$root/home" TMPDIR="$root/tmp" NO_PROXY='*' \
    python3 -I -B -u - "$root" <<'PY'
import json, math, pathlib, re, socket, ssl, statistics, subprocess, sys, time

root = pathlib.Path(sys.argv[1])
exe = str(root / "bin/pocket-agent")
null = subprocess.DEVNULL
home = root / "home/.pocket"
home.mkdir()
for folder in (home, root / "work"):
    (folder / "sample.bin").write_bytes(bytes(range(256)) * 8192)

def report(test, **metrics):
    print("RESULT " + " ".join([f"test={test}"] + [f"{k}={v}" for k, v in metrics.items()]))

def run(args, **opts):
    return subprocess.run([exe, *args], stdin=null, check=True, timeout=15, **opts)

print("=== CLI / offline ===")
cases = {"version": ["version"], "doctor": ["doctor"],
         "portable_doctor": ["--portable", "doctor"], "bench": ["bench"]}
for args in cases.values():
    run(args)

def rss(args):
    if pathlib.Path("/usr/bin/time").is_file():
        res = subprocess.run(["/usr/bin/time", "-v", exe, *args], stdin=null, stdout=null,
                             stderr=subprocess.PIPE, text=True, check=True, timeout=15)
        match = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", res.stderr)
        if match and int(match[1]):
            return int(match[1]), "time-v"
    # Sample the child, never the shell or Python's /proc/self/status.
    peak = 0
    for _ in range(5):
        with subprocess.Popen([exe, *args], stdin=null, stdout=null) as child:
            status = pathlib.Path(f"/proc/{child.pid}/status")
            while child.poll() is None:
                try:
                    entry = re.search(rb"VmHWM:\s*(\d+)", status.read_bytes())
                except (FileNotFoundError, ProcessLookupError):
                    break
                if entry:
                    peak = max(peak, int(entry[1]))
            if child.wait() != 0:
                raise RuntimeError("RSS command failed")
    if not peak:
        raise RuntimeError("VmHWM unavailable, install GNU time")
    return peak, "VmHWM-sampled"

print("=== Startup and peak RSS ===")
for name, args in cases.items():
    if name != "bench":
        samples = []
        for _ in range(20):
            start = time.perf_counter_ns()
            subprocess.run([exe, *args], stdin=null, stdout=null, check=True)
            samples.append((time.perf_counter_ns() - start) / 1e6)
        samples.sort()
        report(name, n=len(samples), min_ms=f"{samples[0]:.4f}",
               median_ms=f"{statistics.median(samples):.4f}",
               p95_ms=f"{samples[math.ceil(.95 * len(samples)) - 1]:.4f}",
               max_ms=f"{samples[-1]:.4f}")
    peak, source = rss(args)
    report(name, peak_rss_KiB=peak, source=source)

def tree():
    return {p.relative_to(root): (p.stat().st_size, p.stat().st_mtime_ns)
            for p in root.rglob("*")}

def check_portable(args, expected_rc=0):
    result = subprocess.run([exe, "--portable", *args], stdin=null, capture_output=True,
                            text=True, timeout=15)
    cmd = " ".join(result.args[1:])
    if tree() != before:
        raise RuntimeError(f"{cmd}: directory snapshot changed")
    if result.returncode != expected_rc:
        raise RuntimeError(f"{cmd}: expected rc={expected_rc}, got {result.returncode}: {result.stderr}")
    return result

before = tree()
doctor = check_portable(["--ephemeral", "doctor"])
if "Portable=true storage=ephemeral persistence=ephemeral" not in doctor.stdout:
    raise RuntimeError("ephemeral mode inactive")
# Ephemeral mode must refuse disk-backed sessions, even for a read-only listing.
denied = check_portable(["--ephemeral", "sessions", "list"], expected_rc=1)
if "read_only" not in denied.stderr:
    raise RuntimeError(f"expected read_only on stderr, got {denied.stderr!r}")
listed = check_portable(["sessions", "list"])
report("portable_ephemeral", files_created=0, snapshot="unchanged", doctor_rc=doctor.returncode,
       ephemeral_list_rc=denied.returncode, ephemeral_list_stderr="read_only", portable_list_rc=listed.returncode)

print("=== Direct checks / doctor TCP, independent TLS 1.3 ===")
hosts = {"openai_responses": "api.openai.com", "gemini": "generativelanguage.googleapis.com",
         "anthropic": "api.anthropic.com"}
profiles = {k: dict(kind=k, model="diagnostic", context_window=8192, max_output_tokens=512)
            for k in hosts}
(home / "config.json").write_text(json.dumps({"providers": profiles}))
ctx = ssl.create_default_context()
ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
failed = False
for profile, host in hosts.items():
    try:
        run(["--profile", profile, "doctor", "--check-net"])
        report("doctor_tcp", host=host, status="ok")
    except subprocess.SubprocessError as error:
        print(error, file=sys.stderr)
        report("doctor_tcp", host=host, status="failed")
        failed = True
    try:
        with socket.create_connection((host, 443), timeout=6) as tcp:
            with ctx.wrap_socket(tcp, server_hostname=host) as tls:
                report("python_tls", host=host, status="ok", protocol=tls.version(),
                       suite=tls.cipher()[0])
    except OSError as error:
        print(error, file=sys.stderr)
        report("python_tls", host=host, status="failed")
        failed = True
sys.exit(int(failed))
PY
