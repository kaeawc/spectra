"""Runs a spectra-release binary over the CLI cases and prints the recorded JSON.

go-cli-cases.json is this script's output for the Go tool it replaced, built from
github.com/kaeawc/spectra-protocol/cmd/spectra-release@v0.3.0 with go1.26.6:

    python3 -I gen_cli_cases.py /path/to/go-built/spectra-release > go-cli-cases.json

crates/release/tests/go_cli_cases.rs replays it against the Rust port. Running this script
against target/debug/spectra-release must print the same JSON.
"""
import base64, hashlib, json, os, subprocess, sys, tempfile

BIN = sys.argv[1]
SEED = base64.b64encode(hashlib.sha256(b"spectra-release-test-key").digest()).decode()
PUB = "ed25519:5UZFRPeIBtPPQ3YyMlZ07u/tGoxTagFx2gk7aSANkH8="
OTHER_PUB = "ed25519:O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik="  # seed of 32 zero bytes
V = "v1.2.3-rc.1"
ARTS = {f"dist/spectra_{V}_{p}.tar.gz": f"archive {p}\n" * (i + 1) for i, p in enumerate(["linux_arm64", "darwin_amd64", "linux_amd64", "darwin_arm64"])}
ARGS_ARTS = ["$D/" + k for k in ARTS]

def mf(extra=(), arts=None, published="2026-09-24T12:00:00.250+05:30", version=V, out="$D/m.json", pub=PUB, caps="1"):
    a = ["manifest", "--version", version, "--public-key", pub, "--capabilities-schema-version", caps, "--published-at", published, "--out", out]
    return a + list(extra) + (ARGS_ARTS if arts is None else arts)

GOOD_MANIFEST = None  # filled from the first run

cases = [
    ("no-args", [], {}, {}),
    ("unknown-subcommand", ["bogus", "--x"], {}, {}),
    ("help-flag-as-subcommand", ["--help"], {}, {}),
    ("manifest-missing-flags", ["manifest"], {}, {}),
    ("manifest-undefined-flag", ["manifest", "--nope", "x"], {}, {}),
    ("manifest-flag-needs-argument", ["manifest", "--version"], {}, {}),
    ("manifest-bad-syntax", ["manifest", "---version", "x"], {}, {}),
    ("manifest-help", ["manifest", "-h"], {}, {}),
    ("manifest-bad-int", mf(caps="abc"), ARTS, {}),
    ("manifest-int-out-of-range", mf(caps="99999999999999999999"), ARTS, {}),
    ("manifest-zero-caps", mf(caps="0"), ARTS, {}),
    ("manifest-hex-caps", mf(caps="0x1_0"), ARTS, {}),
    ("manifest-no-artifacts", mf(arts=[]), ARTS, {}),
    ("manifest-bad-time", mf(published="2026-09-24"), ARTS, {}),
    ("manifest-bad-key-prefix", mf(pub="rsa:abc"), ARTS, {}),
    ("manifest-bad-key-base64", mf(pub="ed25519:abc"), ARTS, {}),
    ("manifest-bad-key-length", mf(pub="ed25519:AAAA"), ARTS, {}),
    ("manifest-wrong-prefix-name", mf(arts=["$D/bad_v1.2.3-rc.1_linux_amd64.tar.gz"]), {"bad_v1.2.3-rc.1_linux_amd64.tar.gz": "x"}, {}),
    ("manifest-wrong-version-name", mf(arts=["$D/spectra_v9.9.9_linux_amd64.tar.gz"]), {"spectra_v9.9.9_linux_amd64.tar.gz": "x"}, {}),
    ("manifest-zip-name", mf(arts=["$D/spectra_v1.2.3-rc.1_linux_amd64.zip"]), {"spectra_v1.2.3-rc.1_linux_amd64.zip": "x"}, {}),
    ("manifest-windows-name", mf(arts=["$D/spectra_v1.2.3-rc.1_windows_amd64.tar.gz"]), {"spectra_v1.2.3-rc.1_windows_amd64.tar.gz": "x"}, {}),
    ("manifest-386-name", mf(arts=["$D/spectra_v1.2.3-rc.1_linux_386.tar.gz"]), {"spectra_v1.2.3-rc.1_linux_386.tar.gz": "x"}, {}),
    ("manifest-missing-artifact", mf(arts=["$D/spectra_v1.2.3-rc.1_linux_amd64.tar.gz"]), {}, {}),
    ("manifest-empty-artifact", mf(arts=["$D/spectra_v1.2.3-rc.1_linux_amd64.tar.gz"]), {"spectra_v1.2.3-rc.1_linux_amd64.tar.gz": ""}, {}),
    ("manifest-duplicate-platform", mf(arts=["$D/dist/spectra_v1.2.3-rc.1_linux_amd64.tar.gz", "$D/spectra_v1.2.3-rc.1_linux_amd64.tar.gz"]), {**ARTS, "spectra_v1.2.3-rc.1_linux_amd64.tar.gz": "x"}, {}),
    ("manifest-bad-version", mf(version="1.2.3", arts=["$D/spectra_1.2.3_linux_amd64.tar.gz"]), {"spectra_1.2.3_linux_amd64.tar.gz": "x"}, {}),
    ("manifest-offset-24h", mf(published="2026-09-24T12:00:00+24:00"), ARTS, {}),
    ("manifest", mf(), ARTS, {}),
] + [
    (f"manifest-time-{i}", mf(published=t), ARTS, {}) for i, t in enumerate([
        "2026-13-01T00:00:00Z", "2026-00-01T00:00:00Z", "2026-02-30T00:00:00Z", "2024-02-29T00:00:00Z", "2026-01-00T00:00:00Z",
        "2026-01-01T24:00:00Z", "2026-01-01T00:60:00Z", "2026-01-01T00:00:60Z", "2026-01-01T00:00:00",
        "2026-01-01T00:00:00+25:00", "2026-01-01T00:00:00+01:61", "2026-01-01T00:00:00+24:00", "2026-01-01T00:00:00+01:60",
        "2026-01-01T00:00:00Zjunk", "2026-01-01T00:00:00*01:00", "x", "2026-1-01T00:00:00Z", "2026-01-01T1:2:03Z",
        "2026-01-01T1:02:03Z", "2026-01-01T00:00:00.123\u00e9", "2026-01-01T00:00:00.1234567891Z", "2026-01-01T00:00:00,5-07:30",
        "2026-01-01t00:00:00Z", "2026-01-01T00:00:00z", "20260101T000000Z", "2026-01-01T00:00:00+0100", "2026-01-01T00:00:00+01:0a",
        "2026-01-01T00:00:00.Z", "2026-01-01T00:00:00\"Z", "1999-12-31T23:59:59.999999999-23:59", "0000-01-01T00:00:00Z",
    ])
] + [
    (f"manifest-key-{i}", mf(pub=k), ARTS, {}) for i, k in enumerate([
        "ed25519:AAA", "ed25519:AAAAA", "ed25519:AA==AA", "ed25519:AB==", "ed25519:A===", "ed25519:AAA*", "ed25519:",
        "ed25519:AA", "ed25519:AA=", "ed25519:AAA=", "ed25519:AA==", "ed25519:5UZFRPeIBtPPQ3YyMlZ07u/tGoxTagFx2gk7aSANkH8",
        "ed25519:5UZFRPeIBtPPQ3YyMlZ07u/tGoxTagFx2gk7aSANkH9=", "ed25519:5UZFRPeIBtPPQ3YyMlZ07u-tGoxTagFx2gk7aSANkH8=",
        "ed25519:5UZFRPeIBtPPQ3YyMlZ07u/tGoxTagFx2gk7aSANkH8==", "ed25519: 5UZFRPeIBtPPQ3YyMlZ07u/tGoxTagFx2gk7aSANkH8=",
        "ed25519:5UZFRPeIBtPPQ3YyMlZ07u/t\nGoxTagFx2gk7aSANkH8=", "ED25519:5UZFRPeIBtPPQ3YyMlZ07u/tGoxTagFx2gk7aSANkH8=",
    ])
] + [
    (f"manifest-caps-{i}", mf(caps=c), ARTS, {}) for i, c in enumerate(["-1", "+2", "010", "0o17", "0b11", "1_000", "_1", "1__0", "0x", "08", "", "9223372036854775807", "-9223372036854775808", "9223372036854775808", "0b2", "1e3"])
] + [
    ("manifest-utc-equals-form", ["manifest", "-version=" + V, "--public-key=" + PUB, "-capabilities-schema-version=3", "--published-at", "2026-12-01T06:11:47Z", "-out", "$D/m.json", "--", "$D/" + list(ARTS)[2]], ARTS, {}),
    ("manifest-flags-after-artifact", mf(arts=["$D/" + list(ARTS)[0], "--out", "$D/other.json"]), ARTS, {}),
]

def sign_cases(manifest_text):
    files = {"m.json": manifest_text, **ARTS}
    return [
        ("sign-missing-flags", ["sign"], files, {}),
        ("sign-positional", ["sign", "--manifest", "$D/m.json", "--out", "$D/s.json", "extra"], files, {}),
        ("sign-no-key", ["sign", "--manifest", "$D/m.json", "--out", "$D/s.json"], files, {}),
        ("sign-bad-key", ["sign", "--manifest", "$D/m.json", "--out", "$D/s.json"], files, {"SPECTRA_RELEASE_ED25519_KEY": "AAAA"}),
        ("sign-missing-manifest", ["sign", "--manifest", "$D/none.json", "--out", "$D/s.json"], files, {"SPECTRA_RELEASE_ED25519_KEY": SEED}),
        ("sign-env-key", ["sign", "--manifest", "$D/m.json", "--out", "$D/s.json"], files, {"SPECTRA_RELEASE_ED25519_KEY": "  " + SEED + "\n"}),
        ("sign-key-file-wins", ["sign", "--manifest", "$D/m.json", "--out", "$D/s.json", "--private-key-file", "$D/k"], {**files, "k": SEED + "\n"}, {"SPECTRA_RELEASE_ED25519_KEY": "junk"}),
        ("sign-missing-key-file", ["sign", "--manifest", "$D/m.json", "--out", "$D/s.json", "--private-key-file", "$D/k"], files, {}),
        ("sign-wrong-key", ["sign", "--manifest", "$D/m.json", "--out", "$D/s.json"], files, {"SPECTRA_RELEASE_ED25519_KEY": base64.b64encode(bytes(32)).decode()}),
        ("sign-trailing-garbage", ["sign", "--manifest", "$D/m.json", "--out", "$D/s.json"], {**files, "m.json": manifest_text + "x"}, {"SPECTRA_RELEASE_ED25519_KEY": SEED}),
        ("sign-invalid-manifest", ["sign", "--manifest", "$D/m.json", "--out", "$D/s.json"], {**files, "m.json": "{}"}, {"SPECTRA_RELEASE_ED25519_KEY": SEED}),
    ] + [
        (f"sign-syntax-{i}", ["sign", "--manifest", "$D/m.json", "--out", "$D/s.json"], {**files, "m.json": m}, {"SPECTRA_RELEASE_ED25519_KEY": SEED})
        for i, m in enumerate(["{", "", "  \n", "not JSON", "[1,]", '{"schema":}', manifest_text + "{}", manifest_text + "{", manifest_text + "]", "null", "[]", '"x"',
                               manifest_text.replace('"product"', '"Product"'), manifest_text.replace('"size": ', '"size": 1.0 + ', 1).replace("+ ", "")])
    ]

def verify_cases(manifest_text, sig_text):
    files = {"m.json": manifest_text, "s.json": sig_text, **ARTS}
    va = ["verify", "--manifest", "$D/m.json", "--signature", "$D/s.json", "--trusted-key", PUB]
    first = list(ARTS)[3]
    return [
        ("verify-missing-flags", ["verify", "--manifest", "$D/m.json"], files, {}),
        ("verify-help", ["verify", "--help"], files, {}),
        ("verify", va, files, {}),
        ("verify-artifacts", va + ["--artifacts-dir", "$D/dist"], files, {}),
        ("verify-two-keys", ["verify", "--manifest", "$D/m.json", "--signature", "$D/s.json", "--trusted-key", OTHER_PUB, "--trusted-key", PUB], files, {}),
        ("verify-wrong-key", ["verify", "--manifest", "$D/m.json", "--signature", "$D/s.json", "--trusted-key", OTHER_PUB], files, {}),
        ("verify-bad-trusted-key", ["verify", "--manifest", "$D/m.json", "--signature", "$D/s.json", "--trusted-key", "nope"], files, {}),
        ("verify-tampered-manifest", va, {**files, "m.json": manifest_text.replace("rc.1", "rc.2", 1)}, {}),
        ("verify-tampered-artifact", va + ["--artifacts-dir", "$D/dist"], {**files, first: "tampered!"}, {}),
        ("verify-short-artifact", va + ["--artifacts-dir", "$D/dist"], {**files, first: ARTS[first][:-1]}, {}),
        ("verify-missing-artifact", va + ["--artifacts-dir", "$D/nowhere"], files, {}),
        ("verify-bad-signature-json", va, {**files, "s.json": sig_text.replace('"schema"', '"x":1,"schema"')}, {}),
        ("verify-signature-schema", va, {**files, "s.json": sig_text.replace("signature/1", "signature/2")}, {}),
        ("verify-signature-length", va, {**files, "s.json": json.dumps({"schema": "spectra.release-signature/1", "key_id": "8552dd0ec84ef53d", "signature": "AAAA"}, separators=(",", ":"))}, {}),
        ("verify-missing-signature", va, {k: v for k, v in files.items() if k != "s.json"}, {}),
        ("verify-positional", va + ["extra"], files, {}),
    ] + [
        (f"verify-signature-syntax-{i}", va, {**files, "s.json": t}, {})
        for i, t in enumerate(["", "{", "[]", sig_text + " x", sig_text + "{}", sig_text.replace("==", "=")])
    ]

def run_case(name, args, files, env):
    with tempfile.TemporaryDirectory() as d:
        for rel, content in files.items():
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(content)
        before = set(files)
        real = [a.replace("$D", d) for a in args]
        e = {"PATH": "/usr/bin:/bin", **env}
        r = subprocess.run([BIN] + real, capture_output=True, env=e, text=True)
        outputs = {}
        for root, _, names in os.walk(d):
            for n in names:
                rel = os.path.relpath(os.path.join(root, n), d)
                if rel not in before:
                    outputs[rel] = open(os.path.join(root, n)).read()
        return {"name": name, "args": args, "files": files, "env": env, "code": r.returncode,
                "stdout": r.stdout.replace(d, "$D"), "stderr": r.stderr.replace(d, "$D"), "outputs": outputs}

out = [run_case(*c) for c in cases]
manifest_text = next(c for c in out if c["name"] == "manifest")["outputs"]["m.json"]
out += [run_case(*c) for c in sign_cases(manifest_text)]
sig_text = next(c for c in out if c["name"] == "sign-env-key")["outputs"]["s.json"]
out += [run_case(*c) for c in verify_cases(manifest_text, sig_text)]
json.dump(out, sys.stdout, indent=1, ensure_ascii=False)
print()
