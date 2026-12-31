#!/usr/bin/env python3
"""
ssh-key-auditor - audit your own SSH public keys locally.

Parses OpenSSH public-key lines (the format in ~/.ssh/*.pub and
~/.ssh/authorized_keys) and reports, for each key:

  * key type (Ed25519, RSA, ECDSA, DSA, security-key, certificate)
  * key size in bits, where that applies
  * SHA256 fingerprint (same format as `ssh-keygen -lf`) and MD5 fingerprint
  * findings: deprecated algorithms (DSA), undersized RSA, malformed keys,
    type mismatches, duplicate keys, private-key material in a public file

Everything runs locally. No network access, nothing is sent anywhere, and
private keys are never parsed or printed - if a file contains private-key
material the tool only warns you about it.

Authorised use only: audit keys you own or are authorised to inspect.
"""

import argparse
import base64
import binascii
import hashlib
import json
import os
import stat
import struct
import sys

# Key types we understand, with a friendly label.
KNOWN_TYPES = {
    "ssh-ed25519": "Ed25519",
    "ssh-rsa": "RSA",
    "ssh-dss": "DSA",
    "ecdsa-sha2-nistp256": "ECDSA (NIST P-256)",
    "ecdsa-sha2-nistp384": "ECDSA (NIST P-384)",
    "ecdsa-sha2-nistp521": "ECDSA (NIST P-521)",
    "sk-ssh-ed25519@openssh.com": "Ed25519 security key (FIDO2)",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA P-256 security key (FIDO2)",
}

CERT_SUFFIX = "-cert-v01@openssh.com"

PRIVATE_MARKERS = (
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
)


def read_string(blob, offset):
    """Read one OpenSSH wire-format string (uint32 length + bytes)."""
    if offset + 4 > len(blob):
        raise ValueError("truncated key blob (missing length prefix)")
    (length,) = struct.unpack(">I", blob[offset:offset + 4])
    offset += 4
    if offset + length > len(blob):
        raise ValueError("truncated key blob (field runs past end of key)")
    return blob[offset:offset + length], offset + length


def mpint_bits(raw):
    """Bit length of an OpenSSH mpint (two's complement, big-endian)."""
    value = int.from_bytes(raw, "big", signed=True)
    return abs(value).bit_length(), value


def fingerprints(blob):
    sha = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    md5 = hashlib.md5(blob).hexdigest()
    md5_colon = ":".join(md5[i:i + 2] for i in range(0, len(md5), 2))
    return f"SHA256:{sha}", md5_colon


def parse_key_blob(declared_type, blob):
    """Parse the decoded blob. Returns (bits or None, detail dict)."""
    inner_raw, offset = read_string(blob, 0)
    try:
        inner_type = inner_raw.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("inner key type is not ASCII - blob is corrupt")
    detail = {"inner_type": inner_type}
    if inner_type != declared_type:
        detail["type_mismatch"] = True

    base_type = declared_type
    if declared_type.endswith(CERT_SUFFIX):
        base_type = declared_type[: -len(CERT_SUFFIX)]
        detail["certificate"] = True
        # Certificate layout: nonce string, then the public key fields,
        # then serial / type / key id / principals / validity / options.
        _nonce, offset = read_string(blob, offset)

    bits = None
    if base_type == "ssh-rsa":
        e_raw, offset = read_string(blob, offset)
        n_raw, offset = read_string(blob, offset)
        bits, _n = mpint_bits(n_raw)
        _e_bits, e_value = mpint_bits(e_raw)
        detail["exponent"] = e_value
    elif base_type == "ssh-dss":
        p_raw, offset = read_string(blob, offset)
        bits, _p = mpint_bits(p_raw)
        for _ in range(3):  # q, g, y
            _field, offset = read_string(blob, offset)
    elif base_type.startswith("ecdsa-sha2-"):
        curve_raw, offset = read_string(blob, offset)
        point_raw, offset = read_string(blob, offset)
        curve = curve_raw.decode("ascii", "replace")
        detail["curve"] = curve
        bits = {"nistp256": 256, "nistp384": 384, "nistp521": 521}.get(curve)
        detail["point_bytes"] = len(point_raw)
    elif base_type in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        key_raw, offset = read_string(blob, offset)
        detail["key_bytes"] = len(key_raw)
        bits = len(key_raw) * 8
    elif base_type == "sk-ecdsa-sha2-nistp256@openssh.com":
        curve_raw, offset = read_string(blob, offset)
        _point_raw, offset = read_string(blob, offset)
        detail["curve"] = curve_raw.decode("ascii", "replace")
        bits = 256

    if not detail.get("certificate") and offset < len(blob):
        detail["trailing_bytes"] = len(blob) - offset
    return bits, detail


def audit_key(declared_type, blob, comment, source, options=None):
    """Build the report entry for one parsed public key."""
    findings = []  # (severity, message)
    sha_fp, md5_fp = fingerprints(blob)
    label = KNOWN_TYPES.get(declared_type)
    is_cert = declared_type.endswith(CERT_SUFFIX)
    if is_cert:
        base = declared_type[: -len(CERT_SUFFIX)]
        label = (KNOWN_TYPES.get(base, base) + " certificate")
    if label is None:
        label = declared_type
        findings.append(("medium",
                         f"unknown key type {declared_type!r} - not a type "
                         "current OpenSSH generates; check where it came from"))

    bits = None
    detail = {}
    try:
        bits, detail = parse_key_blob(declared_type, blob)
    except ValueError as exc:
        findings.append(("high", f"malformed key blob: {exc}"))

    if detail.get("type_mismatch"):
        findings.append(("high",
                         f"type mismatch: line says {declared_type!r} but the "
                         f"key blob says {detail['inner_type']!r}"))
    if detail.get("trailing_bytes"):
        findings.append(("low",
                         f"{detail['trailing_bytes']} unexpected trailing "
                         "byte(s) after the key fields"))

    base_type = declared_type[: -len(CERT_SUFFIX)] if is_cert else declared_type
    if base_type == "ssh-dss":
        findings.append(("high",
                         "DSA is deprecated: disabled by default since "
                         "OpenSSH 7.0 and limited to 1024-bit keys - "
                         "replace with Ed25519"))
    elif base_type == "ssh-rsa":
        if bits is not None and bits < 2048:
            findings.append(("high",
                             f"RSA key is only {bits} bits - below the "
                             "2048-bit floor; replace it (Ed25519 preferred)"))
        elif bits == 2048:
            findings.append(("low",
                             "RSA 2048 is acceptable today, but new keys "
                             "should be Ed25519 or RSA 3072+"))
        if detail.get("exponent") == 3:
            findings.append(("low",
                             "RSA public exponent is 3 - fine with correct "
                             "padding, but 65537 is the usual choice"))
    elif base_type == "ssh-ed25519":
        if detail.get("key_bytes") not in (None, 32):
            findings.append(("high",
                             f"Ed25519 key material is "
                             f"{detail.get('key_bytes')} bytes, expected 32"))
    elif base_type.startswith("ecdsa-sha2-"):
        expected_curve = base_type.rsplit("-", 1)[-1]
        if detail.get("curve") and detail["curve"] != expected_curve:
            findings.append(("high",
                             f"curve mismatch: type says {expected_curve} "
                             f"but blob says {detail['curve']}"))

    if options:
        findings.append(("info",
                         f"authorized_keys options present: {options}"))
        if "command=" in options:
            findings.append(("info",
                             "forced command set - this key can only run "
                             "that command"))
        if "from=" not in options:
            findings.append(("low",
                             "no from= restriction - this key works from "
                             "any source address"))

    if comment and "@" in comment:
        findings.append(("info",
                         "comment looks like an email address - it is "
                         "public wherever this key is shared"))

    return {
        "source": source,
        "type": declared_type,
        "label": label,
        "bits": bits,
        "comment": comment,
        "options": options,
        "sha256_fingerprint": sha_fp,
        "md5_fingerprint": md5_fp,
        "findings": [{"severity": s, "message": m} for s, m in findings],
    }


def split_authorized_keys_line(line):
    """
    Split one line into (options, key_type, base64, comment).
    Returns None for blank/comment lines, raises ValueError if unparseable.
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    parts = stripped.split()
    options = None
    # authorized_keys options come first and contain '=' or known flags,
    # and the key type is the first token that looks like a key type.
    type_index = None
    for i, token in enumerate(parts):
        if token in KNOWN_TYPES or token.endswith(CERT_SUFFIX) or \
                token.startswith(("ssh-", "ecdsa-", "sk-")):
            type_index = i
            break
    if type_index is None:
        raise ValueError("no SSH key type found on line")
    if type_index > 0:
        options = " ".join(parts[:type_index])
    if type_index + 1 >= len(parts):
        raise ValueError("key type present but base64 key material missing")
    key_type = parts[type_index]
    encoded = parts[type_index + 1]
    comment = " ".join(parts[type_index + 2:]) or None
    return options, key_type, encoded, comment


def audit_text(text, source):
    """Audit every key line in a block of text. Returns list of entries."""
    entries = []
    for marker in PRIVATE_MARKERS:
        if marker in text:
            entries.append({
                "source": source, "type": "private-key", "label": "PRIVATE KEY",
                "bits": None, "comment": None, "options": None,
                "sha256_fingerprint": None, "md5_fingerprint": None,
                "findings": [{
                    "severity": "critical",
                    "message": "this file contains PRIVATE key material - "
                               "never share or commit it; only the .pub "
                               "half is safe to publish",
                }],
            })
            return entries
    for lineno, line in enumerate(text.splitlines(), 1):
        try:
            parsed = split_authorized_keys_line(line)
        except ValueError as exc:
            entries.append({
                "source": f"{source}:{lineno}", "type": "unparseable",
                "label": "unparseable line", "bits": None, "comment": None,
                "options": None, "sha256_fingerprint": None,
                "md5_fingerprint": None,
                "findings": [{"severity": "medium",
                              "message": f"could not parse line: {exc}"}],
            })
            continue
        if parsed is None:
            continue
        options, key_type, encoded, comment = parsed
        try:
            blob = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            entries.append({
                "source": f"{source}:{lineno}", "type": key_type,
                "label": KNOWN_TYPES.get(key_type, key_type), "bits": None,
                "comment": comment, "options": options,
                "sha256_fingerprint": None, "md5_fingerprint": None,
                "findings": [{"severity": "high",
                              "message": "key material is not valid base64"}],
            })
            continue
        entries.append(audit_key(key_type, blob, comment,
                                 f"{source}:{lineno}", options))
    return entries


def add_cross_key_findings(entries):
    """Flag duplicate keys (same fingerprint appearing more than once)."""
    seen = {}
    for entry in entries:
        fp = entry.get("sha256_fingerprint")
        if not fp:
            continue
        if fp in seen:
            entry["findings"].append({
                "severity": "medium",
                "message": f"duplicate of the key at {seen[fp]} - the same "
                           "key in several places is harder to revoke",
            })
        else:
            seen[fp] = entry["source"]


# --------------------------------------------------------------------------
# Synthetic sample keys (deterministic, not real key pairs - the "key
# material" is filler bytes with the right shape and size only).

def _wire(*fields):
    out = b""
    for field in fields:
        out += struct.pack(">I", len(field)) + field
    return out


def _mpint(value):
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:  # keep the sign bit clear, as OpenSSH mpints do
        raw = b"\x00" + raw
    return raw


def _sample_line(key_type, blob, comment):
    encoded = base64.b64encode(blob).decode()
    return f"{key_type} {encoded} {comment}"


def sample_text(weak=False):
    lines = []
    if not weak:
        ed_blob = _wire(b"ssh-ed25519", bytes(range(32)))
        lines.append(_sample_line("ssh-ed25519", ed_blob, "dewa@laptop"))
        rsa_n = (1 << 3071) | 0xC0FFEE
        rsa_blob = _wire(b"ssh-rsa", _mpint(65537), _mpint(rsa_n))
        lines.append(_sample_line("ssh-rsa", rsa_blob, "dewa@desktop"))
        point = b"\x04" + bytes(range(64))
        ec_blob = _wire(b"ecdsa-sha2-nistp256", b"nistp256", point)
        lines.append(_sample_line("ecdsa-sha2-nistp256", ec_blob, "dewa@phone"))
    else:
        rsa_n = (1 << 1023) | 0xBADC0DE
        rsa_blob = _wire(b"ssh-rsa", _mpint(65537), _mpint(rsa_n))
        lines.append(_sample_line("ssh-rsa", rsa_blob, "old-server-key"))
        dsa_p = (1 << 1023) | 0xFEED
        dsa_blob = _wire(b"ssh-dss", _mpint(dsa_p), _mpint(12345),
                         _mpint(67890), _mpint(11111))
        lines.append(_sample_line("ssh-dss", dsa_blob, "legacy-dsa"))
        ed_blob = _wire(b"ssh-ed25519", bytes(range(32)))
        lines.append(_sample_line("ssh-ed25519", ed_blob, "dewa@laptop"))
        # Same Ed25519 key again - duplicate.
        lines.append(_sample_line("ssh-ed25519", ed_blob, "dewa@laptop-copy"))
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def print_report(entries, title):
    print(title)
    print("=" * len(title))
    counts = {}
    for entry in entries:
        bits = f"{entry['bits']} bits" if entry["bits"] else "size unknown"
        print(f"\n[{entry['source']}] {entry['label']} ({bits})")
        if entry["comment"]:
            print(f"  comment:     {entry['comment']}")
        if entry["sha256_fingerprint"]:
            print(f"  fingerprint: {entry['sha256_fingerprint']}")
            print(f"  md5:         {entry['md5_fingerprint']}")
        if not entry["findings"]:
            print("  findings:    none - this key looks good")
        for finding in sorted(entry["findings"],
                              key=lambda f: SEVERITY_ORDER[f["severity"]]):
            counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
            print(f"  [{finding['severity'].upper()}] {finding['message']}")
    total = sum(counts.values())
    summary = ", ".join(f"{counts[s]} {s}" for s in
                        sorted(counts, key=SEVERITY_ORDER.get)) or "no findings"
    print(f"\nSummary: {len(entries)} key(s) audited, "
          f"{total} finding(s): {summary}")
    return counts


def collect_from_paths(paths):
    entries = []
    for path in paths:
        if os.path.isdir(path):
            names = sorted(os.listdir(path))
            targets = [os.path.join(path, n) for n in names
                       if n.endswith(".pub") or n == "authorized_keys"]
            if not targets:
                print(f"warning: no .pub or authorized_keys files in {path}",
                      file=sys.stderr)
        else:
            targets = [path]
        for target in targets:
            with open(target, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            file_entries = audit_text(text, target)
            # A private key file that others can read is its own problem.
            if any(e["type"] == "private-key" for e in file_entries):
                mode = stat.S_IMODE(os.stat(target).st_mode)
                if mode & 0o077:
                    file_entries[0]["findings"].append({
                        "severity": "high",
                        "message": f"private key file permissions are "
                                   f"{mode:03o} - group/other access should "
                                   f"be removed (chmod 600)",
                    })
            entries.extend(file_entries)
    return entries


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit your own SSH public keys locally: type, size, "
                    "fingerprint, weak or deprecated algorithms. "
                    "No network access; private keys are never parsed.")
    parser.add_argument("paths", nargs="*",
                        help="public key files (.pub / authorized_keys), "
                             "or a directory such as ~/.ssh")
    parser.add_argument("--sample", action="store_true",
                        help="audit built-in synthetic healthy keys (offline)")
    parser.add_argument("--sample-weak", action="store_true",
                        help="audit built-in synthetic weak/legacy keys")
    parser.add_argument("--stdin", action="store_true",
                        help="read public key lines from standard input")
    parser.add_argument("--json", action="store_true",
                        help="output JSON instead of text")
    args = parser.parse_args(argv)

    modes = sum([bool(args.paths), args.sample, args.sample_weak, args.stdin])
    if modes != 1:
        parser.error("give exactly one of: file/directory paths, --sample, "
                     "--sample-weak, or --stdin")

    if args.sample or args.sample_weak:
        text = sample_text(weak=args.sample_weak)
        entries = audit_text(text, "sample")
        title = ("SSH key audit (synthetic weak sample)" if args.sample_weak
                 else "SSH key audit (synthetic sample)")
    elif args.stdin:
        entries = audit_text(sys.stdin.read(), "stdin")
        title = "SSH key audit (stdin)"
    else:
        for path in args.paths:
            if not os.path.exists(path):
                print(f"error: no such file or directory: {path}",
                      file=sys.stderr)
                return 2
        entries = collect_from_paths(args.paths)
        title = "SSH key audit"

    if not entries:
        print("error: no SSH keys found in the input", file=sys.stderr)
        return 2

    add_cross_key_findings(entries)

    if args.json:
        print(json.dumps({"keys": entries}, indent=2))
        counts = {}
        for entry in entries:
            for finding in entry["findings"]:
                counts[finding["severity"]] = \
                    counts.get(finding["severity"], 0) + 1
    else:
        counts = print_report(entries, title)

    serious = sum(counts.get(s, 0) for s in ("critical", "high", "medium"))
    return 1 if serious else 0


if __name__ == "__main__":
    sys.exit(main())
