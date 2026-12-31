# ssh-key-auditor

Audit your own SSH public keys locally: type, size, fingerprint, and weak or
deprecated algorithms. One Python 3 file, standard library only, no network
access — nothing about your keys ever leaves the machine.

## What it checks

- **Key type** — Ed25519, RSA, ECDSA (P-256/384/521), DSA, FIDO2 security
  keys (`sk-…`), and OpenSSH certificates (`…-cert-v01@openssh.com`)
- **Key size** — parsed from the key blob itself, not guessed from the
  filename
- **Fingerprints** — SHA256 in the same format as `ssh-keygen -lf`, plus the
  legacy MD5 colon format, so you can compare against a server prompt
- **Weak or deprecated keys** — DSA (disabled by default since OpenSSH 7.0),
  RSA below 2048 bits, RSA 2048 flagged as "fine today, prefer Ed25519 or
  RSA 3072+ for new keys"
- **Malformed keys** — invalid base64, truncated blobs, a line whose declared
  type disagrees with the type inside the blob, ECDSA curve mismatches
- **Duplicates** — the same key appearing more than once (harder to revoke)
- **`authorized_keys` options** — `from=`, forced `command=`, and a note when
  a restricted key has no `from=` source restriction
- **Private-key accidents** — if a file contains private-key material it
  warns you (critical) and checks the file permissions, without ever parsing
  or printing the private key itself

## Usage

No install needed. Python 3.8+.

```bash
# Audit every .pub file and authorized_keys in your ~/.ssh directory
python3 ssh_key_auditor.py ~/.ssh

# Audit specific files
python3 ssh_key_auditor.py ~/.ssh/id_ed25519.pub ~/.ssh/authorized_keys

# Built-in synthetic samples (offline, not real keys)
python3 ssh_key_auditor.py --sample
python3 ssh_key_auditor.py --sample-weak

# Pipe keys in, or get JSON for scripting
cat ~/.ssh/*.pub | python3 ssh_key_auditor.py --stdin
python3 ssh_key_auditor.py ~/.ssh --json
```

Exit code is `0` when nothing serious was found, `1` when there is at least
one medium/high/critical finding, and `2` for usage errors.

## Example run

`python3 ssh_key_auditor.py --sample` (synthetic keys with the right shape
and size, not real key pairs):

```text
SSH key audit (synthetic sample)
================================

[sample:1] Ed25519 (256 bits)
  comment:     dewa@laptop
  fingerprint: SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA
  md5:         0f:a2:0a:d7:38:3e:65:45:08:6b:63:84:1c:ff:dc:ba
  [INFO] comment looks like an email address - it is public wherever this key is shared

[sample:2] RSA (3072 bits)
  comment:     dewa@desktop
  fingerprint: SHA256:xJUA7C2CPx+2d4Xpg2mxSUpLnG6Ag3VTIK1BQNv4nxk
  md5:         32:b6:75:2f:37:6d:51:9f:ea:e8:de:b5:12:aa:e6:45
  [INFO] comment looks like an email address - it is public wherever this key is shared

[sample:3] ECDSA (NIST P-256) (256 bits)
  comment:     dewa@phone
  fingerprint: SHA256:zS9hnzWeppM32oaZEwFAEXagQOJYmxUFy9OmfOm9QTI
  md5:         78:59:e9:5a:9c:eb:6b:1d:7c:53:90:3b:75:06:7f:01
  [INFO] comment looks like an email address - it is public wherever this key is shared

Summary: 3 key(s) audited, 3 finding(s): 3 info
```

Try `--sample-weak` to see a 1024-bit RSA key, a deprecated DSA key, and a
duplicate key flagged. Sample input files are in `samples/`.

## Which key should I use?

For a new key today: **Ed25519** (`ssh-keygen -t ed25519`) — small, fast, and
no size choices to get wrong. RSA 3072+ is the fallback for old servers that
cannot do Ed25519. Avoid DSA entirely, and retire RSA keys below 2048 bits.

## Authorised use only

This is a defensive hygiene tool for keys you own or are authorised to
inspect. It only reads public keys, runs fully offline, and never parses or
prints private-key material. Public keys are safe to share; private keys are
not — if this tool ever reports private-key material in a file you were about
to publish, stop and treat that key as compromised if it was shared.

## License

MIT — see [LICENSE](LICENSE).
