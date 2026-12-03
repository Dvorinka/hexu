# Security notes for contributors

TORQ is security software. Its default posture must be conservative.

- Never execute repository contents in the API process.
- Never log tokens, private keys, webhook secrets or full Authorization/Cookie headers.
- Never store plaintext credentials; use the `secrets.Cipher` envelope pattern.
- Use parameterized SQL only.
- Treat all repository, package, advisory and intelligence payloads as untrusted input even when cryptographically authenticated.
- Validate archive paths, decompression size, symlinks, file types and resource consumption before extraction features are added.
- Restrict worker egress and cloud metadata access.
- AI output is evidence about the model's interpretation, not verified fact.
- Suppressions require actor, reason, scope, expiry and audit visibility.
