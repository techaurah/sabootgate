# Security

SabootGate is a local, read-only auditor. It makes no network calls, executes nothing, and only reads the JSON manifest you point it at.

If you find a way for a crafted manifest to make it execute code, read files outside the manifest, or crash in a way that hides findings, please open a GitHub issue with a minimal synthetic example and no real secrets.
