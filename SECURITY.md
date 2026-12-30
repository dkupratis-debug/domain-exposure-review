# Security policy

`domain-exposure-review` is an offline defensive review tool. It reads a local JSON snapshot and writes a report. It does not make network requests, collect live DNS or certificate data, or change any system.

## Supported use

Use the tool only on snapshots you are authorized to review. The sample files in `samples/` are fictional and use reserved names such as `.example` and `.test`.

Do not treat a finding as proof of impersonation, takeover, or mail abuse. Each finding includes a note on what the evidence does not prove.

## Reporting a vulnerability

If you find a security issue in this repository, open a private report through GitHub Security Advisories for this project, or contact the repository owner through GitHub.

Please include:

- the affected version or commit
- a description of the issue
- steps to reproduce it with a local snapshot

Do not include live credentials, private keys, or data from systems you do not own.

## Scope notes

- Input is untrusted. The loader enforces a file-size limit, field-size limits, and strict JSON decoding.
- The tool is not a scanner and is not a substitute for live monitoring.
- Sample addresses use documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, and `2001:db8::/32`).
