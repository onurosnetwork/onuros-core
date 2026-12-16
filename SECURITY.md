# Security Policy — Onuros Core

> **The current repository and its security-review branches are experimental. They are not approved for real funds or production consensus.**

## Supported versions

No production release is currently declared supported by this repository. Draft security branches are review artifacts, not release candidates.

## Current security boundaries

- Raw block commits fail closed; the test-only storage primitive is available only under the explicit `test-utils` feature.
- The production consensus proof verifier is not implemented.
- Block production, inbound P2P block acceptance, transaction submission, mining submission, and checkpoint verification are disabled or fail closed.
- Recursive STARK checkpoint proving and verification are unavailable.
- Existing AIR work is partial and does not prove complete transaction validity, note membership, ownership authorization, nullifier derivation, output openings, BLAKE3 relations, or state-root transitions.
- The MAYO wrapper delegates to an upstream candidate implementation. It has not been independently audited as an Onuros production integration.
- The test suite and CI are not a substitute for formal verification, side-channel analysis, fuzzing, or an independent cryptographic audit.

## Reporting a vulnerability

Please do not publish exploitable details in public issues. Send a concise report to the project's security contact, `security@onuros.com`, if that address is monitored. Do not include real user secrets, private keys, or seed phrases in a report.

There is no guaranteed response-time SLA or coordinated disclosure commitment published by this repository.

## Responsible use

Do not deploy this code with real funds, expose it as a public consensus node, or rely on it for transaction validity or finality. Report security issues privately and include the affected commit, reproduction steps, and impact where possible.
