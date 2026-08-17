# Project Edith

Project Edith is an offline-first personal AI assistant designed to help with
coding, local information retrieval, browser workflows, and voice interaction
without giving a language model unrestricted access to the computer.

The central rule is simple: the model may propose an action, but deterministic,
testable application code decides whether the action is allowed, requires user
approval, or must be denied.

## Current status

Edith is under active development and is not yet a general-purpose assistant.

| Capability | Status |
| --- | --- |
| Deterministic policy and risk classification | Implemented |
| Exact, expiring, single-use approvals | Implemented |
| Redacted tamper-evident audit log | Implemented |
| Bounded local file reading and search | Implemented |
| Fixed read-only Git inspection | Implemented |
| Local language model inference | Not installed yet |
| File editing and coding execution | Not enabled |
| Browser automation | Not implemented |
| Voice input/output | Not implemented |
| Long-term personal memory | Not implemented |
| Authenticated workflows | Not implemented |

Phase 0 established the safety kernel. Phase 1a added real read-only tools and a
runtime-neutral inference interface. Phase 1b will build and pin `llama.cpp`,
benchmark approved local GGUF models, and connect the selected model without
granting it direct tool authority.

## Why this architecture

Language models can be wrong, manipulated by untrusted documents, or persuaded
to produce unsafe commands. Edith therefore separates reasoning from authority:

```text
User request
    ↓
Model proposes a typed action
    ↓
Schema validation
    ↓
Deterministic policy decision
    ↓
User approval when required
    ↓
Single-use capability check
    ↓
Constrained tool execution
    ↓
Verification and redacted audit record
```

The inference backend is replaceable. The policy engine, approval authority,
and tool broker do not trust a particular model or model provider.

## Implemented safety properties

- Default-deny action policy with four risk levels.
- Immutable action data and SHA-256 action fingerprints.
- HMAC-authenticated approvals bound to one exact action.
- Expiration and replay prevention for approvals.
- Separate strong confirmation for destructive, authenticated, privileged, or
  externally visible actions.
- Approved workspace confinement and symlink-escape rejection.
- Default denial for sensitive paths such as credentials and private keys.
- Offline network denial and no cloud model fallback.
- No interpolation of model text into a shell.
- Bounded file size, search result, output, and Git inspection limits.
- Audit records store summaries rather than raw file/search results.
- Raw secret values are redacted from audit fields.

Phase 1a real tools are read-only. They can read UTF-8 project files, list
directories, search text, and execute fixed `git status`/`git diff` inspections.
They cannot write files, run arbitrary commands, access credentials, browse the
web, authenticate, or perform network requests.

## Repository structure

```text
src/edith/
  actions.py       Strict action types and schemas
  approvals.py     Exact, expiring, single-use authorization
  audit.py         Redacted hash-chained audit records
  cli.py           Local demonstration and inspection CLI
  config.py        Strict local configuration and resource limits
  inference.py     Replaceable local inference contract
  orchestrator.py  Policy-gated action coordination
  policy.py        Deterministic risk and permission decisions
  scope.py         Shared workspace and sensitive-path confinement
  tools.py         Simulated and real read-only tool brokers
tests/              Standard-library unit and adversarial tests
```

Personal Codex context/session files are intentionally local-only and excluded
from this repository. They are not required to understand, build, test, or use
the project.

## Requirements

- macOS or another Python-supported operating system
- Python 3.13 or newer
- Git for the fixed read-only Git inspection tools

There are currently no third-party Python runtime or test dependencies.

## Run the tests

From the repository root:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The current verified result is 24 passing tests.

## Try the simulated approval flow

The Phase 0 demo evaluates actions and issues approvals, but its tool broker is
deliberately simulated. Even an approved write does not modify the target.

```sh
PYTHONPATH=src python3 -m edith demo \
  --workspace "$PWD" \
  --state-dir /tmp/project-edith-demo \
  --approve
```

## Run a real read-only inspection

Search the approved workspace:

```sh
PYTHONPATH=src python3 -m edith inspect \
  --workspace "$PWD" \
  --state-dir /tmp/project-edith-state \
  --kind search_text \
  --path "$PWD" \
  --query "approval"
```

Supported kinds:

- `read_file`
- `list_directory`
- `search_text`
- `git_status`
- `git_diff`

Every target must resolve inside the explicitly approved workspace. Runtime
state should be stored outside the source repository.

## Privacy and offline operation

- No cloud AI service is required or connected.
- No telemetry or automatic conversation upload is implemented.
- No model or model repository code has been downloaded.
- Network tools are disabled in the current offline configuration.
- Audit data is local, bounded, redacted, and integrity chained.
- Authentication secrets are not accepted by the current application.

Future internet-enabled features must keep network availability separate from
permission to disclose data or perform an external action.

## AI transparency

Project Edith is AI-assisted software.

### Development assistance

- **AI product:** OpenAI Codex
- **Model information available to this repository:** GPT-5-based Codex model;
  the exact serving snapshot/version is not exposed to the project
- **Assistance used for:** architecture, threat modeling, implementation,
  tests, documentation, and code review
- **Human control:** the project owner directs scope and must approve sensitive
  local operations, repository publication, and external side effects
- **Verification:** generated changes are inspected and exercised through the
  documented tests; AI assistance does not guarantee correctness or security

Future contributors must update this disclosure when another AI system or model
materially contributes to a commit. If an exact model cannot be verified, the
README must say so rather than guessing.

### Edith runtime inference

Edith currently has **no runtime language model installed or connected**.
The planned primary runtime is a locally built, pinned `llama.cpp` binary using
a locally stored, license-reviewed, hash-verified GGUF model selected by an
on-device benchmark. The selected model name, quantization, license, checksum,
and benchmark results will be added here before activation.

The Codex model used during development is not automatically part of Edith and
will not be a required runtime dependency.

## Limitations

- The project cannot yet answer natural-language requests through a local model.
- Read-only tools are a security milestone, not a complete assistant interface.
- Audit hash chaining detects modification but does not yet provide external
  anchoring or encrypted persistence.
- Approval secrets are process-local and not yet integrated with macOS Keychain.
- Browser, voice, memory, editing, and authenticated actions remain unavailable.
- Security-sensitive software should receive independent review before being
  trusted with important data or accounts.

## Roadmap

1. Build and pin `llama.cpp` with Apple Metal support.
2. Import and benchmark two approved 7–9B GGUF models.
3. Connect the selected local model through the inference interface.
4. Add encrypted local conversation and retrieval memory.
5. Add patch-based coding with diff review and sandboxed tests.
6. Add isolated public-web research with prompt-injection defenses.
7. Add push-to-talk offline speech recognition and local speech output.
8. Add narrowly scoped authenticated workflows only after stronger review.

## Recent changes

This section is updated as part of every Git commit, with newest entries first.

### Initial repository snapshot — 2026-08-16

- Added typed action schemas, deterministic risk policy, exact approvals,
  redacted hash-chained audit logging, simulated tools, and adversarial tests.
- Added Phase 1a strict configuration, resource limits, and shared path scope.
- Added bounded real read-only file, directory, text-search, and Git tools.
- Added a runtime-neutral inference interface with a disabled safe default.
- Prevented raw read/search outputs from entering the audit log.
- Expanded the standard-library suite from 16 to 24 passing tests.
- Added Git/GitHub privacy rules that exclude all Codex context/session files.
- Added explicit AI-development and future runtime-model transparency.

## License

No project license has been selected yet. Until a license is added, normal
copyright restrictions apply; public source availability alone does not grant
reuse rights.
