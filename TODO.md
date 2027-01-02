#### Phase 1: Middleware Hardening (The "Aegis Core")

_Objective: Intercept calls, validate freshness, and generate the unique Trace Identifier._

|**Task**|**Implementation**|**Why (NSA Alignment)**|
|---|---|---|
|**Nonce/Timestamp Store**|Implement a short-lived (60s TTL) in-memory cache (e.g., Redis or `go-cache`) to track used nonces and request timestamps.|**Non-Replayability:** Prevents attackers from capturing and re-submitting an MCP tool call.|
|**Freshness Check**|The middleware rejects any request where `timestamp` is outside a 30s drift window or `nonce` already exists in the store.|**Integrity:** Ensures the request is current and unique; stops "lazy" replay attacks.|
|**UUID Generation** (done)|Generate a cryptographically random 128-bit request ID (`correlation_id`) for every host tool call, write it to the audit record and return it to the agent with the answer (`structuredContent`, plus a short text line for clients before protocol `2025-06-18`).|**Correlation:** Creates the anchor for the entire audit trail from LLM to System Call.|

#### Phase 2: Execution Propagation (The "Bridge")

_Objective: Pass the identity of the request from your Docker container to the target environment._

|**Task**|**Implementation**|**Why (NSA Alignment)**|
|---|---|---|
|**Env Variable Injection** (done)|**SSH:** Offer `AEGIS_REQ=<correlation_id>` to the server with the SSH session through the SSH protocol's own environment request, before the command starts (per-host `send_request_id` setting, off by default; the command text is not changed and the server allows it with `AcceptEnv AEGIS_REQ`). **API:** Pass as an HTTP header `X-Aegis-Req-ID: <UUID>`.|**Traceability:** Links the agent’s high-level command to the low-level system action without custom code on the target.|
|**Context Logging**|Log the `UUID` alongside the "Agent Intent" (User prompt/Tool goal) in your `docker logs` output.|**Accountability:** Provides the _reasoning_ for the action, which system logs alone cannot provide.|

#### Phase 3: Infrastructure Visibility (The "Target Setup")

_Objective: Configure existing infrastructure to capture the metadata without deploying custom agents._

|**Task**|**Implementation**|**Why (NSA Alignment)**|
|---|---|---|
|**SSH Configuration**|Update `/etc/ssh/sshd_config` on targets to `AcceptEnv AEGIS_REQ`.|**Zero-Bespoke-Integration:** Allows the SSH protocol to securely carry the metadata tag into the shell environment.|
|**`auditd` Rule Updates** (done)|Add an audit rule scoped to the SSH account (e.g., `-a always,exit -F arch=b64 -S execve -F auid=<uid> -k aegis_audit`). `execve` records hold the command arguments, not the environment, so the `AEGIS_REQ` variable is **not** captured; correlate by account, login session, time window and command text instead. Setup, loading, verification and undo: [docs/auditd.md](docs/auditd.md).|**Forensics:** Bridges the semantic gap; proves _what_ the machine actually did in response to the specific request.|

#### Phase 4: Validation & Hardening

_Objective: Verify that the security controls actually work as intended._

|**Task**|**Implementation**|**Why (NSA Alignment)**|
|---|---|---|
|**Replay Simulation**|Attempt to manually replay a captured SSH command (with the same Nonce/Timestamp) against the Aegis middleware. Verify rejection.|**Verification:** Proves the anti-replay mechanism is functional.|
|**Log Correlation Test** (done)|Execute a command, take its request ID from the answer, and find the record in the Aegis Docker log. The request ID appears **only** in the gateway log: `auditd` records command arguments, not the environment, so on the target find the matching `execve` event by account, login session, time window and command text. Procedure: [docs/auditd.md](docs/auditd.md).|**Completeness:** Ensures full audit coverage across the entire stack.|