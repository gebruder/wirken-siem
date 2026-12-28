# wirken-siem

Detection content for the Wirken audit schema. The repo ships
saved searches, monitors, analytics rules, and a reference
webhook consumer that SOC teams can wire up without reading the
upstream code. Versions track the audit schema, not the wirken
binary.

## Compatibility

| wirken-siem | Wirken audit schema |
|-------------|---------------------|
| 0.1         | 1.3.x – 1.8.x       |
| 0.2         | 1.3.x – 1.28.x      |
| 0.3         | 1.3.x – 2.3.x       |
| 0.4         | 1.3.x – 2.3.x       |
| 0.4.1       | 1.3.x – 2.3.x       |
| 0.5         | 1.3.x – 3.0.x       |
| 0.6         | 1.3.x – 3.1.x       |
| 0.7         | 1.3.x – 3.2.x       |
| 0.8         | 1.3.x – 3.3.x       |
| 0.9         | 1.3.x – 3.4.x       |
| 0.10        | 1.3.x – 3.5.x       |
| 0.11        | 1.3.x – 3.6.x       |
| 0.11.1      | 1.3.x – 3.6.x       |

wirken-siem 0.1 shipped detections 1-8 against audit schema 1.3.x
through 1.8.x. 0.2 adds detections 9 (per-agent cost anomaly) and 10
(per-agent budget exceeded) and extends support through 1.28.x. 0.3
adds detection 11 (exec approval prompt disagreed with where it ran),
which needs audit schema 1.28.0, and extends support through 2.3.x;
detections 1-10 fire unmodified across the range. 0.4 corrects
detection 5, which read the chain-broken row's session from
`detail.session_id`; the row has always written it as
`detail.session`, so the join to the alarm log never matched and every
break read as critical. 0.4 adds detections 12 (binary changed outside
`wirken update`) and 13 (downgrade or rollback), which need audit
schema 2.3.0. 0.4.1 corrects the Splunk searches to read fields where
HEC indexes them: a typed row's `kind` at the top level and its
payload under `event.`, a legacy row's detail under `detail.`. Every
Splunk detection, 1 to 13, is checked against rows posted to HEC in
the forwarder's own shape. 0.5 extends support through 3.0.x and has
detection 7 fire on `unavailable` too: from 3.0.0 a registered veto
hook that is not connected refuses the call with that decision.
Detections 1-6 and 8-13 fire unmodified. 0.6 extends support through
3.1.x; detections 1-13 fire unmodified. 0.7 extends support through
3.2.x; detections 1-13 fire unmodified. 0.8 extends support through
3.3.x; detections 1-13 fire unmodified. 0.9 extends support through
3.4.x; detections 1-13 fire unmodified. 0.10 extends support through
3.5.x; detections 1-13 fire unmodified. 0.11 extends support through
3.6.x and adds detections 14 (exec credential refused), 15 (workspace
rolled back) and 16 (lane cut under its recorded head), which need
audit schema 3.6.5; detections 1-13 fire unmodified, and detection 6
also fires on the 3.6.5 refusal `sandbox_path_holds_keys`. 0.11.1 has
detection 10 report a `budget_exceeded` row that carries `uncounted`
(3.6.6), a model call a USD ceiling could not count, apart from a USD or
model-time breach; detections 1-9 and 11-16 fire unmodified on 3.6.6.
3.6.7 changes no row a detection reads; detections 1-16 fire unmodified.
3.6.8 adds the `reason` `provider_credential` on `exec_inject_refused`,
on which detection 14 fires unmodified; detections 1-16 fire unmodified.
3.6.10 changes no field a detection reads; detections 1-16 fire
unmodified. Wirken main after 3.6.10 adds `turn_interrupted`, which no
detection reads, and the sender `webchat:<name>`; detections 1-16 fire
unmodified and those that report a sender report it as written.

Audit-schema changes in the 2.x and 3.x series, one row per minor that
changed something. 2.1.0, 2.4.x and 2.5.x changed the audit schema not
at all.

| Wirken | What changed |
|--------|--------------|
| 2.0.x  | Twelve typed variants: `llm_request_failed`; the adapter lifecycle events `adapter_connect`, `adapter_disconnect`, `adapter_restart` and `adapter_restart_abandoned`; the MCP server lifecycle events `mcp_server_sandboxed`, `mcp_server_unsandboxed`, `mcp_server_exited`, `mcp_server_restart` and `mcp_server_restart_abandoned`; `mcp_credential_refetched`; and `leak_refused`. `mcp_server` on `SandboxEgressVerdict`. A level on every typed row. The `connection.panic` legacy action. Sequence numbers are never reused after a rewind. No 2.x binary writes the `wasm_skill_call` `Action` label. |
| 2.2.x  | `request_bytes` and `purpose` on `LlmRequest`. Compaction summary and tool-call probe model calls are recorded as `llm_request` / `llm_response` pairs. |
| 2.3.x  | The `binary_installed` typed variant. `build` on the `SessionStart` chain head. A `{version, commit, dirty}` detail on the `gateway.start` legacy row. |
| 3.6.x  | 3.6.0 changes no row. From 3.6.1: three typed variants, `proxy_token_exchanged`, `proxy_run_started` and `proxy_run_ended`. Optional `exchanged_for` on `mcp_credential_injected`. Two `reason` values on `proxy_tool_refused`, `exchange_required` and `exchange_failed`; `record_failed` there also covers a `proxy_token_exchanged` row that could not be written. The `reason` `provider_tool` on `proxy_refused`. `sandbox_egress_verdict` on a run's lane `proxy-<token id>`, with `agent_id` `proxy-run` and `sender_id` `proxy-token:<token id>`. From 3.6.2: optional `timed_out` and `reached` on the `sandbox` of a `tool_result` for an `exec`, each absent when false. A `compaction` row with `via_model: true` for a model's summary of trimmed messages: `extracts.summary` holds the summary, `spans` is empty, and `provider` and `model` name the call. From 3.6.3: three typed variants, `session_grant_revoked`, `subagent_spawn_refused` and `turn_cancelled`. The `reason` `scope_not_allowed` and optional `actor_id` and `channel` on `permission_approval_refused`, now on the session that raised the request, or on `gateway-permissions` when the id matches no pending request. Optional `account_uuid` and `previous_account_uuid` on `approval_chat_set`. From 3.6.5: ten typed variants, `lane_head_recorded`, `observation_sources`, `exec_credential_injected`, `exec_inject_refused`, `workspace_changed`, `workspace_unobserved`, `workspace_restored`, `proxy_run_terminal_chunk`, `proxy_run_recording_archived` and `sandbox_egress_unasked`. The lane `gateway-heads`. The sandbox modes `landlock` and `kata` and the runtime `kata`. Four `reason` values on `mcp_inject_refused` and `exec_inject_refused`, `method_not_allowed`, `rate_limited`, `body_too_large` and `unknown_route`. The `denial_source` `command_rule` on `permission_denied`. The `reason` `sandbox_path_holds_keys` on `mcp_entry_refused`. Optional `floor` on `mcp_server_unsandboxed`. Optional `egress_ask`, `instructions`, `instructions_signed` and `recorded` on `proxy_run_started`. From 3.6.6: optional `billed` on `llm_response` and `proxy_response`, the cost in the currency a provider prices in where that is not USD, with the rate the USD cost fields were converted at; the provider `hetzner`, priced in EUR. Optional `uncounted` on `budget_exceeded`, a model call a USD ceiling could not count, with `action` `blocked` or `alerted`. `approved_via` and `denied_via` `cli` or `sse` on a decision made there on a request a channel card was also put to, which was recorded as the channel. Slack approval cards: `approved_via` `channel_adapter` `slack`, and `permission_approval_refused` from the Slack adapter. From 3.6.7: optional `version`, `pq_alg`, `pq_signature` and `pq_signer_key_id` on `attestation`. A version 2 row carries an ML-DSA-65 signature beside the Ed25519 one, both over one message; a row without `version` is version 1 and carries none of the three. `budget_exceeded` with `uncounted` is written only for a provider that has a price list, reached at that provider's own API. From 3.6.8: the typed variant `mcp_call_refused`, a tool call at an MCP server not made because another call held the server past the wait it may make, with `reason` `server_busy` and `waited_ms`. Optional `call_id` and `session_id` on `mcp_credential_injected`, `mcp_inject_refused` and, for a contained MCP server's request, `sandbox_egress_verdict`: the tool call under way at the server and the lane it came from. The `reason` `provider_credential` on `exec_inject_refused`, a route whose credential the vault binds to a model provider. The `shape` `openai_completions` on `proxy_request` and `proxy_refused`, and the lane `proxy-<token id>-completions`. The `tools_hash_version` `v3` on `llm_request`, the tool set with the paged `read_file`. From 3.6.10: two typed variants, `adapter_unconfined` and `proxy_tool_repeated`. Optional `allowed_by` on `tool_result`, what the permission gate allowed the call on. Optional `call_id` on `permission_approved`, `permission_denied`, `skill_permission_denied`, `hook_dispatched` and `egress_hook_dispatched`, and optional `grant_id` on `permission_approved` and `permission_renewed`. The `reason` `provider_host` on `sandbox_egress_verdict`. The `stop_reason` `incomplete` on `llm_response`. The `denial_reason` values `tool not found` and `tool name or action key too long to show for approval` on `permission_denied`. A `chain_head`, with its `lane_head_recorded` row, over each `subagent_session_bound`, `phase_entered`, `read_sensitivity_observed`, `session_scoped_approvals_cleared` and `session_grant_revoked` row. From Wirken main after 3.6.10: one typed variant, `turn_interrupted`. `sender_id`, and the `actor_id` of the `message.inbound`, `message.threat_flagged` and `message.refused` legacy rows, is `webchat:<name>` for a message from a named WebChat login, with `actor_kind` `user`; `webchat-user`, with `actor_kind` `service`, stays for the others. `sensitivity_basis` on a `sandbox_egress_verdict` row answered under `--egress-ask` is `operator:<key id>` or `webchat:<name>`; from 3.6.5 to 3.6.10 it has a second `operator:` in front, as in `operator:operator:<key id>`. |
| 3.5.x  | Ten typed variants: `child_opened`, `mcp_credential_injected`, `mcp_inject_refused`, `proxy_request`, `proxy_response`, `proxy_refused` and `proxy_archive_redacted`; from 3.5.1 `proxy_tools_listed`, `proxy_tool_call` and `proxy_tool_refused`. Optional `step` on `assistant_tool_calls`, `llm_request` and `llm_response`. Optional `estimated_cost_usd_micros` and `reported` on `llm_response`. `secrets_injected` and optional `inject_host` on `mcp_server_sandboxed`. The `approved_via` kind `grant`, with `grant`. The `reason` `injected_host` on `sandbox_egress_verdict`. The lanes `gateway-proxy`, `proxy-<token id>` and `proxy-<token id>-<label>`. From 3.5.2: optional `identity` (`issuer`, `grant_set?`, `jti?`, `subject_hash?`, `subject?`) on `proxy_request`, `proxy_response`, `proxy_refused`, `proxy_tools_listed`, `proxy_tool_call` and `proxy_tool_refused` for a call made with a JWT; seven `reason` values on `proxy_refused`, `jwt_invalid`, `jwt_expired`, `jwt_wrong_issuer`, `jwt_wrong_audience`, `jwt_keys_unavailable`, `jwt_no_grant` and `jwt_ambiguous_grant`; the lane `proxy-<subject id>-<label>` and the tool-call sender `proxy-subject:<id>`. |
| 3.4.x  | No new variant. Optional `stop_reason` and `stop_reason_raw` on `llm_response`. Optional `model_time` on `budget_exceeded`. Optional `limits` on the `sandbox` of a `tool_result` for an `exec`. The input cost on `llm_response` now prices prompt-cache writes and reads. |
| 3.3.x  | Two typed variants: `exec_runtime_at_start` and `exec_runtime_unavailable`. The `denied_reason` kind `non_global_address`, with `address`, on `skill_permission_denied`. Optional `reasoning` on `assistant_tool_calls`. The `denial_reason` value `arguments too long to show for approval`. |
| 3.2.x  | Three typed variants: `session_liveness_unavailable`, `agent_stopped` and `agent_resumed`. `operator_command_refused` on `gateway-operator` for the authority-changing subcommands of sixteen `wirken` commands, with an empty `invocation` for `setup` and `import`. The `denial_reason` values `agent stopped`, `gateway stopped` and `no terminal for approval` on `PermissionDenied`. The `reason` `agent_stopped` on `SessionScopedApprovalsCleared`. `credential` on `LeakRefused` can name a key file by its path under the data directory. The legacy actions `message.refused`, `cron.skipped` and `message.inbound_dropped`. From 3.2.1: `method` and `host` on `SkillPermissionDenied` for an `http_request` refusal; `method` and the `reason` `record_failed` on `SandboxEgressVerdict`; the legacy action `audit.writer_halted`, at level `error`, closing the forward-only drain of a write-failure halt. |
| 3.1.x  | Four typed variants: `read_sensitivity_observed`, `read_sensitivity_exempted`, `operator_command` and `authority_reloaded`. The cause `credential_changed` on `AdapterRestart` and `McpServerRestart`. Every actor field a `wirken` command writes, `added_by`, `removed_by`, `granted_by`, `revoked_by`, `set_by`, `run_by`, the `approved_by` and `denied_by` of a decision made with `wirken permissions pending`, and an import's `actor`, names the OS account the command ran as, `uid:<n> (<name>)` or `uid:<n>`, `sid:<SID>` on Windows, where it held the login name from `$USER`. |
| 3.0.x  | Fourteen typed variants: `inbound_sender_refused`, `inbound_sender_added`, `inbound_sender_removed`, `approver_added`, `approver_removed`, `approval_chat_set`, `operator_command_refused`, `update_refused`, `mcp_credential_refresh_discarded`, `credential_destination_refused`, `credential_destination_granted`, `credential_destination_revoked`, `credential_handed_out` and `vault_migrated`. `approved_by` on `PermissionApproved` now holds the verified identity of the approver; the display name moves to `approver_display`. `denied_by` and `denier_display` on `PermissionDenied`. `channel` on `PermissionApproved`, `PermissionRenewed`, `PermissionRevoked`, `PermissionGrantExpired` and `PermissionGrantPruned`. `unavailable` in `HookDispatched` and `EgressHookDispatched` decisions. The Sentinel `DecidedBy` column. |

Every audit-schema change from 1.4.0 through 3.1.0 has been
forward-compatible (`#[serde(default)]` on new fields, new variants
sitting alongside existing ones): 1.8.0 added a `wasm_skill_call`
value to the `Action` label vocabulary (it rides the existing
`PermissionDenied` event), 1.10.0 added the `http_request` typed
variant, 1.12.0 added the `budget_exceeded` typed variant plus
`sender_id` on the `LlmRequest` and `LlmResponse` variants, 1.15.0
added the `memory_entry_written` and `cross_channel_memory_read` typed
variants plus a `cross_channel_memory_read` value in the `Action` label
vocabulary, and 1.16.0 added the `sandbox_egress_verdict` and
`sandbox_egress_unsupported` typed variants. 1.17.0 and 1.18.0 changed
the audit schema not at all. 1.19.0 added the `import_started`,
`import_completed`, `imported_chat_read` and `imported_chat_searched`
typed variants, plus `imported_chat_read` and `imported_chat_search`
values in the `Action` label vocabulary. 1.20.0 added the
`permission_renewed`, `permission_grant_expired`,
`permission_grant_pruned` and `subagent_session_bound` typed variants,
plus `tool` on `BudgetExceeded`, `tools_hash_version` on `LlmRequest`
and `max_permission_tier` on `SubagentSpawned`. 1.21.0 changed the
audit schema not at all. 1.22.0 added the `delivery_confirmed` and
`delivery_failed` typed variants. 1.23.0 changed nothing. 1.24.0 added
the `permission_approval_refused` and `permission_revoked` typed
variants, plus `text` on `AssistantToolCalls`, `redaction`,
`superseded_chain_hash` and `superseded_signature` on `ChainHead`,
`tier` and `expires_at` on `PermissionApproved`, and `sandbox` on
`ToolResult`. 1.24.1 through 1.27.0 changed the audit schema not at
all. 1.28.0 added the `exec_location_disagreement` typed variant, plus
`exec_location` on `PermissionApproved` and `PermissionDenied`. 2.0.0
added the twelve typed variants in the table above, plus `mcp_server`
on `SandboxEgressVerdict`, a `level` on every typed row and the
`connection.panic` legacy action; it removed the Wasm skill loader, so
no 2.x binary writes `wasm_skill_call`, which rows written before it
still carry. 2.1.0 changed the audit schema not at all. 2.2.0 added
`request_bytes` and `purpose` on `LlmRequest`, both optional and
omitted for a normal turn. 2.3.0 added the `binary_installed` typed
variant, `build` on `ChainHead`, optional and only on the head after
`session_start`, and a detail on the `gateway.start` legacy row, which
was null before. 3.0.0 added the fourteen variants and the optional
fields in the table above. One change is in meaning rather than shape:
from 3.0.0 `approved_by` is a verified identity (a channel approver's
platform user id, `operator:<key id>` or `webchat:<label>`, whose label
is the login's name on Wirken main after 3.6.10 where it has one), where it
held a display name before; read `approver_display` for the name. A binary from 1.7.0 on that is older than a row reads
a kind it does not know as schema drift, reported and skipped, not as
a broken chain, and ignores fields it does not know. The `Action` label vocabulary has
gained nothing since 1.19.0. Existing detection content fires
unmodified across the range.

`SessionEvent` variants added since 1.4.x. Detections 6, 7, and 8
consume `McpEntryRefused`, `HookDispatched`, and
`ToolOutputRedacted`. The remaining variants are reserved.

- `HookRegistered`, `HookDispatched` (out-of-process hook protocol)
- `EgressHookDispatched`, `ToolOutputRedacted` (egress dispatcher
  on post-execution tool output)
- `McpEntryVerified`, `McpEntryRefused` (mcp.json signature anchor)
- `PhaseEntered`, `PhaseExited`, `SkillPermissionDenied`
  (per-skill phase deny overlay; from 3.2.1 an `http_request` refusal
  carries `method` and `host` on every axis)
- `SessionScopedApprovalsCleared` (session-scoped approval lifecycle;
  `reason` is `session_ended`, or from 3.2.0 `agent_stopped` for the
  tombstones `wirken agents stop` writes)
- `ChainHead` (gateway-keyed signature over chain ranges)
- `Compaction` (context-engine compaction extracts)
- `SandboxEgressVerdict` (1.16.0, one row per sandbox egress request,
  allow or deny, carrying the confidentiality basis it was decided on)
- `SandboxEgressUnsupported` (1.16.0, egress configured on a platform
  with no decision-broker transport, so the exec was refused)
- `MemoryEntryWritten`, `CrossChannelMemoryRead` (1.15.0,
  cross-channel memory provenance and trust-zone crossings)
- `PermissionRenewed`, `PermissionGrantExpired`, `PermissionGrantPruned`
  (1.20.0, grant lifecycle: a grant extended, lapsed, or removed as
  unreadable)
- `SubagentSessionBound` (1.20.0, a child session's own record of what
  it was granted)
- `DeliveryConfirmed`, `DeliveryFailed` (1.22.0, the adapter's report of
  what the platform did with an outbound message)
- `PermissionApprovalRefused` (1.24.0, an approval attempt by a caller
  with no authority to make it)
- `PermissionRevoked` (1.24.0, an operator removing a stored grant)
- `ExecLocationDisagreement` (1.28.0, `wirken sessions verify` finding
  an exec that ran somewhere other than its approval prompt said)
- `LlmRequestFailed` (2.0.0, a model call that failed, in place of its
  `LlmResponse`)
- `AdapterConnect`, `AdapterDisconnect`, `AdapterRestart`,
  `AdapterRestartAbandoned` (2.0.0, an adapter's connection and
  restarts)
- `McpServerSandboxed`, `McpServerUnsandboxed`, `McpServerExited`,
  `McpServerRestart`, `McpServerRestartAbandoned` (2.0.0, what each
  stdio MCP server started with, and a contained server's exits and
  restarts)
- `McpCredentialRefetched` (2.0.0, the gateway giving the MCP proxy a
  credential's current vault value after a server refused it)
- `LeakRefused` (2.0.0, content carrying a stored secret, refused)
- `BinaryInstalled` (2.3.0, `wirken update` or `--rollback` swapping
  the installed binary)
- `InboundSenderRefused`, `InboundSenderAdded`, `InboundSenderRemoved`
  (3.0.0, the inbound sender allowlist: a message dropped, and the
  operator's changes to who may drive an agent)
- `ApproverAdded`, `ApproverRemoved`, `ApprovalChatSet` (3.0.0, the
  operator's changes to who may approve and where prompts post)
- `OperatorCommandRefused` (3.0.0, `wirken senders` or `wirken
  approvers` refused inside a Wirken `exec`; from 3.2.0, also every
  `wirken` subcommand that changes authority or configuration)
- `AgentStopped`, `AgentResumed` (3.2.0, `wirken agents stop` and
  `wirken agents resume`)
- `SessionLivenessUnavailable` (3.2.0, `wirken run`
  could not open the session store it asks about liveness, so no
  session-scoped grant is served until it restarts)
- `ExecRuntimeAtStart` (3.3.0, the container runtime `wirken run` found
  for `exec` when it started), `ExecRuntimeUnavailable` (3.3.0, an `exec`
  refused because that runtime could not run a container)
- `ChildOpened` (3.5.0, the opening message of a child process that
  runs a turn: the tools, tool servers, model and sign-in it named)
- `McpCredentialInjected`, `McpInjectRefused` (3.5.0, one request a
  contained MCP server sent to the host its injected credential is
  bound to, made with the credential set or refused)
- `ProxyRequest`, `ProxyResponse`, `ProxyRefused` (3.5.0, one call a
  client made through the inference proxy: forwarded, answered or
  refused)
- `ProxyArchiveRedacted` (3.5.0, the key of an archived proxy body
  destroyed)
- `ProxyToolsListed`, `ProxyToolCall`, `ProxyToolRefused` (3.5.1, a
  proxy client at the MCP endpoint: the tools it was shown, one call it
  made, and a request refused)
- `ProxyTokenExchanged` (3.6.1, a JWT caller's token exchanged at the
  identity provider for a token of an MCP server's audience)
- `ProxyRunStarted`, `ProxyRunEnded` (3.6.1, a client `wirken proxy run`
  started in a container, and how it ended)
- `SubagentSpawnRefused` (3.6.3, a `spawn_subagent` call past the
  parent's per-round limit; nothing was spawned)
- `SessionGrantRevoked` (3.6.3, one session-scoped grant turned off from
  WebChat)
- `TurnCancelled` (3.6.3, a chat's turn ended from the surface that holds
  the chat; the agent is not stopped)
- `LaneHeadRecorded` (3.6.5, each signed chain head written on another
  lane, recorded on `gateway-heads`). Detection 16 consumes it.
- `ObservationSources` (3.6.5, the recorders watching a lane, live or
  not and why)
- `ExecCredentialInjected`, `ExecInjectRefused` (3.6.5, one request an
  agent's `exec` sent on the route of a credential granted to it, made
  with the credential set or refused). Detection 14 consumes the refusal.
- `WorkspaceChanged`, `WorkspaceUnobserved` (3.6.5, what a tool changed
  in an agent's workspace, or a call whose changes were not recorded)
- `WorkspaceRestored` (3.6.5, `wirken agents rollback`). Detection 15
  consumes it.
- `ProxyRunTerminalChunk`, `ProxyRunRecordingArchived` (3.6.5, one piece
  of a recorded `wirken proxy run`, and the pieces written to the archive
  bucket when it ended)
- `SandboxEgressUnasked` (3.6.5, the requests a sandbox's egress sidecar
  turned away before asking its broker, counted by reason)
- `Attestation` (version 2 from 3.6.7, an agent's signature over a
  session's chain head, by Ed25519 and, on a version 2 row, ML-DSA-65)
- `McpCallRefused` (3.6.8, a tool call at an MCP server not made because
  another call held the server past the wait it may make)
- `AdapterUnconfined` (3.6.10, a channel adapter started without OS
  confinement, on a host that is not Linux)
- `ProxyToolRepeated` (3.6.10, a `tools/call` a client sent again in the
  same session at the proxy's MCP endpoint, which was not run again)
- `TurnInterrupted` (Wirken main after 3.6.10, a turn the last run of the
  gateway left without a reply, found at start; nothing is run again)
- `UpdateRefused` (3.0.0, `wirken update` refused inside a Wirken
  `exec`, or a rollback a migrated vault would break)
- `McpCredentialRefreshDiscarded` (3.0.0, a refreshed OAuth credential
  not written because the entry changed during the refresh)
- `CredentialDestinationRefused`, `CredentialDestinationGranted`,
  `CredentialDestinationRevoked`, `CredentialHandedOut`, `VaultMigrated`
  (3.0.0, where vault credentials may go and where they went)

Fields added to existing variants since 1.4.x:

- `PermissionDenied` / `PermissionApproved`: `denial_source`,
  `denied_via`, `denial_reason`, `approved_via`, `adapter_id`,
  `sender_id`, `scope` (`ApprovalScopeKind`), `session_id`.
- `LlmResponse`: `input_cost_usd_micros`, `output_cost_usd_micros`,
  `total_cost_usd_micros`, `cache_creation_input_tokens`,
  `cache_read_input_tokens`.
- `HttpFetch`: `expansion_id`, `skill_name`.
- `LlmRequest` / `LlmResponse`: `sender_id` (1.12.0), the platform-side
  human the call is on behalf of; `None` for operator-originated
  sessions. Carries the originating principal across the LLM call
  boundary for correlation with the sibling `UserMessage` / `ToolResult`
  rows.
- `BudgetExceeded`: `tool` (1.20.0); `model_time` (3.4.0), present
  when the row reports the model-time ceiling.
- `LlmResponse`: `stop_reason` (3.4.0), why the provider says the reply
  ended: `end_turn`, `tool_use`, `max_tokens`, `refusal`,
  `stop_sequence` or `other`; `stop_reason_raw` (3.4.0), the provider's
  own word it was mapped from. Both absent for a provider that reports
  none. From 3.4.0 `input_cost_usd_micros` includes prompt-cache writes
  at 1.25 times the input price and reads at 0.1 times it; rows already
  written are not repriced.
- `AssistantToolCalls`, `LlmRequest`, `LlmResponse`: `step` (3.5.0),
  the step of a run the call was made for, when the caller names one:
  a Lyrik run writes the walk's name, `replay` or `probe`. The same
  value on a request, its response and the tool calls its reply
  carried.
- `LlmResponse`: `estimated_cost_usd_micros` (3.5.0), what a call made
  on a plan would have cost at the pricing table's API rates. Nothing
  was billed, and the three `*_cost_usd_micros` fields are absent on
  that row. `reported` (3.5.0), `{by, model, key_source?,
  cache_write?}`, present when a child process made the call and
  reported it; `by` is `child`, `cache_write` is
  `{ephemeral_5m_input_tokens, ephemeral_1h_input_tokens}`. Such a row
  has no `LlmRequest`.
- `McpServerSandboxed`: `secrets_injected` (3.5.0), the variables that
  hold a placeholder in the container; `inject_host` (3.5.0), the host
  the injected credential is bound to. Both absent for a server with
  no injected credential.
- `PermissionApproved`: the `approved_via` kind `grant` (3.5.0), with
  `grant`, the action key of the `PermissionApproved` row whose grant
  covered the call; no surface asked.
- `SandboxEgressVerdict`: the `reason` `injected_host` (3.5.0), a
  request to the host a contained MCP server's injected credential is
  bound to, made outside the injected route.
- `LlmRequest`: `tools_hash_version` (1.20.0).
- `SubagentSpawned`: `max_permission_tier` (1.20.0).
- `AssistantToolCalls`: `text` (1.24.0), what the model said in the
  same message as the calls. `reasoning` (3.3.0), the reasoning the
  provider returned beside the calls; absent where it returned none.
- `SkillPermissionDenied`: the `denied_reason` kind
  `non_global_address` (3.3.0), with `address`, for an `http_request`
  whose host resolved to no global unicast address.
- `ChainHead`: `redaction`, `superseded_chain_hash`,
  `superseded_signature` (1.24.0).
- `PermissionApproved`: `tier`, `expires_at` (1.24.0).
- `ToolResult`: `sandbox` (1.24.0), `{mode, runtime, container_id?}`
  for an `exec`: where the command ran. `limits` (3.4.0),
  `{memory_mb, pids, timeout_secs}`, present when the operator's
  `sandbox.json` set a limit away from the defaults.
  `timed_out` (3.6.2), true when the command was stopped at its time
  limit; `reached` (3.6.2), true when the command printed the
  `LYRIK_REACHED` value it was given on a line of its own, a line
  taken out of `output`. Each is absent when false.
- `Compaction`: a row with `via_model: true` (3.6.2) records a model's
  summary of trimmed messages before it is placed in the context:
  `extracts.summary` is the summary as the model returned it, `spans`
  is empty, and `provider` and `model` name the call. A trim round is
  `via_model: false`, with counts in `extracts`.
- `PermissionApproved` / `PermissionDenied`: `exec_location` (1.28.0),
  `{mode, text}` for an `exec` an operator was asked about: the line
  the approval prompt showed.
- `SandboxEgressVerdict`: `mcp_server` (2.0.0), the contained MCP
  server the request came from; absent for an agent's own `exec`.
  `method` (3.2.1), `CONNECT` for a tunnel, whose inner requests the
  proxy does not see, or the verb of a plain HTTP request. The
  `reason` `record_failed` (3.2.1), an allow whose verdict row did not
  land, refused rather than connected unrecorded.
- `LlmRequest`: `request_bytes` (2.2.0), the size of the messages and
  tool definitions the call sent, what `messages_hash` and `tools_hash`
  cover; `purpose` (2.2.0), absent for a normal turn, otherwise
  `compaction_summary` or `tool_call_probe`.
- `ChainHead`: `build` (2.3.0), `{version, commit, dirty}`, only on the
  head written after `session_start`.
- `PermissionApproved`: `approver_display` (3.0.0); `approved_by` holds
  the verified identity from 3.0.0.
- `PermissionDenied`: `denied_by`, `denier_display` (3.0.0), absent when
  no one decided (a timeout or a gate refusal).
- `PermissionApprovalRefused`: the `reason` `scope_not_allowed` (3.6.3),
  a decision asking for a grant for the chat on anything but a shell
  command on the inspection allowlist running in the sandbox; `actor_id`
  (3.6.3), the presser's platform user id when a channel adapter relayed
  the attempt; `channel` (3.6.3), the channel the attempt came through.
- `ApprovalChatSet`: `account_uuid` and `previous_account_uuid` (3.6.3),
  the Signal account UUID set beside an approval chat named by its
  number, and the one set before.
- `PermissionDenied`: the `denial_source` `command_rule` (3.6.5), an
  `exec` denied by a `commands` rule in `sandbox.json` under sandbox mode
  `landlock`; `tier` is absent.
- `ToolResult`, `ExecRuntimeAtStart`, `ExecRuntimeUnavailable`,
  `ExecLocationDisagreement`: the sandbox modes `landlock` (3.6.5),
  `exec` on the host under Landlock and a seccomp filter that refuses
  network sockets, with `runtime` `host`, and `kata` (3.6.5), `exec` in a
  virtual machine on Kata Containers. The `runtime` `kata` (3.6.5) on a
  `ToolResult.sandbox`, `McpServerSandboxed` and `ProxyRunStarted`.
- `McpInjectRefused`: the `reason` values `method_not_allowed`,
  `rate_limited` and `body_too_large` (3.6.5); `ExecInjectRefused` shares
  the set and adds `unknown_route`, a request for a credential not
  granted to the agent, with an empty `host`.
- `McpCredentialInjected`, `McpInjectRefused`: `call_id` and `session_id`
  (3.6.8), the tool call under way at the server when the request was
  made and the lane of the agent's `assistant_tool_calls` row for it;
  absent with no call under way. `SandboxEgressVerdict` carries the two
  (3.6.8) for a contained MCP server's request.
- `ExecInjectRefused`: the `reason` `provider_credential` (3.6.8), a route
  whose credential the vault binds to a model provider, refused before
  the value is read.
- `ProxyRequest`, `ProxyRefused`: the `shape` `openai_completions`
  (3.6.8), a call to `POST /v1/completions`.
- `LlmRequest`: the `tools_hash_version` `v3` (3.6.8), the tool set with
  the paged `read_file`. A `v1` or `v2` session was offered the path-only
  `read_file`, and its `tools_hash` is verified against that.
- `ToolResult`: `allowed_by` (3.6.10), `{kind, id?}`, what the permission
  gate allowed the call on: `kind` `tier1`, no grant needed, with no `id`;
  `stored`, a grant in the permission store; `session`, a grant that lasts
  as long as its session; `one_shot`, an approval of this one call. `id`
  is the `grant_id` of the row that made the grant. Absent on a call the
  gate refused or withheld.
- `PermissionApproved`, `PermissionDenied`, `SkillPermissionDenied`,
  `HookDispatched`, `EgressHookDispatched`: `call_id` (3.6.10), the id of
  the tool call the row is about, as on its `AssistantToolCalls` and
  `ToolResult` rows; absent on a row about no call.
- `PermissionApproved`, `PermissionRenewed`: `grant_id` (3.6.10), the id
  of the grant the row made. A renewed grant has a new one.
- `PermissionDenied`: the `denial_reason` values `tool not found`, a call
  to a tool that is not registered, refused without asking an operator,
  and `tool name or action key too long to show for approval` (3.6.10).
- `SandboxEgressVerdict`: the `reason` `provider_host` (3.6.10), a host
  configured as a model provider, refused whatever the allowlist names.
- `LlmResponse`: the `stop_reason` `incomplete` (3.6.10), a streamed reply
  whose connection closed before the provider said it was finished.
  Wirken's word, not a provider's; none of the reply's tool calls ran.
- `McpEntryRefused`: the `reason` `sandbox_path_holds_keys` (3.6.5), a
  path granted to a server with the sandbox off that contains, or sits
  inside, the vault or a key file.
- `McpServerUnsandboxed`: `floor` (3.6.5), the confinement a server with
  the sandbox off runs under on the host, as text: the Landlock ABI, the
  socket filter and the granted paths. Absent where there is none.
- `ProxyRunStarted`: `egress_ask` (3.6.5), true for `--egress-ask`, a host
  `egress_hosts` does not name put to the operator; `instructions`
  (3.6.5), `[{path, sha256, signer?}]`, the instruction files in the
  workspace at start; `instructions_signed` (3.6.5), each verified
  against the skill registry root and mounted read-only; `recorded`
  (3.6.5), `--record`. The booleans are absent when false and
  `instructions` when empty. Under sandbox mode `landlock` the run is on
  the host: `runtime` `host`, `image` empty, and `image_id`
  `landlock-abi-<n>; <program>`.
- `LlmResponse`, `ProxyResponse`: `billed` (3.6.6),
  `{currency, input_micros, output_micros, total_micros,
  usd_micros_per_unit?}`, a call's cost in micros of the currency its
  provider prices in, for a provider that does not price in USD
  (`hetzner`, in EUR). `usd_micros_per_unit` is the rate the operator set
  in `budget.json` (`usd_per_unit`), in USD micros for one unit, and the
  `*_cost_usd_micros` fields are the conversion at it; with no rate set
  it is absent and so are they.
- `BudgetExceeded`: `uncounted` (3.6.6), `{reason,
  provider, model, currency?}`, on a row for a model call a USD ceiling
  could not count: `reason` `no_price`, the model has no price entry, or
  `no_usd_rate`, it is priced in `currency` with no USD rate set. Written
  for a provider with a price list. `action` `blocked` is a block
  budget's refusal; `alerted` is an alert budget letting the call run,
  once a session. The USD fields carry the window's spend and the
  ceiling, and are not what was reached.
- `PermissionApproved` / `PermissionDenied`: `approved_via` /
  `denied_via` (3.6.6) is the surface that made the
  decision: `cli` or `sse` for an answer from `wirken permissions
  pending`, `wirken agents stop` or WebChat to a request a channel card
  was also put to, which was recorded as that channel before.
  `channel_adapter` with `channel` `slack` for a press on a Slack card.
- `PermissionApproved`, `PermissionRenewed`, `PermissionRevoked`,
  `PermissionGrantExpired`, `PermissionGrantPruned`: `channel` (3.0.0),
  the channel a persisted grant applies on; absent for a one-shot
  approval and for a grant pruned because it was stored without one.

### Detection 9 minimum

Detection 9 (per-agent cost anomaly) requires the `LlmResponse` cost
fields added in audit schema 1.6.0, plus the forwarder opt-in
documented in `wirken/docs/cost-monitoring.md`. `LlmResponse` is
excluded from typed forwarding by default; the detection sees nothing
until an operator adds `llm_response` to `typed_include_variants`. A
row whose (provider, model) pair is absent from the pricing table
carries no cost and is invisible to the detection. The logic is
baseline-relative, so it does not fire for an agent that is expensive
from its first hour: an agent compromised or misconfigured on day one
reads as its own baseline. See `wirken/docs/cost-monitoring.md`
(Enforcement) and detection 10 for the absolute-ceiling complement,
now shipped.

From audit schema 2.2.0, compaction summary calls produce priced
`llm_response` rows; before, they were made but not recorded. An agent
whose conversations compact shows a one-time step up in recorded cost
after the upgrade, which can trip the baseline-relative anomaly until
the baseline absorbs it.

### Detection 10 minimum

Detection 10 (per-agent budget exceeded) requires the `budget_exceeded`
event added in audit schema 1.12.0. Unlike detection 9 it needs no
forwarder opt-in: `BudgetExceeded` is forwarded by default. It fires on
any breach the wirken runtime records; `action` distinguishes a block
(the call was refused) from an alert (the call proceeded). The wirken
runtime does the ceiling comparison, so this detection only surfaces
the event.

A budget can hold two ceilings, and the row says which one it reports.
A row with no `model_time` reports the USD ceiling:
`window_spend_usd_micros` against `ceiling_usd_micros`. A row that
carries `model_time` (3.4.0) reports the model-time
ceiling: `model_time.window_model_seconds`, the wall-clock seconds the
agent's model calls took in the window, against
`model_time.ceiling_model_seconds`. On that row the USD fields hold the
window's USD spend and the USD ceiling beside it, `0` where the budget
sets none, and are not the breach. Each platform keeps the two apart:
the Splunk search and the Sentinel rule add a `breach` / `Breach`
column (`usd` or `model_time`) and the model-time figures; Datadog has
a monitor for each (`budget_exceeded.json` for USD rows,
`budget_exceeded_model_time.json` for model-time rows).

From 3.6.6 a row can report a third thing: a model
call the USD ceiling could not count. It carries `uncounted`, with
`reason` `no_price` (the model has no price entry) or `no_usd_rate` (it
is priced in `uncounted.currency`, such as EUR for `hetzner`, and
`budget.json` sets no `usd_per_unit` rate for it), and the `provider`
and `model`. No ceiling was reached, and its USD fields are the window's
spend and the ceiling. `action` `blocked` is a block budget refusing the
call; `alerted` is an alert budget letting it run uncounted, once a
session. The Splunk search and the Sentinel rule report it as `breach` /
`Breach` `uncounted` with the four fields; Datadog keeps it out of
`budget_exceeded.json` and reports it with `budget_uncounted.json`. A
model-time row never carries it. A USD row is
reported with the fields it always had. The webhook consumer does not
port this detection.

From audit schema 2.2.0, compaction summary calls are charged to the
agent's budget like a turn; before, they were made but not charged.
An agent near its ceiling can trip this detection sooner after the
upgrade.

### Detection 12 minimum

Detection 12 (binary changed outside `wirken update`) compares each
`gateway.start` row's detail version with the `to_version` of the most
recent `binary_installed` row from the same host, and needs audit
schema 2.3.0; `gateway.start` rows from older binaries name no build
and are skipped. A version that differs is high. So is a start whose
`commit` is `unknown` or whose `dirty` is not `clean`, while the host
has an install record: a release binary is built from a clean tree at
a known commit. `binary_installed` carries no commit, so the commit is
checked for release provenance rather than compared.

A host with no `binary_installed` row at all is informational, not
high: installs through `install.sh` and source builds leave no row, so
a missing row is not evidence of tampering. The detection keys the
install on the forwarding host name, so two installs on one host read
as one. `binary_installed` reaches the typed feed after the restart
that follows it, so each platform waits before judging a start.

### Detection 13 minimum

Detection 13 (downgrade or rollback) fires on a `binary_installed` row
with `rollback: true` or a `to_version` lower than its `from_version`.
It needs audit schema 2.3.0 and no forwarder opt-in: `binary_installed`
is forwarded by default. A rollback can move forward, when it undoes a
downgrade; it fires either way.

### Detections 14 to 16 minimum

Detections 14 (exec credential refused), 15 (workspace rolled back) and
16 (lane cut under its recorded head) need audit schema 3.6.5 and no
forwarder opt-in: `exec_inject_refused`, `workspace_restored` and
`lane_head_recorded` are forwarded by default. Detection 14 fires on any
refusal; `unknown_route` is an `exec` asking for a credential not granted
to its agent, and `rate_limited` can repeat under load. Detection 15 fires
on every rollback; `forced` marks one that overwrote files changed since
the agent wrote them.

Detection 16 holds, per host and lane, the highest `head_seq` a
`lane_head_recorded` row named, and fires on a row of that lane
timestamped after the record whose `seq` is not above it. A sequence
number is never reused on a lane, and every row at or below a head was
written before it, so such a row means the lane was cut back below a head
it had and written again. It reads only forwarded rows: a cut is seen once
the lane writes a row the forwarder sends. The Splunk search and the
Sentinel rule look back a day for the record; a host clock stepped
backwards can fire it. Datadog log monitors cannot compare one row with
another, so detection 16 has no Datadog monitor. On the host, the
gateway's continuous verification reports the same cut as
`audit.chain_broken`, which detection 5 reads.

## Field index

The detections read from these typed `SessionEvent` variants and
the legacy `AuditEvent` shape. After the 1.3.1 identity additions,
every variant below carries an `agent_id` and a 1.3.x-typed
`adapter_id` / `sender_id` pair where listed.

| Variant                | Identity fields                                                         | Used by detection |
|------------------------|-------------------------------------------------------------------------|-------------------|
| `AssistantToolCalls`   | `agent_id`, `adapter_id?`, `sender_id?`, `calls[].{id,name,arguments}`  | 1, 2, 3, 4        |
| `ToolResult`           | `agent_id`, `adapter_id?`, `sender_id?`, `call_id`, `tool_name`, `success`, `output`, `allowed_by?` (`{kind, id?}`, `kind` `tier1` / `stored` / `session` / `one_shot`; 3.6.10) | 2 |
| `HttpFetch`            | `agent_id?`, `skill_name?`, `host`, `url`, `outcome`, `http_status_code?`, `bytes` | (none here; reserved) |
| `AuditLegacy`          | `actor_kind`, `actor_id`, `action`, `target`, `detail`                  | 5, 12             |
| `McpEntryRefused`      | `server_name`, `reason` (`signature_invalid` / `unsigned` / `signer_key_missing` / `signer_key_decode_failed` / `delegation_required` / `sandbox_config_invalid` / `sandbox_unavailable` / `image_unavailable` / `egress_unsupported_runtime` / `exchange_invalid` / `sandbox_path_holds_keys`) | 6 |
| `HookDispatched`       | `hook_id`, `tool_name`, `agent_id`, `adapter_id?`, `sender_id?`, `decision.kind` (`allow` / `deny` / `timeout` / `unavailable`), `decision.reason?`, `call_id?` (3.6.10) | 7 |
| `ToolOutputRedacted`   | `call_id`, `hook_id`, `agent_id`, `adapter_id?`, `sender_id?`, `reason`, `original_sha256`, `original_size`, `redacted_sha256`, `redacted_size` | 8 |
| `LlmResponse`          | `agent_id`, `credential_id?`, `sender_id?`, `total_cost_usd_micros?`, `input_cost_usd_micros?`, `output_cost_usd_micros?`, `billed?` | 9 |
| `BudgetExceeded`       | `agent_id`, `credential_id?`, `action` (`alerted` / `blocked`), `window`, `window_spend_usd_micros`, `ceiling_usd_micros`, `model_time?` (`window_model_seconds`, `ceiling_model_seconds`; Wirken main after 3.3.1), `uncounted?` (`reason` `no_price` / `no_usd_rate`, `provider`, `model`, `currency?`; 3.6.6) | 10 |
| `SandboxEgressVerdict` | `agent_id`, `channel?`, `adapter_id?`, `sender_id?`, `host`, `port`, `method?` (3.2.1: `CONNECT`, or a plain-HTTP verb), `allowed`, `reason?` (`mode_none` / `not_allowed` / `ip_literal` / `port_not_allowed` / `method_not_allowed` / `malformed` / `resolution_failed` / `sensitivity_refused` / `record_failed` / `injected_host` / `provider_host`, 3.6.10), `mode` (`none` / `allowlist` / `open`), `sensitivity_basis[]`, `escalated`, `mcp_server?` (2.0.0, the contained MCP server the request came from; absent for an agent's own `exec`), `call_id?` and `session_id?` (3.6.8, only on a row with `mcp_server` set) | (none here; reserved) |
| `SandboxEgressUnsupported` | `agent_id`, `channel?`, `adapter_id?`, `sender_id?`, `mode` | (none here; reserved) |
| `MemoryEntryWritten`   | `agent_id`, `channel`, `adapter_id`, `sender_id`, `entry_id`, `origin_session_id` | (none here; reserved) |
| `CrossChannelMemoryRead` | `agent_id`, `adapter_id?`, `sender_id?`, `from_channel`, `to_channel`, `entry_count` | (none here; reserved) |
| `ImportStarted`        | `actor`, `source_id`, `provider`, `source_account`, `archive_sha256` | (none here; reserved) |
| `ImportCompleted`      | `actor`, `source_id`, `provider`, `source_account`, `archive_sha256`, `added`, `updated`, `unchanged`, `unorderable`, `skipped` | (none here; reserved) |
| `ImportedChatRead`     | `agent_id`, `adapter_id?`, `sender_id?`, `source_id`, `source_account?`, `conversation_uuid`, `message_count` | (none here; reserved) |
| `ImportedChatSearched` | `agent_id`, `adapter_id?`, `sender_id?`, `source_id?`, `outcome` (`hits` / `empty` / `refused`), `match_count`, `query_digest?` | (none here; reserved) |
| `PermissionGrantExpired` | `agent_id`, `channel?`, `adapter_id?`, `sender_id?`, `action_key`, `tool?`, `tier?`, `expired_at`, `detected_by?` (`tool_call` / `store_open`) | (none here; reserved) |
| `PermissionGrantPruned` | `agent_id`, `channel?`, `action_key`, `expires_at` | (none here; reserved) |
| `PermissionRenewed`    | `agent_id`, `channel?`, `adapter_id?`, `sender_id?`, `action_key`, `approved_by`, `approved_via?`, `previous_expires_at`, `expires_at`, `grant_id?` (3.6.10) | (none here; reserved) |
| `PermissionRevoked`    | `agent_id`, `channel?`, `action_key`, `revoked_by`, `tier?`, `expires_at?` | (none here; reserved) |
| `PermissionApprovalRefused` | `request_id`, `action_key?`, `caller`, `reason` (`unauthorized_actor` / `wrong_channel` / `wrong_conversation` / `scope_not_allowed`), `adapter_id?`, `actor_id?`, `channel?` | (none here; reserved) |
| `SubagentSessionBound` | `agent_id`, `parent_session_id`, `depth`, `max_permission_tier`, `tools_granted[]`, `offered_tools[]` | (none here; reserved) |
| `DeliveryConfirmed`    | `target`, `message_id`, `adapter_id?` | (none here; reserved) |
| `DeliveryFailed`       | `target`, `error`, `adapter_id?` | (none here; reserved) |
| `ExecLocationDisagreement` | `agent_id`, `adapter_id?`, `sender_id?`, `verified_session_id`, `approval_seq`, `result_seq`, `told.{mode,text}`, `ran.{mode,runtime,container_id?}` | 11 |
| `AdapterConnect`       | `adapter_id`, `channel`, `pubkey_fingerprint` | (none here; reserved) |
| `AdapterDisconnect`    | `adapter_id`, `channel`, `pubkey_fingerprint`, `reason` (`ended` / `panic`) | (none here; reserved) |
| `AdapterRestart`       | `adapter_id`, `channel`, `attempt`, `cause` (`process_exited` / `connection_ended` / `connection_panicked` / `spawn_failed` / `credential_changed`), `exit`, `delay_ms`, `connected_for_ms?` | (none here; reserved) |
| `AdapterRestartAbandoned` | `adapter_id`, `channel`, `attempts`, `last_cause`, `last_exit` | (none here; reserved) |
| `AdapterUnconfined`    | `adapter_id`, `channel`, `platform`, `reason` | (none here; reserved) |
| `LlmRequest`           | `agent_id`, `credential_id?`, `sender_id?`, `request_id`, `provider`, `model`, `messages_hash`, `tools_hash`, `tools_hash_version` (`v1` / `v2` / `v3`; `v3` from 3.6.8), `request_bytes?`, `purpose?` (`compaction_summary` / `tool_call_probe`; absent for a turn), `step?` | (none here; reserved) |
| `LlmRequestFailed`     | `agent_id`, `credential_id?`, `sender_id?`, `request_id`, `error`, `latency_ms` | (none here; reserved) |
| `LeakRefused`          | `agent_id`, `channel?`, `adapter_id?`, `sender_id?`, `credential` (a vault entry name, or from 3.2.0 a key file's path under the data directory: `agents/<id>/identity.key`, `audit/audit-signing.key`, `operator/operator.key`), `surface` (`tool_output` / `tool_arguments` / `provider_request` / `reply` / `user_message` / `skill_load`), `tool_name?`, `server_name?`, `skill_name?` | (none here; reserved) |
| `McpServerSandboxed`   | `agent_id`, `server_name`, `container_id`, `image`, `image_id?`, `image_digest?`, `runtime` (`docker` / `gvisor` / `kata` / `host`), `memory_bytes`, `nano_cpus`, `pids`, `mounts[]`, `egress_hosts[]`, `secrets_as_files[]`, `secrets_in_env[]`, `secrets_injected[]`, `inject_host?` | (none here; reserved) |
| `McpServerUnsandboxed` | `agent_id`, `server_name`, `floor?` | (none here; reserved) |
| `McpServerExited`      | `agent_id`, `server_name`, `container_id`, `exit_code?`, `stopped_by_proxy` | (none here; reserved) |
| `McpServerRestart`     | `agent_id`, `server_name`, `attempt`, `cause` (`exited` / `start_failed` / `initialize_failed` / `credential_changed`), `detail`, `delay_ms`, `ran_for_ms?` | (none here; reserved) |
| `McpServerRestartAbandoned` | `agent_id`, `server_name`, `attempts`, `last_cause`, `last_detail` | (none here; reserved) |
| `McpCredentialRefetched` | `credential` | (none here; reserved) |
| `ChainHead`            | `reason` (`session_start` / `session_end` / `checkpoint` / `rotation` / `redaction`), `sequence_range_start`, `sequence_range_end`, `signing_pubkey`, `build?` (`{version, commit, dirty}`, only when `reason` is `session_start`) | (none here; reserved) |
| `BinaryInstalled`      | `from_version`, `to_version`, `binary_sha256`, `target`, `verifying_key?` (fingerprint `SHA256:...`), `rollback` | 12, 13 |
| `EgressHookDispatched` | `hook_id`, `tool_name`, `agent_id`, `adapter_id?`, `sender_id?`, `decision.kind` (`allow` / `replace` / `refuse` / `timeout` / `unavailable`) | (none here; reserved) |
| `InboundSenderRefused` | `channel`, `adapter_id`, `sender_id`, `conversation_id`, `reason` (`not_allowed` / `allowlist_unreadable`), `suppressed`, `suppressed_on_lane` | (none here; reserved) |
| `InboundSenderAdded`   | `channel`, `id`, `group`, `label`, `added_by` | (none here; reserved) |
| `InboundSenderRemoved` | `channel`, `id`, `group`, `removed_by` | (none here; reserved) |
| `ApproverAdded`        | `adapter_id`, `user_id`, `display_name`, `added_by` | (none here; reserved) |
| `ApproverRemoved`      | `adapter_id`, `user_id`, `removed_by` | (none here; reserved) |
| `ApprovalChatSet`      | `adapter_id`, `previous_conversation_id?`, `conversation_id`, `set_by`, `account_uuid?`, `previous_account_uuid?` | (none here; reserved) |
| `OperatorCommandRefused` | `command` (`senders` / `approvers`; from 3.2.0 also `permissions` / `skills` / `mcp` / `credentials` / `vault` / `audit` / `agents` / `channel` / `cron` / `hooks` / `persona` / `preset` / `webchat` / `zirkel` / `setup` / `import`), `invocation` (the subcommand; empty for `setup` and `import`), `reason` (`inside_exec`) | (none here; reserved) |
| `SessionLivenessUnavailable` | `error` | (none here; reserved) |
| `AgentStopped`         | `agent_id`, `stopped_by`, `grants_revoked`, `session_grants_cleared` | (none here; reserved) |
| `AgentResumed`         | `agent_id`, `resumed_by` | (none here; reserved) |
| `ExecRuntimeAtStart`   | `mode` (`off` / `exec_only` / `gvisor` / `landlock` / `kata`), `runtime?`, `available`, `reason?`, `sidecar_runtime?` | (none here; reserved) |
| `ExecRuntimeUnavailable` | `mode`, `runtime?`, `reason`, `agent_id`, `adapter_id?`, `sender_id?` | (none here; reserved) |
| `ChildOpened`          | `agent_id`, `step?`, `tools[]`, `servers[]?` (`{name, status}`), `key_source?`, `model?`, `refused?` | (none here; reserved) |
| `McpCredentialInjected` | `agent_id`, `server_name`, `credential`, `host`, `method`, `path`, `exchanged_for?`, `call_id?` and `session_id?` (3.6.8) | (none here; reserved) |
| `McpInjectRefused`     | `agent_id`, `server_name`, `host`, `method`, `path`, `reason` (`unmapped_path` / `path_shape` / `malformed` / `resolution_failed` / `credential_unavailable` / `credential_in_response` / `record_failed` / `method_not_allowed` / `rate_limited` / `body_too_large`), `call_id?` and `session_id?` (3.6.8) | (none here; reserved) |
| `McpCallRefused`       | `agent_id`, `server_name`, `tool`, `reason` (`server_busy`), `waited_ms`, `call_id?`, `session_id?` | (none here; reserved) |
| `ProxyRequest`         | `request_id`, `token_id`, `token_name`, `upstream`, `provider`, `model`, `shape` (`openai_chat` / `anthropic_messages` / `openai_completions`, 3.6.8), `stream`, `request_sha256`, `request_bytes`, `credential_id?`, `archived?`, `identity?` | (none here; reserved) |
| `ProxyResponse`        | `request_id`, `token_id`, `status`, `latency_ms`, `input_tokens?`, `output_tokens?`, `cache_read_input_tokens?`, `cache_creation_input_tokens?`, `total_cost_usd_micros?`, `response_sha256`, `response_bytes`, `complete`, `archived?`, `identity?`, `billed?` | (none here; reserved) |
| `ProxyRefused`         | `token_id?`, `shape?` (as on `ProxyRequest`), `model?`, `reason` (`unknown_token` / `revoked_token` / `malformed` / `shape_not_spoken` / `model_not_allowed` / `budget_exceeded` / `leak_refused` / `credential_refused` / `record_failed` / `archive_failed` / `jwt_invalid` / `jwt_expired` / `jwt_wrong_issuer` / `jwt_wrong_audience` / `jwt_keys_unavailable` / `jwt_no_grant` / `jwt_ambiguous_grant` / `provider_tool`), `identity?` | (none here; reserved) |
| `ProxyToolsListed`     | `token_id`, `agent_id`, `mcp_session`, `servers[]`, `tools[]`, `tools_sha256`, `archived?`, `identity?` | (none here; reserved) |
| `ProxyToolCall`        | `call_id`, `token_id`, `agent_id`, `mcp_session`, `tool`, `success`, `latency_ms`, `request_sha256`, `request_bytes`, `response_sha256`, `response_bytes`, `archived?`, `identity?` | (none here; reserved) |
| `ProxyToolRepeated`    | `call_id` (the first call's), `token_id`, `agent_id`, `mcp_session`, `tool`, `answered`, `request_sha256`, `request_bytes`, `identity?` | (none here; reserved) |
| `ProxyToolRefused`     | `token_id`, `agent_id?`, `mcp_session?`, `tool?`, `reason` (`no_mcp_grant` / `not_granted` / `definition_changed` / `malformed` / `unavailable` / `record_failed` / `archive_failed` / `exchange_required` / `exchange_failed`), `identity?` | (none here; reserved) |
| `ProxyTokenExchanged`  | `token_id`, `agent_id`, `mcp_session`, `server`, `audience`, `expires_at`, `identity` | (none here; reserved) |
| `ProxyRunStarted`      | `token_id`, `image`, `image_id?`, `image_digest?`, `runtime` (`docker` / `gvisor` / `kata` / `host`), `container_id`, `command[]`, `mounts[]`, `egress_hosts[]`, `egress_ask?`, `instructions[]?` (`{path, sha256, signer?}`), `instructions_signed?`, `recorded?`, `memory_bytes`, `pids`, `nano_cpus` | (none here; reserved) |
| `ProxyRunEnded`        | `token_id`, `container_id`, `exit_code?`, `stopped?`, `duration_ms` | (none here; reserved) |
| `SubagentSpawnRefused` | `child_agent_id`, `limit`, `requested` | (none here; reserved) |
| `SessionGrantRevoked`  | `session_id`, `action_key`, `revoked_by` | (none here; reserved) |
| `TurnCancelled`        | `cancelled_by`, `approvals_denied` | (none here; reserved) |
| `TurnInterrupted`      | `agent_id`, `message_seq` (the `seq` of the user message with no reply) | (none here; reserved) |
| `LaneHeadRecorded`     | `lane`, `head_seq`, `head_hash` | 16 |
| `ObservationSources`   | `sources[]` (`{name, live, detail}`; `name` `rollback` / `exec_sandbox` / `container_syscalls` / `exec_credentials` / `landlock` / `egress_unasked` / `egress_broker` / `terminal_capture` / `instruction_files` / `container_commands` / `recording_archive`) | (none here; reserved) |
| `ExecCredentialInjected` | `agent_id`, `credential`, `host`, `method`, `path` | (none here; reserved) |
| `ExecInjectRefused`    | `agent_id`, `credential`, `host`, `method`, `path`, `reason` (the `McpInjectRefused` set / `unknown_route` / `provider_credential`, 3.6.8) | 14 |
| `WorkspaceChanged`     | `agent_id`, `tool` (`write_file` / `exec` / `generate_image` / `proxy_run`), `changes[]` (`{path, before?, after?}`), `excluded[]?`, `unobserved[]?` | (none here; reserved) |
| `WorkspaceUnobserved`  | `agent_id`, `tool`, `reason` | (none here; reserved) |
| `Attestation`          | `chain_head_seq`, `chain_head_hash`, `signature`, `signer_pubkey`, `version?` (absent is 1), `pq_alg?` (`ml-dsa-65`), `pq_signature?`, `pq_signer_key_id?` | (none here; reserved) |
| `WorkspaceRestored`    | `agent_id`, `scope`, `to_seq?`, `restored[]` (`{path, before?, after?}`), `conflicts[]?`, `unavailable[]?`, `forced?`, `run_by` | 15 |
| `ProxyRunTerminalChunk` | `token_id`, `index`, `sha256`, `bytes`, `redactions` | (none here; reserved) |
| `ProxyRunRecordingArchived` | `token_id`, `archived[]`, `failed` | (none here; reserved) |
| `SandboxEgressUnasked` | `refused` (`{<reason>: count}`; `malformed` / `head_timeout` / `ip_literal` / `port_not_allowed` / `method_not_allowed`), `agent_id`, `channel?`, `adapter_id?`, `sender_id?`, `mcp_server?` | (none here; reserved) |
| `ProxyArchiveRedacted` | `sha256`, `operator`, `reason`, `session?` | (none here; reserved) |
| `UpdateRefused`        | `invocation` (`check` / `install` / `rollback`), `reason` (`inside_exec` / `vault_format`) | (none here; reserved) |
| `McpCredentialRefreshDiscarded` | `credential`, `reason` (`removed` / `reauthorized` / `unreadable`) | (none here; reserved) |
| `CredentialDestinationRefused` | `credential`, `destination_kind` (`host` / `mcp_server` / `provider` / `adapter` / `plan`), `destination`, `named_by` | (none here; reserved) |
| `CredentialDestinationGranted` | `credential`, `destination_kind`, `destination`, `granted_by` | (none here; reserved) |
| `CredentialDestinationRevoked` | `credential`, `destination_kind`, `destination`, `revoked_by` | (none here; reserved) |
| `CredentialHandedOut`  | `credential`, `destination_kind`, `destination` | (none here; reserved) |
| `VaultMigrated`        | `rows`, `from_format`, `to_format`, `backup` | (none here; reserved) |
| `ReadSensitivityObserved` | `sensitivity` (`workspace` / `channel_memory` / `cross_channel_memory` / `imported_archive` / `aggregated_external` / `exec_output` / `mcp_output` / `credentialed_response`), `tool` | (none here; reserved) |
| `ReadSensitivityExempted` | `exempted[]` (`exec_output` / `mcp_output`), `still_escalated` | (none here; reserved) |
| `OperatorCommand`      | `command`, `target`, `detail?`, `run_by` | (none here; reserved) |
| `AuthorityReloaded`    | `subject_kind` (`credential` / `adapter` / `hook`), `subject`, `change` (`rotated` / `rebound` / `removed` / `added` / `rekeyed`), `reloaded[]` | (none here; reserved) |

`SandboxEgressVerdict` is emitted for every request the proxy decides, allow included, not only refusals. An allow row carries the same `sensitivity_basis`, which is what lets a detection assert that a connection was permitted after a given set of reads rather than seeing only what was turned away. Expect one row per proxied CONNECT. On a `proxy-<token id>` lane with `escalated` true, `sensitivity_basis` names who answered `--egress-ask`, `operator:<key id>`, `webchat:<name>` or `operator:unanswered`; a query on it matches `operator:operator:<key id>` too for rows to 3.6.10. `DecidedBy` is not set from it.

`audit.writer_halted` (3.2.1) is a legacy row the audit writer forwards as the last entry of a batch when it halts on persistent SQLite write failure. Its `detail` carries `reason` (`consecutive_write_failures` or `buffer_over_cap`), `consecutive_failures` and `unchained_events`, the number of events in that batch that never entered the chain because the write that would have chained them is what failed. A reconciliation of SIEM output against the signed log reads that gap as this halt, not as tampering; the alarm log holds a `writer_halted` record for it. Detection 5 does not fire on it: it is not an `audit.chain_broken` row.

`sandbox_egress_denied` appears in no released binary: it existed in the 1.14.0 and 1.15.0 trees, neither of which produced release artifacts, and was replaced before the next release. No consumer needs to handle it.

An import is an operator action, not an agent turn, so `ImportStarted` and `ImportCompleted` attribute differently from every other typed variant: the extractor puts `actor` in the sender position and leaves the agent and adapter columns empty. A query that groups on `agent_id` will not see them. `ImportedChatRead` and `ImportedChatSearched` are agent turns and attribute normally.

`ImportedChatSearched` is emitted for every search attempt, including ones that returned nothing and ones that never ran. `outcome` is what separates them, and the separation is load-bearing: `empty` means the term was not found in what was searched, while `refused` means the search did not happen and says nothing about the corpus. Counting rows without reading `outcome` will treat a refusal as evidence of absence.

`query_digest` is a keyed HMAC of the query, not the query. Equal digests mean equal queries, which is enough to correlate repetition, and the query text is not recoverable from a row. The field is absent when the key was unavailable at gateway start, which the gateway records separately as an `imported-search.digest-unavailable` legacy audit action.

The `Action` label vocabulary gains `imported_chat_read` and `imported_chat_search`, which ride the existing `PermissionDenied` and `PermissionApproved` events. Their `action_key` values are `imported_chat:<source>`, `imported_search:<source>`, and `imported_search_corpus` for a search not scoped to one source.

Of the variants added since 1.20.0, the typed forwarder sends
`PermissionGrantExpired`, `PermissionGrantPruned` and
`SubagentSessionBound` by default. `PermissionRenewed`,
`PermissionRevoked`, `PermissionApprovalRefused`, `DeliveryConfirmed`
and `DeliveryFailed` are outside the default set and reach a SIEM only
when listed in `typed_include_variants`.

`exec_location` rides `PermissionDenied`, which is forwarded by default,
and `PermissionApproved`, which is not. `ExecLocationDisagreement` is
forwarded by default for that reason: it carries the approval's `told`
and the result's `ran` on one row, so detection 11 needs no approval
rows. It is written by `wirken sessions verify` to the `gateway-verify`
lane, so its `session_id` is that lane and `verified_session_id` is
the session the pair is on; it appears only once verify has been run. Its `mode` is the sandbox mode
the prompt described; the `mode` and `runtime` on the paired
`ToolResult.sandbox` are where the command ran. A row pair where the
prompt said a container and the result says `runtime: host` is the
mismatch `wirken sessions verify` reports as an `exec_location`
divergence.

Of the variants added in 2.0.0, the typed forwarder sends
`LeakRefused`, the five MCP server events, `McpCredentialRefetched` and
the four adapter events by default; `LlmRequestFailed` is outside the
default set, like `LlmRequest` and `LlmResponse`, because a provider's
error text can quote the request it refused. The MCP server events are
written on the `gateway-mcp` lane and `McpCredentialRefetched` on
`gateway-mcp-credentials`; `LeakRefused` names the credential, never
its value, on the session the content belonged to. `LlmRequestFailed`
carries the `request_id` of the `LlmRequest` it ends.

`LlmRequest.purpose` marks model calls made alongside the conversation.
Compaction summary calls happened before 2.2.0 but were not recorded;
from 2.2.0 each is an `llm_request` with `purpose: compaction_summary`
and an `llm_response` priced and charged to the agent's budget like a
turn. `tool_call_probe` is Lyrik's preflight call. `LlmRequest` is
outside the default forwarded set, so a SIEM tells these calls apart
from turns only when `llm_request` is listed in
`typed_include_variants`.

`BinaryInstalled` is forwarded by default. It is written on the
`gateway-install` lane, outside any session, with no agent, adapter or
sender. `rollback` is true for `wirken update --rollback`;
`verifying_key` is the fingerprint of the release key whose signed
manifest the installed binary's sha256 was checked against, and on a
rollback the one recorded when the restored binary was set aside,
absent when none was. A row records that the operator ran the command;
it does not prove the binary on disk was not changed by other means.

`ChainHead` is forwarded by default. Its `build` names the binary that
opened the session, so a chain segment can be attributed to a build
however that build was installed. The `gateway.start` legacy row
carries the same `{version, commit, dirty}` in its detail from 2.3.0;
before, its detail was null. `commit` is a short hash or `unknown`;
`dirty` is `clean`, `dirty` or `unknown`.

Every variant added in 3.0.0 is forwarded by default, with no agent,
adapter or sender column except `InboundSenderRefused`, which carries
the adapter and the refused sender. They are written outside any
session, on `gateway-inbound` (`InboundSenderRefused`),
`gateway-senders`, `gateway-approvers` (the allowlist changes and
`OperatorCommandRefused`), `gateway-install` (`UpdateRefused`),
`gateway-mcp-credentials` (`McpCredentialRefreshDiscarded`) and
`gateway-credentials` (the credential destination rows and
`VaultMigrated`). `CredentialDestinationRefused` is `error`;
`InboundSenderRefused`, `OperatorCommandRefused` and
`McpCredentialRefreshDiscarded` are `warn`. A credential row names the
credential and never its value.

Every variant added in 3.1.0 is forwarded by default at `info`, with no
agent, adapter or sender column. `ReadSensitivityObserved` is written on
the session that read: once per label, the first time, so a session's
rows list what escalates its later `http_request` calls.
`ReadSensitivityExempted` is on the same session, once per turn where an
agent's `exempt_exec_mcp_output` setting left `exec_output` or
`mcp_output` out of that escalation; `still_escalated` is whether other
labels sent the call to the operator anyway. `OperatorCommand` is on
`gateway-operator`, one row per `wirken` command that changed what the
gateway trusts or runs, sealed by a chain head; `detail` never holds a
secret. `AuthorityReloaded` is on `gateway-reloads`, one row per change
the running gateway took up without a restart. An `AdapterRestart` or
`McpServerRestart` with cause `credential_changed` is `info`, with no
delay: it was asked for, not a failure.

From 3.2.0: `SessionLivenessUnavailable`
is on `gateway-permissions`, sealed by a chain head, forwarded by default
at `warn`, with `error` and no agent, adapter or sender column.
`OperatorCommandRefused` is also written on `gateway-operator`, sealed by
a chain head, for each refused subcommand of `permissions`, `skills`,
`mcp`, `credentials`, `vault`, `audit`, `agents`, `channel`, `cron`,
`hooks`, `persona`, `preset`, `webchat` and `zirkel`, and for `setup` and
`import`, whose `invocation` is empty. No detection keys on `command`, so
detections 1-13 fire unmodified on both.

Also from 3.2.0: `AgentStopped` and `AgentResumed` are on
`gateway-operator`, one row per `wirken agents stop` or `resume`, sealed by
a chain head, forwarded by default, `AgentStopped` at `warn` and
`AgentResumed` at `info`, with the agent column set and no adapter or
sender. A pending approval a stop denies is a `PermissionDenied` with
`denial_reason` `agent stopped`; one a clean gateway stop drops carries
`gateway stopped`, and one a `wirken lyrik run` with no terminal refuses
carries `no terminal for approval`. A message to a stopped agent is a
`message.refused` legacy row, and a cron firing for one a `cron.skipped`
legacy row targeting the job id, each with detail `{reason:
"agent_stopped", agent_id}`. Messages a connection had read and not yet
handled when the gateway stopped are one `message.inbound_dropped` legacy
row per connection, targeting the adapter id, with detail `{count,
reason}` (`gateway_stopped` or `connection_ended`) and no sender or
content. `LeakRefused` names a matched key file by its path under the data
directory. Detections 1-13 fire unmodified.

From 3.3.0: `ExecRuntimeAtStart` is on `gateway-sandbox`, one row per
gateway start, forwarded by default at `info`, with no agent, adapter or
sender column. `available: false` means every `exec` is refused until the
gateway restarts with the runtime present, and `reason` says why.
`ExecRuntimeUnavailable` is on the session of the refused `exec`,
forwarded by default at `info`, with the agent column set. A call whose
arguments an approval card would cut is a `PermissionDenied` with
`denial_reason` `arguments too long to show for approval`. Detections 1-13
fire unmodified.

From 3.5.0: `McpCredentialInjected` and `McpInjectRefused` are on
`gateway-mcp`, forwarded by default at `info`, with the agent column set
and no adapter or sender. An injection row is written before its request
is made, one per request, a followed redirect included; `path` carries no
query, and the rows name the credential, never its value.
`ProxyRequest` and `ProxyResponse` are on the conversation's lane,
`proxy-<token id>-<label>`, where the label is the one the client sent or
the one the proxy gave the conversation. `ProxyRefused` is on
`proxy-<token id>`, or on `gateway-proxy` with no `token_id` when no known
token came with the request, at most one such row a second.
`ProxyArchiveRedacted` is on `gateway-proxy`. The four are forwarded by
default at `info`, with no agent or adapter column; the sender column
holds `proxy-token:<token id>` on the first three where the row has a
`token_id`, and `ProxyArchiveRedacted` has none of the three. They carry
hashes and counts: no token, key or body. A `ProxyResponse` with
`complete: false` ended before the provider's answer did.
From 3.5.2 a call made with a JWT of the operator's identity provider
carries `identity` on each of its rows: the issuer, the grant set, the
JWT's `jti`, and the subject as a keyed hash or, where the operator set
`record_subject`, as issued; never the JWT. Its `token_id` is the
subject's id, `u` and sixteen hex characters, its lane
`proxy-<subject id>-<label>`, and `token_name` the grant set. A refused
JWT is a `ProxyRefused` on `gateway-proxy` with a `jwt_*` reason, and
carries `identity` only for `jwt_no_grant` and `jwt_ambiguous_grant`.
From 3.6.1: `ProxyTokenExchanged` is on the caller's session lane, before
the call reaches the gate, one per exchange; a call made with a token still
held writes none, and neither token is on the row. An
`McpCredentialInjected` with `exchanged_for` names the audience of the
token set in place of the credential. `ProxyRunStarted` and
`ProxyRunEnded` are on the run token's lane, `proxy-<token id>`, with the
`SandboxEgressVerdict` of each request its client sent to its sidecar; on
those verdicts `agent_id` is `proxy-run`, not an agent, and the sender is
the token. A `ProxyRefused` with `provider_tool` was not sent: it asked the
provider to act for the client. All five kinds are forwarded by default at
`info`, with `proxy-token:<token id>` in the sender column.
From 3.6.3: `TurnCancelled` is on the chat's own session lane, after the
results that close the calls the turn left open, and `cancelled_by` is the
surface's actor, `webchat:<label>` from WebChat. `SessionGrantRevoked` is
on the session whose grant was turned off; a replay drops that one key and
keeps the session's other grants. `SubagentSpawnRefused` is on the parent's
session, before the model reads the error result; `requested` counts the
round's spawn calls. The three are forwarded by default at `info`. A
`PermissionApprovalRefused` for a pending request is on the session that
raised it, where an older row is on a session named by the agent id
alone; one whose id matches no pending request is on `gateway-permissions`.
It stays outside the default set.
From 3.6.5: every new kind is forwarded by default, at `info` but for
`WorkspaceRestored` and `WorkspaceUnobserved`, which are `warn`.
`LaneHeadRecorded` is on `gateway-heads`, one row per signed chain head
written on any other lane, in the transaction that writes the head;
`head_seq` is the head's number on `lane` and `head_hash` its chain hash,
and no column is set. `wirken audit verify`, and the gateway's continuous
verification, hold each lane to the newest head recorded for it; the
gateway reports a lane that no longer holds it as `audit.chain_broken`
with that lane and the head's `seq`, which detection 5 reads. Detection 16
reads the forwarded copies. `ObservationSources` opens each
agent session, and is written again when the set changes, and opens a
`wirken proxy run` lane; a source with `live: false` is something the
chain cannot show of that lane, with `detail` saying why.
`ExecCredentialInjected` and `ExecInjectRefused` are on the session's
lane, the injection written before its request is made, with the agent
column set; they name the credential, never its value, and `path` carries
no query. `WorkspaceChanged` and `WorkspaceUnobserved` are on the
session's lane after the call, with the agent column set; on a sub-agent's
lane `agent_id` names the child. `before` and `after` are SHA-256 hashes
of content, absent for no file. A `proxy_run` row is on the run token's
lane with `agent_id` `proxy-run`. `WorkspaceRestored` is on
`gateway-operator`, sealed by a chain head, with the agent column set.
`ProxyRunTerminalChunk` and `ProxyRunRecordingArchived` are on the run
token's lane, `proxy-<token id>`, with `proxy-token:<token id>` in the
sender column; they carry hashes and counts, not the recording.
`SandboxEgressUnasked` is written once when a sandbox's broker goes away,
attributed as that sandbox's `SandboxEgressVerdict` rows are: on the
session's lane for an agent's `exec`, on `gateway-mcp` with `mcp_server`
set for a contained MCP server, and on the run token's lane for a
`wirken proxy run`. It is absent when nothing was turned away. A
`PermissionDenied` with `denial_source` `command_rule` stays outside a
detection. Redacting a session rewrites `user_message`,
`assistant_message` and the paths on `workspace_changed` rows on the
host; a copy a SIEM already holds keeps them.
From 3.6.6: `billed` rides `llm_response`, outside the
default forwarded set, and `proxy_response`, forwarded by default. A row
with `billed` and no `usd_micros_per_unit` has no USD cost, so detection
9 does not count it. `budget_exceeded` with `uncounted` is forwarded by
default like every `budget_exceeded`, at `info`. A Slack session's
approval now posts a card in Slack; its `permission_approved` and
`permission_denied` rows say `channel_adapter` `slack`, and a press by
someone not on the approver list is a `permission_approval_refused` from
the Slack adapter. `permission_denied` is forwarded by default;
`permission_approved` and `permission_approval_refused` are not. A decision row's
`approved_via` or `denied_via` names where it was made, so a CLI answer
to a request a Telegram, Signal, Discord or Slack card was waiting on
reads `cli` where it read the channel.
From 3.6.7: `attestation` is on the session it signs, at `info`, and is
outside the default forwarded set. A version 2 row adds `version`,
`pq_alg`, `pq_signature` and `pq_signer_key_id`; a build up to 3.6.6
reads it as broken. A `budget_exceeded` with `uncounted` is no longer
written for a provider name saved with another endpoint, which has no
price list: such a call passes the USD ceiling with no row.
From 3.6.8: `mcp_call_refused` is on `gateway-mcp`, forwarded by default
at `info`, with the agent column set and no adapter or sender; nothing
reached the server. Its `call_id` and `session_id`, and those on
`mcp_credential_injected`, `mcp_inject_refused` and a contained server's
`sandbox_egress_verdict`, join a `gateway-mcp` row to the agent's own
`assistant_tool_calls` and `tool_result` rows on the lane `session_id`
names. An `exec_inject_refused` with `provider_credential` is a request on
a granted route whose credential the vault binds to a model provider,
answered 403 before the value is read; a new grant of such a credential
is refused when made. A token's completions are one session,
`proxy-<token id>-completions`, unless the client names one.
From 3.6.10: `adapter_unconfined` is on `gateway-adapters`, forwarded by
default at `warn`, once for each start of an adapter on a host that is
not Linux. On Linux an adapter that cannot be confined does not start and
writes no such row. `proxy_tool_repeated` is on the lane of its MCP
session, forwarded by default at `info`, with `proxy-token:<token id>` in
the sender column and the agent column set; its `call_id` is the first
call's, so it joins to that call's `proxy_tool_call`, and `answered` is
false when that call's result was not known or no longer held.
`tool_result.allowed_by.id` joins to the `grant_id` of the
`permission_approved` or `permission_renewed` row that made the grant; a
stored grant's row may be on another session. An unregistered tool's
`permission_denied` names it as the model wrote it. A signed host writes
more `chain_head` and `lane_head_recorded` rows, so detection 16 sees a
lane cut below a row that limits its agent.
On Wirken main after 3.6.10: `turn_interrupted` is on the session of the
turn, forwarded by default at `warn`, with the agent column set and no
adapter or sender. It is written once for each message, when the gateway
starts; `message_seq` joins to the `user_message` of the same session,
which holds the sender. A burst of them is a gateway that stopped with
turns open. `webchat:<name>` in the sender column is a WebChat login the
operator named with `wirken webchat open --name`. The operator typed the
name; nobody verified it, and two logins may share one. The same string
is the actor of that login's decisions, in `approved_by`, `denied_by`,
`revoked_by`, `cancelled_by` and `caller`, so a message joins to the
decisions made under its name. An unnamed login's messages stay
`webchat-user` and its decisions `webchat:<random label>`: a query for
all WebChat senders matches `webchat-user` and the prefix `webchat:`.
`ProxyRefused` with `reason` `budget_exceeded` is a proxy token's spend
ceiling; it is not a `BudgetExceeded` row and detection 10 does not read
it. `ChildOpened` is on the session of the turn, with the agent column
set, and is outside the default forwarded set. An `LlmResponse` with
`reported` or `estimated_cost_usd_micros` carries no
`total_cost_usd_micros`, so detection 9 does not count it. Detections 1-13
fire unmodified.

A query that matched a CLI actor field against a login name, such as
`added_by="davi"`, matches nothing from 3.1.0 on: the field holds
`uid:1000 (davi)`. Match the uid, or the name in parentheses.

`connection.panic` (2.0.0) is a legacy row for a connection task that
panicked: target the adapter id, or the connection kind when there is
none, and detail `{kind, adapter_id, location, payload_len,
payload_sha256}`. Datadog sends it with `status: error`; the other
targets carry no level on legacy rows.

Row metadata on every typed event: `session_id`, `seq`, `ts`,
`trust`, `kind`, and from 2.0.0 `level`. The forwarder wraps each row
in a per-target envelope; see the platform READMEs for the exact field
names per target. `level` is `event.level` on Splunk, `level` on the
webhook, `Level` on Sentinel and `status` on Datadog, where it was
always `info` before. It is `info` for most variants; the adapter and
MCP server lifecycle events take it from their reason or cause,
`LeakRefused` is `error` and `LlmRequestFailed` is `warn`.

From 2.0.0 a sequence number is never reused: a rewind's marker takes
the number after the highest the session issued, so `(session_id,
seq)` names one row for the life of the session and deleted rows leave
a gap. Through 1.28.x, rows written after a rewind reused the deleted
rows' numbers, so a SIEM that kept rows from before the rewind can hold
two different rows under one `(session_id, seq)`.

## Detection summary

| #  | Title                              | Source variants                | Severity baseline |
|----|------------------------------------|--------------------------------|-------------------|
| 1  | Shell-driven outbound fetch        | `AssistantToolCalls`           | medium            |
| 2  | Child process fork pairing         | `AssistantToolCalls` + `ToolResult` | low (info) |
| 3  | Binary write via `write_file`      | `AssistantToolCalls`           | high              |
| 4  | Skill-dir-resident binary executed | `AssistantToolCalls`           | high              |
| 5  | Chain tamper correlation           | `AuditLegacy` (`audit.chain_broken`) | high; critical when alarm log missing |
| 6  | MCP entry refused at proxy load    | `McpEntryRefused`              | high              |
| 7  | Veto hook denied or timed out      | `HookDispatched`               | medium            |
| 8  | Tool output redacted by egress hook | `ToolOutputRedacted`          | medium            |
| 9  | Per-agent LLM cost anomaly         | `LlmResponse`                  | medium            |
| 10 | Per-agent budget exceeded          | `BudgetExceeded`               | medium            |
| 11 | Exec prompt disagreed with the run | `ExecLocationDisagreement`     | high              |
| 12 | Binary changed outside `wirken update` | `AuditLegacy` (`gateway.start`) + `BinaryInstalled` | high; informational with no install record |
| 13 | Downgrade or rollback              | `BinaryInstalled`              | medium            |
| 14 | Exec credential refused            | `ExecInjectRefused`            | medium            |
| 15 | Workspace rolled back              | `WorkspaceRestored`            | medium            |
| 16 | Lane cut under its recorded head   | `LaneHeadRecorded` + any typed row of the lane | high |

## Layout

- `splunk/` saved searches, macros, eventtypes; ingestion via
  HEC `sourcetype=wirken:audit` (legacy) and `sourcetype=wirken:session`
  (typed).
- `datadog/` monitor JSON and dashboard JSON; ingestion via
  Datadog Log Intake under `@ddsource:wirken`.
- `sentinel/` analytics rule YAML and workbook JSON; ingestion via
  DCR streams `Custom-WirkenAudit_CL` and `Custom-WirkenSession_CL`.
- `webhook/` reference Python consumer that verifies the
  `X-Wirken-Signature` HMAC over the raw POST body, then runs
  detections 1-8 and 12-16 in-process; detections 9 to 11 are not
  ported to the webhook consumer. Detection 16 has no Datadog monitor.

## Operating notes

### Tier 3 deny-but-detected

Detections 1 (shell outbound fetch) and 4 (skill-dir-resident
exec) fire on `AssistantToolCalls` before Wirken's runtime
permission tier decision. The detection sees the model's attempt;
whether the action then runs depends on the channel:

- **Channels without a human approval loop** (`webchat`, `cron`,
  unattended subagents): Tier 3 verbs auto-deny. The paired
  `ToolResult` carries `success: false` and the model's request
  does not execute. The detection still fires because the source
  variant for both rules is `AssistantToolCalls`, which records
  the model's intent at the moment of the call.
- **Channels with a human approval loop** (Telegram, Signal,
  Slack, Discord, and other adapter-bound channels): the operator
  is prompted to approve or deny the tool call. The detection
  fires either way; whether the paired `ToolResult` indicates
  success depends on the operator's decision.

This is the right shape: the detection is a record of the LLM's
behavior. The tier gate is wirken's enforcement. Treating them as
the same signal would conflate "the model tried to do X" with "X
happened," and the SOC needs both.

## What this repo is not

- Not a Splunk app, a Datadog terraform module, or a Sentinel
  solution package. Bare content first; packaging if and when an
  operator adopts the content at scale.
- Not a documentation site. The field index above is the only
  prose; everything else is rules.
- Not the audit-schema reference. That lives in
  `wirken/docs/audit-schema.md` (forthcoming).
