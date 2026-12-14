import json

from aegis.security.audit import AuditLog, verify_file


def _write(tmp_path, n=4, key=None):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, key=key)
    for i in range(n):
        log.append("tool.executed", {"i": i})
    return path


def test_intact_chain_verifies(tmp_path):
    assert verify_file(_write(tmp_path)).ok


def test_modified_entry_is_detected(tmp_path):
    path = _write(tmp_path)
    lines = path.read_text().splitlines()
    entry = json.loads(lines[2])
    entry["data"]["i"] = 999
    lines[2] = json.dumps(entry)
    path.write_text("\n".join(lines) + "\n")
    res = verify_file(path)
    assert not res.ok and res.first_bad_seq == 2


def test_deleted_entry_is_detected(tmp_path):
    path = _write(tmp_path)
    lines = path.read_text().splitlines()
    del lines[1]
    path.write_text("\n".join(lines) + "\n")
    assert not verify_file(path).ok


def test_hmac_key_required(tmp_path):
    path = _write(tmp_path, key=b"secret")
    assert verify_file(path, key=b"secret").ok
    assert not verify_file(path, key=b"wrong").ok


def test_log_resumes_chain_after_restart(tmp_path):
    path = _write(tmp_path, n=2)
    AuditLog(path).append("again", {})
    assert verify_file(path).ok and verify_file(path).entries == 3
