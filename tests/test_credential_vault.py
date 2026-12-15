"""Credential vault storage hygiene (audit B10)."""

from __future__ import annotations

import json
import os

import pytest

from explotica.core import notices
from explotica.credentialed import credential_vault as cv


def _profile():
    prof = cv.VaultProfile()
    prof.add("ssh", cv.CredentialSet(username="root", password="hunter2",
                                     extra={"token": "tok-123", "community": "c0m",
                                            "database": "app"}))
    return prof


def test_repr_never_shows_secrets():
    cs = _profile().vault("ssh").credentials[0]
    assert "hunter2" not in repr(cs) and "tok-123" not in repr(cs)


def test_redacted_masks_every_secret_field():
    red = _profile().vault("ssh").credentials[0].redacted()
    flat = json.dumps(red)
    assert "hunter2" not in flat and "tok-123" not in flat and "c0m" not in flat
    assert red["extra"]["database"] == "app"


def test_round_trip(tmp_path):
    path = cv.save_profile(_profile(), tmp_path / "creds.json")
    loaded = cv.load_profile(path, strict=True)
    c = loaded.vault("ssh").credentials[0]
    assert (c.username, c.password, c.extra["token"]) == ("root", "hunter2", "tok-123")


@pytest.mark.skipif(os.name != "nt", reason="DPAPI is Windows-only")
def test_windows_file_is_encrypted_at_rest(tmp_path):
    path = cv.save_profile(_profile(), tmp_path / "creds.json")
    raw = path.read_text(encoding="utf-8")
    assert "hunter2" not in raw and json.loads(raw)["protection"] == "dpapi"


def test_legacy_plaintext_still_loads(tmp_path):
    path = cv.save_profile(_profile(), tmp_path / "creds.json", encrypt=False)
    assert "hunter2" in path.read_text(encoding="utf-8")
    assert cv.load_profile(path).vault("ssh").credentials[0].password == "hunter2"


def test_truncated_file_is_an_error_not_zero_creds(tmp_path):
    path = tmp_path / "creds.json"
    path.write_text('{"version": 1, "vaults": {"ssh": [', encoding="utf-8")
    with pytest.raises(cv.VaultError):
        cv.load_profile(path, strict=True)
    notices.reset()
    assert len(cv.load_profile(path)) == 0
    assert any(n["source"] == "cred_vault" and n["level"] == "error"
               for n in notices.drain())


def test_non_dict_extra_is_tolerated(tmp_path):
    path = tmp_path / "creds.json"
    path.write_text(json.dumps({"vaults": {"ssh": [{"username": "u", "extra": "oops"}]}}),
                    encoding="utf-8")
    c = cv.load_profile(path).vault("ssh").credentials[0]
    assert c.extra == {} and c.redacted()["extra"] == {}


def test_save_is_atomic_no_temp_left(tmp_path):
    cv.save_profile(_profile(), tmp_path / "creds.json")
    assert [p.name for p in tmp_path.iterdir()] == ["creds.json"]
