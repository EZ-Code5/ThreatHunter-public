"""Change watcher: baseline, diffing, accept flow and noise control."""

from __future__ import annotations

import time

import pytest
from hth import config
from hth.collectors import changewatch
from hth.core.models import CollectorContext


@pytest.fixture()
def watcher(conn, monkeypatch, tmp_path):
    """Point the watcher at one temporary directory only."""
    root = tmp_path / "watched"
    root.mkdir()
    monkeypatch.setattr(
        changewatch,
        "default_roots",
        lambda: [changewatch.WatchRoot(str(root), "dir", "test root")],
    )
    context = CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={},
        run_powershell=None,
        run_command=None,
    )
    return context, root


def scan(ctx) -> list:
    return changewatch.run(ctx, {}).findings


def write(path, text: str, *, age: float = 0) -> None:
    path.write_text(text, encoding="utf-8")
    if age:
        stamp = time.time() - age
        import os

        os.utime(path, (stamp, stamp))


def test_first_scan_is_a_silent_baseline(watcher):
    ctx, root = watcher
    write(root / "existing.txt", "one")
    findings = scan(ctx)
    assert findings == [], "a new root must not report every existing file"
    assert ctx.conn.execute("SELECT COUNT(*) FROM baseline").fetchone()[0] == 1


def test_added_file_is_reported(watcher):
    ctx, root = watcher
    write(root / "a.txt", "one")
    scan(ctx)
    write(root / "b.txt", "two")
    findings = scan(ctx)
    assert any("New file in watched location" in f.title for f in findings)
    assert all(f.severity == "low" for f in findings)


def test_modified_file_is_reported_once(watcher):
    ctx, root = watcher
    write(root / "a.txt", "one")
    scan(ctx)
    write(root / "a.txt", "two")
    findings = scan(ctx)
    assert any("changed" in f.title for f in findings)
    assert scan(ctx) == [], "an unchanged file must not be re-reported"


def test_removed_file_is_reported_once(watcher):
    ctx, root = watcher
    write(root / "a.txt", "one")
    scan(ctx)
    (root / "a.txt").unlink()
    assert any("removed" in f.title for f in scan(ctx))
    assert scan(ctx) == []


def test_accept_updates_baseline_and_resolves_finding(watcher):
    ctx, root = watcher
    write(root / "a.txt", "one")
    scan(ctx)
    write(root / "a.txt", "two")
    from hth.core.findings import ingest

    findings = scan(ctx)
    ingest(ctx.conn, findings)

    row = ctx.conn.execute("SELECT id FROM findings WHERE module = 'changewatch'").fetchone()
    assert row is not None

    message = changewatch.accept_change(ctx.conn, str(root), "a.txt")
    assert "Baseline updated" in message

    status = ctx.conn.execute("SELECT status FROM findings WHERE module = 'changewatch'").fetchone()
    assert status["status"] == "resolved"
    assert scan(ctx) == []


def test_accept_for_a_deleted_file_stops_watching_it(watcher):
    ctx, root = watcher
    write(root / "a.txt", "one")
    scan(ctx)
    (root / "a.txt").unlink()
    scan(ctx)

    changewatch.accept_change(ctx.conn, str(root), "a.txt")
    remaining = ctx.conn.execute("SELECT COUNT(*) FROM baseline").fetchone()[0]
    assert remaining == 0


def test_manifests_mode_ignores_extension_working_files(conn, monkeypatch, tmp_path):
    profile = tmp_path / "profile"
    manifest = profile / "Extensions" / "abc" / "1.0" / "manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('{"name": "Ext"}', encoding="utf-8")

    noisy = profile / "Local Storage" / "leveldb"
    noisy.mkdir(parents=True)
    (noisy / "000003.log").write_text("churn", encoding="utf-8")

    monkeypatch.setattr(
        changewatch,
        "default_roots",
        lambda: [changewatch.WatchRoot(str(profile), "manifests", "browser profile")],
    )
    ctx = CollectorContext(
        conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None
    )
    changewatch.run(ctx, {})

    rows = [row["rel_path"] for row in conn.execute("SELECT rel_path FROM baseline")]
    assert rows == ["Extensions/abc/1.0/manifest.json"]


def test_browser_profiles_skip_component_directories(monkeypatch, tmp_path):
    local = tmp_path / "Local"
    user_data = local / "Google" / "Chrome" / "User Data"
    for name in ("Default", "Profile 1", "ActorSafetyLists", "Crashpad", "ShaderCache"):
        (user_data / name).mkdir(parents=True)
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    profiles = changewatch._browser_profiles()
    assert {path.name for path in profiles} == {"Default", "Profile 1"}


def test_extra_roots_come_from_settings(conn, tmp_path):
    target = tmp_path / "extra"
    target.mkdir()
    config.set_setting(conn, "watch_paths", [str(target)])
    roots = changewatch.extra_roots(conn)
    assert [root.path for root in roots] == [str(target)]
    assert roots[0].mode == "dir"


def test_stats_counts_files_and_pending(conn, monkeypatch, tmp_path):
    root = tmp_path / "watched"
    root.mkdir()
    write(root / "a.txt", "one")
    monkeypatch.setattr(
        changewatch,
        "default_roots",
        lambda: [changewatch.WatchRoot(str(root), "dir", "test root")],
    )
    ctx = CollectorContext(
        conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None
    )
    changewatch.run(ctx, {})
    stats = changewatch.stats(conn)
    assert stats["files"] == 1
    assert stats["roots"] == 1


# --------------------------------------------------------------------------
# Ransomware canary
# --------------------------------------------------------------------------


def test_a_ransom_note_is_high_and_escalated(watcher):
    ctx, root = watcher
    write(root / "a.txt", "one")
    scan(ctx)
    write(root / "HOW_TO_DECRYPT.txt", "send bitcoin")

    findings = [f for f in scan(ctx) if f.guidance_key == "ransomware_note"]
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].escalate is True
    assert "HOW_TO_DECRYPT.txt" in findings[0].description


def test_ordinary_readme_is_not_a_ransom_note(watcher):
    ctx, root = watcher
    scan(ctx)
    write(root / "README.txt", "project notes")
    write(root / "decrypt-instructions.md", "how to use our decrypt tool for backups")
    guidance = {f.guidance_key for f in scan(ctx)}
    assert "ransomware_note" not in guidance


def test_encrypted_extensions_are_high(watcher):
    ctx, root = watcher
    write(root / "report.docx", "text")
    scan(ctx)
    (root / "report.docx").unlink()
    write(root / "report.docx.locked", "ciphertext")

    findings = [f for f in scan(ctx) if f.guidance_key == "ransomware_extension"]
    assert findings and findings[0].severity == "high"
    assert findings[0].evidence["suffixes"] == [".locked"]
    assert findings[0].evidence["count"] == 1


def test_a_burst_of_changes_is_flagged(watcher):
    ctx, root = watcher
    scan(ctx)
    for index in range(52):
        write(root / f"file{index}.txt", f"content {index}")

    findings = [f for f in scan(ctx) if f.guidance_key == "ransomware_burst"]
    assert len(findings) == 1
    assert findings[0].evidence["count"] >= 52
    assert findings[0].severity == "high"


def test_a_new_watched_root_does_not_look_like_a_burst(conn, monkeypatch, tmp_path):
    root = tmp_path / "new-root"
    root.mkdir()
    for index in range(60):
        write(root / f"file{index}.txt", "x")
    monkeypatch.setattr(
        changewatch,
        "default_roots",
        lambda: [changewatch.WatchRoot(str(root), "dir", "new root")],
    )
    ctx = CollectorContext(
        conn=conn, paths=config.PATHS, settings={}, run_powershell=None, run_command=None
    )
    guidance = {f.guidance_key for f in changewatch.run(ctx, {}).findings}
    assert "ransomware_burst" not in guidance


def test_the_burst_threshold_is_configurable(conn, monkeypatch, tmp_path):
    root = tmp_path / "watched"
    root.mkdir()
    write(root / "seed.txt", "x")
    monkeypatch.setattr(
        changewatch,
        "default_roots",
        lambda: [changewatch.WatchRoot(str(root), "dir", "test root")],
    )
    ctx = CollectorContext(
        conn=conn,
        paths=config.PATHS,
        settings={"ransomware_burst_threshold": 3},
        run_powershell=None,
        run_command=None,
    )
    changewatch.run(ctx, {})
    for index in range(3):
        write(root / f"new{index}.txt", "x")

    guidance = {f.guidance_key for f in changewatch.run(ctx, {}).findings}
    assert "ransomware_burst" in guidance


def test_ransomware_findings_map_to_attack():
    from hth.core import attack

    assert attack.label(attack.for_finding(module="changewatch", guidance_key="ransomware_note")) == "T1486"
    assert attack.label(
        attack.for_finding(module="changewatch", guidance_key="ransomware_burst")
    ) == "T1486"
