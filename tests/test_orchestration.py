from ctftool.orchestration.findings import Finding, Severity, triage
from ctftool.orchestration.runner import run


def test_run_missing_tool_skips_not_raises():
    res = run(["this_tool_does_not_exist_xyz", "--help"])
    assert res.skipped is True
    assert res.returncode == 127
    assert not res.ok


def test_run_real_command():
    res = run(["echo", "hello"], tool="echo")
    assert res.ok
    assert res.stdout_text().strip() == "hello"


def test_run_timeout():
    res = run(["sleep", "5"], tool="sleep", timeout=1)
    assert res.timed_out is True
    assert not res.ok


def test_triage_sorts_by_severity_flag_first():
    findings = [
        Finding(source="strings", kind="string", summary="meh", severity=Severity.STRING),
        Finding(source="zsteg", kind="flag", summary="ICO{x}", severity=Severity.FLAG),
        Finding(source="exiftool", kind="metadata", summary="Comment: hi",
                severity=Severity.METADATA),
    ]
    ranked = triage(findings)
    assert ranked[0].kind == "flag"
    assert ranked[-1].kind == "string"


def test_triage_dedupes_and_merges_sources():
    findings = [
        Finding(source="binwalk", kind="embedded_file", summary="Zip archive",
                severity=Severity.EMBEDDED_FILE, offset=100),
        Finding(source="foremost", kind="embedded_file", summary="Zip archive",
                severity=Severity.EMBEDDED_FILE, offset=100),
    ]
    ranked = triage(findings)
    assert len(ranked) == 1
    assert "foremost" in ranked[0].extra.get("also_from", []) or \
           "binwalk" in ranked[0].extra.get("also_from", [])


def test_findings_parser_for_mocked_binwalk(mocker):
    """The stego triage binwalk parser should surface embedded files + flags."""
    from ctftool.orchestration.runner import CompletedRun
    from ctftool.stego import triage as st

    fake = CompletedRun(
        tool="binwalk", cmd=["binwalk"], returncode=0,
        stdout=(b"DECIMAL       HEXADECIMAL     DESCRIPTION\n"
                b"100           0x64            Zip archive data, at least v2.0\n"
                b"ICO{found_in_output}\n"),
        stderr=b"", duration=0.1,
    )
    from pathlib import Path

    mocker.patch("ctftool.stego.triage.run", return_value=fake)
    findings = st._run_binwalk(Path("anyfile"))
    kinds = {f.kind for f in findings}
    assert "embedded_file" in kinds
    assert "flag" in kinds
