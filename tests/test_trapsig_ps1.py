"""Static PowerShell AST checks for install/windows/trapsig.ps1."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TRAPSIG_PS1 = REPO_ROOT / "install" / "windows" / "trapsig.ps1"

_PS_INSPECT = r"""
param([string]$ScriptPath)
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$errors)
$funcs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
$errs = @($errors | ForEach-Object { "Line $($_.Extent.StartLineNumber): $($_.Message)" })
$validateSets = @()
if ($ast.ParamBlock) {
    foreach ($p in $ast.ParamBlock.Parameters) {
        if ($p.Name.VariablePath.UserPath -eq "Action") {
            foreach ($attr in $p.Attributes) {
                if ($attr -is [System.Management.Automation.Language.AttributeAst] -and $attr.TypeName.Name -eq "ValidateSet") {
                    $validateSets = @($attr.PositionalArguments | ForEach-Object { $_.Value })
                }
            }
        }
    }
}
$result = [ordered]@{
    errors = $errs
    functions = $funcs
    actions = $validateSets
}
$result | ConvertTo-Json -Compress
"""


def _inspect_ps1(path: Path) -> dict[str, object]:
    ps = shutil.which("powershell.exe") or shutil.which("powershell")
    assert ps is not None, "powershell.exe is required to parse-check trapsig.ps1"
    # Invoke via -Command wrapping a scriptblock so path quoting is safe with spaces.
    cmd = f"& {{ {_PS_INSPECT} }} -ScriptPath '{str(path).replace(chr(39), chr(39)*2)}'"
    proc = subprocess.run(
        [ps, "-NoProfile", "-NonInteractive", "-Command", cmd],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def _find_issues(info: dict[str, object], required_functions: tuple[str, ...]) -> list[str]:
    issues: list[str] = []
    errors = list(info.get("errors") or [])  # type: ignore[arg-type]
    if errors:
        issues.extend(f"parse error: {e}" for e in errors)
    funcs = list(info.get("functions") or [])  # type: ignore[arg-type]
    counts = Counter(name.lower() for name in funcs)
    for name_low, count in sorted(counts.items()):
        if count > 1:
            issues.append(f"duplicate function definition: {name_low} ({count}x)")
    for req in required_functions:
        if req.lower() not in counts:
            issues.append(f"missing function definition: {req}")
    return issues


def test_trapsig_ps1_parses_without_duplicates_or_missing_functions() -> None:
    info = _inspect_ps1(TRAPSIG_PS1)
    required = (
        "Sync-RepoToCentral",
        "Require-VBox",
        "Invoke-Doctor",
        "Add-DemoCheck",
        "Invoke-ApiJson",
        "Wait-ForSshSafe",
        "Invoke-DemoReady",
        "Test-SafeLabIpv4",
        "Find-VmLabIp",
        "Invoke-AddAttacker",
    )
    issues = _find_issues(info, required)
    assert not issues, f"install/windows/trapsig.ps1 issues: {issues}"
    actions = list(info.get("actions") or [])  # type: ignore[arg-type]
    assert "demo-ready" in actions, f"'demo-ready' missing from ValidateSet: {actions}"
    assert "add-attacker" in actions, f"'add-attacker' missing from ValidateSet: {actions}"


def test_add_attacker_safety_and_contract() -> None:
    src = TRAPSIG_PS1.read_text(encoding="utf-8")
    assert '"add-attacker" {' in src
    assert "Invoke-AddAttacker" in src
    assert "$AttackerVm = \"trapsig-attacker\"" in src
    assert "$AttackerMemoryMb = 768" in src
    assert "$AttackerCpus = 1" in src
    assert "$AttackerRamWarnMb = 3328" in src
    assert "--nic2 none" in src
    assert "--nicpromisc1 deny" in src
    assert "chmod 600 ~/trapsig-sim/lab.json" in src
    assert "FreePhysicalMemory" in src
    assert "Get-Content" not in src
    assert "python3 -m venv ~/trapsig-sim/.venv" in src
    assert "ToBase64String" in src
    assert "base64 -d > ~/trapsig-attacker-install.sh" in src
    # Ensure add-attacker never installs Docker/sensor agent or asks for a join code.
    add_fn = src.split("function Invoke-AddAttacker {", 1)[1].split("function Provision-SensorVm", 1)[0]
    assert "apt-get install -y docker" not in add_fn
    assert "setup.sh" not in add_fn
    assert "trapsig-sensor" not in add_fn
    assert "JoinCommand" not in add_fn
    assert "Ensure-VmRunning" not in add_fn
    # Ensure demo-ready does not include trapsig-attacker yet.
    demo_fn = src.split("function Invoke-DemoReady {", 1)[1].split("function Test-SafeLabIpv4", 1)[0]
    assert "trapsig-attacker" not in demo_fn
    assert "$AttackerVm" not in demo_fn


def test_demo_ready_safety_and_contract() -> None:
    src = TRAPSIG_PS1.read_text(encoding="utf-8")
    assert '"demo-ready" { Invoke-DemoReady }' in src
    assert "ssh -t" in src
    assert "BatchMode" not in src
    assert "NOT READY: screen not reset" in src
    assert "Read-Host" in src
    assert "test ${p:-999} -ge 85" in src
    assert "/api/demo-set" in src
    assert "/api/detection/status" in src
    assert "/api/adaptation/config" in src
    assert "/api/data/clear" in src
    assert "/api/adaptation/reset" in src
    assert "/api/adaptation" in src
    assert "detection.train" in src  # printed only as a manual Fix string
    assert "sudo docker exec trapsig-admin-api python3 -m detection.train" in src


def test_ast_checker_catches_original_trapsig_bugs(tmp_path: Path) -> None:
    double_fn = tmp_path / "double_fn.ps1"
    double_fn.write_text("function function Sync-RepoToCentral { 'x' }\n", encoding="utf-8")
    assert any("parse error" in i for i in _find_issues(_inspect_ps1(double_fn), ()))

    missing_fn_kw = tmp_path / "missing_fn.ps1"
    missing_fn_kw.write_text("Require-VBox { 'x' }\n", encoding="utf-8")
    assert any("missing function definition: Require-VBox" in i for i in _find_issues(_inspect_ps1(missing_fn_kw), ("Require-VBox",)))

    dup_fn = tmp_path / "dup_fn.ps1"
    dup_fn.write_text(
        "function Sync-RepoToCentral { 'a' }\nfunction Sync-RepoToCentral { 'b' }\n",
        encoding="utf-8",
    )
    assert any("duplicate function definition: sync-repotocentral" in i for i in _find_issues(_inspect_ps1(dup_fn), ("Sync-RepoToCentral",)))
