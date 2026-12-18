<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-authorization-idor-bfla-fix.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-authorization-idor-bfla-fix'
)

$ErrorActionPreference = 'Stop'
$SkillId = '154'
$SkillSlug = 'sec-authorization-idor-bfla-fix'
$RepoUrl = 'https://github.com/vbc-official/sec-authorization-idor-bfla-fix.git'

$RequiredInputs = @(
    @{ Field = 'Endpoint & Resolver Inventory'; Detail = 'All routes, controllers, or RPC methods accepting object identifiers or performing privileged actions.' },
    @{ Field = 'RBAC / ABAC Policy Matrix'; Detail = 'Mapping of roles (owner, admin, member, viewer) to allowed actions and resource scopes.' },
    @{ Field = 'Data Model Relationships'; Detail = 'Foreign-key hierarchy linking resources to projects, organizations, or tenants.' },
    @{ Field = 'Auth Context Structure'; Detail = 'How userId, tenantId, and roles are attached to request context by auth middleware.' }
)
$Checklist = @(
    'Centralized RBAC/ABAC authorization middleware or policy module.',
    'Tenant-scoped repository/ORM queries for all multi-tenant entities.',
    'Strict input DTOs preventing mass-assignment privilege escalation.',
    'Automated cross-tenant and cross-role authorization test suite passing in CI.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Eliminating Broken Object-Level Authorization (IDOR and BFLA)'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
