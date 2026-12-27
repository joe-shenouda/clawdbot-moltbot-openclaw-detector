BeforeAll {
    $script:CheckScript = (Resolve-Path (Join-Path $PSScriptRoot '..' 'Check-OpenClaw.ps1')).Path
}

Describe 'Check-OpenClaw.ps1' {
    It 'parses without syntax errors' {
        $tokens = $null
        $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($script:CheckScript, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0
    }

    It '-Json returns a valid report with the expected shape' {
        $raw = & pwsh -NoProfile -File $script:CheckScript -Json -NoPause
        $report = (($raw -join [Environment]::NewLine) | ConvertFrom-Json)
        $report.tool | Should -Be 'Check-OpenClaw'
        $report.verdict | Should -BeIn @('clean', 'warning', 'exposed')
        $report.port.port | Should -Be 18789
        $report.exitCode | Should -BeIn @(0, 1, 2)
        $LASTEXITCODE | Should -Be $report.exitCode
    }

    It '-Quiet prints a single summary line' {
        $out = @(& pwsh -NoProfile -File $script:CheckScript -Quiet -NoPause)
        @($out).Count | Should -Be 1
        $out[0] | Should -Match 'OpenClaw detector: (CLEAN|WARNING|EXPOSED)'
    }

    It '-Json -Quiet emits only JSON' {
        $raw = @(& pwsh -NoProfile -File $script:CheckScript -Json -Quiet -NoPause)
        $text = ($raw -join [Environment]::NewLine)
        { $text | ConvertFrom-Json } | Should -Not -Throw
    }

    It 'accepts -ComputerName and reports the remote check' {
        $raw = & pwsh -NoProfile -File $script:CheckScript -Json -NoPause -ComputerName '127.0.0.1'
        $report = (($raw -join [Environment]::NewLine) | ConvertFrom-Json)
        $report.remote.target | Should -Be '127.0.0.1'
        $report.remote.port | Should -Be 18789
        @($report.remoteTargets).Count | Should -Be 1
    }

    It 'reports semantic version 1.2.0 matching the latest release tag' {
        $raw = & pwsh -NoProfile -File $script:CheckScript -Json -NoPause
        $report = (($raw -join [Environment]::NewLine) | ConvertFrom-Json)
        $report.version | Should -Be '1.2.0'
    }

    It 'supports multi-host -ComputerName arrays' {
        $raw = & pwsh -NoProfile -File $script:CheckScript -Json -NoPause -ComputerName '127.0.0.1', 'localhost' -TimeoutMs 500
        $report = (($raw -join [Environment]::NewLine) | ConvertFrom-Json)
        @($report.remoteTargets).Count | Should -Be 2
        @($report.remoteTargets | ForEach-Object { $_.target }) | Should -Contain '127.0.0.1'
        @($report.remoteTargets | ForEach-Object { $_.target }) | Should -Contain 'localhost'
    }

    It 'expands and scans an IPv4 -Cidr subnet' {
        $raw = & pwsh -NoProfile -File $script:CheckScript -Json -NoPause -Cidr '127.0.0.0/30' -TimeoutMs 300
        $report = (($raw -join [Environment]::NewLine) | ConvertFrom-Json)
        @($report.remoteTargets).Count | Should -Be 2
        @($report.remoteTargets | ForEach-Object { $_.target }) | Should -Contain '127.0.0.1'
        @($report.remoteTargets | ForEach-Object { $_.target }) | Should -Contain '127.0.0.2'
    }
}
