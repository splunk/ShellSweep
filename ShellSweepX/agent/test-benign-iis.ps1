# Clean IIS smoke lab, inspired by MHaggis/notes utilities/IISBuilder/install_iis_aspnet.ps1.
# Only standard IIS features and self-authored fixed-output benign fixtures.
$ErrorActionPreference = 'Stop'
Import-Module ServerManager
$features = @('Web-Server','Web-Default-Doc','Web-Static-Content','Web-ASP','Web-Asp-Net45','Web-ISAPI-Ext','Web-ISAPI-Filter','Web-Net-Ext45','Web-Scripting-Tools')
$missing = @(Get-WindowsFeature -Name $features | Where-Object { -not $_.Installed })
if ($missing.Count -gt 0) {
    $result = Install-WindowsFeature -Name $missing.Name -IncludeManagementTools
    if (-not $result.Success -or $result.RestartNeeded -eq 'Yes') { throw "IIS installation requires restart or failed" }
}
Import-Module WebAdministration
Start-Service W3SVC
$site = 'ShellSweepBenignFixture'
$root = Join-Path $env:SystemDrive 'ShellSweepBenignFixture'
$utf8 = New-Object System.Text.UTF8Encoding($false)
New-Item -ItemType Directory -Path $root -Force | Out-Null
$pages = @{
    'index.html' = @('<!DOCTYPE html><html><head><title>Fixture</title></head><body><h1>Catalog home</h1></body></html>', 'Catalog home')
    'about.htm' = @('<!DOCTYPE html><html><body><h1>About our garden club</h1></body></html>', 'About our garden club')
    'hours.asp' = @('<%@ Language="VBScript" %><html><body><h1>Opening hours</h1><p><%= "Monday to Friday" %></p></body></html>', 'Monday to Friday')
    'cart.asp' = @('<%@ Language="VBScript" %><html><body><h1>Example cart</h1><p>Quantity: <%= 2 + 3 %></p></body></html>', 'Quantity: 5')
    'catalog.aspx' = @('<%@ Page Language="C#" %><html><body><h1>Product catalog</h1><p>Available: <%= 4 + 2 %></p></body></html>', 'Available: 6')
    'contact.aspx' = @('<%@ Page Language="C#" %><html><body><h1>Contact us</h1><p><%= "Customer service" %></p></body></html>', 'Customer service')
}
try {
    foreach ($name in $pages.Keys) { [System.IO.File]::WriteAllText((Join-Path $root $name),$pages[$name][0],$utf8) }
    # Built-in IIS user group, read/execute only on generated fixture.
    & icacls $root /grant '*S-1-5-32-568:(OI)(CI)(RX)' '*S-1-5-17:(OI)(CI)(RX)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Fixture ACL setup failed' }
    New-WebAppPool -Name $site | Out-Null
    Set-ItemProperty "IIS:\AppPools\$site" -Name managedRuntimeVersion -Value 'v4.0'
    New-Website -Name $site -PhysicalPath $root -Port 18882 -IPAddress '127.0.0.1' -ApplicationPool $site | Out-Null
    Start-Website -Name $site
    foreach ($name in $pages.Keys) {
        $response = Invoke-WebRequest -Uri "http://127.0.0.1:18882/$name" -UseBasicParsing -TimeoutSec 30
        if ($response.StatusCode -ne 200 -or $response.Content -notlike "*$($pages[$name][1])*" -or $response.Content -match '<%@|<%=') {
            throw "IIS did not render benign fixture $name"
        }
        Write-Output "HTTP 200 rendered: $name"
    }
    $agentDir = Join-Path $env:GITHUB_WORKSPACE 'ShellSweepX\agent'
    $exe = Join-Path $env:RUNNER_TEMP 'shellsweep-agent.exe'
    Push-Location $agentDir
    try { & go build -trimpath -o $exe .; if ($LASTEXITCODE -ne 0) { throw 'Native build failed' } } finally { Pop-Location }
    $config = Join-Path $env:RUNNER_TEMP 'iis-fixture-policy.json'
    $policy = @{ directory_paths=@($root); exclude_paths=@(); ignore_hashes=@(); file_extensions=@{} }
    foreach ($extension in @('.asp','.aspx','.html','.htm')) { $policy.file_extensions[$extension] = @(@{operation='gt';value=0}) }
    [System.IO.File]::WriteAllText($config,($policy | ConvertTo-Json -Depth 6),$utf8)
    $raw = & $exe scan -root $root -config $config
    if ($LASTEXITCODE -ne 0) { throw 'Native scan failed' }
    $report = $raw | Out-String | ConvertFrom-Json
    if ($report.partial -or $report.errors -ne 0 -or $report.results.Count -ne $pages.Count) { throw 'Incomplete fixture scan' }
    foreach ($finding in $report.results) {
        if (-not $pages.ContainsKey($finding.FilePath)) { throw 'Unexpected path' }
        $expected = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root $finding.FilePath)).Hash.ToLowerInvariant()
        if ($finding.Hash -ne $expected -or $finding.AnalysisStatus -ne 'not_analyzed') { throw 'Metadata mismatch' }
    }
    Write-Output "Verified $($report.results.Count) benign IIS files; raw SHA-256 matched; metadata-only. Threshold 0 is a coverage test, not a detection verdict."
} finally {
    if (Test-Path "IIS:\Sites\$site") { Remove-Website -Name $site }
    if (Test-Path "IIS:\AppPools\$site") { Remove-WebAppPool -Name $site }
    if (Test-Path $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
