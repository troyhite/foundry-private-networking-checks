<#
.SYNOPSIS
Checks an environment against what Add-PortalFirewallRules.ps1 and Connect-FunctionVnetViaFirewall.ps1 configure, and optionally fixes the gaps.

.DESCRIPTION
Read-only by default. It reports PASS / FAIL / WARN / INFO per check and exits 1 if anything failed.
It judges what is actually in effect, not whether our rule groups exist by name, so a customer who built the
same result another way still passes.

Checks:
  Portal egress   Every FQDN the portal script allows is covered by an allow rule that matches the jumpbox subnet.
  Peering         Both directions connected, forwarded traffic allowed.
  Routing         Routes send the other VNet's range to the firewall on both sides.
  Private endpoint network policies, private DNS links, firewall SNAT, firewall network rule, NSG.
  Foundry DNS     privatelink.services.ai / cognitiveservices / openai zones linked to the landing zone VNet.

With -Fix it runs the two scripts for the areas that failed, then checks again. -WhatIf is passed through.
Leave out -FunctionResourceGroup to check only the portal egress and the Foundry DNS zones.

.EXAMPLE
./Test-FoundryFunctionNetworking.ps1 -LandingZoneResourceGroup <landing-zone-rg> -FunctionResourceGroup <function-rg> -SubscriptionId <subscription-id>

.EXAMPLE
./Test-FoundryFunctionNetworking.ps1 -LandingZoneResourceGroup <landing-zone-rg> -FunctionResourceGroup <function-rg> -SubscriptionId <subscription-id> -Fix -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$LandingZoneResourceGroup,
    [string]$FunctionResourceGroup,
    [string]$SubscriptionId,
    [string]$LandingZoneVnetName,
    [string]$FunctionVnetName,
    [string]$FirewallName,
    [string]$PolicyName,
    [string]$AgentSubnetName = 'agent-subnet',
    [string]$JumpboxSubnetName = 'jumpbox-subnet',
    [string]$LandingZonePeSubnetName = 'pe-subnet',
    [string]$FirewallSubnetName = 'AzureFirewallSubnet',
    [string]$FunctionPeSubnetName = 'snet-private-endpoints',
    [string[]]$FunctionRoutedSubnetNames = @('snet-functions-integration', 'snet-functions-flex', 'snet-private-endpoints'),
    [string]$FunctionDnsZoneName = 'privatelink.azurewebsites.net',
    [string[]]$FoundryDnsZones = @('privatelink.services.ai.azure.com', 'privatelink.cognitiveservices.azure.com', 'privatelink.openai.azure.com'),
    [string]$FunctionAppName,
    [switch]$AllowFunctionsToFoundry,
    [switch]$SkipSnat,
    [switch]$Fix,
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'
$script:Results = New-Object System.Collections.Generic.List[object]

function Write-Step([string]$Message) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $Message) }

function Invoke-Az {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $all = & az @args --only-show-errors 2>&1
    $ErrorActionPreference = $previous
    if ($LASTEXITCODE -ne 0) { throw "az $($args -join ' ') failed:`n$($all | Out-String)" }
    $all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }
}
function Get-Tsv { $o = Invoke-Az @args --output tsv | Select-Object -First 1; if ($o) { "$o".Trim() } else { '' } }
function Get-Json { $t = (Invoke-Az @args --output json) -join "`n"; if ($t) { $t | ConvertFrom-Json } else { $null } }
function Try-Json { try { Get-Json @args } catch { $null } }

function Add-Result([string]$Area, [string]$Check, [ValidateSet('PASS', 'FAIL', 'WARN', 'INFO')][string]$Status, [string]$Detail, [string]$Group) {
    $script:Results.Add([pscustomobject]@{ Area = $Area; Check = $Check; Status = $Status; Detail = $Detail; Group = $Group })
    $color = @{ PASS = 'Green'; FAIL = 'Red'; WARN = 'Yellow'; INFO = 'Cyan' }[$Status]
    Write-Host ("  [{0}] {1}: {2}" -f $Status, $Check, $Detail) -ForegroundColor $color
}

# Address helpers -----------------------------------------------------------------
function Get-Range([string]$Cidr) {
    try {
        $parts = $Cidr.Split('/')
        $b = [Net.IPAddress]::Parse($parts[0]).GetAddressBytes(); [Array]::Reverse($b)
        $ip = [uint64][BitConverter]::ToUInt32($b, 0)
        $len = if ($parts.Count -gt 1) { [int]$parts[1] } else { 32 }
        $size = [uint64][math]::Pow(2, 32 - $len)
        $start = $ip - ($ip % $size)
        , @($start, ($start + $size - 1))
    } catch { $null }
}
function Test-AddressCovers([string[]]$Outer, [string]$Inner) {
    $in = Get-Range $Inner
    if (-not $in) { return $false }
    foreach ($o in @($Outer)) {
        if ($o -in '*', 'Any', 'VirtualNetwork', '0.0.0.0/0') { return $true }
        $r = Get-Range $o
        if ($r -and $r[0] -le $in[0] -and $r[1] -ge $in[1]) { return $true }
    }
    $false
}
function Test-FqdnCovered([string]$Required, [string[]]$Allowed) {
    $r = $Required.ToLower()
    $rr = if ($r.StartsWith('*.')) { $r.Substring(1) } else { $r }
    foreach ($a in $Allowed) {
        $p = $a.ToLower()
        if ($p -eq '*' -or $p -eq $r) { return $true }
        if ($p.StartsWith('*.') -and $rr.EndsWith($p.Substring(1))) { return $true }
    }
    $false
}
function Split-ResourceId([string]$Id) { $p = $Id.Trim('/').Split('/'); [pscustomobject]@{ ResourceGroup = $p[3]; Name = $p[-1] } }

# Setup ---------------------------------------------------------------------------
$portalScript = Join-Path $PSScriptRoot 'Add-PortalFirewallRules.ps1'
$connectScript = Join-Path $PSScriptRoot 'Connect-FunctionVnetViaFirewall.ps1'
if (-not (Test-Path $portalScript)) { throw "Missing $portalScript. Keep the three scripts in one folder." }

# The expected FQDN list lives in the portal script. Read it from there so there is one source of truth.
$ast = [System.Management.Automation.Language.Parser]::ParseFile($portalScript, [ref]$null, [ref]$null)
$assignment = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$ruleSets' }, $true)
if (-not $assignment) { throw 'Could not read the FQDN list from Add-PortalFirewallRules.ps1.' }
$expectedSets = & ([scriptblock]::Create($assignment.Right.Extent.Text))

function Invoke-Checks {
    $script:Results.Clear()
    $lzRg = $LandingZoneResourceGroup
    $fnRg = $FunctionResourceGroup
    $sub = $SubscriptionId

    Write-Step 'Discovering resources...'
    function Pick([string]$Given, $Candidates, [string]$Label) {
        if ($Given) { return $Given }
        $n = @($Candidates | Where-Object { $_ } | ForEach-Object { "$_".Trim() })
        if ($n.Count -ne 1) { throw "Expected one $Label, found $($n.Count) ($($n -join ', ')). Pass the name explicitly." }
        $n[0]
    }
    $lzVnet = Pick $LandingZoneVnetName (Invoke-Az network vnet list -g $lzRg --query '[].name' -o tsv) 'landing zone VNet'
    $policy = Pick $PolicyName (Invoke-Az resource list -g $lzRg --resource-type Microsoft.Network/firewallPolicies --query '[].name' -o tsv) 'firewall policy'
    $lzVnetObj = Get-Json network vnet show -g $lzRg -n $lzVnet
    $lzSpace = @($lzVnetObj.addressSpace.addressPrefixes)
    $prefixOf = { param($rg, $vnet, $name) Get-Tsv network vnet subnet show -g $rg --vnet-name $vnet -n $name --query addressPrefix }
    $jumpboxPrefix = & $prefixOf $lzRg $lzVnet $JumpboxSubnetName
    $agentPrefix = & $prefixOf $lzRg $lzVnet $AgentSubnetName
    if (-not $jumpboxPrefix) { throw "Subnet '$JumpboxSubnetName' not found in $lzVnet." }

    $policyId = Get-Tsv resource list -g $lzRg --resource-type Microsoft.Network/firewallPolicies --name $policy --query '[0].id'
    $groups = Get-Json rest --method get --uri "https://management.azure.com$policyId/ruleCollectionGroups?api-version=2024-07-01"
    $collections = @($groups.value | ForEach-Object { $_.properties.ruleCollections } | Where-Object { $_ })
    $policyObj = Get-Json rest --method get --uri "https://management.azure.com${policyId}?api-version=2024-07-01"

    Write-Host "`nPortal egress (jumpbox $jumpboxPrefix)"
    $allowedFqdns = @()
    foreach ($c in $collections) {
        if ($c.action.type -ne 'Allow') { continue }
        foreach ($r in @($c.rules)) {
            if ($r.ruleType -ne 'ApplicationRule') { continue }
            if (-not (Test-AddressCovers @($r.sourceAddresses) $jumpboxPrefix)) { continue }
            if (@($r.protocols | Where-Object { $_.protocolType -eq 'Https' }).Count -eq 0) { continue }
            $allowedFqdns += @($r.targetFqdns)
        }
    }
    $criticalSets = 'PortalAuth', 'PortalFramework', 'FoundryPortal'
    foreach ($setName in $expectedSets.Keys) {
        $missing = @($expectedSets[$setName] | Where-Object { -not (Test-FqdnCovered $_ $allowedFqdns) })
        $total = @($expectedSets[$setName]).Count
        if ($missing.Count -eq 0) { Add-Result 'Portal egress' $setName 'PASS' "all $total FQDNs allowed" 'Portal' }
        else {
            $status = if ($criticalSets -contains $setName) { 'FAIL' } else { 'WARN' }
            $sample = ($missing | Select-Object -First 6) -join ', '
            Add-Result 'Portal egress' $setName $status "$($missing.Count) of $total not allowed from the jumpbox subnet, e.g. $sample" 'Portal'
        }
    }
    $denyCloudApp = @($collections | Where-Object { $_.action.type -eq 'Deny' } | ForEach-Object { $_.rules } | Where-Object { $_.targetFqdns -contains '*.cloudapp.azure.com' })
    if ($denyCloudApp.Count -gt 0) { Add-Result 'Portal egress' 'Deny *.cloudapp.azure.com' 'PASS' 'present' 'Portal' }
    else { Add-Result 'Portal egress' 'Deny *.cloudapp.azure.com' 'WARN' 'no deny rule; the *.azure.com wildcard also allows user-registered cloudapp names' 'Portal' }

    Write-Host "`nFoundry DNS (linked to $lzVnet)"
    foreach ($zone in $FoundryDnsZones) {
        $zid = Get-Tsv resource list --resource-type Microsoft.Network/privateDnsZones --name $zone --query '[0].id'
        if (-not $zid) { Add-Result 'Foundry DNS' $zone 'FAIL' 'zone not found in the subscription; the Agents tab resolves to a public IP and returns 403' 'Dns'; continue }
        $z = Split-ResourceId $zid
        $links = @(Try-Json network private-dns link vnet list -g $z.ResourceGroup -z $zone)
        $hit = @($links | Where-Object { $_.virtualNetwork.id -eq $lzVnetObj.id })
        if ($hit.Count -gt 0) { Add-Result 'Foundry DNS' $zone 'PASS' "linked to $lzVnet" 'Dns' }
        else { Add-Result 'Foundry DNS' $zone 'FAIL' "zone exists in $($z.ResourceGroup) but is not linked to $lzVnet" 'Dns' }
    }

    if (-not $fnRg) { Write-Host "`nFunction networking skipped (no -FunctionResourceGroup)."; return }

    $fnVnet = Pick $FunctionVnetName (Invoke-Az network vnet list -g $fnRg --query '[].name' -o tsv) 'function VNet'
    $fnVnetObj = Get-Json network vnet show -g $fnRg -n $fnVnet
    $fnSpace = @($fnVnetObj.addressSpace.addressPrefixes)
    $fwSubnetPrefix = & $prefixOf $lzRg $lzVnet $FirewallSubnetName
    $fnPePrefix = & $prefixOf $fnRg $fnVnet $FunctionPeSubnetName
    $fwId = Get-Tsv resource list -g $lzRg --resource-type Microsoft.Network/azureFirewalls --query '[0].id'
    $fwIp = ''
    if ($fwId) { $fwIp = (Get-Json rest --method get --uri "https://management.azure.com${fwId}?api-version=2024-07-01").properties.ipConfigurations[0].properties.privateIPAddress }

    Write-Host "`nPeering"
    $lzPeerings = @(Try-Json network vnet peering list -g $lzRg --vnet-name $lzVnet)
    $fnPeerings = @(Try-Json network vnet peering list -g $fnRg --vnet-name $fnVnet)
    foreach ($case in @(
            @{ Label = "$lzVnet -> $fnVnet"; List = $lzPeerings; Remote = $fnVnetObj.id },
            @{ Label = "$fnVnet -> $lzVnet"; List = $fnPeerings; Remote = $lzVnetObj.id })) {
        $p = @($case.List | Where-Object { $_.remoteVirtualNetwork.id -eq $case.Remote }) | Select-Object -First 1
        if (-not $p) { Add-Result 'Peering' $case.Label 'FAIL' 'peering does not exist' 'Network' }
        elseif ($p.peeringState -ne 'Connected') { Add-Result 'Peering' $case.Label 'FAIL' "state is $($p.peeringState)" 'Network' }
        elseif (-not $p.allowForwardedTraffic) { Add-Result 'Peering' $case.Label 'FAIL' 'connected but forwarded traffic is not allowed' 'Network' }
        else { Add-Result 'Peering' $case.Label 'PASS' 'connected, forwarded traffic allowed' 'Network' }
    }

    Write-Host "`nRouting through the firewall ($fwIp)"
    $routeOk = {
        param($routeTableId, [string[]]$Targets)
        if (-not $routeTableId) { return 'no route table attached' }
        $rt = Split-ResourceId $routeTableId
        $routes = @((Get-Json network route-table show -g $rt.ResourceGroup -n $rt.Name).routes)
        foreach ($t in $Targets) {
            $match = @($routes | Where-Object { $_.nextHopType -eq 'VirtualAppliance' -and $_.nextHopIpAddress -eq $fwIp -and (Test-AddressCovers @($_.addressPrefix) $t) })
            if ($match.Count -eq 0) { return "$($rt.Name) has no route for $t via $fwIp" }
        }
        $null
    }
    foreach ($s in $AgentSubnetName, $JumpboxSubnetName, $LandingZonePeSubnetName) {
        $rtId = Get-Tsv network vnet subnet show -g $lzRg --vnet-name $lzVnet -n $s --query routeTable.id
        $problem = & $routeOk $rtId $fnSpace
        if ($problem) { Add-Result 'Routing' "landing zone $s -> function VNet" 'FAIL' $problem 'Network' }
        else { Add-Result 'Routing' "landing zone $s -> function VNet" 'PASS' "$($fnSpace -join ', ') via firewall" 'Network' }
    }
    foreach ($s in $FunctionRoutedSubnetNames) {
        $rtId = Get-Tsv network vnet subnet show -g $fnRg --vnet-name $fnVnet -n $s --query routeTable.id
        $problem = & $routeOk $rtId $lzSpace
        if ($problem) { Add-Result 'Routing' "function $s -> landing zone" 'FAIL' $problem 'Network' }
        else { Add-Result 'Routing' "function $s -> landing zone" 'PASS' "$($lzSpace -join ', ') via firewall" 'Network' }
    }

    Write-Host "`nPrivate endpoint subnet"
    $policies = Get-Tsv network vnet subnet show -g $fnRg --vnet-name $fnVnet -n $FunctionPeSubnetName --query privateEndpointNetworkPolicies
    if ($policies -in 'Enabled', 'RouteTableEnabled') { Add-Result 'Private endpoints' 'network policies' 'PASS' $policies 'Network' }
    else { Add-Result 'Private endpoints' 'network policies' 'FAIL' "is '$policies'; routes and NSGs do not apply to private endpoint traffic" 'Network' }

    Write-Host "`nFunction DNS"
    $fzid = Get-Tsv resource list --resource-type Microsoft.Network/privateDnsZones --name $FunctionDnsZoneName --query '[0].id'
    if (-not $fzid) { Add-Result 'Function DNS' $FunctionDnsZoneName 'FAIL' 'zone not found' 'Network' }
    else {
        $fz = Split-ResourceId $fzid
        $links = @(Try-Json network private-dns link vnet list -g $fz.ResourceGroup -z $FunctionDnsZoneName)
        if (@($links | Where-Object { $_.virtualNetwork.id -eq $lzVnetObj.id }).Count -gt 0) { Add-Result 'Function DNS' "$FunctionDnsZoneName -> landing zone VNet" 'PASS' 'linked' 'Network' }
        else { Add-Result 'Function DNS' "$FunctionDnsZoneName -> landing zone VNet" 'FAIL' 'not linked; agents cannot resolve function names to private IPs' 'Network' }
    }

    Write-Host "`nFirewall"
    $ranges = @($policyObj.properties.snat.privateRanges)
    if ($SkipSnat) { Add-Result 'Firewall' 'SNAT' 'INFO' 'skipped (-SkipSnat); make sure return traffic is symmetric another way' 'Network' }
    elseif ($ranges -contains '255.255.255.255/32') { Add-Result 'Firewall' 'SNAT' 'PASS' 'all traffic is SNATed' 'Network' }
    else { Add-Result 'Firewall' 'SNAT' 'FAIL' 'not set to always SNAT; replies from private endpoints can bypass the firewall' 'Network' }

    $netRule = $false
    foreach ($c in $collections) {
        if ($c.action.type -ne 'Allow') { continue }
        foreach ($r in @($c.rules)) {
            if ($r.ruleType -ne 'NetworkRule') { continue }
            $ports = @($r.destinationPorts)
            $portOk = ($ports -contains '443') -or ($ports -contains '*') -or (@($ports | Where-Object { $_ -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 443 -and [int]$Matches[2] -ge 443 }).Count -gt 0)
            $protoOk = (@($r.ipProtocols) -contains 'TCP') -or (@($r.ipProtocols) -contains 'Any')
            if ($portOk -and $protoOk -and (Test-AddressCovers @($r.sourceAddresses) $agentPrefix) -and (Test-AddressCovers @($r.destinationAddresses) $fnPePrefix)) { $netRule = $true }
        }
    }
    if ($netRule) { Add-Result 'Firewall' "allow TCP 443 $agentPrefix -> $fnPePrefix" 'PASS' 'network rule present' 'Network' }
    else { Add-Result 'Firewall' "allow TCP 443 $agentPrefix -> $fnPePrefix" 'FAIL' 'no allow network rule; east-west traffic is denied by default' 'Network' }

    Write-Host "`nNSG on the function private endpoint subnet"
    $nsgId = Get-Tsv network vnet subnet show -g $fnRg --vnet-name $fnVnet -n $FunctionPeSubnetName --query networkSecurityGroup.id
    if (-not $nsgId) { Add-Result 'NSG' $FunctionPeSubnetName 'INFO' 'no NSG attached' 'Network' }
    else {
        $nsg = Split-ResourceId $nsgId
        $rules = @((Get-Json network nsg show -g $nsg.ResourceGroup -n $nsg.Name).securityRules | Where-Object { $_.direction -eq 'Inbound' })
        $sources = @($fwSubnetPrefix, $agentPrefix) | Where-Object { $_ }
        $hasPort = { param($r) $p = @($r.destinationPortRange) + @($r.destinationPortRanges) | Where-Object { $_ }; ($p -contains '443') -or ($p -contains '*') }
        $srcOf = { param($r) @($r.sourceAddressPrefix) + @($r.sourceAddressPrefixes) | Where-Object { $_ } }
        $allow = @($rules | Where-Object {
                $r = $_
                $r.access -eq 'Allow' -and (& $hasPort $r) -and (@($sources | Where-Object { Test-AddressCovers (& $srcOf $r) $_ }).Count -gt 0)
            })
        $deny = @($rules | Where-Object { $_.access -eq 'Deny' -and (& $hasPort $_) -and ((& $srcOf $_) -contains '*') })
        if ($allow.Count -gt 0) { Add-Result 'NSG' $nsg.Name 'PASS' "explicit allow: $($allow[0].name)" 'Network' }
        elseif ($deny.Count -eq 0) { Add-Result 'NSG' $nsg.Name 'PASS' 'no blocking rule; the default VNet allow covers peered traffic' 'Network' }
        else { Add-Result 'NSG' $nsg.Name 'FAIL' "a deny rule ($($deny[0].name)) blocks 443 and nothing allows the firewall or agent subnets" 'Network' }
    }

    if ($FunctionAppName) {
        Write-Host "`nConnectivity from this machine (meaningful only on the jumpbox)"
        $fqdn = "$FunctionAppName.azurewebsites.net"
        try {
            $ip = (Resolve-DnsName $fqdn -Type A -ErrorAction Stop | Where-Object { $_.Type -eq 'A' } | Select-Object -First 1).IPAddress
            if (Test-AddressCovers @($fnPePrefix) $ip) { Add-Result 'Connectivity' "DNS $fqdn" 'PASS' "$ip (function private endpoint subnet)" 'Info' }
            else { Add-Result 'Connectivity' "DNS $fqdn" 'WARN' "$ip is outside $fnPePrefix; run this on the jumpbox" 'Info' }
            $tcp = Test-NetConnection $ip -Port 443 -WarningAction SilentlyContinue
            Add-Result 'Connectivity' "TCP 443 to $ip" $(if ($tcp.TcpTestSucceeded) { 'PASS' } else { 'FAIL' }) 'from this machine' 'Info'
        } catch { Add-Result 'Connectivity' "DNS $fqdn" 'FAIL' $_.Exception.Message 'Info' }
    }

    Add-Result 'Foundry tool' 'MCP tool authentication' 'INFO' "the function uses a function key: set key-based auth with credential name 'x-functions-key' (see README)" 'Info'
}

function Show-Summary {
    $counts = $script:Results | Group-Object Status | ForEach-Object { "$($_.Count) $($_.Name)" }
    Write-Host ("`nSummary: " + ($counts -join ', '))
}

# Run -----------------------------------------------------------------------------
Write-Step 'Preparing Azure CLI...'
if ($SubscriptionId) { Invoke-Az account set --subscription $SubscriptionId | Out-Null }
$SubscriptionId = Get-Tsv account show --query id

Invoke-Checks
Show-Summary

if ($Fix) {
    $badGroups = @($script:Results | Where-Object { $_.Status -eq 'FAIL' } | Select-Object -ExpandProperty Group -Unique)
    $portalBad = @($script:Results | Where-Object { $_.Status -in 'FAIL', 'WARN' -and $_.Group -eq 'Portal' }).Count -gt 0
    $common = @{ SubscriptionId = $SubscriptionId; PolicyName = $PolicyName }
    $ran = $false

    if ($portalBad) {
        Write-Step 'Fixing portal egress with Add-PortalFirewallRules.ps1...'
        $p = @{ ResourceGroup = $LandingZoneResourceGroup; SubscriptionId = $SubscriptionId; JumpboxSubnetName = $JumpboxSubnetName }
        if ($PolicyName) { $p.PolicyName = $PolicyName }
        if ($WhatIfPreference) { $p.WhatIf = $true }
        & $portalScript @p
        $ran = $true
    }
    if ((($badGroups -contains 'Network') -or ($badGroups -contains 'Dns')) -and $FunctionResourceGroup) {
        if (-not (Test-Path $connectScript)) { throw "Missing $connectScript." }
        Write-Step 'Fixing network and DNS with Connect-FunctionVnetViaFirewall.ps1...'
        $c = @{
            LandingZoneResourceGroup = $LandingZoneResourceGroup; FunctionResourceGroup = $FunctionResourceGroup; SubscriptionId = $SubscriptionId
            AgentSubnetName = $AgentSubnetName; JumpboxSubnetName = $JumpboxSubnetName; LandingZonePeSubnetName = $LandingZonePeSubnetName
            FunctionPeSubnetName = $FunctionPeSubnetName; FunctionRoutedSubnetNames = $FunctionRoutedSubnetNames; FunctionDnsZoneName = $FunctionDnsZoneName
        }
        foreach ($k in 'LandingZoneVnetName', 'FunctionVnetName', 'FirewallName', 'PolicyName') { if ((Get-Variable $k -ValueOnly)) { $c[$k] = (Get-Variable $k -ValueOnly) } }
        if ($AllowFunctionsToFoundry) { $c.AllowFunctionsToFoundry = $true }
        if ($SkipSnat) { $c.SkipSnat = $true }
        if ($WhatIfPreference) { $c.WhatIf = $true }
        & $connectScript @c
        $ran = $true
    }
    elseif ($badGroups -contains 'Dns' -and -not $FunctionResourceGroup) {
        Write-Warning 'Foundry DNS zones need linking, but the fix script needs -FunctionResourceGroup. Link privatelink.services.ai / cognitiveservices / openai to the landing zone VNet.'
    }

    if ($ran -and -not $WhatIfPreference) {
        Write-Step 'Checking again after the fixes...'
        Invoke-Checks
        Show-Summary
    }
}

if ($ReportPath) {
    $lines = @('# Foundry and function networking check', '', "Run: $(Get-Date -Format u)", "Subscription: $SubscriptionId", '', '| Status | Area | Check | Detail |', '| --- | --- | --- | --- |')
    $lines += $script:Results | ForEach-Object { "| $($_.Status) | $($_.Area) | $($_.Check) | $($_.Detail -replace '\|', '/') |" }
    $lines | Set-Content -Path $ReportPath -Encoding utf8
    Write-Step "Report written to $ReportPath"
}

if (@($script:Results | Where-Object { $_.Status -eq 'FAIL' }).Count -gt 0) { exit 1 }
