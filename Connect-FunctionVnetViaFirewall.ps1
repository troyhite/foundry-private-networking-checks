<#
.SYNOPSIS
Peers the Function apps VNet with the AI landing zone VNet and forces east/west traffic through the landing zone Azure Firewall.

.DESCRIPTION
Idempotent. Run with -WhatIf first. Steps:
  1. VNet peering in both directions (forwarded traffic allowed, no gateway transit).
  2. Routes that override the peering system routes so traffic goes through the firewall:
       landing zone route table(s) : <function VNet space> -> firewall
       function VNet route table   : <landing zone VNet space> -> firewall
  3. Private endpoint network policies enabled on the function private-endpoint subnet, so routes and NSGs apply.
  4. Private DNS: links the function private DNS zone (privatelink.azurewebsites.net) to the landing zone VNet.
  5. Firewall policy: always-SNAT (so replies return through the firewall) and a separate network rule group.
  6. NSG rule on the function private-endpoint subnet allowing TCP 443 from the firewall and Foundry subnets.
With -AllowFunctionsToFoundry the reverse direction is also enabled (rules plus landing zone DNS zone links).

Only network objects are changed: no function app, Foundry or storage settings are modified.

.EXAMPLE
./Connect-FunctionVnetViaFirewall.ps1 -LandingZoneResourceGroup <landing-zone-rg> -FunctionResourceGroup <function-rg> -SubscriptionId <subscription-id> -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$LandingZoneResourceGroup,
    [Parameter(Mandatory)][string]$FunctionResourceGroup,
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
    [string[]]$LandingZoneDnsZonesForFunctions = @(
        'privatelink.services.ai.azure.com', 'privatelink.openai.azure.com',
        'privatelink.cognitiveservices.azure.com', 'privatelink.search.windows.net'),
    [string]$RuleCollectionGroupName = 'EastWestFunctions',
    [int]$RuleGroupPriority = 400,
    [string]$NsgRuleName = 'Allow-LandingZone-Firewall-443',
    [int]$NsgRulePriority = 300,
    [switch]$AllowFunctionsToFoundry,
    [switch]$SkipSnat,
    [int]$TimeoutMinutes = 15
)

$ErrorActionPreference = 'Stop'

function Write-Step([string]$Message) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $Message) }

function Invoke-Az {
    # Keep stderr (extension warnings) out of the returned output, but surface it on failure.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $all = & az @args --only-show-errors 2>&1
    $ErrorActionPreference = $previous
    if ($LASTEXITCODE -ne 0) { throw "az $($args -join ' ') failed:`n$($all | Out-String)" }
    $all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }
}

function Get-Tsv {
    $out = Invoke-Az @args --output tsv
    $first = $out | Select-Object -First 1
    if ($first) { "$first".Trim() } else { '' }
}

function Test-AzExists {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & az @args --only-show-errors 2>&1 | Out-Null
    $ErrorActionPreference = $previous
    $LASTEXITCODE -eq 0
}

function Resolve-SingleName([string]$Given, [string[]]$Candidates, [string]$Label) {
    if ($Given) { return $Given }
    $names = @($Candidates | Where-Object { $_ })
    if ($names.Count -eq 0) { throw "No $Label found." }
    if ($names.Count -gt 1) { throw "Multiple $Label found ($($names -join ', ')). Pass the name explicitly." }
    $names[0].Trim()
}

function Get-SubnetPrefix([string]$Rg, [string]$Vnet, [string]$Subnet) {
    Get-Tsv network vnet subnet show -g $Rg --vnet-name $Vnet -n $Subnet --query addressPrefix
}

function Split-ResourceId([string]$Id) {
    $parts = $Id.Trim('/').Split('/')
    [pscustomobject]@{ ResourceGroup = $parts[3]; Name = $parts[-1] }
}

Write-Step 'Preparing Azure CLI...'
if (-not (Get-Tsv extension list --query "[?name=='azure-firewall'].name")) {
    Write-Step 'Installing Azure CLI extension: azure-firewall'
    Invoke-Az extension add --name azure-firewall --yes | Out-Null
}
if ($SubscriptionId) { Invoke-Az account set --subscription $SubscriptionId | Out-Null }
$SubscriptionId = Get-Tsv account show --query id

Write-Step 'Discovering resources...'
$lzRg = $LandingZoneResourceGroup
$fnRg = $FunctionResourceGroup

$lzVnet = Resolve-SingleName $LandingZoneVnetName @(Invoke-Az network vnet list -g $lzRg --query '[].name' -o tsv) 'landing zone VNets'
$fnVnet = Resolve-SingleName $FunctionVnetName @(Invoke-Az network vnet list -g $fnRg --query '[].name' -o tsv) 'function VNets'
$fwName = Resolve-SingleName $FirewallName @(Invoke-Az resource list -g $lzRg --resource-type Microsoft.Network/azureFirewalls --query '[].name' -o tsv) 'firewalls'
$policy = Resolve-SingleName $PolicyName @(Invoke-Az resource list -g $lzRg --resource-type Microsoft.Network/firewallPolicies --query '[].name' -o tsv) 'firewall policies'

$lzVnetId = Get-Tsv network vnet show -g $lzRg -n $lzVnet --query id
$fnVnetId = Get-Tsv network vnet show -g $fnRg -n $fnVnet --query id
$fnLocation = Get-Tsv network vnet show -g $fnRg -n $fnVnet --query location
$lzSpace = @(Invoke-Az network vnet show -g $lzRg -n $lzVnet --query addressSpace.addressPrefixes -o tsv | ForEach-Object { "$_".Trim() })
$fnSpace = @(Invoke-Az network vnet show -g $fnRg -n $fnVnet --query addressSpace.addressPrefixes -o tsv | ForEach-Object { "$_".Trim() })
$fwIp = Get-Tsv network firewall show -g $lzRg -n $fwName --query 'ipConfigurations[0].privateIPAddress'

$agentPrefix = Get-SubnetPrefix $lzRg $lzVnet $AgentSubnetName
$jumpboxPrefix = Get-SubnetPrefix $lzRg $lzVnet $JumpboxSubnetName
$lzPePrefix = Get-SubnetPrefix $lzRg $lzVnet $LandingZonePeSubnetName
$fwSubnetPrefix = Get-SubnetPrefix $lzRg $lzVnet $FirewallSubnetName
$fnPePrefix = Get-SubnetPrefix $fnRg $fnVnet $FunctionPeSubnetName
$fnSourcePrefixes = @($FunctionRoutedSubnetNames | Where-Object { $_ -ne $FunctionPeSubnetName } |
    ForEach-Object { Get-SubnetPrefix $fnRg $fnVnet $_ })

if (@($lzSpace | Where-Object { $fnSpace -contains $_ }).Count -gt 0) { throw 'The VNet address spaces overlap; peering is not possible.' }

# Landing zone route tables already attached to the subnets that need to reach the functions.
$lzRouteTables = @{}
foreach ($s in $AgentSubnetName, $JumpboxSubnetName, $LandingZonePeSubnetName) {
    $rtId = Get-Tsv network vnet subnet show -g $lzRg --vnet-name $lzVnet -n $s --query routeTable.id
    if ($rtId) { $r = Split-ResourceId $rtId; $lzRouteTables["$($r.ResourceGroup)/$($r.Name)"] = $r }
}
if ($lzRouteTables.Count -eq 0) { throw "None of the landing zone subnets has a route table; expected the firewall default route table." }

Write-Host ''
Write-Host "Subscription        : $SubscriptionId"
Write-Host "Landing zone VNet   : $lzVnet ($($lzSpace -join ', '))  rg=$lzRg"
Write-Host "Function VNet       : $fnVnet ($($fnSpace -join ', '))  rg=$fnRg  location=$fnLocation"
Write-Host "Firewall / policy   : $fwName ($fwIp) / $policy"
Write-Host "Foundry agents      : $agentPrefix    Jumpbox: $jumpboxPrefix"
Write-Host "Function PE subnet  : $fnPePrefix"
Write-Host "Landing zone routes : $(($lzRouteTables.Keys) -join ', ')"
Write-Host "Reverse direction   : $($AllowFunctionsToFoundry.IsPresent)    SNAT always: $(-not $SkipSnat.IsPresent)"
Write-Host ''

# 1. Peering ---------------------------------------------------------------
$lzToFn = "$lzVnet-to-$fnVnet"
$fnToLz = "$fnVnet-to-$lzVnet"
if (-not (Test-AzExists network vnet peering show -g $lzRg --vnet-name $lzVnet -n $lzToFn)) {
    if ($PSCmdlet.ShouldProcess("$lzVnet -> $fnVnet", 'Create VNet peering')) {
        Write-Step "Creating peering $lzToFn"
        Invoke-Az network vnet peering create -g $lzRg --vnet-name $lzVnet -n $lzToFn --remote-vnet $fnVnetId --allow-vnet-access --allow-forwarded-traffic | Out-Null
    }
} else { Write-Step "Peering $lzToFn already exists" }
if (-not (Test-AzExists network vnet peering show -g $fnRg --vnet-name $fnVnet -n $fnToLz)) {
    if ($PSCmdlet.ShouldProcess("$fnVnet -> $lzVnet", 'Create VNet peering')) {
        Write-Step "Creating peering $fnToLz"
        Invoke-Az network vnet peering create -g $fnRg --vnet-name $fnVnet -n $fnToLz --remote-vnet $lzVnetId --allow-vnet-access --allow-forwarded-traffic | Out-Null
    }
} else { Write-Step "Peering $fnToLz already exists" }

# 2. Routes through the firewall ---------------------------------------------
foreach ($rt in $lzRouteTables.Values) {
    $i = 0
    foreach ($prefix in $fnSpace) {
        $i++
        if ($PSCmdlet.ShouldProcess("$($rt.Name): $prefix -> $fwIp", 'Create or update route')) {
            Write-Step "Route in $($rt.Name): $prefix -> firewall"
            Invoke-Az network route-table route create -g $rt.ResourceGroup --route-table-name $rt.Name -n "east-west-to-functions-$i" `
                --address-prefix $prefix --next-hop-type VirtualAppliance --next-hop-ip-address $fwIp | Out-Null
        }
    }
}

$fnRouteTableName = "rt-$fnVnet-to-landing-zone"
if (-not (Test-AzExists network route-table show -g $fnRg -n $fnRouteTableName)) {
    if ($PSCmdlet.ShouldProcess($fnRouteTableName, 'Create route table')) {
        Write-Step "Creating route table $fnRouteTableName"
        Invoke-Az network route-table create -g $fnRg -n $fnRouteTableName -l $fnLocation | Out-Null
    }
}
$fnTableCache = @{}
foreach ($subnet in $FunctionRoutedSubnetNames) {
    $existingId = Get-Tsv network vnet subnet show -g $fnRg --vnet-name $fnVnet -n $subnet --query routeTable.id
    if ($existingId) { $table = Split-ResourceId $existingId }
    else { $table = [pscustomobject]@{ ResourceGroup = $fnRg; Name = $fnRouteTableName } }
    $key = "$($table.ResourceGroup)/$($table.Name)"
    if (-not $fnTableCache.ContainsKey($key)) {
        $fnTableCache[$key] = $true
        $i = 0
        foreach ($prefix in $lzSpace) {
            $i++
            if ($PSCmdlet.ShouldProcess("$($table.Name): $prefix -> $fwIp", 'Create or update route')) {
                Write-Step "Route in $($table.Name): $prefix -> firewall"
                Invoke-Az network route-table route create -g $table.ResourceGroup --route-table-name $table.Name -n "east-west-to-landing-zone-$i" `
                    --address-prefix $prefix --next-hop-type VirtualAppliance --next-hop-ip-address $fwIp | Out-Null
            }
        }
    }
    if (-not $existingId -and $PSCmdlet.ShouldProcess("$fnVnet/$subnet", "Attach route table $fnRouteTableName")) {
        Write-Step "Attaching $fnRouteTableName to $subnet"
        Invoke-Az network vnet subnet update -g $fnRg --vnet-name $fnVnet -n $subnet --route-table $fnRouteTableName | Out-Null
    }
}

# 3. Private endpoint network policies ---------------------------------------
if ($PSCmdlet.ShouldProcess("$fnVnet/$FunctionPeSubnetName", 'Enable private endpoint network policies')) {
    Write-Step "Enabling private endpoint network policies on $FunctionPeSubnetName"
    Invoke-Az network vnet subnet update -g $fnRg --vnet-name $fnVnet -n $FunctionPeSubnetName --private-endpoint-network-policies Enabled | Out-Null
}

# 4. Private DNS --------------------------------------------------------------
function Add-DnsLink([string]$ZoneRg, [string]$Zone, [string]$VnetName, [string]$VnetId) {
    $linkName = "link-$VnetName"
    if (-not (Test-AzExists network private-dns zone show -g $ZoneRg -n $Zone)) { Write-Warning "DNS zone $Zone not found in $ZoneRg; skipping."; return }
    if (Test-AzExists network private-dns link vnet show -g $ZoneRg -z $Zone -n $linkName) { Write-Step "DNS link $Zone -> $VnetName already exists"; return }
    if ($PSCmdlet.ShouldProcess("$Zone -> $VnetName", 'Create private DNS VNet link')) {
        Write-Step "Linking $Zone to $VnetName"
        Invoke-Az network private-dns link vnet create -g $ZoneRg -z $Zone -n $linkName --virtual-network $VnetId --registration-enabled false | Out-Null
    }
}
Add-DnsLink $fnRg $FunctionDnsZoneName $lzVnet $lzVnetId
if ($AllowFunctionsToFoundry) {
    foreach ($zone in $LandingZoneDnsZonesForFunctions) { Add-DnsLink $lzRg $zone $fnVnet $fnVnetId }
}

# 5. Firewall: SNAT and rules -----------------------------------------------
if (-not $SkipSnat) {
    $current = @(Invoke-Az network firewall policy show -g $lzRg -n $policy --query snat.privateRanges -o tsv | ForEach-Object { "$_".Trim() })
    if ($current -contains '255.255.255.255/32') { Write-Step 'Firewall policy already SNATs all traffic' }
    elseif ($PSCmdlet.ShouldProcess($policy, 'Set firewall policy to SNAT all traffic (private ranges 255.255.255.255/32)')) {
        Write-Step 'Setting firewall policy to always SNAT (keeps return traffic symmetric)...'
        Invoke-Az network firewall policy update -g $lzRg -n $policy --private-ranges 255.255.255.255/32 | Out-Null
    }
}

function New-NetRule([string]$Name, [string[]]$Source, [string[]]$Destination) {
    @{ ruleType = 'NetworkRule'; name = $Name; ipProtocols = @('TCP'); sourceAddresses = $Source; destinationAddresses = $Destination; destinationPorts = @('443') }
}
$rules = @(
    (New-NetRule 'FoundryAgentsToFunctionEndpoints' @($agentPrefix) @($fnPePrefix)),
    (New-NetRule 'JumpboxToFunctionEndpoints' @($jumpboxPrefix) @($fnPePrefix))
)
if ($AllowFunctionsToFoundry) { $rules += (New-NetRule 'FunctionsToLandingZoneEndpoints' $fnSourcePrefixes @($lzPePrefix)) }

$body = @{
    properties = @{
        priority        = $RuleGroupPriority
        ruleCollections = @(@{
                ruleCollectionType = 'FirewallPolicyFilterRuleCollection'
                name               = 'AllowEastWestHttps'
                priority           = 100
                action             = @{ type = 'Allow' }
                rules              = $rules
            })
    }
}

$uri = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$lzRg/providers/Microsoft.Network/firewallPolicies/$policy/ruleCollectionGroups/$RuleCollectionGroupName`?api-version=2024-07-01"
if ($PSCmdlet.ShouldProcess("$policy/$RuleCollectionGroupName", "Create or replace rule group with $($rules.Count) network rules")) {
    $bodyFile = Join-Path ([IO.Path]::GetTempPath()) "fwrules-$([guid]::NewGuid().ToString('N')).json"
    try {
        $body | ConvertTo-Json -Depth 12 | Set-Content -Path $bodyFile -Encoding utf8
        Write-Step 'Submitting firewall rule group...'
        Invoke-Az rest --method put --uri $uri --body "@$bodyFile" --output none | Out-Null
    }
    finally { Remove-Item $bodyFile -Force -ErrorAction SilentlyContinue }

    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    do {
        Start-Sleep -Seconds 15
        $state = Get-Tsv rest --method get --uri $uri --query properties.provisioningState
        Write-Step "Firewall rule group state: $state"
    } while ($state -in 'Updating', 'Creating' -and (Get-Date) -lt $deadline)
    if ($state -ne 'Succeeded') { throw "Rule group ended in state '$state'." }
}

# 6. NSG on the function private-endpoint subnet -------------------------------
$nsgId = Get-Tsv network vnet subnet show -g $fnRg --vnet-name $fnVnet -n $FunctionPeSubnetName --query networkSecurityGroup.id
if ($nsgId) {
    $nsg = Split-ResourceId $nsgId
    if ($PSCmdlet.ShouldProcess("$($nsg.Name)/$NsgRuleName", 'Allow TCP 443 from the landing zone')) {
        Write-Step "Adding NSG rule $NsgRuleName to $($nsg.Name)"
        Invoke-Az network nsg rule create -g $nsg.ResourceGroup --nsg-name $nsg.Name -n $NsgRuleName --priority $NsgRulePriority `
            --direction Inbound --access Allow --protocol Tcp --source-address-prefixes $fwSubnetPrefix $agentPrefix $jumpboxPrefix `
            --destination-address-prefixes $fnPePrefix --destination-port-ranges 443 | Out-Null
    }
} else { Write-Warning "No NSG on $FunctionPeSubnetName; skipping NSG rule." }

Write-Host ''
Write-Step 'Finished. Verify from the jumpbox:'
Write-Host '  Resolve-DnsName <function-app>.azurewebsites.net      # expect an address in the function PE subnet'
Write-Host '  Test-NetConnection <that-address> -Port 443'
Write-Host "Then check allow entries in the firewall's AZFWNetworkRule log."
