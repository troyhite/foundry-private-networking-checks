<#
.SYNOPSIS
Applies Azure portal and Foundry portal FQDN allow rules to the deployed Azure Firewall policy.

.DESCRIPTION
Builds the whole rule collection group and applies it with a single ARM PUT, so the run is fast,
idempotent (it replaces the group if it already exists) and shows progress while the policy updates.
The group is separate from the landing zone's DefaultRuleCollectionGroup, so redeployments do not
overwrite it.
Portal FQDNs: https://learn.microsoft.com/azure/azure-portal/azure-portal-safelist-urls (public cloud).

.EXAMPLE
./Add-PortalFirewallRules.ps1 -ResourceGroup <landing-zone-rg> -SubscriptionId <subscription-id>
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$ResourceGroup,
    [string]$SubscriptionId,
    [string]$PolicyName,
    [string]$JumpboxSubnetPrefix,
    [string]$JumpboxSubnetName = 'jumpbox-subnet',
    [string]$RuleCollectionGroupName = 'JumpboxAzurePortal',
    [int]$GroupPriority = 500,
    [int]$TimeoutMinutes = 15
)

$ErrorActionPreference = 'Stop'

function Invoke-Az {
    # Keep stderr (extension warnings) out of the returned output, but surface it on failure.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $all = & az @args --only-show-errors 2>&1
    $ErrorActionPreference = $previous
    if ($LASTEXITCODE -ne 0) { throw "az $($args -join ' ') failed:`n$($all | Out-String)" }
    $all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }
}

function Write-Step([string]$Message) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $Message) }

Write-Step 'Resolving subscription, policy and jumpbox subnet...'
if ($SubscriptionId) { Invoke-Az account set --subscription $SubscriptionId | Out-Null }
$SubscriptionId = (Invoke-Az account show --query id -o tsv | Select-Object -First 1).Trim()

if (-not $PolicyName) {
    $policies = @(Invoke-Az resource list -g $ResourceGroup --resource-type Microsoft.Network/firewallPolicies --query '[].name' -o tsv)
    if ($policies.Count -eq 0) { throw "No firewall policy found in '$ResourceGroup' (subscription $SubscriptionId)." }
    if ($policies.Count -gt 1) { throw "Multiple firewall policies found ($($policies -join ', ')). Pass -PolicyName." }
    $PolicyName = $policies[0].Trim()
}

if (-not $JumpboxSubnetPrefix) {
    $vnets = @(Invoke-Az network vnet list -g $ResourceGroup --query '[].name' -o tsv)
    foreach ($vnet in $vnets) {
        $prefix = & az network vnet subnet show -g $ResourceGroup --vnet-name $vnet.Trim() -n $JumpboxSubnetName --query addressPrefix -o tsv --only-show-errors 2>$null
        if ($LASTEXITCODE -eq 0 -and $prefix) { $JumpboxSubnetPrefix = ($prefix | Select-Object -First 1).Trim(); break }
    }
    if (-not $JumpboxSubnetPrefix) { throw "Could not find subnet '$JumpboxSubnetName'. Pass -JumpboxSubnetPrefix." }
}

Write-Host "Subscription   : $SubscriptionId"
Write-Host "Resource group : $ResourceGroup"
Write-Host "Firewall policy: $PolicyName"
Write-Host "Source subnet  : $JumpboxSubnetPrefix"
Write-Host "Rule group     : $RuleCollectionGroupName (priority $GroupPriority)"

# Wildcard entries are paired with their bare domain, as the portal documentation advises.
$ruleSets = [ordered]@{
    PortalAuth      = @(
        'login.microsoft.com', 'login.microsoftonline.com', 'login.live.com',
        '*.aadcdn.msftauth.net', '*.aadcdn.msftauthimages.net', '*.aadcdn.msauthimages.net',
        '*.logincdn.msftauth.net', '*.msauth.net', '*.aadcdn.microsoftonline-p.com', '*.microsoftonline-p.com')
    PortalFramework = @(
        'portal.azure.com', '*.portal.azure.com', '*.hosting.portal.azure.net',
        '*.hosting-ms.portal.azure.net', '*.reactblade.portal.azure.net', 'management.azure.com',
        'ext.azure.com', '*.ext.azure.com', 'graph.windows.net', '*.graph.windows.net',
        'graph.microsoft.com', '*.graph.microsoft.com', 'hosting.partners.azure.net')
    PortalAccount   = @(
        'account.microsoft.com', '*.account.microsoft.com', 'bmx.azure.com', '*.bmx.azure.com',
        '*.subscriptionrp.trafficmanager.net', 'signup.azure.com', '*.signup.azure.com')
    PortalServices  = @(
        'aka.ms', 'go.microsoft.com', 'learn.microsoft.com', 'azure.status.microsoft',
        '*.asazure.windows.net', 'asazure.windows.net', '*.azconfig.io', '*.aad.azure.com',
        '*.aadconnecthealth.azure.com', 'ad.azure.com', 'adf.azure.com', 'api.aadrm.com',
        'api.loganalytics.io', 'api.azrbac.mspim.azure.com', '*.applicationinsights.azure.com',
        'appmanagement.activedirectory.microsoft.com', 'appservice.azure.com', '*.arc.azure.net',
        'bastion.azure.com', 'batch.azure.com', 'catalogapi.azure.com', 'catalogartifact.azureedge.net',
        'changeanalysis.azure.com', 'cognitiveservices.azure.com', 'config.office.com', 'cosmos.azure.com',
        '*.database.windows.net', 'datalake.azure.net', 'dev.azure.com', 'dev.azuresynapse.net',
        'digitaltwins.azure.net', 'elm.iga.azure.com', 'eventhubs.azure.net', 'functions.azure.com',
        'gallery.azure.com', 'help.kusto.windows.net', 'identitygovernance.azure.com', 'iga.azure.com',
        'informationprotection.azure.com', 'kusto.windows.net', 'logic.azure.com',
        'marketplacedataprovider.azure.com', 'main.prod.marketplacedataprovider.azure.com',
        'marketplaceemail.azure.com', 'media.azure.net', 'monitor.azure.com', '*.msidentity.com',
        'mspim.azure.com', 'network.azure.com', 'purview.azure.com', 'quantum.azure.com',
        'rest.media.azure.net', 'search.azure.com', 'servicebus.azure.net', 'servicebus.windows.net',
        'shell.azure.com', 'sphere.azure.net', 'storage.azure.com', 'storage.azure.net',
        'vault.azure.net', 'ux.console.azure.com')
    # Microsoft does not publish a single complete list for the Foundry portal; refine from firewall logs.
    FoundryPortal   = @(
        'ai.azure.com', '*.ai.azure.com', 'oai.azure.com', '*.oai.azure.com',
        '*.services.ai.azure.com', '*.openai.azure.com', '*.cognitiveservices.azure.com',
        'ml.azure.com', '*.ml.azure.com', '*.api.azureml.ms', '*.azureml.ms',
        '*.search.windows.net', '*.documents.azure.com', '*.azurefd.net', '*.azureedge.net')
    # Broad Microsoft-owned wildcards so portal blades do not need individual FQDNs.
    BroadMicrosoft  = @(
        'azure.com', '*.azure.com', 'azure.net', '*.azure.net', 'microsoft.com', '*.microsoft.com')
}

$protocols = @(@{ protocolType = 'Https'; port = 443 }, @{ protocolType = 'Http'; port = 80 })

function New-AppRule([string]$Name, [string[]]$Fqdns) {
    @{
        ruleType        = 'ApplicationRule'
        name            = $Name
        protocols       = $protocols
        sourceAddresses = @($JumpboxSubnetPrefix)
        targetFqdns     = $Fqdns
    }
}

$allowRules = @($ruleSets.Keys | ForEach-Object { New-AppRule $_ ([string[]]$ruleSets[$_]) })
$fqdnCount = ($ruleSets.Values | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum

$body = @{
    properties = @{
        priority        = $GroupPriority
        ruleCollections = @(
            # The deny collection has the lower priority number, so it is evaluated first.
            @{
                ruleCollectionType = 'FirewallPolicyFilterRuleCollection'
                name               = 'DenyUserControlledAzureNames'
                priority           = 50
                action             = @{ type = 'Deny' }
                rules              = @(New-AppRule 'DenyCloudApp' @('*.cloudapp.azure.com'))
            },
            @{
                ruleCollectionType = 'FirewallPolicyFilterRuleCollection'
                name               = 'AllowAzurePortal'
                priority           = 100
                action             = @{ type = 'Allow' }
                rules              = $allowRules
            }
        )
    }
}

Write-Host "Will apply 2 collections, $($allowRules.Count + 1) rules, $($fqdnCount + 1) FQDNs."
if (-not $PSCmdlet.ShouldProcess("$PolicyName/$RuleCollectionGroupName", 'Create or replace rule collection group')) { return }

$apiVersion = '2024-07-01'
$uri = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Network/firewallPolicies/$PolicyName/ruleCollectionGroups/$RuleCollectionGroupName`?api-version=$apiVersion"
$bodyFile = Join-Path ([IO.Path]::GetTempPath()) "fwrules-$([guid]::NewGuid().ToString('N')).json"

try {
    $body | ConvertTo-Json -Depth 12 | Set-Content -Path $bodyFile -Encoding utf8
    Write-Step 'Submitting rule collection group (one request)...'
    Invoke-Az rest --method put --uri $uri --body "@$bodyFile" --output none | Out-Null
}
finally {
    Remove-Item $bodyFile -Force -ErrorAction SilentlyContinue
}

$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
do {
    Start-Sleep -Seconds 15
    $state = (Invoke-Az rest --method get --uri $uri --query properties.provisioningState -o tsv | Select-Object -First 1).Trim()
    Write-Step "Provisioning state: $state"
} while ($state -in 'Updating', 'Creating' -and (Get-Date) -lt $deadline)

if ($state -ne 'Succeeded') { throw "Rule collection group ended in state '$state'. Check the policy in the portal." }
Write-Step 'Done. Rules typically take effect within a few minutes.'
