# Foundry private networking checks

Three PowerShell scripts for an Azure AI landing zone with public network access disabled, where Foundry agents call MCP tools hosted in Azure Functions that sit in a separate VNet.

Throughout this README, **landing zone** means the environment deployed from the [Azure/bicep-ptn-aiml-landing-zone template using the standalone runbook's 4.2 Zero Trust deployment method](https://github.com/Azure/bicep-ptn-aiml-landing-zone/blob/main/docs/runbook-standalone.md). References to the landing zone VNet, subnets, firewall policy and private DNS describe that deployment's private networking side, separate from the function apps VNet.

The setup they assume:

- A landing zone VNet with a jumpbox subnet, a Foundry agent subnet, and an Azure Firewall that all outbound traffic goes through.
- A second VNet that holds the function apps. The apps only have private endpoints.
- The two VNets in the same region, with non-overlapping address ranges.

You need Azure CLI, a logged-in session, and network write access in both resource groups. Run each script with `-WhatIf` first. Rerunning is safe.

The scripts take your resource group names as parameters. This README uses `<landing-zone-rg>`, `<function-rg>` and `<subscription-id>` as placeholders.

## Add-PortalFirewallRules.ps1

Adds a `JumpboxAzurePortal` rule group to the landing zone firewall policy so the jumpbox can open the Azure portal and the Foundry portal.

In this 4.2 Zero Trust deployment, the landing zone sends all outbound traffic through Azure Firewall, and the stock rules only cover bootstrap tooling. Without these, the portals won't load.

The group has a deny rule for `*.cloudapp.azure.com` (anyone can register those names, so they shouldn't be reachable) with the lower priority number, so it's checked first. Then come the allow rules, HTTP and HTTPS from the jumpbox subnet only: Microsoft's published portal URL list, a Foundry list assembled from what the portal calls (Microsoft doesn't publish a full one), and wildcards for `*.azure.com`, `*.azure.net` and `*.microsoft.com` so individual blades don't break.

It's a separate group, so redeploying the landing zone template won't wipe it. The whole group goes up in one request, which keeps the run to a few minutes.

```powershell
.\Add-PortalFirewallRules.ps1 -ResourceGroup <landing-zone-rg> -SubscriptionId <subscription-id> -WhatIf
```

If a page still fails, check which names the firewall is denying (the `AZFWApplicationRule` log, `Action == "Deny"`) and add them to the script. If nothing is denied, look at DNS or the browser instead.

## Connect-FunctionVnetViaFirewall.ps1

Peers the function VNet with the landing zone VNet and sends traffic between them through the firewall.

Foundry agents need to call the MCP tools in the function apps. Those apps only have private endpoints, and plain peering would let the VNets talk directly and skip the firewall.

In order, it:

1. Peers the VNets both ways.
2. Adds routes on each side that send the other VNet's range to the firewall, overriding the peering's direct route.
3. Turns on network policies for the function private endpoint subnet so routes and NSGs apply there.
4. Links `privatelink.azurewebsites.net` to the landing zone VNet so agents resolve function names to private IPs.
5. Sets the firewall policy to SNAT everything, so replies come back through the firewall. That covers the whole firewall, not just this path. `-SkipSnat` turns it off.
6. Creates an `EastWestFunctions` rule group allowing TCP 443 from the agent subnet and jumpbox to the function private endpoints.
7. Adds an NSG rule on the function private endpoint subnet to let that traffic in.

Add `-AllowFunctionsToFoundry` if the functions also call Foundry. It adds the reverse firewall rule and links the Foundry DNS zones to the function VNet.

Networking isn't enough on its own. If the function apps require a function key, the Foundry MCP tool has to send it. See [Connect the MCP tool to a function app](#connect-the-mcp-tool-to-a-function-app).

```powershell
.\Connect-FunctionVnetViaFirewall.ps1 -LandingZoneResourceGroup <landing-zone-rg> -FunctionResourceGroup <function-rg> -SubscriptionId <subscription-id> -WhatIf
```

To check it, run these from the jumpbox:

```powershell
Resolve-DnsName <function-app>.azurewebsites.net   # should return an address in the function private endpoint subnet
Test-NetConnection <that-address> -Port 443
```

Then look for allow entries in the firewall's `AZFWNetworkRule` log.

## Agents tab won't load in Foundry

If the Foundry portal opens from the jumpbox but the Agents tab is empty or errors out with public network access disabled, it's usually one of three things.

> [!IMPORTANT]
> **DNS for the project endpoint.** The Agents tab calls `<account>.services.ai.azure.com`, not just the older `cognitiveservices` and `openai` names. If `privatelink.services.ai.azure.com` is missing, or linked to the wrong VNet, that name resolves to a public IP and the call fails with a 403 because public access is off. Hub-managed DNS and custom DNS servers are the usual place this goes wrong. A landing zone that deploys its own DNS creates and links the zone, so this mostly bites environments that bring their own DNS. The firewall script doesn't help here.

> [!IMPORTANT]
> **Egress blocked by a firewall or proxy.** The Agents tab calls more hosts than the Foundry home page: `ai.azure.com`, `*.ml.azure.com`, `*.api.azureml.ms`, `management.azure.com`, Graph and the Front Door and CDN hosts. A narrow allowlist lets the page load and then breaks the data calls. `Add-PortalFirewallRules.ps1` covers these hosts.

> [!IMPORTANT]
> **Chrome/Edge Local Network Access (LNA) blocking the call.** The Agents tab's own API call goes straight from the browser to `<account>.services.ai.azure.com`, which resolves to a private IP. Chromium's Local Network Access feature blocks a page served from a public origin (`ai.azure.com`) from fetching a private/local address unless the user grants permission or an admin pre-approves it, and aborts the request before it's even sent — DNS, firewall, RBAC and the account itself can all be completely fine and this still fails. The browser console shows `blocked by CORS policy: Permission was denied for this request to access the local address space`, and the Network tab shows the request with no response at all (not a clean status code). This is a per-browser, per-device setting, not an Azure or network config issue, so it can affect one jumpbox/browser and not another even with an otherwise identical deployment. Confirm by calling the same URL with a bearer token outside the browser (`Invoke-WebRequest`/`curl`) — if that succeeds while the browser fails, this is it. Fix per-user by allowing `https://ai.azure.com` at `edge://settings/content/localNetworkAccess` (or the Chrome equivalent), or at fleet scale with the `LocalNetworkAccessAllowedForUrls` enterprise policy (`HKLM\SOFTWARE\Policies\Microsoft\Edge\LocalNetworkAccessAllowedForUrls`, or the matching Chrome policy under `HKLM\SOFTWARE\Policies\Google\Chrome`) listing `https://ai.azure.com` and `[*.]ai.azure.com`.

To tell which one you have, open the Agents tab with the browser dev tools Network and Console tabs running. For each failed host, run `Resolve-DnsName <host>` and `Test-NetConnection <host> -Port 443` from the jumpbox. Also resolve the account's `services.ai`, `cognitiveservices` and `openai` names.

- A public IP and a 403 saying public access is disabled points to DNS.
- A private IP that works, with other hosts timing out, points to egress. Confirm in the firewall's `AZFWApplicationRule` log.
- Everything connects but you get 401 or 403 means RBAC. The user needs a data-plane role such as Azure AI User on the project.
- DNS, egress and RBAC all check out, the request shows no response at all in the Network tab, and the Console tab shows a CORS error mentioning the local address space, means LNA. A same-URL call with a bearer token outside the browser will succeed where the browser fails.

## Connect the MCP tool to a function app

If the function app's HTTP auth level is `FUNCTION`, every request needs a function key. If you add the MCP tool in Foundry as unauthenticated, the function returns a 401 and the agent reports "A user error occurred while executing a tool call."

In the Foundry portal, add the tool with key-based authentication:

| Field | Value |
| --- | --- |
| Endpoint | `https://<function-app>.azurewebsites.net/api/mcp` |
| Credential name | `x-functions-key` |
| Credential value | the function key |

Get the key with:

```powershell
az functionapp keys list -g <function-rg> -n <function-app> --query functionKeys.default -o tsv
```

Use the function key, not the master key. Foundry caches connection credentials for about two minutes, so wait after saving and test in a new chat. Anyone with access to the project can read a key stored in its connection, so treat it as a shared secret and rotate it if it leaks.

Before blaming Foundry, call the function from the jumpbox to prove the app and key work:

```powershell
Invoke-RestMethod -Method Post -Uri https://<function-app>.azurewebsites.net/api/mcp `
  -Headers @{ 'x-functions-key' = '<key>'; Accept = 'application/json, text/event-stream' } `
  -ContentType 'application/json' -Body '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

If that works but the agent still fails, check the firewall's `AZFWNetworkRule` log for traffic from the agent subnet to the function private endpoint subnet on 443. No entries means the call isn't starting in your VNet.

Foundry's documented private MCP path is a server on Azure Container Apps with internal ingress. A function app behind a private endpoint isn't a documented target, so if the call never leaves the agent subnet, that's a likely reason.

## A function's own outbound call fails (NTP, Atlassian, anything else it reaches out to)

Everything above gets the agent's call to the function app working. It doesn't cover what the function itself calls outbound once it's running.

If `vnetRouteAllEnabled` is set on the function app, all of its outbound traffic goes through the landing zone firewall, not just the response back to Foundry. Anything the function's own code reaches out to — a third-party API, an NTP server, Atlassian, anything that isn't Azure Storage over a private endpoint — needs its own firewall rule, or it fails on the firewall's side and the agent just gets back whatever the function's error handling returns.

```powershell
az functionapp config show -g <function-rg> -n <function-app> --query "vnetRouteAllEnabled"
```

If it's `false`, that outbound traffic skips the VNet (and the firewall) entirely and goes straight out the function's own public path, so it can work in one environment and silently fail in another with nothing else different.

The failure rarely looks like a network problem. A Time function's NTP client (UDP/123, not HTTPS) timed out after exactly its 3-second socket timeout and returned "time service timed out" as a successful tool call — Foundry, the agent, and the function logs all showed success, because the HTTP/MCP call genuinely did succeed. The firewall drop only showed up as the function's own caught exception text.

The fix depends on the protocol:

- **HTTPS to a specific host** (Jira, Confluence, any REST API): an Application Rule with the FQDN, same approach as `Add-PortalFirewallRules.ps1`.
- **Anything else** (NTP over UDP/123 is the one we've hit): a Network Rule by IP/port/protocol, since Application Rules only do HTTP/HTTPS/MSSQL.

```powershell
az network firewall policy rule-collection-group collection add-filter-collection `
  -g <landing-zone-rg> --policy-name <policy> --rule-collection-group-name EastWestFunctions `
  --name <rule-collection-name> --collection-priority <next-free-priority> --action Allow `
  --rule-name <rule-name> --rule-type NetworkRule --ip-protocols UDP `
  --source-addresses <function-outbound-subnet-cidr> --destination-addresses "0.0.0.0/0" --destination-ports 123
```

Swap in `--rule-type ApplicationRule --protocols Https=443 --target-fqdns <host>` for an HTTPS dependency instead.

Neither script here checks for this. They cover the agent-to-function path and the portal/DNS side; a function's own outbound dependencies are on you to find, per function.

## Test-FoundryFunctionNetworking.ps1

Checks an environment against everything the two scripts above set up, so you can compare it with a known-good reference. It's read-only unless you add `-Fix`.

It judges what is in effect, not whether our rule groups exist by name. An environment that reached the same result another way still passes. It reads the expected FQDN list from `Add-PortalFirewallRules.ps1`, so keep the three scripts in one folder.

It checks:

- Portal egress: each FQDN from the portal script is allowed from the jumpbox subnet by some rule, plus the `*.cloudapp.azure.com` deny.
- Foundry DNS: the `services.ai`, `cognitiveservices` and `openai` private zones exist and are linked to the landing zone VNet.
- Peering, routes through the firewall, private endpoint network policies, function DNS link, SNAT, the firewall network rule and the NSG. These run only if you pass `-FunctionResourceGroup`.

Each check reports PASS, FAIL, WARN or INFO, and the script exits 1 if anything failed.

```powershell
# Read-only check
.\Test-FoundryFunctionNetworking.ps1 -LandingZoneResourceGroup <landing-zone-rg> -FunctionResourceGroup <function-rg> -SubscriptionId <subscription-id> -ReportPath .\report.md

# Preview what the fix would change, then apply it
.\Test-FoundryFunctionNetworking.ps1 -LandingZoneResourceGroup <landing-zone-rg> -FunctionResourceGroup <function-rg> -SubscriptionId <subscription-id> -Fix -WhatIf
.\Test-FoundryFunctionNetworking.ps1 -LandingZoneResourceGroup <landing-zone-rg> -FunctionResourceGroup <function-rg> -SubscriptionId <subscription-id> -Fix
```

`-Fix` runs the two scripts above for whichever areas failed, then checks again. The defaults assume `agent-subnet`, `jumpbox-subnet`, `pe-subnet` and `snet-private-endpoints`. If your names differ, pass them as parameters. Add `-FunctionAppName <app>` on the jumpbox to include a DNS and port 443 test.

`-Fix` replaces the `JumpboxAzurePortal` and `EastWestFunctions` rule groups if they already exist, so always preview with `-WhatIf` and check the source subnet it prints.

It can't check that the Foundry MCP tool sends the function key, so the output includes a reminder. Missing FQDNs outside the portal sign-in and framework lists show as warnings, since the full list is best effort.

## Gotchas

- `az` can be slow when many Azure CLI extensions are installed, and a dry run of the second script can take a few minutes.
- Your default subscription may be the wrong one, so pass `-SubscriptionId` every time.
- If NSG priority 300 is taken on the function private endpoint NSG, the second script fails at the last step. Rerun with `-NsgRulePriority` set to a free number.
- Both scripts only change networking. They leave the function apps, Foundry and storage settings alone.

## License

MIT. See [LICENSE](LICENSE). The scripts change firewall, routing and DNS settings, so use them at your own risk and preview every change with `-WhatIf`.
