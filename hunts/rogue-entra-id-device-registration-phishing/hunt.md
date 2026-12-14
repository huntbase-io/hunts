---
analysis: A static rule on 'MH-' devices can be bypassed by changing the prefix; the
  hunt pivots to correlate the outdated build version, the specific phished sign-in
  interrupt (50199), and stack-counted user agents to confirm an intrusion.
blind_spots:
- id: missing-entra-logs
  question: whether a device registration occurred and which error codes were generated
  requires: Azure AD / Entra ID Diagnostic Settings (AuditLogs and SignInLogs)
  risk: Without diagnostic settings delivering logs to the hunt platform, rogue registrations
    and phished sign-in codes (50199) are invisible.
  stage: rogue-device-registration
- id: residential-proxy-noise
  question: whether a residential proxy was used for the initial phish
  requires: Advanced IP intelligence on hb_auth_signin
  risk: The hunt relies on status_code 50199 because residential proxies blend in
    with legitimate traffic; absence of IP intelligence makes this signal more critical.
  stage: device-code-phishing-initial-access
coverage:
- stage: device-code-phishing-initial-access
  status: covered
  steps:
  - phishing-sign-ins
- stage: rogue-device-registration
  status: covered
  steps:
  - lead-query
- stage: resource-access-via-prt
  status: covered
  steps:
  - rare-user-agents
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: promote-to-detection
  justification: Rogue device registration via device-code phishing provides persistent
    access that survives standard password resets. Detecting this stealthy persistence
    is a high-value security outcome for M365 tenants.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An attacker has phished a victim using the device code flow to register
  a rogue Windows device, obtaining a Primary Refresh Token that facilitates persistent
  access to Microsoft 365 resources regardless of password resets.
labels:
- hunt
- attack.t1566
- attack.t1078.004
- attack.t1528
- attack.t1098.005
- attack.t1550.001
- collection
- initial access
- persistence
- azure-ad
name: Rogue Entra ID Device Registration and Phishing
parameters:
  attacker_ips:
    default:
    - 181.214.147.42
    - 92.62.251.249
    - 37.252.11.196
    - 146.103.38.149
    - 193.109.193.166
    description: Datacenter IPs used for scripted sign-ins.
    from:
      kind: article
      observed: '2026-12-03'
      ref: https://www.huntress.com/blog/device-code-phishing-m365-registrations
    type: list[ip]
  attacker_uas:
    default:
    - python-requests/2.32.5
    - python-requests/2.34.2
    description: User agents used by the attacker script for token redemption.
    from:
      kind: article
      observed: '2026-12-03'
      ref: https://www.huntress.com/blog/device-code-phishing-m365-registrations
    type: list[string]
  lookback_days:
    default: '14'
    description: Days of history to examine.
    type: number
  rogue_build:
    default: 10.0.19041.928
    description: The default Windows build version reported by the ROADtools framework.
    from:
      kind: article
      observed: '2026-12-03'
      ref: https://www.huntress.com/blog/device-code-phishing-m365-registrations
    type: string
  scope_hosts:
    default: []
    description: Target device names from the lead query to scope subsequent analysis.
    type: list[host]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://www.huntress.com/blog/device-code-phishing-m365-registrations
    gates:
    - dry-run
    - lint
    - critic
    model: hb_google/gemini-3-flash-preview
rationale: Start with the Entra ID device inventory. If rogue devices are identified,
  use their display_name as the scope_hosts parameter for the subsequent sign-in and
  API analysis.
references:
- name: "Huntress \u2014 M365 Device Code Phishing Campaign Leads to Hundreds of Rogue\
    \ Entra ID Registrations"
  url: https://www.huntress.com/blog/device-code-phishing-m365-registrations
related:
- hunt: m365-token-theft-aitm
  reason: Token theft via Adversary-in-the-Middle proxies is a different persistence
    mechanism that does not involve device registration.
  relation: out-of-scope-alternative
scenario:
  stages:
  - name: Device Code Phishing Sign-in
    observables:
    - AADSTS50199
    - Microsoft Authentication Broker
    - residential proxy IPs
    - callback proxy activity
    slug: device-code-phishing-initial-access
    tactic: initial-access
    techniques:
    - T1566
    - T1078.004
    - T1528
  - name: Rogue Entra ID Device Registration
    observables:
    - MH-
    - 10.0.19041.928
    - python-requests/2.32.5
    - python-requests/2.34.2
    - ROADtools
    slug: rogue-device-registration
    tactic: persistence
    techniques:
    - T1098.005
    - T1078.004
  - name: M365 Resource Access
    observables:
    - OneDrive
    - SharePoint
    - Exchange
    - Azure Active Directory
    slug: resource-access-via-prt
    tactic: collection
    techniques:
    - T1550.001
    - T1071
  summary: A device code phishing campaign uses Adobe-themed lures to trick users
    into authorizing sessions for the Microsoft Authentication Broker. Attackers use
    ROADtools to register rogue Entra ID-joined devices (identifiable by 'MH-' prefixes
    and build 10.0.19041.928), obtaining Primary Refresh Tokens that survive password
    resets and grant persistent access to M365 resources.
severity: high
targets:
  analyst:
    name: Tier-2 analyst
    role: analyst
  azure-ad:
    category: siem
    huntbase:
      product: azure-ad
    name: azure_ad
  endpoint:
    category: endpoint
    name: Endpoint telemetry (hb_ surfaces)
    telemetry:
    - endpoint
  hunter:
    agent: true
    name: Hunt agent
  identity:
    category: identity
    name: Identity / sign-in telemetry
    telemetry:
    - identity
tlp: clear
type: investigation
---


# Rogue Entra ID Device Registration and Phishing

This hunt targets an active campaign where threat actors use the ROADtools framework to register devices with a specific outdated build (10.0.19041.928) and a naming convention starting with MH-. The hunt starts by identifying these rogue devices in the Entra ID inventory, then gates expensive log analysis on their presence. If found, it examines authentication logs for phished session markers (AADSTS50199) and residential proxy IP signatures, alongside cloud API logs for unauthorized resource access and rare user agent strings.

## lead-query
<!-- Identify Rogue Entra ID Device Registrations -->
Identify devices registered with the MH- naming pattern and the specific ROADtools build version.

```sqlite target=azure-ad role=detection-candidate params=(rogue_build=rogue_build)
~~~yaml
expected: A list of devices that match the campaign's fingerprints. Most legitimate,
  patched devices will not report build 10.0.19041.928 in 2026.
reads:
- device_id
- display_name
- id
- operating_system_version
- tenant_id
silence: evidence_of_absence
source: azuread_device
verified: dry-run
verified_at: '2026-12-04'
~~~
SELECT display_name, operating_system_version, device_id, id, tenant_id FROM azuread_device WHERE LOWER(display_name) LIKE 'mh-%' OR operating_system_version = '{{rogue_build}}'
```

## gate-agent
<!-- Assess Rogue Device Presence -->
```agent target=hunter
cite: required
context:
- lead-query
max_iterations: 3
objective: Determine if any devices returned in the lead query match the rogue registration
  pattern described in the article.
success_criteria: A verdict of rogue_found | rogue_not_found.
tools:
- azure-ad
- endpoint
- identity
```

## gate-decision
<!-- Gate Decision -->
if~: "the gate-agent verdict confirms at least one rogue device registration pattern is present" (confidence: high, judge=hunter)
then: → corroborate-evidence
indeterminate: → analyst-review
unavailable: → analyst-review (blind_spot: missing-entra-logs)
else: → close-out

## corroborate-evidence
<!-- Corroborate Phishing and Activity -->
parallel:
- → phishing-sign-ins
- → rare-user-agents
join: → final-triage

## phishing-sign-ins
<!-- Search for Phished Sign-ins -->
Locate sign-ins involving the CMSI interrupt (50199), attacker IPs, or Python user agents, scoped to suspect devices.

```sqlite target=identity role=triage params=(attacker_ips=attacker_ips, attacker_uas=attacker_uas, scope_hosts=scope_hosts, lookback_days=lookback_days)
~~~yaml
expected: Sign-ins from suspicious user agents or IPs, especially those matching the
  AADSTS50199 interrupt code on accounts that recently registered a rogue device.
reads:
- actor_user_name
- device_hostname
- src_endpoint_ip
- status_code
- time
- user_agent
silence: not_evidence_of_absence
source: hb_auth_signin
verified: dry-run
verified_at: '2026-12-04'
~~~
SELECT actor_user_name, src_endpoint_ip, user_agent, status_code, device_hostname, time FROM hb_auth_signin WHERE (status_code = '50199' OR instr(',' || '{{attacker_ips}}' || ',', ',' || src_endpoint_ip || ',') > 0 OR instr(',' || '{{attacker_uas}}' || ',', ',' || user_agent || ',') > 0) AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## rare-user-agents
<!-- Identify Rare M365 User Agents -->
Stack-count user agents to find outliers that may indicate scripted attacker access to resources.

```sqlite target=endpoint role=baseline params=(lookback_days=lookback_days)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: User agents used by very few users; automated scripts like python-requests
  or ROADtools will stand out from standard browser and Office agents.
prevalence:
  by: actor_user_name
  key:
  - user_agent
  rare_below: 3
reads:
- actor_user_name
- provider
- time
- user_agent
silence: not_evidence_of_absence
source: hb_cloud_api_activity
verified: dry-run
verified_at: '2026-12-04'
~~~
SELECT user_agent, COUNT(DISTINCT actor_user_name) AS user_count, COUNT(*) AS call_count, MIN(time) AS first_seen FROM hb_cloud_api_activity WHERE provider = 'm365' AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY user_agent HAVING user_count <= 2 ORDER BY user_count ASC
```

## final-triage
<!-- Correlate Unified Evidence -->
```agent target=hunter
cite: required
context:
- lead-query
- gate-agent
- phishing-sign-ins
- rare-user-agents
max_iterations: 6
objective: Determine if a device code phishing compromise has occurred by correlating
  the presence of the MH- device, phished sign-in markers, and rare user agent activity.
success_criteria: A verdict of malicious | suspicious | benign citing specific rows
  across the surfaces.
tools:
- azure-ad
- endpoint
- identity
```

## route-final
<!-- Route Final Verdict -->
if~: "the final-triage verdict is malicious for at least one account" (confidence: high, judge=hunter)
then: → contain-identity
indeterminate: → analyst-review
unavailable: → analyst-review (blind_spot: missing-entra-logs)
else: → close-out

## contain-identity
<!-- Revoke Sessions and Delete Rogue Device -->
```action target=identity
~~~yaml
approval: required
~~~
Delete the rogue MH- device from Entra ID and revoke all active sessions for the affected account. A password reset alone will not invalidate the PRT on a registered device.
```
→ analyst-review

## analyst-review
<!-- Review Access and Finalize -->
```manual target=analyst
Review the rows cited in the final triage. Determine if SharePoint or OneDrive files were exfiltrated. Record any new attacker IPs observed for blocklisting.
```
→ close-out

## close-out
<!-- Close and Record Findings -->
```manual target=analyst
Record whether the hunt was positive. If rogue devices were removed, verify their absence in the device directory. Schedule a re-run for next month.
```
→ end
