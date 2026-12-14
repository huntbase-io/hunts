---
analysis: A single rule on actor IPs is insufficient due to frequent rotation. This
  hunt contextually links the presence of rare OT-interfacing modules with identity
  leaks from the actor's infrastructure and the network exposure that enables the
  campaign.
blind_spots:
- id: no-network-visibility
  question: whether unmanaged PLCs were scanned from the internet
  requires: inbound flow logs to OT subnets
  risk: Legacy OT hardware without endpoint agents will only be visible in flow logs
    or network-layer sensors; silence on hb_network_connection does not prove absence
    of scanning on unmanaged segments.
  stage: initial-access-exposed-ot
- id: no-module-visibility
  question: whether industrial middleware was loaded by a specific process
  requires: hb_module_activity on engineering workstations
  risk: If module loading is not monitored on the workstation, an adversary using
    legitimate software to push malicious logic will leave no software footprint here.
  stage: ot-logic-manipulation
coverage:
- stage: initial-access-exposed-ot
  status: covered
  steps:
  - inbound-ot-port-leads
- stage: remote-access-engineering-workstations
  status: covered
  steps:
  - rdp-identity-check
- stage: ot-logic-manipulation
  status: covered
  steps:
  - middleware-prevalence
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: keep-as-periodic-hunt
  justification: The targeting of water and energy critical infrastructure by CyberAv3ngers
    poses a direct risk of physical safety impact; detecting the exposure and manipulation
    of OT logic is a critical safety control.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An adversary interacts with internet-exposed industrial control systems
  using legitimate engineering workstation software to manipulate process logic, identified
  via inbound connections from actor-controlled infrastructure followed by rare middleware
  usage and RDP sessions leaking known hostnames.
labels:
- hunt
- attack.t0883
- attack.t1021.001
- attack.t1190
- attack.t1566
- impact
- initial access
- lateral movement
name: Industrial Control System Exposure and Interference
parameters:
  actor_hostnames:
    default:
    - DESKTOP-BOE5MUC
    - WIN-UIFT12B70G4
    - WIN-BB892MB2CEH
    description: Known hostnames associated with actor infrastructure.
    from:
      kind: article
      observed: '2026-11-30'
      ref: unit42-cyberav3ngers-2026
    type: list[string]
  actor_ips:
    default:
    - 88.80.150.200
    - 185.225.17.225
    - 185.82.73.161
    - 185.82.73.162
    - 185.82.73.164
    - 185.82.73.175
    - 141.11.164.153
    description: Known TGR-STA-1128 infrastructure IPs.
    from:
      kind: article
      observed: '2026-11-30'
      ref: unit42-cyberav3ngers-2026
    type: list[ip]
  lookback_days:
    default: '14'
    description: Days of history to examine.
    from:
      kind: manual
      observed: '2026-11-30'
      ref: standard-lookback
    type: number
  scope_hosts:
    default: []
    description: Optional list of hosts to narrow corroboration to; typically populated
      from the lead query findings.
    from:
      kind: manual
      observed: '2026-11-30'
      ref: analyst-scoping
    type: list[host]
  target_ports:
    default:
    - '44818'
    - '4840'
    - '1801'
    - '8082'
    description: OT ports and middleware ports (EtherNet/IP, OPC-UA, MSMQ, .NET Remoting).
    from:
      kind: article
      observed: '2026-11-30'
      ref: unit42-cyberav3ngers-2026
    type: list[string]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/
    gates:
    - dry-run
    - lint
    - critic
    model: hb_google/gemini-3-flash-preview
rationale: Focus on subnets containing HMIs, SCADA gateways, and engineering workstations.
  Ensure the lookback covers the 11-week assembly period mentioned in the research
  if baseline anomalies are suspected.
references:
- name: "Unit 42 \u2014 The Evolution of CyberAv3ngers Water and Wastewater Systems\
    \ Targeting"
  url: https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/
related:
- hunt: ot-protocol-anomaly-detection
  reason: Deep packet inspection (DPI) of EtherNet/IP and OPC-UA payloads is required
    to see the specific AOI modifications, which endpoint surfaces cannot observe.
  relation: out-of-scope-alternative
scenario:
  stages:
  - name: Targeting Exposed Industrial Controls
    observables:
    - Scanning for port 44818 (EtherNet/IP/CIP)
    - Scanning for port 4840 (OPC-UA)
    - Traffic from BelCloud AS44901 (88.80.150.0/24)
    - Traffic from MivoCloud AS39798 (185.225.17.225)
    - Traffic from CDNEXT AS212238 (141.11.164.153)
    slug: initial-access-exposed-ot
    tactic: initial-access
    techniques:
    - T0883
    - T1190
  - name: Remote Access to Engineering Infrastructure
    observables:
    - RDP sessions on port 3389 or port 43589
    - Hostname DESKTOP-BOE5MUC
    - Hostname WIN-UIFT12B70G4
    - Hostname WIN-BB892MB2CEH
    - RDP certificate SHA256 6641e154aeabb9bd9a19ac385a90233c177541635f8c1d873365f434c580d4aa
    - RDP certificate SHA256 8a4dda1f502269be2d2c21ad97fdbe732a8bb17936c04eb75ed680c553178529
    - Russian-language RDP lock screen interface
    slug: remote-access-engineering-workstations
    tactic: lateral-movement
    techniques:
    - T1021.001
  - name: ICS Logic and HMI Manipulation
    observables:
    - MSMQ listener activity on TCP port 1801
    - NET Remoting endpoints on TCP port 8082
    - Modification of Add-On Instructions (AOIs) in project files
    - Extraction of PLC project files
    - Manipulation of HMI and SCADA display values
    slug: ot-logic-manipulation
    tactic: impact
    techniques:
    - T0883
  summary: CyberAv3ngers (TGR-STA-1128) targets internet-exposed industrial control
    systems (ICS) in water and energy sectors by scanning for open PLC ports and engineering
    workstations. The actors leverage legitimate industrial protocols and software
    suites to modify control logic, manipulate HMI displays, and degrade safety mechanisms.
    This campaign relies on infrastructure leased from European VPS providers to conduct
    methodical, multi-vendor OT manipulation.
severity: high
targets:
  analyst:
    name: Tier-2 analyst
    role: analyst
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
  network:
    category: network
    name: Network telemetry
    telemetry:
    - network
tlp: clear
type: investigation
---


# Industrial Control System Exposure and Interference

This hunt targets the CyberAv3ngers campaign against water, wastewater, and energy critical infrastructure. The group relies on internet-exposed PLCs and engineering workstations, using legitimate protocols like EtherNet/IP (CIP) and OPC-UA. The hunt uses a gated flow: a network lead query identifies suspicious inbound traffic, which triggers a fan-out of queries to find rare industrial middleware usage (MSMQ, .NET Remoting) and RDP sessions originating from hostnames identified in the actor's infrastructure. An agent weighs these patterns to determine if an intrusion is active.

## inbound-ot-port-leads
<!-- Inbound OT protocol connections -->
The query identifies potential internet exposure or direct interaction with OT assets by looking for inbound traffic on industrial protocols or from known actor infrastructure.

```sqlite target=network role=scoping params=(lookback_days=lookback_days, actor_ips=actor_ips, target_ports=target_ports)
~~~yaml
expected: Silence indicates no such connections were logged.
reads:
- device_hostname
- src_endpoint_ip
- dst_endpoint_port
- direction
- time
silence: evidence_of_absence
source: hb_network_connection
verified: dry-run
verified_at: '2026-12-01'
~~~
SELECT device_hostname, src_endpoint_ip, dst_endpoint_port, direction, time FROM hb_network_connection WHERE direction = 'inbound' AND (instr(',' || '{{actor_ips}}' || ',', ',' || src_endpoint_ip || ',') > 0 OR instr(',' || '{{target_ports}}' || ',', ',' || CAST(dst_endpoint_port AS TEXT) || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## evaluate-lead-suspicions
<!-- Evaluate lead suspiciousness -->
```agent target=hunter
cite: required
context:
- inbound-ot-port-leads
max_iterations: 3
objective: Review the inbound connections to OT ports and actor IPs; determine which
  hosts warrant full investigation.
success_criteria: A verdict for each host citing the source IP and target port.
tools:
- endpoint
- identity
- network
```

## gate-on-suspicion
<!-- Gate on suspicion -->
if~: "the evaluate-lead-suspicions verdict is malicious or suspicious for at least one host" (confidence: high, judge=hunter)
then: → corroboration-fan-out
indeterminate: → analyst-forensic-review
unavailable: → analyst-forensic-review (blind_spot: no-network-visibility)
else: → close-out-report

## corroboration-fan-out
<!-- Corroboration fan-out -->
parallel:
- → middleware-prevalence
- → rdp-identity-check
join: → triage-final-verdict

## middleware-prevalence
<!-- Rare industrial middleware usage -->
The query finds rare processes loading MSMQ or .NET Remoting modules, which the adversary uses to interface with OT hardware.

```sqlite target=endpoint role=baseline params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: A stack-count showing one-off or rare occurrences of industrial middleware
  loading. Silence on standard workstations is expected.
prevalence:
  by: device_hostname
  key:
  - process_name
  - module_path
  rare_below: 5
reads:
- device_hostname
- process_name
- module_path
- time
silence: not_evidence_of_absence
source: hb_module_activity
verified: dry-run
verified_at: '2026-12-01'
~~~
SELECT process_name, module_path, COUNT(DISTINCT device_hostname) AS host_count, MIN(time) AS first_seen FROM hb_module_activity WHERE (LOWER(module_path) LIKE '%mqoa.dll' OR LOWER(module_path) LIKE '%system.runtime.remoting.dll') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY process_name, module_path HAVING host_count <= 5 ORDER BY host_count ASC
```

## rdp-identity-check
<!-- RDP sessions from actor hostnames -->
The query finds RDP connections that leak workstation hostnames identified in the CyberAv3ngers infrastructure.

```sqlite target=identity role=enrichment params=(lookback_days=lookback_days, actor_hostnames=actor_hostnames, scope_hosts=scope_hosts)
~~~yaml
expected: Rows linking a local host to a remote logon using a specific actor workstation
  name. Silence is expected in benign environments.
reads:
- device_hostname
- actor_user_name
- src_endpoint_hostname
- src_endpoint_ip
- logon_type
- time
silence: not_evidence_of_absence
source: hb_auth_signin
verified: dry-run
verified_at: '2026-12-01'
~~~
SELECT device_hostname, actor_user_name, src_endpoint_hostname, src_endpoint_ip, logon_type, time FROM hb_auth_signin WHERE (logon_type_id = 10 OR logon_type = 'Remote Interactive') AND instr(',' || LOWER('{{actor_hostnames}}') || ',', ',' || LOWER(src_endpoint_hostname) || ',') > 0 AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## triage-final-verdict
<!-- Triage final verdict -->
```agent target=hunter
cite: required
context:
- evaluate-lead-suspicions
- middleware-prevalence
- rdp-identity-check
max_iterations: 6
objective: Determine if the combination of OT port connections, rare middleware activity,
  and RDP identities indicates a confirmed industrial control intrusion.
success_criteria: A verdict of malicious | suspicious | benign per host, citing network
  IPs, module paths, and RDP hostnames.
tools:
- endpoint
- identity
- network
```

## route-on-verdict
<!-- Route on verdict -->
if~: "the triage-final-verdict is malicious for at least one host, indicating confirmed OT protocol activity and RDP corroboration" (confidence: high, judge=hunter)
then: → isolate-host
indeterminate: → analyst-forensic-review
unavailable: → analyst-forensic-review (blind_spot: no-module-visibility)
else: → close-out-report

## isolate-host
<!-- Isolate host -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the host from the network. Revoke any active RDP sessions and notify the OT safety team for physical process verification.
```
→ analyst-forensic-review

## analyst-forensic-review
<!-- Analyst forensic review -->
```manual target=analyst
Examine the isolated host for modifications to industrial project files or Add-On Instructions (AOIs). Review the PLC logs for unauthorized changes to control logic or alarm suppression.
```
→ close-out-report

## close-out-report
<!-- Close out report -->
```manual target=analyst
Record the hunt results. If traffic was deemed benign, document the authorized engineering workstations to prevent future false positives.
```
→ end
