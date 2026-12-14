---
analysis: A standard rule triggers on a single security tool stop; this hunt correlates
  that stop with machine-speed bursts of processes and network flows, using temporal
  overlap within 10 minutes to distinguish malicious automation from admin tasks.
blind_spots:
- id: missing-endpoint-telemetry
  owner: Endpoint Security Team
  question: whether the host was silenced completely by the AOF
  remediation: Configure alerts for EDR agent health or heartbeat loss.
  requires: EDR heartbeat monitoring or presence of hb_process_activity
  risk: If an agent successfully stops all telemetry, the host will generate zero
    rows and appear clean in this hunt.
  stage: defense-evasion-security-tampering
- id: short-retention-windows
  owner: Infrastructure Team
  question: whether the burst occurred prior to the current lookback
  remediation: Increase retention for high-velocity process and network event surfaces.
  requires: 30 days of hb_process_activity retention
  risk: Machine-speed bursts may happen in minutes; if retention is low, the signal
    is lost before the hunt runs.
  stage: automated-execution-bursts
coverage:
- stage: defense-evasion-security-tampering
  status: covered
  steps:
  - security-tampering-lead
- stage: automated-execution-bursts
  status: covered
  steps:
  - process-execution-bursts
- stage: automated-exfiltration
  status: covered
  steps:
  - outbound-network-spikes
- reason: Belongs to another part of the 'Defending Against Malicious Use of Agentic
    Offensive Frameworks' series.
  stage: exploit-public-facing-application
  status: out_of_scope
- reason: Belongs to another part of the 'Defending Against Malicious Use of Agentic
    Offensive Frameworks' series.
  stage: identity-compromise-access
  status: out_of_scope
- reason: Belongs to another part of the 'Defending Against Malicious Use of Agentic
    Offensive Frameworks' series.
  stage: api-authorization-abuse
  status: out_of_scope
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: promote-to-detection
  justification: Agentic Offensive Frameworks allow attackers to move at speeds that
    manual triage cannot catch; identifying the temporal alignment of tampering and
    machine-speed bursts across three surfaces is necessary to stop automated intrusions.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An intruder is using an agentic offensive framework to perform a high-speed
  intrusion, characterized by security tool disabling followed by machine-speed bursts
  of process and network activity.
labels:
- hunt
- attack.t1562.001
- attack.t1059
- attack.t1041
- credential access
- defense evasion
- execution
- exfiltration
- initial access
name: Automated High-Speed Host Intrusion
parameters:
  excluded_parent_processes:
    default:
    - msiexec.exe
    - ccmexec.exe
    - smss.exe
    description: Common administrative or system processes that generate high-volume
      launches during maintenance.
    from:
      kind: manual
      observed: '2026-11-30'
      ref: false-positive-list
    type: list[path]
  lookback_days:
    default: '14'
    description: Days of history to examine.
    from:
      kind: manual
      observed: '2026-11-30'
      ref: incident-window
    type: number
  network_burst_threshold:
    default: '100'
    description: Number of outbound connections in a 5-minute window to flag a spike.
    from:
      kind: manual
      observed: '2026-11-30'
      ref: baseline-tuning
    type: number
  process_burst_threshold:
    default: '50'
    description: Number of process starts in a 5-minute window to flag as an automated
      burst.
    from:
      kind: manual
      observed: '2026-11-30'
      ref: baseline-tuning
    type: number
  scope_hosts:
    default: []
    description: Optional list of hostnames to focus the hunt on; if empty, the whole
      estate is searched.
    from:
      kind: manual
      observed: '2026-11-30'
      ref: scoping-input
    type: list[host]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks
    gates:
    - dry-run
    - lint
    model: hb_google/gemini-3-flash-preview
rationale: Focus on internet-facing servers and systems with missing security patches.
  Use the scope_hosts parameter to re-run the hunt on specific assets identified by
  the tampering scoping step.
references:
- name: 'CISA Alert: Defending Against Malicious Use of Agentic Offensive Frameworks'
  url: https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks
related:
- hunt: exploit-public-facing-application
  reason: This hunt focuses on post-execution behavior; the initial exploitation stage
    is covered separately.
  relation: out-of-scope-alternative
- hunt: aof-perimeter-exploitation-identity-abuse
  relation: follows
scenario:
  stages:
  - name: Exploitation of Public-Facing Assets
    observables:
    - exploitation of internet-facing assets
    - vulnerabilities in public-facing appliances
    - unusual inbound traffic to web applications
    - 'use of AOF frameworks: ARTEX, Cairn, PentAGI, HexStrike, Cyber Strike AI'
    slug: exploit-public-facing-application
    tactic: initial-access
    techniques:
    - T1190
  - name: Identity Compromise via Legacy Auth
    observables:
    - use of legacy authentication methods
    - sign-ins without phishing-resistant MFA
    - compromise of user identities or service principals
    - phishing attempts leading to credential harvesting
    slug: identity-compromise-access
    tactic: initial-access
    techniques:
    - T1566
    - T1078
  - name: Disabling Security Controls
    observables:
    - disabled security tools
    - tampering with endpoint protection software
    - interruption of centralized logging
    - modifications to security configuration states
    slug: defense-evasion-security-tampering
    tactic: defense-evasion
    techniques:
    - T1562.001
  - name: High-Volume Automated Execution
    observables:
    - high-volume bursts of process activity
    - automated execution of discovery commands
    - rapid succession of API calls or shell commands
    - deviations from baseline system operations
    slug: automated-execution-bursts
    tactic: execution
    techniques:
    - T1059
  - name: API and Credential Abuse
    observables:
    - exposure of secrets or credentials
    - abuse of API authorizations
    - unauthorized access to cloud resources via service principals
    - excessive permissions on public-facing appliance accounts
    slug: api-authorization-abuse
    tactic: credential-access
    techniques:
    - T1552
  - name: Exfiltration over Automated Channels
    observables:
    - outgoing network traffic to external services
    - connections to AOF infrastructure
    - exfiltration of data over C2 channels
    - high-volume data transfers following automated exploitation
    slug: automated-exfiltration
    tactic: exfiltration
    techniques:
    - T1041
  summary: Cyber threat actors are leveraging Agentic Offensive Frameworks (AOFs)
    such as ARTEX and Cairn to automate and accelerate the exploitation of public-facing
    applications and identity systems. These LLM-driven tools enable high-speed intrusions
    characterized by rapid bursts of activity, the disabling of security software,
    and automated data exfiltration.
series:
  index: 2
  slug: defending-against-malicious-use-of-agentic-offensive-frameworks
  title: Defending Against Malicious Use of Agentic Offensive Frameworks
  total: 2
severity: medium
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
  network:
    category: network
    name: Network telemetry
    telemetry:
    - network
tlp: clear
type: investigation
---


# Automated High-Speed Host Intrusion

Agentic Offensive Frameworks (AOFs) like ARTEX and HexStrike automate the exploitation and post-compromise stages at speeds exceeding manual response capabilities. This hunt identifies the specific signature of automated intrusion: the temporal alignment of security control tampering with high-frequency bursts of activity. We first scope to hosts showing signs of endpoint protection tampering. Then, a parallel fan-out identifies anomalies in process execution velocity and outbound network connection frequency. An agent triages these results, looking for overlaps within short 10-minute windows, allowing us to isolate affected assets before the automated agent completes its objective.

## security-tampering-lead
<!-- Endpoint protection tampering events -->
Identify hosts where security controls were disabled or exclusions were added, signaling a possible precursor to automated intrusion.

```sqlite target=endpoint role=scoping params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
expected: Rows indicating that real-time protection or features were disabled. Absence
  of rows suggests no logged tampering events occurred.
reads:
- device_hostname
- event_code
- config_new_value
- config_old_value
- time
silence: evidence_of_absence
source: hb_device_config_state
verified: dry-run
verified_at: '2026-12-01'
~~~
SELECT device_hostname, event_code, config_new_value, config_old_value, time FROM hb_device_config_state WHERE (LOWER(config_new_value) LIKE '%disabled%' OR LOWER(config_new_value) LIKE '%exclusion%' OR event_code IN (5001, 5010, 5012)) AND time >= datetime('now', '-{{lookback_days}} days') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0)
```

## corroborate-bursts
<!-- Corroborate high-speed activity -->
parallel:
- → process-execution-bursts
- → outbound-network-spikes
join: → triage-automation

## process-execution-bursts
<!-- Process execution bursts by host -->
Identify machine-speed execution patterns by counting process launches in 5-minute buckets, excluding common administrative parents.

```sqlite target=endpoint role=detection-candidate params=(lookback_days=lookback_days, scope_hosts=scope_hosts, process_burst_threshold=process_burst_threshold, excluded_parent_processes=excluded_parent_processes)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: Hosts with sudden spikes in process launches. Absence proves no high-volume
  bursts occurred on those hosts within the window.
prevalence:
  by: device_hostname
  key:
  - device_hostname
  rare_below: 3
reads:
- device_hostname
- activity_id
- time
- parent_process_name
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-01'
~~~
SELECT device_hostname, (CAST(strftime('%s', time) AS INTEGER) / 300) AS bucket, COUNT(*) AS launch_count, MIN(time) AS first_launch FROM hb_process_activity WHERE activity_id = 1 AND time >= datetime('now', '-{{lookback_days}} days') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND NOT (instr(',' || '{{excluded_parent_processes}}' || ',', ',' || LOWER(parent_process_name) || ',') > 0) GROUP BY device_hostname, bucket HAVING launch_count > {{process_burst_threshold}}
```

## outbound-network-spikes
<!-- Outbound network connection spikes -->
Find high-volume outbound network activity bucketed by 5-minute intervals to detect automated exfiltration or C2 bursts.

```sqlite target=network role=enrichment params=(lookback_days=lookback_days, scope_hosts=scope_hosts, network_burst_threshold=network_burst_threshold)
~~~yaml
expected: Hosts connecting to external destinations at machine frequency. Silence
  suggests no high-volume outbound spikes were recorded.
reads:
- device_hostname
- dst_endpoint_ip
- direction
- time
silence: not_evidence_of_absence
source: hb_network_connection
verified: dry-run
verified_at: '2026-12-01'
~~~
SELECT device_hostname, dst_endpoint_ip, (CAST(strftime('%s', time) AS INTEGER) / 300) AS bucket, COUNT(*) AS connection_count, MIN(time) AS first_conn FROM hb_network_connection WHERE direction = 'outbound' AND time >= datetime('now', '-{{lookback_days}} days') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) GROUP BY device_hostname, dst_endpoint_ip, bucket HAVING connection_count > {{network_burst_threshold}}
```

## triage-automation
<!-- Evaluate machine-speed intrusion -->
```agent target=hunter
cite: required
context:
- security-tampering-lead
- process-execution-bursts
- outbound-network-spikes
max_iterations: 6
objective: Determine if the concurrency of tampering, process bursts, and network
  spikes on any host represents an Agentic Offensive Framework (AOF) intrusion. Specifically
  identify whether the tampering event in security-tampering-lead occurred within
  +/- 10 minutes of the activity bursts in the parallel steps to distinguish from
  scheduled maintenance.
success_criteria: A per-host verdict of malicious, suspicious, or benign citing specific
  time windows of overlapping activity.
tools:
- endpoint
- network
```

## route-on-verdict
<!-- Route based on verdict -->
if~: "the triage verdict is malicious for at least one host" (confidence: high, judge=hunter)
then: → contain-host
indeterminate: → analyst-review
unavailable: → analyst-review (blind_spot: missing-endpoint-telemetry)
else: → analyst-review

## contain-host
<!-- Isolate host and revoke credentials -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the host from the network and terminate the identified process trees. Revoke any cloud service tokens or managed identities associated with the host.
```
→ analyst-review

## analyst-review
<!-- Forensic review of automation -->
```manual target=analyst
Review the cited tampering events and bursts. Determine if the initial access was through a public exploit or identity compromise. Document the AOF behavior for future tuning.
```
→ close-out

## close-out
<!-- Hunt documentation and tuning -->
```manual target=analyst
Summarize the findings and update the process_burst_threshold if legitimate automation caused false positives. Ensure the process-execution-bursts step is promoted to a rule if it performed with high fidelity.
```
→ end
