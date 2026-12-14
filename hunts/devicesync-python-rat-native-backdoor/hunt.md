---
analysis: A static rule on python.exe is too noisy for most fleets. This hunt pivots
  from a lead based on non-standard ProgramData execution paths to a multi-surface
  correlation of WebSocket network traffic patterns and fleet-wide prevalence of native
  binaries.
blind_spots:
- id: no-ssl-inspection
  question: whether the transport truly remains unencrypted as reported
  requires: Network proxy with SSL/TLS inspection
  risk: If the threat actor enables TLS for C2 communication, port-based detection
    of WebSocket traffic may fail if it blends with HTTPS traffic on port 443.
  stage: python-rat-c2
- id: ephemeral-processes
  question: whether short-lived native backdoor plugins were executed
  requires: EDR process logging with high retention
  risk: Point-in-time snapshots of processes may miss short-lived native backdoor
    components or plugin execution that occurs between collection windows.
  stage: native-backdoor-deployment
coverage:
- stage: python-rat-c2
  status: covered
  steps:
  - devicesync-execution-scoping
  - network-c2-discovery
  - dns-c2-discovery
  - persistence-discovery
- stage: native-backdoor-deployment
  status: covered
  steps:
  - native-backdoor-discovery
- reason: 'Belongs to another part of the ''Unpacking the SoftwareOK attack chain:
    A Python RAT and native backdoor'' series.'
  stage: trojanized-utility-execution
  status: out_of_scope
- reason: 'Belongs to another part of the ''Unpacking the SoftwareOK attack chain:
    A Python RAT and native backdoor'' series.'
  stage: dropper-and-runtime-setup
  status: out_of_scope
- reason: 'Belongs to another part of the ''Unpacking the SoftwareOK attack chain:
    A Python RAT and native backdoor'' series.'
  stage: persistence-establishment
  status: out_of_scope
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: promote-to-detection
  justification: Software supply chain compromises bypass traditional binary trust
    models; identifying the operational RAT and secondary native backdoors is the
    only way to confirm a clean recovery from the DeviceSync intrusion.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An intruder is operating a Python-based remote access trojan and secondary
  native backdoors, identifiable by Python execution from a custom runtime in ProgramData
  and specific native processes communicating with non-standard WebSocket C2 infrastructure.
labels:
- hunt
- attack.t1059.006
- attack.t1071.001
- attack.t1105
- attack.t1057
- attack.t1572
- attack.t1053.005
- attack.t1547.001
- command and control
- execution
- initial access
- persistence
name: DeviceSync Python RAT and Native Backdoor Activity
parameters:
  backdoor_names:
    default:
    - winhost.exe
    - backgroundtask.exe
    - backgroundtaskhost.exe
    description: Filenames of the secondary native backdoors identified in the report.
    from:
      kind: article
      observed: '2026-11-09'
      ref: msrc-blog
    type: list[string]
  c2_domains:
    default:
    - mail.c1a2.top
    - c1a2.top
    - cloudfronts.top
    description: Reported C2 domains.
    from:
      kind: article
      observed: '2026-11-09'
      ref: msrc-blog
    type: list[domain]
  c2_ips:
    default:
    - 8.210.69.51
    - 8.210.203.136
    - 47.239.64.37
    - 8.210.20.147
    - 47.238.130.37
    - 47.238.75.255
    - 47.238.204.139
    description: Reported C2 IP addresses.
    from:
      kind: article
      observed: '2026-11-09'
      ref: msrc-blog
    type: list[ip]
  lookback_days:
    default: '14'
    description: Days of history to examine.
    type: number
  scope_hosts:
    default: []
    description: Optional list of hosts from the scoping step to focus the hunt.
    type: list[host]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
    gates:
    - dry-run
    - lint
    model: hb_google/gemini-3-flash-preview
rationale: Start with Windows endpoints where SoftwareOK utilities (Q-Dir, DesktopOK)
  are known to be used. Prioritize hosts where Python is running from ProgramData
  locations.
references:
- name: "MSRC Blog \u2014 Unpacking the SoftwareOK attack chain: A Python RAT and\
    \ native backdoor"
  url: https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/
related:
- hunt: softwareok-installer-dropper-setup
  reason: The initial setup of the DeviceSync runtime and the installer phase is handled
    by a separate hunt focusing on dropper behavior.
  relation: out-of-scope-alternative
scenario:
  stages:
  - name: Trojanised Utility Execution
    observables:
    - Q-Dir_Installer_x64.exe
    - Q-Dir_Autoupdate.exe
    - Q-Dir.exe
    - 434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8
    - 8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48
    - cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a
    - d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a
    slug: trojanized-utility-execution
    tactic: initial-access
    techniques:
    - T1195.002
  - name: Dropper and Python Runtime Setup
    observables:
    - 7zr.exe
    - C:\ProgramData\Microsoft\DeviceSync\b2
    - py_client_b2_dll.py
    - py_client_dsv2.py
    - 2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55
    slug: dropper-and-runtime-setup
    tactic: execution
    techniques:
    - T1105
    - T1059.006
  - name: Persistence Establishment
    observables:
    - DeviceSyncUpdate_b2
    - \UPnp\MicrosoftEdge_dcntel
    slug: persistence-establishment
    tactic: persistence
    techniques:
    - T1547.001
    - T1053.005
  - name: Python RAT C2
    observables:
    - python.exe
    - pythonw.exe
    - TCP port 9876
    - TCP port 9092
    - 8.210.69.51
    - terminal.exec
    - cloudfronts.top
    slug: python-rat-c2
    tactic: command-and-control
    techniques:
    - T1071.001
    - T1059.006
  - name: Native Backdoor Deployment
    observables:
    - winhost.exe
    - backgroundTask.exe
    - backgroundTaskHost.exe
    - 288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c
    slug: native-backdoor-deployment
    tactic: command-and-control
    techniques:
    - T1105
    - T1057
  summary: Threat actors compromised the official distribution channel of SoftwareOK
    to deliver trojanized installers for utilities like Q-Dir and DesktopOK. These
    installers deploy a Python-based RAT called DeviceSync that establishes persistence
    via scheduled tasks and registry keys, and may further drop native backdoors for
    remote shell access and system discovery.
series:
  index: 2
  slug: unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor
  title: 'Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor'
  total: 2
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
  network:
    category: network
    name: Network telemetry
    telemetry:
    - network
tlp: clear
type: investigation
---


# DeviceSync Python RAT and Native Backdoor Activity

This hunt targets the operational phase of the SoftwareOK supply chain compromise. It identifies the DeviceSync Python RAT by its non-standard runtime path and uses fleet prevalence to isolate rare secondary native backdoors like winhost.exe. The flow correlates these findings with WebSocket traffic on specific TCP ports and matching C2 infrastructure. An agent weighs the process, network, and persistence evidence to distinguish administrative Python use from malicious activity and identifies compromised hosts for isolation.

## devicesync-execution-scoping
<!-- DeviceSync Python Execution Scoping -->
Find hosts running Python from the non-standard DeviceSync path or executing specific RAT scripts.

```sqlite target=endpoint role=scoping params=(lookback_days=lookback_days)
~~~yaml
expected: Hosts running Python interpreters from non-standard locations under ProgramData.
  Zero rows suggests the RAT is not currently active on the estate.
reads:
- device_hostname
- process_cmd_line
- process_path
- time
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT DISTINCT device_hostname FROM hb_process_activity WHERE (LOWER(process_path) LIKE '%\\programdata\\microsoft\\devicesync\\%' OR LOWER(process_cmd_line) LIKE '%py_client_%') AND time >= datetime('now', '-{{lookback_days}} days')
```

## fan-out-operational-evidence
<!-- Gather Operational Evidence -->
parallel:
- → native-backdoor-discovery
- → network-c2-discovery
- → dns-c2-discovery
- → persistence-discovery
join: → agent-triage

## native-backdoor-discovery
<!-- Native Backdoor Discovery -->
Identify native backdoor processes that are rare across the fleet and match the reported binary names.

```sqlite target=endpoint role=detection-candidate params=(scope_hosts=scope_hosts, backdoor_names=backdoor_names, lookback_days=lookback_days)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: Rare binaries matching reported names or running from the RAT runtime path.
  Role is to find the secondary backdoor.
prevalence:
  by: device_hostname
  key:
  - process_name
  - process_original_file_name
  rare_below: 3
reads:
- device_hostname
- process_name
- process_original_file_name
- process_path
- time
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT LOWER(process_name) AS name, process_path, process_original_file_name, COUNT(DISTINCT device_hostname) AS host_count, MIN(time) AS first_seen FROM hb_process_activity WHERE ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND (instr(',' || '{{backdoor_names}}' || ',', ',' || LOWER(process_original_file_name) || ',') > 0 OR instr(',' || '{{backdoor_names}}' || ',', ',' || LOWER(process_name) || ',') > 0 OR LOWER(process_path) LIKE '%\\programdata\\microsoft\\devicesync\\%') AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY 1, 2, 3 HAVING host_count <= 3 ORDER BY host_count ASC
```

## network-c2-discovery
<!-- Network C2 Discovery -->
Search for TCP connections to the specific WebSocket ports or reported C2 IPs from the scoped hosts.

```sqlite target=network role=enrichment params=(scope_hosts=scope_hosts, c2_ips=c2_ips, lookback_days=lookback_days)
~~~yaml
expected: Connections to the WebSocket RAT ports or reported C2 IP infrastructure.
  Silence is not proof of absence if the attacker used alternate IPs.
reads:
- device_hostname
- dst_endpoint_ip
- dst_endpoint_port
- process_name
- time
silence: not_evidence_of_absence
source: hb_network_connection
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT device_hostname, dst_endpoint_ip, dst_endpoint_port, process_name, time FROM hb_network_connection WHERE ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND (dst_endpoint_port IN (9876, 9092) OR instr(',' || '{{c2_ips}}' || ',', ',' || dst_endpoint_ip || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## dns-c2-discovery
<!-- DNS C2 Discovery -->
Identify DNS lookups for reported C2 domains to corroborate process and network evidence.

```sqlite target=endpoint role=enrichment params=(scope_hosts=scope_hosts, c2_domains=c2_domains, lookback_days=lookback_days)
~~~yaml
expected: Resolution of reported C2 domains like mail.c1a2.top or cloudfronts.top.
  Silence indicates no use of the reported domain infrastructure.
reads:
- device_hostname
- process_name
- query_hostname
- time
silence: not_evidence_of_absence
source: hb_dns_activity
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT device_hostname, query_hostname, process_name, time FROM hb_dns_activity WHERE ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND instr(',' || '{{c2_domains}}' || ',', ',' || LOWER(query_hostname) || ',') > 0 AND time >= datetime('now', '-{{lookback_days}} days')
```

## persistence-discovery
<!-- Persistence Mechanism Discovery -->
Identify the reported scheduled task or Run keys that maintain the DeviceSync Python RAT.

```sqlite target=endpoint role=enrichment params=(scope_hosts=scope_hosts, lookback_days=lookback_days)
~~~yaml
expected: The presence of the MicrosoftEdge_dcntel task or commands pointing to the
  DeviceSync directory in ProgramData.
reads:
- device_hostname
- job_cmd_line
- job_name
- time
silence: not_evidence_of_absence
source: hb_scheduled_job
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT device_hostname, job_name, job_cmd_line, time FROM hb_scheduled_job WHERE ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND (LOWER(job_name) LIKE '%microsoftedge_dcntel%' OR LOWER(job_cmd_line) LIKE '%devicesync%') AND time >= datetime('now', '-{{lookback_days}} days')
```

## agent-triage
<!-- Agent Triage and Correlation -->
```agent target=hunter
cite: required
context:
- devicesync-execution-scoping
- native-backdoor-discovery
- network-c2-discovery
- dns-c2-discovery
- persistence-discovery
max_iterations: 6
objective: Decide whether the Python execution in ProgramData, rare native backdoors,
  WebSocket network patterns, and persistence tasks together confirm a DeviceSync
  infection on any host.
success_criteria: A per-host verdict for every host identified in the scoping and
  discovery steps, citing the relevant rows.
tools:
- endpoint
- network
```

## decision-route
<!-- Decision: Route on Verdict -->
if~: "the agent-triage verdict is malicious for at least one host" (confidence: high, judge=hunter)
then: → action-isolate
indeterminate: → task-remediation-review
unavailable: → task-remediation-review (blind_spot: no-ssl-inspection)
else: → task-close-out

## action-isolate
<!-- Action: Isolate Host -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the host immediately. Terminate any python processes running from ProgramData\Microsoft\DeviceSync and delete the native backdoor binaries (winhost.exe, backgroundTask.exe) identified by the agent.
```
→ task-remediation-review

## task-remediation-review
<!-- Task: Remediation Review -->
```manual target=analyst
Verify the removal of the \UPnp\MicrosoftEdge_dcntel scheduled task and the DeviceSyncUpdate_b2 registry Run key. Review the identified C2 traffic for potential lateral movement attempts.
```
→ task-close-out

## task-close-out
<!-- Task: Final Close-out -->
```manual target=analyst
Record all infected hostnames. Note any new C2 infrastructure identified during the hunt. Promote the prevalence-based native binary query to a standing rule if it yields low noise.
```
→ end
