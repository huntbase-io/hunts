---
analysis: A single rule for 'process in /tmp' is too noisy for production; this hunt
  uses prevalence counting and pivots to network egress hits to identify high-confidence
  malicious orchestration across several surfaces.
blind_spots:
- id: limited-segment-visibility
  question: whether the relay is communicating with other internal hosts
  requires: Network sensor coverage on internal-to-internal segments
  risk: Relay traffic may never cross a monitored gateway, making the 'relay' host
    appear only as an isolated infection rather than a transit point.
  stage: adaptive-c2-and-relaying
- id: ephemeral-tmp-files
  question: whether a native implant ran and was deleted before a snapshot
  requires: hb_process_activity with high sampling or auditd records
  risk: If the implant only exists briefly in /tmp, a snapshot-based hunt might miss
    its execution.
  stage: adaptive-c2-and-relaying
coverage:
- stage: adaptive-c2-and-relaying
  status: covered
  steps:
  - known-c2-egress
  - rare-temp-processes
  - dns-c2-resolutions
- reason: Covered by a separate hunt in this series focusing on PHP and web application
    logs.
  stage: lateral-expansion-web-shells
  status: out_of_scope
- reason: Belongs to another part of the 'Threat actors use AI-assisted framework
    to target Linux systems' series.
  stage: initial-access-php-exploit
  status: out_of_scope
- reason: Belongs to another part of the 'Threat actors use AI-assisted framework
    to target Linux systems' series.
  stage: credential-access-config
  status: out_of_scope
- reason: Belongs to another part of the 'Threat actors use AI-assisted framework
    to target Linux systems' series.
  stage: subscriber-data-discovery
  status: out_of_scope
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: keep-as-periodic-hunt
  justification: AI-assisted orchestration allows for rapid, adaptive tradecraft that
    can bypass static egress blocks. Finding the internal relay and native implants
    is required to break the persistence of the agentic loop.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An intruder has deployed native implants and internal relays on Linux
  servers to maintain access while bypassing network egress filtering via AI-assisted
  adaptive orchestration.
labels:
- hunt
- attack.t1071
- attack.t1090.001
- attack.t1105
- collection
- command and control
- credential access
- initial access
- lateral movement
name: CyberStrikeAI C2 and relaying activity
parameters:
  c2_domains:
    default:
    - internet-money.xyz
    description: Reported C2 console domains.
    from:
      kind: article
      observed: '2026-12-01'
      ref: msrc-blog-cyberstrike
    type: list[domain]
  c2_ips:
    default:
    - 2.26.80.51
    - 78.47.123.137
    description: Known CyberStrikeAI infrastructure IPs.
    from:
      kind: article
      observed: '2026-12-01'
      ref: msrc-blog-cyberstrike
    type: list[ip]
  lookback_days:
    default: '14'
    description: Days of historical telemetry to examine.
    type: number
  scope_hosts:
    default: []
    description: Optional list of hostnames to narrow the search; leave empty for
      fleet-wide hunting.
    type: list[host]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/
    gates:
    - dry-run
    - lint
    model: hb_google/gemini-3-flash-preview
rationale: Start with internet-facing Linux servers (web servers, proxies) and DMZ
  subnets. Use the console IP 2.26.80.51 as the primary scoping filter.
references:
- name: "Microsoft Security Blog \u2014 Threat actors use AI-assisted framework to\
    \ target Linux systems"
  url: https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/
related:
- hunt: lateral-expansion-web-shells
  reason: Web shell uploads are a separate lateral movement stage handled by a sibling
    hunt focusing on web server activity.
  relation: out-of-scope-alternative
- hunt: linux-php-exploitation-subscriber-data-access
  relation: follows
scenario:
  stages:
  - name: Custom PHP Application Exploitation
    observables:
    - Custom PHP application request activity
    - Shell commands checking kernel version
    - Account context discovery commands
    - PHP restriction environment checks
    slug: initial-access-php-exploit
    tactic: initial-access
    techniques:
    - T1190
    - T1059.004
    - T1518.001
  - name: Credential Harvesting from Configs
    observables:
    - Reading application security configurations
    - Accessing credential decoding routines
    - Database connection setting retrieval
    slug: credential-access-config
    tactic: credential-access
    techniques:
    - T1552.001
    - T1552.004
    - T1083
  - name: Subscriber Record Collection
    observables:
    - SQL queries for subscriber records
    - Record joins across service and device tables
    - Queries for telephone numbers, addresses, and account identifiers
    slug: subscriber-data-discovery
    tactic: collection
    techniques:
    - T1005
    - T1213
    - T1041
  - name: Lateral Expansion via Web Shells
    observables:
    - 9c70b61a4c0da2dd6d8c998a52c7b60c9d4005e2e36e658e94af9f18fb4f13f1
    - PHP shells uploaded to peer servers
    - Abuse of discovered upload handlers
    slug: lateral-expansion-web-shells
    tactic: lateral-movement
    techniques:
    - T1505.003
    - T1570
    - T1105
  - name: Adaptive Communications and Relaying
    observables:
    - 2.26.80.51
    - internet-money.xyz
    - 78.47.123.137
    - Native executable implants
    - Internal network listeners for traffic routing
    slug: adaptive-c2-and-relaying
    tactic: command-and-control
    techniques:
    - T1071
    - T1090.001
    - T1105
  summary: A campaign leveraging the CyberStrikeAI framework targeted an internet
    service provider, using AI-assisted orchestration to rapidly exploit a custom
    PHP application and access subscriber databases. Within minutes of initial access,
    the actors queried sensitive records, moved laterally via web shells to peer systems,
    and established internal relays to maintain command and control when direct egress
    was blocked.
series:
  index: 2
  slug: threat-actors-use-ai-assisted-framework-to-target-linux-systems
  title: Threat actors use AI-assisted framework to target Linux systems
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


# CyberStrikeAI C2 and relaying activity

This hunt targets the adaptive command-and-control (C2) and relaying techniques linked to the CyberStrikeAI platform. It identifies hosts attempting direct egress to known console infrastructure, then fanned out to identify anomalous native binaries running from temporary directories and suspicious DNS resolutions. An agent evaluates the combined evidence to determine if a host is serving as an internal relay or a beachhead for the CyberStrikeAI agentic loop.

## known-c2-egress
<!-- Egress to CyberStrikeAI infrastructure -->
Identify initial beachheads by finding hosts that have successfully connected to reported C2 IPs.

```sqlite target=network role=scoping params=(lookback_days=lookback_days, c2_ips=c2_ips)
~~~yaml
expected: Hosts communicating with known C2 IPs. Silence indicates that either no
  infection exists or the adversary has already successfully moved to internal relays.
reads:
- device_hostname
- dst_endpoint_ip
- dst_endpoint_port
- src_endpoint_ip
- time
silence: not_evidence_of_absence
source: hb_network_connection
verified: dry-run
verified_at: '2026-12-02'
~~~
SELECT device_hostname, src_endpoint_ip, dst_endpoint_ip, dst_endpoint_port, time FROM hb_network_connection WHERE instr(',' || '{{c2_ips}}' || ',', ',' || dst_endpoint_ip || ',') > 0 AND time >= datetime('now', '-{{lookback_days}} days')
```

## corroborate-activity
<!-- Corroborate with process and DNS evidence -->
parallel:
- → rare-temp-processes
- → dns-c2-resolutions
join: → triage-agent

## rare-temp-processes
<!-- Rare processes in temporary paths -->
Identify native implants by finding rare executables running from writable directories commonly used by attackers.

```sqlite target=endpoint role=baseline params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: A rare binary executing from a temporary path. Standard shell scripts may
  appear but should be distinguishable by command line from a native CyberStrikeAI
  implant.
prevalence:
  by: device_hostname
  key:
  - process_path
  rare_below: 3
reads:
- device_hostname
- process_cmd_line
- process_path
- time
- user_name
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-02'
~~~
SELECT device_hostname, process_path, process_cmd_line, user_name, COUNT(DISTINCT device_hostname) AS hosts, MIN(time) AS first_seen FROM hb_process_activity WHERE (LOWER(process_path) LIKE '/tmp/%' OR LOWER(process_path) LIKE '/var/tmp/%' OR LOWER(process_path) LIKE '/dev/shm/%') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY process_path, process_cmd_line HAVING hosts <= 3
```

## dns-c2-resolutions
<!-- Resolutions for reported domains -->
Match host activity against the reported CyberStrikeAI domains to confirm the console relationship.

```sqlite target=endpoint role=enrichment params=(lookback_days=lookback_days, c2_domains=c2_domains, scope_hosts=scope_hosts)
~~~yaml
expected: Specific hosts resolving the console domain. Silence is likely if infrastructure
  has rotated, making the process prevalence step more critical.
reads:
- device_hostname
- query_hostname
- time
silence: not_evidence_of_absence
source: hb_dns_activity
verified: dry-run
verified_at: '2026-12-02'
~~~
SELECT device_hostname, query_hostname, COUNT(*) AS resolution_count FROM hb_dns_activity WHERE instr(',' || '{{c2_domains}}' || ',', ',' || LOWER(query_hostname) || ',') > 0 AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY device_hostname, query_hostname
```

## triage-agent
<!-- Triage relay and implant activity -->
```agent target=hunter
cite: required
context:
- known-c2-egress
- rare-temp-processes
- dns-c2-resolutions
max_iterations: 4
objective: Determine which hosts are acting as command-and-control beachheads or internal
  relays by weighing known IP/domain contacts against rare native processes running
  from writable paths.
success_criteria: A verdict for each host with a clear citation of the anomalous activity
  found.
tools:
- endpoint
- network
```

## routing-decision
<!-- Route on triage verdict -->
if~: "the triage-agent verdict is malicious for at least one host" (confidence: high, judge=hunter)
then: → isolate-host
indeterminate: → manual-review
unavailable: → manual-review (blind_spot: limited-segment-visibility)
else: → close-out

## isolate-host
<!-- Isolate compromised host -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the host immediately and revoke any cloud credentials active in the host session.
```
→ manual-review

## manual-review
<!-- Manual analyst verification -->
```manual target=analyst
Review the rare processes and network connections. If the binary in /tmp is a native ELF executable and not a standard tool, initiate a full forensics collection before re-imaging.
```
→ close-out

## close-out
<!-- Hunt closure and documentation -->
```manual target=analyst
Log the coverage of the hunt. If no activity was found, record the negative result over the scoped servers as evidence of absence for this campaign.
```
→ end
