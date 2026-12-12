---
analysis: "A simple rule for Deno would generate too much noise in a developer-heavy\
  \ environment. This hunt correlates three signals\u2014persistence, high-frequency\
  \ tasks, and rare outbound IPs\u2014using an agent to weigh the context, which a\
  \ single detection rule cannot do effectively."
blind_spots:
- id: missing-endpoint-telemetry
  question: whether persistence exists on hosts not enrolled in the EDR
  requires: endpoint agent reporting for every host
  risk: A host without an agent could be compromised but remains invisible to the
    registry and task queries.
  stage: endpoint-persistence-setup
- id: ephemeral-c2-infrastructure
  question: whether historical C2 traffic occurred outside the lookback window
  requires: long-term retention of hb_network_connection
  risk: Blockchain nodes may be accessed intermittently; if the traffic window is
    too short, the network signal may be missed even if persistence is present.
  stage: blockchain-backdoor-c2
coverage:
- stage: endpoint-persistence-setup
  status: covered
  steps:
  - registry-run-persistence
  - scheduled-task-persistence
- stage: blockchain-backdoor-c2
  status: covered
  steps:
  - backdoor-network-prevalence
- reason: 'Belongs to another part of the ''ClickFix Incident Response: A No-Shame
    Playbook | Huntress'' series.'
  stage: malicious-domain-redirection
  status: out_of_scope
- reason: 'Belongs to another part of the ''ClickFix Incident Response: A No-Shame
    Playbook | Huntress'' series.'
  stage: user-driven-powershell-paste
  status: out_of_scope
- reason: 'Belongs to another part of the ''ClickFix Incident Response: A No-Shame
    Playbook | Huntress'' series.'
  stage: winget-runtime-installation
  status: out_of_scope
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: promote-to-detection
  justification: ClickFix is currently a dominant initial access vector using legitimate-but-rare
    runtimes to bypass standard detection; a fleet-wide negative result on this backdoor
    pattern is a high-value assurance for the business.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An attacker has established persistence and command-and-control using
  a Deno-based backdoor that relaunches via Registry Run keys or high-frequency scheduled
  tasks after a ClickFix infection.
labels:
- hunt
- attack.t1547.001
- attack.t1053.005
- attack.t1059.001
- command and control
- execution
- initial access
- persistence
name: ClickFix Post-Infection Persistence and Backdoor Activity
parameters:
  lookback_days:
    default: '14'
    description: Days of history to examine for persistence and backdoor activity.
    from:
      kind: manual
      observed: '2024-05-20'
      ref: hunt-standard
    type: number
  scope_hosts:
    default: []
    description: Optional list of hostnames to focus the investigation; leave empty
      to hunt across the entire estate.
    from:
      kind: manual
      observed: '2024-05-20'
      ref: hunt-standard
    type: list[host]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://www.huntress.com/blog/clickfix-incident-response
    gates:
    - dry-run
    - lint
    - critic
    model: hb_google/gemini-3-flash-preview
rationale: Start with workstations and developers who may legitimately use Deno, then
  widen to the full fleet. Focus on the last 14 days to capture active ClickFix campaigns.
references:
- name: 'ClickFix Incident Response: A No-Shame Playbook | Huntress'
  url: https://www.huntress.com/blog/clickfix-incident-response
related:
- hunt: winget-runtime-delivery-scoping
  reason: The delivery phase focusing on winget installation of development runtimes
    is handled by a separate scoping hunt.
  relation: out-of-scope-alternative
- hunt: clickfix-lure-deno-runtime-deployment
  relation: follows
scenario:
  stages:
  - name: Spoofed Docker Lure Landing
    observables:
    - docker.com-secure-sandbox-for-ai-agent.workers.dev
    - workers.dev
    slug: malicious-domain-redirection
    tactic: initial-access
    techniques:
    - T1190
  - name: Manual PowerShell Command Execution
    observables:
    - PowerShell command pasted into terminal
    - powershell.exe
    slug: user-driven-powershell-paste
    tactic: execution
    techniques:
    - T1059.001
  - name: Deno Deployment via Winget
    observables:
    - winget install deno
    - deno.exe
    slug: winget-runtime-installation
    tactic: execution
    techniques:
    - T1059.001
  - name: Run Key and Scheduled Task Persistence
    observables:
    - Registry Run key added
    - Scheduled task configured for 5-minute intervals
    slug: endpoint-persistence-setup
    tactic: persistence
    techniques:
    - T1547.001
    - T1053.005
  - name: Blockchain-Hosted Backdoor Traffic
    observables:
    - deno.exe outbound network connections
    - Blockchain-hosted C2 traffic
    slug: blockchain-backdoor-c2
    tactic: command-and-control
  summary: This ClickFix campaign leverages search engine malvertising to direct users
    to a spoofed Docker domain on workers.dev, where they are tricked into copy-pasting
    a PowerShell command for verification. The command utilizes Microsoft's winget
    package manager to install the Deno runtime, which then executes a backdoor that
    maintains persistence through registry Run keys and scheduled tasks while communicating
    over a blockchain-based C2 network.
series:
  index: 2
  slug: clickfix-incident-response-a-no-shame-playbook-huntress
  title: 'ClickFix Incident Response: A No-Shame Playbook | Huntress'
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


# ClickFix Post-Infection Persistence and Backdoor Activity

This hunt investigates the post-infection stage of a ClickFix compromise, where an attacker uses the Deno JavaScript runtime to execute a backdoor. The attack maintains presence by creating a Registry Run key or a scheduled task that checks in every 5 minutes to ensure the backdoor remains active. The hunt follows a funnel flow: first, it identifies hosts where the Deno runtime has executed. It then fans out to independently examine persistence mechanisms and rare outbound network connections to identify potential blockchain-hosted C2 nodes. An agent evaluates the collected evidence per host to provide a verdict, which routes the host for isolation and remediation.

## deno-runtime-scoping
<!-- Deno runtime execution scoping -->
Identify hosts where the Deno JavaScript runtime has been executed as a lead for ClickFix activity.

```sqlite target=endpoint role=scoping params=(lookback_days=lookback_days)
~~~yaml
expected: A list of hosts running the Deno runtime. Deno is a rare runtime in standard
  office environments; its presence is a high-fidelity lead for this campaign.
reads:
- device_hostname
- process_path
- process_cmd_line
- user_name
- time
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-05'
~~~
SELECT device_hostname, process_path, process_cmd_line, user_name, time FROM hb_process_activity WHERE (LOWER(process_name) LIKE '%deno.exe' OR LOWER(process_path) LIKE '%deno%') AND time >= datetime('now', '-{{lookback_days}} days')
```

## persistence-and-c2-fan-out
<!-- Parallel persistence and C2 triage -->
parallel:
- → registry-run-persistence
- → scheduled-task-persistence
- → backdoor-network-prevalence
join: → backdoor-triage

## registry-run-persistence
<!-- Registry Run key persistence -->
Find Registry Run values configured to execute the Deno runtime for persistence.

```sqlite target=endpoint role=detection-candidate params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
expected: A Run key pointing to a Deno executable, typically in a user-writable path
  such as AppData.
reads:
- device_hostname
- reg_target
- reg_value_data
- time
silence: not_evidence_of_absence
source: hb_registry_activity
verified: dry-run
verified_at: '2026-12-05'
~~~
SELECT device_hostname, reg_target, reg_value_data, time FROM hb_registry_activity WHERE (LOWER(reg_target) LIKE '%\\currentversion\\run%' OR LOWER(reg_target) LIKE '%\\currentversion\\runonce%') AND LOWER(reg_value_data) LIKE '%deno%' AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## scheduled-task-persistence
<!-- High-frequency scheduled tasks -->
Identify scheduled tasks that execute Deno or run at 5-minute intervals, matching ClickFix behavior.

```sqlite target=endpoint role=enrichment params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
expected: A scheduled task created recently with a high recurrence rate or a command
  line referencing the Deno runtime.
reads:
- device_hostname
- job_name
- job_cmd_line
- job_schedule
- time
silence: not_evidence_of_absence
source: hb_scheduled_job
verified: dry-run
verified_at: '2026-12-05'
~~~
SELECT device_hostname, job_name, job_cmd_line, job_schedule, time FROM hb_scheduled_job WHERE (LOWER(job_cmd_line) LIKE '%deno%' OR LOWER(job_schedule) LIKE '%5 minute%') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## backdoor-network-prevalence
<!-- Deno outbound network prevalence -->
Stack-count outbound connections from Deno to identify rare IPs potentially used as blockchain C2 nodes.

```sqlite target=network role=baseline params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: Outbound connections from Deno to IPs seen on only a handful of hosts across
  the fleet; these may be blockchain nodes or IPFS gateways.
prevalence:
  by: device_hostname
  key:
  - dst_endpoint_ip
  rare_below: 3
reads:
- dst_endpoint_ip
- device_hostname
- process_name
- process_path
- direction
- state_kind
- time
silence: not_evidence_of_absence
source: hb_network_connection
verified: dry-run
verified_at: '2026-12-05'
~~~
SELECT dst_endpoint_ip, COUNT(DISTINCT device_hostname) AS host_count, MIN(time) AS first_seen FROM hb_network_connection WHERE (LOWER(process_name) LIKE '%deno.exe' OR LOWER(process_path) LIKE '%deno%') AND direction = 'outbound' AND state_kind = 'log' AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY dst_endpoint_ip HAVING host_count <= 3 ORDER BY host_count ASC
```

## backdoor-triage
<!-- Backdoor evidence correlation -->
```agent target=hunter
cite: required
context:
- deno-runtime-scoping
- registry-run-persistence
- scheduled-task-persistence
- backdoor-network-prevalence
max_iterations: 4
objective: Evaluate whether the presence of the Deno runtime is associated with persistence
  (registry/task) and rare outbound traffic indicating a ClickFix backdoor.
success_criteria: A verdict for every host identified in the scoping or parallel steps,
  citing the specific rows of evidence.
tools:
- endpoint
- network
```

## route-on-verdict
<!-- Route on backdoor verdict -->
if~: "the backdoor-triage verdict is malicious for at least one host" (confidence: high, judge=hunter)
then: → contain-and-remediate
indeterminate: → analyst-manual-review
unavailable: → analyst-manual-review (blind_spot: missing-endpoint-telemetry)
else: → close-out-hunt

## contain-and-remediate
<!-- Isolate and remediate persistence -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the host using the endpoint agent. Remove the Registry Run keys and Scheduled Tasks identified in the triage. Delete the Deno executable and associated script files found in the user profile.
```
→ analyst-manual-review

## analyst-manual-review
<!-- Analyst manual review -->
```manual target=analyst
Review the destination IPs found in the network prevalence step; check for resolution to blockchain gateways or IPFS nodes. Confirm the user's browser history to link the infection to the spoofed Docker lure.
```
→ close-out-hunt

## close-out-hunt
<!-- Close out hunt -->
```manual target=analyst
Log the number of confirmed infections and any new C2 indicators. Promote the registry persistence query to a detection rule if the false positive rate is low.
```
→ end
