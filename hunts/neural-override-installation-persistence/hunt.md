---
analysis: A single detection rule may fire on the 'SystemHelper' string in a registry
  key. This hunt goes further by using a gated flow to only Gather expensive process
  prevalence and scheduled task evidence once the lead is confirmed, and then uses
  an agent to weigh the combined host state across three surfaces.
blind_spots:
- id: no-registry-visibility
  question: whether the registry key was deleted immediately after initial execution
  requires: hb_registry_activity with continuous monitoring
  risk: A snapshot-based registry check would miss transient persistence values.
  stage: persistence-system-helper
- id: no-process-visibility
  question: whether the EDR truncated long command lines containing the Python script
    path
  requires: hb_process_activity with command-line auditing
  risk: A truncated command line might hide the 'SystemHelper' string from the query.
  stage: execution-python-rat
- id: no-scada-visibility
  question: whether the scada_commander.py module communicated with PLCs
  requires: Industrial control system traffic logs
  risk: The hunt cannot observe the impact on industrial systems without ICS-specific
    telemetry.
coverage:
- reason: The analyst manually checks for autorun.inf files linked to USB spreading.
  stage: initial-access-usb
  status: covered
  steps:
  - analyst-review
- stage: execution-python-rat
  status: covered
  steps:
  - process-prevalence
- stage: persistence-system-helper
  status: covered
  steps:
  - registry-persistence-lead
  - scheduled-task-check
- reason: 'Belongs to another part of the ''Neural Override: The Evolution of a Python
    RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems'' series.'
  stage: c2-ai-and-telegram-exfiltration
  status: out_of_scope
- reason: 'Belongs to another part of the ''Neural Override: The Evolution of a Python
    RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems'' series.'
  stage: impact-ransomware-and-scada
  status: out_of_scope
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: keep-as-periodic-hunt
  justification: Neural Override is an AI-assisted Python RAT whose autopilot loop can pick
    and run attacks without operator input. A negative result confirms that the known
    SystemHelper persistence mechanisms are not active in the estate.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An intruder has established persistent access using the Neural Override
  RAT by installing Registry Run keys and redundant scheduled tasks named SystemHelper,
  often executing from non-standard or user-writable paths.
labels:
- hunt
- attack.t1547.001
- attack.t1053.005
- attack.t1059.006
- attack.t1091
- command and control
- execution
- impact
- initial access
- persistence
name: Neural Override RAT Host Installation and Persistence
parameters:
  lookback_days:
    default: '14'
    description: Days of history to examine.
    from:
      kind: manual
      observed: '2024-01-01'
      ref: hunt-standard
    type: number
  scope_hosts:
    default: []
    description: Optional list of hosts from the scoping step; leave empty to hunt
      across all Windows endpoints.
    from:
      kind: manual
      observed: '2024-01-01'
      ref: analyst-input
    type: list[host]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
    gates:
    - dry-run
    - lint
    model: hb_google/gemini-3-flash-preview
rationale: The hunt targets Windows endpoints specifically. The scoping query identifies
  active Windows hosts in the last 14 days, and the 'scope_hosts' parameter allows
  focusing on specific regions or higher-risk environments.
references:
- name: "Unit 42 \u2014 Neural Override: The Evolution of a Python RAT That Uses AI\
    \ to Plan Its Own Attacks"
  url: https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
related:
- hunt: neural-override-ai-c2-impact
  reason: This hunt focuses on the network exfiltration and AI communication loop
    that occurs after persistence is established.
  relation: follows
scenario:
  stages:
  - name: USB Spreading
    observables:
    - autorun.inf
    - SystemHelper.py
    slug: initial-access-usb
    tactic: initial-access
    techniques:
    - T1091
  - name: Python RAT Execution
    observables:
    - NeuralOverride.exe
    - neural_override_v9.2.py
    - neural_override_v9.3.py
    - PyInstaller 6.x onefile executable
    - microsoft/DialoGPT-medium
    slug: execution-python-rat
    tactic: execution
    techniques:
    - T1059.006
  - name: SystemHelper Persistence
    observables:
    - HKCU\Software\Microsoft\Windows\CurrentVersion\Run\SystemHelper
    - SystemHelper scheduled task
    - SystemHelperPeriodic scheduled task
    - SystemHelper Windows service
    - shell:startup\SystemHelper.py
    - C:\Windows\System32\SystemHelper.exe
    slug: persistence-system-helper
    tactic: persistence
    techniques:
    - T1547.001
    - T1053.005
  - name: AI-Assisted C2 and Exfiltration
    observables:
    - api.telegram.org
    - openrouter.ai
    - manybot.io
    - 300-second polling interval (autopilot_loop)
    - Ukrainian-language prompts
    - exfiltration of hostname, OS, IP, and running processes
    slug: c2-ai-and-telegram-exfiltration
    tactic: command-and-control
    techniques:
    - T1102
    - T1071.001
    - T1041
  - name: Ransomware and SCADA Impact
    observables:
    - python scada_commander.py --command shutdown
    - key.enc
    - polymorph_virus()
    - file encryption activity
    slug: impact-ransomware-and-scada
    tactic: impact
    techniques:
    - T1486
    - T1496
  summary: Neural Override is a Python-based Windows RAT that uses Telegram for command-and-control
    and the OpenRouter API to leverage AI for autonomous attack planning. The malware
    establishes multi-vector persistence via registry run keys, scheduled tasks, and
    services, and executes malicious payloads including ransomware, DDoS, and SCADA-targeted
    commands based on LLM recommendations.
series:
  index: 1
  slug: neural-override-the-evolution-of-a-python-rat-that-uses-ai-to-plan-its-own-attacks-and-target-sc
  title: 'Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its
    Own Attacks and Target SCADA Systems'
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
tlp: clear
type: investigation
---


# Neural Override RAT Host Installation and Persistence

Neural Override is an AI-powered Python RAT that automates its attack cycle using Telegram and LLMs. This hunt follows a gated flow to identify the infection on Windows hosts. It starts with a cheap lead query for specific Registry Run keys and SystemHelper binaries. If confirmed suspicious by an agent, the hunt fans out to examine rare process executions from writable paths and redundant scheduled tasks. An analyst then confirms the infection and isolates the affected hosts to stop the autonomous AI-driven attack loop.

## scoping-windows-hosts
<!-- Scope Windows endpoints -->
Identify active Windows hosts to narrow the persistence hunt.

```sqlite target=endpoint role=scoping params=(lookback_days=lookback_days)
~~~yaml
expected: A list of Windows hostnames. None indicates no active Windows endpoints
  were seen in the window.
reads:
- hostname
- platform
- time
silence: not_evidence_of_absence
source: hb_devices
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT DISTINCT hostname AS device_hostname FROM hb_devices WHERE platform = 'windows' AND time >= datetime('now', '-{{lookback_days}} days')
```

## registry-persistence-lead
<!-- Lead: SystemHelper Registry Run keys -->
Find Run values pointing to the SystemHelper artifact or non-standard paths mentioned in the report.

```sqlite target=endpoint role=detection-candidate params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
expected: Rows naming a host and the suspicious registry value. Silence means the
  specific 'SystemHelper' string was not seen in Run keys.
reads:
- device_hostname
- reg_target
- reg_value_data
- time
silence: not_evidence_of_absence
source: hb_registry_activity
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT device_hostname, reg_target, reg_value_data, time FROM hb_registry_activity WHERE (LOWER(reg_target) LIKE '%\\currentversion\\run\\systemhelper' OR LOWER(reg_value_data) LIKE '%systemhelper.exe' OR LOWER(reg_value_data) LIKE '%systemhelper.py') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## analyze-lead
<!-- Evaluate registry lead -->
```agent target=hunter
cite: required
context:
- registry-persistence-lead
max_iterations: 3
objective: Decide if the identified registry keys represent likely Neural Override
  persistence, especially those pointing to System32 or user-writable folders.
success_criteria: A per-host verdict of suspicious | benign citing specific registry
  data.
tools:
- endpoint
```

## gate-on-suspicion
<!-- Gate: Proceed to deep dive -->
if~: "the analyze-lead verdict is suspicious for at least one host" (confidence: high, judge=hunter)
then: → parallel-evidence
indeterminate: → analyst-review
unavailable: → analyst-review (blind_spot: no-registry-visibility)
else: → hunt-closeout

## parallel-evidence
<!-- Gather evidence from processes and tasks -->
parallel:
- → process-prevalence
- → scheduled-task-check
join: → final-triage

## process-prevalence
<!-- Process prevalence: rare malware executions -->
Identify rare instances of the Neural Override binary or Python scripts running with the SystemHelper name.

```sqlite target=endpoint role=baseline params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: A rare process path and command line seen on few hosts. Frequent hits are
  likely legitimate software.
prevalence:
  by: device_hostname
  key:
  - process_path
  - process_cmd_line
  rare_below: 3
reads:
- device_hostname
- process_cmd_line
- process_name
- process_path
- time
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT LOWER(process_path) AS path, process_cmd_line, COUNT(DISTINCT device_hostname) AS hosts, MIN(time) AS first_seen FROM hb_process_activity WHERE (LOWER(process_name) IN ('neuraloverride.exe', 'systemhelper.exe') OR LOWER(process_cmd_line) LIKE '%systemhelper%' OR LOWER(process_cmd_line) LIKE '%neural_override%') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY 1, 2 HAVING hosts <= 3 ORDER BY hosts ASC
```

## scheduled-task-check
<!-- Check for redundant tasks -->
Identify redundant persistence via the SystemHelper and SystemHelperPeriodic scheduled tasks.

```sqlite target=endpoint role=enrichment params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
expected: Rows naming the scheduled tasks. Silence means no tasks matching the report's
  indicators were found.
reads:
- device_hostname
- job_cmd_line
- job_name
- job_user_name
- time
silence: not_evidence_of_absence
source: hb_scheduled_job
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT device_hostname, job_name, job_cmd_line, job_user_name, time FROM hb_scheduled_job WHERE (LOWER(job_name) LIKE 'systemhelper%' OR LOWER(job_cmd_line) LIKE '%systemhelper%') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## final-triage
<!-- Final triage of RAT infection -->
```agent target=hunter
cite: required
context:
- analyze-lead
- process-prevalence
- scheduled-task-check
max_iterations: 6
objective: 'Determine if any host shows overlapping evidence of Neural Override: the
  registry key, rare process activity, and scheduled tasks.'
success_criteria: A per-host verdict of malicious | suspicious | benign citing all
  three surfaces.
tools:
- endpoint
```

## remediation-route
<!-- Route remediation -->
if~: "the final-triage verdict is malicious for at least one host" (confidence: high, judge=hunter)
then: → isolate-host
indeterminate: → analyst-review
unavailable: → analyst-review (blind_spot: no-process-visibility)
else: → analyst-review

## isolate-host
<!-- Isolate host -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the host and gather the persistent artifacts (SystemHelper.exe/py) for forensics.
```
→ analyst-review

## analyst-review
<!-- Analyst verification -->
```manual target=analyst
Review the host for any files named autorun.inf or SystemHelper.py in the startup folder. Confirm the registry and tasks identified by the hunt are removed.
```
→ hunt-closeout

## hunt-closeout
<!-- Close out -->
```manual target=analyst
Summarize the hunt results. If Neural Override was found, update the 'malware_names' watchlist with any new variants identified.
```
→ end
