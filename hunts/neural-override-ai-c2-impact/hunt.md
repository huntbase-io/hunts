---
analysis: A standard rule might flag the Telegram domain. This hunt correlates the
  periodic 300-second frequency of the AI autopilot with the subsequent execution
  of destructive SCADA or ransomware modules across multiple surfaces, allowing synthesis
  of the automated cycle.
blind_spots:
- id: insufficient-tls-visibility
  question: What prompts were specifically sent to OpenRouter AI?
  requires: TLS inspection on web proxy / http telemetry
  risk: Without TLS inspection, we see the connection to openrouter.ai but cannot
    see the exfiltrated hostname or OS details until the malware acts locally.
  stage: c2-ai-and-telegram-exfiltration
- id: plc-command-blindness
  question: Did the SCADA module successfully command a PLC to shut down?
  requires: Network monitoring for industrial protocols (Modbus/S7comm)
  risk: We can see the Python module execution on the host, but we cannot confirm
    if the PLC received the command without specialized ICS network telemetry.
  stage: impact-ransomware-and-scada
coverage:
- stage: c2-ai-and-telegram-exfiltration
  status: covered
  steps:
  - dns-lead-scoping
  - network-beaconing-frequency
- stage: impact-ransomware-and-scada
  status: covered
  steps:
  - destructive-impact-execution
- reason: 'Belongs to another part of the ''Neural Override: The Evolution of a Python
    RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems'' series.'
  stage: initial-access-usb
  status: out_of_scope
- reason: 'Belongs to another part of the ''Neural Override: The Evolution of a Python
    RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems'' series.'
  stage: execution-python-rat
  status: out_of_scope
- reason: 'Belongs to another part of the ''Neural Override: The Evolution of a Python
    RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems'' series.'
  stage: persistence-system-helper
  status: out_of_scope
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: keep-as-periodic-hunt
  justification: Neural Override uses AI to automate its attack cycle, specifically
    targeting SCADA systems. This hunt is required to identify autonomous behavior
    that occurs without attacker presence.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An adversary has deployed an autonomous Python-based RAT that gather host
  state and queries an AI provider (OpenRouter) while taking commands over Telegram to receive and execute destructive
  SCADA or ransomware commands without manual attacker input.
labels:
- hunt
- attack.t1041
- attack.t1071.001
- attack.t1102
- attack.t1486
- attack.t1496
- command and control
- execution
- impact
- initial access
- persistence
name: 'Neural Override: AI-Driven C2 and Impact'
parameters:
  c2_domains:
    default:
    - api.telegram.org
    - manybot.io
    - openrouter.ai
    description: Domains used for AI backend and Telegram communication.
    from:
      kind: article
      observed: '2026-12-02'
      ref: unit42-neural-override
    type: list[domain]
  lookback_days:
    default: '14'
    description: Days of historical telemetry to examine.
    from:
      kind: manual
      observed: '2024-05-15'
      ref: standard-lookback
    type: number
  scope_hosts:
    default: []
    description: Optional list of hostnames to focus the hunt; leave empty to scan
      the full estate.
    from:
      kind: manual
      observed: '2024-05-15'
      ref: analyst-scoping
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
rationale: Focus on Windows endpoints in segments with access to industrial management
  consoles or internet-facing gateways. The 300-second loop makes the beaconing highly
  visible in connection counts.
references:
- name: "Unit 42 \u2014 Neural Override: The Evolution of a Python RAT That Uses AI\
    \ to Plan Its Own Attacks and Target SCADA Systems"
  url: https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
related:
- hunt: neural-override-installation-persistence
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
  index: 2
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
  network:
    category: network
    name: Network telemetry
    telemetry:
    - network
tlp: clear
type: investigation
---


# Neural Override: AI-Driven C2 and Impact

Neural Override operates with a 300-second autopilot loop, collecting system information and exfiltrating it to OpenRouter AI and Telegram. This hunt identifies the distinctive periodic beaconing to AI endpoints and correlates it with the execution of functional malicious modules mentioned in the research, such as the SCADA commander or ransomware stubs. We focus on identifying the machine-to-machine loop and subsequent destructive process arguments.

## dns-lead-scoping
<!-- Identify hosts resolving AI and C2 domains -->
Identify potential beachhead hosts where processes have resolved the OpenRouter or Telegram domains used by Neural Override.

```sqlite target=endpoint role=scoping params=(c2_domains=c2_domains, lookback_days=lookback_days)
~~~yaml
expected: A list of hosts and processes contacting the C2 or AI backend. Silence proves
  nothing as the RAT can use local AI models (DialoGPT) as a fallback.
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
SELECT device_hostname, process_name, query_hostname, COUNT(*) as resolutions, MIN(time) as first_seen, MAX(time) as last_seen FROM hb_dns_activity WHERE (instr(',' || '{{c2_domains}}' || ',', ',' || LOWER(query_hostname) || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY device_hostname, process_name, query_hostname
```

## corroborate-activity
<!-- Corroborate frequency and impact -->
parallel:
- → network-beaconing-frequency
- → destructive-impact-execution
join: → triage-neural-override

## network-beaconing-frequency
<!-- Periodic network beaconing frequency -->
Detect the 300-second autopilot loop by finding high-frequency outbound connections from Python or persistent binaries.

```sqlite target=network role=baseline params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
baseline:
  compare: new_this_window
  window: '{{lookback_days}}d'
expected: High connection counts to a single IP from a Python process, suggesting
  the 5-minute periodic interval.
prevalence:
  by: device_hostname
  key:
  - process_name
  - dst_endpoint_ip
  rare_below: 5
reads:
- device_hostname
- process_name
- dst_endpoint_ip
- dst_endpoint_port
- time
- state_kind
silence: not_evidence_of_absence
source: hb_network_connection
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT device_hostname, process_name, dst_endpoint_ip, COUNT(*) as connection_count, MIN(time) as first_conn, MAX(time) as last_conn FROM hb_network_connection WHERE state_kind = 'log' AND (dst_endpoint_port = 443 OR dst_endpoint_port = 80) AND (LOWER(process_name) LIKE '%python%' OR LOWER(process_name) LIKE '%systemhelper%') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY device_hostname, process_name, dst_endpoint_ip HAVING connection_count > 50
```

## destructive-impact-execution
<!-- Execution of destructive or SCADA modules -->
Identify process executions involving the scada_commander or AI-suggested ransomware activity.

```sqlite target=endpoint role=detection-candidate params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
expected: Process command lines naming the reported SCADA module or impact-related
  keywords like key.enc.
reads:
- device_hostname
- process_name
- process_cmd_line
- user_name
- time
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT device_hostname, process_name, process_cmd_line, user_name, time FROM hb_process_activity WHERE (LOWER(process_cmd_line) LIKE '%scada_commander%' OR LOWER(process_cmd_line) LIKE '%key.enc%' OR LOWER(process_cmd_line) LIKE '%polymorph_virus%' OR LOWER(process_cmd_line) LIKE '%apocalypse%') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## triage-neural-override
<!-- Triage Neural Override Evidence -->
```agent target=hunter
cite: required
context:
- dns-lead-scoping
- network-beaconing-frequency
- destructive-impact-execution
max_iterations: 6
objective: Determine if any host exhibits the autonomous attack loop of Neural Override
  by correlating DNS resolutions, high-frequency beaconing, and destructive process
  arguments.
success_criteria: A verdict of malicious | suspicious | benign per host, citing the
  evidence rows.
tools:
- endpoint
- network
```

## route-on-verdict
<!-- Route on Verdict -->
if~: "the triage verdict is malicious for at least one host" (confidence: high, judge=hunter)
then: → isolate-and-remediate
indeterminate: → analyst-manual-review
unavailable: → analyst-manual-review (blind_spot: insufficient-tls-visibility)
else: → close-out-hunt

## isolate-and-remediate
<!-- Isolate and Remediate Host -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the host immediately. Terminate any Python processes involved in periodic beaconing. Remove the SystemHelper registry keys and scheduled tasks. If key.enc is present, preserve it for analysis before removal. Delete any scada_commander.py or HuggingFace local models in the malware directory.
```
→ analyst-manual-review

## analyst-manual-review
<!-- Analyst Manual Review -->
```manual target=analyst
Review the cited rows and identify any lateral communication toward PLC IPs. Check hb_file_activity for encryption activity and check for HuggingFace model directories which would indicate the local DialoGPT-medium fallback was used.
```
→ close-out-hunt

## close-out-hunt
<!-- Close out Hunt -->
```manual target=analyst
Document the hosts scanned and the outcome. If SCADA modules were identified on a host, notify the ICS operations team to check for unauthorized PLC commands.
```
→ end
