---
analysis: A standard detection for winget or powershell would be too noisy for many
  estates. This hunt pivots between network activity (DNS lure) and endpoint prevalence
  (rare Deno deployment), using an agent to weigh the relationship before recommending
  isolation.
blind_spots:
- id: short-dns-retention
  question: Whether the lure was visited prior to the current lookback window
  requires: Long-term DNS query logging
  risk: The initial access event may have occurred weeks before the backdoor activity
    is detected, falling outside the DNS log window.
  stage: malicious-domain-redirection
- id: no-script-logging
  question: What exact command was pasted and run in the terminal
  requires: PowerShell Script Block Logging (Event ID 4104)
  risk: Without script block logging, the process activity may only show powershell.exe
    with no command-line arguments if the user pasted directly into an interactive
    session.
  stage: user-driven-powershell-paste
- id: endpoint-visibility-gaps
  question: Whether Deno was installed on a host not reporting to the central lake
  requires: Endpoint agent coverage on all developer machines
  risk: Unmanaged or shadow-IT devices used by developers may follow the lure but
    never report the Deno installation to defenders.
  stage: winget-runtime-installation
coverage:
- stage: malicious-domain-redirection
  status: covered
  steps:
  - dns-lure-lead
- stage: user-driven-powershell-paste
  status: covered
  steps:
  - pasted-script-blocks
- stage: winget-runtime-installation
  status: covered
  steps:
  - deno-runtime-prevalence
- reason: 'Belongs to another part of the ''ClickFix Incident Response: A No-Shame
    Playbook | Huntress'' series.'
  stage: endpoint-persistence-setup
  status: out_of_scope
- reason: 'Belongs to another part of the ''ClickFix Incident Response: A No-Shame
    Playbook | Huntress'' series.'
  stage: blockchain-backdoor-c2
  status: out_of_scope
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: promote-to-detection
  justification: ClickFix lures bypass traditional technical controls by use of user
    trust; identifying the transition from network lure to uncommon runtime deployment
    is a critical early-stage detection opportunity.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An adversary is using a spoofed Docker landing page to trick users into
  pasting a PowerShell command that installs the Deno runtime via winget, establishing
  an initial foothold for a backdoor.
labels:
- hunt
- attack.t1190
- attack.t1059.001
- attack.t1053.005
- attack.t1547.001
- command and control
- execution
- initial access
- persistence
name: ClickFix Lure and Deno Runtime Deployment
parameters:
  lookback_days:
    default: '14'
    description: Days of history to examine.
    type: number
  lure_domains:
    default:
    - docker.com-secure-sandbox-for-ai-agent.workers.dev
    description: Specific ClickFix lure domains observed in research.
    from:
      kind: article
      observed: '2026-12-04'
      ref: https://www.huntress.com/blog/clickfix-incident-response
    type: list[domain]
  scope_hosts:
    default: []
    description: Optional list of hosts to focus on after the lead step; leave empty
      to hunt across the entire estate.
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
rationale: The lead step use known ClickFix domains. If the DNS logs have short retention,
  consider increasing the lookback or checking proxy logs for the same domain patterns.
references:
- name: 'ClickFix Incident Response: A No-Shame Playbook | Huntress'
  url: https://www.huntress.com/blog/clickfix-incident-response
related:
- hunt: endpoint-persistence-setup
  reason: This hunt identifies the initial compromise; persistence via Run keys and
    Scheduled Tasks follows immediately.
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
  index: 1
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
tlp: clear
type: investigation
---


# ClickFix Lure and Deno Runtime Deployment

An adversary lures a user to a spoofed Docker page and tricks them into pasting a malicious PowerShell command. The hunt identifies initial hits by finding hosts that resolved the spoofed domains. If a lead is found, the hunt fans out to look for the specific PowerShell script blocks associated with the verification paste and the deployment of the Deno runtime. By stack-counting the Deno runtime across the fleet, the hunt identifies rare instances where an intruder uses this legitimate developer tool as a malicious backdoor environment. Finally, an analyst isolates the host and revokes sessions if the triage agent confirms the compromise chain.

## dns-lure-lead
<!-- DNS lookups for spoofed lures -->
Identify hosts that have interacted with the reported ClickFix landing pages as a starting point.

```sqlite target=endpoint role=scoping params=(lookback_days=lookback_days, lure_domains=lure_domains)
~~~yaml
expected: Rows indicate specific hosts that visited the fake verification page. Silence
  proves these specific domains were not queried in the lookback period.
reads:
- device_hostname
- query_hostname
- time
silence: evidence_of_absence
source: hb_dns_activity
verified: dry-run
verified_at: '2026-12-05'
~~~
SELECT device_hostname, query_hostname, time FROM hb_dns_activity WHERE instr(',' || '{{lure_domains}}' || ',', ',' || LOWER(query_hostname) || ',') > 0 AND time >= datetime('now', '-{{lookback_days}} days')
```

## evaluate-dns-lure
<!-- Evaluate DNS lead -->
```agent target=hunter
cite: required
context:
- dns-lure-lead
max_iterations: 3
objective: Determine which hosts visited confirmed ClickFix lures and should be investigated
  for subsequent command execution.
success_criteria: A verdict of suspicious or malicious for any host resolving the
  known lure domain.
tools:
- endpoint
```

## gate-lure-hit
<!-- Gate on lure hit -->
if~: "the agent finds at least one host resolved a confirmed ClickFix lure domain" (confidence: high, judge=hunter)
then: → deep-dive-corroboration
indeterminate: → analyst-confirmation
unavailable: → analyst-confirmation (blind_spot: short-dns-retention)
else: → close-out-hunt

## deep-dive-corroboration
<!-- Fan-out for execution evidence -->
parallel:
- → pasted-script-blocks
- → deno-runtime-prevalence
join: → final-triage

## pasted-script-blocks
<!-- PowerShell verification paste content -->
Find script blocks where the user runs winget to install Deno, a high-fidelity indicator of ClickFix activity.

```sqlite target=endpoint role=detection-candidate params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
expected: PowerShell script blocks containing winget install deno or Deno execution
  patterns. Silence proves the specific pasted command was not captured.
reads:
- actor_user_name
- device_hostname
- script_content
- time
silence: not_evidence_of_absence
source: hb_script_activity
verified: dry-run
verified_at: '2026-12-05'
~~~
SELECT device_hostname, script_content, actor_user_name, time FROM hb_script_activity WHERE (LOWER(script_content) LIKE '%winget%' AND LOWER(script_content) LIKE '%deno%') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## deno-runtime-prevalence
<!-- Rare Deno runtime execution -->
Stack-count the Deno runtime across the fleet to identify rare, user-installed instances that suggest backdoors.

```sqlite target=endpoint role=baseline params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: Instances of deno.exe running on very few hosts. Fleet-wide use suggests
  legitimate developer activity; rare use suggests a backdoor.
prevalence:
  by: device_hostname
  key:
  - binary_name
  rare_below: 5
reads:
- device_hostname
- process_cmd_line
- process_name
- time
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-05'
~~~
SELECT LOWER(process_name) AS binary_name, COUNT(DISTINCT device_hostname) AS host_count, MIN(time) AS first_seen FROM hb_process_activity WHERE (LOWER(process_name) LIKE '%deno.exe' OR LOWER(process_cmd_line) LIKE '%deno%') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY 1 ORDER BY host_count ASC
```

## final-triage
<!-- Triage compromise chain -->
```agent target=hunter
cite: required
context:
- evaluate-dns-lure
- pasted-script-blocks
- deno-runtime-prevalence
max_iterations: 6
objective: Determine if the combination of visiting the Docker lure, running a winget
  command, and executing a rare Deno runtime constitutes a successful ClickFix intrusion.
success_criteria: A malicious verdict for any host showing both the network lure hit
  and the subsequent runtime installation activity.
tools:
- endpoint
```

## route-on-evidence
<!-- Route on final triage -->
if~: "the triage verdict is malicious for at least one host" (confidence: high, judge=hunter)
then: → isolate-compromised-host
indeterminate: → analyst-confirmation
unavailable: → analyst-confirmation (blind_spot: endpoint-visibility-gaps)
else: → close-out-hunt

## isolate-compromised-host
<!-- Isolate host and revoke sessions -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the host immediately. Revoke all active cloud, VPN, and identity provider sessions for the user account assigned to this host to prevent token reuse.
```
→ analyst-confirmation

## analyst-confirmation
<!-- Analyst confirmation and review -->
```manual target=analyst
Review the script contents and prevalence count. If the Deno runtime is rare and the script matches ClickFix patterns, verify persistence using the follow-on endpoint-persistence-setup hunt. If the host is isolated, begin evidence collection for the Deno binary.
```
→ end

## close-out-hunt
<!-- Close out hunt -->
```manual target=analyst
Document the hosts examined. If lure hits were found without subsequent execution, recommend security awareness training for those users specifically regarding ClickFix lures.
```
→ end
