---
analysis: This is a hunt because it correlates rare service registry changes with
  behavioral process interactions. A single detection rule
  would likely false positive on legitimate administrative service changes or miss
  the multi-stage nature of a BYOVSDLL exploit.
blind_spots:
- id: no-registry-auditing
  owner: Endpoint Security Team
  question: whether service configuration changes were made
  remediation: Deploy a GPO to enable Success/Failure auditing for the HKLM\SYSTEM\CurrentControlSet\Services
    hive.
  requires: hb_registry_activity with HKLM auditing enabled
  risk: Adversaries can modify service keys to enable PPL without being detected by
    historical telemetry if auditing is off.
  stage: persistence-registry-tampering-for-ppl
- id: handle-request-masking
  owner: EDR Engineering Team
  question: whether a process successfully accessed LSASS memory using obfuscated
    techniques
  remediation: Enable LSA Protection (RunAsPPL) globally to force unauthorized requests
    to fail regardless of the bypass attempt.
  requires: hb_process_activity with high-fidelity handle monitoring
  risk: Adversaries may use direct syscalls that bypass the standard WinAPI monitored
    by some EDRs.
  stage: credential-access-lsass-tampering
coverage:
- stage: defense-evasion-service-artifact-deployment
  status: covered
  steps:
  - prevalence-service-tampering
- stage: persistence-registry-tampering-for-ppl
  status: covered
  steps:
  - prevalence-service-tampering
- stage: execution-vulnerable-service-invocation
  status: covered
  steps:
  - behavioural-svchost-security-access
- stage: credential-access-lsass-tampering
  status: covered
  steps:
  - behavioural-svchost-security-access
- stage: defense-evasion-edr-silencing
  status: covered
  steps:
  - behavioural-svchost-security-access
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: keep-as-periodic-hunt
  justification: Protected Process Light (PPL) is a critical security boundary for
    identity storage and security agents; verifying its integrity across the fleet
    is a high-value assurance activity.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An adversary with local administrative access is bypassing Protected Process
  Light (PPL) by downgrading a system service to a vulnerable version and modifying
  registry keys to execute code in a PPL context, subsequently targeting LSASS or
  EDR agents.
labels:
- hunt
- attack.t1003.001
- attack.t1068
- attack.t1543.003
- attack.t1562.001
- attack.t1564
- credential access
- defense evasion
- execution
- persistence
name: Bypassing Protected Process Light via Service Downgrade and Tampering
parameters:
  edr_processes:
    default:
    - msmpeng.exe
    - mssense.exe
    - cyserver.exe
    - sentinelagent.exe
    - csfalconservice.exe
    description: List of EDR agent executable names to monitor for unauthorized access.
    from:
      kind: manual
      observed: '2024-12-01'
      ref: analyst-defined
    type: list[string]
  lookback_days:
    default: '14'
    description: Days of history to examine.
    from:
      kind: manual
      observed: '2024-12-01'
      ref: standard-retention
    type: number
  scope_hosts:
    default: []
    description: Optional list of hostnames to narrow the search.
    from:
      kind: manual
      observed: '2024-12-01'
      ref: analyst-defined
    type: list[host]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/
    gates:
    - dry-run
    - lint
    model: hb_google/gemini-3-flash-preview
rationale: Focus on hosts where LSA Protection (RunAsPPL) or a PPL-protected EDR agent is the main control against credential theft and tampering. Vulnerability scan status does not narrow the scope, since the technique works on fully patched hosts, with the attacker bringing the old, vulnerable DLL and its catalog file.
references:
- name: "Unit 42 \u2014 Pushing the Boundaries of PPL: EDR Tampering via PPLhost"
  url: https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/
related:
- hunt: byovd-kernel-tampering
  reason: While this hunt focuses on DLL-based service downgrades, kernel-level bypasses
    (BYOVD) are a related method to bypass PPL.
  relation: sibling
scenario:
  stages:
  - name: Deployment of Vulnerable Service Artifacts
    observables:
    - tapisrv.dll
    - Creation of valid catalog files from older Windows versions to validate unsigned
      DLLs
    slug: defense-evasion-service-artifact-deployment
    tactic: defense-evasion
    techniques:
    - T1564
  - name: Service Registry Tampering for PPL Elevation
    observables:
    - HKLM\System\CurrentControlSet\Services\*\Parameters\ServiceDll
    - LaunchProtected set to 2
    - ObjectName set to LocalSystem
    - RequiredPrivileges set to SeDebugPrivilege
    slug: persistence-registry-tampering-for-ppl
    tactic: persistence
    techniques:
    - T1543.003
  - name: Execution of Vulnerable PPL Service
    observables:
    - svchost.exe launching as PPL
    - Loading of tapisrv.dll (CVE-2024-26230)
    slug: execution-vulnerable-service-invocation
    tactic: execution
    techniques:
    - T1068
  - name: LSASS Memory Dumping from PPL Context
    observables:
    - svchost.exe requesting process handles for lsass.exe
    - Creation of .dmp files
    - Custom service entry point routines for memory dumping
    slug: credential-access-lsass-tampering
    tactic: credential-access
    techniques:
    - T1003.001
  - name: EDR Agent Tampering
    observables:
    - Accessing or terminating EDR processes from a PPL svchost.exe
    slug: defense-evasion-edr-silencing
    tactic: defense-evasion
    techniques:
    - T1562.001
  summary: An attacker with administrative privileges bypasses Windows Protected Process
    Light (PPL) by downgrading a system service to a vulnerable version and modifying
    its registry configuration to launch as PPL. This allows the attacker to exploit
    the vulnerable service to execute code within a protected environment, enabling
    them to dump LSASS memory or tamper with EDR agents that are otherwise shielded
    from administrative access.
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


# Bypassing Protected Process Light via Service Downgrade and Tampering

This hunt identifies exposure to the PPLhost bypass technique. The scenario involves Bring Your Own Vulnerable Service DLL (BYOVSDLL) where an attacker downgrades a service (like Telephony) to an older, vulnerable version (CVE-2024-26230), then uses the Service Control Manager to launch it as a Protected Process Light (PPL). Once elevated, the attacker can access the memory of LSASS or silence EDR agents. The hunt baselines rare service-path modifications, and detects svchost.exe processes attempting to access security-critical process memory.

## prevalence-service-tampering
<!-- Prevalence of non-standard service DLLs and PPL settings -->
Find services modified to load binaries from non-standard paths or forced into a PPL context.

```sqlite target=endpoint role=baseline params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: Rare registry modifications for service DLL paths or protection levels.
  Legitimate fleet management tools might appear, but one-off changes are suspicious.
prevalence:
  by: device_hostname
  key:
  - reg_target
  - reg_value_data
  rare_below: 5
reads:
- device_hostname
- reg_target
- reg_value_data
- time
silence: not_evidence_of_absence
source: hb_registry_activity
verified: dry-run
verified_at: '2026-12-02'
~~~
SELECT reg_target, reg_value_data, COUNT(DISTINCT device_hostname) AS host_count, MIN(time) AS first_seen FROM hb_registry_activity WHERE ( (LOWER(reg_target) LIKE '%\\services\\%\\parameters\\servicedll' AND LOWER(reg_value_data) NOT LIKE 'c:\\windows\\system32\\%') OR (LOWER(reg_target) LIKE '%\\services\\%\\launchprotected' AND reg_value_data = '2') ) AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY reg_target, reg_value_data HAVING host_count <= 5 ORDER BY host_count ASC
```

## behavioural-svchost-security-access
<!-- svchost.exe accessing LSASS or EDR memory -->
Detect svchost.exe processes requesting handles to LSASS or EDR agents, the ultimate goal of the PPLhost bypass.

```sqlite target=endpoint role=detection-candidate params=(lookback_days=lookback_days, edr_processes=edr_processes, scope_hosts=scope_hosts)
~~~yaml
expected: Instances of svchost.exe opening handles to protected processes. This behavior
  is rare for system services and indicates a potential PPL context exploitation.
reads:
- device_hostname
- actor_process_name
- process_name
- granted_access
- time
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-02'
~~~
SELECT device_hostname, actor_process_name, process_name, granted_access, time FROM hb_process_activity WHERE activity_id = 3 AND LOWER(actor_process_name) LIKE '%\\svchost.exe' AND (LOWER(process_name) LIKE '%\\lsass.exe' OR instr(',' || '{{edr_processes}}' || ',', ',' || LOWER(process_name) || ',') > 0) AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## agent-triage-exposure
<!-- Evaluate PPLhost exposure -->
```agent target=hunter
cite: required
context:
- prevalence-service-tampering
- behavioural-svchost-security-access
max_iterations: 4
objective: Determine which hosts show signs of service tampering and PPL bypass, citing
  specific registry modifications and suspicious svchost process access.
success_criteria: A verdict of malicious | suspicious | benign per host, citing relevant
  rows.
tools:
- endpoint
```

## decision-route-results
<!-- Route results -->
if~: "the agent finds evidence of service tampering combined with suspicious process access on any host" (confidence: high, judge=hunter)
then: → task-remediation-review
indeterminate: → task-remediation-review
unavailable: → task-remediation-review (blind_spot: no-registry-auditing)
else: → task-close-out

## task-remediation-review
<!-- Remediation planning -->
```manual target=analyst
Review affected hosts for unauthorized registry values (ServiceDll, LaunchProtected). Restore default service configurations. Enable Credential Guard so that LSASS memory no longer holds NTLM hashes or Kerberos TGTs. Audit admin sessions on the affected systems for the relevant time window.
```
→ end

## task-close-out
<!-- Close out hunt -->
```manual target=analyst
Confirm the absence of PPLhost activity. Note any rare but benign service configurations discovered to refine future baselines.
```
→ end
