---
analysis: A single rule might alert on systemd-run, but it would create excessive
  noise during legitimate maintenance. This hunt correlates the precursor web activity
  with the execution and uses a prevalence baseline to distinguish one-off malicious
  injections from vendor-wide software updates.
blind_spots:
- id: http-logging-gap
  question: whether the url_path was visible for encrypted management traffic
  requires: TLS decryption on the appliance or edge proxy
  risk: If the appliance uses HTTPS and traffic is not decrypted for inspection, url_path
    will be unavailable, and the lead query will return zero rows even if exploitation
    occurred.
  stage: api-access-control-bypass
- id: endpoint-visibility-loss
  question: whether the full systemd-run command was captured
  requires: long command-line capture
  risk: If the endpoint sensor truncates long command lines, the upgrade.sh argument
    may be missing, leading to a false negative in the execution query.
  stage: root-privilege-escalation
coverage:
- stage: api-access-control-bypass
  status: covered
  steps:
  - http-upload-lead
- stage: malicious-upgrade-package-extraction
  status: covered
  steps:
  - upgrade-script-prevalence
- stage: root-privilege-escalation
  status: covered
  steps:
  - root-execution-patterns
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: promote-to-detection
  justification: N-able N-central is an RMM tool with extensive access to a client's
    environment; a compromise of the appliance itself allows for automated, root-level
    lateral movement across the entire managed estate. A negative result confirms
    no such unauthenticated RCE chain was successfully completed.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An attacker is exploiting unauthenticated API access to upload and execute
  unsigned upgrade packages, resulting in root code execution through systemd-run
  on N-central appliances.
labels:
- hunt
- attack.t1190
- attack.t1204.002
- attack.t1059.004
- attack.t1548
- execution
- initial access
- privilege escalation
name: N-able N-central Unauthenticated RCE via Upgrade Worker
parameters:
  lookback_days:
    default: '14'
    description: Days of history to examine for exploit attempts.
    from:
      kind: manual
      observed: '2026-11-30'
      ref: standard-hunt-period
    type: number
  nsp_endpoints:
    default:
    - /dms/rest/nac/version-management/uploadNsp
    - /dms/rest/nac/version-management/upgrade
    description: N-central endpoints used for uploading and processing NSP upgrade
      packages.
    from:
      kind: article
      observed: '2026-11-30'
      ref: rapid7-n-central-disclosure
    type: list[string]
  scope_hosts:
    default: []
    description: Optional list of N-central appliance hostnames to narrow the search.
    from:
      kind: manual
      observed: '2026-11-30'
      ref: inventory-list
    type: list[host]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://www.rapid7.com/blog/post/ve-cve-2026-125958-n-able-n-central-privilege-escalation-via-unsigned-upgrade-packages
    gates:
    - dry-run
    - lint
    model: hb_google/gemini-3-flash-preview
rationale: The hunt first scopes to any device running N-able N-central software.
  The lead query focuses on internal management endpoints that should only receive
  traffic from authorized administrators or vendor update servers.
references:
- name: "Rapid7 \u2014 CVE-2026-125958: N-able N-central Privilege Escalation via\
    \ Unsigned Upgrade Packages"
  url: https://www.rapid7.com/blog/post/ve-cve-2026-125958-n-able-n-central-privilege-escalation-via-unsigned-upgrade-packages
related:
- hunt: n-central-internal-api-abuse
  reason: This hunt focuses on the RCE chain; other abuses of the internal API that
    do not involve upgrade packages are covered by a separate hypothesis.
  relation: out-of-scope-alternative
scenario:
  stages:
  - name: Internal API Authentication Bypass
    observables:
    - /dms/rest/nac/version-management/uploadNsp
    - /dms/rest/nac/version-management/upgrade
    - CVE-2026-86206
    - CVE-2026-86207
    slug: api-access-control-bypass
    tactic: initial-access
    techniques:
    - T1190
  - name: Malicious NSP Package Extraction
    observables:
    - /opt/nable/var/ncsai/scripts/ManageVersionChild.sh
    - n-central-upgrade/upgrade.sh
    - zstd --decompress --stdout --force
    - tar --extract --warning=no-timestamp
    - .nsp
    - .sha2
    - .zstd
    slug: malicious-upgrade-package-extraction
    tactic: execution
    techniques:
    - T1204.002
    - T1059.004
  - name: Root Code Execution via systemd-run
    observables:
    - systemd-run --unit=nos-upgrade
    - nos-upgrade
    - upgrade.sh
    - network-online.target
    - CVE-2026-125958
    slug: root-privilege-escalation
    tactic: privilege-escalation
    techniques:
    - T1548
  summary: An unauthenticated attacker chains authentication bypass vulnerabilities
    in N-able N-central internal APIs to gain administrative access, then uploads
    a malicious, unsigned NSP upgrade package. The appliance's upgrade worker extracts
    this package and executes an attacker-provided shell script as the root user via
    systemd-run, resulting in full remote code execution.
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
  web:
    category: siem
    name: Web server / proxy logs
    telemetry:
    - network
tlp: clear
type: investigation
---


# N-able N-central Unauthenticated RCE via Upgrade Worker

This hunt identifies exploitation of a vulnerability chain in N-able N-central (CVE-2026-125958, CVE-2026-86206, CVE-2026-86207). It begins by scoping to known N-central installations, then identifies suspicious POST activity to version management endpoints as a lead. If suspicious traffic is found, the hunt fans out to search for root-level execution of upgrade scripts via systemd-run and stack-counts these scripts across the fleet to isolate malicious activity from legitimate updates.

## scope-n-central-appliances
<!-- Scope N-central appliances -->
Identify hosts running N-central software to narrow the hunt scope.

```sqlite target=endpoint role=scoping
~~~yaml
expected: A list of hostnames belonging to N-central appliances. Silence means no
  N-central software was found in the inventory.
reads:
- device_hostname
- package_name
- vendor_name
silence: not_evidence_of_absence
source: hb_software_inventory
verified: dry-run
verified_at: '2026-12-01'
~~~
SELECT DISTINCT device_hostname FROM hb_software_inventory WHERE LOWER(package_name) LIKE '%n-central%' OR LOWER(vendor_name) LIKE '%n-able%'
```

## http-upload-lead
<!-- Suspicious N-central API POST activity -->
Identify potential unauthenticated POST requests to the version management API as a cheap lead.

```sqlite target=web role=triage params=(nsp_endpoints=nsp_endpoints, scope_hosts=scope_hosts, lookback_days=lookback_days)
~~~yaml
expected: POST requests to the version management endpoints. Silence suggests no unauthenticated
  upload or upgrade attempts occurred.
reads:
- device_hostname
- src_endpoint_ip
- url_path
- http_method
- user_agent
- time
silence: not_evidence_of_absence
source: hb_http_activity
verified: dry-run
verified_at: '2026-12-01'
~~~
SELECT device_hostname, src_endpoint_ip, url_path, user_agent, time FROM hb_http_activity WHERE (instr(',' || '{{nsp_endpoints}}' || ',', ',' || url_path || ',') > 0) AND http_method = 'POST' AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## lead-agent
<!-- Screen the lead activity -->
```agent target=hunter
cite: required
context:
- http-upload-lead
max_iterations: 3
objective: Examine the source IPs and timing of POST requests to the NSP endpoints
  to identify suspicious patterns.
success_criteria: A per-host verdict of suspicious | benign for the HTTP lead.
tools:
- endpoint
- web
```

## gate-on-lead
<!-- Proceed on suspicious lead -->
if~: "the lead-agent identifies at least one host with suspicious POST activity" (confidence: high, judge=hunter)
then: → investigation-fan-out
indeterminate: → analyst-review
unavailable: → analyst-review (blind_spot: http-logging-gap)
else: → close-out

## investigation-fan-out
<!-- Investigate execution and rarity -->
parallel:
- → root-execution-patterns
- → upgrade-script-prevalence
join: → triage-agent

## root-execution-patterns
<!-- Root execution via systemd-run -->
Detect the final step of the exploit where the upgrade script runs as root via systemd.

```sqlite target=endpoint role=detection-candidate params=(scope_hosts=scope_hosts, lookback_days=lookback_days)
~~~yaml
expected: A bash execution of upgrade.sh via systemd-run with root privileges. This
  matches the reported RCE tradecraft.
reads:
- device_hostname
- process_cmd_line
- user_name
- integrity_level
- time
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-01'
~~~
SELECT device_hostname, process_cmd_line, user_name, time FROM hb_process_activity WHERE LOWER(process_cmd_line) LIKE '%systemd-run%' AND LOWER(process_cmd_line) LIKE '%nos-upgrade%' AND LOWER(process_cmd_line) LIKE '%upgrade.sh%' AND (LOWER(user_name) = 'root' OR integrity_level = 'System') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## upgrade-script-prevalence
<!-- Upgrade script prevalence -->
Isolate rare upgrade script executions that stand out from vendor maintenance.

```sqlite target=endpoint role=baseline params=(scope_hosts=scope_hosts, lookback_days=lookback_days)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: Rare upgrade.sh command lines. Legitimate vendor upgrades should appear
  fleet-wide.
prevalence:
  by: device_hostname
  key:
  - cmd
  rare_below: 3
reads:
- device_hostname
- process_cmd_line
- time
silence: not_evidence_of_absence
source: hb_process_activity
verified: dry-run
verified_at: '2026-12-01'
~~~
SELECT LOWER(process_cmd_line) AS cmd, COUNT(DISTINCT device_hostname) AS host_count, MIN(time) AS first_seen FROM hb_process_activity WHERE LOWER(process_cmd_line) LIKE '%upgrade.sh%' AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY 1 HAVING host_count <= 3 ORDER BY host_count ASC
```

## triage-agent
<!-- Synthesize exploit evidence -->
```agent target=hunter
cite: required
context:
- lead-agent
- root-execution-patterns
- upgrade-script-prevalence
max_iterations: 6
objective: Determine if the unauthenticated web POSTs led to the execution of a rare
  root-level upgrade script.
success_criteria: A verdict per host with supporting evidence citations.
tools:
- endpoint
- web
```

## route-on-verdict
<!-- Route on triage verdict -->
if~: "the triage-agent verdict is malicious for at least one host" (confidence: high, judge=hunter)
then: → isolate-host
indeterminate: → analyst-review
unavailable: → analyst-review (blind_spot: endpoint-visibility-loss)
else: → close-out

## isolate-host
<!-- Isolate compromised appliance -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the N-central appliance from the network and revoke any active administrative sessions established during the exploit window.
```
→ analyst-review

## analyst-review
<!-- Forensic analyst review -->
```manual target=analyst
Manually inspect the isolated appliance for the presence of n-central-upgrade/upgrade.sh. Review process logs for lateral movement attempts using the appliance's root credentials.
```
→ end

## close-out
<!-- Close out hunt -->
```manual target=analyst
Record the legitimate source of any identified upgrade activity. If false positives occurred, document the vendor's update pattern to tune future runs of this hunt.
```
→ end
