---
analysis: A detection rule matches a single URI. This hunt correlates vulnerability
  data (exposure) with behavioral evidence (URI hit + source IP spray patterns) across
  three surfaces to distinguish a successful compromise from generic internet scanning.
blind_spots:
- id: http-body-blind-spot
  question: Whether an exploit payload was delivered via a POST request to a non-suspicious
    URI.
  requires: WAF or Proxy logs with full request body contents
  risk: Command injection via CyberPanel or PHP-CGI could be delivered in a way that
    avoids simple URI path matching.
  stage: web-application-exploitation
- id: incomplete-vuln-inventory
  question: Whether a shadow IT host exists that is vulnerable but missed by scans.
  requires: hb_vulnerability_finding with 100% coverage of DMZ assets
  risk: The gate relies on accurate vulnerability records; a missing record would
    prevent the behavioral queries from running on that host.
  stage: web-application-exploitation
coverage:
- stage: external-reconnaissance-scanning
  status: covered
  steps:
  - detect-exploit-uris
  - detect-password-spraying
- stage: web-application-exploitation
  status: covered
  steps:
  - identify-vulnerable-targets
  - detect-exploit-uris
- stage: credential-access-brute-force
  status: covered
  steps:
  - detect-password-spraying
- reason: "Belongs to another part of the 'Countering AI with AI: Reconstructing UAT-10147\u2019\
    s observed operational attack chain' series."
  stage: persistence-web-shells
  status: out_of_scope
- reason: "Belongs to another part of the 'Countering AI with AI: Reconstructing UAT-10147\u2019\
    s observed operational attack chain' series."
  stage: rdp-password-guessing
  status: out_of_scope
- reason: "Belongs to another part of the 'Countering AI with AI: Reconstructing UAT-10147\u2019\
    s observed operational attack chain' series."
  stage: resource-hijacking-rsa-factoring
  status: out_of_scope
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: keep-as-periodic-hunt
  justification: UAT-10147 uses AI to refactor and deploy exploits at massive scale.
    A negative result across the exposed estate provides assurance that AI-driven
    exploitation of these critical CVEs is not active.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An adversary is using AI-assisted tools to scale target identification
  and exploitation of internet-facing web applications, specifically targeting known
  vulnerabilities in PHP and CyberPanel to establish a beachhead.
labels:
- hunt
- attack.t1190
- attack.t1595
- attack.t1110
- attack.t1110.003
- credential access
- impact
- initial access
- persistence
- reconnaissance
name: UAT-10147 AI-Assisted Web Reconnaissance and Access
parameters:
  cve_ids:
    default:
    - CVE-2024-4577
    - CVE-2024-51567
    description: CVEs targeted by UAT-10147 against PHP and CyberPanel.
    from:
      kind: article
      observed: '2026-12-03'
      ref: talos-uat-10147
    type: list[string]
  exploit_paths:
    default:
    - /databases/upgrademysqlstatus
    - /cgi-bin/php-cgi.exe
    description: Public exploit paths for CVE-2024-51567 (CyberPanel) and CVE-2024-4577
      (PHP-CGI). These paths come from public advisories, not from the Talos article.
    from:
      kind: manual
      observed: '2026-12-04'
      ref: public-cve-advisories
    type: list[path]
  lookback_days:
    default: '14'
    description: Days of history to examine.
    from:
      kind: manual
      observed: '2024-11-01'
      ref: standard-retention
    type: number
  scope_hosts:
    default: []
    description: Limit behavior queries to specific hosts; leave empty for whole estate.
    from:
      kind: manual
      observed: '2024-11-01'
      ref: analyst-scoping
    type: list[host]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://blog.talosintelligence.com/countering-ai-with-ai-reconstructing-uat-10147s-observed-operational-attack-chain/
    gates:
    - dry-run
    - lint
    model: hb_google/gemini-3-flash-preview
rationale: Focus on internet-exposed web servers and CMS instances (WordPress). Narrow
  the lookback if noise from broad scanning is too high.
references:
- name: "Cisco Talos \u2014 Countering AI with AI: Reconstructing UAT-10147\u2019\
    s observed operational attack chain"
  url: https://blog.talosintelligence.com/countering-ai-with-ai-reconstructing-uat-10147s-observed-operational-attack-chain/
related:
- hunt: uat-10147-web-shell-persistence
  reason: This hunt focuses on access; a follow-on hunt is required for the web shells
    used for persistence once access is established.
  relation: follows
scenario:
  stages:
  - name: External reconnaissance and scanning
    observables:
    - Scanning activity against 650,000+ internet-facing systems
    - Target lists focusing on Asia-Pacific region
    slug: external-reconnaissance-scanning
    tactic: reconnaissance
    techniques:
    - T1595
  - name: Web application exploitation
    observables:
    - CVE-2024-4577 (PHP CGI)
    - CVE-2024-51567 (CyberPanel)
    - ArcGIS service exploitation attempts
    - WordPress intrusion attempts
    - upgrademysqlstatus URI access
    slug: web-application-exploitation
    tactic: initial-access
    techniques:
    - T1190
  - name: Credential brute force and spraying
    observables:
    - Iterative password guessing against web services
    - Use of password dictionaries for spray attacks
    slug: credential-access-brute-force
    tactic: credential-access
    techniques:
    - T1110
    - T1110.003
  - name: Persistence via web shells
    observables:
    - Attempted ASPX web shell upload (persistence not confirmed)
    - AI-assisted script iteration with lengthy template-based comments
    slug: persistence-web-shells
    tactic: persistence
    techniques:
    - T1505.003
  - name: RDP password guessing
    observables:
    - RDP password guessing (no verified credentials per Talos)
    slug: rdp-password-guessing
    tactic: credential-access
    techniques:
    - T1110.001
  - name: RSA key factoring attempts
    observables:
    - cado-nfs
    - msieve
    - yafu
    - gnfs-lasieve4I14e
    - worktodo.ini
    - Lattice sieving subprocesses (q-range 12,420,000 to 12,440,000)
    - Quadratic sieve relation records
    slug: resource-hijacking-rsa-factoring
    tactic: impact
    techniques:
    - T1496
  summary: UAT-10147 conducted large-scale reconnaissance and targeted exploitation
    of web applications, specifically leveraging CVE-2024-4577 (PHP) and CVE-2024-51567
    (CyberPanel). The campaign progressed from scanning to credential attacks and
    attempted web shell uploads, culminating in resource-intensive attempts to recover RSA
    private keys using specialized factoring tools like CADO-NFS and Msieve.
series:
  index: 1
  slug: countering-ai-with-ai-reconstructing-uat-10147-s-observed-operational-attack-chain
  title: "Countering AI with AI: Reconstructing UAT-10147\u2019s observed operational\
    \ attack chain"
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
  identity:
    category: identity
    name: Identity / sign-in telemetry
    telemetry:
    - identity
  web:
    category: siem
    name: Web server / proxy logs
    telemetry:
    - network
tlp: clear
type: investigation
---


# UAT-10147 AI-Assisted Web Reconnaissance and Access

This hunt reconstructs the initial access phase of UAT-10147 operations. This actor use AI to refactor exploit code and automate the scanning of hundreds of thousands of hosts. The hunt follows a gated flow: first identifying hosts in the estate that remain vulnerable to the group's primary CVEs (CVE-2024-4577 and CVE-2024-51567), then fanning out to search for specific URI-based exploitation attempts and password spray patterns. An agent weighs these signals together to distinguish targeted intrusions from generic internet noise.

## identify-vulnerable-targets
<!-- Inventory vulnerable web infrastructure -->
Identify hosts in the estate that carry the CVEs UAT-10147 is known to exploit.

```sqlite target=endpoint role=scoping params=(cve_ids=cve_ids)
~~~yaml
expected: Rows identify specific vulnerable assets by resource_uid and title. Silence
  suggests the estate is not exposed to these specific CVEs.
reads:
- device_uid
- resource_uid
- title
- cve_uid
- severity
- severity_id
- first_seen
silence: not_evidence_of_absence
source: hb_vulnerability_finding
verified: dry-run
verified_at: '2026-12-04'
~~~
SELECT device_uid, resource_uid, title AS resource_name, cve_uid, severity, severity_id, first_seen FROM hb_vulnerability_finding WHERE instr(',' || '{{cve_ids}}' || ',', ',' || cve_uid || ',') > 0
```

## assess-exposure-gate
<!-- Assess exposure risk -->
```agent target=hunter
cite: required
context:
- identify-vulnerable-targets
max_iterations: 3
objective: Summarize the vulnerable hosts found and determine if the exposure warrants
  a behavioral search.
success_criteria: A verdict citing specific host IDs for follow-up.
tools:
- endpoint
- identity
- web
```

## gate-on-risk
<!-- Gate on risk -->
if~: "The assess-exposure-gate verdict identifies vulnerable hosts that require monitoring." (confidence: high, judge=hunter)
then: → gather-telemetry
indeterminate: → no-vulnerabilities-found-task
unavailable: → no-vulnerabilities-found-task (blind_spot: incomplete-vuln-inventory)
else: → no-vulnerabilities-found-task

## no-vulnerabilities-found-task
<!-- Acknowledge inventory result and proceed -->
```manual target=analyst
Vulnerability inventory shows no affected hosts. However, internet-facing assets are often exploited before they appear in scans. Proceed to gather-telemetry to search for active exploitation signs.
```
→ gather-telemetry

## gather-telemetry
<!-- Gather behavioral telemetry -->
parallel:
- → detect-exploit-uris
- → detect-password-spraying
join: → triage-malicious-activity

## detect-exploit-uris
<!-- Search for exploitation URIs -->
Identify HTTP requests targeting paths associated with CyberPanel and PHP-CGI exploits.

```sqlite target=web role=detection-candidate params=(exploit_paths=exploit_paths, scope_hosts=scope_hosts, lookback_days=lookback_days)
~~~yaml
expected: Requests to /upgrademysqlstatus or /php-cgi.exe. Silence suggests no URI-based
  exploitation occurred during the window.
reads:
- device_hostname
- url_path
- url_full
- src_endpoint_ip
- status_code
- user_agent
- time
silence: not_evidence_of_absence
source: hb_http_activity
verified: dry-run
verified_at: '2026-12-04'
~~~
SELECT device_hostname, url_path, url_full, src_endpoint_ip, status_code, user_agent, time FROM hb_http_activity WHERE instr(',' || '{{exploit_paths}}' || ',', ',' || LOWER(url_path) || ',') > 0 AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## detect-password-spraying
<!-- Search for password spraying -->
Identify external source IPs with high authentication failure rates across the estate.

```sqlite target=identity role=baseline params=(scope_hosts=scope_hosts, lookback_days=lookback_days)
~~~yaml
baseline:
  compare: prior_equal_window
  window: '{{lookback_days}}d'
expected: An IP address failing authentication repeatedly across multiple accounts
  or hosts. host_count > 1 identifies spraying.
prevalence:
  by: device_hostname
  key:
  - src_endpoint_ip
  rare_below: 3
reads:
- src_endpoint_ip
- device_hostname
- status_id
- time
silence: evidence_of_absence
source: hb_auth_signin
verified: dry-run
verified_at: '2026-12-04'
~~~
SELECT src_endpoint_ip, COUNT(DISTINCT device_hostname) AS host_count, COUNT(*) AS fail_count, MIN(time) AS first_fail, MAX(time) AS last_fail FROM hb_auth_signin WHERE status_id = 2 AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY src_endpoint_ip HAVING fail_count > 10 OR host_count > 1
```

## triage-malicious-activity
<!-- Triage malicious activity -->
```agent target=hunter
cite: required
context:
- assess-exposure-gate
- detect-exploit-uris
- detect-password-spraying
max_iterations: 6
objective: Determine if any host shows evidence of successful exploitation (URI hit
  on vulnerable host) or targeted credential attacks. Correlate the src_endpoint_ip
  from password spraying results with the src_endpoint_ip performing URI-based exploitation.
success_criteria: A final verdict for each host citing relevant rows and CVE IDs.
tools:
- endpoint
- identity
- web
```

## route-on-verdict
<!-- Route on verdict -->
if~: "the triage verdict is malicious for at least one host" (confidence: high, judge=hunter)
then: → isolate-compromised-host
indeterminate: → analyst-triage-review
unavailable: → analyst-triage-review (blind_spot: http-body-blind-spot)
else: → close-benign

## isolate-compromised-host
<!-- Isolate compromised host -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the compromised web server from the network. Collect a memory image and all web access logs for detailed forensics. Reset any administrative credentials associated with the host.
```
→ analyst-triage-review

## analyst-triage-review
<!-- Analyst triage review -->
```manual target=analyst
Verify the agent's triage results. Check the source IPs against threat intelligence for UAT-10147. If confirmed, follow the web shell persistence hunt (slug: uat-10147-web-shell-persistence) to look for secondary stages.
```
→ close-benign

## close-benign
<!-- Close out: Benign -->
```manual target=analyst
Document the search for URI hits and auth failures. Note that while some noise was detected, no successful intrusion evidence was found.
```
→ end
