---
analysis: A detection rule on cross-forest RMS traffic fires on every legitimate collaborator.
  This hunt uses correlation between the authentication layer and the application
  internal database to find specific mismatches that indicate forgery.
blind_spots:
- id: no-sql-audit
  question: Which identity was forged within the RAC?
  requires: hb_datastore_activity with SQL Server auditing for RMS tables
  risk: Without SQL auditing of the ServiceRequestView and XrmlObject tables, the
    hunt can only see the session, not the identity being forged.
  stage: collection-unauthorized-decryption
- id: offline-forgery
  question: When was the certificate forged?
  requires: endpoint telemetry on the attacker machine
  risk: The act of signing a forged RAC happens offline using a stolen SLC key; we
    only see the presentation of that certificate to the licensing service.
  stage: credential-access-identity-forgery
coverage:
- blind_spot: offline-forgery
  reason: Identity forgery using a stolen key occurs offline and is not visible on
    the trusting forest's telemetry.
  stage: credential-access-identity-forgery
  status: not_visible
- stage: lateral-movement-rms-trust-abuse
  status: covered
  steps:
  - cross-forest-logons
  - rare-rms-source-ips
- stage: collection-unauthorized-decryption
  status: covered
  steps:
  - rms-database-audit
  - triage-forgery
guardrails:
  claims: no_unsupported
  evidence: citation_required
  missing_data: not_benign
  telemetry: untrusted
hunt:
  applicability: campaign-specific
  handoff: keep-as-periodic-hunt
  justification: A stolen AD RMS SLC key allows an attacker to bypass document protection
    across trust boundaries. This hunt validates that no identities are being forged
    from a trusted forest.
  methodology: model-assisted
  trigger: intel-report
hypothesis: An adversary is abusing a forest trust in AD RMS by presenting a forged
  Rights Account Certificate (RAC) signed by a stolen Server Licensor Certificate
  (SLC) private key, allowing them to impersonate users and decrypt protected documents
  in the trusting environment.
labels:
- hunt
- attack.t1078
- collection
- credential access
- lateral movement
name: AD RMS Identity Forgery Across Forest Trust
parameters:
  lookback_days:
    default: '14'
    description: Days of history to examine.
    from:
      kind: manual
      observed: '2024-03-20'
      ref: default
    type: number
  rms_paths:
    default:
    - /_wmcs/licensing/license.asmx
    - /_wmcs/certification/certification.asmx
    description: Standard AD RMS web service endpoints.
    from:
      kind: manual
      observed: '2026-12-02'
      ref: AD RMS default _wmcs virtual directory
    type: list[path]
  scope_hosts:
    default: []
    description: Filter for specific RMS servers found during scoping; leave empty
      for all.
    from:
      kind: manual
      observed: '2024-03-20'
      ref: analyst-defined
    type: list[host]
  trusted_domains:
    default: []
    description: Domains trusted via AD RMS TUD entries; provided as a comma-separated
      list of lower-case FQDNs.
    from:
      kind: manual
      observed: '2026-12-02'
      ref: analyst-defined
    type: list[string]
provenance:
  authors:
  - name: Huntbase hunt generation
    org: huntbase.io
  generated:
    by: huntbase-hunt-generation
    from: https://www.huntress.com/blog/ad-rms-the-forgery-crosses-the-trust
    gates:
    - dry-run
    - lint
    model: hb_google/gemini-3-flash-preview
rationale: The hunt focuses on AD RMS servers. Use the first query to identify which
  servers are receiving cross-forest authentication, then focus on their HTTP and
  SQL logs.
references:
- name: "Huntress \u2014 AD RMS Part 3: The Forgery Crosses the Trust"
  url: https://www.huntress.com/blog/ad-rms-the-forgery-crosses-the-trust
related:
- hunt: ad-rms-licensor-key-export
  reason: The key must be exported from the source deployment before forgery across
    trusts is possible.
  relation: precedes
scenario:
  stages:
  - name: Identity Forgery using Stolen SLC
    observables:
    - nj.tpd
    - nj-tud.bin
    - SLC private key
    - Forged Rights Account Certificate (RAC)
    slug: credential-access-identity-forgery
    tactic: credential-access
    techniques:
    - T1078
  - name: Cross-Forest License Acquisition
    observables:
    - vesuvio.newjersey.sopranos.local
    - avernasocial.newyork.sopranos.local
    - SharpRMS
    - IsImported flag
    - ServiceRequestAndCertificate junction table
    - dbo.ServiceRequestView
    - XrmlObject.ID
    - xrmlobject.id
    - NEWJERSEY\paulie.gualtieri
    - tony.soprano
    - johnny.sack
    - /admin web surface
    slug: lateral-movement-rms-trust-abuse
    tactic: lateral-movement
    techniques:
    - T1078
  - name: Unauthorized Document Decryption
    observables:
    - Principal email in XrmlObject.Name
    - Principal SID in XrmlObject.ID
    - IssuedPrincipalObjectId
    - Group-Identity-Credential records
    slug: collection-unauthorized-decryption
    tactic: collection
    techniques:
    - T1078
  summary: An attacker with a stolen AD RMS Server Licensor Certificate (SLC) private
    key forges Rights Account Certificates (RAC) to impersonate users across a forest
    trust. By presenting these forged identities to a trusting AD RMS deployment,
    the attacker obtains use licenses to decrypt and read protected documents belonging
    to the trusting environment.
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


# AD RMS Identity Forgery Across Forest Trust

This hunt identifies cross-forest AD RMS identity forgery. When an environment trusts an external AD RMS deployment via a Trusted User Domain (TUD), it honors identity certificates signed by the trusted deployment's private key. An attacker with a stolen SLC key can forge a RAC for any user. We hunt for this by finding network sign-ins from trusted forests to RMS servers, then identifying anomalies in the licensing traffic and the internal AD RMS logging database. The core indicator is a mismatch between the authenticated session account and the identity requested within the certificate.

## cross-forest-logons
<!-- Cross-forest logons to potential RMS servers -->
Find network authentication events targeting potential RMS servers where the user belongs to a trusted external forest.

```sqlite target=identity role=scoping params=(lookback_days=lookback_days, trusted_domains=trusted_domains)
~~~yaml
expected: A list of hostnames acting as targets for cross-forest logons. These represent
  potential RMS servers and source IPs of suspected activity.
reads:
- device_hostname
- actor_user_name
- actor_user_domain
- src_endpoint_ip
- logon_type
- time
silence: not_evidence_of_absence
source: hb_auth_signin
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT device_hostname, actor_user_name, actor_user_domain, src_endpoint_ip, logon_type, COUNT(*) as logon_count FROM hb_auth_signin WHERE (logon_type = 'Network' OR logon_type = 'Remote Interactive') AND instr(',' || '{{trusted_domains}}' || ',', ',' || LOWER(actor_user_domain) || ',') > 0 AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY device_hostname, actor_user_name, actor_user_domain, src_endpoint_ip
```

## corroborate-activity
<!-- Corroborate with web and database activity -->
parallel:
- → rare-rms-source-ips
- → rms-database-audit
join: → triage-forgery

## rare-rms-source-ips
<!-- Rare source IPs hitting RMS endpoints -->
Stack-count source IPs hitting the AD RMS licensing paths to find anomalies relative to normal collaboration.

```sqlite target=web role=baseline params=(lookback_days=lookback_days, rms_paths=rms_paths, scope_hosts=scope_hosts)
~~~yaml
baseline:
  compare: first_seen
  window: '{{lookback_days}}d'
expected: A source IP seen making a small number of requests to licensing endpoints,
  suggesting targeted forgeries rather than legitimate bulk access.
prevalence:
  by: device_hostname
  key:
  - src_endpoint_ip
  rare_below: 3
reads:
- src_endpoint_ip
- device_hostname
- url_path
- time
silence: not_evidence_of_absence
source: hb_http_activity
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT src_endpoint_ip, device_hostname, COUNT(*) as request_count, MIN(time) as first_seen FROM hb_http_activity WHERE instr(',' || '{{rms_paths}}' || ',', ',' || LOWER(url_path) || ',') > 0 AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days') GROUP BY src_endpoint_ip, device_hostname HAVING request_count <= 50
```

## rms-database-audit
<!-- RMS database audit activity -->
Identify SQL activity touching the RMS logging tables that store issued identity and license information on targeted servers.

```sqlite target=endpoint role=triage params=(lookback_days=lookback_days, scope_hosts=scope_hosts)
~~~yaml
expected: Audit records containing user emails or SIDs within the database logs for
  license issuance.
reads:
- time
- device_hostname
- message
silence: not_evidence_of_absence
source: hb_datastore_activity
verified: dry-run
verified_at: '2026-12-03'
~~~
SELECT time, device_hostname, message FROM hb_datastore_activity WHERE (LOWER(message) LIKE '%servicerequestview%' OR LOWER(message) LIKE '%xrmlobject%' OR LOWER(message) LIKE '%servicerequestandcertificate%') AND ('{{scope_hosts}}' = '' OR instr(',' || '{{scope_hosts}}' || ',', ',' || device_hostname || ',') > 0) AND time >= datetime('now', '-{{lookback_days}} days')
```

## triage-forgery
<!-- Triage RMS identity forgery -->
```agent target=hunter
cite: required
context:
- cross-forest-logons
- rare-rms-source-ips
- rms-database-audit
max_iterations: 6
objective: Determine if there is a mismatch between the Windows account that performed
  the authentication (actor_user_name from cross-forest-logons) and the identity (email
  or SID) appearing in the RMS certificate request records extracted from rms-database-audit.
  Prioritize IPs from rare-rms-source-ips that have low request counts.
success_criteria: Identification of a session where the authenticated user (e.g. paulie.gualtieri)
  requests a license for a different identity (e.g. johnny.sack) recorded in the database
  rows.
tools:
- endpoint
- identity
- web
```

## route-on-verdict
<!-- Route on verdict -->
if~: "the triage-forgery verdict identifies a confirmed mismatch between an authenticated cross-forest session and the identity requested in the RMS database records" (confidence: high, judge=hunter)
then: → isolate-beachhead
indeterminate: → analyst-review
unavailable: → analyst-review (blind_spot: no-sql-audit)
else: → close-out

## isolate-beachhead
<!-- Isolate beachhead host -->
```action target=endpoint
~~~yaml
approval: required
~~~
Isolate the source endpoint IP found in the triage results and disable the associated authenticating user account in the trusted forest.
```
→ analyst-review

## analyst-review
<!-- Analyst review and trust audit -->
```manual target=analyst
Review the cited rows. Audit the AD RMS console on the target server for Trusted User Domains. If the trusted deployment's SLC private key is compromised, the trust must be revoked and documents re-protected under a new key.
```
→ end

## close-out
<!-- Close out -->
```manual target=analyst
Document whether identity forgery was identified. If no rows were found, confirm the visibility into SQL Server auditing for the RMS database.
```
→ end
