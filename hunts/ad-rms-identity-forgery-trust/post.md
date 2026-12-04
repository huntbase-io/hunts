# Hunting for AD RMS Identity Forgery Across Forest Trusts

### The Risk of Trusted User Domains

In "AD RMS Part 3: The Forgery Crosses the Trust" (https://www.huntress.com/blog/ad-rms-the-forgery-crosses-the-trust), Huntress details how an attacker with a stolen Server Licensor Certificate (SLC) private key can bypass document protections across organizational boundaries. When an environment trusts an external AD RMS deployment via a Trusted User Domain (TUD), it accepts identity certificates signed by that external key. This trust is a powerful vector for lateral movement if the source environment is compromised.

### The Hypothesis

An adversary abuses a forest trust in AD RMS by presenting a forged Rights Account Certificate (RAC) signed by a stolen SLC private key. This allows them to impersonate any user and decrypt protected documents in the trusting environment without possessing the actual credentials of the victim.

### How the Hunt Flows

The hunt begins by identifying potential AD RMS servers. A query targets network authentication events where the user belongs to a trusted external forest. This establishes which hosts act as the gateways for cross-forest collaboration and identifies the source IPs of those external users. This scoping phase limits the volume of data for subsequent steps.

Next, the hunt runs two parallel tracks to gather evidence of licensing activity. One query stacks source IPs hitting standard AD RMS web service endpoints to find rare or anomalous traffic. We look for IPs with low request counts, as targeted forgeries often involve fewer requests than legitimate bulk document access. Simultaneously, another query monitors the internal RMS database for activity in the logging tables. These tables record the actual identity requested during the licensing process.

The final phase correlates these data sources. An analyst or agent compares the Windows account used for the initial network session against the email or SID recorded in the RMS database. A mismatch confirms forgery. For example, if a session authenticated as a low-level account from a trusted forest requests a license for a high-value executive identity, the hunt flags it for isolation.

### Why This is a Hunt

Standard detection rules often struggle with AD RMS traffic because cross-forest access is a legitimate feature of the protocol. A simple alert on cross-forest logons generates too many false positives for teams that collaborate across trusts. We treat this as a hunt because it requires a multi-stage correlation between the authentication layer and the application's internal data. By stacking rare source IPs and auditing the specific rows within the SQL logging tables, we isolate the specific instances of forgery that automated rules might miss or ignore due to volume.

### Blind Spots

This hunt relies on SQL Server auditing for the AD RMS logging tables, specifically ServiceRequestView and XrmlObject. Without these logs, we can see the network session but cannot confirm which identity the attacker forged inside the certificate. Additionally, the actual act of signing a forged certificate occurs offline on the attacker's machine and remains invisible to the trusting environment's telemetry.

### Running the Hunt

This design is available as an open `hunt.md` playbook. It imports into Huntbase or any compatible `hunt.md` runtime. Analysts should provide their specific trusted domain names and RMS server paths to tailor the queries to their environment. Revoking a compromised trust is the only definitive remediation if a stolen SLC key is confirmed.
