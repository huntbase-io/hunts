# Hunting N-able N-central Unauthenticated RCE via Unsigned Upgrade Packages

### Why Now

Recent research from Rapid7 disclosed a critical vulnerability chain in N-able N-central, including CVE-2026-125958. These flaws allow an unauthenticated attacker to upload unsigned upgrade packages to the appliance management API. Because N-central is a Remote Monitoring and Management (RMM) tool, it holds extensive privileges across managed environments. A compromise of the appliance is a platform for automated, root-level lateral movement across the entire estate. This hunt identifies attempts to exploit this chain before an adversary can establish a permanent foothold. (Source: Rapid7 — CVE-2026-125958: N-able N-central Privilege Escalation via Unsigned Upgrade Packages, https://www.rapid7.com/blog/post/ve-cve-2026-125958-n-able-n-central-privilege-escalation-via-unsigned-upgrade-packages).

### Hypothesis

An attacker is exploiting unauthenticated API access to upload and execute unsigned upgrade packages, resulting in root code execution through systemd-run on N-central appliances.

### How the Hunt Flows

The hunt begins by identifying every N-central appliance in the environment. The first query searches software inventory data for packages or vendor names matching N-able or N-central. This scoping phase ensures the subsequent, more resource-intensive queries only run on relevant hosts.

Once the hunt identifies the target appliances, it searches for suspicious HTTP POST activity. The focus remains on management endpoints like uploadNsp and upgrade. These paths handle the submission of upgrade packages. Since these endpoints should only receive traffic from authorized administrators or known vendor update servers, any unauthenticated POST request is a primary lead for investigation.

A triage phase follows where an analyst or automated agent screens the source IPs and timing of the identified POST requests. The hunt looks for requests originating from external addresses or internal hosts that do not typically perform maintenance. This filtering reduces noise from standard administrative overhead.

For hosts with suspicious web activity, the hunt fans out to examine process execution. It specifically looks for the final stage of the exploit: the use of systemd-run to execute upgrade.sh. Because the vulnerability allows for unsigned packages, the attacker-supplied script runs with root privileges. The query flags any bash execution that matches this pattern.

To distinguish between legitimate vendor updates and malicious injections, the hunt uses prevalence analysis. It stack-counts the command lines for upgrade scripts across the entire fleet. Legitimate patches from N-able typically appear on most appliances at the same time. In contrast, a malicious exploit attempt often appears as a singleton or a rare event on a single host. This rarity provides the high-confidence signal needed to confirm an incident.

### What the Hunt Cannot See

Visibility depends heavily on TLS decryption. If the appliance handles its own encrypted traffic and the network sensor does not perform inspection, the specific URL paths for the POST requests remain hidden. In such cases, the lead query will return zero results even if exploitation occurred. Additionally, some endpoint sensors truncate long command lines. If the path to the malicious upgrade script is deep within the file system, a truncated log might omit the critical script name, leading to a false negative during the execution check.

### How to Run This Hunt

This hunt is provided as a hunt.md playbook. You can import it directly into Huntbase or any runtime that supports the hunt.md format. The playbook contains the logic to gate the expensive process queries behind the initial HTTP leads, ensuring an efficient search across your infrastructure.
