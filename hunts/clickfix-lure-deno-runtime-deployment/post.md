# Hunting ClickFix Lures and Deno Runtime Backdoors

### Why Now
Adversaries are successfully bypassing traditional security controls by abusing user trust. In the article "ClickFix Incident Response: A No-Shame Playbook", Huntress describes a campaign where users are lured to fake Docker sandbox pages. These pages prompt users to "verify" their identity by pasting a PowerShell command. This command uses the legitimate winget tool to install the Deno runtime, providing the attacker with a versatile environment for backdoors and further exploitation.

### The Hypothesis
The adversary uses a spoofed Docker landing page to trick users into pasting a PowerShell command. This command installs the Deno runtime via winget, establishing an initial foothold for a backdoor on the workstation.

### How the Hunt Flows
The hunt begins with a scoping phase focused on network artifacts. The first query searches the hb_dns_activity surface for resolutions of known ClickFix lure domains. This step is efficient because it targets a specific, high-fidelity indicator of the initial lure without requiring a full-fleet scan of process history. An analyst or automated agent evaluates these hits to determine which hosts reached out to the malicious infrastructure.

Once the hunt identifies a lead, it fans out to gather corroborating evidence on the endpoint. The second phase runs two queries in parallel. One query inspects the hb_script_activity surface for the specific winget commands used to install Deno. The other query stack-counts the Deno runtime across the entire organization using the hb_process_activity surface. Since Deno is a developer-focused tool, its presence should be consistent across a development team but rare or non-existent on other workstations. Finding a rare instance of Deno on a host that also visited a lure domain provides high confidence of a compromise.

The final phase focuses on triage and containment. An analyst reviews the combined evidence from the DNS, script, and process queries. If the triage confirms the compromise chain—lure visit followed by rare runtime installation—the hunt provides an action to isolate the host immediately. This containment prevents the adversary from using the Deno environment to move laterally or exfiltrate data.

### What This Hunt Cannot See
Every hunt has limits. If the environment has short DNS log retention, the hunt might miss the initial lure visit if it occurred weeks before the investigation. Furthermore, this hunt relies on PowerShell Script Block Logging (Event ID 4104) to see the exact commands pasted by the user. If this logging is disabled, defenders only see powershell.exe running without the context of the script content. Finally, unmanaged developer machines that do not report to central logging remain a blind spot for this automated playbook.

### How to Run It
This hunt is packaged as a hunt.md playbook. You can import it into Huntbase or any other hunt.md-aware runtime environment. The playbook includes the logic to pivot between surfaces and provides the necessary queries to baseline your environment for Deno usage while hunting for ClickFix lures.
