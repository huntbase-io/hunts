# Linux CyberStrikeAI C2 and Relay Detection

### Why Now
Microsoft recently published "Threat actors use AI-assisted framework to target Linux systems" (https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/), detailing a new platform called CyberStrikeAI. This framework uses AI-assisted adaptive orchestration to manage C2 infrastructure. The actors focus on Linux environments, deploying native implants and setting up internal relays to bypass egress filtering. We developed this hunt to find these beachheads and relay nodes before the adversary completes their agentic loop.

### Hypothesis
An intruder deploys native implants and internal relays on Linux servers to maintain persistent access. These tools use adaptive orchestration to shift infrastructure and tunnel traffic through internal hosts, masking direct connections to the adversary's command-and-control console.

### How the Hunt Flows
The hunt initiates with a scoping phase focused on the network surface. It queries hb_network_connection for any successful egress to known CyberStrikeAI IPs, such as 2.26.80.51 and 78.47.123.137. This step establishes which hosts act as primary beachheads by communicating directly with external infrastructure.

The logic then pivots to a parallel evidence-gathering phase to corroborate the network hits. The process query scans for native binaries executing from writable paths, including /tmp, /var/tmp, and /dev/shm. To manage the noise of legitimate scripts and tools, the hunt calculates process prevalence across the fleet. It highlights binaries appearing on three or fewer hosts, which likely indicates a custom implant rather than standard software. This uses the T1105 technique to identify unauthorized ingress tool transfers.

Simultaneously, the hunt checks hb_dns_activity for resolutions of reported domains like internet-money.xyz. This adds context to the process and network hits, linking local anomalies to known malicious infrastructure through application layer protocols (T1071).

A triage agent processes these signals together. It evaluates the rarity of the process, the destination of the network traffic, and the DNS context to produce a verdict for each host. This automation handles the high volume of Linux telemetry that would otherwise overwhelm a manual review. If the triage identifies a high-confidence infection, the playbook triggers a decision to isolate the affected host and sever the C2 relay chain (T1090.001).

### What This Hunt Cannot See
This hunt has two primary blind spots. First, it requires network sensor coverage on the internal segments where relays operate. If an infected host communicates only with other internal servers and never hits a monitored gateway, the traffic remains invisible to this logic. Second, the hunt relies on process telemetry records. If the adversary uses ephemeral implants that execute and then delete themselves between telemetry collection intervals, the process queries will return no results.

### How to Run It
This hunt is an open hunt.md playbook. You can import it into Huntbase or any hunt.md-aware runtime to execute against your fleet. The logic requires process execution logs, network connection data, and DNS resolution records. Once imported, you can run it fleet-wide or scope it to specific DMZ subnets.
