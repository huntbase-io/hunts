# Hunting ClickFix Post-Infection Deno Backdoors and Persistence

### Why Now
The ClickFix campaign is a persistent threat that uses spoofed browser and software updates to deliver malware. Huntress's [ClickFix Incident Response: A No-Shame Playbook](https://www.huntress.com/blog/clickfix-incident-response) describes how adversaries use development runtimes like Deno to stay under the radar. Standard detection rules often miss these because they look like legitimate administrative or developer tools.

### Hypothesis
An attacker has established persistence and command-and-control using a Deno-based backdoor that relaunches via Registry Run keys or high-frequency scheduled tasks after a ClickFix infection.

### How the Hunt Flows
We begin the investigation by identifying every host where the adversary executes the Deno runtime. In most corporate environments, Deno is a rare discovery. Its presence is a high-fidelity lead that triggers the rest of the hunt.

After scoping, we fork the investigation into three parallel paths to gather evidence. The first query examines Registry Run and RunOnce keys for Deno execution strings. We pay specific attention to strings pointing to user-writable paths like AppData. The second query searches for scheduled tasks that the adversary configured with a five-minute recurrence interval. This high-frequency check-in represents a known signature of the ClickFix backdoor. The third query focuses on network activity. We stack-count every outbound connection from a Deno process. By identifying IP addresses that appear on only a handful of hosts, we find potential blockchain gateways or IPFS nodes used for C2.

An automated agent correlates these signals per host. The agent assigns a malicious verdict to any host showing Deno execution alongside a new scheduled task and a rare outbound connection, routing the host for immediate isolation.

### Why This is a Hunt
This activity is difficult to capture with a single detection rule. In environments with developers, Deno execution is common. A static rule would generate excessive false positives. This hunt uses a multi-stage funnel and algorithmic correlation to verify the adversary’s presence based on the convergence of execution, persistence, and network prevalence.

### Blind Spots
The hunt requires active endpoint telemetry. If a host is not enrolled in the EDR or the agent is disabled, the registry and task queries will not see the persistence. Additionally, the network stacking relies on the adversary’s infrastructure being active within the 14-day lookback window. If the C2 node is down or the connection is too intermittent, the network signal may be missed even if the persistence remains.

### How to Run
This hunt is available as an open hunt.md playbook. You can import it directly into Huntbase or any compatible runtime. The playbook automates the scoping and fan-out steps, leaving the analyst to review the final verdicts and confirmed blockchain nodes.
