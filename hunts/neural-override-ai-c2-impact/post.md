# Hunting the Neural Override AI-Driven Python RAT

### Why now

Recent research from Unit 42, [Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/), describes a Python-based threat that delegates command-and-control decisions to a Large Language Model. The malware collects system metadata and sends it to OpenRouter or Telegram, receiving instructions to execute specific modules like ransomware or SCADA-specific commands. 

### The hypothesis

An adversary has deployed an autonomous Python-based RAT that gathers host state and queries an AI provider (OpenRouter) while taking commands over Telegram. This machine-to-machine interaction allows the malware to receive and execute destructive SCADA or ransomware commands without manual attacker input, operating on a fixed 300-second autopilot cycle.

### How the hunt flows

The hunt begins at the DNS layer to identify potential beachheads. A first query scans for resolutions of OpenRouter, Manybot, or Telegram domains. While the RAT can use local models like DialoGPT as a fallback, these external DNS requests provide a high-confidence starting point for identifying hosts communicating with the primary AI backend.

From the identified hosts, the hunt pivots into a parallel analysis of network frequency and process activity. One branch calculates the connection frequency for Python or suspicious binaries. It looks for high-volume outbound connections to ports 80 or 443 that match the reported five-minute heartbeat. Simultaneously, the second branch searches for the execution of specific functional modules. We look for process command lines containing strings like scada_commander, key.enc, or apocalypse, which indicate the RAT has progressed from beaconing to action.

In the final phase, an analyst or automated agent synthesizes these findings. We correlate the periodic network behavior with the destructive process arguments to confirm the autonomous loop. If a host shows both high-frequency beaconing and SCADA-specific command execution, it receives a malicious verdict for immediate isolation.

### What the hunt cannot see

This hunt has two primary blind spots. First, without TLS inspection on the web proxy or endpoint, we cannot see the specific prompts sent to OpenRouter. We see that the malware communicates with the AI, but we cannot see the exfiltrated hostname or OS details within the encrypted stream. 

Second, we face PLC command blindness. While we can identify the scada_commander module running on a Windows host, this hunt does not monitor industrial protocols like Modbus or S7comm. We cannot confirm if the PLC actually received a shutdown command without specialized ICS network telemetry.

### How to run it

This hunt is provided as a `hunt.md` playbook. This format allows you to import the design into Huntbase or any hunt.md-aware runtime to execute the queries against your telemetry. It requires `hb_dns_activity`, `hb_network_connection`, and `hb_process_activity` surfaces. Because the RAT targets industrial environments, we recommend focusing the scope on host segments with access to management consoles or internet-facing gateways.
