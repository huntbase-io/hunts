# Hunting UAT-10147 AI-Assisted Web Exploitation and Access

### Scaling the Breach

In the article "Countering AI with AI: Reconstructing UAT-10147’s observed operational attack chain," Cisco Talos details the operations of UAT-10147. This adversary uses AI-assisted tools to refactor exploit code and automate large-scale reconnaissance. This hunt focuses on identifying their initial access attempts against internet-facing web infrastructure.

### Hypothesis

An adversary is using AI-assisted tools to scale target identification and exploitation of internet-facing web applications, specifically targeting known vulnerabilities in PHP and CyberPanel to establish a beachhead.

### How the Hunt Flows

The hunt begins with a scoping phase focused on the external attack surface. It queries vulnerability management data to identify hosts running PHP or CyberPanel that remain vulnerable to CVE-2024-4577 or CVE-2024-51567. An agent assesses these findings to prioritize host monitoring and determines if the exposure warrants a deeper behavioral search.

The hunt then initiates a behavioral telemetry search across the estate. This phase looks for two distinct signals: HTTP requests targeting specific URIs such as /upgrademysqlstatus and /php-cgi.exe, and source IPs exhibiting password-spraying behavior. This dual-track approach ensures that even if a host is not yet marked as vulnerable in inventory, its active exploitation is still monitored.

Finally, the triage phase correlates these findings. An agent analyzes the source IPs from the authentication failures and the URI hits. If an IP targets an exploit path and pivots to credential attacks against vulnerable assets, the hunt promotes the finding for immediate response.

### Blind Spots

The primary blind spot involves the content of HTTP request bodies. If the adversary delivers payloads via POST requests that do not use the specific URI paths identified in the hunt, detection may fail without WAF or proxy logs. Additionally, the initial scoping relies on the accuracy of the vulnerability inventory; shadow IT assets missed by scans will bypass the inventory gate.

### How to Run This Hunt

This hunt is provided as a hunt.md playbook. You can import it into Huntbase or any compatible runtime. Because UAT-10147 uses AI to automate scanning at massive scale, running this hunt periodically provides assurance that exploitation of these critical CVEs is not active within your environment.
