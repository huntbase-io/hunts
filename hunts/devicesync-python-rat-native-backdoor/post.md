# Hunting the SoftwareOK Attack Chain and DeviceSync RAT

### Why hunt for SoftwareOK artifacts

Recent reporting in the MSRC Blog article, [Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/), describes a supply chain compromise where attackers deliver a Python-based remote access trojan (RAT) and secondary native backdoors. Because this attack subverts trusted software installers, traditional binary trust models often fail. We designed this hunt to identify the operational phase of the intrusion by focusing on the adversary's specific execution and communication patterns.

### The Hypothesis

An intruder is operating a Python-based remote access trojan and secondary native backdoors. This activity is identifiable by Python execution from a custom runtime located in ProgramData and specific native processes communicating with non-standard WebSocket C2 infrastructure on ports 9876 or 9092.

### How the hunt flows

The hunt starts by scoping hosts using process activity. It identifies any instance where a Python interpreter runs from the `\programdata\microsoft\devicesync\` path or executes scripts containing known RAT strings. This initial filter reduces the fleet to a small set of high-interest candidates for deeper analysis.

Once scoped, the hunt gathers evidence across four parallel surfaces. First, it checks process prevalence for rare native backdoors like `winhost.exe` or `backgroundtask.exe`. At the same time, it looks for network connections to specific C2 IPs and WebSocket ports, and DNS resolutions for known malicious domains like `mail.c1a2.top` or `cloudfronts.top`. Finally, it examines scheduled jobs for persistence mechanisms such as the `MicrosoftEdge_dcntel` task.

An analyst or automated triage agent then correlates these findings. The hunt provides a per-host verdict by weighing the presence of the non-standard Python runtime against the discovery of rare binaries and matching network traffic. If the agent confirms a malicious infection, the hunt routes the host for immediate network isolation and provides specific remediation tasks to remove the persistence keys and binaries.

### What this hunt cannot see

This hunt has two primary blind spots. If the threat actor enables SSL/TLS for C2 communication, port-based detection of WebSocket traffic may fail unless the environment uses a network proxy with full inspection. Additionally, the hunt relies on process logging; it may miss short-lived native backdoor components or transient plugin executions that occur between collection windows.

### How to run it

This hunt is provided as an open `hunt.md` playbook. You can import the design into Huntbase or any hunt.md-aware runtime. It uses standard SQL queries against process, network, and persistence surfaces to guide an analyst through the investigation and automated response.
