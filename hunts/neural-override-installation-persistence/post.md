# Hunting for Neural Override RAT Persistence and SystemHelper Artifacts

### Why Now

Unit 42 recently detailed Neural Override (https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/), a Python-based RAT that uses LLMs to automate its attack cycle. While much of the reporting focuses on the AI-driven network loop and its capability to target SCADA systems, the malware maintains a predictable footprint on the Windows host to ensure it survives reboots. We developed this hunt to find the persistence mechanisms that keep this automated loop running.

### The Hypothesis

An intruder has established persistent access using the Neural Override RAT by installing Registry Run keys and redundant scheduled tasks named SystemHelper, often executing from non-standard or user-writable paths.

### How the Hunt Flows

The hunt begins by scoping active Windows endpoints to narrow the search. The first phase executes a cheap lead query that inspects Registry Run keys. It specifically looks for entries that reference SystemHelper or point to systemhelper.py files. This lead is a gate; if an analyst or agent confirms these registry values look suspicious, the hunt fans out to collect more expensive evidence.

In the second phase, the hunt gathers data from two distinct surfaces. It performs a process prevalence check to identify rare instances of binaries named neuraloverride.exe or Python scripts with Neural Override command-line arguments. By filtering for processes seen on three or fewer hosts, the hunt separates common system tools from potential malware. Simultaneously, it queries the Task Scheduler for jobs named SystemHelper or SystemHelperPeriodic, which provide the RAT with redundant persistence.

In the final triage phase, an agent evaluates the findings from all three surfaces: registry, processes, and scheduled tasks. This combined state analysis allows the analyst to weigh the evidence before taking action. If the hunt confirms an infection, it provides a path to isolate the host and tasks an analyst with performing a manual review of startup folders for secondary artifacts like autorun.inf files.

### What This Hunt Cannot See

This hunt has three primary blind spots. First, it cannot see registry modifications if the intruder deletes the keys immediately after the initial execution; a snapshot-based check misses transient persistence. Second, the hunt relies on endpoint telemetry, meaning it cannot observe the actual impact on PLCs or SCADA systems. It identifies the infected controller, but not the downstream industrial consequences. Finally, EDRs that truncate long command lines might obscure the script paths required to match our process queries.

### How to Run This Hunt

This hunt is an open playbook in the hunt.md format. You can import it into Huntbase or any hunt.md-aware runtime to execute the gated logic. Because this is a hunt and not a static detection, it prioritizes the analyst's ability to pivot from a registry lead into a broad investigation of host prevalence, ensuring that remediation is based on a complete view of the infection state.
