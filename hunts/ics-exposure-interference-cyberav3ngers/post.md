# Hunting CyberAv3ngers Activity in Water and Wastewater Control Systems

### Why now

Recent research by Unit 42, [The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/), details how this adversary targets the operational technology (OT) underlying critical infrastructure. The group focuses on internet-exposed Programmable Logic Controllers (PLCs) and engineering workstations. They use legitimate industrial protocols and middleware to interact with process logic. Because these actors frequently rotate infrastructure and use native tools, static indicators are insufficient for long-term defense. We designed this hunt to find the structural patterns of their access and interference.

### The Hypothesis

An adversary interacts with internet-exposed industrial control systems using legitimate engineering workstation software to manipulate process logic. This activity is visible through inbound connections from actor-controlled infrastructure followed by rare middleware usage and RDP sessions that leak specific workstation hostnames associated with the campaign.

### How the hunt flows

The hunt begins at the network perimeter. The first query scans network connection logs for inbound traffic targeting common industrial protocols like EtherNet/IP and OPC-UA, or any connection originating from known campaign IP addresses. This step creates a broad list of potentially exposed hosts within the OT environment.

An automated agent reviews these network leads to filter out routine maintenance and identify hosts that warrant a deeper look. It looks for unusual connection frequencies or high-reputation infrastructure hits. If the agent finds a suspicious lead, the hunt gates into a parallel evidence-gathering phase.

The hunt then fanned out across two different surfaces. One query examines module activity on the target hosts to find rare instances of MSMQ or .NET Remoting DLLs loading. The adversary uses these modules to interface with OT hardware. Simultaneously, a second query checks authentication logs for RDP sessions. It specifically looks for remote interactive logons where the source workstation name matches hostnames identified in previous campaign stages.

A final triage step correlates the network exposure, the presence of industrial middleware, and the identity anomalies. If a host shows activity across all three, it suggests an active intrusion. The hunt provides an action to isolate the compromised workstation to prevent further manipulation of the PLC safety logic.

### What this hunt cannot see

This hunt relies on endpoint and flow visibility. It cannot see activity on unmanaged PLCs or legacy OT hardware that lacks an endpoint agent. If an adversary scans these devices directly from the internet without passing through a monitored gateway, the hunt will not record the lead. Additionally, this design does not perform Deep Packet Inspection (DPI). It identifies that a connection happened on an OT port, but it cannot see the specific logic changes or Add-On Instructions (AOIs) modified within the protocol payload.

### How to run it

This hunt is packaged as an open `hunt.md` playbook. It is a machine-readable file that you can import into Huntbase or any runtime that supports the hunt.md specification. Once imported, provide your environment-specific OT subnets to narrow the scope. The playbook handles the gating logic and provides the necessary queries for module activity and RDP identity checks. Because it targets critical infrastructure, use the provided isolation action only after coordinating with the physical safety team.
