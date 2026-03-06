# Hunting-For-Stuxbot
Threat Intelligence Report: Stuxbot


The cybercrime group “Stuxbot” poses an immediate threat due to its broad, opportunistic phishing campaigns launched earlier this year. The group does not focus on specific targets, operating instead under an “anyone, anytime” approach. Their activities appear to be driven by espionage rather than financial gain, as there is no evidence of data theft for profit, ransomware use, or blackmail.

Platforms in the Crosshairs: Microsoft Windows
Threatened Entities: Windows Users
Potential Impact: Complete takeover of the victim's computer / Domain escalation
Risk Level: Critical

Stuxbot gains initial access mainly through broad, opportunistic phishing campaigns, using publicly available data from social media, previous data breaches, and corporate websites. There is little indication that the group engages in targeted spear‑phishing. The report aggregates all currently known TTPs and IOCs associated with the group, though these remain under active refinement. This confidential preliminary assessment is intended solely for partner organizations, who are urged to scan their environments promptly to detect any possible compromise at an early stage.

Attack Sequence:

<img width="1031" height="223" alt="image" src="https://github.com/user-attachments/assets/5850b78e-8150-44ab-b9b7-d39e6571ecfe" />

The investigation shows that victims are directed to a OneNote file hosted on public file‑sharing platforms such as Mega.io. The file impersonates an invoice and contains a hidden button that executes an embedded batch script. This script downloads PowerShell components forming stage 0 of the attack chain. The deployed RAT is modular, allowing extensive post‑compromise capabilities; observed functions include screen capture, Mimikatz execution, and interactive command‑shell access. Persistence so far has consistently relied on dropping an executable on disk.
For lateral movement, Stuxbot has used two methods: Microsoft‑signed PsExec and WinRM.

The report also provides guidance for analysts using the Elastic Stack: launch the target system, access Kibana at port 5601, open Discover, expand the time range to “last 15 years,” and adjust settings to the Europe/Copenhagen timezone.

<img width="821" height="667" alt="image" src="https://github.com/user-attachments/assets/a120f347-e824-43ab-94d7-8f50ebb435c1" />


The organization’s cybersecurity monitoring relies on the Elastic Stack functioning as a SIEM, with analysts using the Discover feature to review logs from multiple sources. These include Windows audit logs, Sysmon logs, and PowerShell logs—all indexed under windows*—as well as Zeek network monitoring logs indexed under zeek*. Because available threat intelligence dates back to March 2023, Kibana must be configured to search logs from at least that period onward. The current dataset consists of roughly 118,975 Windows‑related logs and 332,261 Zeek logs, which form the basis for detection and analysis.


The organization operates with a relatively small workforce of about 200 employees, mainly focused on online marketing, which keeps its IT infrastructure lightweight. Most daily work relies on standard Office applications, with Gmail used as the primary email platform through a web browser. Company laptops use Microsoft Edge as the default browser. Remote IT support is provided via TeamViewer, and all devices are centrally managed through Active Directory Group Policy Objects (GPOs). The organization is planning to migrate endpoint management to Microsoft Intune as part of an upcoming upgrade from Windows 10 to Windows 11.


The immediate task is to investigate whether the organization shows any signs of compromise by the Stuxbot malware. Using the Indicators of Compromise (IOCs) provided in the threat intelligence report, analysts must search the available logs within the Elastic Stack SIEM to identify any activity consistent with Stuxbot’s known behaviors, tactics, and artifacts.

The Hunt

The sequence of hunting activities is premised on the hypothesis of a successful phishing email delivering a malicious OneNote file. If our hypothesis had been the successful execution of a binary with a hash matching one from the threat intelligence report, we would have undertaken a different sequence of activities.


Although all known initial compromises involve invoice.one OneNote lures, you should still hunt all other IOCs in case delivery has changed since the report.

For the OneNote path specifically, start with Sysmon Event ID 15 (FileCreateStreamHash) to identify browser-driven file downloads.

Assume downloads came via Gmail in a web browser (Microsoft Edge is your default), and pivot from there.


<img width="823" height="591" alt="image" src="https://github.com/user-attachments/assets/eedd4233-3c48-4060-8c93-23e404910d4c" />

Even though the appearance of invoice.one files in the logs might be serious, it’s not yet confirmed that the detected file is the same malicious file described in the Stuxbot report.

Additionally, no one has checked yet whether the file was executed, so the investigation is incomplete.

Expanding the event log reveals additional metadata:

Microsoft Edge (process.name or process.executable) was used to download the file.

The file was downloaded to the Downloads folder of an employee named Bob.


The key timestamp to track is:
March 26, 2023 @ 22:05:47
This corresponds to when the invoice.one file was downloaded.


To cross-check this download, you can examine Sysmon Event ID 11 (FileCreate).

Event ID 11 logs when files are created on the system.
This is helpful because it can detect file creation even when the download did not involve a browser, unlike Event ID 15, which is browser-focused.



The query used in this case looks slightly different because:

The file stored on disk often includes a Zone Identifier (like Zone.Identifier:$DATA).
This metadata indicates the file originated from the internet.
Since the filename may have additional text after invoice.one, the wildcard (*) must be placed after the filename.


So instead of:
file.name:*invoice.one

We’d search for something like:
file.name:invoice.one*


⭐ 1. You found a suspicious download earlier
Using Sysmon Event ID 15, you already identified that an invoice.one file was downloaded on March 26 at 22:05.

⭐ 2. Now you’re validating that file creation also appears in a different log source
Event ID 11 (FileCreate) lets you confirm:

The file actually appeared on disk
The filename matches the download event
The timestamp lines up with the earlier Event ID 15 entry

This is called corroboration — it strengthens the case that the event is real and consistent across log types.
⭐ 3. The Zone Identifier detail
When files are downloaded from the internet, Windows often adds metadata such as:

<img width="879" height="355" alt="image" src="https://github.com/user-attachments/assets/6ae6f893-79de-4783-aa54-587d7f0a2172" />


When you check Sysmon Event ID 3 (Network Connections) for the time when the invoice.one file was downloaded,
you won’t find any entries.


This is normal because many organizations configure Sysmon not to log browser network connections.
If they did, the logs would be flooded with:

Gmail connections
Advertising trackers
Background browser traffic
General web browsing
Which would overwhelm storage and make analysis harder.



Since Sysmon doesn’t log these browser-based connections, this is where Zeek becomes essential.


To continue the investigation, you should look at Zeek DNS logs for the host WS001 (IP 192.168.28.130)
specifically during the download window:
22:05:00 → 22:05:48 on March 26, 2023.


The Zeek query will filter on:

source IP = 192.168.28.130
dns.question.name exists
Removing noise from common domains (google.com, gmail.com, microsoft.com, etc.)

<img width="832" height="286" alt="image" src="https://github.com/user-attachments/assets/4f9ab515-62a9-4c63-ae22-9f8bc6d31d50" />


