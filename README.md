# Hunting-For-Stuxbot
Threat Intelligence Report: Stuxbot


******************** I summarized a long long long HTB document going over a fictional breach and the methods the attacker used and obviously how a SOC Analyst would detect all of this.**********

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


<img width="726" height="496" alt="image" src="https://github.com/user-attachments/assets/bac558a3-4da3-4884-9663-f74250fd2897" />

This screenshot represents the next step in the Stuxbot investigation:

1. invoice.one downloaded → Event 15
2. file created → Event 11
3. host identified → WS001
4. IP identified → 192.168.28.130
5. Sysmon network events missing → expected
6. Switch to Zeek DNS logs → this screenshot
7. Filter DNS entries from the exact time window
8. Remove noise domains
9. Look for suspicious DNS lookups (next step in the report)

This screenshot is step 6–8 in that chain.


<img width="1064" height="794" alt="image" src="https://github.com/user-attachments/assets/97fb4a13-0560-4dd0-97d2-68a9c60f7298" />


 Why these logs matter in your report
This view confirms:

✔ The user was in Gmail

✔ Something was downloaded from file.io

✔ Edge’s SmartScreen reacted

✔ This happened at the exact moment invoice.one was created

This screenshot is the DNS proof tying the download to an external file hosting site, and tying the activity back to the user’s email.
It fills in the gap left by Sysmon Event ID 3 (which did not log browser connections).


<img width="838" height="377" alt="image" src="https://github.com/user-attachments/assets/5c3b7ea2-441b-4118-a843-e557af743d52" />


 How this fits into the bigger Stuxbot investigation
Up until now, the report has:


Confirmed the download

via DNS
via file hosting site access
via SmartScreen scan
via Sysmon file creation



Confirmed the user + machine

Bob
Host WS001
IP 192.168.28.130



Confirmed network activity aligns perfectly

download timeline
DNS
connections to file.io
file creation timestamp



Now the investigation moves to the next logical step:

Did Bob open the file?
If so, what did OneNote do next?



<img width="836" height="233" alt="image" src="https://github.com/user-attachments/assets/b87aed6d-b7f6-4ec7-b2a4-871dd7b8cf59" />


The screenshot is from Kibana Discover, searching the windows* index (Windows/Sysmon logs) with the KQL query:
event.code:1 AND process.command_line:*invoice.one*

Meaning of this query:

event.code: 1 → Sysmon ProcessCreate event
process.command_line:invoice.one → Find any process creation where the command line contains “invoice.one”

This search tries to detect:

Did OneNote actually open the file “invoice.one”?

Because if the user double‑clicked the file, the process command line typically contains the file name.

<img width="817" height="459" alt="image" src="https://github.com/user-attachments/assets/83ef3d55-7547-41ec-a92e-0c5ee60c2f1e" />


The three entries:
1. First event

Timestamp: Mar 26, 2023 @ 22:06:28.259
Parent: ONENOTE.EXE
This is considered relevant.

2. Second event

Timestamp: Mar 26, 2023 @ 22:06:11.487
Parent: ONENOTE.EXE
Also relevant.

3. Third event

Timestamp: Mar 25, 2023 @ 22:34:24.057
Parent: ONENOTE.EXE
This one is a day earlier, so it is irrelevant to the investigation.

The screenshot marks this bottom entry with a big red X to show it is outside the critical window (March 26 around 22:05–22:06).


<img width="703" height="512" alt="image" src="https://github.com/user-attachments/assets/292d23bf-36b0-4171-ab84-29ab58b16c28" />


✔ OneNote spawned CMD
✔ CMD executed a batch file named invoice.bat
✔ The batch file came from a temporary OneNote export folder
✔ The directory path matches how OneNote stores embedded objects
This exactly matches the Threat Intelligence report for Stuxbot:

The OneNote file contains a hidden button
Clicking the button triggers an embedded .bat
That .bat starts downloading PowerShell stage 0 scripts

So this is the confirmed point of compromise.



<img width="830" height="253" alt="image" src="https://github.com/user-attachments/assets/98ea7366-70e3-4de8-be92-e642be5ea307" />

This screenshot is proof that:

The malicious OneNote file was successfully opened
The embedded script successfully executed
The batch file invoice.bat successfully launched PowerShell
PowerShell was used to download and run remote code


<img width="828" height="257" alt="image" src="https://github.com/user-attachments/assets/33dc1af8-fc07-497d-b821-477e6fee9bff" />

This screenshot shows the moment you confirm:

“invoice.bat did execute something — and that something was a malicious PowerShell command.”

This is a key milestone in the IR-style investigation.


<img width="841" height="581" alt="image" src="https://github.com/user-attachments/assets/d5fd5d19-db41-4d23-853b-2cc306f40c24" />

This screenshot shows the complete activity trail of that PowerShell session.
This is where you uncover:

Download of stage‑0 payloads
Connections to remote servers
Execution of scripts
Possibly staging the RAT
Attempts to persist on the system

Everything seen in these 17 events is what the malware actually DID.


<img width="827" height="546" alt="image" src="https://github.com/user-attachments/assets/a0a306ee-432e-45ab-9301-13abd3284d7f" />


Let’s go through each highlighted annotation.

🔴 1. Password‑spraying script dumped on disk
C:\Users\Public\DAdminPass\rdspray.ps1

What this means:

The malware created a PowerShell script named rdspray.ps1.
This script is almost certainly designed for credential spraying (trying many passwords).
It was dropped into the Public directory, which attackers often use because it’s accessible to all users.

This aligns with the Threat Intel report that Stuxbot has credential‑harvesting modules.


🔴 2. EXE file placed on disk (persistence)
C:\Users\bob\AppData\Local\Temp\default.exe

What this means:

The malware dropped an EXE file, probably the RAT itself.
The Threat Intel report already said:

“Persistence involves an EXE artifact written to disk.”



This log matches that perfectly.
This EXE likely becomes the main implant.


🔴 3. Suspicious IP — possible C2
18.158.249.75

You see:

A DNS resolution
Then immediate connections to that IP

This pattern often indicates a command‑and‑control server (C2), where the malware phones home.
The text notes “Could this be C2?” — meaning it's suspicious, not confirmed.
The important part is:

PowerShell connected to an external IP,
Right after running the downloaded script.


🔴 4. NGROK domain + network connections
7aec-…-bu.ngrok.io
104.20.67.143

What this means:

The malware performed DNS lookup for an NGROK tunneling service.
Then it connected to the resolved IP.

NGROK is commonly abused for:

Remote access tunnels
Exfiltration
C2 traffic
Hiding attacker location

This fits with a RAT (Remote Access Trojan) behavior.


🔴 5. Additional cmdline files created
C:\Users\bob\AppData\Local\Temp\S153Zc9g.mdline

What this means:

PowerShell created more staging or temp files.
This is consistent with:

Staging payloads
Decrypting data
Temporarily storing commands



The .mdline extension isn’t standard — probably attacker‑chosen.



This is the critical moment where you confirm:
✔ The malicious PowerShell script downloaded from Pastebin DID execute
✔ It wrote malicious files to disk
✔ It attempted credential spraying
✔ It contacted suspicious external IPs
✔ It reached out to an NGROK tunnel
✔ It likely deployed the RAT
Everything in this screenshot matches the behavior described in your Threat Intelligence report.
This is the “post‑compromise behavior” section of the investigation.




<img width="815" height="443" alt="image" src="https://github.com/user-attachments/assets/990a2025-d063-4bab-abcd-b37f60f9934d" />



Here is what’s happening in the image:

1. Data view: zeek*
This confirms we are looking at:

Network‑level logs
Captured by Zeek sensors


2. Query: 18.158.249.75
This filters logs where:

destination.ip = 18.158.249.75
Or possibly source.ip = 18.158.249.75 (depending on mapping)

Based on the context, these are outbound connections from WS001.

3. Time range: “Last 2 years”
This ensures all possible connections to that IP are shown.

4. 24 hits
There are 24 network-related events involving that IP.
That means:

The infected host contacted (or attempted to contact) that IP multiple times,
Consistent with malware beaconing back to a remote server.


5. Columns shown
The screenshot displays:

source.ip → This is WS001’s IP (192.168.28.130)
destination.ip → The suspicious IP (18.158.249.75)
destination.port → Usually 443 (HTTPS), which hides traffic in encrypted tunnel

This matches earlier logs that showed:

PowerShell launched
Downloaded remote content
And reached out to external hosts


<img width="822" height="753" alt="image" src="https://github.com/user-attachments/assets/bc6186cd-01d9-435a-a5ec-87013f76d253" />



This means:

After the initial infection on March 26,
The compromised host continued communicating with the suspicious remote IP
For multiple days afterward
Indicating persistence and likely active C2 communication

This suggests the attacker’s malware didn’t just run once — it stayed on the machine and kept calling home.
This is exactly what a RAT (Remote Access Trojan) does:

maintains long‑term control
periodically beacons out
waits for commands


<img width="825" height="567" alt="image" src="https://github.com/user-attachments/assets/0cba85c3-20f1-4021-94e3-8121cf08fe99" />

This reveals all the activity performed by the persistence executable.
There are 68 hits, meaning default.exe logged 68 events — a large number, suggesting extensive post‑compromise behavior.
Inside the highlighted boxes, key observations include:


SharpHound.exe being uploaded to
C:\Users\Public\c\SharpHound.exe


A suspicious fake svchost.exe being uploaded to
C:\Users\bob\AppData\Local\Temp\svchost.exe


The persistence executable default.exe itself being re‑accessed, likely to re‑run


Multiple outbound connections to:

18.158.249.75 (suspected C2)
ngrok.io tunnel endpoints
Other suspicious infrastructure

<img width="825" height="465" alt="image" src="https://github.com/user-attachments/assets/a77570ef-c9c5-472b-85ea-6e9873f87a34" />


This instructs SharpHound to:

Collect all available Active Directory reconnaissance data.

This is the full AD mapping mode, used to enumerate:

Domain trusts
Users
Groups
Permissions
ACLs
Session data
Computer objects
Admin rights
Attack paths

This is consistent with an attacker performing domain reconnaissance to find a path to escalate privileges or move laterally.



The text highlights three key points related to the malware’s persistence component (default.exe) and the threat‑intel validation step:

1. SharpHound ran twice

2. Sysmon reported that the dropped executable (default.exe) matches a Threat Intel hash:018d37cbd3878258c29db3bc3f2988b6ae688843801b9abc28e6151141ab66d4

3.  Next step: Check whether this malware has appeared on other devices


<img width="1023" height="670" alt="image" src="https://github.com/user-attachments/assets/4838a766-a297-427e-9ccf-432cf11bb6bf" />


Together, these fields prove that on PKI, default.exe was launched remotely via PsExec and matches the known malicious hash.

<img width="1020" height="418" alt="image" src="https://github.com/user-attachments/assets/219eccc5-14a0-4d8c-a7f3-8d29129c9123" />


This section proves that the attacker brute‑forced the svc‑sql1 account from WS001, used it to laterally move to PKI and other systems, and tried (but failed) to compromise the administrator account, marking a clear escalation phase in the intrusion









**************** Here is where my analysis documentation starts ***********************




The question goes as this 

1. "Navigate to http://[Target IP]:5601 and follow along as we hunt for Stuxbot. In the part where default.exe is under investigation, a VBS file is mentioned. Enter its full name as your answer, including the extension."

So from the docuemnt I checked the filter that was used when "default.exe" was found, adjusted the time zone as requested and the time filter.

<img width="1896" height="636" alt="xa5YAbDIt3" src="https://github.com/user-attachments/assets/0f4cc037-41af-4775-bca1-56b490a51ea2" />


But through my searches the "vbs" file creation wasnt there. So I then looked up what a VBS creation was so I googled it. A VBS file is a visual basic script, its a script file that runs using Windows Script host. For this lab purpose a vbs file is a native windows function so it doesnt look harmful. It can also execute commands, download files and run other scripts. I also looked up event id and file creation and see that event file creation is event 11 so I alterned my filter and found the extension.

<img width="1907" height="605" alt="image" src="https://github.com/user-attachments/assets/26f31aee-1a35-437e-bce0-9c1ad9a8409c" />



As for question 2. "Stuxbot uploaded and executed mimikatz. Provide the process arguments (what is after .\mimikatz.exe, ...) as your answer." I then looked up the event id for process arguments and also filtered the process name mimikatz 

<img width="1413" height="611" alt="image" src="https://github.com/user-attachments/assets/263b5714-0b8f-4f34-bbed-ecde27c0735f" />


For the last question 3."Some PowerShell code has been loaded into memory that scans/targets network shares. Leverage the available PowerShell logs to identify from which popular hacking tool this code derives. Answer format (one word): P____V___" 

I again reviwed event Ids and found "4104:PowerShell script block logging. When PowerShell runs code, Windows can log the actual script content to the event log" but I was putting in the wrong terms and not getting any results. It should be event.code:4104 AND process.name:powershell.exe noy "process.id.." user error lol..


<img width="577" height="124" alt="image" src="https://github.com/user-attachments/assets/4ef014de-fe61-4fcc-8e00-acec7f5e7b68" />


So I thought but I had to keep on digging.......Struggled with two things: wrong field name and not recognizing the tool from the function name.
The query worked once I switched to the message field — field names vary between Elastic setups, so when a query returns nothing the data might still exist under a different field. Good fallback to remember.
The bigger gap was not knowing that Invoke-ShareFinder belongs to PowerView. The log never says "PowerView" — you have to recognize the function and know which tool it comes from. That kind of attacker tooling knowledge builds over time.
Takeaway: Queries get you to the evidence. Knowing what it means requires building familiarity with offensive tools and their signatures. With the help of ai I found #3

<img width="1627" height="267" alt="image" src="https://github.com/user-attachments/assets/b0e7b09d-2d1f-4d90-a064-2eaa51190f56" />




