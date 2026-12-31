Playbook 1: Ransomware on a File Server (Mid-Size)

1. Purpose and Framing

The main purpose of this playbook is to guide all involved teams through a predefined process during a ransomware incident and how to handle it. It is framed to be clear and easy to follow for all parties.

2. Company Profile

• Organization: ABC Corp (example name) is a publicly traded non-bank payments fintech company with 500 staff.
• Corporate Footprint and Customer Base: Its head office is in New York, with a branch in Bengaluru operating as a separate Indian legal entity. It serves customers in 10 licensed U.S. states (New York, California, Texas, Florida, Illinois, Georgia, Massachusetts, New Jersey, Virginia, and Washington), as well as EU and UK residents.
• Licenses and Registrations:
• New York Money Transmitter License (NYDFS).
• Money transmitter licenses in 10 states (New York, California, Texas, Florida, Illinois, Georgia, Massachusetts, New Jersey, Virginia, and Washington; NMLS count: 10).
• Financial Crimes Enforcement Network (FinCEN) Money Services Business (MSB) registration.
• Publicly traded U.S. registrant subject to Securities and Exchange Commission (SEC) Form 8-K reporting.
• Environment: Windows file servers hosting Server Message Block (SMB) shares, an enterprise backup system with immutable storage, and a cloud email tenant. SIEM: Splunk.

3. Roles and Responsibilities

• Cybersecurity Team: Composed of SOC Analysts (L1, L2, L3), Incident Response (IR), Tech-Admin, and the Manager.
• Approvals and Shift Coverage: The Manager approves the response plan during any ransomware attack. L2 takes the case if L1 is off shift.
• The Midnight SOC: The Midnight SOC blocks IP addresses and file hashes without approval. It recommends host isolation, which a SOC analyst must approve. Automatic isolation applies only to triggers that have passed testing. Overnight, with no on-call analyst, the host stays connected until the morning review unless a tested trigger applies.
• User Impact and Unblocking: When an affected host or file server segment is isolated, users mounting those SMB shares lose immediate read/write access and experience disconnected network sessions until isolation is lifted. Blocks and isolations are lifted only after SOC and IR validate that the threat is cleared.

4. Detection


4.1 Alert Tier

• Telemetry Scope: Ingests cloud email tenant mail-flow security logs and Windows file-server SMB share audit logs into Splunk. Domain Controller shares (SYSVOL and NETLOGON) are out of scope for this file-server playbook because they reside on Domain Controllers rather than member file servers.
• High-Priority Alert Conditions:
• Email Initial Access Detection Rule: Splunk correlation alert on cloud email tenant mail-flow logs whenever an inbound message delivered to a user mailbox contains an attachment whose filename ends with a decoy document, images, or archives extension followed by an executable or script extension (internal detection rule).
• File-Server Decoy Payload Drop: High-risk payloads appended after a decoy document, images, or archives extension written to monitored SMB shares.
• Right-to-Left Override Spoofing: Any filename written to a monitored SMB share or received via email using Unicode RTLO characters (U+202E) to disguise an executable extension.

4.2 Log-Only Tier

• Monitors installers, containers, and macro formats (msi, iso, dll, reg, docm, and similar) on monitored file server shares.
• Stored in Splunk and reviewed daily. Does not trigger immediate paging.

4.3 Non-IT Upload Check

• Flags any log-only payload uploaded by a user outside the IT group to a share not on the approved list.
• IT membership and approved shares are stored in Splunk lookup tables (production IT roster and production approved share list to be populated during deployment).
• Stale-Lookup Rule: Splunk lookup tables for IT membership and approved shares must be refreshed within 26 hours; if lookup data exceeds the 26-hour freshness window, the dashboard is marked stale, and alerts fire to Tech-Admin and the SOC queue, while the non-IT upload rule keeps firing against the existing lookup.
• Access and Permission Governance: Tech-Admin checks Active Directory (AD) membership monthly, maintains the approved share list, and verifies monthly that approved shares are writable only by IT.

4.4 Audit Prerequisites (File Share, Detailed File Share)

• File Share (Success and Failure): Event IDs 5140, and 5142 to 5144.
• Detailed File Share (Success and Failure): Event ID 5145, with Share_Name and Relative_Target_Name (off by default).
• Lab Audit Commands:
auditpol /set /subcategory:"File Share" /success:enable /failure:enable
auditpol /set /subcategory:"File System" /success:enable /failure:enable
auditpol /set /subcategory:"Detailed File Share" /success:enable /failure:enable
• Operational Notes and Known Gaps:
• Production must size log volume first. The lab produced 68 events for one short session.
• Event ID 5145 Share_Name format: `\\*\ShareName`.
• Event ID 5140 records a share connection, not which files were touched (supporting evidence only).
• Event ID 4663 requires a SACL on every monitored folder and is the higher-volume alternative.
• Known Gaps: Unlisted decoy extensions; versioned names (such as setup.v2.exe); Linux and web-server extensions; archives containing executables; file renames that share auditing does not log; Threat Actor (TA) field coverage; and Event ID 5145 behavior on a real multi-user server.

5. Log Review

• Objective: Ensure nothing is missed and detect Initial Access or Persistence early.
• Daily Review Schedule (Recommended Operational Windows, Pending Production Validation):
• Morning Review (08:00 to 10:00): SOC reviews the previous day's final logs (18:00 to 23:59) and overnight logs (00:00 to 08:00), starting with the daily summary report.
• Afternoon Review (15:00 to 17:00, before shift end): SOC reviews the current day's morning logs (08:00 to 12:00) and noon logs (12:00 to 15:00) before day-shift handoff.
• Overnight Coverage: Overnight, with no on-call analyst, the host stays connected until the 08:00 morning review unless a tested trigger (Section 6) applies, while The Midnight SOC blocks IP addresses and file hashes without approval.
• Dashboard Panels: Log-only events by category, by share, by user (non-IT uploads flagged), first-seen file types, and log-only events on hosts that had an alert that day.

6. Containment and Evidence

• Objective: Contain the affected system or file server segment to prevent lateral movement and further damage, and collect forensic evidence to investigate the attack once resolved.
• Host and Segment Isolation: Isolate the affected host or file server segment on SOC or IR analyst approval, or automatically only when one of the following triggers fires once it has passed testing (recommended values, pending production testing):
• Trigger A (Pending Testing): A hash from the sandbox matches a known ransomware sample on a monitored host or share.
• Trigger B (Pending Testing): 50 or more file writes or renames to decoy extensions within 10 minutes on a single SMB share from one account.
• Pre-Incident Backup Anchor: Restore from the newest verified clean backup taken prior to earliest attacker access; phishing arrival is the conservative anchor.
• Evidence Preservation: Preserve collected evidence to a secure, unaffected server, and record cryptographic hashes (SHA-256) before any quarantine action.

7. Eradication and Recovery


7.1 Sandbox Analysis

• Run suspicious files in an isolated, snapshot-restorable VM with no production network access and simulated internet services.
• Feed captured IPs and hashes into Splunk log searches and blocklists. Complete MITRE ATT&CK mapping here.
• No production step may connect to an attacker backdoor.
• Remove all attacker access and audit historical logs back to the earliest confirmed evidence of compromise.

7.2 Account Resets

• Reset service accounts, cloud tenant accounts, endpoint local admin accounts, and backup admin accounts before starting restoration.

7.3 Restore and Verification

• Restore from a verified clean image.
• Clean-Verification Standard (Owner: IR Lead): Before reconnecting any restored system, verify with a SOC indicator check, a full anti-malware scan of each image, and a sandbox test restore confirming data integrity and absence of encryption or persistence artifacts.
• Sign-Off Owners: Joint cutover sign-off by IR and Tech-Admin before returning systems to production.

7.4 Retention and Local Copies

• Immutable Backup Store: Retains 90 days of backups.
• Fallback: If no clean copy exists, rebuild from clean installation media.
• Local Copies: Stored on a separate system with no route to the affected segment, and checked for encryption before use.
• Read-Only Restore Point: Unreachable from the isolated segment and verified before use.

8. Communication

• Objective: Keep internal and external stakeholders informed with verified facts and clear updates on resolution steps.
• Incident Confirmation: IR confirms the incident from the ransom mail contents and cross-checks findings with SOC and Tech-Admin.
• Internal Advisory: Once IR confirms the incident, SOC sends an internal heads-up stating that an event of illegal access has occurred and the company is working to resolve it.
• External Notices and Customer Updates: Individual breach notices to affected residents and regulators are sent separately to meet legal requirements (Section 10). A general customer newsletter is published once facts are confirmed, followed by regular status updates; the newsletter supplements and never replaces individual statutory notices.

9. Lessons Learned

• Objective: Conduct a post-incident review to learn from the attack and strengthen defenses.
• Review Questions:
1. What type of attack did the attacker use?
2. How did the attacker dupe the end user to gain initial access?
3. Why was the end user unable to classify the email as phishing?
4. How did the attacker attempt lateral movement and persist on the affected system or server, and how effectively did we contain the affected system?
5. When analyzing the attack in the sandbox, what was the final technical analysis?
6. How can we educate employees better and secure our systems against future attacks?

10. Regulators and Notification Clocks

Based on ABC Corp's presence in New York, its 10 licensed U.S. states, Bengaluru (India), and its EU and UK customer base, the following notification rules apply:
• CERT-In (India, Bengaluru Entity): Report covered cyber security incidents within 6 hours of noticing them or having them brought to notice, under Direction No. 20(3)/2022-CERT-In (28 April 2022). Incidents go by email (incident@cert-in.org.in), phone (1800-11-4949), or fax (1800-11-6969), and ICT logs must stay in India for a rolling 180 days.
• DPDP Act, 2023 and DPDP Rules, 2025 (India, Bengaluru Entity): Under the MeitY Gazette notification (13 November 2025), breach notice duties take effect 13 May 2027 (18 months after publication). Under Rule 7, the entity notifies affected users without delay and notifies the Data Protection Board without delay, followed by updated and detailed information within seventy-two hours, or within such longer period as the Board may allow.
• CIRCIA (U.S.): Pending OIRA review (RIN 1670-AA04) and not yet in force; monitor final rulemaking to assess applicability and reporting timelines once effective.
• NY GBL § 899-aa (New York): Notify affected New York residents within 30 days of breach discovery. When notifying New York residents, also notify the State Attorney General, Department of State, Division of State Police, and Department of Financial Services, plus consumer reporting agencies if over 5,000 New York residents are notified at once.
• NYDFS 23 NYCRR § 500.17 (New York):
• 72-Hour Incident Notice (§ 500.17(a)(1)): File electronic notice with the Superintendent within 72 hours of determining a cybersecurity incident occurred.
• 24-Hour Extortion Payment Notice (§ 500.17(c)(1)): Notify the Superintendent electronically within 24 hours of an extortion payment.
• 30-Day Written Explanation (§ 500.17(c)(2)): Submit a written explanation within 30 days of payment in accordance with § 500.17(c)(2).
• State Money Transmitter Regulators (10 Licensed States Check): Review breach notice rules across all 10 licensed states (New York, California, Texas, Florida, Illinois, Georgia, Massachusetts, New Jersey, Virginia, and Washington), including any state enactments of the CSBS Nonbank Model Data Security Law.
• California Civil Code § 1798.82 (California): Notify affected California residents whose unencrypted personal information was acquired, and submit a single sample copy of the notification, excluding any personally identifiable information, electronically to the California Attorney General if more than 500 California residents are notified from one breach.
• FinCEN Suspicious Activity Report (SAR): Owner: BSA/AML Compliance Officer (working with Legal and the Manager). File a FinCEN SAR for cyber-enabled financial crime or ransomware extortion meeting Money Services Business reporting criteria.
• SEC Form 8-K, Item 1.05 and General Instruction B.1 (U.S. Public Registrant): File Form 8-K under Item 1.05 within four business days after determining a cybersecurity incident is material.
• EU GDPR (Regulation (EU) 2016/679): Under Article 33, notify the supervisory authority within 72 hours of becoming aware unless risk to individuals is unlikely; under Article 34, notify individuals without undue delay when high risk is likely.
• UK GDPR / UK ICO: Notify the Information Commissioner's Office (ICO) within 72 hours of becoming aware of a breach likely to risk people's rights and freedoms, and notify individuals without undue delay when risk is high.

11. Ransom Payment Position

• Company Policy: ABC Corp never pays ransom demands and promptly notifies law enforcement and regulators.
• Rationale and Official Guidance: Payment never guarantees decryption or data deletion and encourages future attacks. This aligns with:
    • CERT-In Advisory CIAD-2026-0060 (13 November 2026) on "The Gentlemen" Ransomware.
    • CISA/FBI Advisory AA23-263A (20 September 2023) on Snatch Ransomware, advising prompt reporting to FBI IC3 (ic3.gov) and CISA (report@cisa.gov or 1-844-Say-CISA (1-844-729-2472)).
    • CISA #StopRansomware Guide (live web page, listing cisa.gov/report, Central@cisa.gov, and 1-844-Say-CISA (1-844-729-2472)).

12. Known Limitations and Pre-Production Prerequisites

• Detection and Auditing Gaps: Includes the extension, rename, TA field coverage, and multi-user server gaps listed under Section 4.4.
• Lab vs. Production Telemetry: Lab testing cannot replicate Event ID 5145 log volume or behavior on a real multi-user file server; production 5145 log volume must be sized prior to rollout.
• Unpopulated Production Lookups: Splunk lookups currently rely on lab test data and must be replaced with the live IT roster and approved share list prior to deployment.
• Staging Status: Full detection rules and automated host-isolation triggers remain in STAGING and require validation on real events before live enforcement.

13. Sources

• NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
• CERT-In Directions (28 Apr 2022): https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf
• CERT-In Advisory CIAD-2026-0060: https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0060
• India DPDP Commencement & Rules (13 Nov 2025): https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf
• CISA/FBI Advisory AA23-263A: https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-263a
• CISA #StopRansomware Guide: https://www.cisa.gov/stopransomware/ransomware-guide
• Microsoft Windows Server FSRM: https://learn.microsoft.com/en-us/windows-server/storage/fsrm/fsrm-overview
• New York GBL § 899-aa: https://www.nysenate.gov/legislation/laws/GBS/899-AA
• NYDFS 23 NYCRR Part 500: https://www.dfs.ny.gov/cybersecurity/23-NYCRR-Part-500
• California AG Breach Reporting: https://oag.ca.gov/privacy/databreach/reporting
• SEC Form 8-K: https://www.sec.gov/files/form8-k.pdf
• CIRCIA OIRA Review (RIN 1670-AA04): https://www.reginfo.gov/public/do/eoAdvancedSearch?rin=1670-AA04
• EU GDPR (Regulation (EU) 2016/679): https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:02016R0679-20160504
• UK ICO Breach Guidance: https://ico.org.uk/for-organisations/report-a-breach/personal-data-breach/personal-data-breaches-a-guide/
