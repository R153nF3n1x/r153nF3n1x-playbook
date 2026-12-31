# Playbook 1: Ransomware on a Windows File Server (Mid-Size)

An incident response playbook for a ransomware event on a Windows file server. It covers detection, triage, containment, eradication, recovery, communication, and lessons learned, with notification clocks for the regulators the scenario company must report to.

## What this is

- A designed practice scenario. The author has not handled a real ransomware incident, so this is not a case study.
- The company (ABC Corp) is fictional: about 500 staff, a licensed money transmitter in 10 US states, and EU and UK customers. Example domains are reserved.
- Detection logic was built and tested in a Splunk lab on one standalone Windows machine. The lab data is not production data.

## What is not done (the playbook says so)

- Detection rules are in STAGING. They have not been run on real multi-user file server events.
- IT group membership and approved share lookups are lab copies. Production needs the live Active Directory export and the production approved share list.
- Automatic host isolation triggers are example values. They are not live until tested.
- Log volume was measured on one host only. Production volume must be sized before rollout.

## Files

- `playbook-1-ransomware-file-server.md`: the playbook text (markdown).

## Sources

Section 13 of the playbook lists each primary source with its exact page or PDF URL. Check the links before relying on any clock or citation, since government pages can move.

## Feedback

Corrections and suggestions are welcome, especially on the detection logic, the regulator timelines, and anything a real business would need that this playbook leaves out. Open an issue or send a pull request.
