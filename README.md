# Email Authentication Assessment: p=none is a confession, not a control

Nine out of ten mail domains I check publish DMARC records that do nothing. The email authentication triad is widely deployed and almost universally misunderstood, and my position after a decade of testing enterprise mail estates is this: DMARC enforcement is not a security control until it is at p=reject, and even then it protects exactly one identity per policy record -- the RFC5322.From domain -- while attackers only need one identity you did not cover. Deploying SPF, DKIM, and DMARC is table stakes; the actual security posture lives in the p= tag, the alignment mode, the selector hygiene, and the third-party senders nobody inventoried.

## SPF -- a mechanism list that was never designed for the modern sender

SPF publishes, in a DNS TXT record, the set of IPs allowed to send MAIL FROM for a domain, and it fails in three structurally interesting ways. First, the 10-DNS-lookup limit: `include:` chains for third-party senders (CRM, helpdesk, marketing platforms) stack until the record exceeds ten lookups, at which point the entire evaluation returns `permerror` -- meaning SPF silently stops protecting you at the exact moment your sender list gets real. Second, SPF only validates the envelope MAIL FROM (RFC5321), not the visible From header (RFC5322) the user reads; that gap is why DMARC exists. Third, macro abuse: SPF macros like `%{i}` allow dynamic expansion of the record, and attacker-controlled domains have used macros to build lookup tricks that evade naive parsers and split evaluation paths -- a mechanism designed for flexibility that becomes a parser-differential playground. The receiver-side reality check is to parse the record the way a receiver would:

```bash
dig +short TXT sender-corp.com | tr ' ' '\n' | grep -cE '^(include|a|mx|exists|redirect)='
# >10 means every receiver evaluates to permerror -- SPF is off for the whole domain
```

The meaning underneath: SPF is an allowlist maintained by hand in DNS, and allowlists maintained by hand rot toward either permerror or include-all. Flag any `+all`, `?all`, or permerror condition as an enforcement failure, not a footnote.

## DKIM is strong cryptography hinged on selector hygiene

DKIM signs the message with a per-selector private key, and the public half lives at `<selector>._domainkey.<domain>`. The cryptography is not the weak point -- 2048-bit RSA keys are fine. The weak points are operational. Key-length rot: ancient 512-bit and 768-bit selector keys still resolve on domains that migrated years ago and never deleted the old records, and 512-bit RSA is factoring-adjacent enough that its presence is a real finding.

Selector reuse across senders: when a selector key is shared between the corporate mail platform and a third-party sender -- or an ex-vendor that still holds it -- the signature is valid but the trust is not, because anyone holding that key can sign anything receiving policy will honor. Replay: a DKIM signature stays valid until expiry, so a harvested legitimate message can be re-injected to many recipients before the `l=` body-length tag or the timestamp closes the window -- a mechanic real attackers have used, which is why signature lifetime and body-length handling matter. Enumerating the graveyard is the first assessment step:

```bash
for sel in default s1 s2 google selector1 selector2 k1 mail smtp dkim2020 mail2023; do
  dig +short TXT $sel._domainkey.sender-corp.com | head -1
done   # every key that answers is inventory: record length (v=DKIM1; p= length) and flags (t=s)
```

What actually matters: DKIM establishes that some holder of a key signed a message, and every question of who holds which key is an inventory question, not a crypto question. Key rotation, per-service selectors, and deleting the selector graveyard are the actual controls.

## DMARC -- the p= tag is the entire policy

DMARC ties the two layers together and adds the only part the user sees: alignment between the RFC5322.From domain and the SPF/DKIM-validated identities, in relaxed or strict mode (`aspf`/`adkim`, `r` versus `s`). Everything hinges on `p=`. `p=none` with `rua` reporting is monitoring, not enforcement -- it says "tell me about forgeries" and changes nothing for the recipient. Why has the industry lived in `p=none` for a decade? Because enforcement is genuinely risky: third-party senders fail alignment, mailing lists break, and the move from none to quarantine to reject has to be driven by real aggregate reports. But the security reality is flat: a domain at `p=none` is spoofable in the From line today, and the phishing that lands in a CEO's inbox showing your brand does not care that you have excellent reporting. Strict alignment matters too -- relaxed alignment allows subdomain matches, and organizational-domain-level trust is wider than most estates intend. The uncomfortable part: DMARC publishes your enforcement level in public DNS, which makes it an attacker's reconnaissance record -- `p=none` tells the phishing kit operator your brand is free to use, and `sp=none` extends that to every subdomain.

## The identity gap -- DMARC protects one name, and attackers only need the others

This is the finding that survives every DMARC project. DMARC's policy applies to the domain in the record -- and typically its subdomains via `sp=` -- but your organization's trust is earned by your brand, your display names, and your cousin domains. Attacker economics follow the gap: register lookalike domains (typosquats, homoglyphs, different TLDs), and they are fully DMARC-compliant, fully authenticated, and indistinguishable from legitimate to a user reading a display name. The mature defenses are defensive domain registration plus BIMI/VMC for brand presentation, but the honest statement is that email authentication authenticates domains, not humans -- and the human is the target. When I report, I separate the two claim classes cleanly: what the triad prevents (direct spoofing of your aligned domains) and what it does not (lookalikes, display-name spoofing from an authenticated third domain, and compromise of a legitimately aligned mailbox, which signs perfectly).

## Testing method, parse like a receiver and prove like a phisher

My method is receiver-side emulation plus send-side proof. Pull the SPF record and walk it: count DNS-qualified lookups, flag mechanisms that resolve to everything, resolve every `include` and `ip4` range and identify ranges you can actually send from -- forgotten `ip4` ranges for decommissioned infrastructure are a standing invitation. Enumerate DKIM selectors the way attackers do: common selector names, ones leaked in past message headers (any email your own organization sent), and ones in published documentation; for each, pull the key and record its length and flags. Pull the DMARC record and note `p=`, `sp=`, `pct=`, `rua`/`ruf`, and alignment modes. Then prove the posture with real sends, coordinated and traceable:

```bash
swaks --to victim@controlled-inbox.test --from ceo@sender-corp.com \
      --server 10.0.0.25 --header 'Subject: DMARC enforcement proof (authorized test)' \
      --body 'Unaligned spoof from non-permitted IP. Authorized engagement artifact.'
```

An unaligned spoof from an arbitrary IP against the domain -- blocked or delivered tells you the enforcement truth better than the record does -- and a lookalike-domain test against a controlled inbox to demonstrate what the user actually sees. Record-level claims are cheap; delivery evidence is the finding.

## Field triage table: what each record state actually buys

| Record state | Attacker capability remaining | Business exposure | Remediation cost |
|---|---|---|---|
| SPF permerror (>10 lookups) | full spoofing, unauthenticated | phishing at brand scale | flatten to ip blocks, hours |
| `p=none`, no `rua` | full spoofing, no visibility | phishing at brand scale | add rua, then staged enforcement |
| `p=quarantine`, pct=20 | 80% of forgeries reach inbox (probabilistically) | moderate | raise pct, verify aligned senders |
| `p=reject`, relaxed alignment | subdomain-fronted spoofing | targeted | stricten adkim/aspf with sender audit |
| `p=reject`, strict | lookalike domains + display-name only | baseline residual | defensive registrations, training |
| aligned mailbox compromised | perfect authentication | complete | MFA, BEC process -- not a DNS fix |

## The row that outranks the rest

Read the table that way and the last row is the one boards ask about and the one the triad cannot help with. Authentication proves the domain, never the sender's intent, which is why the report must pair the DNS work with BEC process findings.

## Defender surface and what I keep seeing

The monitoring that matters: aggregate reports (`rua`) read weekly with an alignment-failure breakdown per source IP -- an unexplained aligned source is a rogue sender, an unexplained failing source is a spoofing campaign or a broken third party. DKIM key age and selector inventory are tracked metrics (a selector no one attributes is an incident waiting). SPF lookup counts should be a monitored metric with an alert below the limit, because crossing 10 lookups is a silent failure with no error anyone sees.

The pattern that repeats on nearly every engagement: the third-party sender inventory is always wrong in the same direction -- too short. On one estate, aggregate reports revealed nine sources sending as the domain that the infrastructure team had never heard of, including a long-dead marketing vendor whose SPF include still evaluated. Nobody had removed it, and its zombie include consumed two of the ten lookups.

The triad is not a set-and-forget record set -- it is a live inventory of everyone allowed to be you, and inventories rot exactly as fast as the organizations they describe.

Until your record says p=reject with strict alignment and your selector inventory has zero ghosts, your brand in the From line is an offer, not a fact.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
