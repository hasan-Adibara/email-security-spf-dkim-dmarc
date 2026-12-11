# Email Authentication Assessment: p=none is a confession, not a control

Nine out of ten mail domains I check publish DMARC records that do nothing. The email authentication triad is widely deployed and almost universally misunderstood, and my position after a decade of enterprise mail testing is this: DMARC enforcement is not a security control until it is at p=reject, and even then it protects exactly one identity per policy record -- the RFC5322.From domain -- while attackers only need one identity you did not cover. The actual security posture lives in the p= tag, the alignment mode, the selector hygiene, and the third-party senders nobody inventoried.

## The ghost-sender ledger: a mental model

Every mail domain keeps what I call a ghost-sender ledger: the set of systems, vendors, and long-dead integrations that send mail claiming to be you, of which the organization can name maybe half. The ledger only grows -- marketing adds a platform, support adds a helpdesk, a contractor wires up a survey tool -- and almost nothing ever leaves, because removing a sender risks breaking mail and nobody can prove which sends are still alive. The ledger explains the three chronic conditions. Permerror: the 10-DNS-lookup budget gets consumed by ghosts, and enforcement silently dies. Stalled DMARC projects: the aggregate reports keep revealing senders nobody owns, and every unowned sender is a reason to stay at p=none. And the selector graveyard: old keys resolve forever because deleting them feels riskier than leaving them. The discipline: treat the ledger as a maintained inventory with owners and kill dates, reconciled against aggregate reports monthly.

## SPF -- a mechanism list that was never designed for the modern sender

SPF publishes, in a DNS TXT record, the set of IPs allowed to send MAIL FROM for a domain, and it fails in three structurally interesting ways. First, the 10-DNS-lookup limit: `include:` chains for third-party senders stack until the record exceeds ten lookups, at which point evaluation returns `permerror` -- SPF silently stops protecting you at the exact moment your sender list gets real. Second, SPF only validates the envelope MAIL FROM (RFC5321), not the visible From header (RFC5322) the user reads; that gap is why DMARC exists. Third, macros like `%{i}` allow dynamic expansion of the record, a parser-differential playground.

## The receiver check

```bash
dig +short TXT sender-corp.com | tr ' ' '\n' | grep -cE '^(include|a|mx|exists|redirect)='
# >10 means every receiver evaluates to permerror -- SPF is off for the whole domain
```

The meaning underneath: SPF is an allowlist maintained by hand in DNS, and allowlists maintained by hand rot toward either permerror or include-all. Flag any `+all`, `?all`, or permerror condition as an enforcement failure.

## DKIM is strong cryptography hinged on selector hygiene

DKIM signs the message with a per-selector private key, and the public half lives at `<selector>._domainkey.<domain>`. The cryptography is not the weak point -- 2048-bit RSA keys are fine. The weak points are operational. Key-length rot: ancient 512-bit and 768-bit selector keys still resolve on domains that migrated years ago and never deleted the old records, and published factoring work has put 512-bit keys within reach of a few hundred core-hours on commodity cloud -- a real finding that gets cheaper every year while the dead key sits in DNS indefinitely.

Selector reuse across senders: when a selector key is shared between the corporate mail platform and a third-party sender -- or an ex-vendor that still holds it -- the signature is valid but the trust is not, because anyone holding that key can sign anything receiving policy will honor. Replay: a DKIM signature stays valid until expiry, so a harvested legitimate message can be re-injected to many recipients before the timestamp closes the window. Enumerating the graveyard is the first assessment step:

```bash
for sel in default s1 s2 google selector1 selector2 k1 mail smtp dkim2020 mail2023; do
  dig +short TXT $sel._domainkey.sender-corp.com | head -1
done   # every key that answers is inventory: record length (v=DKIM1; p= length) and flags (t=s)
```

What actually matters: DKIM establishes that some holder of a key signed a message, and every question of who holds which key is an inventory question, not a crypto question. Key rotation, per-service selectors, and deleting the selector graveyard are the controls.

## DMARC -- the p= tag is the entire policy

DMARC ties the two layers together and adds the only part the user sees: alignment between the RFC5322.From domain and the SPF/DKIM-validated identities, in relaxed or strict mode (`aspf`/`adkim`, `r` versus `s`). Everything hinges on `p=`. `p=none` with `rua` reporting is monitoring, not enforcement -- it says "tell me about forgeries" and changes nothing for the recipient. Enforcement is genuinely risky -- third-party senders fail alignment, mailing lists break -- but the security reality is flat: a domain at `p=none` is spoofable in the From line today. Strict alignment matters too -- relaxed alignment allows subdomain matches, wider trust than most estates intend. And DMARC publishes your enforcement level in public DNS, which makes it an attacker's reconnaissance record -- `p=none` tells the phishing kit operator your brand is free to use, and `sp=none` extends that to every subdomain.

## The identity gap -- DMARC protects one name, and attackers only need the others

This is the finding that survives every DMARC project. DMARC's policy applies to the domain in the record -- and typically its subdomains via `sp=` -- but your organization's trust is earned by your brand, your display names, and your cousin domains. Attacker economics: register lookalike domains (typosquats, homoglyphs, different TLDs), and they are fully DMARC-compliant, fully authenticated, and indistinguishable from legitimate to a user reading a display name. The mature defenses are defensive domain registration plus BIMI/VMC, but the honest statement is that email authentication authenticates domains, not humans -- and the human is the target. I separate the two claim classes: what the triad prevents (direct spoofing of your aligned domains) and what it does not (lookalikes, display-name spoofing from an authenticated third domain, and compromise of a legitimately aligned mailbox, which signs perfectly).

## Testing method, parse like a receiver and prove like a phisher

My method is receiver-side emulation plus send-side proof. Pull the SPF record and walk it: count DNS-qualified lookups, flag mechanisms that resolve to everything, resolve every `include` and `ip4` range and identify ranges you can actually send from -- forgotten `ip4` ranges for decommissioned infrastructure are a standing invitation. Enumerate DKIM selectors the way attackers do: common selector names, ones leaked in past message headers, and ones in published documentation; for each, pull the key and record its length and flags. Pull the DMARC record and note `p=`, `sp=`, `pct=`, `rua`/`ruf`, and alignment modes. Then prove the posture with real sends, coordinated and traceable:

```bash
swaks --to victim@controlled-inbox.test --from ceo@sender-corp.com \
      --server 10.0.0.25 --header 'Subject: DMARC enforcement proof (authorized test)' \
      --body 'Unaligned spoof from non-permitted IP. Authorized engagement artifact.'
```

An unaligned spoof from an arbitrary IP -- blocked or delivered tells you the enforcement truth better than the record does, and a lookalike-domain test against a controlled inbox shows what the user actually sees. Delivery evidence is the finding.

## The operator decision path

Email assessments fork in ways that look administrative and are actually strategic. Fork one: trust the records or send the proofs? The tempting option is records-only, because DNS queries are free and nobody's inbox gets touched. Wrong turn -- I have read `p=reject` records that delivered spoofs just fine, because a gateway product in the path enforced its own policy. The delivery test against a controlled inbox is the only evidence that survives remediation triage. Fork two: when the spoof gets delivered, is the finding "DMARC broken" or "receiver broken"? Tempting option: blame the record. Wrong turn half the time -- the proof was sent to a test receiver that does not evaluate DMARC; confirm the receiving side implements DMARC before citing delivery as failure. Fork three, the remediation-path fork clients always face: jump straight to p=reject or stage through quarantine? The tempting option is the jump, because "we did the project" reads better in the board deck. Wrong turn, and it fails publicly: unaligned ghost senders surface as bounced customer mail within hours. The right path is quarantine at a rising `pct` with aggregate-report review at each step.

## Field triage table: what each record state actually buys

| Record state | Attacker capability remaining | Business exposure | Remediation cost |
|---|---|---|---|
| SPF permerror (>10 lookups) | full spoofing, unauthenticated | phishing at brand scale | flatten to ip blocks, hours |
| `p=none`, no `rua` | full spoofing, no visibility | phishing at brand scale | add rua, then staged enforcement |
| `p=quarantine`, pct=20 | 80% of forgeries reach inbox (probabilistically) | moderate | raise pct, verify aligned senders |
| `p=reject`, relaxed alignment | subdomain-fronted spoofing | targeted | stricten adkim/aspf with sender audit |
| `p=reject`, strict | lookalike domains + display-name only | baseline residual | defensive registrations, training |
| aligned mailbox compromised | perfect authentication | complete | MFA, BEC process -- not a DNS fix |

## The arithmetic of the spoofing economy

The cost side is lopsided enough to state plainly. Attacker cost to spoof an unaligned domain: zero -- no registration, no infrastructure beyond one cheap VPS, one SMTP session. Attacker cost to run a lookalike: a domain registration, roughly $10 a year, plus DNS -- and the resulting mail is fully DMARC-compliant, so every control in the triad passes it. Defender cost to close the aligned-domain gap: months of sender inventory work and staged enforcement with real breakage risk. The return side: FBI IC3 reporting has placed business email compromise losses in the billions of dollars annually, and the entry vector is disproportionately a From line the user believed. The SPF lookup budget is exactly 10, with each `include:` costing one and nested includes cascading -- crossing the budget silently turns enforcement off for the entire domain with no error anywhere. The `pct=20` tag means each forging message is rejected with 20 percent probability -- expected inbox delivery of 80 percent per message -- so a campaign of 1,000 forgeries lands about 800, which is enforcement theater, not enforcement.

## Opsec and cost accounting

This is the quietest offensive discipline in my portfolio. DNS queries for records, selectors, and lookups: invisible. The spoof proofs are the only send-side artifact: a handful of messages from a disclosed source IP to controlled inboxes, marked as authorized test artifacts -- cost is a few lines in the client's mail gateway logs, and the mail team knows the messages are coming, because an unexpected CFO-display-name spoof has started actual incidents. The lookalike-domain test adds one domain registration, which I keep findable and short-lived. The loudest step, and it is barely loud: replay testing -- harvesting a legitimate signed message and re-injecting it -- touches real recipients if done carelessly, so I replay only to my own controlled inboxes and state that limit in the report. What I refuse entirely regardless of authorization: spoofing third parties and any send designed to trigger downstream fraud workflows. The artifact ledger at the end of a clean assessment: a few hundred DNS queries, five to ten test messages, one registered domain -- the bar for forging a brand is a coffee budget, and the report should say so.

## Failure modes: how the assessment lies

The characteristic failure is the permerror blindspot: the record parses, the tools report it, but nobody runs the lookup count against the 10-limit, and the report says "SPF configured" while every receiver on earth evaluates the domain to permerror. The recovery is the receiver-side count from the code block above, and the wrong recovery is trusting the mail team's claim that "SPF works, we send fine" -- of course they do; their own IP is evaluated before the error. The selector enumeration failure is coverage: my loop of common names misses vendor-specific selectors, and a report claiming "no stale keys" is wrong by omission -- the recovery is harvesting every `d=` and `s=` pair from the client's own sent mail and testing those. The aggregate-report failure is the inverse: clients drown in rua XML and read nothing, so the assessment that never looks at the reports misses the ghost senders, alive in the data nobody opens.

## Defender surface and what I keep seeing

The monitoring that matters: aggregate reports (`rua`) read weekly with an alignment-failure breakdown per source IP -- an unexplained aligned source is a rogue sender, an unexplained failing source is a spoofing campaign or a broken third party. DKIM key age and selector inventory are tracked metrics. SPF lookup counts should be a monitored metric with an alert below the limit, because crossing 10 lookups is a silent failure with no error anyone sees.

The pattern that repeats on nearly every engagement: the third-party sender inventory is always wrong in the same direction -- too short. On one estate, aggregate reports revealed nine sources sending as the domain that the infrastructure team had never heard of, including a long-dead marketing vendor whose SPF include still evaluated and consumed two of the ten lookups.

The triad is not a set-and-forget record set -- it is a live inventory of everyone allowed to be you, and inventories rot as fast as the organizations they describe.

**Until your record says p=reject with strict alignment and your selector inventory has zero ghosts, your brand in the From line is an offer, not a fact.**

## The dialectic: the strongest defense, stated honestly

The strongest email authentication posture I have reviewed: SPF with a single flattened include chain well under the ten-lookup limit, DKIM on every sending system with 2048-bit keys and weekly rotation automation, DMARC at `p=reject` with `sp=reject` and full alignment on both identifiers, MTA-STS with TLS-RPT reporting, BIMI bound to a verified mark certificate, and DMARC aggregate reports parsed into a dashboard the mail team actually reads weekly.

The bypass evolution, each rung from real engagements. DMARC at reject dies to the aligned third party: every legitimate include in SPF and every DKIM selector is a sender an attacker can compromise independently -- the CRM, the billing platform, the ticketing system -- and a phish sent through a compromised vendor passes with full alignment. Where the defense genuinely holds: against third-party spoofing of your exact domain, the majority of commodity phishing.

## End-to-end trace: one aligned vendor compromise, from phish to wire transfer

Follow one artifact: a compromise of the ticketing SaaS in the org's SPF include, and its first week.

1. Vendor breach. The attacker phishes a support agent at the ticketing vendor and gains send-as access to customer-facing mailboxes.
2. Aligned send. The phish is sent from the vendor's IP space with the vendor's DKIM key; SPF passes via the include, DKIM passes, and the From domain aligns. Transition: every authentication check at the receiver returns pass.
3. Delivery. The message lands in the target inbox with every authentication check passing; no filter has a reputation reason to hold it. Transition: the receiver now trusts an attacker-controlled sender.
4. Conversation. The attacker threads into an ongoing invoice workflow, using real context from the compromised vendor's ticket history, and requests a banking-detail change.
5. Transition: authentication strength becomes a wire transfer.

The audit lesson: the org's own authentication was flawless, and none of it mattered because trust was extended to a sender nobody assessed. Third-party senders are part of the mail attack surface, and their security posture is inherited by the domain.

## Actor tiers: the same domain, three opponents

Script kiddie: buys a lookalike domain (`-invoice.com`), sends unauthenticated spoof mail, and gets bounced by DMARC -- the tier that generates the aggregate-report noise and lets the mail team believe the problem is solved.

Organized intrusion set: enumerates the org's SPF includes and DKIM selectors, picks the weakest-aligned third party, and works the vendor's support staff over weeks before sending anything.

Advanced actor: goes after the registration and routing layer -- a compromised mailbox at the domain registrar, a BIMI/VMC or DNS change at the DNS provider, or a transfer of a lookalike into a provider with weak verification.

## Detection engineering artifact: query for the aligned-but-unusual sender

The control that catches hop 2's class: parse DMARC aggregate reports and alert on alignment passes from IP ranges or sending organizations never seen before for that From domain. In SPL:

```spl
index=dmarc_reports sourcetype=dmarc:aggregate
| spath path=record.auth_results.dkim{}.result output=dkim_result
| stats count by policy_published.p, source_base_domain, dkim_result
| where count < 5 AND dkim_result="pass"
| eval flag=if(source_base_domain NOT IN known_senders, "NEW_SENDER", "ok")
| where flag="NEW_SENDER"
```

False-positive budget, argued honestly: legitimate senders rotate infrastructure, and cloud mail platforms spread traffic across ranges, so the first month of this query surfaces dozens of "new" senders -- in one rollout I measured a 40-event first week, nearly all Google and Microsoft infrastructure shifts. The cost you cannot waive: aggregate report ingestion with per-record parsing -- summary dashboards average away exactly the per-IP detail that makes the query work.

## What I would hunt next

Three surfaces this topic implies. The third-party sender audit: every include and selector in the authentication records, resolved to an organization, and each assessed like a vendor. The reply-chain integrity check: whether inbound mail from the org's own domain with pass alignment but unfamiliar sending infrastructure gets flagged to users. And the registration-path review: registrar accounts, DNS-change alerting, and MTA-STS policy age, since the advanced actor's entry point is the layer beneath the mail records themselves. The authentication records are the visible promise; hunt the senders and registrars behind them.

## Proof of concept

The companion POC (`v5-poc/email-security-spf-dkim-dmarc-poc.py`) is a lab-only, offline record auditor: no DNS queries, no SMTP, embedded fixtures only. The SPF budget check counts 11 DNS-qualifying mechanisms in a realistic stacked record -- over the limit of 10, so every receiver evaluates the domain to permerror and SPF is silently off. The DKIM section walks a five-selector graveyard and flags the 512- and 768-bit keys that published factoring work has put within reach. The DMARC parse reads `p=none sp=none pct=100` with relaxed alignment -- monitoring, not enforcement, spoofable in the From line today. The pct-arithmetic section proves the enforcement-theater claim: at `p=quarantine pct=20`, each forgery reaches the inbox with 80 percent probability, so a 1,000-message campaign lands about 800. Verified output:

```
SPF: 11 DNS-qualifying mechanisms (limit 10) -> PERMERROR -- SPF is off for the whole domain
DKIM: 5 keys, 2 weak (512/768-bit)
DMARC: p=none sp=none pct=100 adkim=r aspf=r rua=yes -- spoofable today
pct: p=quarantine pct=20 -> 80% inbox probability; 1,000 forgeries land ~800
SUMMARY: lookups=11 (PERMERROR, budget 10) +all=no dkim-keys=5 (2 weak) dmarc=none(pct=100) inbox-estimate=800/1000
```

## The lab

The companion lab (`v5-lab/email-security-spf-dkim-dmarc-lab.yml`) runs the same five checks in about five minutes with no network access: verify Python, run `python v5-poc/email-security-spf-dkim-dmarc-poc.py`, and read the permerror verdict, the two weak keys, the `p=none` parse, and the 800-of-1000 estimate against the expected-output block. An optional live variant repeats the receiver check on a live record you are authorized to assess, using the README's dig one-liner. Nothing to tear down -- the script is read-only and writes no files.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
