#!/usr/bin/env python3
# LAB-ONLY. Offline email-authentication auditor -- no DNS, no SMTP, embedded record fixtures only.
# Scope: proves the README's receiver-side assessment method on fixture records:
#   1. SPF lookup budget: count DNS-qualifying mechanisms; >10 means every receiver hits permerror.
#   2. SPF dangerous mechanisms: +all / ?all flagged as enforcement failure.
#   3. DKIM selector graveyard: key lengths and t=s flags from fixture TXT answers.
#   4. DMARC policy parse: p=, sp=, pct=, rua, alignment modes; p=none flagged as spoofable.
#   5. pct arithmetic: p=quarantine pct=20 -> ~80% of forgeries reach the inbox per message.
# Expected output (verified): five sections then
#   SUMMARY: lookups=11 (PERMERROR, budget 10) +all=no dkim-keys=5 (2 weak) dmarc=none(pct=100) inbox-estimate=800/1000
SPF_RECORD = ("v=spf1 ip4:203.0.113.0/24 include:_spf.google.com "
              "include:spf.protection.outlook.com include:_spf.salesforce.com "
              "include:sendgrid.net include:mail.zendesk.com include:spf.mtasv.net "
              "include:_spf.marketing.com include:spf.helpdesk.io include:crm-legacy.com a mx -all")
DMARC_RECORD = "v=DMARC1; p=none; sp=none; pct=100; rua=mailto:dmarc@sender-corp.com; adkim=r; aspf=r"
QUAR_RECORD = "v=DMARC1; p=quarantine; pct=20; rua=mailto:dmarc@sender-corp.com"
DKIM_SELECTORS = [
    ("selector1", 2048, None),
    ("google", 2048, None),
    ("dkim2020", 768, None),
    ("mail2023", 512, None),
    ("smtp", 1024, "t=s"),
]
LOOKUP_MECHS = ["include:", "a", "mx", "exists:", "redirect="]


def spf_budget():
    tokens = SPF_RECORD.split()
    lookups = sum(1 for t in tokens if any(t.startswith(m) for m in LOOKUP_MECHS))
    verdict = "PERMERROR -- SPF is off for the whole domain" if lookups > 10 else "evaluates"
    print("== 1. SPF lookup budget (receiver-side count) ==")
    print("  record has %d DNS-qualifying mechanisms (limit 10) -> %s" % (lookups, verdict))
    return lookups


def spf_danger():
    print("\n== 2. SPF dangerous mechanisms ==")
    bad = [t for t in SPF_RECORD.split() if t in ("+all", "?all")]
    print("  +all/?all present: %s (qualifier on trailing all: %s)"
          % (bool(bad), SPF_RECORD.split()[-1]))
    return bool(bad)


def dkim_graveyard():
    print("\n== 3. DKIM selector graveyard (key length + flags) ==")
    weak = 0
    for sel, bits, flags in DKIM_SELECTORS:
        weakmark = "  <-- WEAK" if bits <= 768 else ""
        if bits <= 768:
            weak += 1
        print("  %-10s %4d-bit flags=%-3s%s" % (sel, bits, flags or "-", weakmark))
    print("  dkim-keys=%d (%d weak: 512/768-bit keys within reach of commodity factoring work)" % (len(DKIM_SELECTORS), weak))
    return weak


def dmarc_parse():
    print("\n== 4. DMARC policy parse ==")
    tags = dict(t.split("=", 1) for t in DMARC_RECORD.rstrip(";").split("; ") if "=" in t)
    print("  p=%s sp=%s pct=%s alignment adkim=%s aspf=%s rua=%s"
          % (tags.get("p"), tags.get("sp"), tags.get("pct"), tags.get("adkim"), tags.get("aspf"), "yes" if "rua" in tags else "no"))
    print("  verdict: p=%s is monitoring, not enforcement -- spoofable in the From line today" % tags.get("p"))
    return tags


def pct_math(tags):
    print("\n== 5. pct arithmetic (enforcement theater check) ==")
    qtags = dict(t.split("=", 1) for t in QUAR_RECORD.rstrip(";").split("; ") if "=" in t)
    pct = int(qtags.get("pct", "100"))
    delivered = 1000 * (100 - pct) // 100 if qtags.get("p") == "quarantine" else 1000
    print("  %s -> each forgery reaches the inbox with %d%% probability" % ("p=quarantine pct=20", 100 - pct))
    print("  campaign of 1,000 forgeries lands about %d -- %s"
          % (delivered, "enforcement theater" if delivered > 100 else "enforcement"))
    return delivered


def main():
    lookups = spf_budget()
    bad = spf_danger()
    weak = dkim_graveyard()
    tags = dmarc_parse()
    delivered = pct_math(tags)
    print("\nSUMMARY: lookups=%d (%s, budget 10) +all=%s dkim-keys=%d (%d weak) dmarc=%s(pct=%s) inbox-estimate=%d/1000"
          % (lookups, "PERMERROR" if lookups > 10 else "ok", "yes" if bad else "no",
             len(DKIM_SELECTORS), weak, tags.get("p"), tags.get("pct"), delivered))


if __name__ == "__main__":
    main()
