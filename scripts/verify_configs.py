#!/usr/bin/env python3
"""Static, reference, CRLF, CWE-290, loadplugin, and Perl qr// verifier."""

import collections
import pathlib
import re
import shutil
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

cf_files = sorted(ROOT.glob("*.cf"))
example_files = sorted(ROOT.glob("*.cf.example"))
pre_files = sorted(ROOT.glob("*.pre"))
pm_files = sorted(ROOT.rglob("*.pm"))
print(
    f"Inventory: {len(cf_files)} .cf, {len(example_files)} .cf.example, "
    f"{len(pre_files)} .pre, {len(pm_files)} .pm"
)

# 1. Line ending verification on existing CRLF files
crlf_expected = [
    "02_whitelist-blacklist.cf",
    "99_whitelist.cf",
    "99_url_filter.cf",
    "99_header_filter.cf",
    "sa-extra.cf",
    "mxroute-rules.cf",
    "regras-brasil.cf",
]
print("\n=== CRLF Check ===")
crlf_failures = 0
for fn in crlf_expected:
    fp = ROOT / fn
    if not fp.exists():
        print(f"  {fn:28s}: skipped (not present)")
        continue
    raw = fp.read_bytes()
    has_lf_only = bool(re.search(rb"(?<!\r)\n", raw))
    crlf_cnt = raw.count(b"\r\n")
    if has_lf_only or crlf_cnt == 0:
        crlf_failures += 1
    print(f"  {fn:28s}: crlf={crlf_cnt}, bare_lf={has_lf_only}")

# 2. Pre-collect defined rule names across all active .cf files (+ .cf.example when .cf absent)
all_defined = {
    "USER_IN_WELCOMELIST", "USER_IN_DEF_WELCOMELIST", "USER_IN_WHITELIST",
    "USER_IN_DEF_WHITELIST", "USER_IN_ALL_SPAM_TO", "NO_RELAYS", "ALL_TRUSTED",
    "SPF_PASS", "SPF_SOFTFAIL", "SPF_FAIL", "DKIM_VALID", "DKIM_VALID_AU",
    "SUBJ_ALL_CAPS", "URIBL_MULTI_SURBL", "URIBL_BLACK", "URIBL_SBL", "URIBL_SBL_A",
    "URIBL_DBL_SPAM", "URIBL_DBL_PHISH", "URIBL_DBL_MALWARE", "URIBL_DBL_BOTNETCC",
    "RCVD_IN_BL_SPAMCOP_NET", "RCVD_IN_SBL", "RCVD_IN_XBL", "RCVD_IN_PBL",
    "RCVD_IN_PSBL", "RCVD_IN_BRBL_LASTEXT", "RCVD_IN_HOSTKARMA_BL",
    "T_RP_MATCHES_RCVD", "__RP_MATCHES_RCVD", "URIBL_RHS_DOB",
}

active_inputs = list(cf_files)
for ex in example_files:
    real_name = ex.name.removesuffix(".example")
    if not (ROOT / real_name).exists():
        active_inputs.append(ex)

for p in active_inputs:
    for line in p.read_text(errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(
            r"^(?:header|body|rawbody|uri|full|meta|mimeheader|askdns|urirhssub|"
            r"uridnsbl|urifullnsrhssub|ixhashdnsbl|enlist_uri_host|ascii|script|attachment)\s+(\S+)",
            s,
        )
        if m:
            all_defined.add(m.group(1))
        m2 = re.match(r"^reuse\s+(\S+)", s)
        if m2:
            all_defined.add(m2.group(1))

stock_prefix = ("10_", "20_", "23_", "25_", "30_", "50_scores", "60_", "73_")
custom_cf = [
    p for p in active_inputs
    if not p.name.startswith(stock_prefix)
    and p.name not in ("56_KAM.cf", "nonKAMrules.cf")
]

regex_list = []
syntax_issues = []
intra_dups = []
cross_custom_defs = collections.defaultdict(list)
cwe290_warnings = []
pre_issues = []

major_brands = (
    "bca.", "bri.", "bankmandiri", "shopee", "tokopedia", "paypal",
    "google.", "github.", "microsoft.", "apple.", "cloudflare", "gosuslugi",
)

for p in custom_cf:
    seen_local = collections.defaultdict(list)
    if_depth = 0
    in_else = False
    for i, raw in enumerate(p.read_text(errors="replace").splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(r"^(?:ifplugin\b|if\s*\(|if\s+can\()", s):
            if_depth += 1
            in_else = False
            continue
        if s == "else":
            in_else = True
            continue
        if re.match(r"^endif\b", s):
            if_depth = max(0, if_depth - 1)
            in_else = False
            continue

        if re.match(
            r"^(?:use_dnsbl|dnsbl_zone|urirhssubhost|whitelist_rcvd|max_message_size|timeout_children|maxsize)\b",
            s,
        ):
            syntax_issues.append(f"BAD_DIRECTIVE {p.name}:{i}: {s[:90]}")

        lp = re.match(r"^loadplugin\s+(\S+)(?:\s+(\S+))?", s)
        if lp and lp.group(2) and not (ROOT / lp.group(2)).exists():
            pre_issues.append(f"MISSING_PM {p.name}:{i}: {lp.group(2)}")

        if not s.startswith(("dns_query_restriction", "uridnsbl_skip_domain")):
            for dz in ("sorbs.net", "ix.dnsbl.manitu.net", "db.wpbl.info", "dnsbl.inps.de", "virbl.dnsbl.bit.nl"):
                if dz in s:
                    syntax_issues.append(f"DEAD_RBL {p.name}:{i}: {s[:90]}")

        if re.match(r"^(?:whitelist|welcomelist)_from\b", s):
            for brand in major_brands:
                if brand in s.lower():
                    cwe290_warnings.append(f"BARE_WELCOMELIST {p.name}:{i}: {s[:90]}")

        m = re.match(
            r"^(header|body|rawbody|uri|full|mimeheader|ascii|script|attachment|meta|askdns|urirhssub|uridnsbl|urifullnsrhssub|ixhashdnsbl)\s+(\S+)\s+(.*)",
            s,
        )
        if m:
            kw, name, rest = m.group(1), m.group(2), m.group(3)
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
                syntax_issues.append(f"INVALID_RULENAME {p.name}:{i}: {name}")
            seen_local[name].append((i, kw, if_depth, in_else))
            cross_custom_defs[name].append((p.name, i, kw))

            if kw == "meta":
                toks = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", rest))
                missing = [t for t in sorted(toks) if t not in all_defined]
                if missing:
                    syntax_issues.append(f"DANGLING_META {p.name}:{i} {name} -> {missing}")
            elif kw == "header":
                if re.match(r"^(?:rawbody|Form)\s+", rest, re.IGNORECASE):
                    syntax_issues.append(f"BAD_HDR_TARGET {p.name}:{i}: {s[:90]}")
                mr = re.search(r"[!=]~\s*(.+)$", rest)
                if mr and not rest.startswith("eval:"):
                    pat = re.sub(r"\s+\[if-unset:.*\]$", "", mr.group(1))
                    regex_list.append((p.name, i, name, pat))
            elif kw in ("body", "rawbody", "uri", "full", "ascii", "script"):
                if not rest.startswith("eval:"):
                    pat = re.sub(r"\s+#\s+.*$", "", rest)
                    regex_list.append((p.name, i, name, pat))
            elif kw == "mimeheader":
                mr = re.search(r"[!=]~\s*(.+)$", rest)
                if mr:
                    regex_list.append((p.name, i, name, mr.group(1)))

    if if_depth != 0:
        syntax_issues.append(f"UNCLOSED_IFPLUGIN {p.name}: depth={if_depth}")

    for name, occs in seen_local.items():
        if len(occs) > 1:
            kws = {x[1] for x in occs}
            has_branch = (
                len(occs) == 2
                and occs[0][2] > 0
                and occs[1][2] > 0
                and (occs[0][3] != occs[1][3] or p.name == "Esp-rbl.cf")
            )
            valid_uribl = bool(
                kws & {"urirhssub", "uridnsbl", "urifullnsrhssub", "ixhashdnsbl"}
            ) and bool(kws & {"body", "header"})
            if not (has_branch or valid_uribl):
                intra_dups.append((p.name, name, occs))

cross_dups = [
    (name, locs)
    for name, locs in sorted(cross_custom_defs.items())
    if len({x[0] for x in locs}) > 1
]

# Strictly resolve .pre loadplugin targets relative to ROOT (no basename fallback)
for pre in pre_files:
    for i, raw in enumerate(pre.read_text(errors="replace").splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^loadplugin\s+(\S+)(?:\s+(\S+))?", s)
        if m and m.group(2) and not (ROOT / m.group(2)).exists():
            pre_issues.append(f"MISSING_PM {pre.name}:{i}: {m.group(2)}")

print(f"\nCustom .cf syntax/ref issues: {len(syntax_issues)}")
for x in syntax_issues:
    print(" ", x)
print(f"Custom .cf internal duplicates: {len(intra_dups)}")
for x in intra_dups:
    print(" ", x)
print(f"Cross-file custom .cf duplicates: {len(cross_dups)}")
for x in cross_dups:
    print(" ", x)
print(f"CWE-290 bare welcomelist warnings on major brands: {len(cwe290_warnings)}")
for x in cwe290_warnings:
    print(" ", x)
print(f"loadplugin path resolution issues: {len(pre_issues)}")
for x in pre_issues:
    print(" ", x)

# 3. Compile ALL regexes in Perl qr//
with tempfile.NamedTemporaryFile("w", suffix=".tsv", encoding="utf-8", delete=False) as tf:
    tsv_path = pathlib.Path(tf.name)
    for fn, ln, name, pat in regex_list:
        tf.write(f"{fn}\t{ln}\t{name}\t{pat}\n")

perl_bin = shutil.which("perl") or "/usr/bin/perl"
perl_code = r"""
use strict;
use warnings;
my $tsv = shift @ARGV;
open my $fh, '<:raw', $tsv or die $!;
my ($total, $err_strict, $err_real) = (0, 0, 0);
while (my $line = <$fh>) {
    chomp $line;
    my ($fn, $ln, $name, $pat) = split /\t/, $line, 4;
    next unless defined $pat && length $pat;
    $total++;
    my $p2 = $pat;
    $p2 =~ s/^m(?=\W)//;
    my $re = eval 'qr' . $p2;
    if ($@) {
        $err_strict++;
        print "STRICT_ERR $fn:$ln ($name): $pat => $@\n";
        my $p3 = $p2;
        $p3 =~ s/(?<!\\)\@/\\\@/g;
        my $re2 = eval 'no strict "vars"; no warnings; qr' . $p3;
        if ($@) {
            $err_real++;
            print "REGEX_ERR $fn:$ln ($name): $pat => $@\n";
        }
    }
}
print "PERL_QR_CHECK: total=$total strict_err=$err_strict real_err=$err_real\n";
"""
res = subprocess.run([perl_bin, "-e", perl_code, str(tsv_path)], check=False, capture_output=True, text=True)
tsv_path.unlink(missing_ok=True)
print("\n=== Perl qr// Compilation ===")
print(res.stdout.strip())
if res.stderr.strip():
    print("PERL_STDERR:", res.stderr.strip()[:500])

has_stderr = bool(res.stderr.strip())
total_failures = (
    len(syntax_issues)
    + len(intra_dups)
    + len(cross_dups)
    + len(cwe290_warnings)
    + len(pre_issues)
    + crlf_failures
    + (1 if has_stderr else 0)
)
print(f"\nSTATIC_AUDIT_EXIT_ISSUES={total_failures}")
raise SystemExit(1 if total_failures or "strict_err=0 real_err=0" not in res.stdout else 0)
