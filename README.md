# **alsyundawy Custom SpamAssassin Rules**

### **Production-Hardened Ruleset, Anti-Spoofing Plugins & Zero-False-Positive Tuning for Apache SpamAssassin 4.0.2 & Proxmox Mail Gateway**

[![SpamAssassin](https://img.shields.io/badge/SpamAssassin-4.0.2-blue?logo=apache&logoColor=white)](https://spamassassin.apache.org/)
[![Perl](https://img.shields.io/badge/Perl-5.40%2B-39457E?logo=perl&logoColor=white)](https://www.perl.org/)
[![License](https://img.shields.io/github/license/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules)](https://github.com/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules/blob/main/LICENSE)
[![Maintenance Status](https://img.shields.io/maintenance/yes/9999)](https://github.com/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules)
[![CI Lint](https://github.com/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules/actions/workflows/lint.yml/badge.svg)](https://github.com/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules/actions/workflows/lint.yml)
[![GitHub Issues](https://img.shields.io/github/issues/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules)](https://github.com/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules/issues)
[![GitHub Pull Requests](https://img.shields.io/github/issues-pr/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules)](https://github.com/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules/pulls)
[![GitHub Stars](https://img.shields.io/github/stars/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules?style=social)](https://github.com/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules/stargazers)
[![GitHub Forks](https://img.shields.io/github/forks/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules?style=social)](https://github.com/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules/network/members)
[![Donate with PayPal](https://img.shields.io/badge/PayPal-donate-orange)](https://www.paypal.me/alsyundawy)
[![Sponsor with GitHub](https://img.shields.io/badge/GitHub-sponsor-orange)](https://github.com/sponsors/alsyundawy)

---

## Ringkasan Proyek

Repository ini berisi kumpulan konfigurasi, custom ruleset, `.pre` plugin loader, dan addon `.pm` **Apache SpamAssassin 4.0.2** yang telah diaudit penuh, dideduplikasi, diperbaiki seluruh error sintaksnya, diamankan dari celah bypass autentikasi (**CWE-290**), dan dioptimalkan untuk meminimalkan **false positive** di lingkungan mail gateway produksi (khususnya **Debian / Proxmox Mail Gateway**).

Seluruh rule & plugin diuji terhadap **14.000+ pola regex** Perl (`strict`), kompatibel penuh dengan environment Perl standar tanpa memerlukan modul CPAN yang sering hilang (`Email::Address`, `Email::Valid`, `Email::MIME::ContentType`).

---

## Fitur & Peningkatan Utama

| Aspek | Perbaikan & Optimasi yang Dilakukan |
| :--- | :--- |
| **Zero Lint Error (`SA 4.0.2`)** | Memperbaiki seluruh direktif non-SA/usang (`use_dnsbl`, `dnsbl_zone`, `urirhssubhost`, `whitelist_rcvd`, kode Perl Amavisd di `50_user.cf`), sintaks rule rusak (`header ... rawbody =~`, multiline `meta`, delimiter regex terpotong), serta mengembalikan `Esp.pre` / `Esp.cf` / `Esp-rbl.cf` ke format konfigurasi valid. |
| **Strict Perl Regex Hygiene** | Menambahkan escape literal `\@` & `\$` pada pola regex Perl (mencegah interpolasi array/skalar tersembunyi seperti `Br@desco` atau `R$50` yang berisiko memicu false positive massal). |
| **Keamanan Anti-Spoofing (CWE-290)** | Meng-upgrade daftar whitelist brand besar, bank, e-commerce, & cloud provider (`agoda.cf`, `*.cf.example`) ke `welcomelist_auth` (wajib lolos SPF/DKIM), serta menutup rule skor negatif ekstrem yang bisa dipalsukan via header `From` atau `Received-SPF`. |
| **Deduplikasi Total** | Menghapus 16 file rule duplikat/usang/kosong, menghilangkan double/triple loading KAM rules, serta menghapus duplikasi internal di `FMBLA.cf`, `gr_domain.cf`, `70_zmi_german.cf`, `mxroute-rules.cf`, `extra_dnsbl.cf`, dan `jbt-rules.cf`. |
| **Eliminasi False Positive & RBL Mati** | Memblokir DNSBL yang sudah tutup (`sorbs.net`, `ix.dnsbl.manitu.net`, `db.wpbl.info`, `dnsbl.inps.de`, `virbl.dnsbl.bit.nl`, `njabl.org`) via `dns_query_restriction deny`, meniadakan pemblokiran email multi-bahasa sah, dan mengaktifkan kembali `use_bayes 1`. |
| **Pure-Perl Fallback Plugins** | Memperbarui `AttachmentDetail.pm`, `ScriptInfo.pm`, dan seluruh `plugins/From*.pm` agar berjalan mulus hanya dengan modul Perl/CPAN standar server (`Email::Address::XS` opsional dengan fallback Perl murni). |

---

## Struktur Direktori Repository

```text
alsyundawy-Custom-SpamAssassin-Rules/
├── .github/workflows/lint.yml           # CI otomatis: ShellCheck, Perl -cw, QR verify & spamassassin --lint
├── channel.d/
│   └── KAM_channel.conf                 # Konfigurasi & PGP key channel KAM (sa-update)
├── plugins/                             # 9 plugin From* aktif (dipanggil via `plugins/*.pm`)
│   ├── FromAndReplyToIsNotSameDomain.pm
│   ├── FromAndToIsSameDomain.pm
│   ├── FromIsNotReplyTo.pm
│   ├── FromIsNotReplyToWhitelist.pm
│   ├── FromIsNotReturnPath.pm
│   ├── FromIsReplyTo.pm
│   ├── FromIsTo.pm
│   ├── FromNameIsSpoofedEmail.pm
│   ├── FromNotReplyTo.pm
│   └── optional/                        # 4 plugin legacy/opsional (tidak di-load default)
├── scripts/
│   └── verify_configs.py                # Verifikator statis, CWE-290, CRLF, dan Perl qr// compiler
├── 001_alsyundawy-custom.cf             # Custom rule utama (phishing, QR/calendar phish, macro, ID spam)
├── 002_alsyundawy_tld_blacklist.cf      # Deteksi TLD berisiko tinggi & DDNS abuse yang telah di-tuning
├── 01_extremeshok_fromreplyto.cf        # Loader & rule anti-spoofing header From/Reply-To
├── 02_whitelist-blacklist.cf.example    # Template whitelist/blocklist terautentikasi (salin ke .cf)
├── 03_mxguardian_plugins.cf             # Rule zero-FP AttachmentDetail, ScriptInfo & ASCII homoglyph
├── 50_user.cf.example                   # Template user welcomelist SA 4.0 (salin ke .cf)
├── 99_whitelist.cf.example              # Template whitelist partner regional (salin ke .cf)
├── orion_custom.cf.example              # Template relay & domain welcomelist (salin ke .cf)
├── Esp.pre / Esp.pm / Esp.cf / Esp-rbl.cf
├── AttachmentDetail.pm                  # Addon analisis lampiran MIME (RFC 2045/2183/2231 pure-Perl)
├── ScriptInfo.pm                        # Addon inspeksi HTML/JS attachment & data-URI
├── ASCII.pm                             # Addon normalisasi homoglyph Unicode & zero-width obfuscation
├── PDFInfo2.pm                          # Addon PDF lanjutan (opsional, nonaktif default di mxguardian.pre)
├── mxguardian.pre                       # Loader terurut AttachmentDetail -> ScriptInfo -> ASCII
├── local.cf                             # Global prefs (Bayes aktif & dns_query_restriction RBL mati)
├── init.pre / v310.pre .. v402.pre      # Pre-config plugin inti SpamAssassin 4.0.2
├── *.cf                                 # Kurasi ruleset komunitas & stok SpamAssassin
└── deploy.sh                            # Script deployment otomatis & aman dengan backup
```

---

## Plugin Aktif

### 1. Plugin Inti SpamAssassin (`*.pre`)
- **Shortcircuit** (`v320.pre`) — memutus pemindaian dini pada aturan pasti ham/spam.
- **PDFInfo** (`v341.pre`) — analisis struktur PDF tanpa dependensi CPAN ekstra.
- **FromNameSpoof & Phishing** (`v342.pre`) — deteksi pemalsuan nama pengirim & URL phishing OpenPhish/PhishTank.
- **AuthRes** (`v401.pre`) — pembacaan header `Authentication-Results`.
- **Redirectors** (`v402.pre`) — ekstraksi & pemeriksaan URL redirector.

### 2. Addon Root (`/etc/mail/spamassassin/*.pm`)
- **[Esp.pm](Esp.pm)** (`Esp.pre`) — deteksi akun ESP yang disalahgunakan (SendGrid, Sendinblue/Brevo, Mailchimp, dll.).
- **[AttachmentDetail.pm](AttachmentDetail.pm)** (`mxguardian.pre`) — inspeksi ekstensi ganda berbahaya (`ATT_DOUBLE_EXEC_EXT`), MIME mismatch HTML/SVG (`ATT_HTML_MIME_MISMATCH`, `ATT_SVG_MIME_MISMATCH`), & file smuggling (`.one`, `.hta`, `.lnk`, `.iso`).
- **[ScriptInfo.pm](ScriptInfo.pm)** (`mxguardian.pre`) — deteksi obfuscated JS (`SCRIPT_HTML_OBFUSC_HEX`, `SCRIPT_HTML_ATOB_EVAL`), eksfiltrasi kredensial, serta alamat email target tertanam di HTML smuggling.
- **[ASCII.pm](ASCII.pm)** (`mxguardian.pre`) — mendeteksi teks brand/phishing yang disamarkan dengan homoglyph Unicode & zero-width space (`ASCII_HOMOGLYPH_*`), **hanya memicu hit jika teks disamarkan** (`__ASCII_* && !__RAW_*`).

### 3. Plugin Anti-Spoofing (`plugins/From*.pm`)
- `FromIsNotReturnPath.pm` — membandingkan domain `From` vs `Return-Path` dengan pengecualian SRS (`SRS0`/`SRS1`), bounce ESP, & newsletter (`List-Unsubscribe`).
- `FromNameIsSpoofedEmail.pm` — menangkap spoofing alamat email di dalam display name (`"ceo@bank.co.id" <attacker@evil.tld>`).
- Koleksi `FromIsNotReplyTo*`, `FromAndReplyToIsNotSameDomain`, `FromAndToIsSameDomain`, `FromIsTo`, `FromIsReplyTo`, `FromNotReplyTo`.

---

## Cara Instalasi & Deploy ke Server

### Opsi 1 — Otomatis Menggunakan `deploy.sh` *(Direkomendasikan)*

```bash
git clone https://github.com/alsyundawy/alsyundawy-Custom-SpamAssassin-Rules.git
cd alsyundawy-Custom-SpamAssassin-Rules

# (Opsional) Simulasi terlebih dahulu tanpa mengubah sistem:
./deploy.sh --dry-run

# Deploy ke /etc/mail/spamassassin/ (otomatis membuat backup folder lama):
sudo ./deploy.sh

# Jika server Anda sudah menggunakan `sa-update` di /var/lib/spamassassin/
# dan tidak ingin menimpa rule stok distro (10_*-73_* & 56_KAM.cf):
sudo ./deploy.sh --skip-stock
```

### Opsi 2 — Salin File Konfigurasi Whitelist dari Template

File whitelist pribadi sengaja tidak diikutsertakan langsung di GitHub (`.gitignore`). Jika dibutuhkan, salin dari template `.example`:

```bash
sudo cp -n 02_whitelist-blacklist.cf.example /etc/mail/spamassassin/02_whitelist-blacklist.cf
sudo cp -n 50_user.cf.example /etc/mail/spamassassin/50_user.cf
sudo cp -n orion_custom.cf.example /etc/mail/spamassassin/orion_custom.cf
sudo cp -n 99_whitelist.cf.example /etc/mail/spamassassin/99_whitelist.cf
```

> **Peringatan Keamanan (CWE-290):** Selalu gunakan `welcomelist_auth` (bukan `welcomelist_from`) untuk domain publik/perbankan/cloud agar penyerang tidak dapat memalsukan header `From`.

---

## Verifikasi Setelah Deploy

Jalankan pemeriksaan SpamAssassin di server Linux / Proxmox Mail Gateway Anda:

```bash
# 1. Lint konfigurasi penuh (wajib exit code 0 tanpa warning fatal)
sudo spamassassin --lint && echo "LINT_OK"

# 2. Audit warning/error asli tanpa noise dbg: diag/spf
sudo spamassassin -D --lint 2>&1 | grep -E '(^| )(warn|error):'

# 3. Reload service spamd / Mail Gateway
sudo systemctl restart spamassassin 2>/dev/null || sudo systemctl restart pmg-smtp-filter
```

Verifikasi statis lokal menggunakan Python & Perl juga tersedia melalui script bawaan:

```bash
python3 scripts/verify_configs.py
```

---

## Kredit & Lisensi

- Disusun, diaudit, disempurnakan, dan dipelihara oleh **Harry DS Alsyundawy** ([@alsyundawy](https://github.com/alsyundawy)).
- Mengakui dan menghormati seluruh kontributor hulu: **Apache SpamAssassin**, **KAM / McGrail Channel**, **MXGuardian LLC**, **extremeshok**, **VNET a.s.**, **hspaans**, **alasdairkeyes**, **kawaiipantsu**, **Harald Leithner (zmi)**, dan komunitas pengelola ruleset open-source lainnya.
- Dilisensikan di bawah **Apache License 2.0** — lihat berkas [LICENSE](LICENSE).

---

### Dukungan

Jika repository ini bermanfaat bagi keamanan mail server Anda:
- PayPal: [paypal.me/alsyundawy](https://www.paypal.me/alsyundawy)
- GitHub Sponsors: [github.com/sponsors/alsyundawy](https://github.com/sponsors/alsyundawy)
