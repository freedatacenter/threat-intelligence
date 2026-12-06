# Threat Intelligence Reports

Public threat intelligence reports and indicators of compromise (IOCs) from real-world incident investigations.

[//]: # (feed-validator: https://metrics.freedatacenter.org/v1/telemetry?src=ti-url)

## Reports

### 2026-12-03 — Honeypot Fleet: Monthly Threat Report, November 2026

Our distributed honeypot sensors (Germany, the United States, Russia) and a separate industrial (ICS/OT) decoy imitating an energy facility recorded 763,165 SSH sessions in November 2026 — −25.4% per day on October, but about −1% per sensor-day once collection gaps and a one-off October brute-force source are accounted for; across the attack events of six services the flow fell 14.5% per day to 2.22 million. The headline is a shift in delivery channels: October's self-propagating IoT loaders vanished, the main drop-zone host of the previous three months delivered no file and its address block was withdrawn from routing, and malware downloads fell 62% per day — while exposed Docker APIs became the distribution channel for a self-written Go DDoS bot with a decoy C2 for sandboxes. The second storyline is hunting for self-hosted and AI infrastructure: GPU and container-escape checks, `.env` harvesting, ≈618,000 PostgreSQL login attempts in a single day against Supabase, Coolify and n8n roles, file reads and SSRF through Ollama model functions, and mass "uncensoredness" testing of exposed LLM servers. On the industrial decoy VNC remains the only real entry vector — seven successful logins, six automated "screenshot and leave" runs and one manual operator who for the first time used the keyboard and clipboard, with no effect on the emulated process and no external control commands for the sixth month running. In phishing against the mailboxes we monitor, malware in email grew fourfold, with loaders hiding inside legitimate runtimes, and sextortion returned.

**Key findings:**
- Exposed Docker APIs replaced IoT loaders as the bot-distribution channel: a self-written Go bot (DDoS and remote shell, decoy C2 shown inside sandboxes) is deployed through privileged containers with the host root and copies itself to the host under a kernel-thread name; Nodestop and VPSVAULT returned, ten new Monero wallets appeared and none of October's was seen; Docker events +38.5% per day
- Kubelet command-execution attempts rose from 3 to 97; a notable part came through rotating residential proxies — each request from a new home address
- Hunting for self-hosted and AI infrastructure: one operator checked GPUs, container escape and Ollama model create/copy functions for file reads and SSRF; another searched for `.env` files and made ≈618,000 PostgreSQL login attempts in one day against Supabase, Coolify and n8n roles
- The LLM decoy (Ollama) received 3.6x more events per day; ≈74% is constant status polling by two clients, the rest is "uncensoredness" testing (≈25,000 requests), jailbreak templates, hijacking of cloud-model access at the owner's expense and a cron job with a miner written through a model name
- SSH brute force concentrates on a few hosting farms with their own client fingerprints: one operator gave 37.8% of SSH activity weight, a new farm of ≈390 addresses shares a single HASSH
- Captured servers are turned into nodes of proxy and scraping farms
- ICS/OT decoy: ≈1.46 million VNC login attempts (−44% per day), 43.6% from one reusable-hosting cluster in ten days; seven successful logins, six automated "screenshot and leave" runs whose addresses now return and re-run the dictionary; one manual operator used the keyboard and clipboard for the first time; zero IEC-104 control commands for the sixth consecutive month
- Malware: 296 hashes, 204 of them partial SMB copies of one WannaCry DLL; 92 non-WannaCry samples (−52% per day); a new Mirai brand `titanjr` unknown to public repositories on the day of capture, a Go flooder undetected by signature engines, Hupigon on the SMB decoy; 99.4% of SMB downloads on one node come from a single infected subscriber
- Phishing: malware in email grew fourfold (16 messages in five lines — AgentTesla, XWorm, Remcos, a Cassandra-crypted RFQ payload, an MSI launching LuaJIT); sextortion returned (0 → 14); credential phishing stayed level (32 vs 34) with new lines — SMS-code theft posing as an accounting service with exfiltration to Telegram, landings auto-replaced within 45 seconds, American Express clones, AI-vendor billing lures
- Correction to prior reporting: the October count of unique ELF samples is overstated by roughly a quarter — interrupted HTTP downloads and SFTP upload chunks produce hashes that do not exist in the wild

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-12-03-honeypot-monthly-november/Incident_Report_2026-12-03_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-12-03-honeypot-monthly-november/Incident_Report_2026-12-03_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-12-03-honeypot-monthly-november/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-12-03-honeypot-monthly-november/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| IP (RedTail C2) | `217[.]60[.]102[.]5` |
| IP (Mirai/Gafgyt drop zones) | `160[.]119[.]66[.]206`, `185[.]93[.]89[.]72`, `85[.]88[.]6[.]50` (titanjr), `169[.]128[.]70[.]53`, `172[.]104[.]55[.]229`, `181[.]214[.]147[.]65`, `194[.]147[.]58[.]39` (Go flooder), `37[.]221[.]79[.]4`, `78[.]154[.]103[.]13`, `66[.]78[.]40[.]161`, `2[.]27[.]154[.]146`, `45[.]86[.]68[.]34`, `137[.]175[.]75[.]11` |
| URL (droppers) | `hxxps://217[.]60[.]102[.]5/sh`, `hxxp://160[.]119[.]66[.]206/bins/kla[.]sh`, `hxxp://85[.]88[.]6[.]50/huhu/titanjr[.]x86_32`, `hxxp://169[.]128[.]70[.]53:8000/bot_x86_64_c`, `hxxp://172[.]104[.]55[.]229/cat[.]sh`, `hxxp://194[.]147[.]58[.]39:8123/bot_x86_64` |
| IP (SSH brute force) | `109[.]160[.]32[.]165`, `109[.]160[.]32[.]176`, `109[.]160[.]32[.]137`, `109[.]160[.]32[.]109` (AS198364), `45[.]135[.]141[.]0/24`, `45[.]135[.]142[.]0/24` (AS198798) |
| HASSH (SSH brute-force tools) | `bf7dbf67fa9b26ee9f9deb99c49320ba`, `01ca35584ad5a1b66cf6a9846b5b2821` |
| IP (infrastructure hunting operators) | `103[.]39[.]108[.]200`, `172[.]96[.]160[.]134` |
| IP (Docker / kubelet loaders and miners) | `108[.]165[.]95[.]10` (Nodestop), `45[.]198[.]224[.]164` (VPSVAULT), `13[.]140[.]176[.]128`, `2[.]57[.]122[.]176`, `45[.]9[.]148[.]86`, `77[.]239[.]124[.]124`, `118[.]195[.]196[.]96`, `176[.]65[.]144[.]200`, `202[.]61[.]157[.]157` |
| Domain (Docker loaders) | `node-status-sync[.]net`, `exportrelay[.]net`, `cdn[.]876553[.]xyz`, `123872[.]xyz` |
| Monero wallet (miners) | `88tmvbQesCpXsR2G6mSeashV453PWJ5EQDWm2mLfGQMW8g4t1Zdm3A1LdVWtt1dRqgGNqjFAiUgP8MN1GdZx33kK5bcNDnC`, `89DAyqEcYFseDteEHrwbYP6MR19z79UmLZqZoJpUW6Cg3GK9M43TVRsXE8HP3q4JewcaEVdYpgB5q4BwL8qKwf2e4WNbVb1` — three more in the dumps |
| IP (ICS decoy: successful VNC logins) | `201[.]79[.]140[.]45`, `165[.]245[.]160[.]143` (DigitalOcean) |
| SHA256 (malware) | `e27c2143dbc75d79a0690f4f01f9652d8ba3f44eeee9fb225dde6d8644d56905` (titanjr), `7609eaa29fe7ecdc23e309407c0ea7893081da7e6eeb6ab836e85467377a16dc` (Go flooder), `c302978da2e06096d88ee757aeb8784015b4e041c500ff6c944516d0d5704f3b` (Hupigon), `fc9dbd6ae68757b53581100927f2a6f7c54a8bfaa783191764490a9b05880318` (Conficker) — full list in the dumps |
| IP (phishing infrastructure) | `179[.]43[.]151[.]136`, `141[.]255[.]165[.]108`, `179[.]43[.]178[.]95`, `160[.]119[.]71[.]102`, `160[.]119[.]71[.]58`, `45[.]9[.]168[.]238`, `45[.]9[.]168[.]251`, `185[.]132[.]177[.]8`, `185[.]132[.]177[.]45`, `185[.]132[.]177[.]81`, `91[.]188[.]254[.]51`, `91[.]188[.]254[.]14`, `85[.]155[.]15[.]129`, `103[.]77[.]214[.]238`, `43[.]228[.]157[.]174`, `43[.]228[.]157[.]41` |
| IP (email malware C2) | `155[.]103[.]71[.]166` (XWorm, port 2525), `194[.]116[.]236[.]41` (Remcos, port 2404) |
| Domain (phishing infrastructure) | `docusnview[.]com`, `amdbn[.]com`, `qbookvb[.]com`, `ohiocommunitycolleges[.]com`, `collegeofdallas[.]com`, `corporation-anthropic[.]help`, `corporation-anthropic[.]com`, `turnmaps[.]com`, `livemala[.]com`, `epvsn[.]com`, `documentcrewllc[.]vu`, `meta-support-cont[.]com`, `verified-blue-badge[.]com`, `sky-sun[.]lol` |
| Domain (email malware C2) | `foodchopson[.]com` (AgentTesla FTP), `ikukuomaproject[.]com`, `ikukuomaproject1[.]com`, `ikukuomaproject2[.]com` (Remcos) |
| SHA256 (phishing attachments) | `288aa86cabee534331fbc449fdf1e053a1e770bbe17052287ad8de044a9e33b3` (AgentTesla JS), `881a480557ccaea7c34dc5cf22de9a04ca2f9b6d3888e500b3f0f388fe8b187e` (XWorm), `2a6a464d51049914ef69839ef9fc21c02bae93319fa4f4174d87f9370c9bd491` (Remcos), `7fc928541732c566f10985e64d830030aedb3e527bb93b7a39186cb6e31cb38e` (MSI → LuaJIT) — kit hashes in the dumps |

*Subscriber hosts, residential proxies, cloud executors, VPN exits, hijacked mailboxes, compromised websites and shared platforms are deliberately excluded — they are victims or shared infrastructure, not attacker-owned. Infrastructure of cases still under investigation, and anything that would reveal the location, architecture or composition of our own sensors, is withheld.*

**MITRE ATT&CK:** T1110.001, T1110.003, T1078, T1021.004, T1021.005, T1133, T1059.004, T1059.006, T1105, T1190, T1210, T1610, T1611, T1053.003, T1098.004, T1531, T1036.004, T1036.005, T1562.001, T1497.001, T1027.002, T1552.001, T1552.005, T1082, T1083, T1090, T1090.003, T1572, T1071.001, T1496, T1498, T1499, T1566.001, T1566.002, T1598.003, T1204.002, T1574.002, T1218.007, T1620, T1557, T1539, T1111, T1583.001, T0822, T0812, T0886, T0846, T0888

---

### 2026-11-22 — Telegram Account Takeover Lure "Vote in a Children's Drawing Contest" Served from Hijacked DNS Zones

A private Telegram message from a compromised account asked the recipient to "click" for a child in an international children's drawing contest ("Peaceful Dreams", earlier "Colours of Hope"). The link led to a cloaking front redirector hosted on a subdomain of a third-party domain whose dangling DNS delegation had been hijacked; visitors who pass the filter are sent to a landing gallery behind Cloudflare with a one-time "vote" link. The vote page is an obfuscated fork of the Telegram Web client: the victim's own browser performs a genuine Telegram login while presenting itself as Telegram Desktop, and the phone number and code-request result are posted to the landing origin. Landings on the same origin address are visible in public scan archives since February 2026. (Revision 2, 22 November 2026: credential-collection step observed; current landing and origin address added; campaign start moved to February 2026.)

**Key findings:**
- The lure is a long-running campaign: 117 archived scans of the kit, at least 23 landing domains and about 75 front hosts between May and November 2026, with similarly themed landings on the same origin address since 13 February 2026; only the contest name changes
- The "vote" page is a fork of Telegram Web K relabelled "vote verification system" (phone number entry, QR login, the stock cloud-password screen); the session it creates appears in the victim's device list as `Telegram Desktop 7.4.4 x64, Windows 11 x64`
- The kit posts the phone number and the code-request result to the landing origin (`POST /<random>/logger/<same random>`, JSON with one base64 field named `image`)
- Landing domains were served from one origin address before moving behind Cloudflare; about 246 domains of the same style point there (94 `<word>-<word>.lol`, 148 `.com.tr`/`.cyou`)
- Front hostnames are not on operator-registered domains: the operator re-created abandoned zones at the DNS provider while the registry delegation still pointed there (a "Sitting Ducks"-class takeover); 27 of 27 sibling domains on the same address show the same one-name-server mismatch
- Apex and `www` records of the hijacked zones point to decoy addresses of large providers, so the registered domains must not be blocked — only the specific front hostnames
- The front (nginx + PHP on a directly exposed VPS) sets a cookie with the results of six checks and redirects filtered visitors to a large social network — an ordinary browser on a home connection passes, anonymisation networks and datacentre addresses do not; the landing gallery serves scanners a video site instead
- The landing is a static gallery of seven fictitious "contestants" with a countdown and a promised "treatment grant"; the name used in the message is a string from the kit's template, not a real child
- Anti-analysis: CSS class names randomised on every load, zero-width characters in the title, hidden noise text, hidden trap fields, `noindex`
- Compromised accounts are also used to ask contacts to lend money; according to the recipient, the transfer is requested to a card issued by a Ukrainian bank (unverified; a cash-out detail, not attribution)
- Not established: how the session itself is handed to the operator (the code-entry, password and network modules were not captured); whether one operator controls all of the roughly 128 hijacked zones seen on the three front addresses

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-11-22-telegram-takeover-drawing-contest-lure/Incident_Report_2026-11-22_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-11-22-telegram-takeover-drawing-contest-lure/Incident_Report_2026-11-22_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-11-22-telegram-takeover-drawing-contest-lure/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-11-22-telegram-takeover-drawing-contest-lure/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `cabin[.]host16p[.]cfd` (front redirector on a hijacked zone) |
| Domain | `wave[.]hqxavero[.]icu` (front redirector on a hijacked zone) |
| Domain | `horse[.]0902sdq[.]sbs` (front redirector on a hijacked zone) |
| Domain | `oak[.]pl24092[.]top` (front redirector on a hijacked zone) |
| Domain | `pond[.]cmo13d8xvrp4m3t[.]top` (front redirector on a hijacked zone) |
| Domain | `wall[.]inspirace[.]beauty` (front redirector, September 2026) |
| IP | `89[.]117[.]30[.]115` (Ethernet Servers, AS46475) |
| IP | `89[.]116[.]72[.]200` (Ethernet Servers, AS46475) |
| IP | `194[.]62[.]249[.]206` (Ethernet Servers, AS46475) |
| Domain | `neo-pen[.]lol` (landing gallery, November 2026) |
| URL | `hxxps://neo-pen[.]lol/child-baby/` (landing path prefix) |
| Domain | `draws-pix[.]lol` (landing gallery, September 2026) |
| Domain | `sky-sun[.]lol` (current landing and cloned Telegram login, November 2026) |
| URL | `hxxps://sky-sun[.]lol/child-dream/sn` (landing gallery) |
| IP | `130[.]12[.]182[.]19` (origin of the landing domains, Netiface) |
| Domain | `colorkid-pop[.]lol` (landing gallery, October 2026) |
| Domain | `rainbow-art[.]lol` (landing gallery, August 2026) |

Historic landings and addresses, the certificate fingerprint and the hijacked third-party zones (victim domains, not for blocking) are listed in the report and in the IOC dumps as context.

**MITRE ATT&CK:** T1027, T1036, T1041, T1056.003, T1204.001, T1534, T1566.003, T1583.001, T1583.003, T1584.001, T1586.001, T1588.004, T1608.005, T1657, T1665

---

### 2026-11-11 — Honeypot Fleet: Monthly Threat Report, October 2026

Our distributed honeypot sensors (Germany, the United States, Russia) and a separate industrial (ICS/OT) decoy imitating an energy facility recorded 1,056,621 SSH sessions in October 2026 — +21.2% per day on September, or about +4.3% if a single brute-force source active on 12–15 October is excluded; across the attack events of six services the flow grew 44.5% per day to 2.68 million. The headline is a change in the character of SSH/Telnet traffic: shell commands grew 7.3 times and malware downloads 7.4 times, about 70% of commands are Telnet-Mirai from infected subscriber routers and IP cameras, and IoT loaders now take the device away from its owner and from competing bots. Docker API activity fell 86% as the mass worm all but disappeared, leaving targeted operators hunting for cloud credentials and GPU hosts; the LLM decoy (Ollama) saw 3.2 times more events, most of it continuous polling and authenticity checks. On the industrial decoy VNC remains the only real entry vector — eight successful logins (two in September), the first interactive session at the end of the month, no effect on the emulated process and no external control commands for the fifth month running. The phishing section shows that sender authentication no longer means much: lures arrived as genuine platform emails, from hijacked mailboxes and through live operator panels harvesting one-time codes.

**Key findings:**
- SSH/Telnet shell commands grew 7.3x (656,371) and payload downloads 7.4x (15,200) per day — for the third month in a row faster than the session count; about 70% of commands are Telnet-Mirai ("HISILICON" and related scripts) from subscriber routers and IP cameras in India, Sweden, Russia, the US and elsewhere
- IoT loaders now seize the device: they change the root password, wipe `ld.so.preload`, kill competing bots, masquerade as kernel threads (`kthreadd`, `ksoftirqd`) and choose the persistence directory by filesystem type
- Delivery model "the infected machine pulls the bot itself": one drop zone received 2,157 downloads from 89 sources in 19 days and served 16 different builds behind a single URL; Storm Industries (AS219502) is the main drop-zone hoster for the third month running
- Docker API attacks fell 86% per day: the mass worm almost vanished, targeted operators remain — cloud credential theft via instance metadata, GPU-host hunting with planted SSH keys, miners; the VPSVAULT operator returned on 19–20 October with a new payload host, while its previous C2 drew no contacts at all
- RedTail-scp rotated its command server for the third time in three months, keeping the same SSH key
- The LLM decoy (Ollama) received 3.2x more events per day, roughly 70% of them periodic polling by two clients from mid-month; verifying whether an endpoint is a decoy is now routine for operators
- ICS/OT decoy: ≈2.71 million VNC login attempts (+32% per day), eight successful logins from seven addresses; five left an identical trace (one screenshot, zero keystrokes), and the first interactive session was recorded at the end of the month, with no effect on the process; zero external IEC-104 control commands for the fifth consecutive month
- Malware: 439 hashes amount to about 197 unique artifacts (240 are partial copies of one WannaCry DLL); 162 ELF samples (+35% per day), nearly all Mirai/Gafgyt; Farfli/PCClient arrived on the SMB decoy alongside WannaCry and Conficker
- Phishing: lures were sent through genuine platforms (a marketplace complaint form, Google Groups, signed Bing Places redirects) and hijacked mailboxes; an American Express clone with a live operator panel for one-time codes; Google AiTM through the hijacked mailbox of a real partner; billing lures impersonating AI vendors (Anthropic, then OpenAI)
- Correction to prior reporting: the autonomous-system attribution of `36[.]255[.]97[.]0/24` given in the September report is no longer current — block by address, not by AS number

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-11-11-honeypot-monthly-october/Incident_Report_2026-11-11_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-11-11-honeypot-monthly-october/Incident_Report_2026-11-11_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-11-11-honeypot-monthly-october/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-11-11-honeypot-monthly-october/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| IP (RedTail-scp C2) | `217[.]60[.]102[.]5` (rotated 2–3 Oct) |
| IP (Mirai/Gafgyt drop zones) | `130[.]12[.]180[.]212`, `45[.]9[.]149[.]168`, `31[.]56[.]209[.]86`, `217[.]60[.]195[.]187`, `143[.]20[.]154[.]42`, `85[.]137[.]53[.]167`, `176[.]65[.]139[.]40`, `176[.]65[.]139[.]196`, `176[.]65[.]139[.]36`, `176[.]65[.]139[.]131` (Storm Industries, AS219502), `85[.]215[.]73[.]250`, `91[.]92[.]43[.]221`, `203[.]161[.]41[.]148`, `64[.]89[.]160[.]48`, `64[.]89[.]160[.]185`, `89[.]163[.]157[.]131`, `217[.]60[.]242[.]6`, `160[.]119[.]66[.]206`, `185[.]93[.]89[.]72` |
| URL (droppers) | `hxxp://130[.]12[.]180[.]212/x86_64`, `tftp://130[.]12[.]180[.]212:69/x86_64`, `hxxp://143[.]20[.]154[.]42/bins/wget[.]sh`, `hxxp://176[.]65[.]139[.]40/wget[.]sh`, `hxxp://176[.]65[.]139[.]196/bins/kla[.]sh`, `hxxp://85[.]215[.]73[.]250/nyx_bot_linux_amd64`, `hxxp://91[.]92[.]43[.]221/cat[.]sh`, `hxxp://89[.]163[.]157[.]131:8080/persist[.]sh`, `hxxp://217[.]60[.]242[.]6/sora[.]sh` |
| Domain (bot C2 / registration) | `hand[.]genddos[.]st` (port 48180), `wemqmewkqewq[.]work[.]gd` |
| IP (MSSQL brute force, 25 and 27 Oct) | `138[.]226[.]239[.]47`, `138[.]226[.]239[.]2`, `185[.]136[.]15[.]31`, `185[.]136[.]15[.]26` |
| HASSH (SSH brute-force tool) | `01ca35584ad5a1b66cf6a9846b5b2821` |
| IP (Docker: VPSVAULT payload host, egg/miner distribution) | `16[.]5[.]7[.]221`, `193[.]233[.]20[.]122`, `89[.]147[.]109[.]236` |
| SSH public key (authorized_keys implants) | `AAAAC3NzaC1lZDI1NTE5AAAAIO94S34m0hVkYFUhtWQe92S9Cp0yJp+7n8gw696Uf/LG` (dlr@sftp), `AAAAC3NzaC1lZDI1NTE5AAAAIKOt5NJ3GIodPpDjO0ZqwAPbfcAH5N/GQ7Rnc1bseTME` (gpustack-escape-1012), `AAAAC3NzaC1lZDI1NTE5AAAAIOwOfg70uKVWHhz9ZsPILTx+XKZOHgt/q2c9SKgCC3Ed` (stronggate-2026100x) |
| Monero wallet (miners) | `463SPAnPEUhf5UcTMZKNFcQR746vXBzekhALuxrycVMWVnZHttfw5sR4vER3NkvTTHTA8zEa5WpdbcW6hLHsjhVxVjMfjmi`, `46kj3xENTeQeiFufdCGNYLWJniQWxQiWthtp6guaM88yMp25dZYitj6CHPh8igoVCRJ31pghae48JGBcV33aaRqJBkAXJS7` |
| IP (ICS decoy: successful VNC logins) | `201[.]79[.]47[.]26`, `201[.]79[.]29[.]85`, `165[.]245[.]160[.]178`, `165[.]245[.]165[.]166` (DigitalOcean), `64[.]188[.]83[.]80` (1Cent Host) |
| SHA256 (malware) | `6ec4b8e7a1c5f3e289bf126822e5a158e168998d1b7be31e07c1278707f8cc6c` (Conficker), `32eeda00f48336b8deb51ed6592098efed1ad13bbe6e58606c97c958bf0859cf` (Farfli/PCClient), `2893ee752983fe3fa399744e1313fca6c247acf25ce2f9c0540c7cae6819e203` (Gafgyt), `6fe3779ca5f37dde4f680dbb7fe5ae87af32a6b463d059ba89fa8426963772e1` (nyx_bot), `d06f4d5357a82aa87794436260e6059397ac3d5e42d916ea8d898d34a9944bab` (iranbot-ultimate) — full list in the dumps |
| IP (phishing infrastructure) | `36[.]255[.]97[.]93`, `184[.]174[.]96[.]216`, `193[.]111[.]208[.]199`, `98[.]142[.]251[.]76`, `94[.]156[.]152[.]46`, `217[.]60[.]195[.]224`, `84[.]247[.]152[.]62`, `151[.]248[.]68[.]59`, `158[.]94[.]209[.]127`, `192[.]3[.]101[.]154`, `94[.]26[.]90[.]86`, `91[.]188[.]254[.]52` |
| Domain (phishing infrastructure) | `client-fr-connect[.]com`, `app-claude-ai[.]online`, `app-claude-ai[.]com`, `claude-ai[.]one`, `openai-chatgpt[.]one`, `amexxveriffonline[.]us[.]cc`, `ysrvhc[.]app` (Google AiTM), `vyneroo[.]com`, `yurel[.]sbs`, `gentlherm[.]com`, `erxmuf[.]net` (+12 farm domains in the dumps), `minesmillsus[.]com`, `mydrome[.]pw`, `meta-blud-tik[.]com`, `meta-casemails[.]win`, `meta-fanpageupdate[.]com`, `copyright-library[.]com`, `azrylin[.]com`, `7773653[.]com`, `legacydatastat[.]click`, `campaignenginex[.]org` |
| SHA256 (phishing attachments) | `4bfa2ff90e9e3f071616a5e75029c4a13c32d2ccafa6bd80ccc5ae4f35ea8dca` (XLS, CVE-2017-0199), `f4a6c26f9ad226e923333623d7f46f925542fc26f92a36015a6d061d9646308e` (FormBook), `64b047c1e215c0ff15744ae2ac183bdbcd821e42a2408c7e53a6dddf8982dd66` (ModiLoader), `03e934c4dd23a0f630dec0f3c89ac864f94629f0a4c74c1e69ff71c49588a219` (VIPKeylogger) — kit hashes in the dumps |

*Subscriber hosts, cloud executors, hijacked mailboxes, compromised websites and shared platforms are deliberately excluded — they are victims or shared infrastructure, not attacker-owned. Anything that would reveal the location, architecture or composition of our own sensors is withheld.*

**MITRE ATT&CK:** T1110.001, T1110.003, T1078, T1021.004, T1021.005, T1059.004, T1105, T1027.002, T1036.004, T1036.005, T1098.004, T1531, T1562.001, T1190, T1210, T1610, T1611, T1552.001, T1552.005, T1496, T1498, T1090, T1566.001, T1566.002, T1583.001, T1027.006, T1203, T1557, T1539, T0822, T0812, T0886, T0846, T0888

---

### 2026-10-21 — Hetzner Billing Phishing Sent from Hetzner Cloud via Hijacked DNS, with a Multi-Brand Look-alike Cluster

On 20 October 2026 a billing phishing message impersonating Hetzner Online reached a genuine Hetzner customer, who recognised it and did not interact with it. A separate message investigated in parallel is not related to this campaign (High confidence). The message was sent from a dedicated VPS inside Hetzner Cloud itself (2[.]29[.]109[.]211). The sender domain, singermali[.]com, is a legitimate domain registered in 2018 at DreamHost whose DNS was taken over: the actor added an MX/A record for its own MTA, an SPF record that authorises only that VPS (-all) and a DKIM key whose selector is a Unix timestamp. As a result SPF, DKIM and DMARC all pass. The only link in the message goes through the Google notification redirector (notifications.googleapis[.]com/email/redirect), which hides the real target (a zlib + base64url-encoded value in the r= parameter) behind a Google domain. The target, hz.azrylin[.]com, sits behind a JavaScript gate and lives on a server that also hosts a cluster of fresh multi-brand look-alikes (Hetzner, DreamHost, Strato, OpenAI/ChatGPT, Piraeus Bank, Openbank). A second hijacked DreamHost domain (jaggery[.]org) uses the same DNS template, and certificates issued on 21 October show that the next wave was being prepared.

**Key findings:**
- The phishing is sent from the impersonated provider’s own cloud, and passes SPF, DKIM and DMARC because the actor controls the DNS of a hijacked legitimate domain.
- DNS template of the actor on hijacked domains: MX 10 mta.<domain> to a Hetzner Cloud address; v=spf1 ip4:<IP> -all; DMARC p=none with rua=postmaster@<domain>; DKIM selector <unixtime>.<label>.
- Link laundering through a Google redirector: the visible and the first-hop domains belong to Google. The landing page is protected by a multi-stage cookie gate (jscheck, screen, server-side screening) that ends in a redirect to the genuine brand for rejected visitors.
- The campaign is part of an active multi-brand operation (since at least 23 June 2026) with look-alikes of hosting providers, an AI service and banks on two servers (37[.]148[.]201[.]157, 208[.]116[.]19[.]38).

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-10-21-hetzner-billing-phish/Incident_Report_2026-10-21_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-10-21-hetzner-billing-phish/Incident_Report_2026-10-21_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-10-21-hetzner-billing-phish/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-10-21-hetzner-billing-phish/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| IP | `2[.]29[.]109[.]211`, `178[.]105[.]10[.]8`, `37[.]148[.]201[.]157`, `208[.]116[.]19[.]38` |
| Domain | `azrylin[.]com`, `hz[.]azrylin[.]com`, `azrylin[.]net`, `account-one[.]azrylin[.]net`, `azryliz[.]com`, `mta[.]singermali[.]com`, `gty[.]singermali[.]com`, `mta[.]jaggery[.]org`, `srv[.]jaggery[.]org`, `consels-hetzner[.]com`, `panel-dreamhost[.]com`, `billing-openia[.]com`, `billng-chatgpt[.]com`, `chatgpt-opania[.]com`, `billing[.]chatgpt-opania[.]com`, `app-strato[.]com`, `ebanking-piraeusbank[.]com`, `app-openbank[.]com`, `azetd[.]com`, `ww-one[.]com`, `ony1[.]net`, `pmta[.]ayalti[.]com` |
| Email | `support@singermali[.]com` |
| String | `Update your payment method to avoid suspension`, `document.cookie='jscheck=1; path=/'; location.reload();`, `document.cookie='screen='+screen.width+'x'+screen.height`, `notifications.googleapis.com/email/redirect?t=`, `Hetzner Online Ltd. · 24 Commerce Street, Suite 900 · London, United Kingdom` |
| Domain (compromised legitimate / decoy, do not block) | `singermali[.]com`, `jaggery[.]org`, `drliny[.]com`, `ayalti[.]com` |

**MITRE ATT&CK:** T1036.005, T1204.001, T1566.002, T1583.001, T1583.003, T1583.006, T1584.001, T1608.005, T1656

---

### 2026-10-21 — Fake YouTube DMCA Notice via Google Groups: a Browser-in-the-Browser Kit with a Live Operator

On 13 October 2026 a fake YouTube copyright notice was distributed through a Google group to its members; it was reported to us on 21 October. The link leads to a live credential-phishing kit that imitates a DMCA strike and a Google sign-in overlay. A separate message investigated in parallel is not related to this campaign (High confidence). The message was posted to a Google group and distributed to its members with Google’s own DKIM signature. Its link is a share.google short link that resolves to copyright-library[.]com, a live "Copyright Library" kit: the visitor enters a channel link, sees a fake "DMCA strike 1/3" and is pushed into a Browser-in-the-Browser window that imitates a Google sign-in. The window is driven in real time by an operator, and the kit supports capture of the password and of all common second factors. The kit hides behind obfuscator.io, a domain lock and DOM noise.

**Key findings:**
- Delivery through a Google group: Google distributes the post to every member with its own valid DKIM/SPF/DMARC, so mail authentication and domain reputation do not help; the link is a share.google short link.
- The visible link text (youtube.studio/dmca-policy/alerts) is a domain that is not registered; the real target is copyright-library[.]com (registered 3 October 2026).
- The kit is not a static form: it is a Browser-in-the-Browser window orchestrated by a script that claims a live operator slot, polls for operator commands every 5 seconds and reports the victim’s current step; the supported factors are password, Google prompt, SMS, TOTP, code to a recovery e-mail, phone number and backup codes.
- The kit’s domain lock allows two further domains that currently resolve (ytchannelinfo[.]com, verify1you- be-main213047298[.]com); they are most likely parallel or staging installations (not verified).
- Facts about the code: engine marker "collabix", build v=20261016h (16 October 2026), Russian-language interface strings and hl=ru in an embedded Google URL. A relation to the PhaaS family described in April 2026 is not confirmed by the code.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-10-21-youtube-dmca-phish/Incident_Report_2026-10-21_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-10-21-youtube-dmca-phish/Incident_Report_2026-10-21_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-10-21-youtube-dmca-phish/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-10-21-youtube-dmca-phish/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `copyright-library[.]com`, `dmcaalertsinfo[.]com`, `ytchannelinfo[.]com`, `verify1you-be-main213047298[.]com` |
| IP | `94[.]26[.]90[.]86` |
| String | `Account Update Information`, `continue_verifi_userID_`, `/api/submit-form`, `window.CL.getChannelInfo`, `data-noise-json`, `youtube.studio/dmca-policy/alerts`, `/youtube/api/slot/claim`, `/youtube/api/slot/ping`, `/youtube/api/current-page`, `/youtube/api/pushmfa-context`, `/youtube/api/success-config`, `/youtube/api/visitor-init`, `X-Session-Token`, `__collabixSkipAutoFocusOnce`, `AMbiOORRJPdBjFasdakbo3wiIqkHBtqxFsopSBWeBZ_4VHZLayZprBSrAd9cHSo6`, `v=20261016h`, `Copyright Library LLC, 58 Riverside Ave, Suite 200, Rockford, IL 61101; info@copyrightlibrary.com; +1 (815) 226-5700; DMCA-8593543; reg. 4489-4822-9054-3245` |

**MITRE ATT&CK:** T1027, T1036.005, T1056.003, T1111, T1204.001, T1497.001, T1557, T1566.002, T1583.001, T1583.006, T1592, T1608.005, T1621, T1656

---

### 2026-10-20 — DarkCoruna "analystic": an iOS Exploit Kit Planted on Hacked Websites, and Its Native Payload Manager

On 19 October 2026 the operation behind the DarkSword "P7" implant we described on 10 October surfaced in public malware repositories as a complete kit, named "analystic" after the directory it occupies on hacked web servers: an anonymous MalwareBazaar contributor and vxunderground published 27 files — the dispatcher page, the Coruna loader for iOS 13–17.2.1, the DarkSword chain for iOS 18.1.1 and 18.4–18.6.2, fourteen obfuscated Coruna stages and three Mach-O binaries. Working only from those samples and from public urlscan.io data, and without touching attacker infrastructure, we analysed every file statically, disassembled the native libraries and mapped the distribution. The Coruna loader is token-identical to the one served by `cdn.gotoiphone[.]com` in September, the implant bundle (build `20260914-aks40`) shares 82% of its tokens with the P7 bundle of our previous report, and the command server is now stamped into the bundle at packaging time: the same operation, next build. Two things are new. The kit no longer lives only on the operator's lure domains — nineteen legitimate online shops and company sites in eleven countries serve it from a planted directory, loaded by a 300-byte inline script that creates a hidden iframe 1.5 seconds after the page loads. And the set contains the first native components of this operation that we have seen in public: "CorePayloadManager", a pair of dylibs masquerading as `libsystem_featureflags.dylib` that fetch an encrypted configuration from `btrf36[.]cc`, download modules, inject a core module into `locationd` or `powerd` and per-app modules into crypto-wallet apps as they start, delete the crash logs they cause and take commands from marker files in `/tmp`. The implant itself now targets 45 bundle identifiers of 22 wallet and exchange apps, gates all exfiltration on a "wallet hit", and collects photo thumbnails small enough to be seed-phrase backups. Everything still points to Chinese-speaking, financially motivated crime; nothing indicates state tasking. The owners of the compromised sites were notified through their hosting providers; the sites are not named.

**Key findings:**
- Same operation, next build: the Coruna loader (salt `cecd08aa6ff548c2`) is unchanged since July, the sandbox escapes are 99% identical to those of the September MalwareBazaar-feed kit, the PE bundle shares 82% of its tokens with the P7 bundle of 10 October; the affiliate channel code is gone and `pack_frontend` writes the C2 host into the bundle at build time.
- The iOS 18 chain targets exactly seven builds — 22B91 (18.1.1), 22E240, 22E252, 22F76, 22G86, 22G90, 22G100 (18.4–18.6.2) — on iPhone11,2 to iPhone17,5, with a 545 KB "direct" worker carrying the JavaScriptCore exploit for 18.1.1 and 18.6.x; there are no offsets for iOS 18.7 or 26.
- The implant looks for 45 bundle identifiers (MetaMask, Trust Wallet, Coinbase, OKX, Binance, Bitget, Bybit, Tonkeeper, Tonhub, MyTonWallet, imToken, SafePal, TokenPocket, Bitpie, BitKeep, Exodus, Phantom, Solflare, Uniswap, TronLink, Krystal, Sky Mavis); keychain and photos are uploaded only when `wallet_hit` is 1; a new "KokCore" probe collects 1–512 KB photo thumbnails.
- CorePayloadManager (arm64 + arm64e, Xcode 26, ad-hoc signed, install name `/usr/lib/system/libsystem_featureflags.dylib`): `GET hxxps://btrf36[.]cc/api/v1/cpm/config.bin` with a fixed `X-Client-Id` header and an "iPhone OS 15_0" user agent, decryption with a hard-coded key, module store `/tmp/cpm27stor/`, injection by `_entry_main` into `locationd`/`powerd` and into wallet apps by `bundleId` at launch, control files `/tmp/.launchd_db_{stop,reload,purge}`, hot reload from `/tmp/.com.apple.nsurlsessiond.cache`, a keep-alive to `127.0.0.1:8888`, and deletion of CrashReporter logs — no boot persistence. The uploader's "iOS < 18" label for these files is wrong: they run after the iOS 18 kernel exploit.
- A separate native reflective loader ("x01", iOS 13 SDK, user agent `MobileStore/1.0`, Corellium check, ChaCha-decrypted and libcompression-unpacked payload) is the native end of the Coruna branch.
- Distribution, iOS < 18: more than 200 public scans — farms of disposable subdomains on `bgp09[.]icu` / `bgp34|36|51|63[.]sbs` ("Account Security Compliance Check", loader from `tudou001.usdtio[.]cc`), some fifty subdomains of `buytrx-ins[.]com`, 29 Chinese SEO look-alikes of 7-Zip/HaoZip on .com.cn (loader from `gewc61[.]cc`), central hosts `i0s[.]io`, `092ak[.]top`, `*.pifilubihu[.]shop`, `chainvex[.]cam` (embedded by Google Sites lures) and `ios.hdios[.]cn`, part of the DarkSword server cluster described by Censys.
- Distribution, iOS 18: 88 scans on 69 domains since 13 September — crypto, dating, gambling and "wallet security" lures — plus nineteen hacked legitimate sites in eleven countries with the kit under `/js/analystic/assets/js/`, `/wp-includes/js/`, `/img/` or a PrestaShop module path; the full chain was captured by urlscan only on `mining-game[.]online` (September) and `www.tavonexia[.]com` (20 October).
- Detection that survives rebuilds: the beacon `POST /hx {"k":1,"n":"<host>"}`, the `X-Client-Id: 7f3a9c2b8e1d4f6a0b5c7e9d2f4a6b8c` header, the browser locks `_x_done`/`_x_nav`/`_x_ok`, the `/tmp` artefacts, an ad-hoc-signed image named `libsystem_featureflags.dylib` in `locationd`, and the YARA string sets in the report.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-10-20-darksword-analystic/Incident_Report_2026-10-20_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-10-20-darksword-analystic/Incident_Report_2026-10-20_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-10-20-darksword-analystic/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-10-20-darksword-analystic/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `btrf36[.]cc` (C2 of the implant, the beacon and the payload manager; Gname.com, 2026-09-25; /hx /beacon /result /heartbeat /x /a /u /p /qq /api/v1/cpm/config.bin) |
| IP | `47[.]76[.]30[.]227` (btrf36[.]cc, Alibaba Cloud Hong Kong, dedicated) |
| URL | `hxxps://btrf36[.]cc/hx` (carrier beacon), `hxxps://btrf36[.]cc/api/v1/cpm/config.bin` (payload-manager configuration) |
| Domain | `i0s[.]io`, `tudou001.usdtio[.]cc`, `fh001.usdtio[.]cc`, `gewc61[.]cc`, `092ak[.]top`, `pifilubihu[.]shop`, `chainvex[.]cam`, `afazxcr[.]xyz`, `yc.d-j[.]cc`, `ja.a-j[.]cc`, `xinyea[.]cc`, `chunfe[.]cc`, `t.yookme[.]cc`, `bb.ttyyk[.]shop`, `www.7-11[.]help`, `ios.hdios[.]cn` (central kit hosts) |
| IP | `38[.]190[.]222[.]108` (bare-IP kit host, /gooll/; SonderCloud HK) |
| Domain | `mining-game[.]online`, `www.tavonexia[.]com`, `mobile.mumuheliio[.]com` (hosts where the full chain or the exploit was captured) |
| Domain | `bgp09[.]icu`, `bgp34[.]sbs`, `bgp36[.]sbs`, `bgp51[.]sbs`, `bgp63[.]sbs`, `buytrx-ins[.]com` (lure farms, random subdomains) |
| Domain | `walletsecurity[.]dev`, `coingateai[.]com`, `trx-exchange[.]com`, `kucoiins[.]cam`, `rollbit[.]rest`, `rootdata[.]cam`, `sitmarx[.]site`, `cwmk.eu[.]cc`, `mjoh.eu[.]cc`, `energyleasing88[.]com` (selected lure pages, operator-controlled to our assessment — verify before blocking; the full lure set and the 29 .com.cn look-alikes are in the JSON dumps) |
| SHA-256 | `b4290d69fbb099f72f0b7ebc5fdb1211db0810f79372b871229746027d23f52c` (group.html, dispatcher) |
| SHA-256 | `d70f5b8ec6359ad5c22acb628a7c7ec81c8d549869afa7f96a377e52879a6642` (a8c3f01e6b47d295.js, beacon) |
| SHA-256 | `e9b106745a31d7ad4095dd87cf8f915cf600f929b6930b9ff3534826c649f803` (49554fde7424c31c.js, Coruna loader; `b7222f77…` with BOM) |
| SHA-256 | `2e443833dd58278d094acda2067a43cae1e88cbdf3902d7515776ab42f41b7e8` (b8def7dab9dd9ad8.js, DarkSword loader) |
| SHA-256 | `5856c2c59ffcbe6b82f49ec94517463dc764cfe43333a7313c49a11c1c7934de` (e1105852cab6ef49.js, direct worker 18.1.1 / 18.6.x) |
| SHA-256 | `df86db89f7f965fc117d4c14b722d3d02f1d1de5c6ec216bb59fcf2736374caa` (8150b44e89f06890.js, primitives worker) |
| SHA-256 | `3196034ef1196c9151395859019674e14e3c06e3fdbf230c7e0d0c5f6211824a` (a13e3e4525e28ff8.js, JavaScriptCore exploit) |
| SHA-256 | `9c7f86f2b82df171a09f096afcd8fa5b6b24f0b643aae765ad17ecf80dadb196` (717d3ef037488de5.js, sbx0) |
| SHA-256 | `6db7114ed9e8a89a75d11930d348ebd6c3bd52572238191c3116b100e8963a98` (e698499e769d1643.js, sbx1) |
| SHA-256 | `da3fe94ac1ffe0ae01adfab6d5e6cd58933e93853c4b6e664f76ca468981bb02` (e0e65d55905b9342.js, PE bundle 20260914-aks40) |
| SHA-256 | `b0a7077b5d5baa1fb2d31115fbf226bac47f54c9aa499de343385cab6712f79c` (CorePayloadManager arm64) |
| SHA-256 | `a436ac961ce25a0072fbafb8c1937a94b8c900e3ac512a5aa32ecf4610f2260e` (CorePayloadManager arm64e) |
| SHA-256 | `6d522977b4f5473050ae9f493cc34e837110fd5b06c236517c317d15623ba86c` (native loader "x01", Coruna branch) |
| String | `20260914-aks40` (PE_BUILD), `pack_frontend replaces btrf36.cc -> data_host`, `KokCore`, `wallet_hit`, `------HqBound` |
| String | `X-Client-Id: 7f3a9c2b8e1d4f6a0b5c7e9d2f4a6b8c` (payload-manager header), `abf3bdc8e239c0f3183c257f9ccc23e8` (config.bin key), `Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X)`, `MobileStore/1.0`, `CorePayloadManager-55554944` |
| Path | `/tmp/cpm27stor/`, `/tmp/com.apple.analyticsd.lock`, `/tmp/.launchd_db_stop|reload|purge`, `/tmp/.com.apple.nsurlsessiond.cache`, `/tmp/pe_worker_trace.log`, `/tmp/pe_wallet_hit_bundles.json`, `/tmp/keychain_c2_dump.json` (host artefacts); `*/analystic/assets/js/group.html` (web); `_x_done` / `_x_nav` / `_x_ok` (browser storage) |

**MITRE ATT&CK:** T1189, T1584.004, T1608.004, T1203, T1068, T1059.007, T1027, T1036.005, T1055, T1105, T1555.001, T1005, T1119, T1082, T1083, T1071.001, T1041, T1070.004, T1573.001

---

### 2026-10-12 — Who Is Being DDoSed via TCP Reflection: Sensor-Network Observations, April–October 2026

Since late April 2026 our sensor network has continuously registered streams of TCP SYN packets with forged source addresses — the signature of TCP SYN-ACK reflection DDoS. Because the forged address is the victim's, the list of organisations under attack can be reconstructed from traffic that the sensors simply log and drop. Two layers stand out. A background layer since April is the familiar picture of commercial booter services: game servers, VPNs and DDoS-protected hosting worldwide (one Amarutu Technology host was hit for 95 consecutive days). A separate campaign since 18 August 2026 targets Russian organisations — ISPs, banks, payment and IT companies, the oil industry — 22 organisations in eight weeks, run with one tool and, by every sign, by one operator, with reflectors selected only inside Russia. The largest waves hit Promsvyazbank (31 August), Bank Uralsib (29 September), Lukoil-Inform (5 October), Rostelecom and Mosgortelecom (18–19 September), 42 production load balancers of Yandex (11 October, 18:56–20:26 UTC) and National Bank Trust with VK Cloud (12 October). Spoofing was confirmed at frame level during a live wave: identical IP IDs across a hundred replayed SYNs, and a TTL of 17–30 on the SYN against 59 on the RST from the victim's real host. The origin of the attacks cannot be recovered from packet headers and no public claim of responsibility was found. Sensor addresses and operators are not disclosed.

**Key findings:**
- Reflection traffic was present on 130 of 165 observed days; the forged source address identifies the victim, so the sensors act as a passive "who is being DDoSed" feed without taking part in the attack.
- A Russian-target campaign started on 18 August 2026: Omskie Kabelnye Seti, SKB Kontur, Selectel, CDEK, Teleport Telecom, Malnet, Promsvyazbank (4,728 connections on one sensor, the period's peak), GranLine, Necstel, Elecsnet, TIS Dialog, Rostelecom, Mosgortelecom, Intek-Mytischi, Bank Uralsib, Site LLC, Lukoil-Inform, Masterhost, EKMA IS, Yandex, NB Trust, VK Cloud, VDSina.
- One tool across the whole campaign: the same JA4T pool led by `64240_2-4-8-1-3_1460_7`, the same packet replayed 84–107 times within milliseconds, TTL and window randomised per forged tuple, the forged source port taken from the operator's target list (80/443 for Yandex, high ports for Uralsib).
- The campaign's packets reached only Russia-located sensors; sensors in Europe and the US saw only the background layer — the reflector list was built from Russian address space, so geo-blocking does not help the victims.
- On 11 October, 18:56–20:26 UTC, the forged sources were 42 public production load balancers of Yandex (qloud, eda, ott, plus, maps front ends, source ports 80/443); the wave is mechanically identical to the Uralsib and Trust waves.
- Four signs separate reflection from scanning in zeek: replayed identical packets, TTL mismatch between SYN and RST of the same address, impossible source ports, and victims that form whole /24s or ASes. Half-open scanners never show tuple repeats.
- Mitigation: BCP 38 egress filtering at hosters; state-aware filtering at victims (a SYN-ACK without a preceding SYN is dropped at the edge); owners of open TCP services should rate-limit repeated SYNs of one (source, source port, destination port) tuple — three per second is enough and never affects a legitimate client.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-10-12-tcp-reflection-ddos-watch/Incident_Report_2026-10-12_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-10-12-tcp-reflection-ddos-watch/Incident_Report_2026-10-12_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-10-12-tcp-reflection-ddos-watch/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-10-12-tcp-reflection-ddos-watch/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| JA4T (attack tool, spoofed SYNs) | `64240_2-4-8-1-3_1460_7` (dominant), `29200_2-4-8-1-3_1460_7`, `64240_2-1-3-1-1-4_1460_8`, `65535_2-4-8-1-3_1460_9`, `32120_2-1-1-4-1-3_1460_10` |
| Detection signature (zeek) | `history ShR or S0, orig_bytes=0, orig_pkts>=3, same (orig_h, orig_p, resp_p) tuple >=3/day` |
| AS (victims — context only, do not block) | `AS42231` (Promsvyazbank), `AS21252`/`AS20872` (Bank Uralsib), `AS39850` (NB Trust), `AS13105` (Lukoil-Inform), `AS12389` (Rostelecom), `AS8901` (Mosgortelecom), `AS13238` (Yandex), `AS47764` (VK Cloud), `AS206973` (Elecsnet), `AS49675` (SKB Kontur), `AS49505`/`AS50340` (Selectel), `AS42524` (CDEK), `AS47165` (Omskie Kabelnye Seti), `AS39153` (Teleport Telecom), `AS47156` (Malnet), `AS203806` (GranLine), `AS61068` (Necstel), `AS31214` (TIS Dialog), `AS57456` (Intek-Mytischi), `AS30745` (Site LLC), `AS25532` (Masterhost), `AS51518` (EKMA IS), `AS216071` (VDSina) |

*No network indicators of the attacker exist: every source address in this traffic is forged. The AS entries are the targets of the campaign, published for correlation, and must not be used as blocklists.*

**MITRE ATT&CK:** T1498.002, T1498, T1583.003, T1595.001

---

### 2026-10-10 — DarkSword "P7": a Leaked iOS Exploit Chain Repurposed for Crypto-Wallet Theft

DarkSword is a complete JavaScript exploit chain for iOS 18.4–18.7 that Google documented in March 2026 in the hands of three espionage-style customers; one build leaked on GitHub on 22 March and the chain went criminal. On 8 October 2026 iVerify described a variant it calls "P7" — an implant with a bidirectional command channel and on-device keychain parsing. Working only from passive sources (public urlscan.io response bodies, a public tria.ge submission, CERT Polska MWDB, VirusTotal metadata) and without touching attacker infrastructure, we recovered a third, previously undescribed P7 build dated 29 September 2026: it is served from a Chinese-language online-casino lure, reports to a new command server behind Cloudflare, and carries an affiliate "channel code". A module-by-module comparison with the GHOSTBLADE sample published by Google shows that P7 is not a rewrite: its loader is byte-identical to GHOSTBLADE's and its low-level library is unchanged; what is new is a rewritten command agent that decrypts imToken wallet keystores on the device, and a "Phase 2" stage inside the kernel-exploit bundle that calls into securityd and uses the AppleKeyStore as a decryption oracle to dump the keychain to JSON. The iVerify-listed delivery host turned out to serve both chains — a Coruna loader for older iOS and DarkSword for iOS 18 — from one hidden iframe, and the same Coruna loader, identified by a fixed salt, appears on five further hosts since July 2026 under the operator's project name "qqtime". Everything about the operation points to financially motivated, Chinese-speaking crime built on the leak; nothing indicates state tasking.

**Key findings:**
- A third P7 build (kit dated 2026-09-29, found in a public sandbox on 2026-10-03) uses a new command server, `www.y21t8bcya6q9b7155a[.]cc`, and a casino lure, `iospc8[.]com`, registered six days before the build — neither is in the vendor indicator list.
- The agent carries a constant `C2_CHANNEL_CODE` sent in every request, and the delivery cluster's router passes a `channelcode` URL parameter equal to the deployment directory: the kit is run as a service for several distributors, not by one end user.
- P7's `loader.js` is byte-identical to the GHOSTBLADE loader (hence zero detections on VirusTotal) and `MigFilterBypassThread.js` is the same code; `keychain_copier.js` adds the keychain WAL/SHM files and the Apple Notes database; the agent is rewritten (2.5% shared lines) and the Telegram, WhatsApp, iCloud, WiFi and SMS collectors are gone — with them, every string in Google's `G_Datamine_GHOSTBLADE_1` YARA rule.
- The new engineering is "P7 Phase 2" inside `pe_main.js`: a remote-call channel into securityd, `IOServiceOpen("AppleKeyStore")` from that context, and `aks_unwrap` used as an oracle to decrypt a local copy of `keychain-2.db` into `/private/var/tmp/keychain_c2_dump.json`. File logging to `p7_debug.log` and `c2_wallet_debug.log` is deliberate and is a reliable forensic artefact.
- `cdn.gotoiphone[.]com` is a DarkCoruna deployment: `group.html` loads an obfuscated Coruna loader (salt `cecd08aa6ff548c2`) for every visitor and `rce_loader.js` only for user agents containing "18"; the injector on `oss.gotoiphone[.]com` posts visitor IP, OS version and page URL every five seconds to `goo[.]wang`, which shares its IP with the P7 command server `js.gotoiphone[.]com`.
- The same Coruna loader build appears on `iphone.apiforx[.]work`, `1x8gmjbdq3tepgr[.]icu`, `1.aivestorix[.]com`, `cryptonewstrack[.]com` and a `pages.dev` site between 16 July and 4 August 2026; the `pages.dev` `routers.js` already branches iOS ≥ 18.4 to `ds_rce_loader.js` — the first visible DarkSword branch of the cluster.
- Of the 185 component hashes in iVerify's DarkSword appendix, 38 are on VirusTotal and none on MalwareBazaar; 94 of 229 lure fronts load the kit from a single back end, `cf.r5dz2dz88wuideu[.]xyz`. Hash lists lag the operation by months; detection has to rely on artefact paths, the HTTP/1.0 beacon pattern and the `------HqBound` boundary.
- Correction to our 28 March 2026 report: `static.cdncounter[.]net` and `sqwas.shapelie[.]com` belong, per Google, to UNC6353, not UNC6748; GHOSTBLADE is a Google designation. TA446 reused the leaked UNC6353 kit including its exfiltration server.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-10-10-darksword-p7-qqtime/Incident_Report_2026-10-10_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-10-10-darksword-p7-qqtime/Incident_Report_2026-10-10_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-10-10-darksword-p7-qqtime/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-10-10-darksword-p7-qqtime/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `www.y21t8bcya6q9b7155a[.]cc` (P7 build-3 C2: /beacon /result /a /event /u /nb /p /war; Gname, CN, Cloudflare) |
| Domain | `iospc8[.]com` (P7 build-3 lure, casino; GoDaddy, 2026-09-23) |
| Domain | `agdx53[.]cc` (P7 C2, iVerify) |
| Domain | `js.gotoiphone[.]com` (P7 C2, iVerify) |
| Domain | `cdn.gotoiphone[.]com` (DarkCoruna delivery, iVerify; Alibaba OSS) |
| Domain | `mzpo30[.]cam` (P7 delivery, iVerify; CloudFront) |
| Domain | `oss.gotoiphone[.]com` (injector host) |
| Domain | `gotoiphone[.]com` (cluster apex, re-registered 2026-07-28) |
| Domain | `goo[.]wang` (visitor telemetry; same IP as js.gotoiphone) |
| Domain | `ipsadminuser[.]shop` (loader report endpoint, July build) |
| Domain | `1x8gmjbdq3tepgr[.]icu` (Coruna loader host + /api) |
| Domain | `iphone.apiforx[.]work` (Coruna loader host) |
| Domain | `1.aivestorix[.]com` (Coruna loader host) |
| Domain | `billowing-truth-804c.pages[.]dev` (DarkCoruna router, "foxtimes") |
| Domain | `nuih22[.]cc` (shared DarkSword back end; same root fingerprint as mzpo30) |
| URL | `hxxps://oss.gotoiphone[.]com/alicdn/a5a62a47e2914d88ab7b34b2ebea8b25.js` (injector) |
| URL | `hxxps://cdn.gotoiphone[.]com/group.html` (DarkCoruna router page) |
| URL | `hxxps://goo[.]wang/alicdn/a5a62a47e2914d88ab7b34b2ebea8b25/visit` (telemetry) |
| IP | `47[.]237[.]185[.]24` (Alibaba Cloud: gotoiphone apex, js.gotoiphone, goo.wang — context, cloud IP) |
| SHA-256 | `ef9263b1a74e80d55331763335847017efba9018401b037c66729b265c255bb7` (test.zip, P7 build-3 kit) |
| SHA-256 | `57c3997642882815e02bcc50b60a63292dc3f5ed0337f2dd0c9c93b34a423a08` (pe_main.js, P7 build-3 implant bundle) |
| SHA-256 | `38975537d2c66815484a1adb01b681bffa96168cd6e9474e24815ad4a4796127` (c2_agent.js, P7 build 3) |
| SHA-256 | `d554f534fad7822cbde9ca7d9f6efe8a7e0f5786ccee60f8db6dad340a2a6f80` (loader.js = GHOSTBLADE loader) |
| SHA-256 | `f0f0aa82a03bf4835864a5b7f7ba38e537f3f81e82b3db311ac0d80b4b4b022e` (keychain_copier.js) |
| SHA-256 | `48aacf46ad8b7f619d7f4346c330abfbda14a34ed3eb98c215a5ef5fb36e2171` (MigFilterBypassThread.js, shared library) |
| SHA-256 | `443045e0c3ffdabddaf1fd2d88e93b0e6f614654788fbc1d4f646a4fdc736a6d` (rce_loader.js, P7 build 3) |
| SHA-256 | `92c7d246d2c163c076f783dcc19f87f5b9b9ac301b106b87a7aaea9346ce0052` (rce_module.js, unchanged since the leak) |
| SHA-256 | `fe767e3c7bcb5c9e241334054424333d95ce86fe0e07717ee9ca529dade6930d` (group.html, cdn.gotoiphone) |
| SHA-256 | `20c49dd361181210fade5de43e1c8c4c59485b4f565007b4ca3552b71c7683be` (Coruna loader.js, cdn.gotoiphone) |
| SHA-256 | `b693b028e66e734b4552e0c95baf77d353f5fe178ba363594a157d6211751fdf` (injector a5a62a47….js) |
| SHA-256 | `5bc7ce2af4fb5e62b801dec719c0dc90b5deddf0ccd0ac1d6610f8679d10fd47` (Coruna loader, July, cryptonewstrack/aivestorix) |
| SHA-256 | `0d70b4c36967dc3740ee08993f9abe43693c1e92c8a9c1f25c218357307ced82` (Coruna loader, July, apiforx/1x8gm) |
| SHA-256 | `2eb359647852ae87e4a4de7adc741abb2889896bf9bda476c647fb075ffb967e` (routers.js, pages.dev) |
| String | `------HqBound` (P7 multipart boundary) |
| String | `f94ed1edc290119993125d85c1106796` (P7 build-3 channel code) |
| String | `cecd08aa6ff548c2` (Coruna loader salt, all qqtime builds) |
| Path | `/private/var/tmp/keychain_c2_dump.json`, `/private/var/tmp/p7_debug.log`, `/private/var/tmp/c2_wallet_debug.log`, `/private/var/tmp/_hq_notestore` (host artefacts) |

**MITRE ATT&CK:** T1189, T1608.004, T1584.004, T1203, T1068, T1059.007, T1027, T1555.001, T1005, T1119, T1082, T1083, T1071.001, T1041

---

### 2026-10-07 — The PDF Viewer That Lives in the Registry: an HTA Loader Against Russian Organisations

On 1 October 2026 a file named «ИСХ № 134ОП-14 от 01.10.2026.hta» — imitating an outgoing letter with the reference number and date that a registry office assigns — went out to Russian organisations; antivirus telemetry counted roughly a thousand encounters in the first day, and the sample reached public collections on 2 October without being attributed to any known family. The HTML application draws the interface of a PDF viewer while a VBScript stub assembles a JScript program from eight hidden text blocks encoded as GUID-like hexadecimal strings and hands it to the long-obsolete MSScriptControl component, which exists only in a 32-bit build — so the file detonates under the 32-bit mshta that Windows actually invokes on a double click, and dies with a script error under a 64-bit host, which is enough to make a sandbox report it clean. The decoded loader keeps its later stages in the registry under HKCU\Software\RememberMilk as 2,000-character string values, leaves only six hidden one-kilobyte launcher scripts on disk under directories named after real software, and secures execution twice: through three RunOnce entries that each re-register themselves and three scheduled tasks with nested names firing every five and fifteen minutes. Detonated in our own sandbox behind an anonymising network, it extracted the Chromium master key for both Chrome and Edge, then asked its command server for configuration over a protocol whose three custom HTTP headers — a machine identifier, a build key constant across separate infections, and a request type — are a far more durable marker than the addresses themselves. The server answered, and delivered nothing.

**Key findings:**
- The payload is not in the HTA as code: it is hexadecimal text disguised as comma-separated GUID strings in hidden page elements, decoded at load time and executed through MSScriptControl, so static checks for suspicious HTA content see only a web page.
- The sample requires a 32-bit script host. Under the 64-bit mshta it fails with a script error and produces no behaviour at all — an analysis environment that launches the 64-bit host returns a false clean verdict, while a victim double-clicking the attachment gets the 32-bit host and a working infection.
- The infection lives in the registry, not on disk — later stages are split into 2,000-character string values named `<name>_0, _1, …` under `HKCU\Software\RememberMilk` and rebuilt on every run; a disk scan after the HTA is deleted finds six harmless-looking launcher scripts and nothing else.
- Module encryption is trivial and self-defeating for the operator: hex encoding plus a repeating-key XOR, with the key held in an adjacent registry value of the same branch — so a dump of that branch recovers every module without any access to the command server.
- Persistence is layered sixfold: RunOnce entries `Blender3D`, `CloneZillaX` and `Chromix`, each re-registering itself, plus scheduled tasks `FreshDesker\Ip\Connected\{Private,Public,Previous}` whose nested names keep them off the scheduler's first screen; deleting part of the set does not stop the infection.
- The command protocol carries three custom headers — `C-I` with the machine identifier, `S-K` with a build key, `R-T` with the request type — and the `S-K` value proved identical across two separate infections, making it a campaign marker that survives a change of address and ties future waves to the same batch.
- The liveness endpoint returns a constant ten-byte body: a Russian obscenity in Latin letters, identical on 2 and 7 October, which places a Russian-speaking operator behind a campaign aimed at Russian organisations.
- Browser credential theft is driven from JScript: a generated PowerShell one-liner reads `Local State`, strips the five-byte prefix from `os_crypt.encrypted_key` and decrypts it with `ProtectedData::Unprotect`, separately for Chrome and for Edge.
- The hosting network is not a random choice: one of the fallback addresses carried a domain named after the XWorm RAT in late 2025, and the primary server's self-signed certificate was issued on 24 March 2026 — half a year before this mailing.
- On detonation the server answered the configuration request with forty bytes and issued no modules: nothing reached the registry or disk and no second request followed. Whether this is victim selection by traffic origin or a wound-down wave could not be determined, and the content of those forty bytes was not recovered.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-10-07-hta-registry-stealer/Incident_Report_2026-10-07_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-10-07-hta-registry-stealer/Incident_Report_2026-10-07_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-10-07-hta-registry-stealer/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-10-07-hta-registry-stealer/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| IP | `45[.]156[.]87[.]120` (AS197170, NL; primary command server, port 443; answering as of 2026-10-07; self-signed certificate issued 2026-03-24) |
| IP | `176[.]65[.]132[.]239` (AS197170; fallback from the loader configuration; no response on 80/443 as of 2026-10-07) |
| IP | `45[.]156[.]87[.]3` (AS197170; fallback; no response; served RAT distribution domains in 2025) |
| URL | `hxxps://45[.]156[.]87[.]120/sts` (liveness probe; constant 10-byte body) |
| URL pattern | `hxxps://<server>/vpr-<7-12 characters>` (POST for configuration; GET refused with 403) |
| HTTP header | `S-K: D9F72A4E6A3D4FA6` (**constant across separate infections** — build key, the most durable handle on this cluster) |
| HTTP header | `C-I: 4tg-[A-Z0-9]{8}` (machine identifier) |
| HTTP header | `R-T: conf` (request type; the triple `C-I` + `S-K` + `R-T` in one POST is the primary network marker) |
| SHA-256 | `1d79ab0c2d0183fcfa2772b008c4f146ec0c83000865a1bb2be2c8209d0abb88` (HTA, 190,084 bytes, first seen 2026-10-01) |
| MD5 | `66c671e994bd7d61a1b1811ed46a5dbe` (same file) |
| SHA-256 | `a690ceebefc4ed804fe3217a25b4ed94786d58d7ee4024f36887aa620ba793be` (launcher `backup_archive.js`) |
| SHA-256 | `d3b6c64efadcc722d1feabb677f0e11001901e97f0be35c8fe12731a6dc0ab70` (launcher `email_list.js`) |
| SHA-256 | `f43139ef9d88ede77a4bc9b2d44eb442665d3da256077e76dab4b610d664b3ad` (launcher `session_history.js`) |
| Filename | `ИСХ № 134ОП-14 от 01.10.2026.hta` |
| Registry key | `HKCU\Software\RememberMilk` (stages in 2,000-character values; the XOR key sits in an adjacent value of the same branch) |
| Registry key | `HKCU\…\CurrentVersion\RunOnce\{Blender3D, CloneZillaX, Chromix}` |
| Scheduled task | `FreshDesker\Ip\Connected\{Private, Public, Previous}` (5 / 15 / 15 minutes, wscript.exe) |
| Path | `%LOCALAPPDATA%\{CubaseLite, ObsidianX, RealVNCix}\…` (hidden launcher scripts and working directory) |

The two fallback addresses were taken from the loader configuration. The forty-byte configuration response was not recovered: the interception truncates its record at a couple of hundred bytes, the response headers exhaust that limit, and the body did not survive in process memory.

**MITRE ATT&CK:** T1027.011, T1053.005, T1059.001, T1059.005, T1059.007, T1071.001, T1140, T1218.005, T1547.001, T1555.003, T1564.001, T1566.001

---

### 2026-09-17 — Mailbox-Quota and Password-Reset Lures: One Campaign Rotating Its Pretext, Not Its Tooling

A shared, publicly listed mailbox of a human rights organisation has been under a continuous credential-phishing series since July 2026, using the mailbox-is-full, password-has-expired and confirm-your-account pretexts. Measured over a full quarter, the two pretexts move in opposite directions — the mailbox-quota subject rose from 0.59 to 2.55 messages per hundred of inbound flow between August and September while the password subject fell from 3.64 to 0.75 — and reading either in isolation inverts the actual picture. On 17 September the operator that had run the quota pretext for two months switched the subject line to a password reset while continuing to serve the identical kit, matching down to the file identifier in object storage, which settles the two as one campaign in which the pretext is a consumable and the hosted file is the durable artefact. The shape of the run also changed: an August broadcast of twenty-four messages across six regional addresses in three days gave way to sustained pressure on a single address that now receives nine of every ten messages, at which point one in five messages arriving there belongs to this class. Across all three hosting branches the operators never registered a domain of their own, serving the kit instead from Backblaze B2 object storage, single-use Cloudflare R2 buckets and public IPFS gateways — leaving nothing for a registrar or hosting provider to act on.

**Key findings:**
- The subject line is a consumable and the kit is not: the messages of 10, 11 and 17 September resolve to the same Backblaze B2 file identifier across a complete change of pretext, making the identifier — not the subject — the correct handle for tracking.
- Tracking either pretext alone inverts the trend; the two subjects exchanged places between August and September while the underlying flow continued uninterrupted.
- None of the three branches owns a domain, so takedown has no target: object storage, single-use buckets rotated per wave, and content-addressed IPFS objects that cannot be removed at all.
- The kit filename holds a fixed four-letter, seven-digit pattern while the hosting bucket rotates completely — the invariant is the file, not the address.
- The recipient's address is carried in the URL fragment, which the browser never transmits, denying defenders any way to reconstruct the set of addressees from the hosting platform's logs while making a bulk run look individually prepared.
- The sender forges service addresses of the victim's own domain — administrative, notification, mail-server and hosting-panel mailboxes — which succeeds because the domain's authentication policy is set to quarantine rather than reject, so forgeries are delivered rather than refused.
- Shared and group addresses are structurally under-monitored: mail platform administrative interfaces do not return distribution groups when enumerating users, so a coverage check comparing users against users reports full coverage while the most heavily targeted addresses are absent from it.
- Deduplication by content fingerprint fails on this campaign: the operators place a short stub in the plain-text part, so a fingerprint computed over it degenerates into a constant and an escalating series reads as a long-settled repeat.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-09-17-mailbox-quota-lures/Incident_Report_2026-09-17_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-09-17-mailbox-quota-lures/Incident_Report_2026-09-17_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-09-17-mailbox-quota-lures/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-09-17-mailbox-quota-lures/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `pub-bde527919f074a9d88485c51e0a7c57c[.]r2[.]dev` (single-use Cloudflare R2 bucket, file `sedu8258773.html`, 2026-09-04; burned) |
| Domain | `pub-a4ede915516d42efab13d8916cfb5c1d[.]r2[.]dev` (same kit on a rotated bucket, file `sedu4257302.html`, 2026-09-07; burned) |
| Domain | `905874987verxgdfsdaswffavdsg79ad77aadfgsbghdr5[.]s3-eu-central-2[.]ionoscloud[.]com` (intermediate page; recipient address base64-encoded in the `data` parameter) |
| IPFS CID | `bafkreia5iln5dqpy2fejobjp2ojo2rkduchw2tv7xdfjrhhbfovvyzhp2i` (kit served via the `inbrowser[.]link` gateway, 2026-09-11) |
| IPFS CID | `bafybeid65s7bjp5kigaj7kbw573wqczz3uiyvzxnxeu5on3tjsoe7nmcsm` (kit, file `cPweb70.html`, `dweb[.]link` gateway, 2026-09-11) |
| Kit identifier | `4_zcc7175a2a5aface295f60211_f104d2b4c7205c55c` (Backblaze B2 fileId fragment shared by the 2026-09-10, 09-11 and 09-17 messages — stable across the pretext change) |
| Context | `f005[.]backblazeb2[.]com/b2api/v1/b2_download_file_by_id` (Backblaze's own download endpoint — **not** put forward for blocking; pivot on the fileId instead) |
| Context | `sedu` / `kedu` + 7 digits + `.html` (kit filename pattern, fixed while the bucket rotates) |
| Context | `<landing>#<recipient e-mail address>` (behavioural marker: the address rides in the URL fragment and never reaches the server) |

The domains of the spoofed senders are deliberately omitted from this table and from the machine-readable dumps. In the cases analysed the forgery was display-name substitution rather than compromise, and the domains belong to uninvolved companies. Also omitted: the compromised webmail panel of an unrelated small business used as an intermediate page, whose owner is an injured party, and one landing page from the most recent wave that may still be serving — publishing it would notify the operator while giving defenders nothing they cannot obtain from the patterns above.

**MITRE ATT&CK:** T1056.003, T1102.002, T1566.002, T1583.006, T1656

---

### 2026-09-13 — The "UN Compensation" Advance-Fee Scheme and the Eleven-Day Life of a Hosting Brand

Three advance-fee fraud ("419") messages invoking a fictitious United Nations compensation body reached the published contact address of a human rights NGO overnight on 1–2 September 2026, sent from a single host under three unrelated personas. None carried a link or an attachment: the only route to monetisation is a reply, which places the entire risk beyond the reach of perimeter controls and renders detection rules that require a payload structurally blind. The messages did not reach staff mailboxes and no reply went out from the organisation's own addresses. The substance of this report is the sending infrastructure rather than the run. The host belongs to a provider whose entire network allocation sits in Spamhaus DROP and whose two autonomous systems sit in ASN-DROP, and eleven days after the run its operator changed trading name, stated jurisdiction and announcing autonomous system in roughly seven hours — registering a new domain at 09:35 UTC, updating the service contacts at 10:16, the network record at 10:24 and the company record at 10:25 — the last of these replacing a Luxembourg entity with a Lithuanian one while retaining the same handle, moving the BGP announcement to a dormant autonomous system by 16:00, and deleting the former record from the regional database. The identity of old and new brand is established by the geolocation feed cited in the new record, which enumerates the same portfolio of network blocks. We also record a methodological failure worth publishing: the common heuristic of counting autonomous systems sponsored by a single local internet registry produced a false positive here, reflecting the business model of a commercial resource brokerage rather than any property of the network.

**Key findings:**
- The scheme carries no technical payload by design — no link, attachment, form or telephone number — so detection rules predicated on a payload cannot see it at all; the residual signal is failed authentication combined with a reply address at a free mail provider.
- The lure is fictitious at every level: no "United Nations Human Development Compensation Commission" exists, and the genuine UN Compensation Commission closed on 9 December 2022 and never paid individuals or companies directly, disbursing only to governments.
- The run was not targeted despite a lure that appears tailored to the recipient's profile: the address is published on the organisation's website, the template contains nothing specific to the recipient, the genre's share of mail flow is near-identical across three unrelated organisations, and the same operator worked a Czech logistics victim three days earlier.
- Choice of spoofed domains is unrelated to their email authentication posture — both publish strict SPF and one publishes DMARC set to reject — indicating the operator never expected to pass authentication and wagers on volume.
- The infrastructure operator rebranded across domain, registry record, BGP announcement and regional database within about seven hours on 12 September 2026, eleven days after the run, invalidating attribution anchored to a company name or autonomous system number.
- Counting autonomous systems per sponsoring registry is unsafe as a standalone indicator of abusive hosting; independent grounds (whole-network reputation listings, coverage of the unleased portion of an allocation, absence of a public shop front, observable prefix rotation) carried the assessment instead.
- Absence of a host from honeypot data is not evidence of good standing: mail nodes at this class of provider are narrowly specialised and never scan, while other tenants of the same blocks do.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-09-13-un-compensation-advance-fee/Incident_Report_2026-09-13_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-09-13-un-compensation-advance-fee/Incident_Report_2026-09-13_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-09-13-un-compensation-advance-fee/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-09-13-un-compensation-advance-fee/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| IP | `64[.]89[.]161[.]75` (sending relay, Netiface/Ghosty Networks) |
| Context | `64[.]89[.]160[.]0/22` (holder allocation, listed in Spamhaus DROP in full — **not** put forward for blocking) |
| ASN | `AS205759` (announced the prefix during the run; record deleted from RIPE 2026-09-12) |
| ASN | `AS36680` (resource holder, Spamhaus ASN-DROP; took over the announcement 2026-09-12) |
| ASN | `AS401626` (resource holder, Spamhaus ASN-DROP) |
| Email | `alexanderdecro@outlook[.]com` (reply channel, message 1) |
| Email | `ddmndrold@gmail[.]com` (reply channel, message 2) |
| Email | `brokerjamesandy@gmail[.]com` (reply channel, message 3) |
| Email | `brokerjamesady@mailingbin[.]com` (same operator, 2026-08-29, unrelated victim) |
| Context | `blatant[.]host` (operator brand registered 2026-09-12 — not a detection indicator) |
| Context | `ghostynetworks[.]com` (former operator brand, A record `127.0.0.127` — not a detection indicator) |
| Context | `nfx[.]rip` (abuse-contact domain, no A record — not a detection indicator) |
| Context | `NFC-MNT` (RIPE maintainer common to holder and trading names — the level at which to keep records) |

The domains of the spoofed senders are deliberately omitted from this table and from the machine-readable dumps. They belong to real, uninvolved companies whose names were abused; ingesting them into blocklists would harm the injured parties. The provider's network allocation is likewise not put forward for blocking despite its presence in reputation feeds: a block at that granularity would catch tenants unconnected to the events described, and the observable prefix rotation would date it quickly. Blocking is warranted at the level of the individual address.

**MITRE ATT&CK:** T1583.001, T1585.002, T1656

---

### 2026-09-01 — Honeypot Fleet: Monthly Threat Report, August 2026

Our distributed honeypot sensors (Germany, the United States, Russia) together with an IEC-104/VNC (ICS/OT) industrial-protocol decoy recorded about 2.14 million attack sessions and requests during August 2026 across SSH, VNC, Docker, LLM, MikroTik and Kubernetes surfaces — up roughly 56% on July. The headline development is that our open LLM server (Ollama) stopped being a simple scan counter: through the CVE-2024-37032 ("Probllama") vulnerability family, attackers ran systematic path traversal against cloud credentials, SSRF into cloud metadata services, an attempted SSH-key implant, and a ransom-note defacement campaign, while a single sanctioned hosting provider supplied 48% of the month's volume. On the industrial decoy, the VNC password-guessing campaign changed composition entirely — the operator dominant through July went silent on 21 August, replaced by a broad cloud cluster and a synchronized new group of twelve hosts — while recording zero successful authentications and, separately, three SNMP reflection/amplification episodes. The Docker-worm operator known from previous reports shifted its delivery channel to direct SSH brute-forcing rather than retreating, a new operator took the lead in SSH brute-force weight, and a mimicry campaign repacks its dropper binary on almost every request. In the closing days of the month both the Docker-worm operator and the leading SSH brute-force operator fell silent on our sensors within a day of each other. For the first time in this series, the report also covers phishing against mailboxes we monitor for partner organizations, where operators increasingly rely on legitimate third-party SaaS infrastructure, an adversary-in-the-middle proxy, and delivery channels with no sender spoofing at all.

**Key findings:**
- LLM-honeypot exploitation was the headline of the month: through CVE-2024-37032 ("Probllama"), attackers ran systematic path traversal against cloud credentials via `/api/pull`/`/api/create` (`../../../root/.aws/credentials`, GCP application-default credentials, `/etc/passwd`), SSRF into AWS/GCP instance metadata hidden in the model-name field, Go-template injection, and an attempted write into `~/.ssh/authorized_keys` — a key implant, not just a read; a sanctioned hosting provider supplied 48% of the month's 97,314 events
- New in August: targeted reconnaissance of Anthropic-compatible proxy endpoints (hundreds of requests to `/v1/messages`-style paths probing for a default LiteLLM master key) and operators testing the honeypot's own authenticity with verification prompts — a hypothesis of risk to the LLM-decoy class, not yet an observed drop in traffic
- The ICS decoy's VNC password-guessing campaign held its volume (1,293,885 attempts, +6.2% on a corrected July baseline — see below) but changed composition entirely: the autonomous system dominant through July went silent from 21 August, replaced by a broad cloud cluster and a synchronized new group of twelve geographically diverse hosts; zero successful authentications were recorded for the month
- The same ICS decoy was used three times as an SNMP reflection/amplification source against third parties (13, 14–16 and 28 August); the two largest, previously undocumented episodes were roughly 33x the size of the one written up on its own, with measured amplification around 8.03x by payload size
- IEC-104 received zero external control commands for a third consecutive month; the realistic entry vector into a segment like this remains remote-access tooling, not the OT protocol itself — the VNC surface of the same node absorbed orders of magnitude more traffic
- The Docker-API worm operator known from previous reports did not retreat when Docker volume fell 33% — it shifted its primary delivery channel to direct SSH brute-forcing over the same drop zone and ASN, and callbacks to its current C2 were recorded from 5 to 29 August, dominating the month's C2-activity list by more than an order of magnitude
- A new operator took the lead in SSH brute-force weight (21.5% of the fleet total across five /24 blocks), a known dropper channel grew 15.5x, and a separate campaign repacks its dropper binary to a new hash on almost every request, defeating hash-based detection
- The month ended with two synchronized withdrawals and one anomaly: the leading SSH brute-force operator wound down over 29–31 August (from ~36,000 weight units per day to under a hundred), the Docker-worm C2 and its executor host both disappeared from our logs after 29 August, and on 31 August a single Brazilian consumer-network address that had not appeared all month opened 24,448 SSH sessions against one node without a single successful login or executed command. Whether the two withdrawals are shutdowns or another infrastructure rotation cannot be settled from August data alone
- Malware volume carries a methodological caveat this month: partial SMB captures of the same WannaCry file produce a different hash on every broken transfer, so the sample count is best read as an estimate (roughly 178–192 unique artifacts) rather than an exact figure
- New in this report: a phishing section covering mailboxes we monitor for partner organizations. Eight or more operators worked one organization simultaneously in August (versus three in July); the throughline is infrastructure — landing pages and exfiltration moving onto legitimate third-party SaaS platforms, one operator running a live adversary-in-the-middle proxy against a Google login that defeats MFA, and two delivery channels bypassing sender spoofing entirely via compromised mailboxes and hijacked Google Groups
- Correction to prior reporting: the July figure of 193,552 VNC authentication attempts covered the first 10 days of that month, not all of it — the corrected full-month total is 1,218,442, and the August comparison above uses this corrected baseline

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-09-01-honeypot-monthly-august/Incident_Report_2026-09-01_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-09-01-honeypot-monthly-august/Incident_Report_2026-09-01_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-09-01-honeypot-monthly-august/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-09-01-honeypot-monthly-august/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| IP (LLM abuse, Ollama) | `147[.]45[.]69[.]42` (AS210644, sanctioned — 48% of month's volume), `168[.]144[.]135[.]119`, `156[.]239[.]42[.]225`, `136[.]243[.]10[.]183`, `74[.]80[.]181[.]141`, `199[.]217[.]105[.]247` |
| BTC wallet (LLM abuse) | `bc1q5xpazlg7q6ph2r6s7tzumd5zyjdet6vjzvsqln` (deadbugz ransom-style campaign — 0 transactions) |
| IP (VNC campaign, decoy core) | `140[.]235[.]17[.]25`, `140[.]235[.]18[.]105`, `140[.]235[.]19[.]17`, `207[.]174[.]1[.]227`, `207[.]174[.]2[.]239`, `207[.]174[.]3[.]248`, `72[.]51[.]57[.]6`, `72[.]51[.]59[.]6` (silent since 21 Aug) |
| IP (VNC campaign, new cluster) | `188[.]130[.]208[.]33`, `104[.]128[.]190[.]153`, `37[.]187[.]3[.]25`, `37[.]58[.]131[.]227`, `103[.]103[.]245[.]226`, `103[.]160[.]37[.]151`, `183[.]178[.]3[.]113`, `169[.]38[.]135[.]196`, `165[.]165[.]142[.]149`, `192[.]3[.]154[.]34`, `94[.]154[.]43[.]191`, `93[.]48[.]225[.]80` |
| IP (SNMP reflection, spoofed sources) | `185[.]242[.]3[.]3`, `43[.]228[.]157[.]74`, `45[.]194[.]67[.]120`, `45[.]205[.]1[.]231`, `5[.]42[.]211[.]96`, `152[.]89[.]199[.]131` |
| IP (SSH brute-force / droppers) | `171[.]244[.]44[.]251`, `213[.]232[.]114[.]14`, `176[.]65[.]139[.]228`, `94[.]154[.]43[.]231`, `130[.]12[.]180[.]51`, `64[.]112[.]184[.]210`, `83[.]237[.]93[.]10`, `201[.]48[.]108[.]11` (single-source flood, 31 Aug) |
| CIDR (SSH brute-force / droppers) | `91[.]92[.]40[.]0/24`, `91[.]92[.]42[.]0/24`, `91[.]92[.]47[.]0/24`, `45[.]153[.]34[.]0/24`, `45[.]156[.]87[.]0/24`, `195[.]178[.]110[.]0/24`, `92[.]118[.]39[.]0/24`, `193[.]32[.]162[.]0/24`, `2[.]57[.]122[.]0/24`, `80[.]94[.]92[.]0/24`, `77[.]239[.]124[.]0/24` |
| SHA256 (SSH droppers — RedTail) | `f0aa83bbbd2c75e2f71ec16029ee5fcfad59f3a8efa30a500b815f0f6c18d987` (x86_64), `8e1a67a5c03b3cd818f046c7a1605afccc0ee5ce437a0d099881f1872b54bc70` (i686) |
| IP (Docker-API worm / VPSVAULT) | `5[.]182[.]210[.]174` (current C2, callbacks observed 5–29 Aug, none over the final two days of the month), `5[.]182[.]210[.]61`, `45[.]198[.]224[.]26`, `45[.]198[.]224[.]5`, `154[.]90[.]70[.]254`, `45[.]205[.]1[.]240`, `154[.]54[.]100[.]247`, `217[.]60[.]195[.]113`, `101[.]33[.]245[.]191`, `167[.]86[.]122[.]134` |
| JA4H (Docker-API worm) | `po11nn060000_46ba010406bc`, `po11nn050000_2c3038913033` |
| IP (Phishing infrastructure) | `36[.]255[.]97[.]120`, `77[.]83[.]39[.]10`, `198[.]135[.]51[.]150`, `45[.]74[.]252[.]189`, `152[.]89[.]218[.]91`, `160[.]30[.]136[.]11` |
| Domain (Phishing infrastructure) | `hulladolsentenpe[.]top` (AiTM proxy in front of the Google login), `meta-iden[.]com`, `meta-security-mail[.]com`, `facebook-verified-badge[.]center`, `solidfairhubhost[.]com`, `fifapredict[.]live` |
| SHA256 (Phishing — malware line) | `530d00da82a188bd6ff7dc3a1cc0b6216d8f9a279f7d00213bbc68acd09d2f71`, `f3cfcbd8c2d33128a836f891791a1743c427f321f538dc208521c371edd03d7f` |
| BTC wallet (Phishing — sextortion) | `bc1q5t0peymgrvzd49e4zgwxnwrac7n4sc45fufwvr` (confirmed payment), `bc1qw6l8m0u9720l7p6l8nw3trcesgt2rxshvr7xrd` |

*Unlike previous releases, publication of currently active command-and-control infrastructure has been explicitly approved for this report cycle — the VPSVAULT operator's C2 above drew bot callbacks from 5 to 29 August, then went quiet on our sensors for the final two days of the month; absence of callbacks is not a confirmed takedown, and the address may simply have rotated as it did once already. What remains withheld is anything that would reveal the location, architecture, or composition of our own sensors.*

**MITRE ATT&CK:** T1595.002, T1110.001, T1021.005, T1021.004, T1046, T1190, T1610, T1611, T1105, T1027.002, T1090, T1496, T1498.002, T1552.001, T1552.005, T1539, T1566.001, T1566.002, T1567, T1585.002, T1098.004, T0846, T0888

---

### 2026-08-20 — Telegram Username-Buyout Pretext: From Cold DM to a Fake Fragment Mini App

*Updated 2026-08-21 (revision 1.1) — the delivery stage has now been observed, and it corrects the central claim of the first version of this report.*

Over 27 hours on 20-21 August 2026, two security researchers with public Telegram identifiers each received an unsolicited offer to buy their username, proposed in private chat rather than through Fragment, Telegram's official username marketplace. The first target declined and the contact stopped. With the second, the operation continued: sixteen minutes after the opening message, a third persona delivered a counterfeit "Fragment Official | Transaction Notification" through an inline bot, carrying a Confirm button that opens a Telegram Mini App. The link matches a publicly documented Fragment-impersonation kit whose endgame is a TON Connect wallet drainer — not the QR-code session hijack that revision 1.0 of this report reconstructed from external sources. The asset primarily at risk is the victim's wallet, not their Telegram account.

**Key findings:**
- The lure has moved off the web and into Telegram itself. Where 2024-2025 write-ups of this scheme describe a `fragment.com` clone, the payload here is a Mini App: no domain, no address bar, no TLS certificate for a target to inspect, and nothing for defenders to block or submit for takedown.
- The counterfeit notification carries a visible `via @bot` label. Telegram delivers system notifications only from the built-in Telegram account (ID `777000`), and Fragment is a website that does not send direct messages at all.
- The two stages of the same operation contradict each other on currency: the opening DM quoted 5400 TON, the "official notification" quoted 5400 GRAM — a token that was never launched and was abandoned in 2020. Fragment settles in TON.
- The notification invents platform mechanics that do not exist: an "escrow mechanism" holding buyer funds and a "Platform Service Fee (5%)", the latter being groundwork for an advance-fee demand.
- The notifier persona displays a blue badge beside its name, almost certainly a Telegram Premium emoji status imitating verification. A genuine verification badge does not open anything when tapped.
- The Mini App link is parameterised per victim (`<username>_<amount>_<fee>_Doc4`), indicating a templated pipeline rather than hand-crafted targeting; escalation to the payload required no reply from the target.
- All three personas changed their display name and profile photo within a single window in June 2026, roughly two months before the campaign — a pool of aged accounts repurposed for the operation rather than registered for it.
- The account pool is configured inconsistently: only one of the three personas had forwarding privacy disabled, which is how its numeric user ID was recovered. Numeric IDs survive handle rotation and are the durable pivot here.
- We did not open the Mini App or submit its link to a public scanner: the link carries the victim's handle, so either action would confirm to the operator that the target is being worked. The kit identification rests on link structure, lure and branding, not on a detonated sample.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-08-20-blockrider-username-scam/Incident_Report_2026-08-20_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-08-20-blockrider-username-scam/Incident_Report_2026-08-20_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-08-20-blockrider-username-scam/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-08-20-blockrider-username-scam/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Telegram username | `@BlockRider454` (persona 1) |
| Telegram display name | `BlockRider` (persona 1) |
| Telegram bio | `Collector of usernames` (persona 1) |
| Telegram display name | `NightVelocity` (persona 2) |
| Telegram user ID | `8576276249` (persona 2) |
| Telegram display name | `Alert` (persona 3, poses as platform notifier) |
| Telegram bot | `@trinformbot` (payload delivery) |
| Telegram bot ID | `8986655554` |
| Telegram bot display name | `Trades` |
| URL | `hxxps://t[.]me/trinformbot/start` (Mini App; live payload appends `?startapp=<username>_<amount>_<fee>_Doc4`) |
| SHA-256 | `c306dddfcbc88af28435a826a70310f82faf7d281fa18ebf4e931b8fcacafe1e` (profile photo of `@trinformbot`) |

Two further bot handles, `@FragmentOffersRoBot` and `@SendingOffersBot`, appear in third-party write-ups of the same kit. They are noted as context, not as our own observation.

**MITRE ATT&CK:** T1585.001, T1656, T1598.003, T1566.003, T1204.001, T1657

---

### 2026-08-10 — A Multi-Brand Phishing Operation Exposed by a Public Cloud Bucket

While monitoring inbound mail for a civil-society organization in early August 2026, we observed three concurrent phishing operations. One of them exposed its entire tooling through a world-listable Google Cloud Storage bucket (`storage.googleapis[.]com/cloakier/`), letting us map a single actor running six brand-impersonation kits — Webmail/Roundcube, DocuSign, LinkedIn, Microsoft Teams/Zoom, Office 365 Excel, and a procurement lure — from one staging area, with credential exfiltration split across several back-ends including a Telegram bot. Two other operators hit the same organization in parallel: a persistent three-week "webmail re-validation" campaign harvesting credentials to a shared form-service form ID, and a DocuSign-branded BEC spray abusing an open redirect on an aged legitimate domain to reach a compromised WordPress redirector.

**Key findings:**
- A public, unauthenticated GCS bucket staged 29 objects comprising six distinct phishing kits and their decoy assets.
- Credential exfiltration used at least four attacker endpoints (two branches of one attacker domain plus two sibling hosts) plus a Telegram bot for real-time delivery.
- Platform-trust evasion throughout: object storage for hosting, a `blob:` URL loader that hides the malicious origin from the address bar, and IPFS-hosted decoy error pages for analyst GET requests.
- The stable pivot across delivery-infrastructure rotation is the exfil identity — a form-service form ID linked one campaign back to a July wave.
- Discipline point: compromised legitimate sites and residential relays in these chains are victims — block the URL path, not the domain or the IP.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-08-10-cloakier-phishing-operator/Incident_Report_2026-08-10_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-08-10-cloakier-phishing-operator/Incident_Report_2026-08-10_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-08-10-cloakier-phishing-operator/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-08-10-cloakier-phishing-operator/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| URL (staging) | `hxxps://storage.googleapis[.]com/cloakier/` |
| URL (exfil) | `hxxps://ww2[.]crhamericasmaterial[.]com/nd/2.php` |
| URL (exfil) | `hxxps://ww2[.]crhamericasmaterial[.]com/vicar/submit.php` |
| URL (exfil) | `hxxps://ww2[.]crhamericasmaterial[.]com/vicar/1.php` |
| URL (exfil) | `hxxps://clapstickmkt[.]name[.]ng/rst/1.php` |
| Domain | `crhamericasmaterial[.]com` (Operator B backend) |
| Domain | `acemmetric[.]com` (Operator B sender) |
| IP | `45[.]74[.]252[.]189` (Operator B sender, Valkyrie Hosting) |
| URL (exfil) | `hxxps://submit-form[.]com/4FJePSjAq` (Operator A — form ID pivot; shared service, block form ID not domain) |
| URL (kit path) | `hxxps://habitatcyprus[.]com/wp-includes/build/` (compromised site — block path only) |
| IP | `77[.]83[.]39[.]10`, `.14`, `.15`, `.17`, `.24` (Operator A sender, Pitline Ltd /24, NL) |
| IP | `198[.]135[.]51[.]150` (Operator A sender) |
| URL (redirect hop) | `hxxps://kingcrossingbookclub[.]org/Goodsdys/redirect.php` (compromised site — block path only) |
| Email (spoofed) | `dse_na2@docusign[.]net` (real brand address — do not block) |
| IP | `103[.]174[.]214[.]188`, `186[.]19[.]160[.]163` (Operator C residential relays — compromised, do not block) |

**MITRE ATT&CK:** T1566.002, T1656, T1585.002, T1584.006, T1608.005, T1102

---

### 2026-08-04 — Honeypot Fleet: Monthly Threat Report, July 2026

Our distributed honeypot sensors (Germany, the United States, Russia) together with an IEC-104 (ICS/OT) industrial-protocol decoy recorded approximately 2,700,000 attack sessions and requests during July 2026 across SSH, VNC, multi-protocol exploitation, Docker, LLM, MikroTik and Kubernetes surfaces. The headline development is a month-long distributed VNC password-guessing campaign in which thirteen addresses each contributed an almost identical share of the work — clear evidence of a single orchestrator splitting a dictionary. Alongside it, the Docker escape-to-host worm described in the June report escalated to a container specification that drops every isolation layer at once, captured malware tripled to 222 unique samples with a return of WannaCry over SMB, LLM-endpoint abuse shifted from inventory to consumption, and a previously unobserved vector appeared — attackers validating compromised hosts as open SSH proxies rather than deploying malware.

**Key findings:**
- Distributed VNC brute force: 1,256,816 connections and 193,552 authentication attempts, with thirteen addresses making 9,758–10,591 attempts each (spread under 9%) — a uniformity that does not occur among independent scanners
- The campaign core is 30 addresses in AS398019 spread across nine /24 blocks in three non-adjacent ranges; the ASN carries 65% of authentication attempts and 63% of connections, so blocking it outright removes about two thirds of the load
- Docker worm escalation: one /24 accounts for 85% of the entire Docker surface; the July container spec requests `Privileged: true`, `CapAdd: [ALL, SYS_ADMIN]`, host PID/IPC/network namespaces, `seccomp=unconfined`, `apparmor=unconfined` and a bind of `/` — a request to drop all isolation simultaneously
- Malware volume tripled (70 → 222 unique samples); 63 PE32 DLLs arriving over SMB matched the WannaCry rule, 53 of them independently confirmed by ClamAV — reversing June's almost entirely ELF-worm profile
- Signature AV recovered but lags badly: ClamAV detected 98 of 222 samples (44%) after identifying zero out of 126 and 70 in May and June; the recovery is not Windows-only — 38 of those detections are ELF
- LLM abuse moved from enumeration to consumption — `/v1/chat/completions` overtook `/api/tags` for the first time, and the two leading sources were consumer ISPs rather than cloud platforms
- New vector: 25,792 TCP forwarding requests after successful logins — attackers validating the host as an open SSH proxy for resale, leaving no malicious file behind
- Delivery increasingly evades URL-based detection: XMRig pulled straight from its official GitHub release, and 49 binaries of 6–16 MB uploaded over SFTP instead of wget/curl
- Multi-architecture droppers now span 17 targets including MIPS (both byte orders), RISC-V, Renesas SH, LoongArch and m68k
- The IEC-104 decoy received zero control commands from external attackers for the second consecutive month — only connections and data-point enumeration, overwhelmingly from cloud census scanners; the same node's remote-desktop surface drew over a thousand times more traffic, indicating that remote-access tooling, not the industrial protocol, is the realistic entry vector
- The Russian node received zero payload downloads for the fourth consecutive month despite normal brute-force and reconnaissance volume

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-08-04-honeypot-monthly-july/Incident_Report_2026-08-04_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-08-04-honeypot-monthly-july/Incident_Report_2026-08-04_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-08-04-honeypot-monthly-july/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-08-04-honeypot-monthly-july/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| ASN (VNC campaign) | `AS398019` — 65% of authentication attempts, 63% of connections |
| IP (VNC campaign, AS398019) | `72[.]51[.]56[.]6`, `72[.]51[.]57[.]6`, `72[.]51[.]57[.]7`, `72[.]51[.]59[.]6`, `140[.]235[.]17[.]25`, `140[.]235[.]17[.]46`, `140[.]235[.]17[.]47`, `140[.]235[.]17[.]48`, `140[.]235[.]17[.]49`, `140[.]235[.]17[.]65`, `140[.]235[.]18[.]105`, `140[.]235[.]18[.]166`, `140[.]235[.]18[.]167`, `140[.]235[.]18[.]168`, `140[.]235[.]19[.]17`, `140[.]235[.]19[.]18`, `140[.]235[.]19[.]19`, `140[.]235[.]19[.]20`, `207[.]174[.]1[.]227`, `207[.]174[.]1[.]228`, `207[.]174[.]1[.]229`, `207[.]174[.]1[.]230`, `207[.]174[.]1[.]231`, `207[.]174[.]2[.]239`, `207[.]174[.]2[.]240`, `207[.]174[.]2[.]241`, `207[.]174[.]3[.]223`, `207[.]174[.]3[.]224`, `207[.]174[.]3[.]225`, `207[.]174[.]3[.]248` |
| IP (VNC campaign, secondary) | `147[.]182[.]159[.]182`, `167[.]99[.]186[.]169`, `159[.]89[.]122[.]222` (DigitalOcean), `220[.]132[.]16[.]39` (HiNet) |
| IP (Docker worm) | `45[.]198[.]224[.]5`, `45[.]198[.]224[.]26` (VPSVAULT.HOST LTD, AS215925) |
| ASN (Docker worm) | `AS215925` (85% of fleet-wide Docker surface) |
| IP (droppers) | `91[.]199[.]133[.]133`, `41[.]216[.]189[.]157`, `41[.]216[.]189[.]92`, `41[.]216[.]189[.]236`, `91[.]92[.]42[.]213`, `94[.]154[.]43[.]88`, `94[.]154[.]43[.]192`, `31[.]56[.]209[.]153`, `45[.]142[.]142[.]140`, `156[.]226[.]174[.]98`, `103[.]161[.]17[.]92`, `103[.]79[.]185[.]121`, `45[.]92[.]29[.]72`, `8[.]213[.]214[.]55`, `171[.]244[.]44[.]251` |
| URL (droppers) | `hxxp://91[.]199[.]133[.]133:8080/deploy.sh`, `hxxp://41[.]216[.]189[.]157/run.sh`, `hxxp://91[.]92[.]42[.]213/phantom.sh`, `hxxp://94[.]154[.]43[.]88/ohshit.sh`, `hxxp://31[.]56[.]209[.]153/bins.sh`, `hxxp://156[.]226[.]174[.]98/bins.sh`, `hxxp://103[.]161[.]17[.]92/ohshit.sh` |
| IP (SSH brute-force) | `45[.]148[.]10[.]183`, `45[.]148[.]10[.]240`, `94[.]154[.]43[.]243`, `94[.]154[.]43[.]181`, `195[.]178[.]110[.]30`, `195[.]178[.]110[.]228`, `128[.]199[.]25[.]179`, `188[.]166[.]209[.]30`, `103[.]102[.]153[.]9`, `179[.]43[.]133[.]154`, `45[.]156[.]87[.]254` |
| IP (LLM abuse) | `141[.]11[.]1[.]183`, `198[.]244[.]216[.]40`, `118[.]123[.]80[.]12` |
| IP (botnet C2) | `217[.]60[.]195[.]113`, `94[.]183[.]185[.]66`, `178[.]128[.]14[.]204`, `217[.]76[.]63[.]67`, `89[.]208[.]113[.]218` |
| SHA256 | `5a9a809cdbce6d73071a95f13cb58e8e574724212dd661045c44fbb68761655e` (WannaCry PE32 DLL) |
| SHA256 | `d19a27ccd8f2ad8feda6874ea4828dc47e5ddef1935d40e8784a99723443816e` (Panchan / Discord-C2 ELF64) |
| SHA256 | `d73422ebcc2b1b46eef4fb3e09ddfafec86529186bc9738b11aee34d37f08710` (Go SSH-worm / Discord-C2 ELF64) |
| SHA256 | `d02f97bf8d46da0f09d12d4703053fca5b8f703f9a63b1b0a850f005c0f001c3` (Mirai ELF32 MSB MIPS) |
| SHA256 | `ff0505f010971ddaa354ff717283644d446b6ae27bd9f8ce2ff4a7ea575d3d18` (Xlogin ELF32 ARCompact) |
| SHA256 | `77ed8c7518a32663fb766f729075dcdddc355c8d6ebe381092df51bb891e0cfc` (UPX-packed Mirai dropper) |
| Pattern | `chroot /mnt sh /p.sh` (Docker escape-to-host) |
| JA4H | `po11nn060000_46ba010406bc_000000000000`, `po11nn050000_2c3038913033_000000000000` (Docker worm client) |

*The Docker worm's second-stage download host is withheld from this public release — it remains live, and disclosure would prematurely alert the operator. Consumer-ISP addresses — observed both as LLM-abuse sources and as one node of the VNC campaign — are also withheld, as they most likely represent compromised home devices.*

**MITRE ATT&CK:** T1595.002, T1110.001, T1021.005, T1046, T1190, T1610, T1611, T1105, T1027.002, T1090, T1496, T1021.004, T1552.005, T0846, T0888

---

### 2026-07-23 — CraxsRAT Android RAT Disguised as a "Safe Russia" Security/VPN App

An Android sample distributed via hijacked Telegram accounts poses as a security/VPN application called "Safe Russia" (the display name uses Cyrillic homoglyphs to spell "Safe Russia"). It is a two-stage dropper: the outer app is a thin installer requesting only the permission to install packages, which carries an XOR-0x5A-encrypted second APK — the commercial remote-access trojan CraxsRAT. Once the victim enables the Accessibility service, the malware gains near-total device control: keylogging, SMS and notification interception for one-time codes (banking fraud), overlay phishing, and screen/microphone/camera recording. CraxsRAT is an off-the-shelf Malware-as-a-Service tool, so the sample alone does not attribute to a named operator; the campaign is aimed at Russian-speaking users and overlaps thematically with phishing around the "MAX" messenger and "voting" lures.

**Key findings:**
- Two-stage delivery: a thin dropper (`com.uisy.cache.installertest`) silently unpacks and side-loads the real payload (`com.veloxapp.speedcore`, CraxsRAT) via the PackageInstaller Session API
- Static-analysis evasion: the embedded `classes.dex` ZIP entry has a zeroed CRC-32, so `unzip`/`apktool` extract an empty file while Android and androguard read the DEX normally — a simple, high-signal detection cue
- Accessibility-service abuse is the core capability: auto-granting its own permissions, keylogging, and on-screen automation
- Banking/spyware feature set: SMS receiver at priority 999 plus SEND/READ/RECEIVE_SMS (OTP theft), a NotificationListener ("Notification Reader"), overlay phishing (hardcoded `messenger.com`), screen recording, camera, microphone, location, contacts and file access
- Persistence via OEM boot receivers and evasion of vendor autostart/battery managers (Xiaomi, Huawei, Oppo, Vivo, Samsung, OnePlus, Honor)
- Disguised as a VPN app ("Safe Russia"); distributed through hijacked Telegram accounts

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-07-23-safe-russia-craxsrat/Incident_Report_2026-07-23_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-07-23-safe-russia-craxsrat/Incident_Report_2026-07-23_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-07-23-safe-russia-craxsrat/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-07-23-safe-russia-craxsrat/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| SHA256 | `5f94e59c132a7ed0e35b60146d973a728ab9f390c8291f9547cee26c56427738` (stage-1 dropper) |
| SHA256 | `fc99609172910a8fad9522b374f8bae21e5805abdf052a49029edb53620a8e8c` (stage-2 CraxsRAT) |
| MD5 | `541e1d211a172b9353e347e292f34555` (stage-1 dropper) |
| Package | `com.uisy.cache.installertest`, `com.veloxapp.speedcore` |
| Domain (MAX/voting phishing) | `golosovanie-v-maxe[.]digital`, `maxnost-golos[.]lol`, `maxmab[.]lol` |

*Network indicators (live C2 and related hosting) are withheld from this public release to avoid prematurely alerting the operator.*

**MITRE ATT&CK:** T1660, T1644, T1406, T1628, T1626, T1517, T1417, T1636.004, T1582, T1513, T1429, T1512, T1430, T1636.003, T1533, T1624.001, T1571, T1437

---

### 2026-07-19 — "Zloy": New Mamont Banking Trojan Infrastructure Posing as the "MAX" State Messenger

A previously undocumented Android banking trojan sample was found disguised as a video file using Greek homoglyphs in its filename. Automated sandboxes could not attribute a malware family because the APK's ZIP container has a spoofed "strong encryption" flag on its manifest entry that breaks standard zip parsers while Android's own installer ignores it. Reverse engineering identified the sample as a new infrastructure cluster of the well-documented Russian Mamont Android banking trojan, built by a private, multi-tenant builder that brands itself internally as "zloy". This cluster shares no indicators with our previously published 15 March 2026 Mamont report ("accident photos" lure) — it is a separate, self-contained operation of the same malware family.

**Key findings:**
- Deliberate static-analysis evasion: a spoofed ZIP local-header "strong encryption" flag breaks apktool/standard zip libraries while the Android package parser (which trusts the central directory) installs the APK normally
- Multi-tenant malware-as-a-service architecture: builds carry a "team" identifier; a public abuse report for a neighboring C2 IP on the same hosting confirms a second, independent tenant ("team Bombo", operator handle "Muertos 2.0") using the same builder and infrastructure
- Explicit target list embedded in the manifest: 10 major Russian banks, the Gosuslugi government-services app, and messengers including Telegram, VK, Odnoklassniki, and MAX — the Russian state-backed messenger the lure itself impersonates
- Full SMS/notification interception capability (default-SMS-app takeover, NotificationListenerService for banking push codes) plus a fake "create a PIN code" overlay screen for credential harvesting
- Stolen data exfiltrated to 8 separate Telegram channels split by data type (SMS, push notifications, installed-app list, online status, etc.)
- AES-256-GCM session-key protocol over WebSocket C2; 3 C2 IPs identified, all hosted on PLAY2GO INTERNATIONAL LIMITED (Germany); ≥112 related files observed on one C2 address alone
- Distribution via disposable "police lockout" phishing landing pages on Vercel, including a subdomain with explicit Russian targeting

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-07-19-mamont-zloy-builder/Incident_Report_2026-07-19_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-07-19-mamont-zloy-builder/Incident_Report_2026-07-19_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-07-19-mamont-zloy-builder/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-07-19-mamont-zloy-builder/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| SHA256 | `a30747b76e582410903566c8fd2e50c56cb469f267af99e847eced2040132328` (Max_video.apk, ru.k6owy6.gzqak2x) |
| SHA256 | `ff79b21c3c2199a8375dfcfea02819a7e525133fd2593a02da4ee098dc8540ef` (base.apk, same cluster) |
| SHA256 | `2be922ac1177689d3155fc2d1b9196facc790c520103b7280fe28066f7aac65f` (lure variant, same cluster) |
| Package | `ru.k6owy6.gzqak2x`, `ru.mgpwm.ocz75i7` |
| C2 (ws/http, :8443) | `2[.]27[.]22[.]130`, `31[.]76[.]10[.]34`, `94[.]156[.]237[.]16` (PLAY2GO INTERNATIONAL LIMITED, DE) |
| ASN | AS215439 |
| Domain (phishing landing) | `2026rupolice[.]vercel[.]app`, `police2206work[.]vercel[.]app`, `policeonliine2026[.]vercel[.]app`, `policeonlaine2026[.]vercel[.]app`, `policecontrol2026[.]vercel[.]app` |

**MITRE ATT&CK:** T1660, T1204.002, T1406, T1417, T1517, T1582, T1636.003, T1636.004, T1481.002, T1646, T1541, T1624

---

### 2026-07-07 — Credential Phishing: Polymorphic Kit, Multi-Channel Exfiltration, Bulletproof Infrastructure

At least three phishing waves (6–9 July 2026) hit corporate mailboxes at a monitored domain, sharing a common phishing kit (PhaaS). Senders are spoofed (first an American Express brand lure, then the target's own domain-admin address) and fail SPF; payload links are masked behind trusted redirects (t.co, google.com/url, is.gd). The retrieved payload is a static webmail credential harvester in at least two obfuscation variants. Critically, exfiltration is multi-channel and rotates between builds — three independent channels are confirmed (a Formspark form, a Telegram bot, and a PHP backend on a third-party domain) — so blocking one channel does not stop collection. Delivery for the later waves comes from the KPROHOST (AS214940) bulletproof-hosting cluster, which also uses Androxgh0st to compromise the sites hosting the pages.

**Key findings:**
- **Multi-channel, rotating exfiltration** (key): stolen credentials go to a Formspark form (`submit-form[.]com/4FJePSjAq`, ≥3 rotating IDs), a Telegram bot (`MoneyMustbot`), and a PHP backend (`qilu-pharma[.]store/files/steph/rundcub/main[.]php`). All three must be closed at once.
- **Polymorphic kit**: static webmail harvester with two obfuscation variants — `document.write(unescape())` and a base64 → `atob` → string-array-obfuscator → `document.write` cPanel/Roundcube clone.
- **Credential pages on compromised legitimate sites** under paths like `/wp-includes/` (the sites are themselves victims; block the URL, not the domain). One site was compromised beyond a single path and served pages since 22 June; the original path later returned 404.
- **Infrastructure**: wave 1 from a compromised MikroTik router; waves 2–3 from KPROHOST bulletproof hosting (AS214940, Spamhaus ASN-DROP). Sites compromised via Androxgh0st (CVE-2017-9841, CVE-2021-41773, CVE-2018-15133 — all in CISA KEV).
- **Mass mailing**: a short link's prefill named a different, unrelated victim than the recipient — the same links are reused across targets.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-07-07-compromised-wordpress-credphish/Incident_Report_2026-07-07_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-07-07-compromised-wordpress-credphish/Incident_Report_2026-07-07_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-07-07-compromised-wordpress-credphish/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-07-07-compromised-wordpress-credphish/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| IP | `78[.]130[.]245[.]134` (compromised MikroTik, Bulgaria/Cooolbox; AbuseIPDB 47) — wave-1 sender |
| IP | `77[.]83[.]39[.]10` (KPROHOST AS214940, bulletproof; AbuseIPDB 100) — wave 2–3 sender |
| ASN | `AS214940` (KPROHOST LLC, US; Spamhaus ASN-DROP) |
| URL | `hxxps://taylorfoothealth[.]co[.]uk/wp-includes/paymm[.]html` (compromised WordPress) |
| URL | `hxxps://habitatcyprus[.]com/wp-includes/build/` (compromised WordPress; path later 404) |
| URL | `hxxps://lavilifescience[.]com/authn/mail/login[.]html` (compromised site) |
| URL | `hxxps://transtecexpress[.]com[.]br/sddcc/secure[.]html` (compromised site, wave-3 Roundcube clone) |
| URL (exfil) | `hxxps://submit-form[.]com/4FJePSjAq` (Formspark, ≥3 rotating IDs — take-down target) |
| URL (exfil) | `hxxps://qilu-pharma[.]store/files/steph/rundcub/main[.]php` (PHP credential backend — take-down target) |
| Telegram | bot `MoneyMustbot` (direct credential exfil — report to Telegram) |
| Host | `mxhdjr[.]com` (kit asset/staging host) |
| Redirect | `hxxps://t[.]co/…`, `google[.]com/url?q=`, `hxxps://is[.]gd/…` (do not block wholesale) |

**MITRE ATT&CK:** T1566.002, T1656, T1190, T1584.004

---

### 2026-07-07 — Honeypot Fleet: Monthly Threat Report, June 2026

Over June 2026 our distributed honeypot sensors (Germany, the United States and Russia) recorded roughly 870,000 attack sessions/requests across SSH, multi-protocol exploitation, Docker, LLM, MikroTik and Kubernetes surfaces. The headline development is a self-propagating Docker-API worm performing container-escape to the host: Docker-surface volume grew ~28× month-over-month (~4,300 → ~119,000 events), driven by a single operator. Captured malware also shifted — May's WannaCry/SMB (PE32 DLL) dominance gave way to almost entirely ELF SSH-worms (Panchan, Go SSH-worm, Discord-C2, Mirai/Gafgyt). Solana validator targeting and LLM-endpoint abuse continue, and an IEC-104 (ICS/OT) decoy saw steady reconnaissance but zero external control commands.

**Key findings:**
- **Docker-API worm with host escape** (headline): one operator `45[.]198[.]224[.]5` (AS215925 VPSVAULT.HOST) drove 104,299 of 118,909 Docker requests; the worm creates containers that mount the host filesystem and escape via `chroot /host sh` (T1611), then fetches a second-stage payload. A dedicated technical report follows separately.
- **Malware stream shifted to ELF SSH-worms**: 70 unique samples, almost all ELF (Panchan, Go SSH-worm, Discord-C2, Mirai/Gafgyt) vs May's WannaCry PE32 DLLs; exactly one PE32+ sample; ClamAV detected zero of 70.
- **SSH brute-force up to 497,929 sessions**; Solana-validator credential targeting continues (`sol`/`solana`/`solv` in dictionaries).
- **LLM-endpoint abuse persists** (16,729 events): scanning, inference/compute theft, and attempts to proxy paid cloud models through the decoy; scanning tool shifted to `node-fetch`.
- **IEC-104 (ICS/OT) reconnaissance is routine but hands-off**: 758 connects + 67 General Interrogations from 267 unique cloud-scanner IPs, zero external control commands.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-07-07-honeypot-monthly-june/Incident_Report_2026-07-07_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-07-07-honeypot-monthly-june/Incident_Report_2026-07-07_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-07-07-honeypot-monthly-june/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-07-07-honeypot-monthly-june/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Docker-worm operator | `45[.]198[.]224[.]5` (AS215925 VPSVAULT.HOST LTD) |
| Dropper | `45[.]142[.]142[.]140` (`:8443/dropper_x86`) |
| Dropper | `192[.]142[.]28[.]77` (`/bachekuni/ohshit.*`, multi-arch) |
| Dropper | `51[.]158[.]248[.]122` (`:8517/*`, multi-arch + loader) |
| Dropper | `89[.]19[.]209[.]214` (secondary wget-ping) |
| Domain | `202604157[.]xyz` (`/snh5ye.sh` loader) |
| LLM-abuse source | `141[.]11[.]1[.]183` |
| SSH bruteforce | `45[.]148[.]10[.]183`, `45[.]156[.]87[.]254`, `45[.]148[.]10[.]240`, `2[.]57[.]122[.]177` |
| Botnet C2 | `217[.]60[.]195[.]113` (AE), `14[.]46[.]136[.]77` (KR), `213[.]108[.]21[.]95` (NL, Aeza) |
| SHA256 | `f9ec1b33dfc61dad616223f2eef5a80d3b9b9165e9035b574eb436b34a78ee8e` (Mirai ELF32) |
| SHA256 | `21811956167f72dcde22d8c16857cb63e0026c949dd1fcbb1f42d3943f5997dd` (Panchan SSH-worm ELF64) |
| SHA256 | `4a75c5d3fade1815d3f14d4da775111370d769cc48284ea78a6314c1f717b903` (MAL_ELF_Xlogin) |
| User-Agent | `node-fetch/1.0 (+https://github.com/bitinn/node-fetch)` (LLM scanner) |
| Cmd pattern | `chroot /host sh -c` (Docker escape-to-host) |

**MITRE ATT&CK:** T1595.002, T1110, T1046, T1190, T1610, T1611, T1496, T1552.005, T0846, T0888

---

### 2026-07-06 — XWorm V7.1 — Spoofed-FESCO "Signed Contract" Logistics Phishing Campaign

An inbound email honeypot gateway we operate captured a phishing email that spoofed the Russian sea carrier FESCO (PJSC VMTP, Vladivostok Commercial Sea Port), subject "Подписанный договор" ("signed contract"). The attachment `Contract9021_06_07_26.r11` is named as a RAR volume but is in fact a ZIP archive (magic `PK`) containing a single PE, `Contract9021_06_07_26.exe`, posing as the contract. The message failed SPF (real sender `89.108.121[.]15`, HELO `rpnmail.fmf.ru`; envelope-from `abersenyov@fesco.com` forged). Sandbox detonation extracted an XWorm V7.1 configuration: C2 `109.248.150[.]234:443`, AES traffic key, and mutex. A C2 pivot revealed an active campaign — 34 samples, all XWorm, all sharing one mutex and one AES key (a single operator/build), themed around maritime freight (bills of lading HBL/MBL, "pre-alert" shipping notices, contracts), with waves from 2026-06-18 onward.

**Key findings:**
- XWorm V7.1 .NET RAT delivered as a ZIP archive disguised with a `.r11` (fake RAR-volume) extension — evades naive extension- and archive-based filtering.
- C2 `109.248.150[.]234:443` hosted on AS203557 (SIA RixHost / DATACLUB-NL, Netherlands); the box is a Windows Server 2019 with RDP/WinRM exposed. Tracked as an XWorm C2 in ThreatFox since 2026-06-18, yet AbuseIPDB reputation is 0/100 (under-reported).
- Dedicated, single-tenant C2: all 34 pivoted samples are XWorm with an identical mutex (`70vLmgcqMEnUJOeL`) and AES key — one operator, no other malware families or web hosting on the IP.
- Capabilities: process injection, AMSI enumeration, Windows Defender tampering via PowerShell, autorun persistence, Outlook/email/browser credential and cookie theft, USB propagation, and hardware-ID anti-sandbox checks.
- Delivery evasion mirrored in a `.vbs`-in-ZIP variant that pulls a stager from `185.27.134[.]124`.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-07-06-xworm-fesco-logistics/Incident_Report_2026-07-06_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-07-06-xworm-fesco-logistics/Incident_Report_2026-07-06_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-07-06-xworm-fesco-logistics/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-07-06-xworm-fesco-logistics/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| C2 IP | `109.248.150[.]234` (XWorm, port 443; AS203557 SIA RixHost / DATACLUB-NL, NL) |
| Stager IP | `185.27.134[.]124` (.vbs variant) |
| Sender IP | `89.108.121[.]15` (spoofed-FESCO MTA, SPF Fail) |
| ASN | `AS203557` (SIA RixHost / DATACLUB-NL) |
| Email | `ABersenyov@fesco[.]com` (spoofed From) |
| SHA256 | `37f7127bcae8388c61432dc2d46b0df36cb33690ebbc5b725b28b33dfb145d4b` (dropper EXE) |
| MD5 | `5053320a66a5c4989c44a932a8720b7d` (dropper EXE) |
| SHA256 | `e8e901194d86b29166d6028cc97d3b7559ecff413f20cd7b7f84601c2d9f2709` (ZIP-as-.r11 attachment) |
| SHA256 | `f9183d461a9ef71e1a0a97ddef54f5a785c3d4fa1ac6cb979a82206a52037928` (config/payload) |
| SHA256 | `7776706d26fb2dfd7cb96910810bb4c3a02b343a228035a0ca4db3ccf8e4d26a` (related, same C2) |
| SHA256 | `d4bc7db58a0b6207d2d24336833ae73a8cac77bf9f6bfe68ad1c33b52f990d0d` (related, same C2) |
| SHA256 | `6bdd98cecb7ecf8240b8fd57497a952dd2850075339b3932f4e2c2285dda00c6` (related, same C2) |
| SHA256 | `c8c385c10b1586728318f43b9dcafecfd46d8d6000984fe489bb1d219ea8b4f9` (related, same C2) |
| SHA256 | `70c2fe27f67d5bd45f18c826a1dc1f852fa86b2de8271151a7b8c4d6d58f34d7` (related, same C2) |
| SHA256 | `fe126b87922ff8049c4b19d6588324a3bb4874020b943e86de176445ebe7c7b9` (related, same C2) |
| Mutex | `70vLmgcqMEnUJOeL` |
| AES key | `bK5bLIZIB9durXZWd5PDkvR0hpNHk04+uqD7mNo2KtY=` (C2 traffic) |
| Install | `%AppData%\bin.exe` (autorun persistence) |

**MITRE ATT&CK:** T1566.001, T1204.002, T1036.008, T1055, T1547.001, T1053.005, T1562.001, T1059.001, T1091, T1539, T1497, T1573

---

### 2026-06-09 — Honeypot Fleet: Monthly Threat Report, May 2026

Over May 2026 our distributed honeypot sensors (Germany, the United States and Russia) recorded roughly 911,000 attack events across SSH, multi-protocol exploitation, Docker, LLM, MikroTik and Kubernetes surfaces. The headline development is the continued maturation of attacks against self-hosted LLM inference endpoints (Ollama, llama.cpp) — now extending beyond compute theft into SSRF-based theft of cloud credentials. Other notable activity includes ongoing SSH targeting of Solana validators, multi-architecture Mirai/Gafgyt droppers, a dominant WannaCry/SMB stream in captured malware, and the first IEC-104 (ICS/OT) reconnaissance against a newly deployed protocol decoy.

**Key findings:**
- Attacks on LLM inference endpoints (~75,300 requests): ~95% scanning, ~3.7% inference/compute theft, and — new this month — ~0.5% SSRF pivots toward cloud metadata (`169.254.169.254`) for IAM credential theft. Persistent operator `203[.]159[.]90[.]152` (AS210558, Stark-linked per open sources) active across March–May.
- Solana validator targeting via SSH: dictionaries carry `sol`/`solana`/`solv` usernames and matching passwords.
- Multi-architecture Mirai/Gafgyt droppers: 85 downloads, 33 unique SHA-256 from four primary dropper servers; arch-selection fingerprint `/bin/./uname -s -v -n -r -m` (578×).
- Captured malware (126 unique samples, all malicious): ~85 are PE32 WannaCry/EternalBlue DLLs; ClamAV produced zero detections — current stream caught only by YARA/imphash.
- IEC-104 (ICS/OT) protocol decoy, preliminary: external activity was reconnaissance only (connects and general interrogations); no attacker-issued control commands were observed.

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-06-09-honeypot-monthly-may/Incident_Report_2026-06-09_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-06-09-honeypot-monthly-may/Incident_Report_2026-06-09_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-06-09-honeypot-monthly-may/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-06-09-honeypot-monthly-may/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| IP | `203[.]159[.]90[.]152` (LLM-abuse, AS210558 1337 Services GmbH, Stark-linked per open sources) |
| IP | `37[.]19[.]210[.]21` (LLM-abuse top source, AS212238 Datacamp/CDN77, likely VPN exit) |
| IP | `103[.]77[.]246[.]174` (Mirai/Gafgyt dropper, AS140810 Megacore, VN) |
| IP | `45[.]81[.]234[.]64` (Mirai/Gafgyt dropper `/10Gbins.sh`, AS44486 synlinq.de, DE) |
| IP | `202[.]71[.]14[.]246` (Mirai/Gafgyt dropper `proto.*`, AS43641 Sollutium EU, NL) |
| IP | `209[.]92[.]170[.]225` (Mirai/Gafgyt dropper `lmkjn.*`, AS212238 Datacamp, MY) |
| IP | `14[.]46[.]136[.]77` (Botnet C2, AS4766, KR) |
| IP | `151[.]242[.]125[.]187` (Botnet C2, HK) |
| IP | `87[.]121[.]79[.]73` (Botnet C2, AS199428, BG) |
| IP | `45[.]70[.]90[.]106` (Top SSH bruteforce, AS52477 ApInter, AR) |
| IP | `185[.]156[.]74[.]10` (Top SSH bruteforce, AS210848 Telkom Internet, NL) |
| IP | `45[.]153[.]34[.]149` (Top SSH bruteforce, AS51396 Pfcloud UG, NL) |
| SHA-256 | `a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2` (Mirai/Gafgyt ELF) |
| SHA-256 | `0a731d26eeb377a3f101bd4941e700ab87076cc7a50a0bb99f2b683b6266d351` (dropper `wget.sh`) |
| UA | `ollama/0.0.0 (amd64 linux) Go/go1.26.3` (LLM scanner, official Ollama Go client) |
| UA | `EchelonGraph-ShadowAIRadar-Verifier/1.0` (commercial AI-asset scanner) |
| URL-path | `/props` (llama.cpp inference probe) |
| URL-path | `/rest/oauth2-credential/callback` (n8n credential probe) |

**MITRE ATT&CK:** T1595.002, T1110, T1046, T1190, T1610, T1496, T1552.005, T1078.004, T0855, T0836

---

### 2026-05-27 — MSSQL Brute-force Farm and RDP Bruteforcer — zerolimit-servers.cool / AS205997

A coordinated brute-force farm operating from 194.113.39.0/24 was identified targeting MSSQL servers (TCP/1433) globally. The infrastructure consists of exactly 10 Windows VPS nodes deployed with a uniform automated profile and a centralised Go-based control panel at 194.113.39.2:8443 with a self-signed TLS certificate bearing Subject O=MSSQL Panel — the only instance of this certificate observable across the entire internet at time of analysis. The farm is operated by Vlad Cojuhari (Moldova/Ukraine), owner of AS205997 (zerolimit-servers.cool), announced via AS206378 (FOP Dmytro Nedilskyi, UA/PL) with bulletproof upstream AS202425 (IP Volume inc.). A related subnet 185.218.138.0/24 (AS205997) hosts five nodes running an "Ultimate RDP bruteforcer" panel; the same tool was identified on two externally-operated hosts in Bulgaria (AS209702) and Poland (AS201814), suggesting the tool is being sold or shared.

**Key findings:**
- C2 panel at `194[.]113[.]39[.]2:8443`: self-signed TLS cert `O=MSSQL Panel`, SHA-256 `fb3aa028...e131a` — globally unique (Shodan `ssl:"MSSQL Panel"` returns exactly 1 result); Go HTTP server with Basic-auth; deployed 2026-05-16
- MSSQL farm: 10 Windows VPS at 4-address intervals (.2/.6/.10/.14/.18/.22/.26/.30/.34/.38), all sharing RDP JARM `14d14d16...f532` and JA3S `ba1b42ef...c1b` — typical default Windows Server without domain membership; independent SSH host keys indicate scripted provisioning
- Operator attribution: Vlad Cojuhari (ORG-ZA297-RIPE, Constantin Brancusi St 3, MD); RIPE abuse contact `ban-me-please@zerolimit-servers[.]cool` is an explicit bulletproof indicator; network created 2026-01-30
- Infrastructure chain: AS205997 (Cojuhari direct) → announced via AS206378 (FOP Dmytro Nedilskyi, linked to CleanTalk-listed AS211736) → upstream AS202425 (IP Volume inc., successor to Ecatel/Quasi Networks)
- RDP bruteforcer: "Ultimate RDP bruteforcer" panel (port 9090, Last-Modified 2026-05-08) found on 5 nodes in 185.218.138.0/24 and 2 external hosts — tool is being distributed beyond the primary operator
- All 10 MSSQL farm IPs appear in global honeypot feeds (OTX 50 pulses on .2 alone, active from 2026-04-22), zero malware payload hosting — purely credential-access infrastructure

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-05-27-mssql-botnet-zerolimit/Incident_Report_2026-05-27_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-05-27-mssql-botnet-zerolimit/Incident_Report_2026-05-27_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-05-27-mssql-botnet-zerolimit/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-05-27-mssql-botnet-zerolimit/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| IP | `194[.]113[.]39[.]2` (C2 panel + bot, AS206378) |
| IP | `194[.]113[.]39[.]6` (MSSQL bot, AS206378) |
| IP | `194[.]113[.]39[.]10` (MSSQL bot, AS206378) |
| IP | `194[.]113[.]39[.]14` (MSSQL bot, AS206378) |
| IP | `194[.]113[.]39[.]18` (MSSQL bot, AS206378) |
| IP | `194[.]113[.]39[.]22` (MSSQL bot, AS206378) |
| IP | `194[.]113[.]39[.]26` (MSSQL bot, AS206378) |
| IP | `194[.]113[.]39[.]30` (MSSQL bot, AS206378) |
| IP | `194[.]113[.]39[.]34` (MSSQL bot, AS206378) |
| IP | `194[.]113[.]39[.]38` (MSSQL bot, AS206378) |
| Subnet | `194[.]113[.]39[.]0/24` (MSSQL farm, AS206378 / Vlad Cojuhari) |
| IP | `185[.]218[.]138[.]3`, `185[.]218[.]138[.]5`, `185[.]218[.]138[.]16`, `185[.]218[.]138[.]17`, `185[.]218[.]138[.]29` (RDP bruteforcer, AS205997) |
| IP | `80[.]66[.]66[.]68` (RDP bruteforcer external user, AS209702, BG) |
| IP | `109[.]205[.]211[.]4` (RDP bruteforcer external user, AS201814 Mevspace, PL) |
| Domain | `zerolimit-servers[.]cool` (operator brand / ASN website) |
| TLS SHA-256 | `fb3aa028387ecc371879ac10e123064050e766e6174fe4d1ddd1011db15e131a` (MSSQL Panel cert, unique globally) |
| ASN | AS205997 (Vlad Cojuhari — operator) |
| ASN | AS206378 (FOP Dmytro Nedilskyi — announces 194.113.39.0/24) |

**MITRE ATT&CK:** T1583.003, T1583.005, T1110.001, T1595.001, T1595.002, T1071.001

---

### 2026-05-12 — BEC via Compromised NGO Mailbox + Tycoon 2FA AiTM Phishing Kit

A phishing email was delivered from a legitimate Microsoft 365 mailbox belonging to a French non-profit organisation, using three evasion layers: genuine M365 account compromise (bypassing SPF/DKIM/DMARC), thread hijacking with a real French-language medical conversation as context, and a Microsoft Customer Voice (nam.dcv.ms) short-link that resolves through a trusted Microsoft service. The final destination is a Tycoon 2FA / Mamba 2FA class Phishing-as-a-Service (PaaS) kit on a RackNerd VPS, equipped with a fake Gmail CAPTCHA, an XOR-obfuscated cloud-IP filter, and an AiTM mechanism that harvests session cookies to bypass MFA. Seven parallel phishing domains were identified on the same infrastructure cluster, all provisioned on April 17, 2026.

**Key findings:**
- Account compromise (not spoofing): email transited genuine Exchange Online EU servers (`DB9PR08MB6809.eurprd08.prod.outlook.com`); Message-ID format confirms real M365 mailbox send
- Thread hijacking: attacker embedded a real March 2026 French-language medical exchange from the victim's mailbox as contextual camouflage; forged signature presents a psychologist as "Chief Financial Officer"
- Microsoft Customer Voice (`nam.dcv.ms`) abused as a trusted intermediary stage — this scheme has run for 12+ months with 100+ observed campaign scans across English, German, Spanish, and Indonesian targets
- Tycoon 2FA / Mamba 2FA kit: CAPTCHA gate + XOR-obfuscated `api.ipapi.is` sandbox-IP filter + AiTM session-cookie harvester (Laravel backend, `samesite=none`) on Cloudflare-fronted RackNerd VPS
- Kit fingerprint: XOR key `3HO3y7Soso1HgJPsnDn2pg==`, decoy redirect to `www[.]meituan[.]com`, URL pattern `/u@<token>/`, recurring typo "FILED" instead of "FILE" in form title
- Seven disposable domains on `198[.]23[.]210[.]61` (AS36352 RackNerd, Chicago), all using Tencent DNSPod NS, all with Let's Encrypt certificates issued 2026-04-17

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-05-12-bec-thread-hijacking-tycoon2fa/Incident_Report_2026-05-12_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-05-12-bec-thread-hijacking-tycoon2fa/Incident_Report_2026-05-12_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-05-12-bec-thread-hijacking-tycoon2fa/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-05-12-bec-thread-hijacking-tycoon2fa/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| IP | `198[.]23[.]210[.]61` (RackNerd/ColoCrossing AS36352 — PaaS phishing VPS) |
| Domain | `stiofidri[.]company` (Tycoon 2FA kit — primary domain) |
| Domain | `giochogio[.]company` (cluster) |
| Domain | `crepeawi[.]business` (cluster) |
| Domain | `crivesha[.]company` (cluster) |
| Domain | `driocriodio[.]app` (cluster) |
| Domain | `beawoushoo[.]digital` (cluster) |
| Domain | `shodiothai[.]enterprises` (cluster) |
| URL | `hxxps://stiofidri[.]company/u@xTBw1Q9qK4Qb0ZS9gxFUS/` (payload URL) |
| URL | `hxxps://nam[.]dcv[.]ms/o9XDteis3W` (Microsoft Customer Voice short-link used as lure, form now 404) |
| Kit artifact | XOR key `3HO3y7Soso1HgJPsnDn2pg==` (anti-sandbox JS) |

**MITRE ATT&CK:** T1583.001, T1583.004, T1586.002, T1078.004, T1566.002, T1566.003, T1656, T1036.005, T1027.013, T1497.001, T1480, T1539, T1056.003, T1114.002

---

### 2026-05-07 — Honeypot Threat Intelligence: Monthly Report, April 2026

A distributed honeypot network spanning nodes in Germany (DE/Hetzner), the United States (US/HOSTKEY), and Russia (RU/SelectEl) — with a new ICS/OT node launched in Poland on April 28 — recorded 578,657 SSH login attempts, 654 unique malware samples (100% confirmed malicious), and over 236,000 SIP/VoIP scanning events during April 2026. WannaCry-matching PE32 binaries remain in active distribution (884 YARA hits). A coordinated SSH campaign specifically targeted Solana validator usernames (`sol`, `solana`, `solv`) with 37,000+ combined attempts. Attackers are increasingly targeting AI inference infrastructure: 54,032 unauthorized requests were logged against the Ollama API honeypot and 1,049 Docker API sessions were classified as LLM-abuse. A Go-based SSH worm matching Panchan was observed using Discord as a secondary C2 channel. TLS analysis identified 3,383 sessions to `api[.]telegram[.]org`, consistent with Telegram Bot API used as C2 transport.

**Key findings:**
- WannaCry YARA rule triggered on 884 PE32 samples — legacy ransomware propagation mechanisms remain a live threat in 2026
- Coordinated Solana validator targeting: 37,000+ SSH attempts against `sol`, `solana`, `solv` usernames — deliberate blockchain infrastructure focus
- 54,032 unauthorized Ollama API inference requests + 1,049 Docker API LLM-abuse sessions — growing attacker interest in hijacking AI compute
- 3,383 TLS sessions to `api[.]telegram[.]org` from honeypot nodes — malware families using Telegram Bot API as C2 channel
- Panchan Go SSH worm detected with Discord as secondary C2; Mirai variant using XOR-obfuscated C2 domains (keys `0x22355627`, `0x544f4e49`)
- Attack-correlated events traced to Aeza International (21 hits, EU/US sanctioned hoster) and Proton66 OOO (8 hits, known bulletproof hosting)
- New ICS/OT honeypot (PL node) emulating Modbus, IEC 61850, DNP3, S7 launched April 28; attracted traffic within hours
- 184 abuse reports generated; 35 submitted to ISPs; top sources: DigitalOcean (1,835 hits), OVH (436), Amazon AWS (430)

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-05-07-honeypot-monthly-april/Incident_Report_2026-05-07_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-05-07-honeypot-monthly-april/Incident_Report_2026-05-07_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-05-07-honeypot-monthly-april/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-05-07-honeypot-monthly-april/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| C2 domain | `api[.]telegram[.]org` (Telegram Bot API used as malware C2 transport) |
| Cryptominer URL | `xmrig[.]com` (XMRig miner delivery) |
| Mining pool | `nicehash[.]com` (NiceHash pool endpoint) |
| C2 platform | Discord (secondary C2 for Panchan/Discord_C2_ELF family) |
| IP lookup | `api[.]ipify[.]org` (anti-GeoFencing recon by malware) |
| Attacker ASN | AS204603 — Aeza International (EU/US sanctioned) |
| Attacker ASN | AS197695 — Proton66 OOO (bulletproof hosting) |
| YARA | `WannaCry_Ransomware` — 884 hits on PE32 samples |
| YARA | `Panchan_SSHWorm_Go` — 6 hits on Go ELF binaries |
| YARA | `Discord_C2_ELF` — 7 hits on Linux ELF samples |
| YARA | `MAL_ARM_LNX_Mirai_Mar13_2022` — 2 hits (XOR C2 keys `0x22355627`, `0x544f4e49`) |

**MITRE ATT&CK:** T1110.001, T1190, T1496, T1071.001, T1059.004, T1027, T1583.003, T1102.002

---

### 2026-05-03 — Phishing via Compromised PSL Mailbox: Lovable.app Front + .ru Credential Harvester

A targeted phishing email was delivered through a compromised Microsoft 365 mailbox in the Université Paris Sciences & Lettres (PSL, France) tenant. All authentication checks (DKIM, SPF, DMARC) pass for `psl.eu` — this is end-to-end authenticated delivery from a hijacked account, not spoofing. The attack is two-stage: the email leads to a purpose-built landing page on Lovable.app (an AI no-code site builder that hands out free wildcard TLS), and a single button on that page forwards the victim to the real target — `dotiojea[.]ru`, a credential harvester in the .ru zone with a per-victim token in the URL path.

**Key findings:**
- Genuine M365 outbound (`PR0P264CU014.outbound.protection.outlook.com`) from PSL tenant `4f8fd695-b3b5-4082-8005-610e9453e6d0` — DKIM/SPF/DMARC all pass for `psl.eu`
- Stage 1 landing on `amendment-gateway[.]lovable[.]app` — React SPA on Lovable AI no-code builder (project ID `bb952617-8387-4712-a353-768d866d428a`), wildcard TLS by Google Trust Services, Cloudflare front (AS13335)
- Stage 2 final target `hxxps://dotiojea[.]ru/{per-victim-token}/`, registered 2026-03-24 at R01-RU as a "Private Person", status REGISTERED, DELEGATED, **UNVERIFIED**, NS on Tencent DNSPod
- DNS zone of `dotiojea[.]ru` removed at analysis time (DNSPod NXDOMAIN sentinel) — campaign infrastructure already taken down or self-removed
- Per-victim path tokens (`/ojEyxTnj@JqGnH/`, `/z58!zTjKI/`) — pattern of modern AiTM kits (EvilProxy / Tycoon / Caffeine class)
- Systemic abuse of Lovable.app: urlscan.io shows 230+ phishing-tagged scans on `*.lovable.app` since late 2025 (AT&T, betting fraud, crypto-drainers, brand impersonation)

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-05-03-phishing-amendment-gateway/Incident_Report_2026-05-03_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-05-03-phishing-amendment-gateway/Incident_Report_2026-05-03_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-05-03-phishing-amendment-gateway/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-05-03-phishing-amendment-gateway/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Email subject | `2026 Amend Proposal YF-W-SW89537` |
| Compromised sender | `aissata-keltoum.drame@psl[.]eu` |
| M365 tenant ID | `4f8fd695-b3b5-4082-8005-610e9453e6d0` (Université PSL) |
| Outbound MX | `PR0P264CU014.outbound.protection.outlook.com` (`2a01:111:f403:c20a::4`, MS France-Central) |
| EML SHA-256 | `2d0536dfbbce46c92f588a97da471322bf501111a3eb04d835ffe8e3b84fb70d` |
| Landing URL | `hxxps://amendment-gateway[.]lovable[.]app/` |
| Lovable project ID | `bb952617-8387-4712-a353-768d866d428a` |
| Landing IP | `185[.]41[.]148[.]1`, `185[.]41[.]148[.]2` (AS13335 Cloudflare) |
| Landing JS SHA-256 | `6462db810635dcd49271a491e49af9b481b8acc13be3562341abda7b377200b8` |
| Final URL #1 | `hxxps://dotiojea[.]ru/ojEyxTnj@JqGnH/` |
| Final URL #2 (related) | `hxxps://dotiojea[.]ru/z58!zTjKI/` |
| Final domain | `dotiojea[.]ru` (R01-RU, registered 2026-03-24, UNVERIFIED) |
| Final NS | `a.dnspod.com`, `c.dnspod.com` (Tencent DNSPod) |

**MITRE ATT&CK:** T1583.001, T1583.006, T1586.002, T1078.004, T1566.002, T1564.011, T1539, T1606

---

### 2026-04-05 — Telegram Account Hijacking via Phishing VPN Bot Mini App

An active phishing campaign targeting Telegram account hijacking was identified, disguised as a free VPN service for bypassing Telegram restrictions in Russia. The attack uses the channel @vpnztelegram as a lure, the bot @Aimashbot ("Mash VPN Bot") as a funnel, and a Telegram Mini App (WebApp) hosted on bulletproof infrastructure as the phishing page. Source code analysis of the Mini App revealed a full account hijacking operation: phone number collection via `requestContact()`, authorization code interception (5-digit code), and cloud password (2FA) theft. After successful hijacking, victims are redirected to a legitimate VPN bot to mask the compromise.

**Key findings:**
- Full Telegram account hijacking via Mini App: phone → auth code → 2FA password
- Phishing Mini App hosted on `aerobot20[.]sbs`, content proxied via Telegram MTProto (invisible in client DNS)
- Homoglyph text obfuscation: mixed Cyrillic/Latin characters to evade automated detection
- Post-hijack redirect to legitimate @DureVpnBot (291K MAU) via referral link for dual monetization
- Campaign matches F6-documented mass wave (Feb 2026, ~4,800 incidents in 2 months)
- Channel @vpnztelegram: 1,650 subscribers, 24,300 views on single post — aggressive spam distribution

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-04-05-telegram-vpn-hijacking/Incident_Report_2026-04-05_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-04-05-telegram-vpn-hijacking/Incident_Report_2026-04-05_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-04-05-telegram-vpn-hijacking/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-04-05-telegram-vpn-hijacking/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `aerobot20[.]sbs` |
| Domain | `qqeki982.aerobot20[.]sbs` |
| IP | `104[.]21[.]8[.]168` (Cloudflare CDN) |
| IP | `172[.]67[.]139[.]203` (Cloudflare CDN) |
| URL | `hxxps://qqeki982.aerobot20[.]sbs/checkstatus.php` |
| Telegram Channel | `@vpnztelegram` |
| Telegram Bot | `@Aimashbot` ("Mash VPN Bot") |
| Telegram User | `@aimash` (probable operator) |

**MITRE ATT&CK:** T1566.003, T1598.003, T1078, T1539, T1656

---

### 2026-04-04 — Instagram Credential Phishing via Compromised Telegram Accounts

A cross-platform phishing campaign targeting Ukrainian-speaking users was identified. Attackers compromise Telegram accounts and mass-message all contacts with a "vote for a child in a drawing contest" lure. The link leads to a reverse-proxied Instagram login page hosted on bulletproof infrastructure. The server proxies the real Instagram login, loading resources from static.cdninstagram.com, while intercepting submitted credentials server-side. The phishing kit supports full 2FA flow and uses Cloudflare Turnstile as an anti-bot gate.

**Key findings:**
- Cross-platform attack: Telegram as delivery channel, Instagram credentials as the target
- Reverse proxy phishing: real Instagram login page proxied through nginx, POST to /accounts/login/ajax/ intercepted server-side
- Full 2FA interception support (PolarisLoginActionGoToTwoFactorLogin modules)
- Wildcard DNS: any subdomain of va-kt[.]bayern resolves to the phishing server
- Only /ua/ and /uk/ routes active (Ukrainian audience targeting); all other prefixes return empty stubs
- Numeric path ID (1–1000+) used as victim/campaign tracking parameter
- Hosted on AS214351 (FEMO IT SOLUTIONS LIMITED) — Censys-classified BULLETPROOF hosting with 514 domains
- Same ASN hosts phishing domains impersonating BlaBlaCar, Stripe, Mercado Pago, Wise, SoFi, and others

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-04-04-instagram-phishing/Incident_Report_2026-04-04_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-04-04-instagram-phishing/Incident_Report_2026-04-04_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-04-04-instagram-phishing/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-04-04-instagram-phishing/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `va-kt[.]bayern` (wildcard DNS) |
| Domain | `friend[.]va-kt[.]bayern` |
| URL | `hxxp://friend[.]va-kt[.]bayern/ua/6` |
| IP | `62[.]60[.]226[.]50` (AS214351, Frankfurt DE) |
| ASN | AS214351 (FEMO IT SOLUTIONS LIMITED) |
| SSH HASSH | `41ff3ecd1458b0bf86e1b4891636213e` |

**MITRE ATT&CK:** T1586.002, T1566.002, T1598.003, T1036.005, T1583.001, T1583.003, T1557

---

### 2026-03-31 — Mass Credential Phishing Campaign Impersonating Google Workspace

A large-scale credential phishing operation was identified targeting organizations across five countries. Phishing emails impersonate Google Workspace storage notifications and are delivered via a compromised Amazon SES account, spoofing a corporate domain with DMARC p=NONE. The phishing link traverses four redirect levels — Sophos Email Protection, bit.ly, Google redirect, and a compromised Brazilian website — before reaching a credential harvesting page disguised as a Cloudflare protection check. The page extracts the victim's email from the URL fragment (base64-encoded) and redirects to a C2 server running a Laravel application on a VDSina VPS in the Netherlands.

**Key findings:**
- Four-level redirect chain abusing legitimate services (Sophos, Google, bit.ly) to evade URL filtering
- Phishing kit with anti-analysis: blocks DevTools, right-click, keyboard shortcuts; emergency redirect on detection
- C2 infrastructure: 62 DGA-like .ru domains on a single IP (89[.]124[.]98[.]199), all using DNSPod (Tencent Cloud) nameservers
- Three parallel campaigns (gbe, sey, 5ppp) with a single MongoDB-based campaign panel active since August 2025
- Victims span NGOs, financial services, government (Ministry of Trade Malaysia), IT outsourcing, and healthcare
- Laravel backend with Cloudflare reverse proxy, but origin IP exposed through direct DNS resolution
- Compromised Amazon SES account (eu-west-1) with unique Feedback-ID fingerprint for detection

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-03-31-gworkspace-phishing/Incident_Report_2026-03-31_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-03-31-gworkspace-phishing/Incident_Report_2026-03-31_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-03-31-gworkspace-phishing/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-03-31-gworkspace-phishing/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| C2 Domain | `crooveazoo[.]ru` |
| C2 IP | `89[.]124[.]98[.]199` (AS216071, VDSina NL) |
| C2 Path | `/HeJK!UMT/$` |
| Phishing Host | `lasys[.]com[.]br` (compromised, 69[.]6[.]213[.]189) |
| Phishing Paths | `/teste/gbe/ccc/`, `/teste/sey/ccc/`, `/teste/5ppp/ccc/` |
| Sender Domain | `ejm[.]org` (spoofed, DMARC p=NONE) |
| SES IP | `54[.]240[.]4[.]15` (Amazon SES eu-west-1) |
| bit.ly | `bit[.]ly/4rVLObb`, `bit[.]ly/41muSA5`, `bit[.]ly/4bGmwcs` |
| SSH Host Key | `23c5cfe5298cc99c7f7a02e236d6cc9c4fc22e8f85c0d064f45a93c8b92b30b0` |
| Reserve Domains | 61 additional .ru DGA domains on same IP (full list in report) |

**MITRE ATT&CK:** T1566.002, T1583.001, T1583.006, T1584.004, T1078, T1608.005, T1027, T1497.001

---

### 2026-03-27 — ClickFix Social Engineering Campaign Delivering Vidar Stealer via Fake Cloudflare CAPTCHA

A social engineering attack using the "ClickFix" technique was observed targeting users through a compromised Hebrew language school website (oulpansheli[.]org). The page displayed a fake Cloudflare "Verify you are human" dialog instructing victims to open PowerShell as administrator and paste a "verification code." The clipboard payload was an XOR-obfuscated PowerShell command (key: PuHNJs) that downloaded and executed a Go-based crypter ("blindcousin") from productionmaza[.]cyou. The crypter decrypted an embedded Vidar Stealer v1.0 payload using a custom 5-round XOR/SUB algorithm. The stealer exfiltrated browser credentials, cookies, Outlook profiles, and system information to a Hetzner-hosted C2 server, with Telegram and Steam Community profiles serving as dead drop resolvers for backup C2 addresses.

**Key findings:**
- Three-stage attack chain: ClickFix social engineering → Go crypter with custom encryption → Vidar Stealer
- Go loader "blindcousin" uses garble obfuscator with 5-round decryption (XOR, SUB, byte-swap, reverse)
- Vidar v1.0 with botnet ID 4c0a49bed86cb25165c2f64c7c27c48a confirmed by Recorded Future Triage (score 10/10)
- C2 at 78[.]46[.]199[.]184 (Hetzner DE) with self-signed TLS certificate, domain neugepower[.]net
- Dead drop resolvers: Telegram channel t[.]me/v2ts23m contains backup C2 domain skfilmsint[.]com
- Steam profile 76561198724155486 used as additional dead drop resolver
- Process injection into Chrome and Edge browsers for credential theft
- Targets: Chrome/Edge cookies and credentials, Outlook email profiles (v14.0-16.0), system hardware fingerprinting

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-03-27-clickfix-vidar/Incident_Report_2026-03-27_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-03-27-clickfix-vidar/Incident_Report_2026-03-27_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-03-27-clickfix-vidar/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-03-27-clickfix-vidar/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `oulpansheli[.]org` (compromised landing page, OVH FR) |
| Domain | `productionmaza[.]cyou` (payload delivery, Cloudflare) |
| Domain | `neugepower[.]net` (C2 domain, Hetzner) |
| Domain | `skfilmsint[.]com` (backup C2, NameCheap/Cloudflare) |
| IP | `78[.]46[.]199[.]184` (Vidar C2, Hetzner DE) |
| IP | `213[.]186[.]33[.]16` (landing page, OVH FR) |
| IP | `172[.]67[.]148[.]28` (Cloudflare proxy, productionmaza) |
| IP | `104[.]21[.]55[.]125` (Cloudflare proxy, productionmaza) |
| URL | `hxxps://oulpansheli[.]org/ru/` |
| URL | `hxxps://productionmaza[.]cyou/api/index.php?a=dl&token=fcdd5b796fbf5cb5614da7aaa4773fb404771c4821e4b8d30305ed8df58a2188&src=cloudflare&mode=cloudflare` |
| URL | `hxxps://telegram[.]me/v2ts23m` (dead drop) |
| URL | `hxxps://steamcommunity[.]com/profiles/76561198724155486` (dead drop) |
| SHA256 | `e2f6f791dd32b18fd7a002efce17fdd039f69809f7ddabeda9d0de1035da82d9` (Go loader) |
| SHA256 | `4a788d7009f7cd13fda4291461e67191bc4b9c34e16761796e0457810fe5bba8` (Vidar payload) |
| SHA256 | `4d4cd6ee9165a7b5e1bb8c7e91e2d62cb9db662b415900959785d24a59188a42` (ZIP archive) |
| Botnet | `4c0a49bed86cb25165c2f64c7c27c48a` |
| Mutex | `ChromeBuildTools` |

**MITRE ATT&CK:** T1204.002, T1059.001, T1027.013, T1140, T1105, T1036.005, T1584.001, T1071.001, T1070.004, T1564.003, T1555, T1555.003, T1552.001, T1005, T1114, T1217, T1012, T1082, T1124

---

### 2026-03-09 — Gmail Workspace Credential Phishing via Commercial PhaaS Platform

A phishing email impersonating a Gmail Workspace system notification ("Release Incoming Messages from pooled storage") was delivered to a public-facing email address of a human rights organization. The email was sent through a legitimate SendGrid account (SPF/DKIM pass), using a compromised Indian company's domain as the sender identity. The phishing link led to a commercial Phishing-as-a-Service platform with a two-stage architecture: a browser fingerprinting framework (collector.js) screens visitors before showing the credential harvesting form. The fingerprinting includes WebGL GPU identification, WebRTC STUN requests to reveal real IPs behind VPNs, anti-bot prototype patching detection, and DevTools detection. The platform uses wildcard DNS on Cloudflare, generating unique subdomains per campaign. A licensing system was confirmed when the operator's subscription expired — the backend returned "Your license has expired."

**Key findings:**
- Two-stage phishing: landing page runs collector.js fingerprinting framework before redirecting to backend — bots, sandboxes, and researchers are filtered before the phishing form is shown
- Browser fingerprinting includes WebRTC STUN (stun.l.google.com:19302) to deanonymize VPN users, WebGL GPU fingerprint to detect VMs (SwiftShader/llvmpipe), and anti-automation checks
- Commercial PhaaS with licensing: expired license returns "Your license has expired. Please renew to continue using the service."
- Wildcard DNS on bitnest[.]za[.]com: any subdomain resolves to Cloudflare CDN, enabling instant campaign subdomain generation
- SendGrid abuse: account user_id=60417945, SPF/DKIM pass, inbox delivery guaranteed
- Infrastructure link: Reply-To domain (sevensounds[.]ae) and exquisite[.]za[.]com share the same IP (91[.]193[.]42[.]16) via hostingww.com — connecting the Reply-To infrastructure to the za.com phishing namespace
- Sender domain (oesplindia[.]com) is a legitimate Indian company with open FTP, MySQL, SNMP ports — likely compromised

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-03-09-gmail-phishing-phaas/Incident_Report_2026-03-09_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-03-09-gmail-phishing-phaas/Incident_Report_2026-03-09_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-03-09-gmail-phishing-phaas/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-03-09-gmail-phishing-phaas/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| URL | `hxxps://maxillae890[.]bitnest[.]za[.]com/testatrix449/` |
| URL | `hxxps://demo[.]bitnest[.]za[.]com/testatrix449/` |
| Domain | `bitnest[.]za[.]com` (PhaaS platform, wildcard DNS, Cloudflare) |
| Domain | `oesplindia[.]com` (compromised sender) |
| Domain | `sevensounds[.]ae` (Reply-To) |
| IP | `188[.]114[.]96[.]11` (Cloudflare CDN) |
| IP | `188[.]114[.]97[.]11` (Cloudflare CDN) |
| IP | `170[.]10[.]163[.]134` (LiquidNet US, AS14555) |
| IP | `91[.]193[.]42[.]16` (AMANKA SARL / AWS, AS16509) |
| IP | `149[.]72[.]123[.]24` (SendGrid) |
| Email | `sandeep@oesplindia[.]com` (From, compromised) |
| Email | `td@sevensounds[.]ae` (Reply-To) |
| SendGrid | User ID `60417945`, tracking: `u60417945[.]ct[.]sendgrid[.]net` |
| Script | `collector.js?v=21e981d0` (fingerprinting framework) |

**MITRE ATT&CK:** T1566.002, T1598.003, T1589.001, T1583.001, T1583.006, T1585.002, T1036.005, T1071.001, T1217

---

### 2026-03-15 — Mamont Banking Trojan: Telegram Phishing Disguised as "Accident Photos"

Distribution of the Mamont banking trojan via Telegram, observed on March 12, 2026. A victim received a message from a compromised contact — "Hey, remember him? He crashed" — with an attached HTML file that redirected to a Telegram channel hosting a malicious APK. The malware requests default SMS app permissions, exfiltrates banking SMS codes, and automatically forwards phishing messages to all contacts on the device. C2 is conducted entirely via Telegram Bot API. Mamont is the most prevalent Android banking trojan in Russia — Kaspersky reported a 36x increase in attacked users in 2025.

**Key findings:**
- Viral delivery: phishing message from a compromised real contact with emotional trigger ("He crashed"), HTML redirect to Telegram channel (376 subscribers)
- Default SMS app takeover: once granted, the trojan reads, sends, and hides SMS — enabling interception of bank OTP codes
- Telegram Bot API C2: operators control devices via bot commands (/getallsms, /send, /ussd, /spamallcontact, /hidemsg)
- Obfuscation: hidden DEX in assets/ with fake zlib header, renamed Android SDK packages, password-protected AndroidManifest.xml
- Targets 30+ Russian apps: 19 banks (Sberbank, Tinkoff, Alfa-Bank, etc.), payment systems (MIR Pay, QIWI), marketplaces (Wildberries, Ozon)
- SaaS model: control panel sold/rented (~$300/month), APKs auto-generated by builder — explains numerous independent operator groups
- Self-propagation: /spamallcontact command turns each victim into a new attack vector

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-03-15-telegram-dtp-mamont/Incident_Report_2026-03-15_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-03-15-telegram-dtp-mamont/Incident_Report_2026-03-15_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-03-15-telegram-dtp-mamont/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-03-15-telegram-dtp-mamont/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| SHA256 | `cc08aa94ad0a58c81ac6d7922db970271cce3c064e9e561157d2794bb80b7e79` |
| MD5 | `b787fff066ef4a03360cc3822289f9aa` |
| Package Name | `org.net.framework` |
| Telegram Channel | `hxxps://t[.]me/+XEAhWyIorixlODVl` ("Accident Photos 10.03") |
| Domain | `amuvvoafs[.]com`, `amuvvoafs[.]me`, `amuvvoafs[.]su` |
| Domain | `tlydtdl[.]me` |
| Lure File | `Запись происшествия.html` (Accident Record.html) |
| APK | `Фото_ДТП.apk` (Accident_Photos.apk) |

**MITRE ATT&CK:** T1660, T1204.002, T1398, T1406, T1407, T1417, T1636.004, T1636.003, T1418, T1481.002, T1646, T1582

---

### 2026-03-14 — Telegram Account Hijacking via Fake Voting Phishing Campaign

A phishing campaign targeting Russian-speaking Muslim communities was observed distributing fake "regional voting" links via Telegram. Victims clicking the link on a mobile device were shown a fake voting page with two candidates, then prompted to "authorize via Telegram to prevent fraud." The authorization step hijacked the victim's Telegram session, giving the attacker full account access. The campaign uses a professional Phishing-as-a-Service kit with polymorphic CSS obfuscation, anti-replay tokens, and User-Agent filtering (desktop users redirected to Google, Telegram bot previews suppressed). Infrastructure is hosted on Pitline Ltd (Kharkiv, Ukraine) bulletproof hosting — Censys labels the IP as BULLETPROOF (confidence 0.75). The same server hosts 11 co-located domains including 4 "vybory" (elections) domains. F6 (formerly Group-IB) documented this kit across 290+ domains since 2022.

**Key findings:**
- Professional phishing kit (PhaaS): polymorphic CSS class prefixes regenerated per request, anti-replay URL tokens, hidden junk HTML content for anti-detection
- 3-stage User-Agent filtering: mobile → phishing page, desktop → Google redirect, TelegramBot → 204 No Content (suppresses link preview)
- Server rebuilt from Windows (RDP/SMB) to Debian Linux specifically for this campaign (Censys Service History: Feb 12 → Mar 7, 2026)
- SSL certificate issued same day as attack (Let's Encrypt E7, 2026-03-14 11:16 UTC)
- 12 domains on single IP across 2 registrar clusters (Namecheap + Global Domain Group) with separate Cloudflare accounts — OPSEC compartmentalization
- Part of a documented mass campaign: F6 tracked 290+ domains using this template since 2022, peak activity February 2026 (39 domains/month)
- Viral distribution model: victims instructed to "forward to contacts," turning each compromise into a new attack vector

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-03-14-telegram-vote-phishing/Incident_Report_2026-03-14_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-03-14-telegram-vote-phishing/Incident_Report_2026-03-14_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-03-14-telegram-vote-phishing/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-03-14-telegram-vote-phishing/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `beaminkjet[.]com` |
| IP | `77[.]83[.]39[.]62` (Pitline Ltd, Kharkiv, UA — BULLETPROOF) |
| ASN | AS214940 (KPRONET) / AS215693 (PalmaHost) |
| Network | `77[.]83[.]36[.]0/22` (Pitline Ltd) |
| Email | `syimono1488@gmail[.]com` (WHOIS registrant) |
| URL | `hxxps://beaminkjet[.]com/umarashab` |
| Domain | `vybory[.]cyou`, `vybory[.]bond`, `vybory[.]sbs`, `vybory[.]cfd` |
| Domain | `vesna2026[.]cyou`, `vesna2026[.]cfd`, `vesna2026[.]sbs` |
| Domain | `onetop[.]sbs`, `onetop[.]cfd`, `onetop[.]bond`, `onetop[.]click` |
| Hash (MD5) | `8d1c6e9b6c08132c9bddf5128515ebcc` (phishing kit identifier in HTML comments) |
| SSL Serial | `06:f1:d4:14:46:8b:2d:48:b9:40:cb:a9:42:d2:24:6a:b9:e5` |

**MITRE ATT&CK:** T1566.002, T1204.001, T1036.005, T1027, T1539, T1056.003, T1556, T1583.001, T1583.003, T1588.002, T1608.002, T1550.004, T1589.001, T1070.004, T1213

---

### 2026-03-10 — Multi-Protocol Scanner with MCP Module Detected in Honeypot [WITHDRAWN]

**Withdrawn 2026-10-08.** The activity described in this report was traced to our own
infrastructure testing, not to an external scanner. The report and its indicator dumps
have been removed. Any indicator taken from this report — in particular the source IP
address and the SSH HASSH fingerprint — is a false positive and should be removed from
blocklists and detection rules.

---

### 2026-03-05 — WhatsApp Account Takeover via "Defisher" Phishing Kit

A phishing link distributed via Signal led to a WhatsApp account compromise through the device linking feature. The phishing site impersonated WhatsApp Web, tricking the victim into entering their phone number and then a device linking code. The attack was powered by a commercial phishing kit called "Defisher" — a Next.js application with an admin panel, WebSocket-based C2, and optional CIS country filtering.

**Key findings:**
- Phishing kit "Defisher": Next.js-based commercial tool with admin panel at `panel-my-test[.]online/auth`
- Two attack modes: QR code scanning and phone number-based device linking (phone mode used in this incident)
- WebSocket C2: phishing page communicates with backend via Socket.IO (`panel-my-test[.]online/api/socket`)
- CIS geo-filtering code present but **not active** in this campaign: source code contains `"Извините, ваш номер в зоне СНГ, ошибка"` handler, but active testing confirmed CIS numbers (RU, UA, KZ, BY) were accepted and received valid linking codes
- Infrastructure: AEZA Group (AS210644) — bulletproof hosting provider, FSB raid (Apr 2025), US OFAC sanctions (Jul 2025)
- Both domains registered 8 seconds apart (batch registration) via PDR Ltd., NS: timeweb.ru
- API endpoint exposed campaign stats: 210 views, 73 phone number inputs, campaign #8 on the server (at least 7 prior campaigns)
- Open Nginx Proxy Manager admin panel on port 81

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-03-05-whatsapp-defisher/Incident_Report_2026-03-05_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-03-05-whatsapp-defisher/Incident_Report_2026-03-05_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-03-05-whatsapp-defisher/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-03-05-whatsapp-defisher/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `trust-authorization[.]tech` (phishing page) |
| Domain | `panel-my-test[.]online` (C2 panel / WebSocket API) |
| IP | `147[.]45[.]43[.]133` (AEZA Group, AS210644, Frankfurt) |
| URL | `hxxps://trust-authorization[.]tech/pUsl9nuZo649dKua0HL7uG5npbYAq1bn` |
| URL | `hxxps://panel-my-test[.]online/api/socket` (WebSocket endpoint) |
| URL | `hxxps://panel-my-test[.]online/auth` (Defisher admin panel) |
| ASN | `AS210644` (AEZA-AS, bulletproof hosting) |
| Netblock | `147[.]45[.]43[.]0/24` (Aeza-Network) |
| SSH HASSH | `e42184b06d45385a906f0803d04c83da` |
| SSH Host Key SHA256 | `67e1fe70de94c56a515ae423ac6eded53e98a20cc7732114f661b372de82f934` |
| TLS Serial | `0571f6a08d8bad9c5aaad12c3a22a3012108` (trust-authorization[.]tech, LE E7) |
| TLS Serial | `06390e30192e8789eb02220f86d45db74a46` (panel-my-test[.]online, LE E8) |

**MITRE ATT&CK:** T1566.002, T1078, T1583.001, T1583.003, T1588.002, T1036.005, T1071.001, T1530

---

### 2026-03-02 — Targeted Phishing Impersonating Meta/Facebook Against a Human Rights NGO

A spear-phishing email impersonating Meta/Facebook was delivered to a Russian human rights NGO. The attackers chained legitimate services (Resend.com → Amazon SES) to achieve SPF pass, DKIM pass, and ARC pass, ensuring inbox delivery in Gmail. The phishing link led to a likely compromised legitimate British recruitment website, bypassing URL reputation filters.

**Key findings:**
- SPF, DKIM (×2), and ARC all passed — delivered to Gmail inbox, not spam
- Sending infrastructure: Resend.com email API → Amazon SES (ap-northeast-1, Tokyo) via domain registered at Sav.com (documented abuse issues)
- Phishing host: `skillbaseltd[.]co[.]uk` — confirmed domain hijacking after expiry (company in liquidation, cert evidence via crt.sh); bypasses URL reputation filters
- Broader infrastructure: cluster of 14 re-registered expired .co.uk domains on shared Cloudflare/cPanel hosting; 3 additional domains (`restorewellbeing[.]co[.]uk`, `rubyandginger[.]co[.]uk`, `senditmyway[.]co[.]uk`) have Resend+Amazon SES sending infrastructure pre-configured — staged for follow-on campaigns
- Display Name "M e t a" with spaces — evades brand-name filters matching exact string "Meta"
- Meta logo loaded directly from `facebook[.]com` — adds credibility and enables open tracking
- Targeted attack: recipient address associated with a specific organizational program, not publicly listed; email in Russian adapted to target profile

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-03-02-meta-phishing/Incident_Report_2026-03-02_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-03-02-meta-phishing/Incident_Report_2026-03-02_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-03-02-meta-phishing/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-03-02-meta-phishing/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Email | `identity-policy@readlundy[.]com` |
| Domain | `readlundy[.]com` (sending domain, registered Aug 15, 2025) |
| Domain | `send.readlundy[.]com` (Resend SPF domain) |
| Domain | `skillbaseltd[.]co[.]uk` (phishing host) |
| URL | `hxxps://skillbaseltd[.]co[.]uk/` |
| IP | `23[.]251[.]234[.]52` (Amazon SES, ap-northeast-1, Tokyo) |
| IP | `104[.]21[.]15[.]116` (Cloudflare CDN) |
| Message-ID | `0106019caf15ae50-9ddecc03-8e54-4d63-b110-5cf354fbf092-000000@ap-northeast-1.amazonses.com` |
| Domain | `restorewellbeing[.]co[.]uk` (related infra: Resend+SES staged) |
| Domain | `rubyandginger[.]co[.]uk` (related infra: Resend+SES staged) |
| Domain | `senditmyway[.]co[.]uk` (related infra: Resend+SES staged) |

**MITRE ATT&CK:** T1583.001, T1583.006, T1584.001, T1585.002, T1566.002, T1056.003, T1656, T1036

---

### 2026-02-18 — Targeted Phishing Impersonating National Endowment for Democracy

A spear-phishing campaign impersonating the National Endowment for Democracy (NED), targeting individuals in the NGO sector with fabricated grant opportunities. The email was sent from a compromised Zambian real estate domain via Russian VPS infrastructure.

**Key findings:**
- Highly targeted: victim addressed by full name with fabricated reference to a prior NED grant application
- Sender impersonated a fictitious NED employee "Daniel Knaus" (real employee John Knaus exists)
- Infrastructure: SmartApe VPS (Moscow, DataPro datacenter) → StableServer relay → AntiSpamCloud → Gmail
- SPF/DKIM passed for the sending domain, bypassing basic email authentication
- Phantom attachment technique: email references an attached document that doesn't exist in MIME structure
- Likely multi-stage attack: initial email establishes trust, malicious payload delivered in follow-up

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-02-18-ned-phishing/Incident_Report_2026-02-18_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-02-18-ned-phishing/Incident_Report_2026-02-18_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-02-18-ned-phishing/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-02-18-ned-phishing/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Email | `daniel.knaus@hunterspropertyzm[.]com` |
| Domain | `hunterspropertyzm[.]com` |
| IP | `188.127.227[.]111` (SmartApe VPS, Moscow) |
| Hostname | `s1277447.smartape-vps.com` |
| IP | `192.250.227[.]159` (stableserver.net relay) |
| IP | `185.201.18[.]54` (antispamcloud.com) |
| Message-ID | `177141183849.635335.*@s1277447.smartape-vps.com` |

**MITRE ATT&CK:** T1566.001, T1036.005, T1598, T1589, T1591, T1583.003, T1586.002, T1204.001, T1585

---

### 2026-02-13 — Phishing Campaign via Google Drive with Browser Fingerprinting

A phishing campaign abusing Google's legitimate infrastructure (Drive, Cloud Storage, Gmail) to deliver a browser fingerprinting payload hosted on bulletproof infrastructure (PROSPERO OOO, AS200593).

**Key findings:**
- Multi-hop delivery chain through trusted Google domains bypassing email filters
- FingerprintJS v4.2.1 + BotD for victim profiling and scanner evasion
- Advanced cloaking: automated scanners redirected to msn.com, real users fingerprinted
- Reconnaissance operation — fingerprint harvesting linked to email tracking IDs, not credential theft
- Infrastructure hosted on PROSPERO OOO (AS200593), a notorious bulletproof hosting provider labeled "BULLETPROOF" by Censys
- Same IP hosts multiple phishing campaigns: DocuSign impersonation (`docusign.notifyentryflow[.]com`) and additional domains active through late February 2026

**Documents:**
- [Incident Report (English, TLP:CLEAR)](reports/2026-02-13-google-drive-fingerprinting/Incident_Report_2026-02-13_EN.pdf)
- [Отчёт об инциденте (Russian, TLP:CLEAR)](reports/2026-02-13-google-drive-fingerprinting/Incident_Report_2026-02-13_RU.pdf)
- [IOCs (STIX 2.1)](reports/2026-02-13-google-drive-fingerprinting/iocs.stix2.json)
- [IOCs (MISP JSON)](reports/2026-02-13-google-drive-fingerprinting/iocs.misp.json)

**IOCs:**

| Type | Value |
|------|-------|
| Domain | `online.accessinformnotice[.]com` |
| Domain | `accessinformnotice[.]com` |
| Domain | `accessinformattention[.]com` |
| Domain | `docusign.notifyentryflow[.]com` (related: DocuSign impersonation, same IP) |
| Domain | `notifyentryflow[.]com` (related: parent domain) |
| Domain | `warningentrypath[.]com` (related: same IP, active Feb 26, 2026) |
| IP | `91.202.233[.]71` (PROSPERO OOO, St. Petersburg) |
| ASN | `AS200593` (PROSPERO OOO, bulletproof hosting) |
| Netblock | `91.202.233[.]0/24` |
| URL | `hxxps://online.accessinformnotice[.]com/secure/index_newest.html` |
| URL | `hxxps://online.accessinformnotice[.]com/secure/secure.php` |
| GCS | `hxxps://storage.googleapis[.]com/persontwelve/online/offer.html` |
| Google Drive | `hxxps://drive.google[.]com/file/d/18XPn0pHsygsvZcinTivBQ_I225l-xzpC` |
| Email | `neyjardespbeg2002@secure.accessinformattention[.]com` |
| Server | `Apache/2.4.41 (Ubuntu)` |
| FingerprintJS | `v4.2.1` |
| TLS Cert | `50f8484b5501e0132ef7ffc1614590845ccdc9375e53d81d2f7d7119a0387d3c` (SHA-256) |

**MITRE ATT&CK:** T1566.002, T1036.005, T1036.001, T1204.001, T1608.005, T1090, T1583.003, T1217, T1041, T1592.004, T1598

---

## Author

**Aleksei Fokin** — DevOps / Infrastructure Engineer, Warsaw, Poland

Contact: info@afokin.com

## License

All reports are published under [TLP:CLEAR](https://www.first.org/tlp/) — no restrictions on distribution.
