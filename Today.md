# Update 2026-12-13
## CVE-2026-150359
 freeDiameter 1.1.0 before 2.0.1 contains a stack-based buffer over-read in the app_radgw auth_diam_ans() function when formatting the Error-Reporting-Host AVP. A Diameter server or agent can send an Error-Reporting-Host value of 233 bytes or more to leak stack memory into RADIUS Reply-Message attributes or crash the daemon.

- [https://github.com/D7EAD/CVE-2026-150359](https://github.com/D7EAD/CVE-2026-150359) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-150359.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-150359.svg)


## CVE-2026-150137
 CESNET libnetconf2 2.0.1 through 4.6.4 contains a type confusion vulnerability in nc_server_recv_hello_io() and nc_client_recv_hello_io() that allows heap out-of-bounds reads by never validating the hello root element. Authenticated SSH clients can send a known data tree such as yang-library on the netconf subsystem to crash the server, and malicious servers can crash connecting clients.

- [https://github.com/D7EAD/CVE-2026-150137](https://github.com/D7EAD/CVE-2026-150137) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-150137.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-150137.svg)


## CVE-2026-150136
 libnetconf2 3.5.1 through 4.6.4 contains an access of uninitialized pointer vulnerability in build_module_info_yl() that leaves features and submodules pointers of an added nc-notifications entry holding stale heap contents. Malicious NETCONF servers can advertise the notification capability while omitting notifications modules from yang-library data, causing free_module_info() to free stale pointers and crash connecting clients during session setup.

- [https://github.com/D7EAD/CVE-2026-150136](https://github.com/D7EAD/CVE-2026-150136) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-150136.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-150136.svg)


## CVE-2026-149920
More details will be added to  GHSA-vr5f-x4ch-vcpx https://github.com/craftcms/cms/security/advisories/GHSA-vr5f-x4ch-vcpx  on January 4th, 2027, at the latest.

- [https://github.com/hashgraph-online/cve-2026-149920-craft-cms-graphql-sqli](https://github.com/hashgraph-online/cve-2026-149920-craft-cms-graphql-sqli) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-149920-craft-cms-graphql-sqli.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-149920-craft-cms-graphql-sqli.svg)


## CVE-2026-149765
 Rallly before 4.17.0 contains an information disclosure vulnerability that allows unauthenticated viewers to obtain other respondents' email addresses and user IDs through the public poll participant list. Attackers holding a poll's public link or ID can harvest participant data from the polls.participants.list tRPC procedure or the React Server Components payload on polls that do not hide participants, which is the default.

- [https://github.com/begzaad/CVE-2026-149765-poc](https://github.com/begzaad/CVE-2026-149765-poc) :  ![starts](https://img.shields.io/github/stars/begzaad/CVE-2026-149765-poc.svg) ![forks](https://img.shields.io/github/forks/begzaad/CVE-2026-149765-poc.svg)


## CVE-2026-149483
 Reposilite from 3.0.0 before 3.6.7 contains an authentication bypass vulnerability in LdapAuthenticator.authenticate that allows unauthenticated attackers to log in by supplying an empty password. Attackers who know an LDAP username can send HTTP Basic credentials with an empty password, triggering an unauthenticated JNDI simple bind to gain that user's read and deploy access to private repositories.

- [https://github.com/hashgraph-online/cve-2026-149483-reposilite-ldap-bypass](https://github.com/hashgraph-online/cve-2026-149483-reposilite-ldap-bypass) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-149483-reposilite-ldap-bypass.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-149483-reposilite-ldap-bypass.svg)


## CVE-2026-149213
 Webmin before 2.680 and Usermin before 2.580 contain a CRLF injection vulnerability in validate_external_user in miniserv-lib.pl that allows unauthenticated remote attackers to log in as other users. Attackers can send HTTP Basic passwords containing newlines to desynchronize the shared extauth helper socket, then claim a queued OK reply as root to execute commands.

- [https://github.com/hashgraph-online/cve-2026-149213-webmin-extauth-bypass](https://github.com/hashgraph-online/cve-2026-149213-webmin-extauth-bypass) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-149213-webmin-extauth-bypass.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-149213-webmin-extauth-bypass.svg)


## CVE-2026-149136
 An improper authentication vulnerability in Fortinet FortiAnalyzer 8.0.0, FortiAnalyzer 7.6.0 through 7.6.7, FortiAnalyzer 7.4.0 through 7.4.11, FortiAnalyzer 7.2.0 through 7.2.12, FortiManager 8.0.0, FortiManager 7.6.0 through 7.6.7, FortiManager 7.4.0 through 7.4.11, FortiManager 7.2.0 may allow an unauthenticated attacker to authenticate to the oftp port via crafted oftp requests.

- [https://github.com/ansonhsu-ai/fortimanager-fortianalyzer-cve-2026-149136-ste](https://github.com/ansonhsu-ai/fortimanager-fortianalyzer-cve-2026-149136-ste) :  ![starts](https://img.shields.io/github/stars/ansonhsu-ai/fortimanager-fortianalyzer-cve-2026-149136-ste.svg) ![forks](https://img.shields.io/github/forks/ansonhsu-ai/fortimanager-fortianalyzer-cve-2026-149136-ste.svg)


## CVE-2026-148141
Upgrade to 0.80.0 or later. For the paths the upgrade leaves open, and until you upgrade, run the browser behind a network egress filter, such as a proxy or firewall, that blocks internal addresses, or do not open untrusted URLs with PlaywrightBrowser or CDPBrowser.

- [https://github.com/hashgraph-online/cve-2026-148141-pydantic-ai-harness-browser-ssrf](https://github.com/hashgraph-online/cve-2026-148141-pydantic-ai-harness-browser-ssrf) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-148141-pydantic-ai-harness-browser-ssrf.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-148141-pydantic-ai-harness-browser-ssrf.svg)


## CVE-2026-147577
 An improper authentication vulnerability in Fortinet FortiAnalyzer 8.0.1 through 8.0.2, FortiAnalyzer 7.6.8, FortiAnalyzer Cloud 8.0.1 through 8.0.2, FortiAnalyzer Cloud 7.6.8, FortiManager 8.0.1 through 8.0.2, FortiManager 7.6.8, FortiManager Cloud 8.0.1 through 8.0.2, FortiManager Cloud 7.6.8 may allow an unauthenticated attacker to execute unauthorized code or commands via crafted HTTP or HTTPS requests.

- [https://github.com/hashgraph-online/cve-2026-147577-fortimanager-auth-bypass](https://github.com/hashgraph-online/cve-2026-147577-fortimanager-auth-bypass) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-147577-fortimanager-auth-bypass.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-147577-fortimanager-auth-bypass.svg)


## CVE-2026-145791
This issue affects pgAdmin 4: from 9.11 before 9.20, when restoring with a psql release listed above.

- [https://github.com/hashgraph-online/cve-2026-145791-pgadmin-restore](https://github.com/hashgraph-online/cve-2026-145791-pgadmin-restore) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-145791-pgadmin-restore.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-145791-pgadmin-restore.svg)


## CVE-2026-145783
This issue affects pgAdmin 4: from 4.30 before 9.20. The lower bound was determined by reading the source of each release, not by running it.

- [https://github.com/googlesky/CVE-2026-145783](https://github.com/googlesky/CVE-2026-145783) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-145783.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-145783.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/YOLOP0wn/iis2bleed-exploit](https://github.com/YOLOP0wn/iis2bleed-exploit) :  ![starts](https://img.shields.io/github/stars/YOLOP0wn/iis2bleed-exploit.svg) ![forks](https://img.shields.io/github/forks/YOLOP0wn/iis2bleed-exploit.svg)
- [https://github.com/mattm225/IIS_Security_Check](https://github.com/mattm225/IIS_Security_Check) :  ![starts](https://img.shields.io/github/stars/mattm225/IIS_Security_Check.svg) ![forks](https://img.shields.io/github/forks/mattm225/IIS_Security_Check.svg)
- [https://github.com/kasem545/IIS2Bleed-CVE-2026-145705](https://github.com/kasem545/IIS2Bleed-CVE-2026-145705) :  ![starts](https://img.shields.io/github/stars/kasem545/IIS2Bleed-CVE-2026-145705.svg) ![forks](https://img.shields.io/github/forks/kasem545/IIS2Bleed-CVE-2026-145705.svg)
- [https://github.com/benyoungnz/nemesiis-iis2bleed-detection](https://github.com/benyoungnz/nemesiis-iis2bleed-detection) :  ![starts](https://img.shields.io/github/stars/benyoungnz/nemesiis-iis2bleed-detection.svg) ![forks](https://img.shields.io/github/forks/benyoungnz/nemesiis-iis2bleed-detection.svg)
- [https://github.com/Hari-prasaanth/iis-sentinel](https://github.com/Hari-prasaanth/iis-sentinel) :  ![starts](https://img.shields.io/github/stars/Hari-prasaanth/iis-sentinel.svg) ![forks](https://img.shields.io/github/forks/Hari-prasaanth/iis-sentinel.svg)
- [https://github.com/centillex-labs/iis-shield](https://github.com/centillex-labs/iis-shield) :  ![starts](https://img.shields.io/github/stars/centillex-labs/iis-shield.svg) ![forks](https://img.shields.io/github/forks/centillex-labs/iis-shield.svg)
- [https://github.com/Quaerendir/cve-2026-142748-nemesiis-iis2bleed-audit](https://github.com/Quaerendir/cve-2026-142748-nemesiis-iis2bleed-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-142748-nemesiis-iis2bleed-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-142748-nemesiis-iis2bleed-audit.svg)
- [https://github.com/Salehswt/Hunt-NemesIISBleedPass](https://github.com/Salehswt/Hunt-NemesIISBleedPass) :  ![starts](https://img.shields.io/github/stars/Salehswt/Hunt-NemesIISBleedPass.svg) ![forks](https://img.shields.io/github/forks/Salehswt/Hunt-NemesIISBleedPass.svg)
- [https://github.com/JW-0042/server-update-manager](https://github.com/JW-0042/server-update-manager) :  ![starts](https://img.shields.io/github/stars/JW-0042/server-update-manager.svg) ![forks](https://img.shields.io/github/forks/JW-0042/server-update-manager.svg)
- [https://github.com/valystrum/Valystrum-IIS2Bleed-Hunt](https://github.com/valystrum/Valystrum-IIS2Bleed-Hunt) :  ![starts](https://img.shields.io/github/stars/valystrum/Valystrum-IIS2Bleed-Hunt.svg) ![forks](https://img.shields.io/github/forks/valystrum/Valystrum-IIS2Bleed-Hunt.svg)
- [https://github.com/orjanj/NemesIIS_threat_hunter](https://github.com/orjanj/NemesIIS_threat_hunter) :  ![starts](https://img.shields.io/github/stars/orjanj/NemesIIS_threat_hunter.svg) ![forks](https://img.shields.io/github/forks/orjanj/NemesIIS_threat_hunter.svg)
- [https://github.com/secuvera/security-tools](https://github.com/secuvera/security-tools) :  ![starts](https://img.shields.io/github/stars/secuvera/security-tools.svg) ![forks](https://img.shields.io/github/forks/secuvera/security-tools.svg)


## CVE-2026-145693
 Improper neutralization of input during web page generation ('cross-site scripting') in Microsoft Exchange Server allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/fazilbaig1/CVE-2026-145693-PROD_PATCH](https://github.com/fazilbaig1/CVE-2026-145693-PROD_PATCH) :  ![starts](https://img.shields.io/github/stars/fazilbaig1/CVE-2026-145693-PROD_PATCH.svg) ![forks](https://img.shields.io/github/forks/fazilbaig1/CVE-2026-145693-PROD_PATCH.svg)
- [https://github.com/hashgraph-online/cve-2026-145693-exchange-owa](https://github.com/hashgraph-online/cve-2026-145693-exchange-owa) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-145693-exchange-owa.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-145693-exchange-owa.svg)


## CVE-2026-143466
c26c192c3d48 ("udp: properly deal with xfrm encap and ADDRFORM").

- [https://github.com/mc493/linux-kernel-zero-day-mitigation-zero-downtime-kernel-defense-](https://github.com/mc493/linux-kernel-zero-day-mitigation-zero-downtime-kernel-defense-) :  ![starts](https://img.shields.io/github/stars/mc493/linux-kernel-zero-day-mitigation-zero-downtime-kernel-defense-.svg) ![forks](https://img.shields.io/github/forks/mc493/linux-kernel-zero-day-mitigation-zero-downtime-kernel-defense-.svg)
- [https://github.com/hashgraph-online/cve-2026-143204-linux-kernel-use-after-rebirth](https://github.com/hashgraph-online/cve-2026-143204-linux-kernel-use-after-rebirth) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-143204-linux-kernel-use-after-rebirth.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-143204-linux-kernel-use-after-rebirth.svg)
- [https://github.com/mc493/kshield](https://github.com/mc493/kshield) :  ![starts](https://img.shields.io/github/stars/mc493/kshield.svg) ![forks](https://img.shields.io/github/forks/mc493/kshield.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/hashgraph-online/cve-2026-143204-linux-kernel-use-after-rebirth](https://github.com/hashgraph-online/cve-2026-143204-linux-kernel-use-after-rebirth) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-143204-linux-kernel-use-after-rebirth.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-143204-linux-kernel-use-after-rebirth.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/dr34mhacks/NemesIIS-CVE-2026-142748-POC](https://github.com/dr34mhacks/NemesIIS-CVE-2026-142748-POC) :  ![starts](https://img.shields.io/github/stars/dr34mhacks/NemesIIS-CVE-2026-142748-POC.svg) ![forks](https://img.shields.io/github/forks/dr34mhacks/NemesIIS-CVE-2026-142748-POC.svg)
- [https://github.com/Lulztigre/nemesiis-CVE-2026-142748](https://github.com/Lulztigre/nemesiis-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Lulztigre/nemesiis-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Lulztigre/nemesiis-CVE-2026-142748.svg)
- [https://github.com/Dface1221/NemesIIS-sniper](https://github.com/Dface1221/NemesIIS-sniper) :  ![starts](https://img.shields.io/github/stars/Dface1221/NemesIIS-sniper.svg) ![forks](https://img.shields.io/github/forks/Dface1221/NemesIIS-sniper.svg)
- [https://github.com/dnobori/dn_eolpatch_261210_buag84_nemesiis_guard_win2008_to_win2025](https://github.com/dnobori/dn_eolpatch_261210_buag84_nemesiis_guard_win2008_to_win2025) :  ![starts](https://img.shields.io/github/stars/dnobori/dn_eolpatch_261210_buag84_nemesiis_guard_win2008_to_win2025.svg) ![forks](https://img.shields.io/github/forks/dnobori/dn_eolpatch_261210_buag84_nemesiis_guard_win2008_to_win2025.svg)
- [https://github.com/Jacked-cpu/NemesIIS](https://github.com/Jacked-cpu/NemesIIS) :  ![starts](https://img.shields.io/github/stars/Jacked-cpu/NemesIIS.svg) ![forks](https://img.shields.io/github/forks/Jacked-cpu/NemesIIS.svg)
- [https://github.com/q99266/nemesiis-poc](https://github.com/q99266/nemesiis-poc) :  ![starts](https://img.shields.io/github/stars/q99266/nemesiis-poc.svg) ![forks](https://img.shields.io/github/forks/q99266/nemesiis-poc.svg)
- [https://github.com/ZSHYSRC/POC_CVE-2026-142748](https://github.com/ZSHYSRC/POC_CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/ZSHYSRC/POC_CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/ZSHYSRC/POC_CVE-2026-142748.svg)
- [https://github.com/hasankokk/NemesIISGuard](https://github.com/hasankokk/NemesIISGuard) :  ![starts](https://img.shields.io/github/stars/hasankokk/NemesIISGuard.svg) ![forks](https://img.shields.io/github/forks/hasankokk/NemesIISGuard.svg)
- [https://github.com/hashgraph-online/cve-2026-142748-nemesiis-iis-rce](https://github.com/hashgraph-online/cve-2026-142748-nemesiis-iis-rce) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-142748-nemesiis-iis-rce.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-142748-nemesiis-iis-rce.svg)
- [https://github.com/leetnooblet/nemesiis-pdq](https://github.com/leetnooblet/nemesiis-pdq) :  ![starts](https://img.shields.io/github/stars/leetnooblet/nemesiis-pdq.svg) ![forks](https://img.shields.io/github/forks/leetnooblet/nemesiis-pdq.svg)
- [https://github.com/abcssm/iis-triage](https://github.com/abcssm/iis-triage) :  ![starts](https://img.shields.io/github/stars/abcssm/iis-triage.svg) ![forks](https://img.shields.io/github/forks/abcssm/iis-triage.svg)
- [https://github.com/timsonner/nemesis-ir-tools](https://github.com/timsonner/nemesis-ir-tools) :  ![starts](https://img.shields.io/github/stars/timsonner/nemesis-ir-tools.svg) ![forks](https://img.shields.io/github/forks/timsonner/nemesis-ir-tools.svg)
- [https://github.com/spitefulFr0g/aminemesiis](https://github.com/spitefulFr0g/aminemesiis) :  ![starts](https://img.shields.io/github/stars/spitefulFr0g/aminemesiis.svg) ![forks](https://img.shields.io/github/forks/spitefulFr0g/aminemesiis.svg)
- [https://github.com/0xSebin/NemesIIS-PowerShell](https://github.com/0xSebin/NemesIIS-PowerShell) :  ![starts](https://img.shields.io/github/stars/0xSebin/NemesIIS-PowerShell.svg) ![forks](https://img.shields.io/github/forks/0xSebin/NemesIIS-PowerShell.svg)
- [https://github.com/christaylorcodes/NemesIIS-Response](https://github.com/christaylorcodes/NemesIIS-Response) :  ![starts](https://img.shields.io/github/stars/christaylorcodes/NemesIIS-Response.svg) ![forks](https://img.shields.io/github/forks/christaylorcodes/NemesIIS-Response.svg)
- [https://github.com/AustinTechnology/nemesiis-fleet-check](https://github.com/AustinTechnology/nemesiis-fleet-check) :  ![starts](https://img.shields.io/github/stars/AustinTechnology/nemesiis-fleet-check.svg) ![forks](https://img.shields.io/github/forks/AustinTechnology/nemesiis-fleet-check.svg)
- [https://github.com/OrnisLab/iis-advisories](https://github.com/OrnisLab/iis-advisories) :  ![starts](https://img.shields.io/github/stars/OrnisLab/iis-advisories.svg) ![forks](https://img.shields.io/github/forks/OrnisLab/iis-advisories.svg)
- [https://github.com/ga85134/nemesiis-scanner](https://github.com/ga85134/nemesiis-scanner) :  ![starts](https://img.shields.io/github/stars/ga85134/nemesiis-scanner.svg) ![forks](https://img.shields.io/github/forks/ga85134/nemesiis-scanner.svg)
- [https://github.com/peterschmidtdk/NemesIIS-Scan](https://github.com/peterschmidtdk/NemesIIS-Scan) :  ![starts](https://img.shields.io/github/stars/peterschmidtdk/NemesIIS-Scan.svg) ![forks](https://img.shields.io/github/forks/peterschmidtdk/NemesIIS-Scan.svg)
- [https://github.com/BlackArrowsDev/Security-Nemesiis-remediate](https://github.com/BlackArrowsDev/Security-Nemesiis-remediate) :  ![starts](https://img.shields.io/github/stars/BlackArrowsDev/Security-Nemesiis-remediate.svg) ![forks](https://img.shields.io/github/forks/BlackArrowsDev/Security-Nemesiis-remediate.svg)
- [https://github.com/mattm225/IIS_Security_Check](https://github.com/mattm225/IIS_Security_Check) :  ![starts](https://img.shields.io/github/stars/mattm225/IIS_Security_Check.svg) ![forks](https://img.shields.io/github/forks/mattm225/IIS_Security_Check.svg)
- [https://github.com/Ramikan/Nemesiis-exploit-code](https://github.com/Ramikan/Nemesiis-exploit-code) :  ![starts](https://img.shields.io/github/stars/Ramikan/Nemesiis-exploit-code.svg) ![forks](https://img.shields.io/github/forks/Ramikan/Nemesiis-exploit-code.svg)
- [https://github.com/Pandora401/CVE-2026-142748](https://github.com/Pandora401/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Pandora401/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Pandora401/CVE-2026-142748.svg)
- [https://github.com/R2600G/iis-dotnet-patch-verify](https://github.com/R2600G/iis-dotnet-patch-verify) :  ![starts](https://img.shields.io/github/stars/R2600G/iis-dotnet-patch-verify.svg) ![forks](https://img.shields.io/github/forks/R2600G/iis-dotnet-patch-verify.svg)
- [https://github.com/0xG10D/CVE-2026-142748](https://github.com/0xG10D/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/0xG10D/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/0xG10D/CVE-2026-142748.svg)
- [https://github.com/0xgh057r3c0n/CVE-2026-142748](https://github.com/0xgh057r3c0n/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/0xgh057r3c0n/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/0xgh057r3c0n/CVE-2026-142748.svg)
- [https://github.com/owais2003/iishell-CVE-2026-142748](https://github.com/owais2003/iishell-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/owais2003/iishell-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/owais2003/iishell-CVE-2026-142748.svg)
- [https://github.com/markmini1234/CVE-2026-142748-EXP](https://github.com/markmini1234/CVE-2026-142748-EXP) :  ![starts](https://img.shields.io/github/stars/markmini1234/CVE-2026-142748-EXP.svg) ![forks](https://img.shields.io/github/forks/markmini1234/CVE-2026-142748-EXP.svg)
- [https://github.com/imSoHot/cve-2026-142748-check](https://github.com/imSoHot/cve-2026-142748-check) :  ![starts](https://img.shields.io/github/stars/imSoHot/cve-2026-142748-check.svg) ![forks](https://img.shields.io/github/forks/imSoHot/cve-2026-142748-check.svg)
- [https://github.com/cyanitol/nemIISploit](https://github.com/cyanitol/nemIISploit) :  ![starts](https://img.shields.io/github/stars/cyanitol/nemIISploit.svg) ![forks](https://img.shields.io/github/forks/cyanitol/nemIISploit.svg)


## CVE-2026-142685
 The Essential Widgets plugin for WordPress is vulnerable to Privilege Escalation via Administrator Account Takeover in all versions up to, and including, 3.2.1 This is due to the `ew_tags_render_shortcode()` function in `includes/ew-block/blocks/ew-tags/index.php` copying the attacker-supplied `topic_count_scale_callback` shortcode attribute directly into the argument array passed to `wp_tag_cloud()` without any `function_exists()`, `is_callable()`, or allowlist check — a validation step that is present in the widget's own `update()` method in `class-ew-tags.php` but was omitted from the shortcode handler. WordPress core's `wp_generate_tag_cloud()` then executes `call_user_func($args['topic_count_scale_callback'], $tag-count)`, invoking any named PHP function with a taxonomy term's post count as the first integer argument. This makes it possible for unauthenticated attackers to supply `topic_count_scale_callback=wp_set_auth_cookie` and arrange for a taxonomy term whose count matches a target user's ID — such as user ID 1 for the default administrator — causing WordPress to mint and set valid authentication cookies for that account, granting the attacker full administrative access. Successful exploitation gives the attacker control of a distinct, already-privileged Administrator account; it does not promote the attacker's original account.

- [https://github.com/Nxploited/CVE-2026-142685](https://github.com/Nxploited/CVE-2026-142685) :  ![starts](https://img.shields.io/github/stars/Nxploited/CVE-2026-142685.svg) ![forks](https://img.shields.io/github/forks/Nxploited/CVE-2026-142685.svg)


## CVE-2026-142640
 The FireBox – WooCommerce Popup Builder, Exit Intent Popup, Email Optin & Cart Abandonment plugin for WordPress is vulnerable to Privilege Escalation via Administrator Account Takeover in all versions up to, and including, 3.1.17 This is due to the `[fboxNavigationMenu]` and `[firebox.navigationMenu]` shortcode handler, `Shortcodes::NavigationMenu()`, applying only `sanitize_text_field()` to the attacker-supplied `fallback_cb` attribute — which strips HTML tags but preserves bare WordPress function names — before passing the value directly to `wp_nav_menu()`, which invokes it via `call_user_func()` when no matching menu is found, with no capability check, allowlist, or callable validation applied at any point in the execution path. This makes it possible for unauthenticated attackers to gain control of an Administrator-level account by supplying arbitrary WordPress function names such as `wp_maybe_auto_update` or `edit_user` as the `fallback_cb` attribute value and chaining multiple shortcode invocations to load privileged administrative functions and modify account credentials. Exploitation requires `do_shortcode()` to process attacker-supplied text, which WordPress core does wherever it renders the core Search block: the search term is written into the block's markup before shortcodes in that markup are processed. Successful exploitation gives the attacker control of a distinct, already-privileged Administrator account; it does not promote the attacker's original account. Exploitation by unauthenticated attackers requires that the core Search block is displayed in a widget area (one of the default widgets on classic themes) or in post or page content. Where no such Search block is displayed, the vulnerability requires attackers with contributor-level access and above, who can place the shortcode in a post.

- [https://github.com/Nxploited/CVE-2026-142640](https://github.com/Nxploited/CVE-2026-142640) :  ![starts](https://img.shields.io/github/stars/Nxploited/CVE-2026-142640.svg) ![forks](https://img.shields.io/github/forks/Nxploited/CVE-2026-142640.svg)


## CVE-2026-142383
 An improper limitation of a pathname to a restricted directory ('path traversal') vulnerability in Fortinet FortiWeb 8.0.2 through 8.0.5, FortiWeb 7.6.5 through 7.6.9, FortiWeb 7.4.10 through 7.4.12, FortiWeb 7.2.12 may allow a remote unauthenticated attacker to bypass the authentication and execute any requests as an administrator.

- [https://github.com/hashgraph-online/cve-2026-142383-fortiweb-auth-bypass](https://github.com/hashgraph-online/cve-2026-142383-fortiweb-auth-bypass) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-142383-fortiweb-auth-bypass.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-142383-fortiweb-auth-bypass.svg)


## CVE-2026-141110
This issue affects NetScaler SVM: before 14.1-73.64 and before 13.1-64.43.

- [https://github.com/hashgraph-online/cve-2026-141110-netscaler-svm-auth-bypass](https://github.com/hashgraph-online/cve-2026-141110-netscaler-svm-auth-bypass) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-141110-netscaler-svm-auth-bypass.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-141110-netscaler-svm-auth-bypass.svg)


## CVE-2026-140097
 Vite is a frontend tooling framework for JavaScript. From 4.0.0 until 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7 in Vite, and prior to 1.5.1 in vite-plus, a network-exposed development server embeds request-derived module identifiers from the __vite-browser-external:suffix and __vite-optional-peer-dep:suffix virtual modules into trusted generated JavaScript without escaping. A remote unauthenticated attacker can inject an import that adds an outside file to the server.fs module allow list and can reach server-side evaluation through new Worker or import.meta.glob processing, allowing disclosure of local files and arbitrary code execution in the development-server process. This issue is fixed in Vite 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7, and in vite-plus 1.5.1.

- [https://github.com/foxcornlab/vite-scanner](https://github.com/foxcornlab/vite-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/vite-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/vite-scanner.svg)
- [https://github.com/hashgraph-online/cve-2026-140097-vite-dev-server-rce](https://github.com/hashgraph-online/cve-2026-140097-vite-dev-server-rce) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-140097-vite-dev-server-rce.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-140097-vite-dev-server-rce.svg)


## CVE-2026-139281
other offset variables in this path.

- [https://github.com/muba76ma/cve-2026-139281-linux-ipv6-firewall-bypass](https://github.com/muba76ma/cve-2026-139281-linux-ipv6-firewall-bypass) :  ![starts](https://img.shields.io/github/stars/muba76ma/cve-2026-139281-linux-ipv6-firewall-bypass.svg) ![forks](https://img.shields.io/github/forks/muba76ma/cve-2026-139281-linux-ipv6-firewall-bypass.svg)


## CVE-2026-137827
Users are recommended to upgrade to version 2.4.72, which fixes this issue.

- [https://github.com/superslop/CVE-2026-137827](https://github.com/superslop/CVE-2026-137827) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-137827.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-137827.svg)
- [https://github.com/hashgraph-online/cve-2026-137827-apache-http-server-2472-fixes](https://github.com/hashgraph-online/cve-2026-137827-apache-http-server-2472-fixes) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-137827-apache-http-server-2472-fixes.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-137827-apache-http-server-2472-fixes.svg)


## CVE-2026-133995
The specific flaw exists within the processing of MCP tool schemas. The issue results from the lack of proper validation of a user-supplied schema before using it to generate code. An attacker can leverage this vulnerability to execute code in the context of the service account. Was ZDI-CAN-31292.

- [https://github.com/hashgraph-online/lm-studio-mcp-rce](https://github.com/hashgraph-online/lm-studio-mcp-rce) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/lm-studio-mcp-rce.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/lm-studio-mcp-rce.svg)


## CVE-2026-133326
 fastify is a fast and low overhead web framework for Node.js. In versions 5.0.0 through 5.12.8, when an async hook rejects a request by sending a response, such as an authentication hook returning a 401, and a later async hook that performs I/O still holds the response, fastify treats the reply as sent as soon as the client disconnects, even though nothing was written, and continues the request lifecycle so the protected route handler runs. An unauthenticated attacker can make a protected handler perform its side effects, such as deleting or writing data, by sending a request and closing the connection immediately, without receiving any response. The end-of-life 4.x line is also affected and does not receive a fix. The issue is fixed in fastify 5.12.9, and users should upgrade to 5.12.9 or later. As a workaround, avoid async onSend or preSerialization hooks and other I/O that hold the response on routes guarded by an async authentication hook, or re-check the authorization decision inside the route handler.

- [https://github.com/hashgraph-online/cve-2026-133326-fastify-disconnect-auth-bypass](https://github.com/hashgraph-online/cve-2026-133326-fastify-disconnect-auth-bypass) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-133326-fastify-disconnect-auth-bypass.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-133326-fastify-disconnect-auth-bypass.svg)


## CVE-2026-125812
 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') vulnerability in WP Media WP Rocket wp-rocket allows Path Traversal.This issue affects WP Rocket: from n/a before 3.24.2.

- [https://github.com/hashgraph-online/cve-2026-125812-wp-rocket-rce](https://github.com/hashgraph-online/cve-2026-125812-wp-rocket-rce) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-125812-wp-rocket-rce.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-125812-wp-rocket-rce.svg)


## CVE-2026-125690
exploitation.

- [https://github.com/hashgraph-online/cve-2026-125690-teamviewer-rce](https://github.com/hashgraph-online/cve-2026-125690-teamviewer-rce) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-125690-teamviewer-rce.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-125690-teamviewer-rce.svg)
- [https://github.com/BLuef0x27/teamviewer-RCE](https://github.com/BLuef0x27/teamviewer-RCE) :  ![starts](https://img.shields.io/github/stars/BLuef0x27/teamviewer-RCE.svg) ![forks](https://img.shields.io/github/forks/BLuef0x27/teamviewer-RCE.svg)


## CVE-2026-124194
 Product ui does not warn user of unsafe actions in Microsoft Office Outlook allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/zyntechnologies/cve-2026-124194-outlook-ntlm-hash-leak](https://github.com/zyntechnologies/cve-2026-124194-outlook-ntlm-hash-leak) :  ![starts](https://img.shields.io/github/stars/zyntechnologies/cve-2026-124194-outlook-ntlm-hash-leak.svg) ![forks](https://img.shields.io/github/forks/zyntechnologies/cve-2026-124194-outlook-ntlm-hash-leak.svg)


## CVE-2026-124095
 Improper access control in Windows DNS allows an authorized attacker to perform spoofing over a network.

- [https://github.com/overgrowncarrot1/ADIDNS-NS-Delegation-Injection-CVE-2026-124095](https://github.com/overgrowncarrot1/ADIDNS-NS-Delegation-Injection-CVE-2026-124095) :  ![starts](https://img.shields.io/github/stars/overgrowncarrot1/ADIDNS-NS-Delegation-Injection-CVE-2026-124095.svg) ![forks](https://img.shields.io/github/forks/overgrowncarrot1/ADIDNS-NS-Delegation-Injection-CVE-2026-124095.svg)


## CVE-2026-123158
 sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be a password hash). For some configurations of accounts, any password between 256 and 1024 characters succeeds. An example of a platform using musl libc without PAM is Alpine Linux.

- [https://github.com/PatyManuCryBone/CVE-2026-123158-SSHole](https://github.com/PatyManuCryBone/CVE-2026-123158-SSHole) :  ![starts](https://img.shields.io/github/stars/PatyManuCryBone/CVE-2026-123158-SSHole.svg) ![forks](https://img.shields.io/github/forks/PatyManuCryBone/CVE-2026-123158-SSHole.svg)


## CVE-2026-123007
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/oflavioc/nginx2root](https://github.com/oflavioc/nginx2root) :  ![starts](https://img.shields.io/github/stars/oflavioc/nginx2root.svg) ![forks](https://img.shields.io/github/forks/oflavioc/nginx2root.svg)


## CVE-2026-120972
 A **missing check** of the session user during SMB reauthentication has been found in the smbd_smb2_reauth_generic_return() function in smb2_sesssetup.c of the SMB file server in the **Samba** package. This occurs because reauthentication keeps the session the first client opened and assigns that session to the user from the new login. A network attacker can open an anonymous session on the file server without an account. The victim has to connect to an SMB or HTTP server that the attacker controls. While that connection is still in progress, the attacker forwards the victim's NTLM login to the file server and submits it as a reauthentication of the session the attacker already opened, without learning the victim's password. The attacker can also do this with Kerberos login that the victim's client produces for this file server, and the attacker can submit that login in the same reauthentication. The server then treats the session as the victim, including when the victim is an administrator. The attacker can read, change, create, and delete that victim's files. When the attacker has victim's domain administrator login, the attacker can also disconnect the other clients of the file server. Those clients can connect again. The attacker cannot stop the file server.

- [https://github.com/hashgraph-online/cve-2026-120972-samba-session-reauthentication](https://github.com/hashgraph-online/cve-2026-120972-samba-session-reauthentication) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-120972-samba-session-reauthentication.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-120972-samba-session-reauthentication.svg)


## CVE-2026-119948
 Stack-based buffer overflow in Windows Active Directory allows an authorized attacker to execute code over a network.

- [https://github.com/1337or420/cve-2026-119948-windows-ad-rce](https://github.com/1337or420/cve-2026-119948-windows-ad-rce) :  ![starts](https://img.shields.io/github/stars/1337or420/cve-2026-119948-windows-ad-rce.svg) ![forks](https://img.shields.io/github/forks/1337or420/cve-2026-119948-windows-ad-rce.svg)


## CVE-2026-111760
 Git is a fast, scalable, distributed revision control system with an unusually rich command set that provides both high-level operations and full access to internals. Prior to 2.50.2, 2.51.3, 2.52.1, 2.53.1, 2.54.1, 2.55.1, and 2.56.1, an attacker-controlled repository hosted by the attacker rather than on a normal forge site can exploit git clone --recurse-submodules by causing Git to overwrite a submodule gitfile with a symbolic link. The symbolic link can point to a directory containing attacker-controlled Git configuration or hooks, allowing those hooks or configuration to execute code on the cloning user's system. The issue requires the recursive-submodule option, and users should avoid cloning repositories from untrusted sources. This issue is fixed in versions 2.50.2, 2.51.3, 2.52.1, 2.53.1, 2.54.1, 2.55.1, and 2.56.1.

- [https://github.com/mxxnknght/cve-2026-111760-git-submodule-symlink-rce](https://github.com/mxxnknght/cve-2026-111760-git-submodule-symlink-rce) :  ![starts](https://img.shields.io/github/stars/mxxnknght/cve-2026-111760-git-submodule-symlink-rce.svg) ![forks](https://img.shields.io/github/forks/mxxnknght/cve-2026-111760-git-submodule-symlink-rce.svg)


## CVE-2026-111497
Users need to update any Brotli libraries or binaries between 1.0.3 through 1.2.0 to the latest available version: 1.0.10 or 1.1.1 or 1.2.1.

- [https://github.com/lesterlam/node2shell](https://github.com/lesterlam/node2shell) :  ![starts](https://img.shields.io/github/stars/lesterlam/node2shell.svg) ![forks](https://img.shields.io/github/forks/lesterlam/node2shell.svg)
- [https://github.com/sakai-sktech/brotli-check](https://github.com/sakai-sktech/brotli-check) :  ![starts](https://img.shields.io/github/stars/sakai-sktech/brotli-check.svg) ![forks](https://img.shields.io/github/forks/sakai-sktech/brotli-check.svg)


## CVE-2026-111182
Unfixed in upstream orjson as of 3.13.0. We are not aware of evidence of exploitation in the wild.

- [https://github.com/hashgraph-online/orjson-unpatched-rce](https://github.com/hashgraph-online/orjson-unpatched-rce) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/orjson-unpatched-rce.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/orjson-unpatched-rce.svg)


## CVE-2026-109379
 Cockpit CMS 2.14.1 contains an observable timing discrepancy vulnerability that allows unauthenticated attackers to enumerate accounts due to an incomplete timing fix in /auth/check. Attackers can post login attempts and measure response times, since existing accounts incur two bcrypt operations versus one, revealing valid usernames and email addresses.

- [https://github.com/nicolasdeleville-netizen/CVE-2026-109379-PoC](https://github.com/nicolasdeleville-netizen/CVE-2026-109379-PoC) :  ![starts](https://img.shields.io/github/stars/nicolasdeleville-netizen/CVE-2026-109379-PoC.svg) ![forks](https://img.shields.io/github/forks/nicolasdeleville-netizen/CVE-2026-109379-PoC.svg)


## CVE-2026-107508
 The Ultimate Multisite  WordPress plugin before 2.17.2 does not validate a user-supplied value used to select a file to include, allowing unauthenticated attackers to include and read arbitrary local files, including the WordPress configuration file.

- [https://github.com/Makr0x111/CVE-2026-107508-nuclei-template](https://github.com/Makr0x111/CVE-2026-107508-nuclei-template) :  ![starts](https://img.shields.io/github/stars/Makr0x111/CVE-2026-107508-nuclei-template.svg) ![forks](https://img.shields.io/github/forks/Makr0x111/CVE-2026-107508-nuclei-template.svg)


## CVE-2026-105697
 Langflow is a tool for building and deploying AI-powered agents and workflows. Before Langflow 1.10.3, the MCP stdio transport launched whatever command / args a user put in an MCP server configuration, with no allowlist and (before 1.10.3) wrapped in bash -c "exec {command} ...". Any user able to reach the MCP server settings ("Settings → MCP Servers → Add MCP Server", POST/PATCH /api/v2/mcp/servers/{server_name}) or to build a flow with the MCP Tools component could add a "server" whose command is an arbitrary OS command (touch, rm -rf, a reverse shell, ...). The command runs on the Langflow host as the Langflow process user as soon as Langflow tries to connect to the server (listing servers, loading tools, running the flow) — even when the UI then reports that the stdio server failed to start. With the default LANGFLOW_AUTO_LOGIN=true, GET /api/v1/auto_login hands out a token without credentials, so on an exposed instance running the default configuration this is reachable without an account. AUTO_LOGIN is documented as a development-only setting; with it disabled, any authenticated (non-admin) user can exploit it. This issue is fixed in Langflow 1.10.3, langflow-base 0.10.3, and lfx 1.10.3.

- [https://github.com/PersiaF04/hacktheheck-cve-2026-105697](https://github.com/PersiaF04/hacktheheck-cve-2026-105697) :  ![starts](https://img.shields.io/github/stars/PersiaF04/hacktheheck-cve-2026-105697.svg) ![forks](https://img.shields.io/github/forks/PersiaF04/hacktheheck-cve-2026-105697.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit) :  ![starts](https://img.shields.io/github/stars/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit.svg) ![forks](https://img.shields.io/github/forks/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit.svg)
- [https://github.com/axoncs/IIS2heal](https://github.com/axoncs/IIS2heal) :  ![starts](https://img.shields.io/github/stars/axoncs/IIS2heal.svg) ![forks](https://img.shields.io/github/forks/axoncs/IIS2heal.svg)
- [https://github.com/dinosn/CVE-2026-105519](https://github.com/dinosn/CVE-2026-105519) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-105519.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-105519.svg)
- [https://github.com/cve-2026-105519/cve-2026-105519](https://github.com/cve-2026-105519/cve-2026-105519) :  ![starts](https://img.shields.io/github/stars/cve-2026-105519/cve-2026-105519.svg) ![forks](https://img.shields.io/github/forks/cve-2026-105519/cve-2026-105519.svg)
- [https://github.com/hasankokk/NemesIISGuard](https://github.com/hasankokk/NemesIISGuard) :  ![starts](https://img.shields.io/github/stars/hasankokk/NemesIISGuard.svg) ![forks](https://img.shields.io/github/forks/hasankokk/NemesIISGuard.svg)
- [https://github.com/cyberok-org/CVE-2026-105519](https://github.com/cyberok-org/CVE-2026-105519) :  ![starts](https://img.shields.io/github/stars/cyberok-org/CVE-2026-105519.svg) ![forks](https://img.shields.io/github/forks/cyberok-org/CVE-2026-105519.svg)
- [https://github.com/scadastrangelove/CVE-2026-105519](https://github.com/scadastrangelove/CVE-2026-105519) :  ![starts](https://img.shields.io/github/stars/scadastrangelove/CVE-2026-105519.svg) ![forks](https://img.shields.io/github/forks/scadastrangelove/CVE-2026-105519.svg)
- [https://github.com/mrmkollab/Test-CVE-2026-105519](https://github.com/mrmkollab/Test-CVE-2026-105519) :  ![starts](https://img.shields.io/github/stars/mrmkollab/Test-CVE-2026-105519.svg) ![forks](https://img.shields.io/github/forks/mrmkollab/Test-CVE-2026-105519.svg)
- [https://github.com/MrMusaaa/cve-2026-105519-recon](https://github.com/MrMusaaa/cve-2026-105519-recon) :  ![starts](https://img.shields.io/github/stars/MrMusaaa/cve-2026-105519-recon.svg) ![forks](https://img.shields.io/github/forks/MrMusaaa/cve-2026-105519-recon.svg)
- [https://github.com/rafaelscheel/CVE-2026-105519-checker](https://github.com/rafaelscheel/CVE-2026-105519-checker) :  ![starts](https://img.shields.io/github/stars/rafaelscheel/CVE-2026-105519-checker.svg) ![forks](https://img.shields.io/github/forks/rafaelscheel/CVE-2026-105519-checker.svg)
- [https://github.com/valystrum/Valystrum-CVE-2026-105519-Hunt](https://github.com/valystrum/Valystrum-CVE-2026-105519-Hunt) :  ![starts](https://img.shields.io/github/stars/valystrum/Valystrum-CVE-2026-105519-Hunt.svg) ![forks](https://img.shields.io/github/forks/valystrum/Valystrum-CVE-2026-105519-Hunt.svg)
- [https://github.com/grupooruss/Division81-CVE-2026-105519-IIS](https://github.com/grupooruss/Division81-CVE-2026-105519-IIS) :  ![starts](https://img.shields.io/github/stars/grupooruss/Division81-CVE-2026-105519-IIS.svg) ![forks](https://img.shields.io/github/forks/grupooruss/Division81-CVE-2026-105519-IIS.svg)
- [https://github.com/hashgraph-online/cve-2026-105519-iis-forms-auth-bypass](https://github.com/hashgraph-online/cve-2026-105519-iis-forms-auth-bypass) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-105519-iis-forms-auth-bypass.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-105519-iis-forms-auth-bypass.svg)
- [https://github.com/alperenkesk/CVE-2026-105519-CVE-2026-142748-Vulnerability-Check](https://github.com/alperenkesk/CVE-2026-105519-CVE-2026-142748-Vulnerability-Check) :  ![starts](https://img.shields.io/github/stars/alperenkesk/CVE-2026-105519-CVE-2026-142748-Vulnerability-Check.svg) ![forks](https://img.shields.io/github/forks/alperenkesk/CVE-2026-105519-CVE-2026-142748-Vulnerability-Check.svg)
- [https://github.com/bilkil53/DotNet_Zafiyetleri_2026](https://github.com/bilkil53/DotNet_Zafiyetleri_2026) :  ![starts](https://img.shields.io/github/stars/bilkil53/DotNet_Zafiyetleri_2026.svg) ![forks](https://img.shields.io/github/forks/bilkil53/DotNet_Zafiyetleri_2026.svg)
- [https://github.com/Salehswt/Hunt-NemesIISBleedPass](https://github.com/Salehswt/Hunt-NemesIISBleedPass) :  ![starts](https://img.shields.io/github/stars/Salehswt/Hunt-NemesIISBleedPass.svg) ![forks](https://img.shields.io/github/forks/Salehswt/Hunt-NemesIISBleedPass.svg)
- [https://github.com/covertswarmlabs/IIS-Vuln-Patch-Check](https://github.com/covertswarmlabs/IIS-Vuln-Patch-Check) :  ![starts](https://img.shields.io/github/stars/covertswarmlabs/IIS-Vuln-Patch-Check.svg) ![forks](https://img.shields.io/github/forks/covertswarmlabs/IIS-Vuln-Patch-Check.svg)
- [https://github.com/orjanj/NemesIIS_threat_hunter](https://github.com/orjanj/NemesIIS_threat_hunter) :  ![starts](https://img.shields.io/github/stars/orjanj/NemesIIS_threat_hunter.svg) ![forks](https://img.shields.io/github/forks/orjanj/NemesIIS_threat_hunter.svg)
- [https://github.com/secuvera/security-tools](https://github.com/secuvera/security-tools) :  ![starts](https://img.shields.io/github/stars/secuvera/security-tools.svg) ![forks](https://img.shields.io/github/forks/secuvera/security-tools.svg)


## CVE-2026-102878
 mcp-chrome-bridge through 1.0.31 contains an origin validation error in the native-server HTTP API that allows attackers to bypass CORS restrictions. Attackers can craft malicious web pages that make cross-origin requests to the local server and invoke browser automation tools including script execution, page content reading, and screenshot capture.

- [https://github.com/1234567Yang/mcp-chrome-oneclick-RCE](https://github.com/1234567Yang/mcp-chrome-oneclick-RCE) :  ![starts](https://img.shields.io/github/stars/1234567Yang/mcp-chrome-oneclick-RCE.svg) ![forks](https://img.shields.io/github/forks/1234567Yang/mcp-chrome-oneclick-RCE.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/imeiplus/s948_poc_draft-2026-99491](https://github.com/imeiplus/s948_poc_draft-2026-99491) :  ![starts](https://img.shields.io/github/stars/imeiplus/s948_poc_draft-2026-99491.svg) ![forks](https://img.shields.io/github/forks/imeiplus/s948_poc_draft-2026-99491.svg)


## CVE-2026-99490
   the latter remains a pre-existing issue).

- [https://github.com/mlc727/CVE-2026-99490](https://github.com/mlc727/CVE-2026-99490) :  ![starts](https://img.shields.io/github/stars/mlc727/CVE-2026-99490.svg) ![forks](https://img.shields.io/github/forks/mlc727/CVE-2026-99490.svg)


## CVE-2026-98432
will be addressed in a separate patch.

- [https://github.com/vanpersiexp/cve-2026-98432-linux-tcp-uaf](https://github.com/vanpersiexp/cve-2026-98432-linux-tcp-uaf) :  ![starts](https://img.shields.io/github/stars/vanpersiexp/cve-2026-98432-linux-tcp-uaf.svg) ![forks](https://img.shields.io/github/forks/vanpersiexp/cve-2026-98432-linux-tcp-uaf.svg)


## CVE-2026-97034
 When using GCC, building a malicious package that uses cgo could cause arbitrary command execution at link time via untrusted GCC spec files ("specs" or "*.spec"). When linking with "-fopenmp", "-fopenacc", or "-fsanitize=" in "#cgo LDFLAGS", GCC's built-in link spec evaluates "%:include(libgomp.spec)" or "%:include(libsanitizer.spec)" and searches for spec files in "-L" and sysroot directories (including subdirectories and multilib sibling directories such as "../lib64"), as well as the working directory when "-fopenmp" or "-fopenacc" is used or when "-fsanitize=" is combined with "-static" or "-static-lib*". The go command now rejects "-L", "-isysroot", and "-Wl,-syslibroot" directories (and the working and package directories when applicable) that contain GCC spec files, and disallows "@" and "-" prefixes in "-fsanitize=" compiler flag values.

- [https://github.com/cla7aye15I4nd/gcc-vuln](https://github.com/cla7aye15I4nd/gcc-vuln) :  ![starts](https://img.shields.io/github/stars/cla7aye15I4nd/gcc-vuln.svg) ![forks](https://img.shields.io/github/forks/cla7aye15I4nd/gcc-vuln.svg)


## CVE-2026-96222
 Improper certificate validation in Active Directory Federation Services (AD FS) allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/hashgraph-online/cve-2026-96222-ad-fs-certificate-trust](https://github.com/hashgraph-online/cve-2026-96222-ad-fs-certificate-trust) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-96222-ad-fs-certificate-trust.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-96222-ad-fs-certificate-trust.svg)


## CVE-2026-95858
 CircleCI MCP Server enables MCP-compatible clients to interact with CircleCI. From 0.16.1 until 0.19.2, the remote transport can run with REQUIRE_REQUEST_TOKEN=false while MCP_BIND_HOST selects a non-loopback interface, and its Host and Origin checks do not authenticate non-browser clients because those clients control the headers. A network-adjacent unauthenticated caller can invoke the /mcp tools with the server-held organization Personal API Token, including submitting arbitrary pipeline configuration, resulting in code execution in the organization CI environment with access to CI secrets and OIDC identity. This issue is fixed in version 0.19.2.

- [https://github.com/googlesky/CVE-2026-95858](https://github.com/googlesky/CVE-2026-95858) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-95858.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-95858.svg)


## CVE-2026-95856
 CircleCI MCP Server enables MCP-compatible clients to interact with CircleCI. Prior to 0.16.1, the run_evaluation_tests tool accepts promptFiles[].fileName as an unconstrained string and interpolates it without quoting into shell commands in a generated CircleCI pipeline configuration. In documented shared-token remote deployments, affected versions require no authentication when REQUIRE_REQUEST_TOKEN is unset, so an unauthenticated network caller can inject commands that execute in the CircleCI job under CIRCLE_TOKEN and can access context or environment secrets; authenticated callers can reach the same sink through other transports. This issue is fixed in version 0.16.1.

- [https://github.com/hashgraph-online/cve-2026-95856-circleci-mcp-server-command-injection](https://github.com/hashgraph-online/cve-2026-95856-circleci-mcp-server-command-injection) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-95856-circleci-mcp-server-command-injection.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-95856-circleci-mcp-server-command-injection.svg)


## CVE-2026-95675
 D-Link DAP-1360 firmware version 6.14 and earlier contains an unauthenticated remote code execution vulnerability that allows remote attackers to execute arbitrary commands as root by sending crafted requests to the device's web management interface without valid credentials. Attackers can fully compromise the device to persistently modify its configuration and use it as a pivot point into the local network.

- [https://github.com/H1kBai/d6fault__cve-2026-95675](https://github.com/H1kBai/d6fault__cve-2026-95675) :  ![starts](https://img.shields.io/github/stars/H1kBai/d6fault__cve-2026-95675.svg) ![forks](https://img.shields.io/github/forks/H1kBai/d6fault__cve-2026-95675.svg)


## CVE-2026-94182
 A weak authentication vulnerability exists in PaperCut NG/MF’s XML-RPC system. Under some circumstances an attacker can obtain a valid token which may then be used to abuse restricted functionality.

- [https://github.com/hashgraph-online/cve-2026-94182-papercut-release-station-token](https://github.com/hashgraph-online/cve-2026-94182-papercut-release-station-token) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-94182-papercut-release-station-token.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-94182-papercut-release-station-token.svg)


## CVE-2026-92154
 F´ (F Prime) is a framework that enables development and deployment of spaceflight and other embedded software applications. Prior to 4.2.0, Svc::FileUplink handleDataPacket offset and size validation is vulnerable because the component checks byteOffset plus dataSize with wrapping U32 arithmetic and then seeks to the large attacker-controlled offset before writing. When a file-uplink DATA packet supplies a byteOffset and dataSize whose unsigned sum wraps below the declared file size, data can be written beyond the declared upload size, causing file integrity loss and potentially large sparse-file growth or resource exhaustion. This issue is fixed in version 4.2.0.

- [https://github.com/0xmrma/CVE-2026-92154](https://github.com/0xmrma/CVE-2026-92154) :  ![starts](https://img.shields.io/github/stars/0xmrma/CVE-2026-92154.svg) ![forks](https://img.shields.io/github/forks/0xmrma/CVE-2026-92154.svg)


## CVE-2026-92153
 F´ (F Prime) is a framework that enables development and deployment of spaceflight and other embedded software applications. Prior to 4.3.0, Svc::FileUplink handling of Fw::FilePacket::StartPacket destination paths FileUplink copies the packet-controlled destinationPath and opens it for writing without canonicalization or confinement to an upload directory. When a peer able to send file-uplink packets supplies an absolute, traversing, or otherwise attacker-selected writable destination path, files can be created or overwritten at attacker-selected writable filesystem locations, affecting integrity and potentially availability. This issue is fixed in version 4.3.0.

- [https://github.com/0xmrma/CVE-2026-92153](https://github.com/0xmrma/CVE-2026-92153) :  ![starts](https://img.shields.io/github/stars/0xmrma/CVE-2026-92153.svg) ![forks](https://img.shields.io/github/forks/0xmrma/CVE-2026-92153.svg)


## CVE-2026-84612
 An authorization issue was addressed with improved access control. This issue is fixed in iOS 26.7 and iPadOS 26.7, iOS 27 and iPadOS 27, macOS Golden Gate 27, macOS Sequoia 15.8, macOS Tahoe 26.7, tvOS 27, visionOS 27, watchOS 27. An app may be able to read persistent device identifiers.

- [https://github.com/Leeksov/ios-devicecheck-research](https://github.com/Leeksov/ios-devicecheck-research) :  ![starts](https://img.shields.io/github/stars/Leeksov/ios-devicecheck-research.svg) ![forks](https://img.shields.io/github/forks/Leeksov/ios-devicecheck-research.svg)


## CVE-2026-77402
 Spiral Framework is a PHP framework. Prior to 3.13.1 and 3.17.1, the HTTP session component accepts an attacker-controlled sid cookie because Spiral\Session\Session::validID() compares the preg_match() result with !== false, accepting both a match and a non-match. Spiral\Session\Handler\FileHandler::getFilename() concatenates the chosen ID into a file path without containment. In the default HTTP stack, sid is passed through verbatim and excluded from cookie encryption, so an unauthenticated request can write serialized $_SESSION data and create missing parent directories outside runtime/session using path separators and parent-directory segments. The arbitrary file write does not require application cooperation. If an application stores attacker-influenced values in the session, part of the written contents is attacker-controlled; writing a .php file into a served directory or a location later included as PHP can then lead to remote code execution. Full attacker choice of session IDs also enables session fixation. This issue is fixed in 3.13.1 and 3.17.1.

- [https://github.com/googlesky/CVE-2026-77402](https://github.com/googlesky/CVE-2026-77402) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-77402.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-77402.svg)


## CVE-2026-67532
 FrontMCP is a TypeScript-first framework for the Model Context Protocol. Prior to 1.5.4, verifyTransparentToken() in libs/auth/src/jwks/jwks.service.ts decoded the unverified JWT iss claim and appended it to the allowed issuers passed to jwtVerify, making issuer validation accept any claim on a token signed by a configured JWKS key. session:verify in libs/sdk/src/auth/flows/session.verify.flow.ts accepted successful transparent-mode verification, and the transparent-mode flow did not validate JWT aud. This allowed a token issued for another service using the same identity-provider key material to be replayed against the target service. A low-privileged holder of such a token could authenticate to protected MCP or HTTP routes and access resources or perform actions exposed by the affected server without the intended issuer or service audience. The issuer flaw is in @frontmcp/auth and the audience enforcement flaw is in @frontmcp/sdk. This issue is fixed in version 1.5.4.

- [https://github.com/hashgraph-online/frontmcp-67532-jwt-bypass](https://github.com/hashgraph-online/frontmcp-67532-jwt-bypass) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/frontmcp-67532-jwt-bypass.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/frontmcp-67532-jwt-bypass.svg)


## CVE-2026-56164
 Missing authentication for critical function in Microsoft Office SharePoint allows an unauthorized attacker to elevate privileges over a network.

- [https://github.com/hashgraph-online/plume-castle-flashhill-netscaler-bootkit](https://github.com/hashgraph-online/plume-castle-flashhill-netscaler-bootkit) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/plume-castle-flashhill-netscaler-bootkit.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/plume-castle-flashhill-netscaler-bootkit.svg)


## CVE-2026-55756
 Aerospike Database Server is a flash-optimized, in-memory NoSQL database. From 3.1.3 until 5.7.0.32, 7.1.0.25, 7.2.0.19, 8.0.0.17, and 8.1.2.2, create_state() and validate() in modules/mod-lua/src/main/mod_lua.c call luaL_openlibs() without applying a sandbox, leaving the os, io, debug, code-loading, and package.loadlib capabilities available to uploaded Lua user-defined functions. An attacker can upload a script through the udf-put info-protocol command and execute operating system commands either during validation through top-level statements or when the function is invoked on a record. The commands run as the asd process user, which is root in official Docker images; Community Edition requires no authentication, while Enterprise Edition requires PERM_UDF_ADMIN. This issue is fixed in versions 5.7.0.32, 7.1.0.25, 7.2.0.19, 8.0.0.17, and 8.1.2.2.

- [https://github.com/hashgraph-online/cve-2026-55756-aerospike-udf-rce](https://github.com/hashgraph-online/cve-2026-55756-aerospike-udf-rce) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-55756-aerospike-udf-rce.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-55756-aerospike-udf-rce.svg)


## CVE-2026-52910
---truncated---

- [https://github.com/seguridadentrerios/CVE-2026-52910](https://github.com/seguridadentrerios/CVE-2026-52910) :  ![starts](https://img.shields.io/github/stars/seguridadentrerios/CVE-2026-52910.svg) ![forks](https://img.shields.io/github/forks/seguridadentrerios/CVE-2026-52910.svg)
- [https://github.com/hashgraph-online/cve-2026-52910-linux-kernel-kev](https://github.com/hashgraph-online/cve-2026-52910-linux-kernel-kev) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-52910-linux-kernel-kev.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-52910-linux-kernel-kev.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/YUE546/IQOO-neo7-ghostlock-43499](https://github.com/YUE546/IQOO-neo7-ghostlock-43499) :  ![starts](https://img.shields.io/github/stars/YUE546/IQOO-neo7-ghostlock-43499.svg) ![forks](https://img.shields.io/github/forks/YUE546/IQOO-neo7-ghostlock-43499.svg)


## CVE-2026-43284
destination-frag path or fall back to skb_cow_data().

- [https://github.com/strobilevitellus470/DFRoot-Samsung](https://github.com/strobilevitellus470/DFRoot-Samsung) :  ![starts](https://img.shields.io/github/stars/strobilevitellus470/DFRoot-Samsung.svg) ![forks](https://img.shields.io/github/forks/strobilevitellus470/DFRoot-Samsung.svg)


## CVE-2026-35273
 Vulnerability in the PeopleSoft Enterprise PeopleTools product of Oracle PeopleSoft (component: Updates Environment Management). Supported versions that are affected are 8.61 and 8.62. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTP to compromise PeopleSoft Enterprise PeopleTools. Successful attacks of this vulnerability can result in takeover of PeopleSoft Enterprise PeopleTools. CVSS 3.1 Base Score 9.8 (Confidentiality, Integrity and Availability impacts). CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/hashgraph-online/cve-2026-35273-fbijobs-peoplesoft-restore](https://github.com/hashgraph-online/cve-2026-35273-fbijobs-peoplesoft-restore) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-35273-fbijobs-peoplesoft-restore.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-35273-fbijobs-peoplesoft-restore.svg)


## CVE-2026-15005
 The Loco Translate plugin for WordPress is vulnerable to Cross-Site Request Forgery in all versions up to, and including, 2.8.5. This is due to missing or incorrect nonce validation on the execTemplate function. This makes it possible for unauthenticated attackers to execute arbitrary PHP code on the server by supplying a php://filter stream wrapper URI as the 'template' parameter, which bypasses path validation and is passed directly to the include sink in execTemplate() via a forged request granted they can trick a site administrator into performing an action such as clicking on a link.

- [https://github.com/BlackIce417/CVE-2026-150059](https://github.com/BlackIce417/CVE-2026-150059) :  ![starts](https://img.shields.io/github/stars/BlackIce417/CVE-2026-150059.svg) ![forks](https://img.shields.io/github/forks/BlackIce417/CVE-2026-150059.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/MorphingYU/CVE-2026-109619](https://github.com/MorphingYU/CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/MorphingYU/CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/MorphingYU/CVE-2026-109619.svg)


## CVE-2026-9518
 A vulnerability was identified in hemant6488 CodeIgniter-StudentManagementSystem. The impacted element is the function addStudent of the file view_students.php of the component Students Controller. The manipulation of the argument Name leads to cross site scripting. The attack is possible to be carried out remotely. The exploit is publicly available and might be used. This product adopts a rolling release strategy to maintain continuous delivery. Therefore, version details for affected or updated releases cannot be specified. The project was informed of the problem early through an issue report but has not responded yet.

- [https://github.com/levi-5002/wavlink-cve-2026-95181](https://github.com/levi-5002/wavlink-cve-2026-95181) :  ![starts](https://img.shields.io/github/stars/levi-5002/wavlink-cve-2026-95181.svg) ![forks](https://img.shields.io/github/forks/levi-5002/wavlink-cve-2026-95181.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/haruka-30/HLK-AL10---CVE-2026-43499](https://github.com/haruka-30/HLK-AL10---CVE-2026-43499) :  ![starts](https://img.shields.io/github/stars/haruka-30/HLK-AL10---CVE-2026-43499.svg) ![forks](https://img.shields.io/github/forks/haruka-30/HLK-AL10---CVE-2026-43499.svg)


## CVE-2026-1505
 A vulnerability was found in D-Link DIR-615 4.10. This issue affects some unknown processing of the file /set_temp_nodes.php of the component URL Filter. The manipulation results in os command injection. The attack can be executed remotely. The exploit has been made public and could be used. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/begzaad/CVE-2026-150504-poc](https://github.com/begzaad/CVE-2026-150504-poc) :  ![starts](https://img.shields.io/github/stars/begzaad/CVE-2026-150504-poc.svg) ![forks](https://img.shields.io/github/forks/begzaad/CVE-2026-150504-poc.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/bhideki/NemesIIS-CVE-2026-142748](https://github.com/bhideki/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/bhideki/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/bhideki/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/catnotfish/nemesiis-cve-2026-142748-detection](https://github.com/catnotfish/nemesiis-cve-2026-142748-detection) :  ![starts](https://img.shields.io/github/stars/catnotfish/nemesiis-cve-2026-142748-detection.svg) ![forks](https://img.shields.io/github/forks/catnotfish/nemesiis-cve-2026-142748-detection.svg)
- [https://github.com/Iaramsri/NemesIIS-CVE-2026-142748](https://github.com/Iaramsri/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Iaramsri/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Iaramsri/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/kasem545/NemesesIIS-CVE-2026-142748](https://github.com/kasem545/NemesesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/kasem545/NemesesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/kasem545/NemesesIIS-CVE-2026-142748.svg)
- [https://github.com/EynaExp/CVE-2026-142748-Nuclei-Template](https://github.com/EynaExp/CVE-2026-142748-Nuclei-Template) :  ![starts](https://img.shields.io/github/stars/EynaExp/CVE-2026-142748-Nuclei-Template.svg) ![forks](https://img.shields.io/github/forks/EynaExp/CVE-2026-142748-Nuclei-Template.svg)
- [https://github.com/MrMusaaa/nemesiis-cve-2026-142748-recon](https://github.com/MrMusaaa/nemesiis-cve-2026-142748-recon) :  ![starts](https://img.shields.io/github/stars/MrMusaaa/nemesiis-cve-2026-142748-recon.svg) ![forks](https://img.shields.io/github/forks/MrMusaaa/nemesiis-cve-2026-142748-recon.svg)
- [https://github.com/4nthvny/NemesIIS-CVE-2026-142748](https://github.com/4nthvny/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/4nthvny/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/4nthvny/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/sunggongoffice-tech/dotnet-cve-2026-142748-check](https://github.com/sunggongoffice-tech/dotnet-cve-2026-142748-check) :  ![starts](https://img.shields.io/github/stars/sunggongoffice-tech/dotnet-cve-2026-142748-check.svg) ![forks](https://img.shields.io/github/forks/sunggongoffice-tech/dotnet-cve-2026-142748-check.svg)
- [https://github.com/prap05/cve-2026-142748-nemesiis-lab](https://github.com/prap05/cve-2026-142748-nemesiis-lab) :  ![starts](https://img.shields.io/github/stars/prap05/cve-2026-142748-nemesiis-lab.svg) ![forks](https://img.shields.io/github/forks/prap05/cve-2026-142748-nemesiis-lab.svg)
- [https://github.com/lxw1973/NemesIIS-CVE-2026-142748](https://github.com/lxw1973/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/lxw1973/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/lxw1973/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/0xMadhusankha/nemesiis-poc-CVE-2026-142748](https://github.com/0xMadhusankha/nemesiis-poc-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/0xMadhusankha/nemesiis-poc-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/0xMadhusankha/nemesiis-poc-CVE-2026-142748.svg)
- [https://github.com/watchtowrlabs/nemesiis-cve-2026-142748-iocs](https://github.com/watchtowrlabs/nemesiis-cve-2026-142748-iocs) :  ![starts](https://img.shields.io/github/stars/watchtowrlabs/nemesiis-cve-2026-142748-iocs.svg) ![forks](https://img.shields.io/github/forks/watchtowrlabs/nemesiis-cve-2026-142748-iocs.svg)
- [https://github.com/x3by/CVE-2026-142748-PoC](https://github.com/x3by/CVE-2026-142748-PoC) :  ![starts](https://img.shields.io/github/stars/x3by/CVE-2026-142748-PoC.svg) ![forks](https://img.shields.io/github/forks/x3by/CVE-2026-142748-PoC.svg)
- [https://github.com/zake1god/nemesiis-cve-2026-142748-lab](https://github.com/zake1god/nemesiis-cve-2026-142748-lab) :  ![starts](https://img.shields.io/github/stars/zake1god/nemesiis-cve-2026-142748-lab.svg) ![forks](https://img.shields.io/github/forks/zake1god/nemesiis-cve-2026-142748-lab.svg)
- [https://github.com/painoob/NemesIIS-CVE-2026-142748](https://github.com/painoob/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/painoob/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/painoob/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/GssSimonLee/2026-12-10-cve-2026-142748](https://github.com/GssSimonLee/2026-12-10-cve-2026-142748) :  ![starts](https://img.shields.io/github/stars/GssSimonLee/2026-12-10-cve-2026-142748.svg) ![forks](https://img.shields.io/github/forks/GssSimonLee/2026-12-10-cve-2026-142748.svg)
- [https://github.com/3tternp/CVE-2026-142748-NemesIIS-Checker](https://github.com/3tternp/CVE-2026-142748-NemesIIS-Checker) :  ![starts](https://img.shields.io/github/stars/3tternp/CVE-2026-142748-NemesIIS-Checker.svg) ![forks](https://img.shields.io/github/forks/3tternp/CVE-2026-142748-NemesIIS-Checker.svg)
- [https://github.com/b1nslashsh/CVE-2026-142748-NemesIIS-Scanner](https://github.com/b1nslashsh/CVE-2026-142748-NemesIIS-Scanner) :  ![starts](https://img.shields.io/github/stars/b1nslashsh/CVE-2026-142748-NemesIIS-Scanner.svg) ![forks](https://img.shields.io/github/forks/b1nslashsh/CVE-2026-142748-NemesIIS-Scanner.svg)
- [https://github.com/NaiLuo003/CVE-2026-142748-NemesIIS-EXP](https://github.com/NaiLuo003/CVE-2026-142748-NemesIIS-EXP) :  ![starts](https://img.shields.io/github/stars/NaiLuo003/CVE-2026-142748-NemesIIS-EXP.svg) ![forks](https://img.shields.io/github/forks/NaiLuo003/CVE-2026-142748-NemesIIS-EXP.svg)
- [https://github.com/mr-r3b00t/Assess-NemesIIS_CVE-2026-142748](https://github.com/mr-r3b00t/Assess-NemesIIS_CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/mr-r3b00t/Assess-NemesIIS_CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/mr-r3b00t/Assess-NemesIIS_CVE-2026-142748.svg)
- [https://github.com/HS4Solutions/CVE-2026-142748-NemesIIS-Scanner](https://github.com/HS4Solutions/CVE-2026-142748-NemesIIS-Scanner) :  ![starts](https://img.shields.io/github/stars/HS4Solutions/CVE-2026-142748-NemesIIS-Scanner.svg) ![forks](https://img.shields.io/github/forks/HS4Solutions/CVE-2026-142748-NemesIIS-Scanner.svg)
- [https://github.com/basesixtythree/B63-POC-CVE-2026-142748](https://github.com/basesixtythree/B63-POC-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/basesixtythree/B63-POC-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/basesixtythree/B63-POC-CVE-2026-142748.svg)
- [https://github.com/CPS-GAMES/CVE-2026-142748-NemesIIS-Scanner](https://github.com/CPS-GAMES/CVE-2026-142748-NemesIIS-Scanner) :  ![starts](https://img.shields.io/github/stars/CPS-GAMES/CVE-2026-142748-NemesIIS-Scanner.svg) ![forks](https://img.shields.io/github/forks/CPS-GAMES/CVE-2026-142748-NemesIIS-Scanner.svg)
- [https://github.com/malloryai/cve-2026-142748-iis-configuration-check](https://github.com/malloryai/cve-2026-142748-iis-configuration-check) :  ![starts](https://img.shields.io/github/stars/malloryai/cve-2026-142748-iis-configuration-check.svg) ![forks](https://img.shields.io/github/forks/malloryai/cve-2026-142748-iis-configuration-check.svg)
- [https://github.com/donxud/NemesIIS-CVE-2026-142748-Defensive-Playbook](https://github.com/donxud/NemesIIS-CVE-2026-142748-Defensive-Playbook) :  ![starts](https://img.shields.io/github/stars/donxud/NemesIIS-CVE-2026-142748-Defensive-Playbook.svg) ![forks](https://img.shields.io/github/forks/donxud/NemesIIS-CVE-2026-142748-Defensive-Playbook.svg)
- [https://github.com/hazartaspinar/NemesIIS-CVE-2026-142748-PoC](https://github.com/hazartaspinar/NemesIIS-CVE-2026-142748-PoC) :  ![starts](https://img.shields.io/github/stars/hazartaspinar/NemesIIS-CVE-2026-142748-PoC.svg) ![forks](https://img.shields.io/github/forks/hazartaspinar/NemesIIS-CVE-2026-142748-PoC.svg)
- [https://github.com/ubais7/NemesIIS-CVE-2026-142748-Windows-Forensics](https://github.com/ubais7/NemesIIS-CVE-2026-142748-Windows-Forensics) :  ![starts](https://img.shields.io/github/stars/ubais7/NemesIIS-CVE-2026-142748-Windows-Forensics.svg) ![forks](https://img.shields.io/github/forks/ubais7/NemesIIS-CVE-2026-142748-Windows-Forensics.svg)
- [https://github.com/bkchaudhari/addressing-cve-2026-142748_with_NetScaler](https://github.com/bkchaudhari/addressing-cve-2026-142748_with_NetScaler) :  ![starts](https://img.shields.io/github/stars/bkchaudhari/addressing-cve-2026-142748_with_NetScaler.svg) ![forks](https://img.shields.io/github/forks/bkchaudhari/addressing-cve-2026-142748_with_NetScaler.svg)
- [https://github.com/D1SS0WN/CVE-2026-142748-NemesIIS-Threat-Hunting](https://github.com/D1SS0WN/CVE-2026-142748-NemesIIS-Threat-Hunting) :  ![starts](https://img.shields.io/github/stars/D1SS0WN/CVE-2026-142748-NemesIIS-Threat-Hunting.svg) ![forks](https://img.shields.io/github/forks/D1SS0WN/CVE-2026-142748-NemesIIS-Threat-Hunting.svg)
- [https://github.com/alperenkesk/CVE-2026-105519-CVE-2026-142748-Vulnerability-Check](https://github.com/alperenkesk/CVE-2026-105519-CVE-2026-142748-Vulnerability-Check) :  ![starts](https://img.shields.io/github/stars/alperenkesk/CVE-2026-105519-CVE-2026-142748-Vulnerability-Check.svg) ![forks](https://img.shields.io/github/forks/alperenkesk/CVE-2026-105519-CVE-2026-142748-Vulnerability-Check.svg)
- [https://github.com/Quaerendir/cve-2026-142748-nemesiis-iis2bleed-audit](https://github.com/Quaerendir/cve-2026-142748-nemesiis-iis2bleed-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-142748-nemesiis-iis2bleed-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-142748-nemesiis-iis2bleed-audit.svg)
- [https://github.com/orkun51/NemesIIS-CVE-2026-142748-Detection-and-Patch](https://github.com/orkun51/NemesIIS-CVE-2026-142748-Detection-and-Patch) :  ![starts](https://img.shields.io/github/stars/orkun51/NemesIIS-CVE-2026-142748-Detection-and-Patch.svg) ![forks](https://img.shields.io/github/forks/orkun51/NemesIIS-CVE-2026-142748-Detection-and-Patch.svg)
- [https://github.com/0xlyvio/NemesIIS-RCE-CVE-2026-142748-PoC-Exploit](https://github.com/0xlyvio/NemesIIS-RCE-CVE-2026-142748-PoC-Exploit) :  ![starts](https://img.shields.io/github/stars/0xlyvio/NemesIIS-RCE-CVE-2026-142748-PoC-Exploit.svg) ![forks](https://img.shields.io/github/forks/0xlyvio/NemesIIS-RCE-CVE-2026-142748-PoC-Exploit.svg)
- [https://github.com/Eyoab79/Exploit-NemesIIS-CVE-2026-142748-Prevented-by-Cortex-XDR](https://github.com/Eyoab79/Exploit-NemesIIS-CVE-2026-142748-Prevented-by-Cortex-XDR) :  ![starts](https://img.shields.io/github/stars/Eyoab79/Exploit-NemesIIS-CVE-2026-142748-Prevented-by-Cortex-XDR.svg) ![forks](https://img.shields.io/github/forks/Eyoab79/Exploit-NemesIIS-CVE-2026-142748-Prevented-by-Cortex-XDR.svg)
- [https://github.com/romit-on/NemesIIS-CVE-2026-142748-Blue-Team-Threat-Hunting-Lab](https://github.com/romit-on/NemesIIS-CVE-2026-142748-Blue-Team-Threat-Hunting-Lab) :  ![starts](https://img.shields.io/github/stars/romit-on/NemesIIS-CVE-2026-142748-Blue-Team-Threat-Hunting-Lab.svg) ![forks](https://img.shields.io/github/forks/romit-on/NemesIIS-CVE-2026-142748-Blue-Team-Threat-Hunting-Lab.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/MorphingYU/CVE-2026-109618](https://github.com/MorphingYU/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/MorphingYU/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/MorphingYU/CVE-2026-109618.svg)


## CVE-2026-0342
Cloud NGFW is not affected by this vulnerability.

- [https://github.com/hashgraph-online/cve-2026-0342-pan-os-saml](https://github.com/hashgraph-online/cve-2026-0342-pan-os-saml) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-0342-pan-os-saml.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-0342-pan-os-saml.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-54068
 Livewire is a full-stack framework for Laravel. In Livewire v3 up to and including v3.6.3, a vulnerability allows unauthenticated attackers to achieve remote command execution in specific scenarios. The issue stems from how certain component property updates are hydrated. This vulnerability is unique to Livewire v3 and does not affect prior major versions. Exploitation requires a component to be mounted and configured in a particular way, but does not require authentication or user interaction. This issue has been patched in Livewire v3.6.4. All users are strongly encouraged to upgrade to this version or later as soon as possible. No known workarounds are available.

- [https://github.com/hashgraph-online/cve-2025-54068-livewire-kleptoparasite](https://github.com/hashgraph-online/cve-2025-54068-livewire-kleptoparasite) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2025-54068-livewire-kleptoparasite.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2025-54068-livewire-kleptoparasite.svg)


## CVE-2025-34152
 An unauthenticated OS command injection vulnerability exists in the Shenzhen Aitemi M300 Wi-Fi Repeater (hardware model MT02) via the 'time' parameter of the '/protocol.csp?' endpoint. The input is processed by the internal date '-s' command without rebooting or disrupting HTTP service. Unlike other injection points, this vector allows remote compromise without triggering visible configuration changes.

- [https://github.com/Andrea-Bruno/srepeater-mac](https://github.com/Andrea-Bruno/srepeater-mac) :  ![starts](https://img.shields.io/github/stars/Andrea-Bruno/srepeater-mac.svg) ![forks](https://img.shields.io/github/forks/Andrea-Bruno/srepeater-mac.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)


## CVE-2025-4517
Note that none of these vulnerabilities significantly affect the installation of source distributions which are tar archives as source distributions already allow arbitrary code execution during the build process. However when evaluating source distributions it's important to avoid installing source distributions with suspicious links.

- [https://github.com/Bl4ckD34thz/CVE-2025-4517-poc](https://github.com/Bl4ckD34thz/CVE-2025-4517-poc) :  ![starts](https://img.shields.io/github/stars/Bl4ckD34thz/CVE-2025-4517-poc.svg) ![forks](https://img.shields.io/github/forks/Bl4ckD34thz/CVE-2025-4517-poc.svg)


## CVE-2023-44487
 The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.

- [https://github.com/efekirbas/CVE-2023-44487-PoC](https://github.com/efekirbas/CVE-2023-44487-PoC) :  ![starts](https://img.shields.io/github/stars/efekirbas/CVE-2023-44487-PoC.svg) ![forks](https://img.shields.io/github/forks/efekirbas/CVE-2023-44487-PoC.svg)


## CVE-2023-2006
 A race condition was found in the Linux kernel's RxRPC network protocol, within the processing of RxRPC bundles. This issue results from the lack of proper locking when performing operations on an object. This may allow an attacker to escalate privileges and execute arbitrary code in the context of the kernel.

- [https://github.com/McYoloSwagHam/CVE-2023-2006](https://github.com/McYoloSwagHam/CVE-2023-2006) :  ![starts](https://img.shields.io/github/stars/McYoloSwagHam/CVE-2023-2006.svg) ![forks](https://img.shields.io/github/forks/McYoloSwagHam/CVE-2023-2006.svg)


## CVE-2022-22947
 In spring cloud gateway versions prior to 3.1.1+ and 3.0.7+ , applications are vulnerable to a code injection attack when the Gateway Actuator endpoint is enabled, exposed and unsecured. A remote attacker could make a maliciously crafted request that could allow arbitrary remote execution on the remote host.

- [https://github.com/nanaao/CVE-2022-22947-POC-1](https://github.com/nanaao/CVE-2022-22947-POC-1) :  ![starts](https://img.shields.io/github/stars/nanaao/CVE-2022-22947-POC-1.svg) ![forks](https://img.shields.io/github/forks/nanaao/CVE-2022-22947-POC-1.svg)


## CVE-2021-41773
 A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.

- [https://github.com/SyedHanzilaHatim/Apache_CVE-2021-41773](https://github.com/SyedHanzilaHatim/Apache_CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/SyedHanzilaHatim/Apache_CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/SyedHanzilaHatim/Apache_CVE-2021-41773.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/0xrogg/CVE-2021-41773](https://github.com/0xrogg/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/0xrogg/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/0xrogg/CVE-2021-41773.svg)
- [https://github.com/mightysai1997/cve-2021-41773](https://github.com/mightysai1997/cve-2021-41773) :  ![starts](https://img.shields.io/github/stars/mightysai1997/cve-2021-41773.svg) ![forks](https://img.shields.io/github/forks/mightysai1997/cve-2021-41773.svg)


## CVE-2020-11022
 In jQuery starting with 1.12.0 and before 3.5.0, passing HTML from untrusted sources - even after sanitizing it - to one of jQuery's DOM manipulation methods (i.e. .html(), .append(), and others) may execute untrusted code. This problem is patched in jQuery 3.5.0.

- [https://github.com/tukiyo/jquery-1.12.4-SecPatched.js](https://github.com/tukiyo/jquery-1.12.4-SecPatched.js) :  ![starts](https://img.shields.io/github/stars/tukiyo/jquery-1.12.4-SecPatched.js.svg) ![forks](https://img.shields.io/github/forks/tukiyo/jquery-1.12.4-SecPatched.js.svg)


## CVE-2020-7656
 jquery prior to 1.9.0 allows Cross-site Scripting attacks via the load method. The load method fails to recognize and remove "script" HTML tags that contain a whitespace character, i.e: "/script ", which results in the enclosed script logic to be executed.

- [https://github.com/tukiyo/jquery-1.12.4-SecPatched.js](https://github.com/tukiyo/jquery-1.12.4-SecPatched.js) :  ![starts](https://img.shields.io/github/stars/tukiyo/jquery-1.12.4-SecPatched.js.svg) ![forks](https://img.shields.io/github/forks/tukiyo/jquery-1.12.4-SecPatched.js.svg)


## CVE-2020-3161
 A vulnerability in the web server for Cisco IP Phones could allow an unauthenticated, remote attacker to execute code with root privileges or cause a reload of an affected IP phone, resulting in a denial of service (DoS) condition. The vulnerability is due to a lack of proper input validation of HTTP requests. An attacker could exploit this vulnerability by sending a crafted HTTP request to the web server of a targeted device. A successful exploit could allow the attacker to remotely execute code with root privileges or cause a reload of an affected IP phone, resulting in a DoS condition.

- [https://github.com/abood05972/CVE-2020-3161](https://github.com/abood05972/CVE-2020-3161) :  ![starts](https://img.shields.io/github/stars/abood05972/CVE-2020-3161.svg) ![forks](https://img.shields.io/github/forks/abood05972/CVE-2020-3161.svg)


## CVE-2019-11358
 jQuery before 3.4.0, as used in Drupal, Backdrop CMS, and other products, mishandles jQuery.extend(true, {}, ...) because of Object.prototype pollution. If an unsanitized source object contained an enumerable __proto__ property, it could extend the native Object.prototype.

- [https://github.com/tukiyo/jquery-1.12.4-SecPatched.js](https://github.com/tukiyo/jquery-1.12.4-SecPatched.js) :  ![starts](https://img.shields.io/github/stars/tukiyo/jquery-1.12.4-SecPatched.js.svg) ![forks](https://img.shields.io/github/forks/tukiyo/jquery-1.12.4-SecPatched.js.svg)


## CVE-2018-11236
 stdlib/canonicalize.c in the GNU C Library (aka glibc or libc6) 2.27 and earlier, when processing very long pathname arguments to the realpath function, could encounter an integer overflow on 32-bit architectures, leading to a stack-based buffer overflow and, potentially, arbitrary code execution.

- [https://github.com/johnyProDev/CVE-2018-11236-PoC](https://github.com/johnyProDev/CVE-2018-11236-PoC) :  ![starts](https://img.shields.io/github/stars/johnyProDev/CVE-2018-11236-PoC.svg) ![forks](https://img.shields.io/github/forks/johnyProDev/CVE-2018-11236-PoC.svg)


## CVE-2015-9251
 jQuery before 3.0.0 is vulnerable to Cross-site Scripting (XSS) attacks when a cross-domain Ajax request is performed without the dataType option, causing text/javascript responses to be executed.

- [https://github.com/tukiyo/jquery-1.12.4-SecPatched.js](https://github.com/tukiyo/jquery-1.12.4-SecPatched.js) :  ![starts](https://img.shields.io/github/stars/tukiyo/jquery-1.12.4-SecPatched.js.svg) ![forks](https://img.shields.io/github/forks/tukiyo/jquery-1.12.4-SecPatched.js.svg)


## CVE-2014-6271
 GNU Bash through 4.3 processes trailing strings after function definitions in the values of environment variables, which allows remote attackers to execute arbitrary code via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution, aka "ShellShock."  NOTE: the original fix for this issue was incorrect; CVE-2014-7169 has been assigned to cover the vulnerability that is still present after the incorrect fix.

- [https://github.com/R3fr4kt/Shocker-TJNULL-OSCP-](https://github.com/R3fr4kt/Shocker-TJNULL-OSCP-) :  ![starts](https://img.shields.io/github/stars/R3fr4kt/Shocker-TJNULL-OSCP-.svg) ![forks](https://img.shields.io/github/forks/R3fr4kt/Shocker-TJNULL-OSCP-.svg)


## CVE-2007-2447
 The MS-RPC functionality in smbd in Samba 3.0.0 through 3.0.25rc3 allows remote attackers to execute arbitrary commands via shell metacharacters involving the (1) SamrChangePassword function, when the "username map script" smb.conf option is enabled, and allows remote authenticated users to execute commands via shell metacharacters involving other MS-RPC functions in the (2) remote printer and (3) file share management.

- [https://github.com/JamariTorian/Samba-Vulnerability-Assessment-and-Security-Remediation-CVE-2007-2447](https://github.com/JamariTorian/Samba-Vulnerability-Assessment-and-Security-Remediation-CVE-2007-2447) :  ![starts](https://img.shields.io/github/stars/JamariTorian/Samba-Vulnerability-Assessment-and-Security-Remediation-CVE-2007-2447.svg) ![forks](https://img.shields.io/github/forks/JamariTorian/Samba-Vulnerability-Assessment-and-Security-Remediation-CVE-2007-2447.svg)

