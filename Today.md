# Update 2026-12-12
## CVE-2026-149681
 Transmission 3.00 and 4.0.0 before 4.1.5 contains an out-of-bounds read vulnerability in libtransmission block handling that fails to validate received piece indexes and offsets. Malicious BitTorrent peers or web seed controllers can send out-of-range PIECE messages or oversized web seed responses to crash the client or exhaust memory.

- [https://github.com/D7EAD/CVE-2026-149681](https://github.com/D7EAD/CVE-2026-149681) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-149681.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-149681.svg)


## CVE-2026-149483
 Reposilite from 3.0.0 before 3.6.7 contains an authentication bypass vulnerability in LdapAuthenticator.authenticate that allows unauthenticated attackers to log in by supplying an empty password. Attackers who know an LDAP username can send HTTP Basic credentials with an empty password, triggering an unauthenticated JNDI simple bind to gain that user's read and deploy access to private repositories.

- [https://github.com/googlesky/CVE-2026-149483](https://github.com/googlesky/CVE-2026-149483) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-149483.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-149483.svg)


## CVE-2026-149254
 DSpace before 8.5, 9.4, and 10.1 allows a submitter to trigger directory traversal (for write operations) via traversal sequences in a bitstream name.

- [https://github.com/dark-argus/CVE-2026-149254](https://github.com/dark-argus/CVE-2026-149254) :  ![starts](https://img.shields.io/github/stars/dark-argus/CVE-2026-149254.svg) ![forks](https://img.shields.io/github/forks/dark-argus/CVE-2026-149254.svg)


## CVE-2026-149213
 Webmin before 2.680 and Usermin before 2.580 contain a CRLF injection vulnerability in validate_external_user in miniserv-lib.pl that allows unauthenticated remote attackers to log in as other users. Attackers can send HTTP Basic passwords containing newlines to desynchronize the shared extauth helper socket, then claim a queued OK reply as root to execute commands.

- [https://github.com/googlesky/CVE-2026-149213](https://github.com/googlesky/CVE-2026-149213) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-149213.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-149213.svg)
- [https://github.com/Hybirdss/CVE-2026-149213-webmin-miniserv-extauth](https://github.com/Hybirdss/CVE-2026-149213-webmin-miniserv-extauth) :  ![starts](https://img.shields.io/github/stars/Hybirdss/CVE-2026-149213-webmin-miniserv-extauth.svg) ![forks](https://img.shields.io/github/forks/Hybirdss/CVE-2026-149213-webmin-miniserv-extauth.svg)


## CVE-2026-149074
 Shairport Sync before 5.8 built with AirPlay 2 support contains an uninitialized pointer free in handle_get_info() in rtsp.c, allowing unauthenticated attackers to crash the daemon. Attackers can send a single GET /info request to the RTSP port with a binary plist whose qualifier array starts with a non-string value, causing free() on stack garbage.

- [https://github.com/D7EAD/CVE-2026-149074](https://github.com/D7EAD/CVE-2026-149074) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-149074.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-149074.svg)


## CVE-2026-149073
 Shairport Sync before 5.8 with AirPlay 2 support contains a use-after-free vulnerability in handle_setup_2() in rtsp.c that allows unauthenticated attackers to orphan receiver threads. Attackers can send the streams SETUP twice, close the connection, then send a datagram to the first data port, causing reads from freed memory and CPU exhaustion.

- [https://github.com/D7EAD/CVE-2026-149073](https://github.com/D7EAD/CVE-2026-149073) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-149073.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-149073.svg)


## CVE-2026-147818
 Open-Generative-AI desktop (Electron) through build 2.1.0, prior to commit 33a4c53, contains a DOM-based cross-site scripting vulnerability that allows an attacker controlling or intercepting the configured Wan2GP MCP server to inject unescaped progress status strings into the generate button's innerHTML in VideoStudio.js and ImageStudio.js, executing in the renderer due to the absence of a Content Security Policy. Attackers can leverage the injected script to invoke the preload wan2gp generate bridge with an arbitrary absolute file path, exploiting weak validation in inputPath() within wan2gpProvider.js to read and exfiltrate sensitive local files such as SSH keys and credential files to an attacker-controlled server.

- [https://github.com/VulnSVNC/CVE-2026-147818](https://github.com/VulnSVNC/CVE-2026-147818) :  ![starts](https://img.shields.io/github/stars/VulnSVNC/CVE-2026-147818.svg) ![forks](https://img.shields.io/github/forks/VulnSVNC/CVE-2026-147818.svg)


## CVE-2026-147577
 An improper authentication vulnerability in Fortinet FortiAnalyzer 8.0.1 through 8.0.2, FortiAnalyzer 7.6.8, FortiAnalyzer Cloud 8.0.1 through 8.0.2, FortiAnalyzer Cloud 7.6.8, FortiManager 8.0.1 through 8.0.2, FortiManager 7.6.8, FortiManager Cloud 8.0.1 through 8.0.2, FortiManager Cloud 7.6.8 may allow an unauthenticated attacker to execute unauthorized code or commands via crafted HTTP or HTTPS requests.

- [https://github.com/Sable-Research/CVE-2026-147577-Private-Module](https://github.com/Sable-Research/CVE-2026-147577-Private-Module) :  ![starts](https://img.shields.io/github/stars/Sable-Research/CVE-2026-147577-Private-Module.svg) ![forks](https://img.shields.io/github/forks/Sable-Research/CVE-2026-147577-Private-Module.svg)
- [https://github.com/ansonhsu-ai/fortimanager-fortianalyzer-cve-2026-147577-ste](https://github.com/ansonhsu-ai/fortimanager-fortianalyzer-cve-2026-147577-ste) :  ![starts](https://img.shields.io/github/stars/ansonhsu-ai/fortimanager-fortianalyzer-cve-2026-147577-ste.svg) ![forks](https://img.shields.io/github/forks/ansonhsu-ai/fortimanager-fortianalyzer-cve-2026-147577-ste.svg)


## CVE-2026-145717
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/Sable-Research/CVE-2026-145717](https://github.com/Sable-Research/CVE-2026-145717) :  ![starts](https://img.shields.io/github/stars/Sable-Research/CVE-2026-145717.svg) ![forks](https://img.shields.io/github/forks/Sable-Research/CVE-2026-145717.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit) :  ![starts](https://img.shields.io/github/stars/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit.svg) ![forks](https://img.shields.io/github/forks/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit.svg)
- [https://github.com/axoncs/IIS2heal](https://github.com/axoncs/IIS2heal) :  ![starts](https://img.shields.io/github/stars/axoncs/IIS2heal.svg) ![forks](https://img.shields.io/github/forks/axoncs/IIS2heal.svg)
- [https://github.com/Hann1bl3L3ct3r/IIS2Bleed](https://github.com/Hann1bl3L3ct3r/IIS2Bleed) :  ![starts](https://img.shields.io/github/stars/Hann1bl3L3ct3r/IIS2Bleed.svg) ![forks](https://img.shields.io/github/forks/Hann1bl3L3ct3r/IIS2Bleed.svg)
- [https://github.com/initconf/iis2bleed](https://github.com/initconf/iis2bleed) :  ![starts](https://img.shields.io/github/stars/initconf/iis2bleed.svg) ![forks](https://img.shields.io/github/forks/initconf/iis2bleed.svg)
- [https://github.com/Vaibhav300503/IIS-CVE-2026](https://github.com/Vaibhav300503/IIS-CVE-2026) :  ![starts](https://img.shields.io/github/stars/Vaibhav300503/IIS-CVE-2026.svg) ![forks](https://img.shields.io/github/forks/Vaibhav300503/IIS-CVE-2026.svg)
- [https://github.com/abcssm/iis-triage](https://github.com/abcssm/iis-triage) :  ![starts](https://img.shields.io/github/stars/abcssm/iis-triage.svg) ![forks](https://img.shields.io/github/forks/abcssm/iis-triage.svg)
- [https://github.com/OrnisLab/iis-advisories](https://github.com/OrnisLab/iis-advisories) :  ![starts](https://img.shields.io/github/stars/OrnisLab/iis-advisories.svg) ![forks](https://img.shields.io/github/forks/OrnisLab/iis-advisories.svg)
- [https://github.com/ionsec/iis2bleed-detector](https://github.com/ionsec/iis2bleed-detector) :  ![starts](https://img.shields.io/github/stars/ionsec/iis2bleed-detector.svg) ![forks](https://img.shields.io/github/forks/ionsec/iis2bleed-detector.svg)
- [https://github.com/foxcornlab/nemesiis-scanner](https://github.com/foxcornlab/nemesiis-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/nemesiis-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/nemesiis-scanner.svg)
- [https://github.com/RoyalAcademyOfDance/NemesIIS-Triage](https://github.com/RoyalAcademyOfDance/NemesIIS-Triage) :  ![starts](https://img.shields.io/github/stars/RoyalAcademyOfDance/NemesIIS-Triage.svg) ![forks](https://img.shields.io/github/forks/RoyalAcademyOfDance/NemesIIS-Triage.svg)
- [https://github.com/mrmtwoj/Windows-IIS-Security-Assessment](https://github.com/mrmtwoj/Windows-IIS-Security-Assessment) :  ![starts](https://img.shields.io/github/stars/mrmtwoj/Windows-IIS-Security-Assessment.svg) ![forks](https://img.shields.io/github/forks/mrmtwoj/Windows-IIS-Security-Assessment.svg)


## CVE-2026-145693
 Improper neutralization of input during web page generation ('cross-site scripting') in Microsoft Exchange Server allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/ucanml/CVE-2026-145693-poc](https://github.com/ucanml/CVE-2026-145693-poc) :  ![starts](https://img.shields.io/github/stars/ucanml/CVE-2026-145693-poc.svg) ![forks](https://img.shields.io/github/forks/ucanml/CVE-2026-145693-poc.svg)


## CVE-2026-143532
5874 ms with the full check every time).

- [https://github.com/privatebyte-com/linux-dec2026-audit](https://github.com/privatebyte-com/linux-dec2026-audit) :  ![starts](https://img.shields.io/github/stars/privatebyte-com/linux-dec2026-audit.svg) ![forks](https://img.shields.io/github/forks/privatebyte-com/linux-dec2026-audit.svg)


## CVE-2026-143466
c26c192c3d48 ("udp: properly deal with xfrm encap and ADDRFORM").

- [https://github.com/ylh440104/UAR-Android-CVE-2026-143466](https://github.com/ylh440104/UAR-Android-CVE-2026-143466) :  ![starts](https://img.shields.io/github/stars/ylh440104/UAR-Android-CVE-2026-143466.svg) ![forks](https://img.shields.io/github/forks/ylh440104/UAR-Android-CVE-2026-143466.svg)
- [https://github.com/wnstify/cve-2026-143466-addrform-block](https://github.com/wnstify/cve-2026-143466-addrform-block) :  ![starts](https://img.shields.io/github/stars/wnstify/cve-2026-143466-addrform-block.svg) ![forks](https://img.shields.io/github/forks/wnstify/cve-2026-143466-addrform-block.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/ylh440104/UAR-Android-CVE-2026-143204](https://github.com/ylh440104/UAR-Android-CVE-2026-143204) :  ![starts](https://img.shields.io/github/stars/ylh440104/UAR-Android-CVE-2026-143204.svg) ![forks](https://img.shields.io/github/forks/ylh440104/UAR-Android-CVE-2026-143204.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit](https://github.com/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit) :  ![starts](https://img.shields.io/github/stars/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit.svg) ![forks](https://img.shields.io/github/forks/BLuef0x27/IIS2Bleed-Nemesiis-detection-kit.svg)
- [https://github.com/YuzuSa1t/NemesIIS-CVE-2026-142748-exploit-GUI](https://github.com/YuzuSa1t/NemesIIS-CVE-2026-142748-exploit-GUI) :  ![starts](https://img.shields.io/github/stars/YuzuSa1t/NemesIIS-CVE-2026-142748-exploit-GUI.svg) ![forks](https://img.shields.io/github/forks/YuzuSa1t/NemesIIS-CVE-2026-142748-exploit-GUI.svg)
- [https://github.com/axoncs/IIS2heal](https://github.com/axoncs/IIS2heal) :  ![starts](https://img.shields.io/github/stars/axoncs/IIS2heal.svg) ![forks](https://img.shields.io/github/forks/axoncs/IIS2heal.svg)
- [https://github.com/0xh7ml/CVE-2026-142748](https://github.com/0xh7ml/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/0xh7ml/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/0xh7ml/CVE-2026-142748.svg)
- [https://github.com/materaj2/CVE-2026-142748-scanner](https://github.com/materaj2/CVE-2026-142748-scanner) :  ![starts](https://img.shields.io/github/stars/materaj2/CVE-2026-142748-scanner.svg) ![forks](https://img.shields.io/github/forks/materaj2/CVE-2026-142748-scanner.svg)
- [https://github.com/Ta0ing/EMN_NemesIIS](https://github.com/Ta0ing/EMN_NemesIIS) :  ![starts](https://img.shields.io/github/stars/Ta0ing/EMN_NemesIIS.svg) ![forks](https://img.shields.io/github/forks/Ta0ing/EMN_NemesIIS.svg)
- [https://github.com/DesireSec/CVE-2026-142748-NemesIIS](https://github.com/DesireSec/CVE-2026-142748-NemesIIS) :  ![starts](https://img.shields.io/github/stars/DesireSec/CVE-2026-142748-NemesIIS.svg) ![forks](https://img.shields.io/github/forks/DesireSec/CVE-2026-142748-NemesIIS.svg)
- [https://github.com/mr-r3b00t/CVE-2026-142748-CVE-2026-105519-IIS-audit](https://github.com/mr-r3b00t/CVE-2026-142748-CVE-2026-105519-IIS-audit) :  ![starts](https://img.shields.io/github/stars/mr-r3b00t/CVE-2026-142748-CVE-2026-105519-IIS-audit.svg) ![forks](https://img.shields.io/github/forks/mr-r3b00t/CVE-2026-142748-CVE-2026-105519-IIS-audit.svg)
- [https://github.com/grisutheguru/nemesiis-iocs](https://github.com/grisutheguru/nemesiis-iocs) :  ![starts](https://img.shields.io/github/stars/grisutheguru/nemesiis-iocs.svg) ![forks](https://img.shields.io/github/forks/grisutheguru/nemesiis-iocs.svg)
- [https://github.com/pap4yo/NemesIIS-POC](https://github.com/pap4yo/NemesIIS-POC) :  ![starts](https://img.shields.io/github/stars/pap4yo/NemesIIS-POC.svg) ![forks](https://img.shields.io/github/forks/pap4yo/NemesIIS-POC.svg)
- [https://github.com/nemesiis-patch/nemesiis-cve-2026-142748-Patch](https://github.com/nemesiis-patch/nemesiis-cve-2026-142748-Patch) :  ![starts](https://img.shields.io/github/stars/nemesiis-patch/nemesiis-cve-2026-142748-Patch.svg) ![forks](https://img.shields.io/github/forks/nemesiis-patch/nemesiis-cve-2026-142748-Patch.svg)
- [https://github.com/dinosn/CVE-2026-142748-htb-lab](https://github.com/dinosn/CVE-2026-142748-htb-lab) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-142748-htb-lab.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-142748-htb-lab.svg)
- [https://github.com/shiyeshu/NemesIIS-CVE-2026-142748-GUI](https://github.com/shiyeshu/NemesIIS-CVE-2026-142748-GUI) :  ![starts](https://img.shields.io/github/stars/shiyeshu/NemesIIS-CVE-2026-142748-GUI.svg) ![forks](https://img.shields.io/github/forks/shiyeshu/NemesIIS-CVE-2026-142748-GUI.svg)
- [https://github.com/ukmihiran/CVE-2026-142748-NemesIIS-PoC](https://github.com/ukmihiran/CVE-2026-142748-NemesIIS-PoC) :  ![starts](https://img.shields.io/github/stars/ukmihiran/CVE-2026-142748-NemesIIS-PoC.svg) ![forks](https://img.shields.io/github/forks/ukmihiran/CVE-2026-142748-NemesIIS-PoC.svg)
- [https://github.com/ikow/nemesiis-poc](https://github.com/ikow/nemesiis-poc) :  ![starts](https://img.shields.io/github/stars/ikow/nemesiis-poc.svg) ![forks](https://img.shields.io/github/forks/ikow/nemesiis-poc.svg)
- [https://github.com/Hashir14k/NemesIIS-Detector](https://github.com/Hashir14k/NemesIIS-Detector) :  ![starts](https://img.shields.io/github/stars/Hashir14k/NemesIIS-Detector.svg) ![forks](https://img.shields.io/github/forks/Hashir14k/NemesIIS-Detector.svg)
- [https://github.com/RahilSahu/nemesiis-detector](https://github.com/RahilSahu/nemesiis-detector) :  ![starts](https://img.shields.io/github/stars/RahilSahu/nemesiis-detector.svg) ![forks](https://img.shields.io/github/forks/RahilSahu/nemesiis-detector.svg)
- [https://github.com/Jinxia62/NemesIIS-Detector](https://github.com/Jinxia62/NemesIIS-Detector) :  ![starts](https://img.shields.io/github/stars/Jinxia62/NemesIIS-Detector.svg) ![forks](https://img.shields.io/github/forks/Jinxia62/NemesIIS-Detector.svg)
- [https://github.com/valystrum/Valystrum-NemesIIS-Hunt](https://github.com/valystrum/Valystrum-NemesIIS-Hunt) :  ![starts](https://img.shields.io/github/stars/valystrum/Valystrum-NemesIIS-Hunt.svg) ![forks](https://img.shields.io/github/forks/valystrum/Valystrum-NemesIIS-Hunt.svg)
- [https://github.com/Xeyalm/NemesIIS-CVE-2026-142748](https://github.com/Xeyalm/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Xeyalm/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Xeyalm/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/Jonathan1010/CVE-2026-142748](https://github.com/Jonathan1010/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-142748.svg)
- [https://github.com/SilentSnowfall/CVE-2026-142748](https://github.com/SilentSnowfall/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/SilentSnowfall/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/SilentSnowfall/CVE-2026-142748.svg)
- [https://github.com/sam1101-sys/CVE-2026-142748](https://github.com/sam1101-sys/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/sam1101-sys/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/sam1101-sys/CVE-2026-142748.svg)
- [https://github.com/kayabaguette/cve-2026-142748](https://github.com/kayabaguette/cve-2026-142748) :  ![starts](https://img.shields.io/github/stars/kayabaguette/cve-2026-142748.svg) ![forks](https://img.shields.io/github/forks/kayabaguette/cve-2026-142748.svg)
- [https://github.com/adhd-llama/Check-CVE-2026-142748](https://github.com/adhd-llama/Check-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/adhd-llama/Check-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/adhd-llama/Check-CVE-2026-142748.svg)
- [https://github.com/RetroHoboSpot/Audit-CVE-2026-142748](https://github.com/RetroHoboSpot/Audit-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/RetroHoboSpot/Audit-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/RetroHoboSpot/Audit-CVE-2026-142748.svg)
- [https://github.com/turturikaboy87/NEMESIIS-CVE-2026-142748](https://github.com/turturikaboy87/NEMESIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/turturikaboy87/NEMESIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/turturikaboy87/NEMESIIS-CVE-2026-142748.svg)
- [https://github.com/MorphyKutay/CVE-2026-142748-POC](https://github.com/MorphyKutay/CVE-2026-142748-POC) :  ![starts](https://img.shields.io/github/stars/MorphyKutay/CVE-2026-142748-POC.svg) ![forks](https://img.shields.io/github/forks/MorphyKutay/CVE-2026-142748-POC.svg)
- [https://github.com/MHT-LAB/nemesiis-cve-2026-142748](https://github.com/MHT-LAB/nemesiis-cve-2026-142748) :  ![starts](https://img.shields.io/github/stars/MHT-LAB/nemesiis-cve-2026-142748.svg) ![forks](https://img.shields.io/github/forks/MHT-LAB/nemesiis-cve-2026-142748.svg)
- [https://github.com/bhideki/NemesIIS-CVE-2026-142748](https://github.com/bhideki/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/bhideki/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/bhideki/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/prap05/cve-2026-142748-nemesiis-lab](https://github.com/prap05/cve-2026-142748-nemesiis-lab) :  ![starts](https://img.shields.io/github/stars/prap05/cve-2026-142748-nemesiis-lab.svg) ![forks](https://img.shields.io/github/forks/prap05/cve-2026-142748-nemesiis-lab.svg)
- [https://github.com/mrx-arafat/NemesIIS-CVE-2026-142748](https://github.com/mrx-arafat/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/mrx-arafat/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/mrx-arafat/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/catnotfish/nemesiis-cve-2026-142748-detection](https://github.com/catnotfish/nemesiis-cve-2026-142748-detection) :  ![starts](https://img.shields.io/github/stars/catnotfish/nemesiis-cve-2026-142748-detection.svg) ![forks](https://img.shields.io/github/forks/catnotfish/nemesiis-cve-2026-142748-detection.svg)
- [https://github.com/sunggongoffice-tech/dotnet-cve-2026-142748-check](https://github.com/sunggongoffice-tech/dotnet-cve-2026-142748-check) :  ![starts](https://img.shields.io/github/stars/sunggongoffice-tech/dotnet-cve-2026-142748-check.svg) ![forks](https://img.shields.io/github/forks/sunggongoffice-tech/dotnet-cve-2026-142748-check.svg)
- [https://github.com/Cobrastrike62/CVE-2026-142748-NemesIIS](https://github.com/Cobrastrike62/CVE-2026-142748-NemesIIS) :  ![starts](https://img.shields.io/github/stars/Cobrastrike62/CVE-2026-142748-NemesIIS.svg) ![forks](https://img.shields.io/github/forks/Cobrastrike62/CVE-2026-142748-NemesIIS.svg)
- [https://github.com/MrMusaaa/nemesiis-cve-2026-142748-recon](https://github.com/MrMusaaa/nemesiis-cve-2026-142748-recon) :  ![starts](https://img.shields.io/github/stars/MrMusaaa/nemesiis-cve-2026-142748-recon.svg) ![forks](https://img.shields.io/github/forks/MrMusaaa/nemesiis-cve-2026-142748-recon.svg)
- [https://github.com/painoob/NemesIIS-CVE-2026-142748](https://github.com/painoob/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/painoob/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/painoob/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/x3by/CVE-2026-142748-PoC](https://github.com/x3by/CVE-2026-142748-PoC) :  ![starts](https://img.shields.io/github/stars/x3by/CVE-2026-142748-PoC.svg) ![forks](https://img.shields.io/github/forks/x3by/CVE-2026-142748-PoC.svg)
- [https://github.com/NaiLuo003/CVE-2026-142748-NemesIIS-EXP](https://github.com/NaiLuo003/CVE-2026-142748-NemesIIS-EXP) :  ![starts](https://img.shields.io/github/stars/NaiLuo003/CVE-2026-142748-NemesIIS-EXP.svg) ![forks](https://img.shields.io/github/forks/NaiLuo003/CVE-2026-142748-NemesIIS-EXP.svg)
- [https://github.com/b1nslashsh/CVE-2026-142748-NemesIIS-Scanner](https://github.com/b1nslashsh/CVE-2026-142748-NemesIIS-Scanner) :  ![starts](https://img.shields.io/github/stars/b1nslashsh/CVE-2026-142748-NemesIIS-Scanner.svg) ![forks](https://img.shields.io/github/forks/b1nslashsh/CVE-2026-142748-NemesIIS-Scanner.svg)
- [https://github.com/GssSimonLee/2026-12-10-cve-2026-142748](https://github.com/GssSimonLee/2026-12-10-cve-2026-142748) :  ![starts](https://img.shields.io/github/stars/GssSimonLee/2026-12-10-cve-2026-142748.svg) ![forks](https://img.shields.io/github/forks/GssSimonLee/2026-12-10-cve-2026-142748.svg)
- [https://github.com/basesixtythree/B63-POC-CVE-2026-142748](https://github.com/basesixtythree/B63-POC-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/basesixtythree/B63-POC-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/basesixtythree/B63-POC-CVE-2026-142748.svg)
- [https://github.com/mr-r3b00t/Assess-NemesIIS_CVE-2026-142748](https://github.com/mr-r3b00t/Assess-NemesIIS_CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/mr-r3b00t/Assess-NemesIIS_CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/mr-r3b00t/Assess-NemesIIS_CVE-2026-142748.svg)
- [https://github.com/3tternp/CVE-2026-142748-NemesIIS-Checker](https://github.com/3tternp/CVE-2026-142748-NemesIIS-Checker) :  ![starts](https://img.shields.io/github/stars/3tternp/CVE-2026-142748-NemesIIS-Checker.svg) ![forks](https://img.shields.io/github/forks/3tternp/CVE-2026-142748-NemesIIS-Checker.svg)
- [https://github.com/donxud/NemesIIS-CVE-2026-142748-Defensive-Playbook](https://github.com/donxud/NemesIIS-CVE-2026-142748-Defensive-Playbook) :  ![starts](https://img.shields.io/github/stars/donxud/NemesIIS-CVE-2026-142748-Defensive-Playbook.svg) ![forks](https://img.shields.io/github/forks/donxud/NemesIIS-CVE-2026-142748-Defensive-Playbook.svg)
- [https://github.com/bkchaudhari/addressing-cve-2026-142748_with_NetScaler](https://github.com/bkchaudhari/addressing-cve-2026-142748_with_NetScaler) :  ![starts](https://img.shields.io/github/stars/bkchaudhari/addressing-cve-2026-142748_with_NetScaler.svg) ![forks](https://img.shields.io/github/forks/bkchaudhari/addressing-cve-2026-142748_with_NetScaler.svg)
- [https://github.com/iceberg-deep/nemesiis-callback-poc](https://github.com/iceberg-deep/nemesiis-callback-poc) :  ![starts](https://img.shields.io/github/stars/iceberg-deep/nemesiis-callback-poc.svg) ![forks](https://img.shields.io/github/forks/iceberg-deep/nemesiis-callback-poc.svg)
- [https://github.com/xavz1/NemesISSPatch](https://github.com/xavz1/NemesISSPatch) :  ![starts](https://img.shields.io/github/stars/xavz1/NemesISSPatch.svg) ![forks](https://img.shields.io/github/forks/xavz1/NemesISSPatch.svg)
- [https://github.com/Tunc34/nemesiis-check](https://github.com/Tunc34/nemesiis-check) :  ![starts](https://img.shields.io/github/stars/Tunc34/nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/Tunc34/nemesiis-check.svg)
- [https://github.com/myaccutek/nemesiis-datto-check](https://github.com/myaccutek/nemesiis-datto-check) :  ![starts](https://img.shields.io/github/stars/myaccutek/nemesiis-datto-check.svg) ![forks](https://img.shields.io/github/forks/myaccutek/nemesiis-datto-check.svg)
- [https://github.com/Y4y17/NemeScan-Burp](https://github.com/Y4y17/NemeScan-Burp) :  ![starts](https://img.shields.io/github/stars/Y4y17/NemeScan-Burp.svg) ![forks](https://img.shields.io/github/forks/Y4y17/NemeScan-Burp.svg)


## CVE-2026-139281
other offset variables in this path.

- [https://github.com/privatebyte-com/linux-dec2026-audit](https://github.com/privatebyte-com/linux-dec2026-audit) :  ![starts](https://img.shields.io/github/stars/privatebyte-com/linux-dec2026-audit.svg) ![forks](https://img.shields.io/github/forks/privatebyte-com/linux-dec2026-audit.svg)


## CVE-2026-137827
Users are recommended to upgrade to version 2.4.72, which fixes this issue.

- [https://github.com/striga-ai/CVE-2026-137827](https://github.com/striga-ai/CVE-2026-137827) :  ![starts](https://img.shields.io/github/stars/striga-ai/CVE-2026-137827.svg) ![forks](https://img.shields.io/github/forks/striga-ai/CVE-2026-137827.svg)
- [https://github.com/achrafzaryouh/CVE-2026-137827](https://github.com/achrafzaryouh/CVE-2026-137827) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-137827.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-137827.svg)
- [https://github.com/Masriyan/CVE-2026-137827](https://github.com/Masriyan/CVE-2026-137827) :  ![starts](https://img.shields.io/github/stars/Masriyan/CVE-2026-137827.svg) ![forks](https://img.shields.io/github/forks/Masriyan/CVE-2026-137827.svg)
- [https://github.com/GabinFqt/CVE-2026-137827-nuclei](https://github.com/GabinFqt/CVE-2026-137827-nuclei) :  ![starts](https://img.shields.io/github/stars/GabinFqt/CVE-2026-137827-nuclei.svg) ![forks](https://img.shields.io/github/forks/GabinFqt/CVE-2026-137827-nuclei.svg)


## CVE-2026-131914
 Deserialization of untrusted data in double-submit cookie vs. form field validation in Idunno.AntiCsrf versions through 0.9.1 Beta on ASP.NET allows remote unauthenticated attackers to execute code via object injection

- [https://github.com/Ghost-Bx1/aspnet-exploits](https://github.com/Ghost-Bx1/aspnet-exploits) :  ![starts](https://img.shields.io/github/stars/Ghost-Bx1/aspnet-exploits.svg) ![forks](https://img.shields.io/github/forks/Ghost-Bx1/aspnet-exploits.svg)


## CVE-2026-131530
Note: Cisco has assigned this security advisory a Security Impact Rating (SIR) of Critical rather than Medium as the score indicates. The overall impact is the result of a chain of weaknesses that are individually evaluated at most as Medium and that, if combined,&nbsp;could result in an attacker elevating privileges to root. The fixed software that is mentioned in this advisory blocks the whole attack chain.

- [https://github.com/slabbdev/cisco-esa-cve-2026-131530](https://github.com/slabbdev/cisco-esa-cve-2026-131530) :  ![starts](https://img.shields.io/github/stars/slabbdev/cisco-esa-cve-2026-131530.svg) ![forks](https://img.shields.io/github/forks/slabbdev/cisco-esa-cve-2026-131530.svg)


## CVE-2026-124194
 Product ui does not warn user of unsafe actions in Microsoft Office Outlook allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/Starla4u/CVE-2026-124194-poc](https://github.com/Starla4u/CVE-2026-124194-poc) :  ![starts](https://img.shields.io/github/stars/Starla4u/CVE-2026-124194-poc.svg) ![forks](https://img.shields.io/github/forks/Starla4u/CVE-2026-124194-poc.svg)


## CVE-2026-122155
 A credential exposure vulnerability in the OpenStack config drive data source in Canonical cloud-init before 26.2.1 allows any local user to read the instance administrator password and gain root privileges where that password is in use, via a world-readable instance data file.

- [https://github.com/privatebyte-com/linux-dec2026-audit](https://github.com/privatebyte-com/linux-dec2026-audit) :  ![starts](https://img.shields.io/github/stars/privatebyte-com/linux-dec2026-audit.svg) ![forks](https://img.shields.io/github/forks/privatebyte-com/linux-dec2026-audit.svg)


## CVE-2026-116625
 The LocateAndFilter plugin for WordPress is vulnerable to Remote Code Execution in all versions up to, and including, 1.7.1 via the 'locate-anything-marker-symbol' parameter. This is due to missing authentication and nonce validation on both the directly accessible preview partial and the nopriv getMarkers AJAX handler, combined with unsanitized marker input written to a cache file that is subsequently executed via include. This makes it possible for unauthenticated attackers to execute code on the server. This is exploitable in two unauthenticated POST requests with no cookie or nonce required, as the only guards on both the preview partial and the getMarkers AJAX handler were commented out before release.

- [https://github.com/YongSheng109/CVE-2026-116625](https://github.com/YongSheng109/CVE-2026-116625) :  ![starts](https://img.shields.io/github/stars/YongSheng109/CVE-2026-116625.svg) ![forks](https://img.shields.io/github/forks/YongSheng109/CVE-2026-116625.svg)


## CVE-2026-111186
Unfixed in upstream orjson as of 3.13.0. We are not aware of evidence of exploitation in the wild.

- [https://github.com/coboliqcom/cve-2026-111182-orjson-safe-rust](https://github.com/coboliqcom/cve-2026-111182-orjson-safe-rust) :  ![starts](https://img.shields.io/github/stars/coboliqcom/cve-2026-111182-orjson-safe-rust.svg) ![forks](https://img.shields.io/github/forks/coboliqcom/cve-2026-111182-orjson-safe-rust.svg)


## CVE-2026-111182
Unfixed in upstream orjson as of 3.13.0. We are not aware of evidence of exploitation in the wild.

- [https://github.com/coboliqcom/cve-2026-111182-orjson-safe-rust](https://github.com/coboliqcom/cve-2026-111182-orjson-safe-rust) :  ![starts](https://img.shields.io/github/stars/coboliqcom/cve-2026-111182-orjson-safe-rust.svg) ![forks](https://img.shields.io/github/forks/coboliqcom/cve-2026-111182-orjson-safe-rust.svg)


## CVE-2026-110801
 ZITADEL is an open source identity management platform. From 3.0.0 until 3.4.14 and 4.16.2, ZITADEL Login V1 accepts forged external identity data through the external account not found registration flow without a completed IdP authentication callback. When manual account creation is enabled for an external IdP, the flow trusts attacker-supplied IDPConfigID, ExternalUserID, and verification flags, allowing an unauthenticated attacker to bind a new account to a known or guessable victim external identifier. The victim later enters the attacker-created account during a genuine first-time external login. Login V2 and automatic account creation with manual creation disabled are not affected. This issue is fixed in versions 3.4.14 and 4.16.2.

- [https://github.com/googlesky/CVE-2026-110801](https://github.com/googlesky/CVE-2026-110801) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-110801.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-110801.svg)


## CVE-2026-109619
 PHP has various global state that temporarily points into request memory. In some scenarios, global state may not be correctly reset, or may be repopulated after being reset. The global state may then refer to request memory even after it has been freed. Subsequent requests may read or branch on this stale state before it is fully initialized. Multiple strategies can trigger this condition and produce remote code execution (RCE).

- [https://github.com/odin1024/jianwei-pinpoint](https://github.com/odin1024/jianwei-pinpoint) :  ![starts](https://img.shields.io/github/stars/odin1024/jianwei-pinpoint.svg) ![forks](https://img.shields.io/github/forks/odin1024/jianwei-pinpoint.svg)


## CVE-2026-109113
 GitLab has remediated an issue in GitLab CE/EE affecting all versions from 18.1 before 19.4.12, 19.5 before 19.5.10, and 19.6 before 19.6.3 that under certain conditions could have allowed an authenticated user to run code in merge request pipelines with access to secrets and runners reserved for protected branches due to incorrect authorization checks.

- [https://github.com/ex-cal1bur/CVE-2026-109113](https://github.com/ex-cal1bur/CVE-2026-109113) :  ![starts](https://img.shields.io/github/stars/ex-cal1bur/CVE-2026-109113.svg) ![forks](https://img.shields.io/github/forks/ex-cal1bur/CVE-2026-109113.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/mr-r3b00t/CVE-2026-142748-CVE-2026-105519-IIS-audit](https://github.com/mr-r3b00t/CVE-2026-142748-CVE-2026-105519-IIS-audit) :  ![starts](https://img.shields.io/github/stars/mr-r3b00t/CVE-2026-142748-CVE-2026-105519-IIS-audit.svg) ![forks](https://img.shields.io/github/forks/mr-r3b00t/CVE-2026-142748-CVE-2026-105519-IIS-audit.svg)
- [https://github.com/leetnooblet/iis-oob-pdq](https://github.com/leetnooblet/iis-oob-pdq) :  ![starts](https://img.shields.io/github/stars/leetnooblet/iis-oob-pdq.svg) ![forks](https://img.shields.io/github/forks/leetnooblet/iis-oob-pdq.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/lyFit873/pd2505-oneroot](https://github.com/lyFit873/pd2505-oneroot) :  ![starts](https://img.shields.io/github/stars/lyFit873/pd2505-oneroot.svg) ![forks](https://img.shields.io/github/forks/lyFit873/pd2505-oneroot.svg)
- [https://github.com/Dounx/pico-box](https://github.com/Dounx/pico-box) :  ![starts](https://img.shields.io/github/stars/Dounx/pico-box.svg) ![forks](https://img.shields.io/github/forks/Dounx/pico-box.svg)


## CVE-2026-95856
 CircleCI MCP Server enables MCP-compatible clients to interact with CircleCI. Prior to 0.16.1, the run_evaluation_tests tool accepts promptFiles[].fileName as an unconstrained string and interpolates it without quoting into shell commands in a generated CircleCI pipeline configuration. In documented shared-token remote deployments, affected versions require no authentication when REQUIRE_REQUEST_TOKEN is unset, so an unauthenticated network caller can inject commands that execute in the CircleCI job under CIRCLE_TOKEN and can access context or environment secrets; authenticated callers can reach the same sink through other transports. This issue is fixed in version 0.16.1.

- [https://github.com/afterexam/vuln-repro](https://github.com/afterexam/vuln-repro) :  ![starts](https://img.shields.io/github/stars/afterexam/vuln-repro.svg) ![forks](https://img.shields.io/github/forks/afterexam/vuln-repro.svg)


## CVE-2026-87007
 fastCRW is a fast, lightweight Rust web scraper, crawler, and search API with an MCP server for AI agents. Prior to 0.30.0, crw-server applies crw_core::url_safety only to the caller-supplied URL before a request with renderJs:true enters the Chrome or LightPanda CDP rendering tiers in crates/crw-renderer/src/cdp.rs. The shared Page.navigate path then permits browser-followed redirects, script-driven navigations, and in-page requests to proceed without another destination check, so a caller can pivot a self-hosted deployment to private, loopback, or link-local services and receive their responses through the scrape, crawl, map, extract, batch, v2, or equivalent MCP interfaces. The non-JavaScript HTTP tier is not affected because it revalidates redirect hops. This issue is fixed in version 0.30.0.

- [https://github.com/squeeze440/crw-PoC](https://github.com/squeeze440/crw-PoC) :  ![starts](https://img.shields.io/github/stars/squeeze440/crw-PoC.svg) ![forks](https://img.shields.io/github/forks/squeeze440/crw-PoC.svg)


## CVE-2026-87006
 Terrapod is a self-hosted, open-source platform for OpenTofu, Terraform, Pulumi, and Ansible. Prior to 1.2.3 and 1.3.3, the GPG-key management routes in services/terrapod/api/routers/gpg_keys.py require only an authenticated principal and do not enforce an authorization capability before create_gpg_key_endpoint, revoke_gpg_key_endpoint, or delete_gpg_key_endpoint mutates the platform-wide trust-anchor store. Because _verify_and_store_shasums_signature uses that shared store when verifying detached provider checksum signatures, a low-privilege authenticated user can add an unauthorized trusted key or revoke or delete another publisher's key, allowing unapproved signatures to be trusted or breaking signature verification for previously published provider versions. Read-only key operations expose public keys and are not part of the vulnerable security boundary. This issue is fixed in versions 1.2.3 and 1.3.3.

- [https://github.com/squeeze440/terrapod-PoC](https://github.com/squeeze440/terrapod-PoC) :  ![starts](https://img.shields.io/github/stars/squeeze440/terrapod-PoC.svg) ![forks](https://img.shields.io/github/forks/squeeze440/terrapod-PoC.svg)


## CVE-2026-87005
 linux-entra-sso is a browser plugin for Linux to SSO on Microsoft Entra ID. Prior to 1.10.2, the onBeforeSendHeaders handler in platform/firefox/js/platform-firefox.js uses startsWith to compare request URLs with Platform.SSO_URL for login.microsoftonline.com instead of validating the parsed origin. After a victim grants the Firefox extension host access covering an attacker-controlled look-alike origin and navigates to it, the prefix check accepts the request, passes the attacker's URL to broker.acquirePrtSsoCookie(), and injects the returned Entra ID PRT SSO cookie into the outbound request to the attacker-controlled server. The cookie can be replayed against the legitimate Microsoft login service to obtain access and ID tokens for applications the victim has consented to. The Chrome adapter uses an anchored domain filter and is unaffected, while Thunderbird does not currently expose the arbitrary-origin permission path needed to reach the flawed check. This issue is fixed in versions 1.10.2 and 1.11.0.

- [https://github.com/squeeze440/linux-entra-sso-PoC](https://github.com/squeeze440/linux-entra-sso-PoC) :  ![starts](https://img.shields.io/github/stars/squeeze440/linux-entra-sso-PoC.svg) ![forks](https://img.shields.io/github/forks/squeeze440/linux-entra-sso-PoC.svg)


## CVE-2026-87003
 Gortex is a high-performance code-intelligence engine for AI agents and integrated development environments. Prior to 0.63.0, the repository file walk in internal/indexer/indexer.go admits a symlinked file whose target is outside the indexed repository because path-based language detection accepts the link name without verifying its resolved target. The search_text tool then uses internal/search/trigram/searcher.go to open the indexed path without repository-root confinement, so a matching literal or regular expression can return the target file's content. A repository containing such a link can therefore expose any file readable by the daemon user, including files in sibling repositories managed by a multi-repository daemon. This read-path issue is distinct from the earlier write-path flaw in CVE-2026-62964. This issue is fixed in version 0.63.0.

- [https://github.com/squeeze440/gortex-PoC](https://github.com/squeeze440/gortex-PoC) :  ![starts](https://img.shields.io/github/stars/squeeze440/gortex-PoC.svg) ![forks](https://img.shields.io/github/forks/squeeze440/gortex-PoC.svg)


## CVE-2026-87002
 Note Toolbar is an Obsidian plugin that adds customizable, context-aware toolbars to notes. Prior to 1.34.13, Note Toolbar substitutes raw note frontmatter values referenced through {{prop_NAME}} in src/Toolbar/VariableResolver.ts replaceVars() before checking whether the resulting text begins with a {{js: ...}} directive. When the Scripting setting is enabled, an attacker who can modify a note in a shared or synchronized vault can supply a property value that JavaScriptAdapter evaluates through an unsandboxed AsyncFunction when a toolbar label, tooltip, or link references that property. Opening or viewing the note automatically renders the toolbar, so exploitation does not require a toolbar click and can execute arbitrary code with the privileges of the local Obsidian user. This issue is fixed in versions 1.34.13.

- [https://github.com/squeeze440/obsidian-note-toolbar-PoC](https://github.com/squeeze440/obsidian-note-toolbar-PoC) :  ![starts](https://img.shields.io/github/stars/squeeze440/obsidian-note-toolbar-PoC.svg) ![forks](https://img.shields.io/github/forks/squeeze440/obsidian-note-toolbar-PoC.svg)


## CVE-2026-87001
 OpenLore analyzes source repositories and generates OpenSpec specifications. Prior to 2.1.8, the openlore generate command sends raw analyzed-repository content to the Stage-3 extraction call, accepts an attacker-influenced ExtractedService.domain value, and passes it through OpenSpecFormatGenerator into OpenSpecWriter without traversal sanitization or project-root confinement. An operator who runs the LLM-backed generation command against a malicious repository can therefore be induced to write partially attacker-controlled Markdown outside the target project, while the deterministic analyze, orient, and MCP guardrail paths are not affected. This issue is fixed in version 2.1.8.

- [https://github.com/squeeze440/openlore-PoC](https://github.com/squeeze440/openlore-PoC) :  ![starts](https://img.shields.io/github/stars/squeeze440/openlore-PoC.svg) ![forks](https://img.shields.io/github/forks/squeeze440/openlore-PoC.svg)


## CVE-2026-87000
 ZotLit is a Zotero research desk for Obsidian that supports browsing libraries, annotating PDFs, taking notes, and creating citations. From 2.0.0-beta.1 until 2.0.0-beta.4, ZotLit Attachment Import trusts attachment path metadata from the local Zotero database and can copy a linked attachment from an unapproved local path into the Obsidian vault. Exploitation requires attacker-influenced attachment metadata to reach the victim's local Zotero database and the victim to process the attachment through ZotLit's import or annotation workflow. The copied file may then be exposed through the user's vault synchronization, publishing, or version-control workflow. This issue is fixed in 2.0.0-beta.4.

- [https://github.com/squeeze440/zotlit-PoC](https://github.com/squeeze440/zotlit-PoC) :  ![starts](https://img.shields.io/github/stars/squeeze440/zotlit-PoC.svg) ![forks](https://img.shields.io/github/forks/squeeze440/zotlit-PoC.svg)


## CVE-2026-86999
 Supernote (Unofficial) is an Obsidian community plugin that integrates Supernote devices with Obsidian vaults. Prior to 3.0.2-beta.25, the device auto-sync workflow accepts a device-controlled uri field from the unauthenticated local HTTP directory listing without ensuring that it matches the separately validated name field. scanDeviceSupernoteTree() accepts the entry based on name, while deviceUriToVaultPath() preserves dot-dot path segments from uri and runDeviceSync() passes the resulting path to Obsidian file-creation APIs. A malicious device or an adjacent attacker impersonating the configured device can therefore cause a user who invokes auto-sync to create an attacker-controlled new file outside the configured sync folder and outside the vault at any path writable by the desktop process. Existing destination files cannot be silently overwritten, and other import and attachment paths that use getAvailablePathForAttachment() are not affected. This issue is fixed in version 3.0.2-beta.25.

- [https://github.com/squeeze440/supernote-obsidian-plugin-PoC](https://github.com/squeeze440/supernote-obsidian-plugin-PoC) :  ![starts](https://img.shields.io/github/stars/squeeze440/supernote-obsidian-plugin-PoC.svg) ![forks](https://img.shields.io/github/forks/squeeze440/supernote-obsidian-plugin-PoC.svg)


## CVE-2026-86998
 PasteGuard is a privacy proxy that masks personal data and secrets before forwarding requests to AI providers. Prior to 0.9.2, PasteGuard applies wildcard cross-origin resource sharing to the /openai, /anthropic, and /codex proxy routes, allowing an attacker-controlled website visited by an operator to send requests to a browser-reachable PasteGuard instance and read the responses. When configured provider-key fallback is enabled and the browser supplies no provider authorization, PasteGuard attaches its configured upstream key, allowing attacker-triggered billed requests, quota consumption, disclosure of responses to attacker-chosen requests, and attacker-chosen entries in provider and PasteGuard audit logs. The standalone /api/mask endpoint is not part of this issue. This issue is fixed in version 0.9.2.

- [https://github.com/squeeze440/pasteguard-PoC](https://github.com/squeeze440/pasteguard-PoC) :  ![starts](https://img.shields.io/github/stars/squeeze440/pasteguard-PoC.svg) ![forks](https://img.shields.io/github/forks/squeeze440/pasteguard-PoC.svg)


## CVE-2026-80468
This issue affects e-BAP: before 49555.

- [https://github.com/Hasanuyarrr/CVE-2026-80468-BAP-Bilimsel-Arastirma-Projeleri-SQL-Enjeksiyonu-Zafiyeti](https://github.com/Hasanuyarrr/CVE-2026-80468-BAP-Bilimsel-Arastirma-Projeleri-SQL-Enjeksiyonu-Zafiyeti) :  ![starts](https://img.shields.io/github/stars/Hasanuyarrr/CVE-2026-80468-BAP-Bilimsel-Arastirma-Projeleri-SQL-Enjeksiyonu-Zafiyeti.svg) ![forks](https://img.shields.io/github/forks/Hasanuyarrr/CVE-2026-80468-BAP-Bilimsel-Arastirma-Projeleri-SQL-Enjeksiyonu-Zafiyeti.svg)


## CVE-2026-53435
This can be used to impersonate any user and send HTTP requests on their behalf, up to and including use of the Script Console to run arbitrary code, or to read arbitrary files from the Jenkins controller.

- [https://github.com/BigColaXD/CVE-2026-53435](https://github.com/BigColaXD/CVE-2026-53435) :  ![starts](https://img.shields.io/github/stars/BigColaXD/CVE-2026-53435.svg) ![forks](https://img.shields.io/github/forks/BigColaXD/CVE-2026-53435.svg)


## CVE-2026-42897
 Improper neutralization of input during web page generation ('cross-site scripting') in Microsoft Exchange Server allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/ucanml/CVE-2026-145693-poc](https://github.com/ucanml/CVE-2026-145693-poc) :  ![starts](https://img.shields.io/github/stars/ucanml/CVE-2026-145693-poc.svg) ![forks](https://img.shields.io/github/forks/ucanml/CVE-2026-145693-poc.svg)


## CVE-2026-23871
 Incomplete validation of external ad-reply URLs in WhatsApp for Android and WhatsApp Business for Android before 2.26.17.4 could have caused a target's device to reveal its IP information to an attacker if an attacker sent media from an attacker-controlled URL when a crafted Click to WhatsApp ad-reply message was rendered and displayed in a message thread. This issue may have been abused in conjunction with specific spam messages.

- [https://github.com/fevar54/cve-2026-23871-detections-](https://github.com/fevar54/cve-2026-23871-detections-) :  ![starts](https://img.shields.io/github/stars/fevar54/cve-2026-23871-detections-.svg) ![forks](https://img.shields.io/github/forks/fevar54/cve-2026-23871-detections-.svg)


## CVE-2026-20687
 A use after free issue was addressed with improved memory management. This issue is fixed in iOS 18.7.7 and iPadOS 18.7.7, iOS 26.4 and iPadOS 26.4, macOS Sequoia 15.7.5, macOS Tahoe 26.4, tvOS 26.4, watchOS 26.4. An app may be able to cause unexpected system termination or write kernel memory.

- [https://github.com/enzodejorge10/lab-ios27x-icloud-bypass](https://github.com/enzodejorge10/lab-ios27x-icloud-bypass) :  ![starts](https://img.shields.io/github/stars/enzodejorge10/lab-ios27x-icloud-bypass.svg) ![forks](https://img.shields.io/github/forks/enzodejorge10/lab-ios27x-icloud-bypass.svg)


## CVE-2026-15347
 The Easy Upload Files During Checkout plugin for WordPress is vulnerable to generic SQL Injection via the 'eufdc' parameter in all versions up to and including 3.0.3 due to insufficient escaping on the user supplied parameter and lack of sufficient preparation on the existing SQL query. This makes it possible for unauthenticated attackers to append additional SQL queries into already existing queries that can be used to extract sensitive information from the database. The vulnerability is exploitable because sanitization via sanitize_text_field() and sanitize_eufdc_data() is applied to the base64-encoded form of the input before decoding, meaning SQL metacharacters introduced by the attacker in the base64-encoded payload survive intact in the decoded string that reaches the SQL query.

- [https://github.com/rxsklife/CVE-2026-15347](https://github.com/rxsklife/CVE-2026-15347) :  ![starts](https://img.shields.io/github/stars/rxsklife/CVE-2026-15347.svg) ![forks](https://img.shields.io/github/forks/rxsklife/CVE-2026-15347.svg)


## CVE-2026-14753
 A vulnerability was detected in mjperpinosa stumasy up to 327d1b0f2915ba79d7ef8ebb74553e987609d9be. This impacts an unknown function of the file /PHP/objects/notes of the component Note Handler/Assignment Handler. Performing a manipulation of the argument assignment_item_id results in authorization bypass. The attack can be initiated remotely. The exploit is now public and may be used. Continious delivery with rolling releases is used by this product. Therefore, no version details of affected nor updated releases are available. The project was informed of the problem early through an issue report but has not responded yet.

- [https://github.com/mda1r/CVE-2026-147536](https://github.com/mda1r/CVE-2026-147536) :  ![starts](https://img.shields.io/github/stars/mda1r/CVE-2026-147536.svg) ![forks](https://img.shields.io/github/forks/mda1r/CVE-2026-147536.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/AmpedWasTaken/PHP2Shell-CVE-2026-109618-CVE-2026-109619](https://github.com/AmpedWasTaken/PHP2Shell-CVE-2026-109618-CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/AmpedWasTaken/PHP2Shell-CVE-2026-109618-CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/AmpedWasTaken/PHP2Shell-CVE-2026-109618-CVE-2026-109619.svg)


## CVE-2026-9479
 A security vulnerability has been detected in Edimax EW-7438RPn 1.31. The affected element is the function formLogout of the file /goform/formLogout. The manipulation of the argument submit-url leads to stack-based buffer overflow. It is possible to initiate the attack remotely. The exploit has been disclosed publicly and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/ilmercu/CVE-2026-94795](https://github.com/ilmercu/CVE-2026-94795) :  ![starts](https://img.shields.io/github/stars/ilmercu/CVE-2026-94795.svg) ![forks](https://img.shields.io/github/forks/ilmercu/CVE-2026-94795.svg)
- [https://github.com/ilmercu/CVE-2026-94794](https://github.com/ilmercu/CVE-2026-94794) :  ![starts](https://img.shields.io/github/stars/ilmercu/CVE-2026-94794.svg) ![forks](https://img.shields.io/github/forks/ilmercu/CVE-2026-94794.svg)
- [https://github.com/ilmercu/CVE-2026-94796](https://github.com/ilmercu/CVE-2026-94796) :  ![starts](https://img.shields.io/github/stars/ilmercu/CVE-2026-94796.svg) ![forks](https://img.shields.io/github/forks/ilmercu/CVE-2026-94796.svg)
- [https://github.com/ilmercu/CVE-2026-94798](https://github.com/ilmercu/CVE-2026-94798) :  ![starts](https://img.shields.io/github/stars/ilmercu/CVE-2026-94798.svg) ![forks](https://img.shields.io/github/forks/ilmercu/CVE-2026-94798.svg)


## CVE-2026-8505
 IBM Langflow OSS 1.0.0 through 1.10.0 has a vulnerability in Langflow's webhook authentication logic allows unauthenticated users to trigger the execution of any flow. The system incorrectly bypasses API key validation when the WEBHOOK_AUTH_ENABLE configuration is set to False (which is the default setting). This allows a remote attacker who knows a flow's UUID to execute it as if they were the owner, potentially leading to Remote Code Execution (RCE).

- [https://github.com/Jonathan1010/CVE-2026-8505](https://github.com/Jonathan1010/CVE-2026-8505) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-8505.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-8505.svg)


## CVE-2026-5073
 The ARMember Premium plugin for WordPress is vulnerable to SQL Injection via the 'order' parameter of the 'arm_directory_paging_action' AJAX action in all versions up to, and including, 7.3.1. This is due to insufficient escaping on the user-supplied 'order' and 'orderby' parameters and the lack of sufficient preparation on the existing SQL query in the `arm_get_directory_members()` function. This makes it possible for unauthenticated attackers to append additional SQL queries into already existing queries that can be used to extract sensitive information from the database.

- [https://github.com/Jonathan1010/CVE-2026-5073](https://github.com/Jonathan1010/CVE-2026-5073) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-5073.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-5073.svg)


## CVE-2026-4883
 The Piotnet Forms plugin for WordPress is vulnerable to arbitrary file upload due to missing file type validation in the 'piotnetforms_ajax_form_builder' function in all versions up to, and including, 2.1.40. The plugin uses an incomplete extension blacklist that only blocks php, phpt, php5, php7, and exe extensions, while allowing dangerous extensions such as .phar or .phtml to be uploaded. This makes it possible for unauthenticated attackers to upload arbitrary files on the affected site's server which may make remote code execution possible. Note: The exploit can only be exploited if a file field is added to the form.

- [https://github.com/Jonathan1010/CVE-2026-4883](https://github.com/Jonathan1010/CVE-2026-4883) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-4883.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-4883.svg)


## CVE-2026-4810
Customers need to redeploy the upgraded ADK to their production environments. In addition, if they are running ADK Web locally, they also need to upgrade their local instance.

- [https://github.com/Jonathan1010/CVE-2026-4810](https://github.com/Jonathan1010/CVE-2026-4810) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-4810.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-4810.svg)


## CVE-2026-4631
 Cockpit's remote login feature passes user-supplied hostnames and usernames from the web interface to the SSH client without validation or sanitization. An attacker with network access to the Cockpit web service can craft a single HTTP request to the login endpoint that injects malicious SSH options or shell commands, achieving code execution on the Cockpit host without valid credentials. The injection occurs during the authentication flow before any credential verification takes place, meaning no login is required to exploit the vulnerability.

- [https://github.com/Jonathan1010/CVE-2026-4631](https://github.com/Jonathan1010/CVE-2026-4631) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-4631.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-4631.svg)


## CVE-2026-4257
 The Contact Form by Supsystic plugin for WordPress is vulnerable to Server-Side Template Injection (SSTI) leading to Remote Code Execution (RCE) in all versions up to, and including, 1.7.36. This is due to the plugin using the Twig `Twig_Loader_String` template engine without sandboxing, combined with the `cfsPreFill` prefill functionality that allows unauthenticated users to inject arbitrary Twig expressions into form field values via GET parameters. This makes it possible for unauthenticated attackers to execute arbitrary PHP functions and OS commands on the server by leveraging Twig's `registerUndefinedFilterCallback()` method to register arbitrary PHP callbacks.

- [https://github.com/Jonathan1010/CVE-2026-4257](https://github.com/Jonathan1010/CVE-2026-4257) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-4257.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-4257.svg)


## CVE-2026-3891
 The Pix for WooCommerce plugin for WordPress is vulnerable to arbitrary file uploads due to missing capability check and missing file type validation in the 'lkn_pix_for_woocommerce_c6_save_settings' function in all versions up to, and including, 1.5.0. This makes it possible for unauthenticated attackers to upload arbitrary files on the affected site's server which may make remote code execution possible.

- [https://github.com/Jonathan1010/CVE-2026-3891](https://github.com/Jonathan1010/CVE-2026-3891) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-3891.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-3891.svg)


## CVE-2026-3844
 The Breeze Cache plugin for WordPress is vulnerable to arbitrary file uploads due to missing file type validation in the 'fetch_gravatar_from_remote' function in all versions up to, and including, 2.4.4. This makes it possible for unauthenticated attackers to upload arbitrary files on the affected site's server which may make remote code execution possible. The vulnerability can only be exploited if "Host Files Locally - Gravatars" is enabled, which is disabled by default.

- [https://github.com/Jonathan1010/CVE-2026-3844](https://github.com/Jonathan1010/CVE-2026-3844) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-3844.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-3844.svg)


## CVE-2026-3584
 The Kali Forms plugin for WordPress is vulnerable to Remote Code Execution in all versions up to, and including, 2.4.9 via the 'form_process' function. This is due to the 'prepare_post_data' function mapping user-supplied keys directly into internal placeholder storage, combined with the use of 'call_user_func' on these placeholder values. This makes it possible for unauthenticated attackers to execute code on the server.

- [https://github.com/Jonathan1010/CVE-2026-3584](https://github.com/Jonathan1010/CVE-2026-3584) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-3584.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-3584.svg)


## CVE-2026-3300
 The Everest Forms Pro plugin for WordPress is vulnerable to Remote Code Execution via PHP Code Injection in all versions up to, and including, 1.9.12. This is due to the Calculation Addon's process_filter() function concatenating user-submitted form field values into a PHP code string without proper escaping before passing it to eval(). The sanitize_text_field() function applied to input does not escape single quotes or other PHP code context characters. This makes it possible for unauthenticated attackers to inject and execute arbitrary PHP code on the server by submitting a crafted value in any string-type form field (text, email, URL, select, radio) when a form uses the "Complex Calculation" feature.

- [https://github.com/Jonathan1010/CVE-2026-3300](https://github.com/Jonathan1010/CVE-2026-3300) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-3300.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-3300.svg)


## CVE-2026-3296
 The Everest Forms plugin for WordPress is vulnerable to PHP Object Injection in all versions up to, and including, 3.4.3 via deserialization of untrusted input from form entry metadata. This is due to the html-admin-page-entries-view.php file calling PHP's native unserialize() on stored entry meta values without passing the allowed_classes parameter. This makes it possible for unauthenticated attackers to inject a serialized PHP object payload through any public Everest Forms form field. The payload survives sanitize_text_field() sanitization (serialization control characters are not stripped) and is stored in the wp_evf_entrymeta database table. When an administrator views entries or views an individual entry, the unsafe unserialize() call processes the stored data without class restrictions.

- [https://github.com/Jonathan1010/CVE-2026-3296](https://github.com/Jonathan1010/CVE-2026-3296) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-3296.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-3296.svg)


## CVE-2026-3055
 Insufficient input validation in NetScaler ADC and NetScaler Gateway when configured as a SAML IDP leading to memory overread

- [https://github.com/Jonathan1010/CVE-2026-3055](https://github.com/Jonathan1010/CVE-2026-3055) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-3055.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-3055.svg)


## CVE-2026-2699
 Customer Managed ShareFile Storage Zones Controller (SZC) allows an unauthenticated attacker to access restricted configuration pages. This leads to changing system configuration and potential remote code execution.

- [https://github.com/Jonathan1010/CVE-2026-2699](https://github.com/Jonathan1010/CVE-2026-2699) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-2699.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-2699.svg)


## CVE-2026-2113
 A security vulnerability has been detected in yuan1994 tpadmin up to 1.3.12. This affects an unknown part in the library /public/static/admin/lib/webuploader/0.1.5/server/preview.php of the component WebUploader. The manipulation leads to deserialization. The attack is possible to be carried out remotely. The exploit has been disclosed publicly and may be used. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/Jonathan1010/CVE-2026-2113](https://github.com/Jonathan1010/CVE-2026-2113) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-2113.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-2113.svg)


## CVE-2026-1830
 The Quick Playground plugin for WordPress is vulnerable to Remote Code Execution in all versions up to, and including, 1.3.1. This is due to insufficient authorization checks on REST API endpoints that expose a sync code and allow arbitrary file uploads. This makes it possible for unauthenticated attackers to retrieve the sync code, upload PHP files with path traversal, and achieve remote code execution on the server.

- [https://github.com/Jonathan1010/CVE-2026-1830](https://github.com/Jonathan1010/CVE-2026-1830) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-1830.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-1830.svg)


## CVE-2026-1731
 BeyondTrust Remote Support (RS) and certain older versions of Privileged Remote Access (PRA) contain a critical pre-authentication remote code execution vulnerability. By sending specially crafted requests, an unauthenticated remote attacker may be able to execute operating system commands in the context of the site user.

- [https://github.com/Jonathan1010/CVE-2026-1731](https://github.com/Jonathan1010/CVE-2026-1731) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-1731.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-1731.svg)


## CVE-2026-1581
 The wpForo Forum plugin for WordPress is vulnerable to time-based SQL Injection via the 'wpfob' parameter in all versions up to, and including, 2.4.14 due to insufficient escaping on the user supplied parameter and lack of sufficient preparation on the existing SQL query. This makes it possible for unauthenticated attackers to append additional SQL queries into already existing queries that can be used to extract sensitive information from the database.

- [https://github.com/Jonathan1010/CVE-2026-1581](https://github.com/Jonathan1010/CVE-2026-1581) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-1581.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-1581.svg)


## CVE-2026-1357
 The Migration, Backup, Staging – WPvivid Backup & Migration plugin for WordPress is vulnerable to Unauthenticated Arbitrary File Upload in versions up to and including 0.9.123. This is due to improper error handling in the RSA decryption process combined with a lack of path sanitization when writing uploaded files. When the plugin fails to decrypt a session key using openssl_private_decrypt(), it does not terminate execution and instead passes the boolean false value to the phpseclib library's AES cipher initialization. The library treats this false value as a string of null bytes, allowing an attacker to encrypt a malicious payload using a predictable null-byte key. Additionally, the plugin accepts filenames from the decrypted payload without sanitization, enabling directory traversal to escape the protected backup directory. This makes it possible for unauthenticated attackers to upload arbitrary PHP files to publicly accessible directories and achieve Remote Code Execution via the wpvivid_action=send_to_site parameter.

- [https://github.com/Jonathan1010/CVE-2026-1357](https://github.com/Jonathan1010/CVE-2026-1357) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-1357.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-1357.svg)


## CVE-2026-1306
 The midi-Synth plugin for WordPress is vulnerable to arbitrary file uploads due to missing file type and file extension validation in the 'export' AJAX action in all versions up to, and including, 1.1.0. This makes it possible for unauthenticated attackers to upload arbitrary files on the affected site's server which may make remote code execution possible granted the attacker can obtain a valid nonce. The nonce is exposed in frontend JavaScript making it trivially accessible to unauthenticated attackers.

- [https://github.com/Jonathan1010/CVE-2026-1306](https://github.com/Jonathan1010/CVE-2026-1306) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-1306.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-1306.svg)


## CVE-2026-0342
Cloud NGFW is not affected by this vulnerability.

- [https://github.com/donxud/PAN-OS-CVE-2026-0342-Defensive-Playbook](https://github.com/donxud/PAN-OS-CVE-2026-0342-Defensive-Playbook) :  ![starts](https://img.shields.io/github/stars/donxud/PAN-OS-CVE-2026-0342-Defensive-Playbook.svg) ![forks](https://img.shields.io/github/forks/donxud/PAN-OS-CVE-2026-0342-Defensive-Playbook.svg)


## CVE-2025-71481
 Shinobi before commit faf94ed6 contains an authentication bypass vulnerability in s.superAuth and superUserAuth that accepts the stored superuser password hash from super.json as a valid password. Attackers who obtain the hash, such as by reading super.json through a file disclosure flaw, can log in as superuser and control all accounts and system settings.

- [https://github.com/googlesky/CVE-2025-71481](https://github.com/googlesky/CVE-2025-71481) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2025-71481.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2025-71481.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)


## CVE-2025-57819
 FreePBX is an open-source web-based graphical user interface. FreePBX 15, 16, and 17 endpoints are vulnerable due to insufficiently sanitized user-supplied data allowing unauthenticated access to FreePBX Administrator leading to arbitrary database manipulation and remote code execution. This issue has been patched in endpoint versions 15.0.66, 16.0.89, and 17.0.3.

- [https://github.com/timgad794/Connected-HTB-Writeup](https://github.com/timgad794/Connected-HTB-Writeup) :  ![starts](https://img.shields.io/github/stars/timgad794/Connected-HTB-Writeup.svg) ![forks](https://img.shields.io/github/forks/timgad794/Connected-HTB-Writeup.svg)


## CVE-2025-57801
 gnark is a zero-knowledge proof system framework. In versions prior to 0.14.0, the Verify function in eddsa.go and ecdsa.go used the S value from a signature without asserting that 0 ≤ S  order, leading to a signature malleability vulnerability. Because gnark’s native EdDSA and ECDSA circuits lack essential constraints, multiple distinct witnesses can satisfy the same public inputs. In protocols where nullifiers or anti-replay checks are derived from R and S, this enables signature malleability and may allow double spending. This issue has been addressed in version 0.14.0.

- [https://github.com/enessubass/hardened-j0-gnark-batch-plume](https://github.com/enessubass/hardened-j0-gnark-batch-plume) :  ![starts](https://img.shields.io/github/stars/enessubass/hardened-j0-gnark-batch-plume.svg) ![forks](https://img.shields.io/github/forks/enessubass/hardened-j0-gnark-batch-plume.svg)


## CVE-2025-30156
 Ceph is an open-source distributed storage platform providing object, block, and file storage. In versions prior to 20.2.4 and 19.2.6, the CephX authentication protocol encrypts tickets with AES-128-CBC in an unauthenticated mode that uses a hard-coded initialization vector and no message authentication, allowing an attacker to forge credentials and gain cluster-wide access. Because the ciphertext is malleable and the monitor will encrypt attacker-chosen entity names, an attacker holding one low-privilege key and able to observe CephX traffic can use the monitor as an encryption oracle and splice ciphertext blocks into valid tickets for privileged entities such as Manager, MDS, and OSD. The same lack of authentication also lets an attacker with CephX permissions escalate privileges by flipping a single bit in a service ticket to set its allow_all field to true. This issue is fixed in versions 20.2.4 and 19.2.6.

- [https://github.com/gengwg/rookguard](https://github.com/gengwg/rookguard) :  ![starts](https://img.shields.io/github/stars/gengwg/rookguard.svg) ![forks](https://img.shields.io/github/forks/gengwg/rookguard.svg)


## CVE-2025-29927
 Next.js is a React framework for building full-stack web applications. Starting in version 1.11.4 and prior to versions 12.3.5, 13.5.9, 14.2.25, and 15.2.3, it is possible to bypass authorization checks within a Next.js application, if the authorization check occurs in middleware. If patching to a safe version is infeasible, it is recommend that you prevent external user requests which contain the x-middleware-subrequest header from reaching your Next.js application. This vulnerability is fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3.

- [https://github.com/Ritinify/CVE-2025-29927-PoC](https://github.com/Ritinify/CVE-2025-29927-PoC) :  ![starts](https://img.shields.io/github/stars/Ritinify/CVE-2025-29927-PoC.svg) ![forks](https://img.shields.io/github/forks/Ritinify/CVE-2025-29927-PoC.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)


## CVE-2025-2992
 A vulnerability classified as critical was found in Tenda FH1202 1.2.0.14(408). Affected by this vulnerability is an unknown functionality of the file /goform/AdvSetWrlsafeset of the component Web Management Interface. The manipulation leads to improper access controls. The attack can be launched remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/pickovven/vulnerable-nextjs-14-CVE-2025-29927](https://github.com/pickovven/vulnerable-nextjs-14-CVE-2025-29927) :  ![starts](https://img.shields.io/github/stars/pickovven/vulnerable-nextjs-14-CVE-2025-29927.svg) ![forks](https://img.shields.io/github/forks/pickovven/vulnerable-nextjs-14-CVE-2025-29927.svg)


## CVE-2024-9506
 Improper regular expression in Vue's parseHTML function leads to a potential regular expression denial of service vulnerability.

- [https://github.com/seeyon-front/vue2](https://github.com/seeyon-front/vue2) :  ![starts](https://img.shields.io/github/stars/seeyon-front/vue2.svg) ![forks](https://img.shields.io/github/forks/seeyon-front/vue2.svg)


## CVE-2024-6783
 A vulnerability has been discovered in Vue, that allows an attacker to perform XSS via prototype pollution. The attacker could change the prototype chain of some properties such as `Object.prototype.staticClass` or `Object.prototype.staticStyle` to execute arbitrary JavaScript code.

- [https://github.com/seeyon-front/vue2](https://github.com/seeyon-front/vue2) :  ![starts](https://img.shields.io/github/stars/seeyon-front/vue2.svg) ![forks](https://img.shields.io/github/forks/seeyon-front/vue2.svg)


## CVE-2024-6782
 Improper access control in Calibre 6.9.0 ~ 7.14.0 allow unauthenticated attackers to achieve remote code execution.

- [https://github.com/M0zartt/CVE-2024-6782-Calibre-Analysis](https://github.com/M0zartt/CVE-2024-6782-Calibre-Analysis) :  ![starts](https://img.shields.io/github/stars/M0zartt/CVE-2024-6782-Calibre-Analysis.svg) ![forks](https://img.shields.io/github/forks/M0zartt/CVE-2024-6782-Calibre-Analysis.svg)


## CVE-2024-4367
 A type check was missing when handling fonts in PDF.js, which would allow arbitrary JavaScript execution in the PDF.js context. This vulnerability affects Firefox  126, Firefox ESR  115.11, and Thunderbird  115.11.

- [https://github.com/h0nayuzu/pdfjs-cve-2024-4367-poc](https://github.com/h0nayuzu/pdfjs-cve-2024-4367-poc) :  ![starts](https://img.shields.io/github/stars/h0nayuzu/pdfjs-cve-2024-4367-poc.svg) ![forks](https://img.shields.io/github/forks/h0nayuzu/pdfjs-cve-2024-4367-poc.svg)


## CVE-2023-29159
 Directory traversal vulnerability in Starlette versions 0.13.5 and later and prior to 0.27.0 allows a remote unauthenticated attacker to view files in a web service which was built using Starlette.

- [https://github.com/dangnguyenducanh/cve-variant-hunt](https://github.com/dangnguyenducanh/cve-variant-hunt) :  ![starts](https://img.shields.io/github/stars/dangnguyenducanh/cve-variant-hunt.svg) ![forks](https://img.shields.io/github/forks/dangnguyenducanh/cve-variant-hunt.svg)


## CVE-2022-27228
 In the vote (aka "Polls, Votes") module before 21.0.100 of Bitrix Site Manager, a remote unauthenticated attacker can execute arbitrary code.

- [https://github.com/krolchonok/bitrix-scanner](https://github.com/krolchonok/bitrix-scanner) :  ![starts](https://img.shields.io/github/stars/krolchonok/bitrix-scanner.svg) ![forks](https://img.shields.io/github/forks/krolchonok/bitrix-scanner.svg)


## CVE-2021-25741
 A security issue was discovered in Kubernetes where a user may be able to create a container with subpath volume mounts to access files & directories outside of the volume, including on the host filesystem.

- [https://github.com/aligirisen/CVE-2021-25741-volume-isolation](https://github.com/aligirisen/CVE-2021-25741-volume-isolation) :  ![starts](https://img.shields.io/github/stars/aligirisen/CVE-2021-25741-volume-isolation.svg) ![forks](https://img.shields.io/github/forks/aligirisen/CVE-2021-25741-volume-isolation.svg)


## CVE-2021-3449
 An OpenSSL TLS server may crash if sent a maliciously crafted renegotiation ClientHello message from a client. If a TLSv1.2 renegotiation ClientHello omits the signature_algorithms extension (where it was present in the initial ClientHello), but includes a signature_algorithms_cert extension then a NULL pointer dereference will result, leading to a crash and a denial of service attack. A server is only vulnerable if it has TLSv1.2 and renegotiation enabled (which is the default configuration). OpenSSL TLS clients are not impacted by this issue. All OpenSSL 1.1.1 versions are affected by this issue. Users of these versions should upgrade to OpenSSL 1.1.1k. OpenSSL 1.0.2 is not impacted by this issue. Fixed in OpenSSL 1.1.1k (Affected 1.1.1-1.1.1j).

- [https://github.com/Purple-Team-Dtt/cve_2021_3449](https://github.com/Purple-Team-Dtt/cve_2021_3449) :  ![starts](https://img.shields.io/github/stars/Purple-Team-Dtt/cve_2021_3449.svg) ![forks](https://img.shields.io/github/forks/Purple-Team-Dtt/cve_2021_3449.svg)


## CVE-2018-11236
 stdlib/canonicalize.c in the GNU C Library (aka glibc or libc6) 2.27 and earlier, when processing very long pathname arguments to the realpath function, could encounter an integer overflow on 32-bit architectures, leading to a stack-based buffer overflow and, potentially, arbitrary code execution.

- [https://github.com/johnyProDev/CVE-2018-11236-Study](https://github.com/johnyProDev/CVE-2018-11236-Study) :  ![starts](https://img.shields.io/github/stars/johnyProDev/CVE-2018-11236-Study.svg) ![forks](https://img.shields.io/github/forks/johnyProDev/CVE-2018-11236-Study.svg)

