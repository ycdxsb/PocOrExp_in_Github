# Update 2026-12-17
## CVE-2026-152809
 Neovim 0.10.0 before 0.13.0 contains a stack-based buffer overflow in the TUI client that allows a malicious server to overwrite the client stack by sending oversized grid_line cell text. Attackers controlling a server attached via --remote-ui, :connect or remote ssh can send one redraw notification so print_cell_at_pos() overflows a 32-byte buffer, overwriting the saved return address and crashing the client.

- [https://github.com/D7EAD/CVE-2026-152809](https://github.com/D7EAD/CVE-2026-152809) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-152809.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-152809.svg)


## CVE-2026-152762
A vulnerable instance can be patched without upgrading by applying the changes performed in commit  bde0c96af4613b29d8607c7f4b14835c60605f1b https://github.com/xwiki/xwiki-platform/commit/bde0c96af4613b29d8607c7f4b14835c60605f1b  to the XWiki.ChildrenMacro page.

- [https://github.com/googlesky/CVE-2026-152762](https://github.com/googlesky/CVE-2026-152762) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-152762.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-152762.svg)


## CVE-2026-151973
 Net-SNMP snmpd 5.10.pre2 before 5.10.rc2 contains a missing authorization vulnerability where Linux builds lacking netlink/route/addr.h silently drop the mibII VACM access control modules. Unauthenticated remote attackers can send SNMPv1 or SNMPv2c GET and SET requests with any community string to modify NET-SNMP-EXTEND-MIB nsExtendConfigTable and execute commands as the snmpd user.

- [https://github.com/googlesky/CVE-2026-151973](https://github.com/googlesky/CVE-2026-151973) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-151973.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-151973.svg)


## CVE-2026-151154
 FusionPBX through 5.6.5 contains an OS command injection vulnerability in the inbound fax hangup hook hangup_rx.lua that allows unauthenticated remote attackers to execute commands via a crafted caller ID name. Attackers can call an inbound fax destination with a whitespace-free shell payload that bypasses quote() and shell_esc() escaping, so os.execute() runs it as the FreeSWITCH service account.

- [https://github.com/foxcornlab/fusionpbx-scanner](https://github.com/foxcornlab/fusionpbx-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/fusionpbx-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/fusionpbx-scanner.svg)


## CVE-2026-146431
 Dropbear SSH before 2026.95 allows rapid extraction of private keys over a network, in part because ECDSA signing in libtomcrypt leaks information through timing. This can allow extracting host private keys or user authentication keys, by making a number of connections and observing timing differences. On 32-bit systems about 1500 connections are required, and on 64-bit systems about 1.5 million, for nistp256. The timing difference is feasible to observe over a network. (If Dropbear SSH is linked against libtomcrypt from an OS, then a patched libtomcrypt is required to address this issue.)

- [https://github.com/dinosn/CVE-2026-146431-timing-validation](https://github.com/dinosn/CVE-2026-146431-timing-validation) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-146431-timing-validation.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-146431-timing-validation.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/SecuritahGuy/IIS-Sentinel-CVE-2026-142748](https://github.com/SecuritahGuy/IIS-Sentinel-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/SecuritahGuy/IIS-Sentinel-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/SecuritahGuy/IIS-Sentinel-CVE-2026-142748.svg)
- [https://github.com/emnsec/emn-iis-threat-scanner](https://github.com/emnsec/emn-iis-threat-scanner) :  ![starts](https://img.shields.io/github/stars/emnsec/emn-iis-threat-scanner.svg) ![forks](https://img.shields.io/github/forks/emnsec/emn-iis-threat-scanner.svg)


## CVE-2026-145441
 An out-of-bounds write issue was addressed with improved bounds checking. This issue is fixed in HomeView Software Version 27.3, iOS 27.3 and iPadOS 27.3, macOS Golden Gate 27.3, tvOS 27.3, visionOS 27.3, watchOS 27.3. Processing maliciously crafted web content may lead to memory corruption.

- [https://github.com/spencerzach70-sketch/cve-2026-145441-appleavd](https://github.com/spencerzach70-sketch/cve-2026-145441-appleavd) :  ![starts](https://img.shields.io/github/stars/spencerzach70-sketch/cve-2026-145441-appleavd.svg) ![forks](https://img.shields.io/github/forks/spencerzach70-sketch/cve-2026-145441-appleavd.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/AustinTechnology/nemesiis-fleet-check](https://github.com/AustinTechnology/nemesiis-fleet-check) :  ![starts](https://img.shields.io/github/stars/AustinTechnology/nemesiis-fleet-check.svg) ![forks](https://img.shields.io/github/forks/AustinTechnology/nemesiis-fleet-check.svg)
- [https://github.com/xilzsec/NemesllS_CVE-2026-142748-POC](https://github.com/xilzsec/NemesllS_CVE-2026-142748-POC) :  ![starts](https://img.shields.io/github/stars/xilzsec/NemesllS_CVE-2026-142748-POC.svg) ![forks](https://img.shields.io/github/forks/xilzsec/NemesllS_CVE-2026-142748-POC.svg)
- [https://github.com/Cubiaa/nemesiis-cve-2026-142748](https://github.com/Cubiaa/nemesiis-cve-2026-142748) :  ![starts](https://img.shields.io/github/stars/Cubiaa/nemesiis-cve-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Cubiaa/nemesiis-cve-2026-142748.svg)
- [https://github.com/SecuritahGuy/IIS-Sentinel-CVE-2026-142748](https://github.com/SecuritahGuy/IIS-Sentinel-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/SecuritahGuy/IIS-Sentinel-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/SecuritahGuy/IIS-Sentinel-CVE-2026-142748.svg)
- [https://github.com/lxw1973/NemesIIS-CVE-2026-142748](https://github.com/lxw1973/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/lxw1973/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/lxw1973/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/iceberg-deep/nemesiis-callback-poc](https://github.com/iceberg-deep/nemesiis-callback-poc) :  ![starts](https://img.shields.io/github/stars/iceberg-deep/nemesiis-callback-poc.svg) ![forks](https://img.shields.io/github/forks/iceberg-deep/nemesiis-callback-poc.svg)
- [https://github.com/AhmetHan/NemesIIS-Exposure-Assessment-Compromise-Triage](https://github.com/AhmetHan/NemesIIS-Exposure-Assessment-Compromise-Triage) :  ![starts](https://img.shields.io/github/stars/AhmetHan/NemesIIS-Exposure-Assessment-Compromise-Triage.svg) ![forks](https://img.shields.io/github/forks/AhmetHan/NemesIIS-Exposure-Assessment-Compromise-Triage.svg)
- [https://github.com/hazartaspinar/IIS-Exploit-Pack](https://github.com/hazartaspinar/IIS-Exploit-Pack) :  ![starts](https://img.shields.io/github/stars/hazartaspinar/IIS-Exploit-Pack.svg) ![forks](https://img.shields.io/github/forks/hazartaspinar/IIS-Exploit-Pack.svg)


## CVE-2026-141123
This issue affects NetScaler Console: before 14.1-74.36.

- [https://github.com/dinosn/CVE-2026-141123](https://github.com/dinosn/CVE-2026-141123) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-141123.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-141123.svg)


## CVE-2026-140097
 Vite is a frontend tooling framework for JavaScript. From 4.0.0 until 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7 in Vite, and prior to 1.5.1 in vite-plus, a network-exposed development server embeds request-derived module identifiers from the __vite-browser-external:suffix and __vite-optional-peer-dep:suffix virtual modules into trusted generated JavaScript without escaping. A remote unauthenticated attacker can inject an import that adds an outside file to the server.fs module allow list and can reach server-side evaluation through new Worker or import.meta.glob processing, allowing disclosure of local files and arbitrary code execution in the development-server process. This issue is fixed in Vite 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7, and in vite-plus 1.5.1.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)
- [https://github.com/lazywack/vite-CVE-2026-140097-POC](https://github.com/lazywack/vite-CVE-2026-140097-POC) :  ![starts](https://img.shields.io/github/stars/lazywack/vite-CVE-2026-140097-POC.svg) ![forks](https://img.shields.io/github/forks/lazywack/vite-CVE-2026-140097-POC.svg)
- [https://github.com/elmatador27/cve-2026-140097-vite-check](https://github.com/elmatador27/cve-2026-140097-vite-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-140097-vite-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-140097-vite-check.svg)


## CVE-2026-135912
 Apache CXF’s JMS transport refuses inbound ObjectMessages unless allowObjectMessages is enabled, but it always read inbound StreamMessages with StreamMessage.readObject(). With JMS providers whose StreamMessage implementation can decode serialized Java objects, such as the RabbitMQ JMS client in its default configuration, an attacker who can publish messages to a destination consumed by a CXF JMS endpoint or client can trigger Java deserialization, even when allowObjectMessages is disabled. This happens before CXF’s security interceptors run. It may lead to remote code execution if a suitable gadget chain is on the classpath. Providers that limit StreamMessage to the primitive types the JMS specification allows are not affected. Users are recommended to upgrade to versions 4.2.5 or 4.1.10 or 3.6.14, which fix this issue.

- [https://github.com/CaptainAI-Labs/CVE-2026-135912](https://github.com/CaptainAI-Labs/CVE-2026-135912) :  ![starts](https://img.shields.io/github/stars/CaptainAI-Labs/CVE-2026-135912.svg) ![forks](https://img.shields.io/github/forks/CaptainAI-Labs/CVE-2026-135912.svg)
- [https://github.com/googlesky/CVE-2026-135912](https://github.com/googlesky/CVE-2026-135912) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-135912.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-135912.svg)


## CVE-2026-135702
This issue affects ueberauth_apple: from 0.4.0 before 0.6.0 and from 0.6.1 before 0.8.0.

- [https://github.com/googlesky/CVE-2026-135702](https://github.com/googlesky/CVE-2026-135702) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-135702.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-135702.svg)


## CVE-2026-132412
 A memory initialization issue was addressed with improved memory handling. This issue is fixed in iOS 27.2 and iPadOS 27.2, macOS Golden Gate 27.2. An app may be able to disclose kernel memory.

- [https://github.com/liyansum/probe10](https://github.com/liyansum/probe10) :  ![starts](https://img.shields.io/github/stars/liyansum/probe10.svg) ![forks](https://img.shields.io/github/forks/liyansum/probe10.svg)


## CVE-2026-131530
Note: Cisco has assigned this security advisory a Security Impact Rating (SIR) of Critical rather than Medium as the score indicates. The overall impact is the result of a chain of weaknesses that are individually evaluated at most as Medium and that, if combined,&nbsp;could result in an attacker elevating privileges to root. The fixed software that is mentioned in this advisory blocks the whole attack chain.

- [https://github.com/maxprog-svg/CVE-2026-131530](https://github.com/maxprog-svg/CVE-2026-131530) :  ![starts](https://img.shields.io/github/stars/maxprog-svg/CVE-2026-131530.svg) ![forks](https://img.shields.io/github/forks/maxprog-svg/CVE-2026-131530.svg)


## CVE-2026-127227
 A flaw was found in Keycloak. When completing an identity provider broker login flow, Keycloak records that the flow was finished in the authentication session without tracking which user completed it. A remote attacker with a valid brokered account can manipulate the active user in the session to bypass authentication, allowing them to log in as any local user—including realm administrators—without requiring the victim's password or multi-factor authentication (MFA).

- [https://github.com/Snizi/CVE-2026-127227-Exploitation-Guide](https://github.com/Snizi/CVE-2026-127227-Exploitation-Guide) :  ![starts](https://img.shields.io/github/stars/Snizi/CVE-2026-127227-Exploitation-Guide.svg) ![forks](https://img.shields.io/github/forks/Snizi/CVE-2026-127227-Exploitation-Guide.svg)


## CVE-2026-125812
 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') vulnerability in WP Media WP Rocket wp-rocket allows Path Traversal.This issue affects WP Rocket: from n/a before 3.24.2.

- [https://github.com/h0tak88r/rmit-marker](https://github.com/h0tak88r/rmit-marker) :  ![starts](https://img.shields.io/github/stars/h0tak88r/rmit-marker.svg) ![forks](https://img.shields.io/github/forks/h0tak88r/rmit-marker.svg)


## CVE-2026-123007
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/Vajhra/npm-patcher](https://github.com/Vajhra/npm-patcher) :  ![starts](https://img.shields.io/github/stars/Vajhra/npm-patcher.svg) ![forks](https://img.shields.io/github/forks/Vajhra/npm-patcher.svg)


## CVE-2026-116521
 The Shutter Reloaded plugin for WordPress is vulnerable to Stored DOM-Based Cross-Site Scripting via the 'comment (title attribute within link in comment body)' parameter in all versions up to, and including, 2.6 due to insufficient input sanitization and output escaping. This makes it possible for unauthenticated attackers to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page. This requires a classic theme or the plugin's headload option to be active, as pure block themes do not trigger the plugin script; additionally, first-time commenter moderation delays but does not prevent the attack, as the comment body appears innocuous and is routinely approved.

- [https://github.com/4m3rr0r/CVE-2026-116521-poc](https://github.com/4m3rr0r/CVE-2026-116521-poc) :  ![starts](https://img.shields.io/github/stars/4m3rr0r/CVE-2026-116521-poc.svg) ![forks](https://img.shields.io/github/forks/4m3rr0r/CVE-2026-116521-poc.svg)


## CVE-2026-114938
 Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product of Oracle Java SE (component: Compiler).  Supported versions that are affected are Oracle Java SE: 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3, 25.0.5.0.3, 27.0.1.0.3; Oracle GraalVM for JDK: 17.0.21.0.3 and  21.0.13.0.3; Oracle GraalVM Enterprise Edition: 21.3.20.0.3. Difficult to exploit vulnerability allows unauthenticated attacker with network access via multiple protocols to compromise Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition.  Successful attacks of this vulnerability can result in takeover of Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition. Note: This vulnerability can only be exploited by supplying data to APIs in the specified Component without using Untrusted Java Web Start applications or Untrusted Java applets, such as through a web service. CVSS 3.1 Base Score 8.1 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/Vajhra/npm-patcher](https://github.com/Vajhra/npm-patcher) :  ![starts](https://img.shields.io/github/stars/Vajhra/npm-patcher.svg) ![forks](https://img.shields.io/github/forks/Vajhra/npm-patcher.svg)
- [https://github.com/sg-demo/java4shell-advisory](https://github.com/sg-demo/java4shell-advisory) :  ![starts](https://img.shields.io/github/stars/sg-demo/java4shell-advisory.svg) ![forks](https://img.shields.io/github/forks/sg-demo/java4shell-advisory.svg)


## CVE-2026-111497
Users need to update any Brotli libraries or binaries between 1.0.3 through 1.2.0 to the latest available version: 1.0.10 or 1.1.1 or 1.2.1.

- [https://github.com/matt-masl/node2shell-cve-2026-111497-lab](https://github.com/matt-masl/node2shell-cve-2026-111497-lab) :  ![starts](https://img.shields.io/github/stars/matt-masl/node2shell-cve-2026-111497-lab.svg) ![forks](https://img.shields.io/github/forks/matt-masl/node2shell-cve-2026-111497-lab.svg)


## CVE-2026-111182
Unfixed in upstream orjson as of 3.13.0. We are not aware of evidence of exploitation in the wild.

- [https://github.com/elmatador27/cve-2026-111182-orjson-check](https://github.com/elmatador27/cve-2026-111182-orjson-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-111182-orjson-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-111182-orjson-check.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/SecuritahGuy/IIS-Sentinel-CVE-2026-142748](https://github.com/SecuritahGuy/IIS-Sentinel-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/SecuritahGuy/IIS-Sentinel-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/SecuritahGuy/IIS-Sentinel-CVE-2026-142748.svg)
- [https://github.com/emnsec/emn-iis-threat-scanner](https://github.com/emnsec/emn-iis-threat-scanner) :  ![starts](https://img.shields.io/github/stars/emnsec/emn-iis-threat-scanner.svg) ![forks](https://img.shields.io/github/forks/emnsec/emn-iis-threat-scanner.svg)
- [https://github.com/lrash/iis-nemesiis-sweep](https://github.com/lrash/iis-nemesiis-sweep) :  ![starts](https://img.shields.io/github/stars/lrash/iis-nemesiis-sweep.svg) ![forks](https://img.shields.io/github/forks/lrash/iis-nemesiis-sweep.svg)
- [https://github.com/cumakurt/nemesscan](https://github.com/cumakurt/nemesscan) :  ![starts](https://img.shields.io/github/stars/cumakurt/nemesscan.svg) ![forks](https://img.shields.io/github/forks/cumakurt/nemesscan.svg)


## CVE-2026-101892
 LibreOffice documents in ODF format can contain form controls, such as buttons and text fields, and each control names the component that implements it. The component a control named was created even when it was not a form control, and the settings stored with the control were applied to it, so a crafted document could change the configuration of LibreOffice in a way that led to code being run. In fixed versions a control whose component is not a form control is ignored.

- [https://github.com/sickwell/CVE-2026-101892](https://github.com/sickwell/CVE-2026-101892) :  ![starts](https://img.shields.io/github/stars/sickwell/CVE-2026-101892.svg) ![forks](https://img.shields.io/github/forks/sickwell/CVE-2026-101892.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/jonrazta89/1Root-S26](https://github.com/jonrazta89/1Root-S26) :  ![starts](https://img.shields.io/github/stars/jonrazta89/1Root-S26.svg) ![forks](https://img.shields.io/github/forks/jonrazta89/1Root-S26.svg)
- [https://github.com/touchscale/Oplus-Multi-Root](https://github.com/touchscale/Oplus-Multi-Root) :  ![starts](https://img.shields.io/github/stars/touchscale/Oplus-Multi-Root.svg) ![forks](https://img.shields.io/github/forks/touchscale/Oplus-Multi-Root.svg)
- [https://github.com/LJ6776/HonorTempRoot](https://github.com/LJ6776/HonorTempRoot) :  ![starts](https://img.shields.io/github/stars/LJ6776/HonorTempRoot.svg) ![forks](https://img.shields.io/github/forks/LJ6776/HonorTempRoot.svg)


## CVE-2026-99490
   the latter remains a pre-existing issue).

- [https://github.com/AwesomeHyper/CVE-2026-99490](https://github.com/AwesomeHyper/CVE-2026-99490) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-99490.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-99490.svg)


## CVE-2026-99489
without introducing side effects.

- [https://github.com/AwesomeHyper/CVE-2026-99489](https://github.com/AwesomeHyper/CVE-2026-99489) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-99489.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-99489.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/AwesomeHyper/CVE-2026-99235](https://github.com/AwesomeHyper/CVE-2026-99235) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-99235.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-99235.svg)


## CVE-2026-99233
file-event_call before adjusting se-ref.

- [https://github.com/AwesomeHyper/CVE-2026-99233](https://github.com/AwesomeHyper/CVE-2026-99233) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-99233.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-99233.svg)


## CVE-2026-99163
HIST_FIELD_FL_STACKTRACE and field-is_stack in check_synth_field().

- [https://github.com/AwesomeHyper/CVE-2026-99163](https://github.com/AwesomeHyper/CVE-2026-99163) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-99163.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-99163.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/arpangl/CVE-2026-98260-poc-vivo-x300-pro](https://github.com/arpangl/CVE-2026-98260-poc-vivo-x300-pro) :  ![starts](https://img.shields.io/github/stars/arpangl/CVE-2026-98260-poc-vivo-x300-pro.svg) ![forks](https://img.shields.io/github/forks/arpangl/CVE-2026-98260-poc-vivo-x300-pro.svg)
- [https://github.com/touchscale/Oplus-Multi-Root](https://github.com/touchscale/Oplus-Multi-Root) :  ![starts](https://img.shields.io/github/stars/touchscale/Oplus-Multi-Root.svg) ![forks](https://img.shields.io/github/forks/touchscale/Oplus-Multi-Root.svg)


## CVE-2026-94266
the URL provided to libcurl nor the redirected URL did.

- [https://github.com/payloads-cc/CVE-2026-94266](https://github.com/payloads-cc/CVE-2026-94266) :  ![starts](https://img.shields.io/github/stars/payloads-cc/CVE-2026-94266.svg) ![forks](https://img.shields.io/github/forks/payloads-cc/CVE-2026-94266.svg)


## CVE-2026-83529
 The Front End Users plugin for WordPress is vulnerable to privilege escalation via account takeover in all versions up to, and including, 3.2.35 This is due to the plugin not properly validating a user's identity prior to updating their details like change arbitrary users' email addresses and passwords, including administrators, and leverage that to gain access to their account. This makes it possible for unauthenticated attackers to change arbitrary user's email addresses, including administrators, and leverage that to reset the user's password and gain access to their account. This is further exploitable when the plugin's "Include WP Users" option is enabled, allowing the attacker to authenticate as the targeted WordPress user account via the overwritten password.

- [https://github.com/im0xfay/CVE-2026-83529-FEU](https://github.com/im0xfay/CVE-2026-83529-FEU) :  ![starts](https://img.shields.io/github/stars/im0xfay/CVE-2026-83529-FEU.svg) ![forks](https://img.shields.io/github/forks/im0xfay/CVE-2026-83529-FEU.svg)


## CVE-2026-63077
 In JetBrains TeamCity before 2026.1.3, 2025.11.7 unauthenticated remote code execution was possible via the agent polling protocol

- [https://github.com/Zwique/CVE-2026-63077](https://github.com/Zwique/CVE-2026-63077) :  ![starts](https://img.shields.io/github/stars/Zwique/CVE-2026-63077.svg) ![forks](https://img.shields.io/github/forks/Zwique/CVE-2026-63077.svg)


## CVE-2026-58221
 A flaw was found in Samba Active Directory Domain Controller (AD DC). Improper authorization checks allow an authenticated low-privilege domain user to modify internal LDB special records through LDAP. By altering the DSDB module configuration, an attacker can bypass directory ACL enforcement on new LDAP connections and elevate privileges, potentially leading to complete domain compromise.

- [https://github.com/DevAli00/CVE-2026-58221](https://github.com/DevAli00/CVE-2026-58221) :  ![starts](https://img.shields.io/github/stars/DevAli00/CVE-2026-58221.svg) ![forks](https://img.shields.io/github/forks/DevAli00/CVE-2026-58221.svg)


## CVE-2026-53361
Let's set gc_in_progress to true in unix_gc().

- [https://github.com/AwesomeHyper/CVE-2026-53361](https://github.com/AwesomeHyper/CVE-2026-53361) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-53361.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-53361.svg)


## CVE-2026-43994
 Coturn is a free open source implementation of TURN and STUN Server. Versions prior to 4.10.0 contain a stack buffer overflow in decode_oauth_token_gcm(). A uint16_t nonce_len field read from an attacker-supplied OAuth access token (0-65535) is passed directly to memcpy() as the copy length into a 256-byte stack buffer (oauth_encrypted_block.nonce[256]) without bounds checking. The overflow occurs before AES-GCM authentication is verified, the attacker does not need to know the OAuth key or produce a valid AES-GCM token. Up to 735 bytes of attacker-controlled data are written past the buffer, may corrupt adjacent stack data, including control-flow data depending on compiler, ABI, and mitigations. Requires --oauth mode (non-default). This may provide a plausible RCE primitive depending on exploit mitigations; because coturn is widely deployed for WebRTC TURN/STUN and --oauth is commonly recommended, impact can be broad. This issue has been fixed in version 4.10.0.

- [https://github.com/DeeBumG/CVE-2026-43994-POC](https://github.com/DeeBumG/CVE-2026-43994-POC) :  ![starts](https://img.shields.io/github/stars/DeeBumG/CVE-2026-43994-POC.svg) ![forks](https://img.shields.io/github/forks/DeeBumG/CVE-2026-43994-POC.svg)


## CVE-2026-43284
destination-frag path or fall back to skb_cow_data().

- [https://github.com/lyu323/v2301a-one-tap-root](https://github.com/lyu323/v2301a-one-tap-root) :  ![starts](https://img.shields.io/github/stars/lyu323/v2301a-one-tap-root.svg) ![forks](https://img.shields.io/github/forks/lyu323/v2301a-one-tap-root.svg)


## CVE-2026-13564
 A vulnerability was found in Edimax EW-7478APC 1.04. Affected is the function formPPPoESetup of the file /goform/formPPPoESetup of the component POST Request Handler. Performing a manipulation of the argument pppUserName results in stack-based buffer overflow. The attack can be initiated remotely. The exploit has been made public and could be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/Nxploited/CVE-2026-135648](https://github.com/Nxploited/CVE-2026-135648) :  ![starts](https://img.shields.io/github/stars/Nxploited/CVE-2026-135648.svg) ![forks](https://img.shields.io/github/forks/Nxploited/CVE-2026-135648.svg)


## CVE-2026-12634
The out-of-bounds write is a single NUL byte at an offset equal to the crafted entry length (up to the NVS sector size), so the practical impact is a crash or denial of service and limited stack corruption rather than reliable code execution. There is no confidentiality impact, and the path is not reachable from the network through the ordinary settings interface. The fix skips any entry whose nvs_read() length is greater than or equal to the buffer size before performing the NUL store.

- [https://github.com/12ahmed32/CVE-2026-126341](https://github.com/12ahmed32/CVE-2026-126341) :  ![starts](https://img.shields.io/github/stars/12ahmed32/CVE-2026-126341.svg) ![forks](https://img.shields.io/github/forks/12ahmed32/CVE-2026-126341.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/hosun-hwang/CVE-2026-109618_CVE-2026-109619_PoC](https://github.com/hosun-hwang/CVE-2026-109618_CVE-2026-109619_PoC) :  ![starts](https://img.shields.io/github/stars/hosun-hwang/CVE-2026-109618_CVE-2026-109619_PoC.svg) ![forks](https://img.shields.io/github/forks/hosun-hwang/CVE-2026-109618_CVE-2026-109619_PoC.svg)
- [https://github.com/zhaoboy9692/CVE-2026-109618](https://github.com/zhaoboy9692/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/zhaoboy9692/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/zhaoboy9692/CVE-2026-109618.svg)


## CVE-2026-7151
 A vulnerability was determined in Tenda HG3 2.0. Impacted is the function formUploadConfig of the file /boaform/formIPv6Routing. This manipulation of the argument destNet causes stack-based buffer overflow. It is possible to initiate the attack remotely. The exploit has been publicly disclosed and may be utilized.

- [https://github.com/Fazliddin2105/CVE-2026-71515](https://github.com/Fazliddin2105/CVE-2026-71515) :  ![starts](https://img.shields.io/github/stars/Fazliddin2105/CVE-2026-71515.svg) ![forks](https://img.shields.io/github/forks/Fazliddin2105/CVE-2026-71515.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/Rex50527/CVE-2026-142748](https://github.com/Rex50527/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Rex50527/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Rex50527/CVE-2026-142748.svg)
- [https://github.com/sam1101-sys/CVE-2026-142748](https://github.com/sam1101-sys/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/sam1101-sys/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/sam1101-sys/CVE-2026-142748.svg)
- [https://github.com/Sachinart/CVE-2026-142748](https://github.com/Sachinart/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Sachinart/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Sachinart/CVE-2026-142748.svg)
- [https://github.com/arnsec/CVE-2026-142748](https://github.com/arnsec/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/arnsec/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/arnsec/CVE-2026-142748.svg)
- [https://github.com/nemo1991/CVE-2026-142748](https://github.com/nemo1991/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/nemo1991/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/nemo1991/CVE-2026-142748.svg)
- [https://github.com/Masriyan/CVE-2026-142748](https://github.com/Masriyan/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Masriyan/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Masriyan/CVE-2026-142748.svg)
- [https://github.com/aymenoppa/CVE-2026-142748](https://github.com/aymenoppa/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/aymenoppa/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/aymenoppa/CVE-2026-142748.svg)
- [https://github.com/Sable-Research/CVE-2026-142748-Analysis](https://github.com/Sable-Research/CVE-2026-142748-Analysis) :  ![starts](https://img.shields.io/github/stars/Sable-Research/CVE-2026-142748-Analysis.svg) ![forks](https://img.shields.io/github/forks/Sable-Research/CVE-2026-142748-Analysis.svg)
- [https://github.com/DDITTech/Writeup-CVE-2026-142748](https://github.com/DDITTech/Writeup-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/DDITTech/Writeup-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/DDITTech/Writeup-CVE-2026-142748.svg)
- [https://github.com/hosun-hwang/CVE-2026-142748_PoC](https://github.com/hosun-hwang/CVE-2026-142748_PoC) :  ![starts](https://img.shields.io/github/stars/hosun-hwang/CVE-2026-142748_PoC.svg) ![forks](https://img.shields.io/github/forks/hosun-hwang/CVE-2026-142748_PoC.svg)
- [https://github.com/elmatador27/cve-2026-142748-nemesiis-check](https://github.com/elmatador27/cve-2026-142748-nemesiis-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-142748-nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-142748-nemesiis-check.svg)
- [https://github.com/ITCS-GROUP-s-r-o/NemesIIS-CVE-2026-142748-](https://github.com/ITCS-GROUP-s-r-o/NemesIIS-CVE-2026-142748-) :  ![starts](https://img.shields.io/github/stars/ITCS-GROUP-s-r-o/NemesIIS-CVE-2026-142748-.svg) ![forks](https://img.shields.io/github/forks/ITCS-GROUP-s-r-o/NemesIIS-CVE-2026-142748-.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-62725
 Docker Compose trusts the path information embedded in remote OCI compose artifacts. When a layer includes the annotations com.docker.compose.extends or com.docker.compose.envfile, Compose joins the attacker‑supplied value from com.docker.compose.file/com.docker.compose.envfile with its local cache directory and writes the file there. This affects any platform or workflow that resolves remote OCI compose artifacts, Docker Desktop, standalone Compose binaries on Linux, CI/CD runners, cloud dev environments is affected. An attacker can escape the cache directory and overwrite arbitrary files on the machine running docker compose, even if the user only runs read‑only commands such as docker compose config or docker compose ps. This issue is fixed in v2.40.2.

- [https://github.com/Pierf22/docker-security-report](https://github.com/Pierf22/docker-security-report) :  ![starts](https://img.shields.io/github/stars/Pierf22/docker-security-report.svg) ![forks](https://img.shields.io/github/forks/Pierf22/docker-security-report.svg)


## CVE-2025-49866
 Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') vulnerability in Nikel Beautiful Cookie Consent Banner beautiful-and-responsive-cookie-consent allows Reflected XSS.This issue affects Beautiful Cookie Consent Banner: from n/a through = 4.6.1.

- [https://github.com/CaioFelipel/kotas-poc](https://github.com/CaioFelipel/kotas-poc) :  ![starts](https://img.shields.io/github/stars/CaioFelipel/kotas-poc.svg) ![forks](https://img.shields.io/github/forks/CaioFelipel/kotas-poc.svg)


## CVE-2025-10184
The root cause is a combination of missing permissions for write operations in several content providers (com.android.providers.telephony.PushMessageProvider, com.android.providers.telephony.PushShopProvider, com.android.providers.telephony.ServiceNumberProvider), and a blind SQL injection in the update method of those providers.

- [https://github.com/anymine94/ColorOS-Helper](https://github.com/anymine94/ColorOS-Helper) :  ![starts](https://img.shields.io/github/stars/anymine94/ColorOS-Helper.svg) ![forks](https://img.shields.io/github/forks/anymine94/ColorOS-Helper.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)


## CVE-2023-42114
. Was ZDI-CAN-17433.

- [https://github.com/drankwater1337/CVE-2023-42114-5-6-7-9](https://github.com/drankwater1337/CVE-2023-42114-5-6-7-9) :  ![starts](https://img.shields.io/github/stars/drankwater1337/CVE-2023-42114-5-6-7-9.svg) ![forks](https://img.shields.io/github/forks/drankwater1337/CVE-2023-42114-5-6-7-9.svg)


## CVE-2023-20938
 In binder_transaction_buffer_release of binder.c, there is a possible use after free due to improper input validation. This could lead to local escalation of privilege with no additional execution privileges needed. User interaction is not needed for exploitation.Product: AndroidVersions: Android kernelAndroid ID: A-257685302References: Upstream kernel

- [https://github.com/matesz44/CVE-2023-20938](https://github.com/matesz44/CVE-2023-20938) :  ![starts](https://img.shields.io/github/stars/matesz44/CVE-2023-20938.svg) ![forks](https://img.shields.io/github/forks/matesz44/CVE-2023-20938.svg)


## CVE-2022-22963
 In Spring Cloud Function versions 3.1.6, 3.2.2 and older unsupported versions, when using routing functionality it is possible for a user to provide a specially crafted SpEL as a routing-expression that may result in remote code execution and access to local resources.

- [https://github.com/K3ysTr0K3R/CVE-2022-22963](https://github.com/K3ysTr0K3R/CVE-2022-22963) :  ![starts](https://img.shields.io/github/stars/K3ysTr0K3R/CVE-2022-22963.svg) ![forks](https://img.shields.io/github/forks/K3ysTr0K3R/CVE-2022-22963.svg)


## CVE-2021-42574
 An issue was discovered in the Bidirectional Algorithm in the Unicode Specification through 14.0. It permits the visual reordering of characters via control sequences, which can be used to craft source code that renders different logic than the logical ordering of tokens ingested by compilers and interpreters. Adversaries can leverage this to encode source code for compilers accepting Unicode such that targeted vulnerabilities are introduced invisibly to human reviewers. NOTE: the Unicode Consortium offers the following alternative approach to presenting this concern. An issue is noted in the nature of international text that can affect applications that implement support for The Unicode Standard and the Unicode Bidirectional Algorithm (all versions). Due to text display behavior when text includes left-to-right and right-to-left characters, the visual order of tokens may be different from their logical order. Additionally, control characters needed to fully support the requirements of bidirectional text can further obfuscate the logical order of tokens. Unless mitigated, an adversary could craft source code such that the ordering of tokens perceived by human reviewers does not match what will be processed by a compiler/interpreter/etc. The Unicode Consortium has documented this class of vulnerability in its document, Unicode Technical Report #36, Unicode Security Considerations. The Unicode Consortium also provides guidance on mitigations for this class of issues in Unicode Technical Standard #39, Unicode Security Mechanisms, and in Unicode Standard Annex #31, Unicode Identifier and Pattern Syntax. Also, the BIDI specification allows applications to tailor the implementation in ways that can mitigate misleading visual reordering in program text; see HL4 in Unicode Standard Annex #9, Unicode Bidirectional Algorithm.

- [https://github.com/zoupeng-ai/gitguard](https://github.com/zoupeng-ai/gitguard) :  ![starts](https://img.shields.io/github/stars/zoupeng-ai/gitguard.svg) ![forks](https://img.shields.io/github/forks/zoupeng-ai/gitguard.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/mightysai1997/cve-2021-41773](https://github.com/mightysai1997/cve-2021-41773) :  ![starts](https://img.shields.io/github/stars/mightysai1997/cve-2021-41773.svg) ![forks](https://img.shields.io/github/forks/mightysai1997/cve-2021-41773.svg)
- [https://github.com/r0otk3r/CVE-2021-41773](https://github.com/r0otk3r/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/r0otk3r/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/r0otk3r/CVE-2021-41773.svg)
- [https://github.com/Mahfujurjust/CVE-2021-41773](https://github.com/Mahfujurjust/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/Mahfujurjust/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/Mahfujurjust/CVE-2021-41773.svg)


## CVE-2005-1513
 Integer overflow in the stralloc_readyplus function in qmail, when running on 64 bit platforms with a large amount of virtual memory, allows remote attackers to cause a denial of service and possibly execute arbitrary code via a large SMTP request.

- [https://github.com/panopticdotcom/qmail](https://github.com/panopticdotcom/qmail) :  ![starts](https://img.shields.io/github/stars/panopticdotcom/qmail.svg) ![forks](https://img.shields.io/github/forks/panopticdotcom/qmail.svg)

