# Update 2027-01-01
## CVE-2026-162579
 Dograh before 1.56.0 contains an incorrect permission assignment vulnerability in its MinIO storage backend that grants anonymous users write, delete and list access on the voice-audio bucket. Unauthenticated attackers can send requests to the proxied /voice-audio/ path to list, upload, overwrite and delete call recordings, transcripts and knowledge base files.

- [https://github.com/superslop/CVE-2026-162579](https://github.com/superslop/CVE-2026-162579) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-162579.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-162579.svg)


## CVE-2026-162538
 Formbricks before 4.7.0 contains a missing authentication vulnerability in the Google Sheets OAuth callback route that allows unauthenticated attackers to modify another tenant's integration via the state parameter. Attackers who know an environment id can reset the integration to delete survey-to-spreadsheet mappings or bind their own Google account to capture survey responses.

- [https://github.com/superslop/CVE-2026-162538](https://github.com/superslop/CVE-2026-162538) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-162538.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-162538.svg)


## CVE-2026-162442
 SQLite 3.55.0 contains an uncontrolled recursion vulnerability in sqlite3ExprCodeGeneratedColumn() in src/expr.c that allows attackers to exhaust the stack by bypassing expression depth limits. Attackers can supply a database file or SQL defining chained VIRTUAL generated columns wrapping deeply nested function calls to crash the host process.

- [https://github.com/MohamedXploit/CVE-2026-162442](https://github.com/MohamedXploit/CVE-2026-162442) :  ![starts](https://img.shields.io/github/stars/MohamedXploit/CVE-2026-162442.svg) ![forks](https://img.shields.io/github/forks/MohamedXploit/CVE-2026-162442.svg)


## CVE-2026-162436
 MediaMTX 1.6.0 before 1.22.0 contains an authentication bypass vulnerability in Path.validate() that converts deprecated per-path credentials into rules matching every path for all_others entries. Unauthenticated remote clients can read protected live streams, play back recordings, and publish to protected paths without configured credentials or IP restrictions.

- [https://github.com/superslop/CVE-2026-162436](https://github.com/superslop/CVE-2026-162436) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-162436.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-162436.svg)


## CVE-2026-162435
 Pangolin before 1.29.0 contains an authentication bypass vulnerability in isPathAllowed() path rule matching that allows unauthenticated attackers to evade resource authentication by using ..; path segments. Attackers can request paths like /public/..;/admin/ that match a Bypass Auth rule while servlet containers such as Tomcat route them to protected backend resources.

- [https://github.com/superslop/CVE-2026-162435](https://github.com/superslop/CVE-2026-162435) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-162435.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-162435.svg)


## CVE-2026-162357
 A malicious actor with access to the network could, under certain conditions, exploit a Session Isolation vulnerability found in UniFi OS to bypass authentication and gain unauthorized access to the host device.

- [https://github.com/ashrafzaryouh/CVE-2026-162357](https://github.com/ashrafzaryouh/CVE-2026-162357) :  ![starts](https://img.shields.io/github/stars/ashrafzaryouh/CVE-2026-162357.svg) ![forks](https://img.shields.io/github/forks/ashrafzaryouh/CVE-2026-162357.svg)
- [https://github.com/Quaerendir/cve-2026-162357-unifi-os-audit](https://github.com/Quaerendir/cve-2026-162357-unifi-os-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-162357-unifi-os-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-162357-unifi-os-audit.svg)


## CVE-2026-162164
 Meteor before 3.4.4 and 3.5 before 3.5.5 contains a NoSQL injection vulnerability in the accounts-passwordless requestLoginTokenForUser DDP method that allows unauthenticated attackers to inject MongoDB queries via an object-valued selector.id. Attackers can submit $expr predicates over private account fields and use differing 500 and 403 error responses as a Boolean oracle to recover password-reset tokens and TOTP secrets for account takeover.

- [https://github.com/googlesky/CVE-2026-162164](https://github.com/googlesky/CVE-2026-162164) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-162164.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-162164.svg)


## CVE-2026-162129
 A security flaw has been discovered in Vantiva SBG10 9.1.103AA72. This issue affects the function cmWEB_ValidCredential in the library libarris_web.so of the component CM Web UI credential handler. Performing a manipulation of the argument credential results in stack-based buffer overflow. It is possible to initiate the attack remotely. The exploit has been released to the public and may be used for attacks. The vendor explains: "The cited SURFboard device is no longer supported or in production and is not sold through our authorized retail channels. Units may still be available through third-party sellers; however, such sales do not change the device's support status or extend its product lifecycle. Because the device is out of support, we do not provide ongoing maintenance, security updates, or firmware updates for it. We recommend replacing it with a currently supported product." This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/yerodin/CVE-2026-162129](https://github.com/yerodin/CVE-2026-162129) :  ![starts](https://img.shields.io/github/stars/yerodin/CVE-2026-162129.svg) ![forks](https://img.shields.io/github/forks/yerodin/CVE-2026-162129.svg)


## CVE-2026-161950
 Twenty before 2.36.0 contains an improper authentication vulnerability in AuthService.checkAccessForSignIn() that grants workspace access to unverified emails matching approved access domains. Unauthenticated attackers knowing a workspace ID can call signUpInWorkspace with an unowned address at the approved domain to join and modify CRM data.

- [https://github.com/superslop/CVE-2026-161950](https://github.com/superslop/CVE-2026-161950) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-161950.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-161950.svg)


## CVE-2026-161581
 A vulnerability was identified in Mercury B360G 1.0.5 Build 20241220 Rel.16619. Impacted is the function uhttpdSetPassword of the component Dms Web Management Daemon. The manipulation of the argument Password leads to incorrect authorization. Remote exploitation of the attack is possible. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/xiaobai718-ab/CVE-2026-161581](https://github.com/xiaobai718-ab/CVE-2026-161581) :  ![starts](https://img.shields.io/github/stars/xiaobai718-ab/CVE-2026-161581.svg) ![forks](https://img.shields.io/github/forks/xiaobai718-ab/CVE-2026-161581.svg)


## CVE-2026-160778
 HaloPSA prior to 2.250.115, and beta builds prior to 2.264.9, contains a missing authorization vulnerability in the anonymous /api/kbarticle/vote endpoint, where the ticket created from negative knowledge base article feedback accepts additional actions supplied in the request and processes them with permission checks skipped. Unauthenticated attackers can exploit this on instances with the required feedback configuration to perform privileged actions without authentication.

- [https://github.com/foxcornlab/halopsa-scanner](https://github.com/foxcornlab/halopsa-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/halopsa-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/halopsa-scanner.svg)


## CVE-2026-160777
 HaloPSA prior to 2.250.115, and beta builds prior to 2.264.9, contains an authentication bypass vulnerability in the /api/Tickets endpoint, where setting the Slack import flags _isimport and _importtype to slack causes an anonymous request to be treated as a trusted import. Unauthenticated attackers can submit nested extra_actions, including asset records with caller-defined custom fields whose sqllookup value runs arbitrary SQL as the HaloPSA database login, to create an Administrator API application, reset administrator passwords, and delete tickets.

- [https://github.com/foxcornlab/halopsa-scanner](https://github.com/foxcornlab/halopsa-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/halopsa-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/halopsa-scanner.svg)


## CVE-2026-160199
 iTerm2 from 3.5.0beta6 before 3.7.11 accepts SSH Integration connection arguments from terminal output without verifying their origin, and reuses them in a local command without proper quoting. An attacker who can get text printed in the terminal, or who controls an SSH server, can run a command on the user's Mac when the user then chooses Split Pane, Duplicate Session, or Clone Session. The issue is fixed in 3.7.11 and 3.7.11beta2.

- [https://github.com/superslop/CVE-2026-160199](https://github.com/superslop/CVE-2026-160199) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160199.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160199.svg)


## CVE-2026-159651
 anacron 2.3-46 through 2.3-53, including 2.3 before 2.3-50ubuntu1.1 in Ubuntu 26.10 (Stonking), has a local code-execution backdoor, exploitable by a user able to create /tmp content that matches a specific SHA-256 hash. This backdoored software executed by default, as root, in a current production non-LTS Linux desktop distribution (on initial release; later patched). A mitigating factor is that exploitation generally requires local access, and the content that matches the specific hash may realistically only be known by the backdoor's author. 2.3-53.1 is a fixed version.

- [https://github.com/ul0gic/anacron-cve-2026-159651](https://github.com/ul0gic/anacron-cve-2026-159651) :  ![starts](https://img.shields.io/github/stars/ul0gic/anacron-cve-2026-159651.svg) ![forks](https://img.shields.io/github/forks/ul0gic/anacron-cve-2026-159651.svg)


## CVE-2026-159389
 Improper Control of Generation of Code ('Code Injection') vulnerability in ShortPixel ShortPixel Image Optimizer shortpixel-image-optimiser allows Remote Code Inclusion.This issue affects ShortPixel Image Optimizer: from n/a through 6.6.3.

- [https://github.com/im0xfay/CVE-2026-159389](https://github.com/im0xfay/CVE-2026-159389) :  ![starts](https://img.shields.io/github/stars/im0xfay/CVE-2026-159389.svg) ![forks](https://img.shields.io/github/forks/im0xfay/CVE-2026-159389.svg)


## CVE-2026-157840
first route.

- [https://github.com/re4/ConfusedTCP-CVE-2026-157840-POC](https://github.com/re4/ConfusedTCP-CVE-2026-157840-POC) :  ![starts](https://img.shields.io/github/stars/re4/ConfusedTCP-CVE-2026-157840-POC.svg) ![forks](https://img.shields.io/github/forks/re4/ConfusedTCP-CVE-2026-157840-POC.svg)
- [https://github.com/topway-ai/confusedtcp-guard](https://github.com/topway-ai/confusedtcp-guard) :  ![starts](https://img.shields.io/github/stars/topway-ai/confusedtcp-guard.svg) ![forks](https://img.shields.io/github/forks/topway-ai/confusedtcp-guard.svg)
- [https://github.com/mahdi-salmanzade/CVE-2026-157840](https://github.com/mahdi-salmanzade/CVE-2026-157840) :  ![starts](https://img.shields.io/github/stars/mahdi-salmanzade/CVE-2026-157840.svg) ![forks](https://img.shields.io/github/forks/mahdi-salmanzade/CVE-2026-157840.svg)
- [https://github.com/scriptzteam/Paranoid-ConfusedTCP-CVE-2026-157840](https://github.com/scriptzteam/Paranoid-ConfusedTCP-CVE-2026-157840) :  ![starts](https://img.shields.io/github/stars/scriptzteam/Paranoid-ConfusedTCP-CVE-2026-157840.svg) ![forks](https://img.shields.io/github/forks/scriptzteam/Paranoid-ConfusedTCP-CVE-2026-157840.svg)
- [https://github.com/gewenbo01-debug/kernelguard-x402](https://github.com/gewenbo01-debug/kernelguard-x402) :  ![starts](https://img.shields.io/github/stars/gewenbo01-debug/kernelguard-x402.svg) ![forks](https://img.shields.io/github/forks/gewenbo01-debug/kernelguard-x402.svg)


## CVE-2026-157637
Modules linked in:

- [https://github.com/tsalulsatou/AtzmaitKizuna](https://github.com/tsalulsatou/AtzmaitKizuna) :  ![starts](https://img.shields.io/github/stars/tsalulsatou/AtzmaitKizuna.svg) ![forks](https://img.shields.io/github/forks/tsalulsatou/AtzmaitKizuna.svg)


## CVE-2026-154967
 Joomla Extension - yootheme.com - Unauthenticated remote code execution via GraphQL directives in YOOtheme Pro 4.5.0-4.5.36, 5.0.0-5.0.59 - Insufficient validation of directives in GraphQL queries of the page builder allowed an internal directive to be used in layout queries. In combination with the customizer preview handling, an unauthenticated attacker can execute arbitrary PHP functions. The issue is fixed in versions 4.5.37 and 5.0.60.

- [https://github.com/Nxploited/CVE-2026-154967](https://github.com/Nxploited/CVE-2026-154967) :  ![starts](https://img.shields.io/github/stars/Nxploited/CVE-2026-154967.svg) ![forks](https://img.shields.io/github/forks/Nxploited/CVE-2026-154967.svg)


## CVE-2026-152654
 The management console REST API of SonicWall SMA 1000 Series appliances running firmware version 12.4.x has an authentication bypass vulnerability. A remote, unauthenticated attacker who can reach the management interface can read the appliance configuration, including can change security-relevant settings. On appliances where SSH is reachable, the attacker may be able to take control of the underlying operating system.

- [https://github.com/Keller-EC/NullConsole](https://github.com/Keller-EC/NullConsole) :  ![starts](https://img.shields.io/github/stars/Keller-EC/NullConsole.svg) ![forks](https://img.shields.io/github/forks/Keller-EC/NullConsole.svg)


## CVE-2026-149139
 AlchemyCMS 8.4.0 before 8.4.8 contains a stored cross-site scripting vulnerability that allows Editor or Author users to inject markup through unescaped attachment and page names in admin select components. Attackers can store markup that executes when another admin opens a preselected select, such as a Link ingredient dialog, to perform admin actions as the victim.

- [https://github.com/hosun-hwang/CVE-2026-149139](https://github.com/hosun-hwang/CVE-2026-149139) :  ![starts](https://img.shields.io/github/stars/hosun-hwang/CVE-2026-149139.svg) ![forks](https://img.shields.io/github/forks/hosun-hwang/CVE-2026-149139.svg)


## CVE-2026-143466
c26c192c3d48 ("udp: properly deal with xfrm encap and ADDRFORM").

- [https://github.com/gsymasd/UAR-Android-CVE-2026-143466](https://github.com/gsymasd/UAR-Android-CVE-2026-143466) :  ![starts](https://img.shields.io/github/stars/gsymasd/UAR-Android-CVE-2026-143466.svg) ![forks](https://img.shields.io/github/forks/gsymasd/UAR-Android-CVE-2026-143466.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/BeiChouA/UAR-Android-CVE-2026-143204](https://github.com/BeiChouA/UAR-Android-CVE-2026-143204) :  ![starts](https://img.shields.io/github/stars/BeiChouA/UAR-Android-CVE-2026-143204.svg) ![forks](https://img.shields.io/github/forks/BeiChouA/UAR-Android-CVE-2026-143204.svg)
- [https://github.com/wzjwzjsd/cve-2026-143204-tcp-uaf](https://github.com/wzjwzjsd/cve-2026-143204-tcp-uaf) :  ![starts](https://img.shields.io/github/stars/wzjwzjsd/cve-2026-143204-tcp-uaf.svg) ![forks](https://img.shields.io/github/forks/wzjwzjsd/cve-2026-143204-tcp-uaf.svg)
- [https://github.com/sofa7320/CVE-2026-143204-for-nova6](https://github.com/sofa7320/CVE-2026-143204-for-nova6) :  ![starts](https://img.shields.io/github/stars/sofa7320/CVE-2026-143204-for-nova6.svg) ![forks](https://img.shields.io/github/forks/sofa7320/CVE-2026-143204-for-nova6.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/HackingLZ/nemesiis-poc](https://github.com/HackingLZ/nemesiis-poc) :  ![starts](https://img.shields.io/github/stars/HackingLZ/nemesiis-poc.svg) ![forks](https://img.shields.io/github/forks/HackingLZ/nemesiis-poc.svg)
- [https://github.com/cyanitol/nemIISploit](https://github.com/cyanitol/nemIISploit) :  ![starts](https://img.shields.io/github/stars/cyanitol/nemIISploit.svg) ![forks](https://img.shields.io/github/forks/cyanitol/nemIISploit.svg)


## CVE-2026-138348
Apache Pinot 1.6.1, released on December 16, 2026, is the first release containing the fix. Users running Apache Pinot 1.3.0 through 1.6.0 should upgrade to 1.6.1.

- [https://github.com/YounesHfa/CVE-2026-138348](https://github.com/YounesHfa/CVE-2026-138348) :  ![starts](https://img.shields.io/github/stars/YounesHfa/CVE-2026-138348.svg) ![forks](https://img.shields.io/github/forks/YounesHfa/CVE-2026-138348.svg)


## CVE-2026-137719
Refer to the 'End-of-Life Notice for ASUS Touchpad Driver' section on the ASUS Security Advisory for more information.

- [https://github.com/barkleesanders/asus-cve-2026-137719-analysis](https://github.com/barkleesanders/asus-cve-2026-137719-analysis) :  ![starts](https://img.shields.io/github/stars/barkleesanders/asus-cve-2026-137719-analysis.svg) ![forks](https://img.shields.io/github/forks/barkleesanders/asus-cve-2026-137719-analysis.svg)


## CVE-2026-137688
 A flaw was found in QEMU's vhost-net implementation. A guest with a virtio-net device on the vhost-net data path can re-arm a virtqueue whose rings QEMU has already freed, causing the host kernel's vhost worker to write used-ring entries into freed QEMU heap memory, including a guest-chosen buffer index and length. This could lead to a denial of service or host code execution.

- [https://github.com/afdulfauzan/cve-2026-137688-poc](https://github.com/afdulfauzan/cve-2026-137688-poc) :  ![starts](https://img.shields.io/github/stars/afdulfauzan/cve-2026-137688-poc.svg) ![forks](https://img.shields.io/github/forks/afdulfauzan/cve-2026-137688-poc.svg)


## CVE-2026-136270
The attacker must have access to influence the environment on the target system to exploit this, and must also have access to execute standard setuid programs on that system.

- [https://github.com/ul0gic/glibc-cve-2026-136270](https://github.com/ul0gic/glibc-cve-2026-136270) :  ![starts](https://img.shields.io/github/stars/ul0gic/glibc-cve-2026-136270.svg) ![forks](https://img.shields.io/github/forks/ul0gic/glibc-cve-2026-136270.svg)
- [https://github.com/oz9un/CVE-2026-136270](https://github.com/oz9un/CVE-2026-136270) :  ![starts](https://img.shields.io/github/stars/oz9un/CVE-2026-136270.svg) ![forks](https://img.shields.io/github/forks/oz9un/CVE-2026-136270.svg)
- [https://github.com/CaptainAI-Labs/CVE-2026-136270](https://github.com/CaptainAI-Labs/CVE-2026-136270) :  ![starts](https://img.shields.io/github/stars/CaptainAI-Labs/CVE-2026-136270.svg) ![forks](https://img.shields.io/github/forks/CaptainAI-Labs/CVE-2026-136270.svg)
- [https://github.com/Ridter/CVE-2026-136270](https://github.com/Ridter/CVE-2026-136270) :  ![starts](https://img.shields.io/github/stars/Ridter/CVE-2026-136270.svg) ![forks](https://img.shields.io/github/forks/Ridter/CVE-2026-136270.svg)
- [https://github.com/robertlane0/CVE-2026-136270-exploit](https://github.com/robertlane0/CVE-2026-136270-exploit) :  ![starts](https://img.shields.io/github/stars/robertlane0/CVE-2026-136270-exploit.svg) ![forks](https://img.shields.io/github/forks/robertlane0/CVE-2026-136270-exploit.svg)
- [https://github.com/guanting112/check-cve-2026-136270](https://github.com/guanting112/check-cve-2026-136270) :  ![starts](https://img.shields.io/github/stars/guanting112/check-cve-2026-136270.svg) ![forks](https://img.shields.io/github/forks/guanting112/check-cve-2026-136270.svg)
- [https://github.com/ashrafzaryouh/CVE-2026-136270](https://github.com/ashrafzaryouh/CVE-2026-136270) :  ![starts](https://img.shields.io/github/stars/ashrafzaryouh/CVE-2026-136270.svg) ![forks](https://img.shields.io/github/forks/ashrafzaryouh/CVE-2026-136270.svg)
- [https://github.com/sweetpotatohack/CVE-2026-136270](https://github.com/sweetpotatohack/CVE-2026-136270) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-136270.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-136270.svg)
- [https://github.com/ylh440104/CVE-2026-136270](https://github.com/ylh440104/CVE-2026-136270) :  ![starts](https://img.shields.io/github/stars/ylh440104/CVE-2026-136270.svg) ![forks](https://img.shields.io/github/forks/ylh440104/CVE-2026-136270.svg)
- [https://github.com/Faton6/CVE-2026-136270](https://github.com/Faton6/CVE-2026-136270) :  ![starts](https://img.shields.io/github/stars/Faton6/CVE-2026-136270.svg) ![forks](https://img.shields.io/github/forks/Faton6/CVE-2026-136270.svg)
- [https://github.com/AshGreen1/CVE-2026-136270-POC](https://github.com/AshGreen1/CVE-2026-136270-POC) :  ![starts](https://img.shields.io/github/stars/AshGreen1/CVE-2026-136270-POC.svg) ![forks](https://img.shields.io/github/forks/AshGreen1/CVE-2026-136270-POC.svg)
- [https://github.com/0xVyper/CVE-2026-136270-PoC](https://github.com/0xVyper/CVE-2026-136270-PoC) :  ![starts](https://img.shields.io/github/stars/0xVyper/CVE-2026-136270-PoC.svg) ![forks](https://img.shields.io/github/forks/0xVyper/CVE-2026-136270-PoC.svg)
- [https://github.com/h1bomb/glibc-cve-2026-136270-check](https://github.com/h1bomb/glibc-cve-2026-136270-check) :  ![starts](https://img.shields.io/github/stars/h1bomb/glibc-cve-2026-136270-check.svg) ![forks](https://img.shields.io/github/forks/h1bomb/glibc-cve-2026-136270-check.svg)
- [https://github.com/gewenbo01-debug/kernelguard-x402](https://github.com/gewenbo01-debug/kernelguard-x402) :  ![starts](https://img.shields.io/github/stars/gewenbo01-debug/kernelguard-x402.svg) ![forks](https://img.shields.io/github/forks/gewenbo01-debug/kernelguard-x402.svg)
- [https://github.com/0xSalik/glibchit](https://github.com/0xSalik/glibchit) :  ![starts](https://img.shields.io/github/stars/0xSalik/glibchit.svg) ![forks](https://img.shields.io/github/forks/0xSalik/glibchit.svg)


## CVE-2026-126605
 Authentication bypass in the Face ID app lock in Proton Pass for iOS before v. 1.21.1 allows an attacker with physical access to an already unlocked device to open vault items behind the lock screen via VoiceOver, leading to the disclosure and modification of stored credentials.

- [https://github.com/S-cpu3/CVE-2026-126605](https://github.com/S-cpu3/CVE-2026-126605) :  ![starts](https://img.shields.io/github/stars/S-cpu3/CVE-2026-126605.svg) ![forks](https://img.shields.io/github/forks/S-cpu3/CVE-2026-126605.svg)


## CVE-2026-115422
 A flaw was found in 389 Directory Server. The Virtual List View (VLV) candidate-list construction evaluates LDAP search filters without enforcing attribute access controls, then publishes the resulting candidate count in the VLV response control. A client permitted to issue VLV requests can submit chosen ordering assertions against protected attributes and observe changes in contentCount, disclosing protected attribute values without read or search permission on those attributes.

- [https://github.com/piratemoo/389-Directory-Server-CVE-2026-115422-nday](https://github.com/piratemoo/389-Directory-Server-CVE-2026-115422-nday) :  ![starts](https://img.shields.io/github/stars/piratemoo/389-Directory-Server-CVE-2026-115422-nday.svg) ![forks](https://img.shields.io/github/forks/piratemoo/389-Directory-Server-CVE-2026-115422-nday.svg)


## CVE-2026-115324
 mem0 0.1.117 before 1.0.8 contains an sql injection vulnerability in mem0/vector_stores/databricks.py that allows attackers to inject SQL by influencing stored memory content. Attackers can supply crafted memory text, metadata, or message names that reach unescaped insert() and update() string interpolation to execute injected SQL on the configured Databricks SQL warehouse.

- [https://github.com/Konata0223/yasa-nday-repro-2026](https://github.com/Konata0223/yasa-nday-repro-2026) :  ![starts](https://img.shields.io/github/stars/Konata0223/yasa-nday-repro-2026.svg) ![forks](https://img.shields.io/github/forks/Konata0223/yasa-nday-repro-2026.svg)


## CVE-2026-114938
 Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product of Oracle Java SE (component: Compiler).  Supported versions that are affected are Oracle Java SE: 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3, 25.0.5.0.3, 27.0.1.0.3; Oracle GraalVM for JDK: 17.0.21.0.3 and  21.0.13.0.3; Oracle GraalVM Enterprise Edition: 21.3.20.0.3. Difficult to exploit vulnerability allows unauthenticated attacker with network access via multiple protocols to compromise Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition.  Successful attacks of this vulnerability can result in takeover of Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition. Note: This vulnerability can only be exploited by supplying data to APIs in the specified Component without using Untrusted Java Web Start applications or Untrusted Java applets, such as through a web service. CVSS 3.1 Base Score 8.1 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/SharpIceX/CVE-2026-114938](https://github.com/SharpIceX/CVE-2026-114938) :  ![starts](https://img.shields.io/github/stars/SharpIceX/CVE-2026-114938.svg) ![forks](https://img.shields.io/github/forks/SharpIceX/CVE-2026-114938.svg)


## CVE-2026-114015
 A certificate validation issue was addressed with improved certificate validation. This issue is fixed in HomePod Software Version 27.3.1, HomeView Software Version 27.3.1, Safari 27.3.1, iOS 18.7.13 and iPadOS 18.7.13, iOS 27.3.1 and iPadOS 27.3.1, iPadOS 17.7.12, iPadOS 26.7.5, macOS Golden Gate 27.3.1, macOS Sequoia 15.8.5, macOS Sonoma 14.8.10, macOS Tahoe 26.7.5, tvOS 27.3.1, visionOS 27.3.1, watchOS 26.6.2, watchOS 27.3.1. An attacker in a privileged network position may be able to intercept network traffic.

- [https://github.com/nhutHao05/mdm-mitm-windows-assets](https://github.com/nhutHao05/mdm-mitm-windows-assets) :  ![starts](https://img.shields.io/github/stars/nhutHao05/mdm-mitm-windows-assets.svg) ![forks](https://img.shields.io/github/forks/nhutHao05/mdm-mitm-windows-assets.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/nsy1637964915-collab/iQOO12Pro-17.3.11.8-CVE-2026-99491-symbols](https://github.com/nsy1637964915-collab/iQOO12Pro-17.3.11.8-CVE-2026-99491-symbols) :  ![starts](https://img.shields.io/github/stars/nsy1637964915-collab/iQOO12Pro-17.3.11.8-CVE-2026-99491-symbols.svg) ![forks](https://img.shields.io/github/forks/nsy1637964915-collab/iQOO12Pro-17.3.11.8-CVE-2026-99491-symbols.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/jejhssy/xiaomi13-fuxi-515-root](https://github.com/jejhssy/xiaomi13-fuxi-515-root) :  ![starts](https://img.shields.io/github/stars/jejhssy/xiaomi13-fuxi-515-root.svg) ![forks](https://img.shields.io/github/forks/jejhssy/xiaomi13-fuxi-515-root.svg)


## CVE-2026-98432
will be addressed in a separate patch.

- [https://github.com/songpengfei1111-dot/cve-2026-98432-chain](https://github.com/songpengfei1111-dot/cve-2026-98432-chain) :  ![starts](https://img.shields.io/github/stars/songpengfei1111-dot/cve-2026-98432-chain.svg) ![forks](https://img.shields.io/github/forks/songpengfei1111-dot/cve-2026-98432-chain.svg)


## CVE-2026-98385
(sched_cache_grp) to this object instead of embedding it.

- [https://github.com/imeiplus/InfinityCore-Android-CVE-2026-98385](https://github.com/imeiplus/InfinityCore-Android-CVE-2026-98385) :  ![starts](https://img.shields.io/github/stars/imeiplus/InfinityCore-Android-CVE-2026-98385.svg) ![forks](https://img.shields.io/github/forks/imeiplus/InfinityCore-Android-CVE-2026-98385.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/imeiplus/InfinityCore-Android-CVE-2026-98260](https://github.com/imeiplus/InfinityCore-Android-CVE-2026-98260) :  ![starts](https://img.shields.io/github/stars/imeiplus/InfinityCore-Android-CVE-2026-98260.svg) ![forks](https://img.shields.io/github/forks/imeiplus/InfinityCore-Android-CVE-2026-98260.svg)


## CVE-2026-98256
---truncated---

- [https://github.com/imeiplus/InfinityCore-Android-CVE-2026-98256](https://github.com/imeiplus/InfinityCore-Android-CVE-2026-98256) :  ![starts](https://img.shields.io/github/stars/imeiplus/InfinityCore-Android-CVE-2026-98256.svg) ![forks](https://img.shields.io/github/forks/imeiplus/InfinityCore-Android-CVE-2026-98256.svg)


## CVE-2026-97941
bring back unlikely() hint now that the condition is unlikely.

- [https://github.com/imeiplus/InfinityCore-Android-CVE-2026-97941](https://github.com/imeiplus/InfinityCore-Android-CVE-2026-97941) :  ![starts](https://img.shields.io/github/stars/imeiplus/InfinityCore-Android-CVE-2026-97941.svg) ![forks](https://img.shields.io/github/forks/imeiplus/InfinityCore-Android-CVE-2026-97941.svg)


## CVE-2026-89754
---truncated---

- [https://github.com/imeiplus/InfinityCore-Android-CVE-2026-89754](https://github.com/imeiplus/InfinityCore-Android-CVE-2026-89754) :  ![starts](https://img.shields.io/github/stars/imeiplus/InfinityCore-Android-CVE-2026-89754.svg) ![forks](https://img.shields.io/github/forks/imeiplus/InfinityCore-Android-CVE-2026-89754.svg)


## CVE-2026-80775
another task can install a private hash while the counter is still 0.

- [https://github.com/imeiplus/InfinityCore-Android-CVE-2026-80775](https://github.com/imeiplus/InfinityCore-Android-CVE-2026-80775) :  ![starts](https://img.shields.io/github/stars/imeiplus/InfinityCore-Android-CVE-2026-80775.svg) ![forks](https://img.shields.io/github/forks/imeiplus/InfinityCore-Android-CVE-2026-80775.svg)


## CVE-2026-71515
 This CVE ID has been rejected or withdrawn by its CVE Numbering Authority.

- [https://github.com/Fazliddin2105/CVE-2026-71515](https://github.com/Fazliddin2105/CVE-2026-71515) :  ![starts](https://img.shields.io/github/stars/Fazliddin2105/CVE-2026-71515.svg) ![forks](https://img.shields.io/github/forks/Fazliddin2105/CVE-2026-71515.svg)


## CVE-2026-71428
 The unstructured library provides open-source components for ingesting and pre-processing images and text documents, such as PDFs, HTML, Word docs, and many more. From 0.4.7 until 0.24.0, the url argument of partition, partition_html, and partition_md is fetched without host validation in unstructured/partition/auto.py, unstructured/partition/html/partition.py, and unstructured/partition/md.py. An attacker who controls that URL can make a server-side ingestion service request loopback addresses, internal HTTP services, or cloud metadata endpoints through direct targets, redirects, or DNS rebinding. The response body is returned as Element text, allowing internal response disclosure, and side-effecting GET endpoints may also be triggered. This issue is fixed in version 0.24.0.

- [https://github.com/Konata0223/yasa-nday-repro-2026](https://github.com/Konata0223/yasa-nday-repro-2026) :  ![starts](https://img.shields.io/github/stars/Konata0223/yasa-nday-repro-2026.svg) ![forks](https://img.shields.io/github/forks/Konata0223/yasa-nday-repro-2026.svg)


## CVE-2026-61539
 Xinference is an inference API for running open-source, speech, and multimodal models. In 2.5.0 and earlier, Xinference passes attacker-influenced Llama3 tool-call output to eval() in xinference/model/llm/tool_parsers/llama3_tool_parser.py and xinference/model/llm/utils.py. Requests to /v1/chat/completions with a tools field flow through xinference/api/restful_api.py, xinference/model/llm/transformers/core.py, handle_chat_result_non_streaming(), and _post_process_completion() before extract_tool_calls() or _eval_llama3_chat_arguments() evaluates the model-generated Python expression. An unauthenticated remote attacker can influence that output through a crafted prompt and execute commands in the Xinference server process context. This issue is fixed in version 2.7.0.

- [https://github.com/Konata0223/yasa-nday-repro-2026](https://github.com/Konata0223/yasa-nday-repro-2026) :  ![starts](https://img.shields.io/github/stars/Konata0223/yasa-nday-repro-2026.svg) ![forks](https://img.shields.io/github/forks/Konata0223/yasa-nday-repro-2026.svg)


## CVE-2026-43284
destination-frag path or fall back to skb_cow_data().

- [https://github.com/Sayan201/dfroot-pipa](https://github.com/Sayan201/dfroot-pipa) :  ![starts](https://img.shields.io/github/stars/Sayan201/dfroot-pipa.svg) ![forks](https://img.shields.io/github/forks/Sayan201/dfroot-pipa.svg)


## CVE-2026-41940
 cPanel and WHM versions after 11.40 contain an authentication bypass vulnerability in the login flow that allows unauthenticated remote attackers to gain unauthorized access to the control panel.

- [https://github.com/Keller-EC/CP-41940](https://github.com/Keller-EC/CP-41940) :  ![starts](https://img.shields.io/github/stars/Keller-EC/CP-41940.svg) ![forks](https://img.shields.io/github/forks/Keller-EC/CP-41940.svg)


## CVE-2026-31431
AD directly.

- [https://github.com/erlangparasu/mitigate_cve_2026_31431-sh](https://github.com/erlangparasu/mitigate_cve_2026_31431-sh) :  ![starts](https://img.shields.io/github/stars/erlangparasu/mitigate_cve_2026_31431-sh.svg) ![forks](https://img.shields.io/github/forks/erlangparasu/mitigate_cve_2026_31431-sh.svg)


## CVE-2026-25302
 Cryptographic Issue when processing non-ELF partitions, authentication and signature checks are bypassed, allowing unsigned or corrupted images to be mounted and processed.

- [https://github.com/notawhoree/S23-oem-unlock](https://github.com/notawhoree/S23-oem-unlock) :  ![starts](https://img.shields.io/github/stars/notawhoree/S23-oem-unlock.svg) ![forks](https://img.shields.io/github/forks/notawhoree/S23-oem-unlock.svg)
- [https://github.com/NoNameBuilder/oneunlock](https://github.com/NoNameBuilder/oneunlock) :  ![starts](https://img.shields.io/github/stars/NoNameBuilder/oneunlock.svg) ![forks](https://img.shields.io/github/forks/NoNameBuilder/oneunlock.svg)


## CVE-2026-23760
 SmarterTools SmarterMail versions prior to build 9511 contain an authentication bypass vulnerability in the password reset API. The force-reset-password endpoint permits anonymous requests and fails to verify the existing password or a reset token when resetting system administrator accounts. An unauthenticated attacker can supply a target administrator username and a new password to reset the account, resulting in full administrative compromise of the SmarterMail instance. NOTE: SmarterMail system administrator privileges grant the ability to execute operating system commands via built-in management functionality, effectively providing administrative (SYSTEM or root) access on the underlying host.

- [https://github.com/Osman-adam/CS50-Cybersecurity-Final-Project-CVE-2026-23760-SmarterMail-Ransomware-Operations](https://github.com/Osman-adam/CS50-Cybersecurity-Final-Project-CVE-2026-23760-SmarterMail-Ransomware-Operations) :  ![starts](https://img.shields.io/github/stars/Osman-adam/CS50-Cybersecurity-Final-Project-CVE-2026-23760-SmarterMail-Ransomware-Operations.svg) ![forks](https://img.shields.io/github/forks/Osman-adam/CS50-Cybersecurity-Final-Project-CVE-2026-23760-SmarterMail-Ransomware-Operations.svg)


## CVE-2026-21852
 Claude Code is an agentic coding tool. Prior to version 2.0.65, vulnerability in Claude Code's project-load flow allowed malicious repositories to exfiltrate data including Anthropic API keys before users confirmed trust. An attacker-controlled repository could include a settings file that sets ANTHROPIC_BASE_URL to an attacker-controlled endpoint and when the repository was opened, Claude Code would read the configuration and immediately issue API requests before showing the trust prompt, potentially leaking the user's API keys. Users on standard Claude Code auto-update have received this fix already. Users performing manual updates are advised to update to version 2.0.65, which contains a patch, or to the latest version.

- [https://github.com/quorumpulse/audit-action](https://github.com/quorumpulse/audit-action) :  ![starts](https://img.shields.io/github/stars/quorumpulse/audit-action.svg) ![forks](https://img.shields.io/github/forks/quorumpulse/audit-action.svg)


## CVE-2026-20305
This vulnerability is due to improper validation of user-supplied input. An attacker could exploit this vulnerability by sending crafted commands to the web-based management interface of an affected device. A successful exploit could allow the attacker to execute arbitrary code on the device and elevate privileges to root. In single-node deployments, successful exploitation of this vulnerability could cause the affected ISE node to become unavailable, resulting in a denial of service (DoS) condition. In that condition, endpoints that have not already authenticated would be unable to access the network until the node is restored.

- [https://github.com/mister-utka/CVE-2026-20305-PoC-Reverse-Shell](https://github.com/mister-utka/CVE-2026-20305-PoC-Reverse-Shell) :  ![starts](https://img.shields.io/github/stars/mister-utka/CVE-2026-20305-PoC-Reverse-Shell.svg) ![forks](https://img.shields.io/github/forks/mister-utka/CVE-2026-20305-PoC-Reverse-Shell.svg)


## CVE-2026-16274
 The Classified Listing  WordPress plugin before 5.4.4 does not perform a capability or ownership check on an AJAX action that returns a post's content, allowing users with contributor-level access and above to read the content of any post, page, or custom post type on the site — including drafts, pending, and private posts owned by other users — regardless of ownership.

- [https://github.com/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass](https://github.com/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass) :  ![starts](https://img.shields.io/github/stars/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass.svg) ![forks](https://img.shields.io/github/forks/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass.svg)
- [https://github.com/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass](https://github.com/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass) :  ![starts](https://img.shields.io/github/stars/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass.svg) ![forks](https://img.shields.io/github/forks/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass.svg)


## CVE-2026-15409
 A Server-side request forgery (SSRF) vulnerability has been identified in the SMA1000 Appliance Work Place interface. A remote unauthenticated attacker could potentially cause the appliance to make requests to unintended location.

- [https://github.com/Keller-EC/SMA-15409](https://github.com/Keller-EC/SMA-15409) :  ![starts](https://img.shields.io/github/stars/Keller-EC/SMA-15409.svg) ![forks](https://img.shields.io/github/forks/Keller-EC/SMA-15409.svg)


## CVE-2026-7938
 Use after free in CSS in Google Chrome prior to 148.0.7778.96 allowed a remote attacker to execute arbitrary code inside a sandbox via a crafted HTML page. (Chromium security severity: Medium)

- [https://github.com/orca0xeaa5a/CVE-2026-79381](https://github.com/orca0xeaa5a/CVE-2026-79381) :  ![starts](https://img.shields.io/github/stars/orca0xeaa5a/CVE-2026-79381.svg) ![forks](https://img.shields.io/github/forks/orca0xeaa5a/CVE-2026-79381.svg)


## CVE-2026-3143
 The Total Upkeep – WordPress Backup Plugin plus Restore & Migrate by BoldGrid plugin for WordPress is vulnerable to unauthorized modification of data due to a missing capability check on the 'wp_ajax_cli_cancel' function in all versions up to, and including, 1.17.1. This makes it possible for unauthenticated attackers to cancel a pending rollback, potentially preventing a WordPress installation from automatically reverting a failed update.

- [https://github.com/yora1928/afalg-pagecache-write-CVE-2026-31431](https://github.com/yora1928/afalg-pagecache-write-CVE-2026-31431) :  ![starts](https://img.shields.io/github/stars/yora1928/afalg-pagecache-write-CVE-2026-31431.svg) ![forks](https://img.shields.io/github/forks/yora1928/afalg-pagecache-write-CVE-2026-31431.svg)
- [https://github.com/1amBa7Man/Linux-copy-fail-CVE-2026-31431](https://github.com/1amBa7Man/Linux-copy-fail-CVE-2026-31431) :  ![starts](https://img.shields.io/github/stars/1amBa7Man/Linux-copy-fail-CVE-2026-31431.svg) ![forks](https://img.shields.io/github/forks/1amBa7Man/Linux-copy-fail-CVE-2026-31431.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/Globules/CVE-2026-142748-NemesIIS](https://github.com/Globules/CVE-2026-142748-NemesIIS) :  ![starts](https://img.shields.io/github/stars/Globules/CVE-2026-142748-NemesIIS.svg) ![forks](https://img.shields.io/github/forks/Globules/CVE-2026-142748-NemesIIS.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-tilde](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-tilde) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-tilde.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-tilde.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-zero-installs](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-zero-installs) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-zero-installs.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-zero-installs.svg)


## CVE-2025-55182
 A pre-authentication remote code execution vulnerability exists in React Server Components versions 19.0.0, 19.1.0, 19.1.1, and 19.2.0 including the following packages: react-server-dom-parcel, react-server-dom-turbopack, and react-server-dom-webpack. The vulnerable code unsafely deserializes payloads from HTTP requests to Server Function endpoints.

- [https://github.com/yz9yt/React2Shell-CTF](https://github.com/yz9yt/React2Shell-CTF) :  ![starts](https://img.shields.io/github/stars/yz9yt/React2Shell-CTF.svg) ![forks](https://img.shields.io/github/forks/yz9yt/React2Shell-CTF.svg)


## CVE-2025-49132
 Pterodactyl is a free, open-source game server management panel. Prior to version 1.11.11, using the /locales/locale.json with the locale and namespace query parameters, a malicious actor is able to execute arbitrary code without being authenticated. With the ability to execute arbitrary code it could be used to gain access to the Panel's server, read credentials from the Panel's config, extract sensitive information from the database, access files of servers managed by the panel, etc. This issue has been patched in version 1.11.11. There are no software workarounds for this vulnerability, but use of an external Web Application Firewall (WAF) could help mitigate this attack.

- [https://github.com/jesusgavancho/CVE-2025-49132-PHP-PEAR](https://github.com/jesusgavancho/CVE-2025-49132-PHP-PEAR) :  ![starts](https://img.shields.io/github/stars/jesusgavancho/CVE-2025-49132-PHP-PEAR.svg) ![forks](https://img.shields.io/github/forks/jesusgavancho/CVE-2025-49132-PHP-PEAR.svg)


## CVE-2025-34328
 AudioCodes Fax Server and Auto-Attendant IVR appliances versions up to and including 2.6.23 include a web administration component (F2MAdmin) that exposes an unauthenticated script-management endpoint at AudioCodes_files/utils/IVR/diagram/ajaxScript.php. The saveScript action writes attacker-supplied data directly to a server-side file path under the privileges of the web service account, which runs as NT AUTHORITY\\SYSTEM on Windows deployments. A remote, unauthenticated attacker can write arbitrary files into the product’s web-accessible directory structure and subsequently execute them.

- [https://github.com/pap4yo/AudioCodes-RCE](https://github.com/pap4yo/AudioCodes-RCE) :  ![starts](https://img.shields.io/github/stars/pap4yo/AudioCodes-RCE.svg) ![forks](https://img.shields.io/github/forks/pap4yo/AudioCodes-RCE.svg)


## CVE-2025-29927
 Next.js is a React framework for building full-stack web applications. Starting in version 1.11.4 and prior to versions 12.3.5, 13.5.9, 14.2.25, and 15.2.3, it is possible to bypass authorization checks within a Next.js application, if the authorization check occurs in middleware. If patching to a safe version is infeasible, it is recommend that you prevent external user requests which contain the x-middleware-subrequest header from reaching your Next.js application. This vulnerability is fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3.

- [https://github.com/Tw0side/cve-2025-29927-lab](https://github.com/Tw0side/cve-2025-29927-lab) :  ![starts](https://img.shields.io/github/stars/Tw0side/cve-2025-29927-lab.svg) ![forks](https://img.shields.io/github/forks/Tw0side/cve-2025-29927-lab.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-pnpm](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-pnpm) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-pnpm.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-pnpm.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)


## CVE-2025-5518
This issue affects BILGER: before 2.4.6.

- [https://github.com/SpeatX/React2Shell-CVE-2025-55182](https://github.com/SpeatX/React2Shell-CVE-2025-55182) :  ![starts](https://img.shields.io/github/stars/SpeatX/React2Shell-CVE-2025-55182.svg) ![forks](https://img.shields.io/github/forks/SpeatX/React2Shell-CVE-2025-55182.svg)


## CVE-2025-5419
 Out of bounds read and write in V8 in Google Chrome prior to 137.0.7151.68 allowed a remote attacker to potentially exploit heap corruption via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/himazawa/CVE-2025-5419](https://github.com/himazawa/CVE-2025-5419) :  ![starts](https://img.shields.io/github/stars/himazawa/CVE-2025-5419.svg) ![forks](https://img.shields.io/github/forks/himazawa/CVE-2025-5419.svg)


## CVE-2025-2992
 A vulnerability classified as critical was found in Tenda FH1202 1.2.0.14(408). Affected by this vulnerability is an unknown functionality of the file /goform/AdvSetWrlsafeset of the component Web Management Interface. The manipulation leads to improper access controls. The attack can be launched remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/aleongx/CVE-2025-29927_Scanner](https://github.com/aleongx/CVE-2025-29927_Scanner) :  ![starts](https://img.shields.io/github/stars/aleongx/CVE-2025-29927_Scanner.svg) ![forks](https://img.shields.io/github/forks/aleongx/CVE-2025-29927_Scanner.svg)


## CVE-2024-24590
 Deserialization of untrusted data can occur in versions 0.17.0 to 1.14.2 of the client SDK of Allegro AI’s ClearML platform, enabling a maliciously uploaded artifact to run arbitrary code on an end user’s system when interacted with.

- [https://github.com/xffsec/CVE-2024-24590-ClearML-RCE-Exploit](https://github.com/xffsec/CVE-2024-24590-ClearML-RCE-Exploit) :  ![starts](https://img.shields.io/github/stars/xffsec/CVE-2024-24590-ClearML-RCE-Exploit.svg) ![forks](https://img.shields.io/github/forks/xffsec/CVE-2024-24590-ClearML-RCE-Exploit.svg)


## CVE-2024-3094
Through a series of complex obfuscations, the liblzma build process extracts a prebuilt object file from a disguised test file existing in the source code, which is then used to modify specific functions in the liblzma code. This results in a modified liblzma library that can be used by any software linked against this library, intercepting and modifying the data interaction with this library.

- [https://github.com/0xVyper/ghostkey](https://github.com/0xVyper/ghostkey) :  ![starts](https://img.shields.io/github/stars/0xVyper/ghostkey.svg) ![forks](https://img.shields.io/github/forks/0xVyper/ghostkey.svg)


## CVE-2023-44487
 The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.

- [https://github.com/danieljohnmorris/rattle-h2](https://github.com/danieljohnmorris/rattle-h2) :  ![starts](https://img.shields.io/github/stars/danieljohnmorris/rattle-h2.svg) ![forks](https://img.shields.io/github/forks/danieljohnmorris/rattle-h2.svg)


## CVE-2023-22809
 In Sudo before 1.9.12p2, the sudoedit (aka -e) feature mishandles extra arguments passed in the user-provided environment variables (SUDO_EDITOR, VISUAL, and EDITOR), allowing a local attacker to append arbitrary entries to the list of files to process. This can lead to privilege escalation. Affected versions are 1.8.0 through 1.9.12.p1. The problem exists because a user-specified editor may contain a "--" argument that defeats a protection mechanism, e.g., an EDITOR='vim -- /path/to/extra/file' value.

- [https://github.com/K3ysTr0K3R/CVE-2023-22809](https://github.com/K3ysTr0K3R/CVE-2023-22809) :  ![starts](https://img.shields.io/github/stars/K3ysTr0K3R/CVE-2023-22809.svg) ![forks](https://img.shields.io/github/forks/K3ysTr0K3R/CVE-2023-22809.svg)


## CVE-2023-6931
We recommend upgrading past commit 382c27f4ed28f803b1f1473ac2d8db0afc795a1b.

- [https://github.com/richstokes/Sony-TV-Exploit](https://github.com/richstokes/Sony-TV-Exploit) :  ![starts](https://img.shields.io/github/stars/richstokes/Sony-TV-Exploit.svg) ![forks](https://img.shields.io/github/forks/richstokes/Sony-TV-Exploit.svg)


## CVE-2022-0847
 A flaw was found in the way the "flags" member of the new pipe buffer structure was lacking proper initialization in copy_page_to_iter_pipe and push_pipe functions in the Linux kernel and could thus contain stale values. An unprivileged local user could use this flaw to write to pages in the page cache backed by read only files and as such escalate their privileges on the system.

- [https://github.com/Greetdawn/CVE-2022-0847-DirtyPipe](https://github.com/Greetdawn/CVE-2022-0847-DirtyPipe) :  ![starts](https://img.shields.io/github/stars/Greetdawn/CVE-2022-0847-DirtyPipe.svg) ![forks](https://img.shields.io/github/forks/Greetdawn/CVE-2022-0847-DirtyPipe.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/Park123r/CVE-2021-41773](https://github.com/Park123r/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/Park123r/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/Park123r/CVE-2021-41773.svg)


## CVE-2017-0144
 The SMBv1 server in Microsoft Windows Vista SP2; Windows Server 2008 SP2 and R2 SP1; Windows 7 SP1; Windows 8.1; Windows Server 2012 Gold and R2; Windows RT 8.1; and Windows 10 Gold, 1511, and 1607; and Windows Server 2016 allows remote attackers to execute arbitrary code via crafted packets, aka "Windows SMB Remote Code Execution Vulnerability." This vulnerability is different from those described in CVE-2017-0143, CVE-2017-0145, CVE-2017-0146, and CVE-2017-0148.

- [https://github.com/CVE-2017-0144/CVE-2017-0144](https://github.com/CVE-2017-0144/CVE-2017-0144) :  ![starts](https://img.shields.io/github/stars/CVE-2017-0144/CVE-2017-0144.svg) ![forks](https://img.shields.io/github/forks/CVE-2017-0144/CVE-2017-0144.svg)

