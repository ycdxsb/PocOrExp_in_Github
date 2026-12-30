# Update 2026-12-30
## CVE-2026-161211
 The Nu Html Checker (vnu) checks HTML, CSS, and SVG documents for conformance. Prior to 26.12.22, web-service deployments using nu.validator.servlet.Main, vnu.war, or the Docker image accepted untrusted schema locations through the schema and preset request parameters. The checker fetched and compiled the referenced schemas. When processing Schematron schemas with bundled Saxon 9.1, an unauthenticated remote attacker could execute commands with the checker service account’s privileges or disclose local files readable by that account. The nu.validator:validator Maven artifact with its declared Saxon-HE dependency blocks command execution through Java extensions but remains affected by local-file disclosure. Standalone command-line use is not affected when only a trusted operator selects schemas, but services that pass untrusted schema locations to the command-line checker or SimpleDocumentValidator are affected. This issue is fixed in version 26.12.22.

- [https://github.com/googlesky/CVE-2026-161211](https://github.com/googlesky/CVE-2026-161211) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-161211.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-161211.svg)


## CVE-2026-161174
 InvenTree is an Open Source Inventory Management System. Prior to 1.5.3, the generic metadata endpoint allows a caller to select both the target model and lookup_field, then passes the lookup field to Django REST Framework object lookup before object-level authorization, allowing a low-privileged authenticated user to use distinguishable lookup outcomes as an oracle over sensitive model fields. This can expose raw API token values for other users, and active recovered tokens can be replayed with the token owner's privileges; the same mechanism can also expose password hashes. This issue is fixed in versions 1.5.3 and 1.6.0.

- [https://github.com/ph0neh0me/CVE-2026-161174](https://github.com/ph0neh0me/CVE-2026-161174) :  ![starts](https://img.shields.io/github/stars/ph0neh0me/CVE-2026-161174.svg) ![forks](https://img.shields.io/github/forks/ph0neh0me/CVE-2026-161174.svg)


## CVE-2026-160967
 TestLink version 1.9.20 and prior contains an unauthenticated code injection vulnerability in install/installNewDB.php that allows remote attackers to execute arbitrary PHP code. The installer remains reachable after installation and writes the tl_loginpassword value unescaped into the DB_PASS definition in config_db.inc.php, which is included on every page. Attackers can point the installer at a database server they control and supply a password containing a single quote to inject PHP code. This is an incomplete fix of CVE-2018-7466.

- [https://github.com/googlesky/CVE-2026-160967](https://github.com/googlesky/CVE-2026-160967) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-160967.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-160967.svg)


## CVE-2026-160840
 FS PBX before 2.4.0 contains a missing authorization vulnerability in DomainController::bulkDelete() that allows authenticated users to delete arbitrary domains without the domain_delete permission. Attackers can send POST requests to /api/domains/bulk-delete with an items array of domain UUIDs to delete other tenants' domains, destroying their PBX configuration and service.

- [https://github.com/jennofrie/CVE-2026-160840-PoC](https://github.com/jennofrie/CVE-2026-160840-PoC) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160840-PoC.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160840-PoC.svg)


## CVE-2026-160697
 LeedRSS Leed before 1.16.1 allows unauthenticated remote code execution because the installPlugin action in action.php omits an authentication check, allowing a remote user to invoke Plugin::install() in Plugin.class.php with an arbitrary archive URL that is extracted into the plugins/ directory and automatically included via common.php when declared with @type component.

- [https://github.com/googlesky/CVE-2026-160697](https://github.com/googlesky/CVE-2026-160697) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-160697.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-160697.svg)


## CVE-2026-160695
 The local API server in BloopAI Vibe Kanban (npm package vibe-kanban) before 0.1.47 listens on 127.0.0.1 without authentication and relied only on an Origin check, which also accepted any request whose Origin matched its Host header. A remote attacker can use DNS rebinding so that a web page visited by the user sends requests to the local server with both Host and Origin set to the attacker's domain. While Vibe Kanban is running, this lets the page use the local API as that user to read machine and configuration information, list directories, change the app config, add MCP servers with attacker-chosen commands to coding-agent configuration, and run commands on the machine through the terminal WebSocket.

- [https://github.com/superslop/CVE-2026-160695](https://github.com/superslop/CVE-2026-160695) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160695.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160695.svg)


## CVE-2026-160662
 Atlantis 0.30.0 before 0.50.0 contains an OS command injection vulnerability in buildCommandString() that allows attackers to execute commands by embedding shell metacharacters in repository names. Attackers who can name a Bitbucket Server project or Azure DevOps repository can run commands via sh -c as the Atlantis process, steal credentials, and forge allowlist output to bypass apply policy.

- [https://github.com/superslop/CVE-2026-160662](https://github.com/superslop/CVE-2026-160662) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160662.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160662.svg)


## CVE-2026-160661
 TREK 5.0.0 before 5.2.0 contains an authentication bypass vulnerability because the email_self_asserted backfill migration skips admin-created accounts, letting the OIDC login guard link SSO identities by email. Authenticated members who changed their email to a colleague's before upgrading can capture the colleague's next SSO login, read their data, and potentially gain admin privileges.

- [https://github.com/superslop/CVE-2026-160661](https://github.com/superslop/CVE-2026-160661) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160661.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160661.svg)


## CVE-2026-160651
 sshpiper before 1.6.4 contains an authentication bypass vulnerability in the kubernetes and yaml plugins, whose TestPassword() functions return true without configured htpasswd or authorized_keys. Unauthenticated remote attackers connecting with a matching username can log in with any password and reach upstream hosts or pods using stored keys, secrets or pods/exec access.

- [https://github.com/googlesky/CVE-2026-160651](https://github.com/googlesky/CVE-2026-160651) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-160651.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-160651.svg)


## CVE-2026-160639
 Radar 1.4.4 before 1.21.5 contains a remote code execution vulnerability that allows users who can edit Secrets to run commands via untrusted kubeconfig exec plugins in handleCAPIClusterConnect(). Attackers can plant a malicious cluster-kubeconfig Cluster API Secret whose exec plugin runs on the operator's workstation upon Connect, exposing kubeconfig and cloud credentials.

- [https://github.com/googlesky/CVE-2026-160639](https://github.com/googlesky/CVE-2026-160639) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-160639.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-160639.svg)


## CVE-2026-160603
 A vulnerability was detected in Mercury MAX1500G 1.0_1.0.3_Build_20240624_Rel.41062. This vulnerability affects unknown code of the file /bin/dms of the component dms. The manipulation of the argument cmd with the input JSON results in os command injection. The attack may be launched remotely. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/xiaobai718-ab/CVE-2026-160603](https://github.com/xiaobai718-ab/CVE-2026-160603) :  ![starts](https://img.shields.io/github/stars/xiaobai718-ab/CVE-2026-160603.svg) ![forks](https://img.shields.io/github/forks/xiaobai718-ab/CVE-2026-160603.svg)


## CVE-2026-160591
 Vim is an open source, command line text editor. Prior to 9.2.1608, a key code (t_xx or a key name) can be set from a modeline or in the sandbox, even with 'modelinestrict', so a crafted file can turn the responses the terminal sends by itself into key presses and execute commands when the file is opened.

- [https://github.com/YuzuSa1t/CVE-2026-160591-vim](https://github.com/YuzuSa1t/CVE-2026-160591-vim) :  ![starts](https://img.shields.io/github/stars/YuzuSa1t/CVE-2026-160591-vim.svg) ![forks](https://img.shields.io/github/forks/YuzuSa1t/CVE-2026-160591-vim.svg)
- [https://github.com/ashrafzaryouh/CVE-2026-160591](https://github.com/ashrafzaryouh/CVE-2026-160591) :  ![starts](https://img.shields.io/github/stars/ashrafzaryouh/CVE-2026-160591.svg) ![forks](https://img.shields.io/github/forks/ashrafzaryouh/CVE-2026-160591.svg)
- [https://github.com/evenomn/CVE-2026-160591](https://github.com/evenomn/CVE-2026-160591) :  ![starts](https://img.shields.io/github/stars/evenomn/CVE-2026-160591.svg) ![forks](https://img.shields.io/github/forks/evenomn/CVE-2026-160591.svg)
- [https://github.com/Nullbyte0x/CVE-2026-160591-WSL-PoC](https://github.com/Nullbyte0x/CVE-2026-160591-WSL-PoC) :  ![starts](https://img.shields.io/github/stars/Nullbyte0x/CVE-2026-160591-WSL-PoC.svg) ![forks](https://img.shields.io/github/forks/Nullbyte0x/CVE-2026-160591-WSL-PoC.svg)
- [https://github.com/rockmelodies/vim-modeline-rce-poc](https://github.com/rockmelodies/vim-modeline-rce-poc) :  ![starts](https://img.shields.io/github/stars/rockmelodies/vim-modeline-rce-poc.svg) ![forks](https://img.shields.io/github/forks/rockmelodies/vim-modeline-rce-poc.svg)


## CVE-2026-160414
 OpenSign through 3.3.3 contains an authentication bypass vulnerability that allows unauthenticated attackers to log in as contacts by using the contact's email address as both username and password. Attackers can authenticate through /app/login or the loginuser function to read, download, and modify signer documents and change the password to take over the account.

- [https://github.com/Christbowel/CVE-2026-160414-POC](https://github.com/Christbowel/CVE-2026-160414-POC) :  ![starts](https://img.shields.io/github/stars/Christbowel/CVE-2026-160414-POC.svg) ![forks](https://img.shields.io/github/forks/Christbowel/CVE-2026-160414-POC.svg)


## CVE-2026-159153
 Platypush before 1.4.2 contains a path traversal vulnerability in the unauthenticated GET /resources/path route that allows attackers to read files by bypassing an unnormalized startswith() check. Attackers can send ..%2f sequences to read config.yaml and main.db, then replay plaintext session tokens on /execute with shell.exec to run commands.

- [https://github.com/Keller-EC/CVE-2026-159153](https://github.com/Keller-EC/CVE-2026-159153) :  ![starts](https://img.shields.io/github/stars/Keller-EC/CVE-2026-159153.svg) ![forks](https://img.shields.io/github/forks/Keller-EC/CVE-2026-159153.svg)


## CVE-2026-154827
 Monoscope before 0.6.32 contains an SQL injection vulnerability in the unauthenticated GET /chart_data_shot endpoint that allows remote attackers to run arbitrary SQL via the query_sql parameter. Attackers can supply crafted SQL that executes unparameterized without project_id scoping to read logs, spans, metrics, and other data of every tenant.

- [https://github.com/Keller-EC/CVE-2026-154827](https://github.com/Keller-EC/CVE-2026-154827) :  ![starts](https://img.shields.io/github/stars/Keller-EC/CVE-2026-154827.svg) ![forks](https://img.shields.io/github/forks/Keller-EC/CVE-2026-154827.svg)


## CVE-2026-153129
 Type confusion in V8 in Google Chrome prior to 159.0.8154.107 allowed a remote attacker to execute arbitrary code inside the sandbox via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/xaocx-poc/le_grind_CVE-2026-153129](https://github.com/xaocx-poc/le_grind_CVE-2026-153129) :  ![starts](https://img.shields.io/github/stars/xaocx-poc/le_grind_CVE-2026-153129.svg) ![forks](https://img.shields.io/github/forks/xaocx-poc/le_grind_CVE-2026-153129.svg)


## CVE-2026-150638
 changedetection.io before 0.60.3 contains a cross-site request forgery vulnerability because state-changing actions such as /delete, /settings/reset-api-key and /tags/delete_all are registered as GET routes without CSRF token or Origin checks. Attackers can lure a logged-in operator to a page navigating to these URLs to delete all watches, pause monitoring, mute notifications, regenerate API tokens, or remove backups.

- [https://github.com/ashrexon/CVE-2026-150638](https://github.com/ashrexon/CVE-2026-150638) :  ![starts](https://img.shields.io/github/stars/ashrexon/CVE-2026-150638.svg) ![forks](https://img.shields.io/github/forks/ashrexon/CVE-2026-150638.svg)


## CVE-2026-149118
Users are recommended to upgrade to version 5.19.13 or 6.4.1, which fixes the issue.

- [https://github.com/Christbowel/CVE-2026-149118-POC](https://github.com/Christbowel/CVE-2026-149118-POC) :  ![starts](https://img.shields.io/github/stars/Christbowel/CVE-2026-149118-POC.svg) ![forks](https://img.shields.io/github/forks/Christbowel/CVE-2026-149118-POC.svg)


## CVE-2026-146299
perf_event_set_filter().

- [https://github.com/AwesomeHyper/CVE-2026-146299](https://github.com/AwesomeHyper/CVE-2026-146299) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-146299.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-146299.svg)


## CVE-2026-145931
Reject the read when the offset-table page is outside the stream.

- [https://github.com/akiyamatsiyuki/CVE-2026-145931](https://github.com/akiyamatsiyuki/CVE-2026-145931) :  ![starts](https://img.shields.io/github/stars/akiyamatsiyuki/CVE-2026-145931.svg) ![forks](https://img.shields.io/github/forks/akiyamatsiyuki/CVE-2026-145931.svg)


## CVE-2026-145930
Tsalolikhin independently reported it before and are credited below.

- [https://github.com/hylivibecoder/6.12.96-altlinux-temp-root](https://github.com/hylivibecoder/6.12.96-altlinux-temp-root) :  ![starts](https://img.shields.io/github/stars/hylivibecoder/6.12.96-altlinux-temp-root.svg) ![forks](https://img.shields.io/github/forks/hylivibecoder/6.12.96-altlinux-temp-root.svg)
- [https://github.com/K3ysTr0K3R/CVE-2026-145930](https://github.com/K3ysTr0K3R/CVE-2026-145930) :  ![starts](https://img.shields.io/github/stars/K3ysTr0K3R/CVE-2026-145930.svg) ![forks](https://img.shields.io/github/forks/K3ysTr0K3R/CVE-2026-145930.svg)
- [https://github.com/imzlh/CVE-2026-145930-PLQ110](https://github.com/imzlh/CVE-2026-145930-PLQ110) :  ![starts](https://img.shields.io/github/stars/imzlh/CVE-2026-145930-PLQ110.svg) ![forks](https://img.shields.io/github/forks/imzlh/CVE-2026-145930-PLQ110.svg)
- [https://github.com/MrDreamReal/Dirty-Wrap-CVE-2026-145930](https://github.com/MrDreamReal/Dirty-Wrap-CVE-2026-145930) :  ![starts](https://img.shields.io/github/stars/MrDreamReal/Dirty-Wrap-CVE-2026-145930.svg) ![forks](https://img.shields.io/github/forks/MrDreamReal/Dirty-Wrap-CVE-2026-145930.svg)
- [https://github.com/Quaerendir/cve-2026-145930-dirtywrap-ktls-audit](https://github.com/Quaerendir/cve-2026-145930-dirtywrap-ktls-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-145930-dirtywrap-ktls-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-145930-dirtywrap-ktls-audit.svg)
- [https://github.com/sofa7320/CVE-2026-145930-for-nova6](https://github.com/sofa7320/CVE-2026-145930-for-nova6) :  ![starts](https://img.shields.io/github/stars/sofa7320/CVE-2026-145930-for-nova6.svg) ![forks](https://img.shields.io/github/forks/sofa7320/CVE-2026-145930-for-nova6.svg)


## CVE-2026-145717
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/GoubaLab/BIG-IP-F5-CVE-2026-145717](https://github.com/GoubaLab/BIG-IP-F5-CVE-2026-145717) :  ![starts](https://img.shields.io/github/stars/GoubaLab/BIG-IP-F5-CVE-2026-145717.svg) ![forks](https://img.shields.io/github/forks/GoubaLab/BIG-IP-F5-CVE-2026-145717.svg)


## CVE-2026-143568
faulting page if the loop did not.

- [https://github.com/xaocx-poc/le_grind_CVE-2026-143568](https://github.com/xaocx-poc/le_grind_CVE-2026-143568) :  ![starts](https://img.shields.io/github/stars/xaocx-poc/le_grind_CVE-2026-143568.svg) ![forks](https://img.shields.io/github/forks/xaocx-poc/le_grind_CVE-2026-143568.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/xkou/Pixel4XL-CVE143204](https://github.com/xkou/Pixel4XL-CVE143204) :  ![starts](https://img.shields.io/github/stars/xkou/Pixel4XL-CVE143204.svg) ![forks](https://img.shields.io/github/forks/xkou/Pixel4XL-CVE143204.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/zake1god/nemesiis-cve-2026-142748-lab](https://github.com/zake1god/nemesiis-cve-2026-142748-lab) :  ![starts](https://img.shields.io/github/stars/zake1god/nemesiis-cve-2026-142748-lab.svg) ![forks](https://img.shields.io/github/forks/zake1god/nemesiis-cve-2026-142748-lab.svg)


## CVE-2026-142612
 Laravel is a web application framework. Prior to 13.38.0 and 12.74.0, A specially crafted JSON request of ordinary size can make a Laravel application use far too much CPU and memory while it handles the request. An unauthenticated attacker can send a small number of these requests at once to use up every PHP worker and take the application offline. This issue is fixed in versions 13.38.0 and 12.74.0.

- [https://github.com/tegos-blog/article-laravel-11-trimstrings](https://github.com/tegos-blog/article-laravel-11-trimstrings) :  ![starts](https://img.shields.io/github/stars/tegos-blog/article-laravel-11-trimstrings.svg) ![forks](https://img.shields.io/github/forks/tegos-blog/article-laravel-11-trimstrings.svg)


## CVE-2026-141323
 better-auth 1.2.6-beta.8 before 1.7.16 contains an authentication bypass vulnerability in the phone-number plugin that allows unauthenticated attackers to verify arbitrary records by using caller-supplied phoneNumber values as shared verification table keys. Attackers can submit a predictable siwe-prefixed SIWE nonce key as phoneNumber and its nonce as code to create verified accounts and sessions, or exhaust attempts to cancel victims' sign-in codes.

- [https://github.com/Sirbu-Boeti-Eduard/better-auth-cve-2026-141323-poc](https://github.com/Sirbu-Boeti-Eduard/better-auth-cve-2026-141323-poc) :  ![starts](https://img.shields.io/github/stars/Sirbu-Boeti-Eduard/better-auth-cve-2026-141323-poc.svg) ![forks](https://img.shields.io/github/forks/Sirbu-Boeti-Eduard/better-auth-cve-2026-141323-poc.svg)


## CVE-2026-132470
 A memory initialization issue was addressed with improved memory handling. This issue is fixed in HomeView Software Version 27.3, iOS 27.3 and iPadOS 27.3, iPadOS 26.7.4, macOS Golden Gate 27.3, macOS Sequoia 15.8.4, macOS Tahoe 26.7.4, tvOS 27.3, visionOS 27.3, watchOS 27.3. An app may be able to disclose kernel memory.

- [https://github.com/3j27/sl0pra1n](https://github.com/3j27/sl0pra1n) :  ![starts](https://img.shields.io/github/stars/3j27/sl0pra1n.svg) ![forks](https://img.shields.io/github/forks/3j27/sl0pra1n.svg)


## CVE-2026-124827
Django would like to thank Mohammed Fathy for reporting this issue.

- [https://github.com/Yordanosmelaku/django4shell-checker](https://github.com/Yordanosmelaku/django4shell-checker) :  ![starts](https://img.shields.io/github/stars/Yordanosmelaku/django4shell-checker.svg) ![forks](https://img.shields.io/github/forks/Yordanosmelaku/django4shell-checker.svg)


## CVE-2026-124500
 A security flaw has been discovered in Fengoffice Feng Office up to 3.11.13.11/4.2.1.2. This impacts the function upload_document_image of the file application/controllers/FilesController.class.php of the component File Handler. The manipulation of the argument url results in server-side request forgery. The attack may be launched remotely. The exploit has been released to the public and may be used for attacks. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/Marsh232/CVE-2026-124500](https://github.com/Marsh232/CVE-2026-124500) :  ![starts](https://img.shields.io/github/stars/Marsh232/CVE-2026-124500.svg) ![forks](https://img.shields.io/github/forks/Marsh232/CVE-2026-124500.svg)


## CVE-2026-124499
 A vulnerability was identified in Fengoffice Feng Office up to 3.11.13.11/4.2.1.2. This affects the function write_translations of the file application/controllers/ToolController.class.php of the component Translation Tool. The manipulation of the argument lang leads to code injection. The attack may be initiated remotely. The exploit is publicly available and might be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/Marsh232/CVE-2026-124499](https://github.com/Marsh232/CVE-2026-124499) :  ![starts](https://img.shields.io/github/stars/Marsh232/CVE-2026-124499.svg) ![forks](https://img.shields.io/github/forks/Marsh232/CVE-2026-124499.svg)


## CVE-2026-123158
 sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be a password hash). For some configurations of accounts, any password between 256 and 1024 characters succeeds. An example of a platform using musl libc without PAM is Alpine Linux.

- [https://github.com/d0t0toxin/cve-2026-123158-poc](https://github.com/d0t0toxin/cve-2026-123158-poc) :  ![starts](https://img.shields.io/github/stars/d0t0toxin/cve-2026-123158-poc.svg) ![forks](https://img.shields.io/github/forks/d0t0toxin/cve-2026-123158-poc.svg)


## CVE-2026-120028
Successful exploitation lets an unprivileged user thread write attacker-chosen kernel memory, or for the read-direction calls disclose kernel memory over the eSPI bus. This defeats the userspace isolation boundary and can lead to full kernel compromise. Builds without CONFIG_USERSPACE are not affected.

- [https://github.com/superslop/CVE-2026-120028](https://github.com/superslop/CVE-2026-120028) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-120028.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-120028.svg)


## CVE-2026-114938
 Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product of Oracle Java SE (component: Compiler).  Supported versions that are affected are Oracle Java SE: 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3, 25.0.5.0.3, 27.0.1.0.3; Oracle GraalVM for JDK: 17.0.21.0.3 and  21.0.13.0.3; Oracle GraalVM Enterprise Edition: 21.3.20.0.3. Difficult to exploit vulnerability allows unauthenticated attacker with network access via multiple protocols to compromise Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition.  Successful attacks of this vulnerability can result in takeover of Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition. Note: This vulnerability can only be exploited by supplying data to APIs in the specified Component without using Untrusted Java Web Start applications or Untrusted Java applets, such as through a web service. CVSS 3.1 Base Score 8.1 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/shanon00/CVE-2026-114938-poc](https://github.com/shanon00/CVE-2026-114938-poc) :  ![starts](https://img.shields.io/github/stars/shanon00/CVE-2026-114938-poc.svg) ![forks](https://img.shields.io/github/forks/shanon00/CVE-2026-114938-poc.svg)
- [https://github.com/CG-Security/java4shell-audit-tools](https://github.com/CG-Security/java4shell-audit-tools) :  ![starts](https://img.shields.io/github/stars/CG-Security/java4shell-audit-tools.svg) ![forks](https://img.shields.io/github/forks/CG-Security/java4shell-audit-tools.svg)


## CVE-2026-114015
 A certificate validation issue was addressed with improved certificate validation. This issue is fixed in HomePod Software Version 27.3.1, HomeView Software Version 27.3.1, Safari 27.3.1, iOS 18.7.13 and iPadOS 18.7.13, iOS 27.3.1 and iPadOS 27.3.1, iPadOS 17.7.12, iPadOS 26.7.5, macOS Golden Gate 27.3.1, macOS Sequoia 15.8.5, macOS Sonoma 14.8.10, macOS Tahoe 26.7.5, tvOS 27.3.1, visionOS 27.3.1, watchOS 26.6.2, watchOS 27.3.1. An attacker in a privileged network position may be able to intercept network traffic.

- [https://github.com/asisamko/cve-2026-114015-bruce](https://github.com/asisamko/cve-2026-114015-bruce) :  ![starts](https://img.shields.io/github/stars/asisamko/cve-2026-114015-bruce.svg) ![forks](https://img.shields.io/github/forks/asisamko/cve-2026-114015-bruce.svg)


## CVE-2026-113824
 Authorization bypass through user-controlled key in Microsoft Clarity allows an unauthorized attacker to elevate privileges over a network.

- [https://github.com/marciomendes-cmd/CVE-2026-113824-microsoft-clarity](https://github.com/marciomendes-cmd/CVE-2026-113824-microsoft-clarity) :  ![starts](https://img.shields.io/github/stars/marciomendes-cmd/CVE-2026-113824-microsoft-clarity.svg) ![forks](https://img.shields.io/github/forks/marciomendes-cmd/CVE-2026-113824-microsoft-clarity.svg)


## CVE-2026-99730
held for FAULT_FLAG_RETRY_NOWAIT as before.

- [https://github.com/xaocx-poc/le_grind_CVE-2026-99730](https://github.com/xaocx-poc/le_grind_CVE-2026-99730) :  ![starts](https://img.shields.io/github/stars/xaocx-poc/le_grind_CVE-2026-99730.svg) ![forks](https://img.shields.io/github/forks/xaocx-poc/le_grind_CVE-2026-99730.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/zhaoxuya520/prague-CVE-2026-99491-kaixin](https://github.com/zhaoxuya520/prague-CVE-2026-99491-kaixin) :  ![starts](https://img.shields.io/github/stars/zhaoxuya520/prague-CVE-2026-99491-kaixin.svg) ![forks](https://img.shields.io/github/forks/zhaoxuya520/prague-CVE-2026-99491-kaixin.svg)
- [https://github.com/zhaoxuya520/JANUS-KSU-kaixin-yili](https://github.com/zhaoxuya520/JANUS-KSU-kaixin-yili) :  ![starts](https://img.shields.io/github/stars/zhaoxuya520/JANUS-KSU-kaixin-yili.svg) ![forks](https://img.shields.io/github/forks/zhaoxuya520/JANUS-KSU-kaixin-yili.svg)


## CVE-2026-99223
only the address-dependent in-memory ordering is replaced.

- [https://github.com/AwesomeHyper/CVE-2026-99223](https://github.com/AwesomeHyper/CVE-2026-99223) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-99223.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-99223.svg)


## CVE-2026-98937
unprivileged use of kernel callchain capture.

- [https://github.com/AwesomeHyper/CVE-2026-98937](https://github.com/AwesomeHyper/CVE-2026-98937) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-98937.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-98937.svg)


## CVE-2026-98499
such a descriptor trips KASAN before the patch and not after it.

- [https://github.com/AwesomeHyper/CVE-2026-98499-ext](https://github.com/AwesomeHyper/CVE-2026-98499-ext) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-98499-ext.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-98499-ext.svg)


## CVE-2026-89746
before freeing the hist_data.

- [https://github.com/AwesomeHyper/CVE-2026-89746](https://github.com/AwesomeHyper/CVE-2026-89746) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-89746.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-89746.svg)


## CVE-2026-84255
 The PrivateContent Free WordPress plugin before 1.6.0, Private Content WordPress plugin before 9.11.0 do not correctly validate a token before issuing an authentication cookie for a user identifier taken from the request, allowing unauthenticated attackers to obtain a session as any user, including administrators.

- [https://github.com/dan-codeScript/CVE-2026-84255](https://github.com/dan-codeScript/CVE-2026-84255) :  ![starts](https://img.shields.io/github/stars/dan-codeScript/CVE-2026-84255.svg) ![forks](https://img.shields.io/github/forks/dan-codeScript/CVE-2026-84255.svg)
- [https://github.com/Mushr00w/CVE-2026-84255](https://github.com/Mushr00w/CVE-2026-84255) :  ![starts](https://img.shields.io/github/stars/Mushr00w/CVE-2026-84255.svg) ![forks](https://img.shields.io/github/forks/Mushr00w/CVE-2026-84255.svg)


## CVE-2026-80778
[ tglx: Amended comment ]

- [https://github.com/AwesomeHyper/CVE-2026-80778](https://github.com/AwesomeHyper/CVE-2026-80778) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-80778.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-80778.svg)


## CVE-2026-72402
the log prints 0x0 instead of the rewritten address.

- [https://github.com/AwesomeHyper/CVE-2026-72402](https://github.com/AwesomeHyper/CVE-2026-72402) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-72402.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-72402.svg)


## CVE-2026-68458
release.  Reuse the same value for the earlier buf_offset computation.

- [https://github.com/AwesomeHyper/CVE-2026-68458](https://github.com/AwesomeHyper/CVE-2026-68458) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-68458.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-68458.svg)


## CVE-2026-64556
the context.

- [https://github.com/AwesomeHyper/CVE-2026-64556](https://github.com/AwesomeHyper/CVE-2026-64556) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-64556.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-64556.svg)


## CVE-2026-56286
 Capgo before 12.128.2 contains an authentication bypass vulnerability in the account deletion endpoint that allows deletion without password re-authentication or secondary verification. Attackers can delete user accounts via session hijacking, CSRF attacks, or parameter tampering, resulting in unauthorized account deletion, data loss, and denial-of-service.

- [https://github.com/SaikiranJourney/SaikiranJourney](https://github.com/SaikiranJourney/SaikiranJourney) :  ![starts](https://img.shields.io/github/stars/SaikiranJourney/SaikiranJourney.svg) ![forks](https://img.shields.io/github/forks/SaikiranJourney/SaikiranJourney.svg)


## CVE-2026-53362
case, remove the MSG_SPLICE_PAGES exception from the negative copy check.

- [https://github.com/AwesomeHyper/CVE-2026-53362](https://github.com/AwesomeHyper/CVE-2026-53362) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-53362.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-53362.svg)


## CVE-2026-50023
 yt-dlp is a command-line audio/video downloader. Prior to 2026.06.09, a vulnerability exists in yt-dlp that allows a remote attacker to write arbitrary OS-shortcut files (such as .desktop, .url, .webloc) to the user's filesystem, bypassing the remediation for CVE-2024-38519. The allowlist explicitly included the unsafe extensions .desktop, .url, and .webloc so that the functionality of the --write-link option (and its variants) could be preserved. These allowlist inclusions can be exploited by an attacker to write malicious OS-shortcut files in the context of a media or subtitles download. This vulnerability is fixed in 2026.06.09.

- [https://github.com/pavanchow/CVE-2026-50023](https://github.com/pavanchow/CVE-2026-50023) :  ![starts](https://img.shields.io/github/stars/pavanchow/CVE-2026-50023.svg) ![forks](https://img.shields.io/github/forks/pavanchow/CVE-2026-50023.svg)


## CVE-2026-46315
regular waitid syscall, which uses a zero-initialized struct waitid_info.

- [https://github.com/AwesomeHyper/CVE-2026-46315](https://github.com/AwesomeHyper/CVE-2026-46315) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-46315.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-46315.svg)


## CVE-2026-46227
safely") was added for.

- [https://github.com/xaocx-poc/le_grind_CVE-2026-46227](https://github.com/xaocx-poc/le_grind_CVE-2026-46227) :  ![starts](https://img.shields.io/github/stars/xaocx-poc/le_grind_CVE-2026-46227.svg) ![forks](https://img.shields.io/github/forks/xaocx-poc/le_grind_CVE-2026-46227.svg)


## CVE-2026-43284
destination-frag path or fall back to skb_cow_data().

- [https://github.com/shini159/vivo-iqoo-root-kernel-lt-6.6.138](https://github.com/shini159/vivo-iqoo-root-kernel-lt-6.6.138) :  ![starts](https://img.shields.io/github/stars/shini159/vivo-iqoo-root-kernel-lt-6.6.138.svg) ![forks](https://img.shields.io/github/forks/shini159/vivo-iqoo-root-kernel-lt-6.6.138.svg)


## CVE-2026-27626
 OliveTin gives access to predefined shell commands from a web interface. In versions up to and including 3000.10.0, OliveTin's shell mode safety check (`checkShellArgumentSafety`) blocks several dangerous argument types but not `password`. A user supplying a `password`-typed argument can inject shell metacharacters that execute arbitrary OS commands. A second independent vector allows unauthenticated RCE via webhook-extracted JSON values that skip type safety checks entirely before reaching `sh -c`. When exploiting vector 1, any authenticated user (registration enabled by default, `authType: none` by default) can execute arbitrary OS commands on the OliveTin host with the permissions of the OliveTin process. When exploiting vector 2, an unauthenticated attacker can achieve the same if the instance receives webhooks from external sources, which is a primary OliveTin use case. When an attacker exploits both vectors, this results in unauthenticated RCE on any OliveTin instance using Shell mode with webhook-triggered actions. As of time of publication, a patched version is not available.

- [https://github.com/Amoru-Bek/CVE-2026-27626-POC](https://github.com/Amoru-Bek/CVE-2026-27626-POC) :  ![starts](https://img.shields.io/github/stars/Amoru-Bek/CVE-2026-27626-POC.svg) ![forks](https://img.shields.io/github/forks/Amoru-Bek/CVE-2026-27626-POC.svg)


## CVE-2026-10547
 IBM Langflow OSS 1.0.0 through 1.10.3 does not properly validate ownership in the deprecated POST /api/v1/build/{flow_id}/vertices endpoint, allowing an authenticated user to inject arbitrary graph data into a shared cache for any flow. This may result in cross-user cache pollution, unauthorized workflow execution, or denial of service.

- [https://github.com/suce0155/CVE-2026-105478](https://github.com/suce0155/CVE-2026-105478) :  ![starts](https://img.shields.io/github/stars/suce0155/CVE-2026-105478.svg) ![forks](https://img.shields.io/github/forks/suce0155/CVE-2026-105478.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/kknong/CVE-2026-43499-WLZ-AN00-KernelSU](https://github.com/kknong/CVE-2026-43499-WLZ-AN00-KernelSU) :  ![starts](https://img.shields.io/github/stars/kknong/CVE-2026-43499-WLZ-AN00-KernelSU.svg) ![forks](https://img.shields.io/github/forks/kknong/CVE-2026-43499-WLZ-AN00-KernelSU.svg)
- [https://github.com/sofa7320/CVE-2026-43499-for-nova6](https://github.com/sofa7320/CVE-2026-43499-for-nova6) :  ![starts](https://img.shields.io/github/stars/sofa7320/CVE-2026-43499-for-nova6.svg) ![forks](https://img.shields.io/github/forks/sofa7320/CVE-2026-43499-for-nova6.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/lubansec/CVE-2026-142748_CVE-2026-105519_GUI](https://github.com/lubansec/CVE-2026-142748_CVE-2026-105519_GUI) :  ![starts](https://img.shields.io/github/stars/lubansec/CVE-2026-142748_CVE-2026-105519_GUI.svg) ![forks](https://img.shields.io/github/forks/lubansec/CVE-2026-142748_CVE-2026-105519_GUI.svg)
- [https://github.com/IAmLegionVaal/NemesIIS-CVE-2026-142748](https://github.com/IAmLegionVaal/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/IAmLegionVaal/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/IAmLegionVaal/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/jbr1337/cve-2026-142748-Reverse-Shell](https://github.com/jbr1337/cve-2026-142748-Reverse-Shell) :  ![starts](https://img.shields.io/github/stars/jbr1337/cve-2026-142748-Reverse-Shell.svg) ![forks](https://img.shields.io/github/forks/jbr1337/cve-2026-142748-Reverse-Shell.svg)


## CVE-2026-0124
 There is a possible out of bounds write due to a missing bounds check. This could lead to local escalation of privilege with no additional execution privileges needed. User interaction is not needed for exploitation.

- [https://github.com/tiezhuSeek/pixel8pro-arb-unbrick-guide](https://github.com/tiezhuSeek/pixel8pro-arb-unbrick-guide) :  ![starts](https://img.shields.io/github/stars/tiezhuSeek/pixel8pro-arb-unbrick-guide.svg) ![forks](https://img.shields.io/github/forks/tiezhuSeek/pixel8pro-arb-unbrick-guide.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-yarn-workspaces](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-yarn-workspaces) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-yarn-workspaces.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-yarn-workspaces.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-34073
 An unauthenticated command injection vulnerability exists in stamparm/maltrail (Maltrail) versions =0.54. A remote attacker can execute arbitrary operating system commands via the username parameter in a POST request to the /login endpoint. This occurs due to unsafe handling of user-supplied input passed to subprocess.check_output() in core/http.py, allowing injection of shell metacharacters. Exploitation does not require authentication and commands are executed with the privileges of the Maltrail process.

- [https://github.com/Anirudh958/CVE-2025-34073](https://github.com/Anirudh958/CVE-2025-34073) :  ![starts](https://img.shields.io/github/stars/Anirudh958/CVE-2025-34073.svg) ![forks](https://img.shields.io/github/forks/Anirudh958/CVE-2025-34073.svg)


## CVE-2025-32463
 Sudo before 1.9.17p1 allows local users to obtain root access because /etc/nsswitch.conf from a user-controlled directory is used with the --chroot option.

- [https://github.com/exploitcartel/top-of-the-stairs-sudo-chroot-privesc-writeup](https://github.com/exploitcartel/top-of-the-stairs-sudo-chroot-privesc-writeup) :  ![starts](https://img.shields.io/github/stars/exploitcartel/top-of-the-stairs-sudo-chroot-privesc-writeup.svg) ![forks](https://img.shields.io/github/forks/exploitcartel/top-of-the-stairs-sudo-chroot-privesc-writeup.svg)


## CVE-2025-24071
 Exposure of sensitive information to an unauthorized actor in Windows File Explorer allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/00x777/CVE-2025-24071](https://github.com/00x777/CVE-2025-24071) :  ![starts](https://img.shields.io/github/stars/00x777/CVE-2025-24071.svg) ![forks](https://img.shields.io/github/forks/00x777/CVE-2025-24071.svg)


## CVE-2025-20281
This vulnerability is due to insufficient validation of user-supplied input. An attacker could exploit this vulnerability by submitting a crafted API request. A successful exploit could allow the attacker to obtain root privileges on an affected device.

- [https://github.com/mister-utka/CVE-2025-20281-PoC](https://github.com/mister-utka/CVE-2025-20281-PoC) :  ![starts](https://img.shields.io/github/stars/mister-utka/CVE-2025-20281-PoC.svg) ![forks](https://img.shields.io/github/forks/mister-utka/CVE-2025-20281-PoC.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-pnp](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-pnp) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-pnp.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-pnp.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-canary-14x](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-canary-14x) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-canary-14x.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-canary-14x.svg)


## CVE-2025-5548
 A vulnerability, which was classified as critical, was found in FreeFloat FTP Server 1.0. Affected is an unknown function of the component NOOP Command Handler. The manipulation leads to buffer overflow. It is possible to launch the attack remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/saulftw/stack-bof-freefloat-cve-2025-5548](https://github.com/saulftw/stack-bof-freefloat-cve-2025-5548) :  ![starts](https://img.shields.io/github/stars/saulftw/stack-bof-freefloat-cve-2025-5548.svg) ![forks](https://img.shields.io/github/forks/saulftw/stack-bof-freefloat-cve-2025-5548.svg)


## CVE-2024-21413
 Microsoft Outlook Remote Code Execution Vulnerability

- [https://github.com/NuhHozar/Moniker-Link-CVE-2024-21413-TryHackMe-Walkthrough](https://github.com/NuhHozar/Moniker-Link-CVE-2024-21413-TryHackMe-Walkthrough) :  ![starts](https://img.shields.io/github/stars/NuhHozar/Moniker-Link-CVE-2024-21413-TryHackMe-Walkthrough.svg) ![forks](https://img.shields.io/github/forks/NuhHozar/Moniker-Link-CVE-2024-21413-TryHackMe-Walkthrough.svg)


## CVE-2024-4577
 In PHP versions 8.1.* before 8.1.29, 8.2.* before 8.2.20, 8.3.* before 8.3.8, when using Apache and PHP-CGI on Windows, if the system is set up to use certain code pages, Windows may use "Best-Fit" behavior to replace characters in command line given to Win32 API functions. PHP CGI module may misinterpret those characters as PHP options, which may allow a malicious user to pass options to PHP binary being run, and thus reveal the source code of scripts, run arbitrary PHP code on the server, etc.

- [https://github.com/BTtea/BTteaLFI](https://github.com/BTtea/BTteaLFI) :  ![starts](https://img.shields.io/github/stars/BTtea/BTteaLFI.svg) ![forks](https://img.shields.io/github/forks/BTtea/BTteaLFI.svg)


## CVE-2024-2961
 The iconv() function in the GNU C Library versions 2.39 and older may overflow the output buffer passed to it by up to 4 bytes when converting strings to the ISO-2022-CN-EXT character set, which may be used to crash an application or overwrite a neighbouring variable.

- [https://github.com/BTtea/BTteaLFI](https://github.com/BTtea/BTteaLFI) :  ![starts](https://img.shields.io/github/stars/BTtea/BTteaLFI.svg) ![forks](https://img.shields.io/github/forks/BTtea/BTteaLFI.svg)


## CVE-2024-0044
 In createSessionInternal of PackageInstallerService.java, there is a possible run-as any app due to improper input validation. This could lead to local escalation of privilege with no additional execution privileges needed. User interaction is not needed for exploitation.

- [https://github.com/founder4/cve-2024-0044-coloros](https://github.com/founder4/cve-2024-0044-coloros) :  ![starts](https://img.shields.io/github/stars/founder4/cve-2024-0044-coloros.svg) ![forks](https://img.shields.io/github/forks/founder4/cve-2024-0044-coloros.svg)


## CVE-2023-36899
 ASP.NET Elevation of Privilege Vulnerability

- [https://github.com/harshdhamaniya/aspnet-cookieless-exfil](https://github.com/harshdhamaniya/aspnet-cookieless-exfil) :  ![starts](https://img.shields.io/github/stars/harshdhamaniya/aspnet-cookieless-exfil.svg) ![forks](https://img.shields.io/github/forks/harshdhamaniya/aspnet-cookieless-exfil.svg)


## CVE-2023-25813
 Sequelize is a Node.js ORM tool. In versions prior to 6.19.1 a SQL injection exploit exists related to replacements. Parameters which are passed through replacements are not properly escaped which can lead to arbitrary SQL injection depending on the specific queries in use. The issue has been fixed in Sequelize 6.19.1. Users are advised to upgrade. Users unable to upgrade should not use the `replacements` and the `where` option in the same query.

- [https://github.com/c1avis/CVE-2023-25813-TEST](https://github.com/c1avis/CVE-2023-25813-TEST) :  ![starts](https://img.shields.io/github/stars/c1avis/CVE-2023-25813-TEST.svg) ![forks](https://img.shields.io/github/forks/c1avis/CVE-2023-25813-TEST.svg)


## CVE-2023-25690
Request splitting/smuggling could result in bypass of access controls in the proxy server, proxying unintended URLs to existing origin servers, and cache poisoning. Users are recommended to update to at least version 2.4.56 of Apache HTTP Server.

- [https://github.com/scale-org-A/CVE-2023-25690_lab](https://github.com/scale-org-A/CVE-2023-25690_lab) :  ![starts](https://img.shields.io/github/stars/scale-org-A/CVE-2023-25690_lab.svg) ![forks](https://img.shields.io/github/forks/scale-org-A/CVE-2023-25690_lab.svg)


## CVE-2022-31630
 In PHP versions prior to 7.4.33, 8.0.25 and 8.1.12, when using imageloadfont() function in gd extension, it is possible to supply a specially crafted font file, such as if the loaded font is used with imagechar() function, the read outside allocated buffer will be used. This can lead to crashes or disclosure of confidential information. 

- [https://github.com/Subpebble/php-exploit_cve-2022-31630](https://github.com/Subpebble/php-exploit_cve-2022-31630) :  ![starts](https://img.shields.io/github/stars/Subpebble/php-exploit_cve-2022-31630.svg) ![forks](https://img.shields.io/github/forks/Subpebble/php-exploit_cve-2022-31630.svg)
- [https://github.com/Subpebble/CVE-2022-31630---Proof-of-Concept-Exploit-untuk-PHP-7.4.33](https://github.com/Subpebble/CVE-2022-31630---Proof-of-Concept-Exploit-untuk-PHP-7.4.33) :  ![starts](https://img.shields.io/github/stars/Subpebble/CVE-2022-31630---Proof-of-Concept-Exploit-untuk-PHP-7.4.33.svg) ![forks](https://img.shields.io/github/forks/Subpebble/CVE-2022-31630---Proof-of-Concept-Exploit-untuk-PHP-7.4.33.svg)


## CVE-2022-0847
 A flaw was found in the way the "flags" member of the new pipe buffer structure was lacking proper initialization in copy_page_to_iter_pipe and push_pipe functions in the Linux kernel and could thus contain stale values. An unprivileged local user could use this flaw to write to pages in the page cache backed by read only files and as such escalate their privileges on the system.

- [https://github.com/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-](https://github.com/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-) :  ![starts](https://img.shields.io/github/stars/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-.svg) ![forks](https://img.shields.io/github/forks/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/Mahfujurjust/CVE-2021-41773](https://github.com/Mahfujurjust/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/Mahfujurjust/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/Mahfujurjust/CVE-2021-41773.svg)
- [https://github.com/LayarKacaSiber/CVE-2021-41773](https://github.com/LayarKacaSiber/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/LayarKacaSiber/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/LayarKacaSiber/CVE-2021-41773.svg)
- [https://github.com/redspy-sec/CVE-2021-41773](https://github.com/redspy-sec/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/redspy-sec/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/redspy-sec/CVE-2021-41773.svg)
- [https://github.com/zer0qs/CVE-2021-41773](https://github.com/zer0qs/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/zer0qs/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/zer0qs/CVE-2021-41773.svg)


## CVE-2021-1905
 Possible use after free due to improper handling of memory mapping of multiple processes simultaneously. in Snapdragon Auto, Snapdragon Compute, Snapdragon Connectivity, Snapdragon Consumer IOT, Snapdragon Industrial IOT, Snapdragon Mobile, Snapdragon Voice & Music, Snapdragon Wearables

- [https://github.com/Zaffox/GalaxyS7-KGSL-Tempoary-root-shell](https://github.com/Zaffox/GalaxyS7-KGSL-Tempoary-root-shell) :  ![starts](https://img.shields.io/github/stars/Zaffox/GalaxyS7-KGSL-Tempoary-root-shell.svg) ![forks](https://img.shields.io/github/forks/Zaffox/GalaxyS7-KGSL-Tempoary-root-shell.svg)


## CVE-2020-29583
 Firmware version 4.60 of Zyxel USG devices contains an undocumented account (zyfwp) with an unchangeable password. The password for this account can be found in cleartext in the firmware. This account can be used by someone to login to the ssh server or web interface with admin privileges.

- [https://github.com/rajshevde-01/appliance-sentinel-core-](https://github.com/rajshevde-01/appliance-sentinel-core-) :  ![starts](https://img.shields.io/github/stars/rajshevde-01/appliance-sentinel-core-.svg) ![forks](https://img.shields.io/github/forks/rajshevde-01/appliance-sentinel-core-.svg)


## CVE-2019-12840
 In Webmin through 1.910, any user authorized to the "Package Updates" module can execute arbitrary commands with root privileges via the data parameter to update.cgi.

- [https://github.com/berkaycokgor/exploits](https://github.com/berkaycokgor/exploits) :  ![starts](https://img.shields.io/github/stars/berkaycokgor/exploits.svg) ![forks](https://img.shields.io/github/forks/berkaycokgor/exploits.svg)


## CVE-2019-8394
 Zoho ManageEngine ServiceDesk Plus (SDP) before 10.0 build 10012 allows remote attackers to upload arbitrary files via login page customization.

- [https://github.com/rajshevde-01/appliance-sentinel-core-](https://github.com/rajshevde-01/appliance-sentinel-core-) :  ![starts](https://img.shields.io/github/stars/rajshevde-01/appliance-sentinel-core-.svg) ![forks](https://img.shields.io/github/forks/rajshevde-01/appliance-sentinel-core-.svg)


## CVE-2019-2215
 A use-after-free in binder.c allows an elevation of privilege from an application to the Linux Kernel. No user interaction is required to exploit this vulnerability, however exploitation does require either the installation of a malicious local application or a separate vulnerability in a network facing application.Product: AndroidAndroid ID: A-141720095

- [https://github.com/diknom/diknom-l01j-root](https://github.com/diknom/diknom-l01j-root) :  ![starts](https://img.shields.io/github/stars/diknom/diknom-l01j-root.svg) ![forks](https://img.shields.io/github/forks/diknom/diknom-l01j-root.svg)


## CVE-2009-3103
 Array index error in the SMBv2 protocol implementation in srv2.sys in Microsoft Windows Vista Gold, SP1, and SP2, Windows Server 2008 Gold and SP2, and Windows 7 RC allows remote attackers to execute arbitrary code or cause a denial of service (system crash) via an & (ampersand) character in a Process ID High header field in a NEGOTIATE PROTOCOL REQUEST packet, which triggers an attempted dereference of an out-of-bounds memory location, aka "SMBv2 Negotiation Vulnerability." NOTE: some of these details are obtained from third party information.

- [https://github.com/Exript/MS09-050-CVE-2009-3103-exploit-](https://github.com/Exript/MS09-050-CVE-2009-3103-exploit-) :  ![starts](https://img.shields.io/github/stars/Exript/MS09-050-CVE-2009-3103-exploit-.svg) ![forks](https://img.shields.io/github/forks/Exript/MS09-050-CVE-2009-3103-exploit-.svg)

