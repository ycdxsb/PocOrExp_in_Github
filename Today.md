# Update 2026-12-26
## CVE-2026-159651
 anacron 2.3-46 through 2.3-53, including 2.3-50ubuntu1 in Ubuntu 26.10 (Stonking), has a local code-execution backdoor, exploitable by a user able to create /tmp content that matches a specific SHA-256 hash. This backdoored software executes by default, as root, in a current production non-LTS Linux desktop distribution. A mitigating factor is that exploitation generally requires local access, and the content that matches the specific hash may realistically only be known by the backdoor's author. 2.3-53.1 is a fixed version.

- [https://github.com/ul0gic/anacron-check](https://github.com/ul0gic/anacron-check) :  ![starts](https://img.shields.io/github/stars/ul0gic/anacron-check.svg) ![forks](https://img.shields.io/github/forks/ul0gic/anacron-check.svg)


## CVE-2026-159417
 Convex Auth before 0.0.99 contains an improper authentication vulnerability in createVerificationCodeImpl() that lets unauthenticated attackers take over accounts by supplying an email parameter to phone providers. Attackers can submit a victim's email alongside their own phone number to sign in as the victim, or mark arbitrary phone numbers as verified on their own account.

- [https://github.com/googlesky/CVE-2026-159417](https://github.com/googlesky/CVE-2026-159417) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-159417.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-159417.svg)


## CVE-2026-159278
 PlaywrightCapture, a browser-based capture library used by Lookyloo, contains an improper access control vulnerability in its route interception logic. The library uses Playwright route handlers to block access to local files (file:// URLs) and local network resources during page capture. However, these route handlers were registered on individual pages via page.route() rather than on the browser context via page.context.route(). When a submitted HTML document opens a new window (e.g., via window.open()), the new window is a separate page that does not inherit the page-level route interception, allowing it to access local files such as /etc/passwd or configuration files containing credentials (e.g., config/generic.json with admin passwords in plain text). The captured content, including the file contents, is recorded in the HAR archive and made available for download by the submitting user via the export endpoint. This affects Lookyloo deployments that accept anonymous document submissions, as the vulnerability requires no authentication to exploit. The same bypass also allows new windows to reach web services on the internal network.

- [https://github.com/googlesky/CVE-2026-159278](https://github.com/googlesky/CVE-2026-159278) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-159278.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-159278.svg)


## CVE-2026-159159
 libopenapi-validator before 0.16.3 contains an authentication bypass vulnerability in ValidateHttpRequest path matching because the radix tree lookupRecursive() compares escaped path segments without percent-decoding. Unauthenticated attackers can send percent-encoded paths that validate against public parameterized operations while Go routers dispatch them to handlers requiring authentication.

- [https://github.com/googlesky/CVE-2026-159159](https://github.com/googlesky/CVE-2026-159159) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-159159.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-159159.svg)


## CVE-2026-158826
 Flextype CMS through 1.0.0-alpha.3 contains an incorrect authorization vulnerability in the Entries REST API that allows API token holders to access the tokens collection. Attackers can fetch tokens entries to read hashed access tokens, or PATCH another token's hashed_access_token to authenticate as that token, bypassing the Tokens API.

- [https://github.com/jennofrie/cve-2026-158826](https://github.com/jennofrie/cve-2026-158826) :  ![starts](https://img.shields.io/github/stars/jennofrie/cve-2026-158826.svg) ![forks](https://img.shields.io/github/forks/jennofrie/cve-2026-158826.svg)


## CVE-2026-157425
fault.

- [https://github.com/Quaerendir/cve-2026-157425-iscsi-target-audit](https://github.com/Quaerendir/cve-2026-157425-iscsi-target-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-157425-iscsi-target-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-157425-iscsi-target-audit.svg)


## CVE-2026-155801
 A flaw was found in Emacs. When opening a spreadsheet in Simple Emacs Spreadsheet (SES) mode, non-standard cell names are processed without proper input validation. An attacker could trick a user into opening a specially crafted spreadsheet file, resulting in arbitrary code execution with the privileges of the victim user.

- [https://github.com/banshpalharsh/emacs-ses-etags-rce-poc](https://github.com/banshpalharsh/emacs-ses-etags-rce-poc) :  ![starts](https://img.shields.io/github/stars/banshpalharsh/emacs-ses-etags-rce-poc.svg) ![forks](https://img.shields.io/github/forks/banshpalharsh/emacs-ses-etags-rce-poc.svg)


## CVE-2026-155421
 The AXWIO64.sys developed by Axiomtek has an Exposed IOCTL with Insufficient Access Control vulnerability. Authenticated local attackers can read and write arbitrary physical memory and I/O ports through the driver to read or modify kernel memory, escalate privileges, or cause a system crash.

- [https://github.com/TheMalwareGuardian/CVE-2026-155421](https://github.com/TheMalwareGuardian/CVE-2026-155421) :  ![starts](https://img.shields.io/github/stars/TheMalwareGuardian/CVE-2026-155421.svg) ![forks](https://img.shields.io/github/forks/TheMalwareGuardian/CVE-2026-155421.svg)


## CVE-2026-155101
 A Unicode case-handling mismatch in the password reset feature of MongoDB Ops Manager lets an unauthenticated party, on installations where self-registration is enabled (the default), set the password of another local user account, including the Global Owner. This may result in full administrative access to the Ops Manager installation, unauthorized reading and changing of data in every organization and project, and loss of access for the affected user.

- [https://github.com/Christbowel/CVE-2026-155101-POC](https://github.com/Christbowel/CVE-2026-155101-POC) :  ![starts](https://img.shields.io/github/stars/Christbowel/CVE-2026-155101-POC.svg) ![forks](https://img.shields.io/github/forks/Christbowel/CVE-2026-155101-POC.svg)


## CVE-2026-154740
 SQLite through 3.55.0 built with FTS5 contains a heap buffer overflow vulnerability in fts5MergePrefixLists() that allows attackers to write past buffer bounds by supplying crafted FTS5 indexes. Attackers can provide a malicious database file or execute SQL building a malformed index, then trigger a prefix MATCH query to achieve code execution in the host process.

- [https://github.com/3j27/sqlite2shell](https://github.com/3j27/sqlite2shell) :  ![starts](https://img.shields.io/github/stars/3j27/sqlite2shell.svg) ![forks](https://img.shields.io/github/forks/3j27/sqlite2shell.svg)


## CVE-2026-154040
 Movable Type contains a SQL injection vulnerability, which may allow a remote unauthenticated attacker to execute arbitrary SQL.

- [https://github.com/foxcornlab/movabletype-scanner](https://github.com/foxcornlab/movabletype-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/movabletype-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/movabletype-scanner.svg)


## CVE-2026-153512
 A Cross-Site Scripting (XSS) vulnerability has been discovered in Redactror JS 4 and prior versions in the WYSIWYG editor library. The library fails to sanitize tags, attributes, and event handlers, which allows JavaScript execution within the editor.

- [https://github.com/7Ragnarok7/CVE-2026-153512](https://github.com/7Ragnarok7/CVE-2026-153512) :  ![starts](https://img.shields.io/github/stars/7Ragnarok7/CVE-2026-153512.svg) ![forks](https://img.shields.io/github/forks/7Ragnarok7/CVE-2026-153512.svg)


## CVE-2026-150519
 Movable Type contains a vulnerability in which output is improperly encoded or escaped, which may allow a remote unauthenticated attacker to tamper with the content of password reset emails.

- [https://github.com/foxcornlab/movabletype-scanner](https://github.com/foxcornlab/movabletype-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/movabletype-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/movabletype-scanner.svg)


## CVE-2026-146391
which the netfilter readers still take there.

- [https://github.com/Quaerendir/cve-2026-146388-146391-tuntap-audit](https://github.com/Quaerendir/cve-2026-146388-146391-tuntap-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-146388-146391-tuntap-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-146388-146391-tuntap-audit.svg)


## CVE-2026-146388
which the netfilter readers still take there.

- [https://github.com/Quaerendir/cve-2026-146388-146391-tuntap-audit](https://github.com/Quaerendir/cve-2026-146388-146391-tuntap-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-146388-146391-tuntap-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-146388-146391-tuntap-audit.svg)


## CVE-2026-145717
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/CaptainAI-Labs/BIG-IP-F5-CVE-2026-145717](https://github.com/CaptainAI-Labs/BIG-IP-F5-CVE-2026-145717) :  ![starts](https://img.shields.io/github/stars/CaptainAI-Labs/BIG-IP-F5-CVE-2026-145717.svg) ![forks](https://img.shields.io/github/forks/CaptainAI-Labs/BIG-IP-F5-CVE-2026-145717.svg)


## CVE-2026-144980
 Movable Type contains an observable discrepancy vulnerability, which may allow a remote unauthenticated attacker to obtain sensitive information.

- [https://github.com/foxcornlab/movabletype-scanner](https://github.com/foxcornlab/movabletype-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/movabletype-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/movabletype-scanner.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/misavv/BingsuQuest3sRoot](https://github.com/misavv/BingsuQuest3sRoot) :  ![starts](https://img.shields.io/github/stars/misavv/BingsuQuest3sRoot.svg) ![forks](https://img.shields.io/github/forks/misavv/BingsuQuest3sRoot.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/secuvera/security-tools](https://github.com/secuvera/security-tools) :  ![starts](https://img.shields.io/github/stars/secuvera/security-tools.svg) ![forks](https://img.shields.io/github/forks/secuvera/security-tools.svg)


## CVE-2026-142621
SQL expressions are enabled by default from Grafana 13.1.0. Earlier affected versions are vulnerable only when the sqlExpressions feature toggle is enabled. Disabling the sqlExpressions feature toggle prevents the issue.

- [https://github.com/Christbowel/CVE-2026-142621-POC](https://github.com/Christbowel/CVE-2026-142621-POC) :  ![starts](https://img.shields.io/github/stars/Christbowel/CVE-2026-142621-POC.svg) ![forks](https://img.shields.io/github/forks/Christbowel/CVE-2026-142621-POC.svg)


## CVE-2026-139968
 Movable Type contains a code injection vulnerability, which may allow a remote unauthenticated attacker to execute arbitrary Perl code.

- [https://github.com/foxcornlab/movabletype-scanner](https://github.com/foxcornlab/movabletype-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/movabletype-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/movabletype-scanner.svg)


## CVE-2026-138269
 Improper validation of specified quantity in input in WHMCS 8.13.x before 8.13.9, 9.0.x before 9.0.11, and 9.1.x before 9.1.1 allows remote authenticated users to obtain services and account credit without payment.

- [https://github.com/DesignMaster-Solutions/whmcs-audit-queries](https://github.com/DesignMaster-Solutions/whmcs-audit-queries) :  ![starts](https://img.shields.io/github/stars/DesignMaster-Solutions/whmcs-audit-queries.svg) ![forks](https://img.shields.io/github/forks/DesignMaster-Solutions/whmcs-audit-queries.svg)


## CVE-2026-131524
This vulnerability is due to improper handling of an internal buffer. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to trigger a crash, resulting in a denial of service (DoS) condition, or to execute arbitrary code as root, possibly resulting in the complete compromise of the affected device.

- [https://github.com/abbishal/cve-2026-131524](https://github.com/abbishal/cve-2026-131524) :  ![starts](https://img.shields.io/github/stars/abbishal/cve-2026-131524.svg) ![forks](https://img.shields.io/github/forks/abbishal/cve-2026-131524.svg)


## CVE-2026-129448
Users who cannot upgrade right away should set "enabledForExtensions" to "false" in WEB-INF/web.xml, or remove the "/roller-services/xmlrpc" servlet mapping, and restart Roller. Disabling XML-RPC in the administration UI is not enough, because older versions deserialize the request before checking that setting.

- [https://github.com/psikoma/CVE-2026-129448-RCE-apache-xmlrpc](https://github.com/psikoma/CVE-2026-129448-RCE-apache-xmlrpc) :  ![starts](https://img.shields.io/github/stars/psikoma/CVE-2026-129448-RCE-apache-xmlrpc.svg) ![forks](https://img.shields.io/github/forks/psikoma/CVE-2026-129448-RCE-apache-xmlrpc.svg)


## CVE-2026-128142
 Heap-based buffer overflow in Windows Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/raikoit/CVE-2026-142748-nemesiis-check](https://github.com/raikoit/CVE-2026-142748-nemesiis-check) :  ![starts](https://img.shields.io/github/stars/raikoit/CVE-2026-142748-nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/CVE-2026-142748-nemesiis-check.svg)


## CVE-2026-128008
 Out-of-bounds read in Windows Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/raikoit/CVE-2026-142748-nemesiis-check](https://github.com/raikoit/CVE-2026-142748-nemesiis-check) :  ![starts](https://img.shields.io/github/stars/raikoit/CVE-2026-142748-nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/CVE-2026-142748-nemesiis-check.svg)


## CVE-2026-126983
 A **nonce reuse** flaw has been found in the smb2_signing_calc_signature() function in libcli/smb/smb2_signing.c of SMB3 signing in the **Samba** package. AES-128-GMAC builds its signature nonce from the SMB message id. Those ids are unique on one connection and start again when the session is bound to another connection, while the binding exchange stays on the existing session's signing key. The server also signs the error reply to a session-setup request that carries an invalid signature, using the signing key of the session named in the request and the message id from that request. A network attacker or user who can intercept the traffic can collect two signatures under the same key and nonce, then forge signed requests and responses for that session. The attacker can read the files available to that user, which discloses those files, and can change them.

- [https://github.com/dinosn/CVE-2026-126983](https://github.com/dinosn/CVE-2026-126983) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-126983.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-126983.svg)
- [https://github.com/hasan-Adibara/CVE-2026-126983-SAMBA](https://github.com/hasan-Adibara/CVE-2026-126983-SAMBA) :  ![starts](https://img.shields.io/github/stars/hasan-Adibara/CVE-2026-126983-SAMBA.svg) ![forks](https://img.shields.io/github/forks/hasan-Adibara/CVE-2026-126983-SAMBA.svg)


## CVE-2026-114015
 A certificate validation issue was addressed with improved certificate validation. This issue is fixed in HomePod Software Version 27.3.1, HomeView Software Version 27.3.1, Safari 27.3.1, iOS 18.7.13 and iPadOS 18.7.13, iOS 27.3.1 and iPadOS 27.3.1, iPadOS 17.7.12, iPadOS 26.7.5, macOS Golden Gate 27.3.1, macOS Sequoia 15.8.5, macOS Sonoma 14.8.10, macOS Tahoe 26.7.5, tvOS 27.3.1, visionOS 27.3.1, watchOS 26.6.2, watchOS 27.3.1. An attacker in a privileged network position may be able to intercept network traffic.

- [https://github.com/AGame43/luci-app-mitmproxy](https://github.com/AGame43/luci-app-mitmproxy) :  ![starts](https://img.shields.io/github/stars/AGame43/luci-app-mitmproxy.svg) ![forks](https://img.shields.io/github/forks/AGame43/luci-app-mitmproxy.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/RXHrxh520/honor-pad-ndlw09-root](https://github.com/RXHrxh520/honor-pad-ndlw09-root) :  ![starts](https://img.shields.io/github/stars/RXHrxh520/honor-pad-ndlw09-root.svg) ![forks](https://img.shields.io/github/forks/RXHrxh520/honor-pad-ndlw09-root.svg)


## CVE-2026-98432
will be addressed in a separate patch.

- [https://github.com/Jamlee/oppo_r17pro_su](https://github.com/Jamlee/oppo_r17pro_su) :  ![starts](https://img.shields.io/github/stars/Jamlee/oppo_r17pro_su.svg) ![forks](https://img.shields.io/github/forks/Jamlee/oppo_r17pro_su.svg)


## CVE-2026-93528
 The NP Quote Request for WooCommerce WordPress plugin before 2.4.16 does not verify order ownership before rendering an order's details, allowing unauthenticated attackers to view another customer's order using the order's key.

- [https://github.com/Murad-Islamzada/CVE-2026-93528](https://github.com/Murad-Islamzada/CVE-2026-93528) :  ![starts](https://img.shields.io/github/stars/Murad-Islamzada/CVE-2026-93528.svg) ![forks](https://img.shields.io/github/forks/Murad-Islamzada/CVE-2026-93528.svg)


## CVE-2026-89791
close stays lockless.

- [https://github.com/FuckYourAndroid/CVE-2026-89791](https://github.com/FuckYourAndroid/CVE-2026-89791) :  ![starts](https://img.shields.io/github/stars/FuckYourAndroid/CVE-2026-89791.svg) ![forks](https://img.shields.io/github/forks/FuckYourAndroid/CVE-2026-89791.svg)


## CVE-2026-84600
 An authorization issue was addressed with improved state management. This issue is fixed in iOS 27 and iPadOS 27, macOS Golden Gate 27, tvOS 27, visionOS 27, watchOS 27. A malicious shortcut may be able to send messages without user confirmation.

- [https://github.com/OwenPawling/CVE-2026-84600](https://github.com/OwenPawling/CVE-2026-84600) :  ![starts](https://img.shields.io/github/stars/OwenPawling/CVE-2026-84600.svg) ![forks](https://img.shields.io/github/forks/OwenPawling/CVE-2026-84600.svg)


## CVE-2026-82104
This issue affects RUT: from 7.22 through 7.24.2; RUTX: from 7.22 through 7.24.2; RUTM: from 7.22 through 7.24.2; RUTC: from 7.22 through 7.24.2; ATRM: from 7.22 through 7.24.2; TAP: from 7.22 through 7.24.2; CAP: from 7.22 through 7.24.2; OXA: from 7.22 through 7.24.2; DAP: from 7.22 through 7.24.2; TRB: from 7.22 through 7.24.2; OTD: from 7.22 through 7.24.2; EBG: from 7.22 through 7.24.2; SWM: from 1.9 through 1.10; TSW: from 1.9 through 1.10.

- [https://github.com/Christbowel/CVE-2026-82104-POC](https://github.com/Christbowel/CVE-2026-82104-POC) :  ![starts](https://img.shields.io/github/stars/Christbowel/CVE-2026-82104-POC.svg) ![forks](https://img.shields.io/github/forks/Christbowel/CVE-2026-82104-POC.svg)


## CVE-2026-63030
 WordPress 6.9.x before 6.9.5 and 7.0.x before 7.0.2 is affected by a REST API batch endpoint route confusion issue which, combined with the author__not_in WP_Query SQL Injection (CVE-2026-60137), could allow an attacker to perform SQL Injection and achieve Remote Code Execution.

- [https://github.com/mghayti/Wp2shell_DFIR](https://github.com/mghayti/Wp2shell_DFIR) :  ![starts](https://img.shields.io/github/stars/mghayti/Wp2shell_DFIR.svg) ![forks](https://img.shields.io/github/forks/mghayti/Wp2shell_DFIR.svg)


## CVE-2026-60137
 WordPress 6.8.x before 6.8.6, 6.9.x before 6.9.5, and 7.0.x before 7.0.2 does not properly sanitise the author__not_in parameter of WP_Query, which could allow SQL Injection when a plugin or theme passes untrusted input to the parameter.

- [https://github.com/mghayti/Wp2shell_DFIR](https://github.com/mghayti/Wp2shell_DFIR) :  ![starts](https://img.shields.io/github/stars/mghayti/Wp2shell_DFIR.svg) ![forks](https://img.shields.io/github/forks/mghayti/Wp2shell_DFIR.svg)


## CVE-2026-52910
---truncated---

- [https://github.com/FuckYourAndroid/CVE-2026-52910](https://github.com/FuckYourAndroid/CVE-2026-52910) :  ![starts](https://img.shields.io/github/stars/FuckYourAndroid/CVE-2026-52910.svg) ![forks](https://img.shields.io/github/forks/FuckYourAndroid/CVE-2026-52910.svg)


## CVE-2026-43284
destination-frag path or fall back to skb_cow_data().

- [https://github.com/HarshalR8/dfroot-s21-ultra-snapdragon](https://github.com/HarshalR8/dfroot-s21-ultra-snapdragon) :  ![starts](https://img.shields.io/github/stars/HarshalR8/dfroot-s21-ultra-snapdragon.svg) ![forks](https://img.shields.io/github/forks/HarshalR8/dfroot-s21-ultra-snapdragon.svg)


## CVE-2026-35628
 OpenClaw before 2026.3.25 contains a missing rate limiting vulnerability in Telegram webhook authentication that allows attackers to brute-force weak webhook secrets. The vulnerability enables repeated authentication guesses without throttling, permitting attackers to systematically guess webhook secrets through brute-force attacks.

- [https://github.com/Halimovku/CVE-2026-35628-Demon-Atack](https://github.com/Halimovku/CVE-2026-35628-Demon-Atack) :  ![starts](https://img.shields.io/github/stars/Halimovku/CVE-2026-35628-Demon-Atack.svg) ![forks](https://img.shields.io/github/forks/Halimovku/CVE-2026-35628-Demon-Atack.svg)


## CVE-2026-27946
 ZITADEL is an open source identity management platform. Prior to versions 4.11.1 and 3.4.7, a vulnerability in Zitadel's self-management capability allowed users to mark their email and phone as verified without going through an actual verification process. The patch in versions 4.11.1 and 3.4.7 resolves the issue by requiring the correct permission in case the verification flag is provided and only allows self-management of the email address and/or phone number itself. If an upgrade is not possible, an action (v2) could be used to prevent setting the verification flag on the own user.

- [https://github.com/MhdAsfan/cve-hall-of-fame](https://github.com/MhdAsfan/cve-hall-of-fame) :  ![starts](https://img.shields.io/github/stars/MhdAsfan/cve-hall-of-fame.svg) ![forks](https://img.shields.io/github/forks/MhdAsfan/cve-hall-of-fame.svg)


## CVE-2026-25262
 Memory corruption while processing a crafted ELF file in the Primary Bootloader.

- [https://github.com/Amir1453/sh-03l-cve-2026-25262](https://github.com/Amir1453/sh-03l-cve-2026-25262) :  ![starts](https://img.shields.io/github/stars/Amir1453/sh-03l-cve-2026-25262.svg) ![forks](https://img.shields.io/github/forks/Amir1453/sh-03l-cve-2026-25262.svg)


## CVE-2026-15409
 A Server-side request forgery (SSRF) vulnerability has been identified in the SMA1000 Appliance Work Place interface. A remote unauthenticated attacker could potentially cause the appliance to make requests to unintended location.

- [https://github.com/Keller-EC/CVE-2026-15409](https://github.com/Keller-EC/CVE-2026-15409) :  ![starts](https://img.shields.io/github/stars/Keller-EC/CVE-2026-15409.svg) ![forks](https://img.shields.io/github/forks/Keller-EC/CVE-2026-15409.svg)


## CVE-2026-14882
 The Brizy – Page Builder plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'brizy-compiled-sections' parameter in all versions up to, and including, 2.8.18 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/hossam-issa/cve-2026-148826](https://github.com/hossam-issa/cve-2026-148826) :  ![starts](https://img.shields.io/github/stars/hossam-issa/cve-2026-148826.svg) ![forks](https://img.shields.io/github/forks/hossam-issa/cve-2026-148826.svg)


## CVE-2026-6952
 A post-authentication command injection vulnerability in the "LogServer" field of the syslog component in Zyxel AX7501-B1 firmware versions through 5.17(ABPC.7.2)C0 could allow an authenticated attacker with administrator privileges to execute OS commands on an affected device.

- [https://github.com/ggottes/zyxel_ex3501-t0_root](https://github.com/ggottes/zyxel_ex3501-t0_root) :  ![starts](https://img.shields.io/github/stars/ggottes/zyxel_ex3501-t0_root.svg) ![forks](https://img.shields.io/github/forks/ggottes/zyxel_ex3501-t0_root.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/zz1231me/ghostlock-a54x-CVE-2026-43499](https://github.com/zz1231me/ghostlock-a54x-CVE-2026-43499) :  ![starts](https://img.shields.io/github/stars/zz1231me/ghostlock-a54x-CVE-2026-43499.svg) ![forks](https://img.shields.io/github/forks/zz1231me/ghostlock-a54x-CVE-2026-43499.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/prap05/cve-2026-142748-nemesiis-lab](https://github.com/prap05/cve-2026-142748-nemesiis-lab) :  ![starts](https://img.shields.io/github/stars/prap05/cve-2026-142748-nemesiis-lab.svg) ![forks](https://img.shields.io/github/forks/prap05/cve-2026-142748-nemesiis-lab.svg)
- [https://github.com/0xMadhusankha/nemesiis-poc-CVE-2026-142748](https://github.com/0xMadhusankha/nemesiis-poc-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/0xMadhusankha/nemesiis-poc-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/0xMadhusankha/nemesiis-poc-CVE-2026-142748.svg)
- [https://github.com/SAIM28826/NemesIIS-CVE-2026-142748](https://github.com/SAIM28826/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/SAIM28826/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/SAIM28826/NemesIIS-CVE-2026-142748.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/LiliNothere/CVE-2026-109618](https://github.com/LiliNothere/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/LiliNothere/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/LiliNothere/CVE-2026-109618.svg)


## CVE-2026-0257
Panorama and Cloud NGFW are not impacted by these issues.

- [https://github.com/Keller-EC/CVE-2026-0257](https://github.com/Keller-EC/CVE-2026-0257) :  ![starts](https://img.shields.io/github/stars/Keller-EC/CVE-2026-0257.svg) ![forks](https://img.shields.io/github/forks/Keller-EC/CVE-2026-0257.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)


## CVE-2025-63946
 A privilege escalation (PE) vulnerability in the Tencent PC Manager app thru 17.10.28554.205 on Windows devices enables a local user to execute programs with elevated privileges. However, execution requires that the local user is able to successfully exploit a race condition.

- [https://github.com/snape820/CVE-2025-63946-Tencent-PC-Manager-EoP](https://github.com/snape820/CVE-2025-63946-Tencent-PC-Manager-EoP) :  ![starts](https://img.shields.io/github/stars/snape820/CVE-2025-63946-Tencent-PC-Manager-EoP.svg) ![forks](https://img.shields.io/github/forks/snape820/CVE-2025-63946-Tencent-PC-Manager-EoP.svg)


## CVE-2025-63945
 A privilege escalation (PE) vulnerability in the Tencent iOA app thru 210.9.28693.621001 on Windows devices enables a local user to execute programs with elevated privileges. However, execution requires that the local user is able to successfully exploit a race condition.

- [https://github.com/snape820/CVE-2025-63945-Tencent-iOA-EoP](https://github.com/snape820/CVE-2025-63945-Tencent-iOA-EoP) :  ![starts](https://img.shields.io/github/stars/snape820/CVE-2025-63945-Tencent-iOA-EoP.svg) ![forks](https://img.shields.io/github/forks/snape820/CVE-2025-63945-Tencent-iOA-EoP.svg)


## CVE-2025-49113
 Roundcube Webmail before 1.5.10 and 1.6.x before 1.6.11 allows remote code execution by authenticated users because the _from parameter in a URL is not validated in program/actions/settings/upload.php, leading to PHP Object Deserialization.

- [https://github.com/overgrowncarrot1/CVE-2025-49113_RoundCube_ReverseShell](https://github.com/overgrowncarrot1/CVE-2025-49113_RoundCube_ReverseShell) :  ![starts](https://img.shields.io/github/stars/overgrowncarrot1/CVE-2025-49113_RoundCube_ReverseShell.svg) ![forks](https://img.shields.io/github/forks/overgrowncarrot1/CVE-2025-49113_RoundCube_ReverseShell.svg)


## CVE-2025-32463
 Sudo before 1.9.17p1 allows local users to obtain root access because /etc/nsswitch.conf from a user-controlled directory is used with the --chroot option.

- [https://github.com/DeddCode31251/CVE-2025-32463-Sudo-Chroot-Privilege-Escalation.](https://github.com/DeddCode31251/CVE-2025-32463-Sudo-Chroot-Privilege-Escalation.) :  ![starts](https://img.shields.io/github/stars/DeddCode31251/CVE-2025-32463-Sudo-Chroot-Privilege-Escalation..svg) ![forks](https://img.shields.io/github/forks/DeddCode31251/CVE-2025-32463-Sudo-Chroot-Privilege-Escalation..svg)


## CVE-2025-29927
 Next.js is a React framework for building full-stack web applications. Starting in version 1.11.4 and prior to versions 12.3.5, 13.5.9, 14.2.25, and 15.2.3, it is possible to bypass authorization checks within a Next.js application, if the authorization check occurs in middleware. If patching to a safe version is infeasible, it is recommend that you prevent external user requests which contain the x-middleware-subrequest header from reaching your Next.js application. This vulnerability is fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3.

- [https://github.com/Fr35aaa/cve-2025-29927](https://github.com/Fr35aaa/cve-2025-29927) :  ![starts](https://img.shields.io/github/stars/Fr35aaa/cve-2025-29927.svg) ![forks](https://img.shields.io/github/forks/Fr35aaa/cve-2025-29927.svg)


## CVE-2025-20700
 In the Airoha Bluetooth audio SDK, there is a possible permission bypass that allows access critical data of RACE protocol through Bluetooth LE GATT service. This could lead to remote escalation of privilege with no additional execution privileges needed. User interaction is not needed for exploitation.

- [https://github.com/srioo10/earshot](https://github.com/srioo10/earshot) :  ![starts](https://img.shields.io/github/stars/srioo10/earshot.svg) ![forks](https://img.shields.io/github/forks/srioo10/earshot.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)


## CVE-2024-53900
 Mongoose before 8.8.3 can improperly use $where in match, leading to search injection.

- [https://github.com/Fr35aaa/CVE-2024-53900](https://github.com/Fr35aaa/CVE-2024-53900) :  ![starts](https://img.shields.io/github/stars/Fr35aaa/CVE-2024-53900.svg) ![forks](https://img.shields.io/github/forks/Fr35aaa/CVE-2024-53900.svg)


## CVE-2023-5139
 Potential buffer overflow vulnerability at the following location in the Zephyr STM32 Crypto driver

- [https://github.com/SpiralBL0CK/CVE-2023-5139](https://github.com/SpiralBL0CK/CVE-2023-5139) :  ![starts](https://img.shields.io/github/stars/SpiralBL0CK/CVE-2023-5139.svg) ![forks](https://img.shields.io/github/forks/SpiralBL0CK/CVE-2023-5139.svg)


## CVE-2022-1040
 An authentication bypass vulnerability in the User Portal and Webadmin allows a remote attacker to execute code in Sophos Firewall version v18.5 MR3 and older.

- [https://github.com/kebpf/cve-2022-1040](https://github.com/kebpf/cve-2022-1040) :  ![starts](https://img.shields.io/github/stars/kebpf/cve-2022-1040.svg) ![forks](https://img.shields.io/github/forks/kebpf/cve-2022-1040.svg)


## CVE-2021-45346
 A Memory Leak vulnerability exists in SQLite Project SQLite3 3.35.1 and 3.37.0 via maliciously crafted SQL Queries (made via editing the Database File), it is possible to query a record, and leak subsequent bytes of memory that extend beyond the record, which could let a malicious user obtain sensitive information. NOTE: The developer disputes this as a vulnerability stating that If you give SQLite a corrupted database file and submit a query against the database, it might read parts of the database that you did not intend or expect.

- [https://github.com/SpiralBL0CK/CVE-2021-45346](https://github.com/SpiralBL0CK/CVE-2021-45346) :  ![starts](https://img.shields.io/github/stars/SpiralBL0CK/CVE-2021-45346.svg) ![forks](https://img.shields.io/github/forks/SpiralBL0CK/CVE-2021-45346.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/TheLastVvV/CVE-2021-41773](https://github.com/TheLastVvV/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/TheLastVvV/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/TheLastVvV/CVE-2021-41773.svg)
- [https://github.com/Fa1c0n35/CVE-2021-41773](https://github.com/Fa1c0n35/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/Fa1c0n35/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/Fa1c0n35/CVE-2021-41773.svg)


## CVE-2021-1905
 Possible use after free due to improper handling of memory mapping of multiple processes simultaneously. in Snapdragon Auto, Snapdragon Compute, Snapdragon Connectivity, Snapdragon Consumer IOT, Snapdragon Industrial IOT, Snapdragon Mobile, Snapdragon Voice & Music, Snapdragon Wearables

- [https://github.com/HarcicYang/miwatch-baiji-rescue](https://github.com/HarcicYang/miwatch-baiji-rescue) :  ![starts](https://img.shields.io/github/stars/HarcicYang/miwatch-baiji-rescue.svg) ![forks](https://img.shields.io/github/forks/HarcicYang/miwatch-baiji-rescue.svg)


## CVE-2020-25213
 The File Manager (wp-file-manager) plugin before 6.9 for WordPress allows remote attackers to upload and execute arbitrary PHP code because it renames an unsafe example elFinder connector file to have the .php extension. This, for example, allows attackers to run the elFinder upload (or mkfile and put) command to write PHP code into the wp-content/plugins/wp-file-manager/lib/files/ directory. This was exploited in the wild in August and September 2020.

- [https://github.com/zen-studi/CVE-2020-25213-PoC](https://github.com/zen-studi/CVE-2020-25213-PoC) :  ![starts](https://img.shields.io/github/stars/zen-studi/CVE-2020-25213-PoC.svg) ![forks](https://img.shields.io/github/forks/zen-studi/CVE-2020-25213-PoC.svg)


## CVE-2019-11932
 A double free vulnerability in the DDGifSlurp function in decoding.c in the android-gif-drawable library before version 1.2.18, as used in WhatsApp for Android before version 2.19.244 and many other Android applications, allows remote attackers to execute arbitrary code or cause a denial of service when the library is used to parse a specially crafted GIF image.

- [https://github.com/Ahm1t/cve-2019-11932-lab](https://github.com/Ahm1t/cve-2019-11932-lab) :  ![starts](https://img.shields.io/github/stars/Ahm1t/cve-2019-11932-lab.svg) ![forks](https://img.shields.io/github/forks/Ahm1t/cve-2019-11932-lab.svg)


## CVE-2019-8341
 An issue was discovered in Jinja2 2.10. The from_string function is prone to Server Side Template Injection (SSTI) where it takes the "source" parameter as a template object, renders it, and then returns it. The attacker can exploit it with {{INJECTION COMMANDS}} in a URI. NOTE: The maintainer and multiple third parties believe that this vulnerability isn't valid because users shouldn't use untrusted templates without sandboxing

- [https://github.com/xunjiangze/med-monitor](https://github.com/xunjiangze/med-monitor) :  ![starts](https://img.shields.io/github/stars/xunjiangze/med-monitor.svg) ![forks](https://img.shields.io/github/forks/xunjiangze/med-monitor.svg)


## CVE-2016-4323
 A directory traversal exists in the handling of the MXIT protocol in Pidgin. Specially crafted MXIT data sent from the server could potentially result in an overwrite of files. A malicious server or someone with access to the network traffic can provide an invalid filename for a splash image triggering the vulnerability.

- [https://github.com/SpiralBL0CK/CVE-2016-4323](https://github.com/SpiralBL0CK/CVE-2016-4323) :  ![starts](https://img.shields.io/github/stars/SpiralBL0CK/CVE-2016-4323.svg) ![forks](https://img.shields.io/github/forks/SpiralBL0CK/CVE-2016-4323.svg)


## CVE-2014-6332
 OleAut32.dll in OLE in Microsoft Windows Server 2003 SP2, Windows Vista SP2, Windows Server 2008 SP2 and R2 SP1, Windows 7 SP1, Windows 8, Windows 8.1, Windows Server 2012 Gold and R2, and Windows RT Gold and 8.1 allows remote attackers to execute arbitrary code via a crafted web site, as demonstrated by an array-redimensioning attempt that triggers improper handling of a size value in the SafeArrayDimen function, aka "Windows OLE Automation Array Remote Code Execution Vulnerability."

- [https://github.com/MichaNice/metasploit-framework](https://github.com/MichaNice/metasploit-framework) :  ![starts](https://img.shields.io/github/stars/MichaNice/metasploit-framework.svg) ![forks](https://img.shields.io/github/forks/MichaNice/metasploit-framework.svg)


## CVE-2007-2447
 The MS-RPC functionality in smbd in Samba 3.0.0 through 3.0.25rc3 allows remote attackers to execute arbitrary commands via shell metacharacters involving the (1) SamrChangePassword function, when the "username map script" smb.conf option is enabled, and allows remote authenticated users to execute commands via shell metacharacters involving other MS-RPC functions in the (2) remote printer and (3) file share management.

- [https://github.com/titlir729-glitch/metasploitable2-samba-pentest](https://github.com/titlir729-glitch/metasploitable2-samba-pentest) :  ![starts](https://img.shields.io/github/stars/titlir729-glitch/metasploitable2-samba-pentest.svg) ![forks](https://img.shields.io/github/forks/titlir729-glitch/metasploitable2-samba-pentest.svg)

