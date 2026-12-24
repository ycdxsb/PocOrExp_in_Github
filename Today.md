# Update 2026-12-24
## CVE-2026-157312
 Proxmox VE spiceterm before 3.4.3 contains an integer overflow in init_spiceterm() that allows users with VM.Console permission to overflow the heap by sending unclamped terminal dimensions. Attackers can send a crafted VD_AGENT_MONITORS_CONFIG message over a SPICE console to wrap the cell buffer size and execute commands as root on the host.

- [https://github.com/googlesky/CVE-2026-157312](https://github.com/googlesky/CVE-2026-157312) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-157312.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-157312.svg)
- [https://github.com/raikoit/proxmox-console-cve-2026-157312-check](https://github.com/raikoit/proxmox-console-cve-2026-157312-check) :  ![starts](https://img.shields.io/github/stars/raikoit/proxmox-console-cve-2026-157312-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/proxmox-console-cve-2026-157312-check.svg)


## CVE-2026-157310
 Proxmox VE vncterm before 1.9.3 contains an out-of-bounds write vulnerability in its CSI escape sequence parser that allows guest or console users to corrupt heap memory by sending unbounded parameters. Attackers can print crafted DCH or ICH escape sequences to a VM or container console to read and write heap memory of the root vncterm process, crashing or corrupting it.

- [https://github.com/raikoit/proxmox-console-cve-2026-157312-check](https://github.com/raikoit/proxmox-console-cve-2026-157312-check) :  ![starts](https://img.shields.io/github/stars/raikoit/proxmox-console-cve-2026-157312-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/proxmox-console-cve-2026-157312-check.svg)


## CVE-2026-157272
 CMSSW through CMSSW_20_0_0_patch2 contains an OS command injection vulnerability in the ECAL CondDB web application's plot.php via the run parameter. Unauthenticated attackers can inject shell metacharacters that reach popen() through get_rootplot_handle() unquoted, executing commands with web server privileges.

- [https://github.com/YonLiud/CVE-2026-157272](https://github.com/YonLiud/CVE-2026-157272) :  ![starts](https://img.shields.io/github/stars/YonLiud/CVE-2026-157272.svg) ![forks](https://img.shields.io/github/forks/YonLiud/CVE-2026-157272.svg)


## CVE-2026-157075
 A vulnerability has been found in Mercury MAX1500G 1.0_1.0.3_Build_20240624_Rel.41062. This vulnerability affects unknown code of the component dms Service. Such manipulation of the argument Password as part of JSON leads to null pointer dereference. The attack may be launched remotely. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/xiaobai718-ab/CVE-2026-157075](https://github.com/xiaobai718-ab/CVE-2026-157075) :  ![starts](https://img.shields.io/github/stars/xiaobai718-ab/CVE-2026-157075.svg) ![forks](https://img.shields.io/github/forks/xiaobai718-ab/CVE-2026-157075.svg)


## CVE-2026-157032
 OpenSign before 3.3.1 contains an improper restriction of excessive authentication attempts vulnerability in the AuthLoginAsMail cloud function that allows unauthenticated attackers to obtain session tokens. Attackers who know a victim's email can request an OTP via SendOTPMailV1 and brute-force the 4-digit code to take over any account, including administrators.

- [https://github.com/googlesky/CVE-2026-157032](https://github.com/googlesky/CVE-2026-157032) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-157032.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-157032.svg)


## CVE-2026-157031
 Redis-commander 0.7.0 before 1.0.2 contains a missing authentication vulnerability in createApp() that disables authentication when only SSO JWT sign-in is configured without static HTTP Basic credentials. Unauthenticated attackers can call API v3 and legacy routes directly or obtain session tokens via /api/v3/auth/sso or empty-credential signin to read, modify, delete keys and run Redis commands.

- [https://github.com/googlesky/CVE-2026-157031](https://github.com/googlesky/CVE-2026-157031) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-157031.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-157031.svg)


## CVE-2026-156964
 Khoj 1.42.0 before 2.0.0 contains an insecure default configuration that exposes the computer service's VNC port 5900 on all interfaces with a hard-coded password. Unauthenticated remote attackers can log in to the VNC desktop and use passwordless sudo to gain root code execution and reach other Khoj services.

- [https://github.com/googlesky/CVE-2026-156964](https://github.com/googlesky/CVE-2026-156964) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-156964.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-156964.svg)


## CVE-2026-156840
 A vulnerability was identified in CardForest key-path up to 0.3.2. Affected is the function compiledGetValueFromFn of the file index.js. The manipulation of the argument pathString leads to code injection. The attack can be initiated remotely. The complexity of an attack is rather high. The exploitability is told to be difficult. The exploit is publicly available and might be used. Upgrading to version 0.4.0 is able to address this issue. The identifier of the patch is 422b677ab898d8ca2dff7378fd7aaf2092271177. Upgrading the affected component is advised.

- [https://github.com/CXu0630/CVE-2026-156840_key-path_RCE_Proof-of-Concept](https://github.com/CXu0630/CVE-2026-156840_key-path_RCE_Proof-of-Concept) :  ![starts](https://img.shields.io/github/stars/CXu0630/CVE-2026-156840_key-path_RCE_Proof-of-Concept.svg) ![forks](https://img.shields.io/github/forks/CXu0630/CVE-2026-156840_key-path_RCE_Proof-of-Concept.svg)


## CVE-2026-156799
 A security flaw has been discovered in Anchor CMS up to 0.12.7. This vulnerability affects the function __construct of the file anchor/libraries/template.php of the component Admin Extend Metadata. Performing a manipulation of the argument theme results in path traversal. It is possible to initiate the attack remotely. The exploit has been released to the public and may be used for attacks. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/t3rm1nal666/CVE-2026-156799](https://github.com/t3rm1nal666/CVE-2026-156799) :  ![starts](https://img.shields.io/github/stars/t3rm1nal666/CVE-2026-156799.svg) ![forks](https://img.shields.io/github/forks/t3rm1nal666/CVE-2026-156799.svg)


## CVE-2026-156671
 Cursor renders Git commit metadata (author name, author email and commit message) into Markdown hovers for the blame, timeline and source-control graph views with the MarkdownString marked isTrusted=true. The author fields are appended without neutralizing Markdown link syntax, so a commit whose author name or email contains a command: URI (for example command:workbench.action.terminal.sendSequence) produces a clickable link that executes an editor command with no confirmation prompt when a victim opens a malicious repository and clicks it. Because editor commands can drive the integrated terminal, this yields arbitrary command execution (data exfiltration, persistence, file deletion). The exposure is amplified when an AI agent surfaces the commit content. Cursor is built on VS Code; the upstream fix constrains the hover to an explicit command allow-list (microsoft/vscode bc01289e90a7, PR #271530, in VS Code 1.106). NOTE: the fixed Cursor version is pending vendor confirmation; AISLE's advisory states the issue was remediated by the vendor.

- [https://github.com/trinathone/hovercheck](https://github.com/trinathone/hovercheck) :  ![starts](https://img.shields.io/github/stars/trinathone/hovercheck.svg) ![forks](https://img.shields.io/github/forks/trinathone/hovercheck.svg)


## CVE-2026-156569
 Webmin through 2.680 contains an authentication bypass vulnerability in miniserv's full PAM conversation login that allows unauthenticated attackers to forge successful logins via whitespace field injection. Attackers can insert spaces and extra fields into the Host header or username so a failed PAM login is parsed as success, gaining root sessions and executing OS commands.

- [https://github.com/0x45dd/CVE-2026-156569](https://github.com/0x45dd/CVE-2026-156569) :  ![starts](https://img.shields.io/github/stars/0x45dd/CVE-2026-156569.svg) ![forks](https://img.shields.io/github/forks/0x45dd/CVE-2026-156569.svg)
- [https://github.com/thehackerwire/CVE-2026-156569](https://github.com/thehackerwire/CVE-2026-156569) :  ![starts](https://img.shields.io/github/stars/thehackerwire/CVE-2026-156569.svg) ![forks](https://img.shields.io/github/forks/thehackerwire/CVE-2026-156569.svg)


## CVE-2026-156442
 Quantum CatDV Server before 10.8.1 allows authenticated users to degrade confidentiality and integrity via the network, as exploited in the wild in December 2026. This product was formerly named Square Box (aka Squarebox) CatDV.

- [https://github.com/foxcornlab/catdv-scanner](https://github.com/foxcornlab/catdv-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/catdv-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/catdv-scanner.svg)


## CVE-2026-156441
 Quantum CatDV Server before 10.8.1 does not properly restrict creation of user accounts. A remote attacker can create an account (e.g., an administrator user account) and use it to obtain authenticated access to the application, as exploited in the wild in December 2026. This product was formerly named Square Box (aka Squarebox) CatDV.

- [https://github.com/foxcornlab/catdv-scanner](https://github.com/foxcornlab/catdv-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/catdv-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/catdv-scanner.svg)


## CVE-2026-155420
 Pingvin Share v1.13.0 and prior contains a missing authorization vulnerability in FileSecurityGuard (backend/src/file/guard/fileSecurity.guard.ts) that allows unauthenticated attackers to download files from private reverse shares by requesting the file-serving endpoint without checking the reverseShare.publicAccess flag enforced elsewhere. Attackers holding only the share ID can send GET /api/shares/:shareId/files/:fileId to bypass the login-only private reverse-share setting and retrieve the exact file contents, defeating the intended access control. The Pingvin Share repository was archived at the time of this CVE's publication.

- [https://github.com/begzaad/CVE-2026-155420-poc](https://github.com/begzaad/CVE-2026-155420-poc) :  ![starts](https://img.shields.io/github/stars/begzaad/CVE-2026-155420-poc.svg) ![forks](https://img.shields.io/github/forks/begzaad/CVE-2026-155420-poc.svg)


## CVE-2026-152979
 mcp-atlassian from 0.22.0 before 0.23.1 contains an authentication bypass vulnerability that allows unauthenticated attackers to execute tools because UserTokenMiddleware never matches the /sse and /messages paths under SSE transport. With ALLOW_GLOBAL_CRED_FALLBACK enabled, attackers can call tools like jira_search over SSE sessions to read, create, and delete Jira and Confluence content using the operator's credentials.

- [https://github.com/neerazz/mcp-login-check](https://github.com/neerazz/mcp-login-check) :  ![starts](https://img.shields.io/github/stars/neerazz/mcp-login-check.svg) ![forks](https://img.shields.io/github/forks/neerazz/mcp-login-check.svg)


## CVE-2026-152920
 Stump before 0.1.15 contains a missing authorization vulnerability in its GraphQL API that allows authenticated users to bypass per-user age restrictions and hidden-library filtering. Attackers with age-restricted accounts can send libraryById queries selecting series or queries selecting a series' oneshot book to retrieve restricted series and book metadata.

- [https://github.com/begzaad/CVE-2026-152920-poc](https://github.com/begzaad/CVE-2026-152920-poc) :  ![starts](https://img.shields.io/github/stars/begzaad/CVE-2026-152920-poc.svg) ![forks](https://img.shields.io/github/forks/begzaad/CVE-2026-152920-poc.svg)


## CVE-2026-152556
 Missing Authorization vulnerability in Ahmad Majestic Support majestic-support allows Exploiting Incorrectly Configured Access Control Security Levels.This issue affects Majestic Support: from n/a before 1.2.8.

- [https://github.com/0xZep0/CVE-2026-152556](https://github.com/0xZep0/CVE-2026-152556) :  ![starts](https://img.shields.io/github/stars/0xZep0/CVE-2026-152556.svg) ![forks](https://img.shields.io/github/forks/0xZep0/CVE-2026-152556.svg)


## CVE-2026-151977
 Readeck through 0.23.6 contains a server-side request forgery vulnerability in the Wallabag importer that allows authenticated users to reach internal hosts by supplying a crafted url form field. Attackers can submit requests to the wallabag import endpoints so wallabag.go uses http.DefaultClient against loopback, RFC1918 and link-local addresses, mapping internal HTTP services via error messages.

- [https://github.com/begzaad/CVE-2026-151977-poc](https://github.com/begzaad/CVE-2026-151977-poc) :  ![starts](https://img.shields.io/github/stars/begzaad/CVE-2026-151977-poc.svg) ![forks](https://img.shields.io/github/forks/begzaad/CVE-2026-151977-poc.svg)


## CVE-2026-150222
 Kavita through 0.9.1.4 contains a missing authorization vulnerability in the reader bookmark endpoints that allows authenticated users with the Bookmark role to access series in libraries they have not been granted. The BookmarkPage action in ReaderController (POST /api/reader/bookmark) performs no chapter access check and stores the client-supplied series and chapter IDs, and GetAllBookmarkDtos in UserRepository, used by POST /api/reader/all-bookmarks, does not filter results by library access. Attackers can bookmark a chapter in a restricted library, forcing the server to extract and cache it, and then read that series' metadata and server filesystem path through the bookmark list.

- [https://github.com/begzaad/CVE-2026-150222-poc](https://github.com/begzaad/CVE-2026-150222-poc) :  ![starts](https://img.shields.io/github/stars/begzaad/CVE-2026-150222-poc.svg) ![forks](https://img.shields.io/github/forks/begzaad/CVE-2026-150222-poc.svg)


## CVE-2026-149109
 BookStack 0.28.0 before 26.12.1 contains an improper certificate validation vulnerability that allows man-in-the-middle attackers to supply malicious SAML2 IdP metadata because Saml2Service::getToolkit() fetches metadata without verifying TLS peer certificates. Attackers can inject their own X.509 signing certificate into the metadata and forge signed SAML assertions to log in as any user, including administrators.

- [https://github.com/googlesky/CVE-2026-149109](https://github.com/googlesky/CVE-2026-149109) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-149109.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-149109.svg)


## CVE-2026-146652
 In ConnectWise RMM™ scripting plugin versions prior to 1247, the plugin on Windows applied directory permissions that could allow an authenticated local user to gain elevated privilege. ConnectWise has addressed this issue in scripting plugin version 1247 which restricts access to the directory and adds safeguards before scripts are executed. The update is deployed automatically, and no partner action is required. Linux and macOS are not affected.

- [https://github.com/Structured-Faultline/CVE-2026-146652](https://github.com/Structured-Faultline/CVE-2026-146652) :  ![starts](https://img.shields.io/github/stars/Structured-Faultline/CVE-2026-146652.svg) ![forks](https://img.shields.io/github/forks/Structured-Faultline/CVE-2026-146652.svg)


## CVE-2026-145930
Tsalolikhin independently reported it before and are credited below.

- [https://github.com/ChrishSec/DirtyWrap](https://github.com/ChrishSec/DirtyWrap) :  ![starts](https://img.shields.io/github/stars/ChrishSec/DirtyWrap.svg) ![forks](https://img.shields.io/github/forks/ChrishSec/DirtyWrap.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/thiagosmith/CVE-2026-145705](https://github.com/thiagosmith/CVE-2026-145705) :  ![starts](https://img.shields.io/github/stars/thiagosmith/CVE-2026-145705.svg) ![forks](https://img.shields.io/github/forks/thiagosmith/CVE-2026-145705.svg)
- [https://github.com/godylockz/CVE-2026-145705](https://github.com/godylockz/CVE-2026-145705) :  ![starts](https://img.shields.io/github/stars/godylockz/CVE-2026-145705.svg) ![forks](https://img.shields.io/github/forks/godylockz/CVE-2026-145705.svg)
- [https://github.com/wongalus7/IIS-Exploit-Pack](https://github.com/wongalus7/IIS-Exploit-Pack) :  ![starts](https://img.shields.io/github/stars/wongalus7/IIS-Exploit-Pack.svg) ![forks](https://img.shields.io/github/forks/wongalus7/IIS-Exploit-Pack.svg)


## CVE-2026-143466
c26c192c3d48 ("udp: properly deal with xfrm encap and ADDRFORM").

- [https://github.com/xplicit-dev/RebirthRoot](https://github.com/xplicit-dev/RebirthRoot) :  ![starts](https://img.shields.io/github/stars/xplicit-dev/RebirthRoot.svg) ![forks](https://img.shields.io/github/forks/xplicit-dev/RebirthRoot.svg)
- [https://github.com/xplicit-dev/CVE-2026-143466-UAR-Android](https://github.com/xplicit-dev/CVE-2026-143466-UAR-Android) :  ![starts](https://img.shields.io/github/stars/xplicit-dev/CVE-2026-143466-UAR-Android.svg) ![forks](https://img.shields.io/github/forks/xplicit-dev/CVE-2026-143466-UAR-Android.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/lzg134679/IQOO11Pro-root-unlock_bl](https://github.com/lzg134679/IQOO11Pro-root-unlock_bl) :  ![starts](https://img.shields.io/github/stars/lzg134679/IQOO11Pro-root-unlock_bl.svg) ![forks](https://img.shields.io/github/forks/lzg134679/IQOO11Pro-root-unlock_bl.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/cloud-secure-ai/nemesiis-machine-key-rotation](https://github.com/cloud-secure-ai/nemesiis-machine-key-rotation) :  ![starts](https://img.shields.io/github/stars/cloud-secure-ai/nemesiis-machine-key-rotation.svg) ![forks](https://img.shields.io/github/forks/cloud-secure-ai/nemesiis-machine-key-rotation.svg)
- [https://github.com/nemesiis-cve/nemesiis-cve-2026-142748-Patch](https://github.com/nemesiis-cve/nemesiis-cve-2026-142748-Patch) :  ![starts](https://img.shields.io/github/stars/nemesiis-cve/nemesiis-cve-2026-142748-Patch.svg) ![forks](https://img.shields.io/github/forks/nemesiis-cve/nemesiis-cve-2026-142748-Patch.svg)


## CVE-2026-142383
 An improper limitation of a pathname to a restricted directory ('path traversal') vulnerability in Fortinet FortiWeb 8.0.2 through 8.0.5, FortiWeb 7.6.5 through 7.6.9, FortiWeb 7.4.10 through 7.4.13, FortiWeb 7.2.12 may allow a remote unauthenticated attacker to bypass the authentication and execute any requests as an administrator.

- [https://github.com/0x45dd/CVE-2026-142383](https://github.com/0x45dd/CVE-2026-142383) :  ![starts](https://img.shields.io/github/stars/0x45dd/CVE-2026-142383.svg) ![forks](https://img.shields.io/github/forks/0x45dd/CVE-2026-142383.svg)


## CVE-2026-138046
Users are recommended to upgrade to version 11.0.30, 10.1.63, 9.0.125, which fix the issue.

- [https://github.com/Xeyalm/CVE-2026-138046](https://github.com/Xeyalm/CVE-2026-138046) :  ![starts](https://img.shields.io/github/stars/Xeyalm/CVE-2026-138046.svg) ![forks](https://img.shields.io/github/forks/Xeyalm/CVE-2026-138046.svg)


## CVE-2026-136453
 browser-use before 1.0.0 contains an allowlist bypass vulnerability in the SecurityWatchdog's _is_url_match function that allows attackers to bypass domain restrictions by exploiting a raw-string startswith() comparison instead of parsed hostname validation. Attackers can craft URLs using userinfo injection or domain prefix confusion (e.g. example.com@attacker.com or example.com.attacker.com) to redirect an LLM-controlled navigation to an arbitrary host, exfiltrating sensitive data such as secrets embedded in the URL to an attacker-controlled endpoint.

- [https://github.com/pr0metheusunbound/url-allowlist-check](https://github.com/pr0metheusunbound/url-allowlist-check) :  ![starts](https://img.shields.io/github/stars/pr0metheusunbound/url-allowlist-check.svg) ![forks](https://img.shields.io/github/forks/pr0metheusunbound/url-allowlist-check.svg)


## CVE-2026-134352
 Rclone from 1.51.0 before 1.76.0 contains an authentication bypass vulnerability in serve sftp --auth-proxy because the generateCacheKey cache key omits the authentication method. Attackers knowing a victim's base64 public key can submit it as a password from the same client IP to reuse the cached entry and gain read-write VFS access.

- [https://github.com/Saku0512/CVE-2026-134352-poc](https://github.com/Saku0512/CVE-2026-134352-poc) :  ![starts](https://img.shields.io/github/stars/Saku0512/CVE-2026-134352-poc.svg) ![forks](https://img.shields.io/github/forks/Saku0512/CVE-2026-134352-poc.svg)


## CVE-2026-133866
 The Netis MW5360 4G LTE router (firmware V1.0.1.7563) contains an OS command injection vulnerability in its LTE AT-command feature. Input submitted through the router's web management interface is not properly sanitized before being passed to the underlying operating system shell, allowing an attacker to inject and run arbitrary commands with root privileges. Exploitation requires network access to the device and a valid authenticated session.

- [https://github.com/Leandro-Kogan/CVE-2026-133866](https://github.com/Leandro-Kogan/CVE-2026-133866) :  ![starts](https://img.shields.io/github/stars/Leandro-Kogan/CVE-2026-133866.svg) ![forks](https://img.shields.io/github/forks/Leandro-Kogan/CVE-2026-133866.svg)


## CVE-2026-133730
 A flaw was found in dnsmasq, where a memory handling issue exists in its Dynamic Host Configuration Protocol for IPv6 (DHCPv6) relay processing. A remote attacker can exploit this vulnerability by sending a sequence of network packets to a system configured as a DHCPv6 relay. This causes the service to write data to previously freed memory and crash, resulting in a Denial of Service (DoS).

- [https://github.com/buakyi/CVE-2026-133730](https://github.com/buakyi/CVE-2026-133730) :  ![starts](https://img.shields.io/github/stars/buakyi/CVE-2026-133730.svg) ![forks](https://img.shields.io/github/forks/buakyi/CVE-2026-133730.svg)


## CVE-2026-133410
 The Majestic Support – The Leading-Edge Help Desk & Customer Support Plugin plugin for WordPress is vulnerable to Stored DOM-Based Cross-Site Scripting via the 'mjsupport_message' parameter in all versions up to, and including, 1.2.5 due to insufficient input sanitization and output escaping. This makes it possible for unauthenticated attackers to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page. Successful exploitation requires that a legitimate image attachment be present in a prior reply on the same ticket, as the injected anchor element must join an existing VenoBox gallery; in the default configuration this condition is trivially met since unauthenticated visitors can both create tickets and post replies without any capability check. Successful exploitation additionally requires an action by an administrator — the attacker cannot trigger the vulnerability on their own.

- [https://github.com/hjkim-secutest/majestic-support-venobox-xss-poc](https://github.com/hjkim-secutest/majestic-support-venobox-xss-poc) :  ![starts](https://img.shields.io/github/stars/hjkim-secutest/majestic-support-venobox-xss-poc.svg) ![forks](https://img.shields.io/github/forks/hjkim-secutest/majestic-support-venobox-xss-poc.svg)


## CVE-2026-131524
This vulnerability is due to improper handling of an internal buffer. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to trigger a crash, resulting in a denial of service (DoS) condition, or to execute arbitrary code as root, possibly resulting in the complete compromise of the affected device.

- [https://github.com/donxud/Cisco-ASA-FTD-CVE-2026-131524-Defensive-Playbook](https://github.com/donxud/Cisco-ASA-FTD-CVE-2026-131524-Defensive-Playbook) :  ![starts](https://img.shields.io/github/stars/donxud/Cisco-ASA-FTD-CVE-2026-131524-Defensive-Playbook.svg) ![forks](https://img.shields.io/github/forks/donxud/Cisco-ASA-FTD-CVE-2026-131524-Defensive-Playbook.svg)


## CVE-2026-125632
 A **heap-based buffer over-read** vulnerability has been found in the _svcctl_QueryServiceStatusEx function in srv_svcctl_nt.c of the svcctl service in the **Samba** package. The server stores the service status in a short internal buffer, and the reply sends the full length the client requested from that buffer. A network attacker or user can connect to the server without an account and request the status of a built-in service. When that request asks for more than 36 bytes, up to 8192 bytes, the reply includes the service status and a limited amount of other memory from the process that handled the request. This discloses that memory to the attacker which may include sensitive data.

- [https://github.com/Dannners/CVE-2026-125632_POC](https://github.com/Dannners/CVE-2026-125632_POC) :  ![starts](https://img.shields.io/github/stars/Dannners/CVE-2026-125632_POC.svg) ![forks](https://img.shields.io/github/forks/Dannners/CVE-2026-125632_POC.svg)
- [https://github.com/Ishanoshada/Sambav](https://github.com/Ishanoshada/Sambav) :  ![starts](https://img.shields.io/github/stars/Ishanoshada/Sambav.svg) ![forks](https://img.shields.io/github/forks/Ishanoshada/Sambav.svg)
- [https://github.com/its-mr-monday/cve-2026-125632](https://github.com/its-mr-monday/cve-2026-125632) :  ![starts](https://img.shields.io/github/stars/its-mr-monday/cve-2026-125632.svg) ![forks](https://img.shields.io/github/forks/its-mr-monday/cve-2026-125632.svg)


## CVE-2026-123158
 sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be a password hash). For some configurations of accounts, any password between 256 and 1024 characters succeeds. An example of a platform using musl libc without PAM is Alpine Linux.

- [https://github.com/Nexalyx/CVE-2026-123158_SSHole_PoC](https://github.com/Nexalyx/CVE-2026-123158_SSHole_PoC) :  ![starts](https://img.shields.io/github/stars/Nexalyx/CVE-2026-123158_SSHole_PoC.svg) ![forks](https://img.shields.io/github/forks/Nexalyx/CVE-2026-123158_SSHole_PoC.svg)


## CVE-2026-114015
 A certificate validation issue was addressed with improved certificate validation. This issue is fixed in HomePod Software Version 27.3.1, HomeView Software Version 27.3.1, Safari 27.3.1, iOS 18.7.13 and iPadOS 18.7.13, iOS 27.3.1 and iPadOS 27.3.1, iPadOS 17.7.12, iPadOS 26.7.5, macOS Golden Gate 27.3.1, macOS Sequoia 15.8.5, macOS Sonoma 14.8.10, macOS Tahoe 26.7.5, tvOS 27.3.1, visionOS 27.3.1, watchOS 26.6.2, watchOS 27.3.1. An attacker in a privileged network position may be able to intercept network traffic.

- [https://github.com/acheong08/CVE-2026-114015](https://github.com/acheong08/CVE-2026-114015) :  ![starts](https://img.shields.io/github/stars/acheong08/CVE-2026-114015.svg) ![forks](https://img.shields.io/github/forks/acheong08/CVE-2026-114015.svg)
- [https://github.com/Reukix/Reloc2](https://github.com/Reukix/Reloc2) :  ![starts](https://img.shields.io/github/stars/Reukix/Reloc2.svg) ![forks](https://img.shields.io/github/forks/Reukix/Reloc2.svg)
- [https://github.com/huami1314/mloc](https://github.com/huami1314/mloc) :  ![starts](https://img.shields.io/github/stars/huami1314/mloc.svg) ![forks](https://img.shields.io/github/forks/huami1314/mloc.svg)
- [https://github.com/jaikishantulswani/CVE-2026-114015-Burp-Bridge](https://github.com/jaikishantulswani/CVE-2026-114015-Burp-Bridge) :  ![starts](https://img.shields.io/github/stars/jaikishantulswani/CVE-2026-114015-Burp-Bridge.svg) ![forks](https://img.shields.io/github/forks/jaikishantulswani/CVE-2026-114015-Burp-Bridge.svg)


## CVE-2026-112554
 An out-of-bounds read was addressed with improved bounds checking. This issue is fixed in iOS 26.7.2 and iPadOS 26.7.2, iOS 27.2 and iPadOS 27.2, macOS Golden Gate 27.2, macOS Sequoia 15.8.2, macOS Tahoe 26.7.2. An app may be able to cause unexpected system termination or read kernel memory.

- [https://github.com/furkuki-dev/cve-2026-112554](https://github.com/furkuki-dev/cve-2026-112554) :  ![starts](https://img.shields.io/github/stars/furkuki-dev/cve-2026-112554.svg) ![forks](https://img.shields.io/github/forks/furkuki-dev/cve-2026-112554.svg)


## CVE-2026-109619
 PHP has various global state that temporarily points into request memory. In some scenarios, global state may not be correctly reset, or may be repopulated after being reset. The global state may then refer to request memory even after it has been freed. Subsequent requests may read or branch on this stale state before it is fully initialized. Multiple strategies can trigger this condition and produce remote code execution (RCE).

- [https://github.com/InetcopLab/php2shell-patch](https://github.com/InetcopLab/php2shell-patch) :  ![starts](https://img.shields.io/github/stars/InetcopLab/php2shell-patch.svg) ![forks](https://img.shields.io/github/forks/InetcopLab/php2shell-patch.svg)
- [https://github.com/naravid19/php2shell-ioc](https://github.com/naravid19/php2shell-ioc) :  ![starts](https://img.shields.io/github/stars/naravid19/php2shell-ioc.svg) ![forks](https://img.shields.io/github/forks/naravid19/php2shell-ioc.svg)


## CVE-2026-109618
 PHP uses longjmp() for out-of-memory (OOM) errors to exit the current context and abort handling of the request. Some contexts may not properly account for this scenario and leave request memory in an uninitialized state before performing an allocation. The subsequent request cleanup procedure may read or branch on this memory. Multiple OOM strategies can consistently trigger this condition and lead to remote code execution (RCE).

- [https://github.com/InetcopLab/php2shell-patch](https://github.com/InetcopLab/php2shell-patch) :  ![starts](https://img.shields.io/github/stars/InetcopLab/php2shell-patch.svg) ![forks](https://img.shields.io/github/forks/InetcopLab/php2shell-patch.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/thiagosmith/CVE-2026-105519](https://github.com/thiagosmith/CVE-2026-105519) :  ![starts](https://img.shields.io/github/stars/thiagosmith/CVE-2026-105519.svg) ![forks](https://img.shields.io/github/forks/thiagosmith/CVE-2026-105519.svg)
- [https://github.com/wongalus7/IIS-Exploit-Pack](https://github.com/wongalus7/IIS-Exploit-Pack) :  ![starts](https://img.shields.io/github/stars/wongalus7/IIS-Exploit-Pack.svg) ![forks](https://img.shields.io/github/forks/wongalus7/IIS-Exploit-Pack.svg)


## CVE-2026-104935
 Authentication bypass by spoofing in ICS before version 25.1.3.0 allows a remote unauthenticated attacker to execute arbitrary commands. This does not impact ICS version 22.7R2.14 or prior.

- [https://github.com/0x45dd/CVE-2026-104935](https://github.com/0x45dd/CVE-2026-104935) :  ![starts](https://img.shields.io/github/stars/0x45dd/CVE-2026-104935.svg) ![forks](https://img.shields.io/github/forks/0x45dd/CVE-2026-104935.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/lyu323/x100spro-pd2324j-one-tap-root](https://github.com/lyu323/x100spro-pd2324j-one-tap-root) :  ![starts](https://img.shields.io/github/stars/lyu323/x100spro-pd2324j-one-tap-root.svg) ![forks](https://img.shields.io/github/forks/lyu323/x100spro-pd2324j-one-tap-root.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/mrlihx/galaxy-s24-root](https://github.com/mrlihx/galaxy-s24-root) :  ![starts](https://img.shields.io/github/stars/mrlihx/galaxy-s24-root.svg) ![forks](https://img.shields.io/github/forks/mrlihx/galaxy-s24-root.svg)


## CVE-2026-97798
 Improper neutralization of argument delimiters in a command ('argument injection') in Windows Error Reporting allows an authorized attacker to elevate privileges locally.

- [https://github.com/rivetline-co-uk/CVE-2026-97798-faultrep-lpe-poc](https://github.com/rivetline-co-uk/CVE-2026-97798-faultrep-lpe-poc) :  ![starts](https://img.shields.io/github/stars/rivetline-co-uk/CVE-2026-97798-faultrep-lpe-poc.svg) ![forks](https://img.shields.io/github/forks/rivetline-co-uk/CVE-2026-97798-faultrep-lpe-poc.svg)


## CVE-2026-93603
 vm2 through 3.12.0 (fixed in 3.12.1) does not correctly handle a nullish `this` receiver in the apply trap of its bridge (lib/bridge.js): when sandboxed code calls a host-provided non-strict (sloppy-mode) function without a receiver — e.g. `fn()`, a detached method, `fn.call()`, `fn.apply(undefined)`, `Reflect.apply(fn, undefined, [])`, or `fn.bind()()` — the undefined receiver is passed straight through to the host call, and V8 substitutes the host realm's global object for `this`. vm2 then wraps and returns that object to the sandbox, giving sandboxed script a live proxy of the host global. This allows a complete sandbox escape: untrusted script can reach `process` and execute arbitrary code/commands on the host (for example via `process.getBuiltinModule('child_process').execSync`). Exploitation requires that the embedding application expose at least one non-strict host function to the sandbox; strict-mode and ES module host functions are not affected.

- [https://github.com/googlesky/CVE-2026-93603](https://github.com/googlesky/CVE-2026-93603) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-93603.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-93603.svg)


## CVE-2026-93528
 The NP Quote Request for WooCommerce WordPress plugin before 2.4.16 does not verify order ownership before rendering an order's details, allowing unauthenticated attackers to view another customer's order using the order's key.

- [https://github.com/VulnX0/CVE-2026-93528](https://github.com/VulnX0/CVE-2026-93528) :  ![starts](https://img.shields.io/github/stars/VulnX0/CVE-2026-93528.svg) ![forks](https://img.shields.io/github/forks/VulnX0/CVE-2026-93528.svg)


## CVE-2026-88235
 Unintended proxy or intermediary ('confused deputy') in Servicing Stack Updates allows an authorized attacker to elevate privileges locally.

- [https://github.com/godylockz/CVE-2026-88235](https://github.com/godylockz/CVE-2026-88235) :  ![starts](https://img.shields.io/github/stars/godylockz/CVE-2026-88235.svg) ![forks](https://img.shields.io/github/forks/godylockz/CVE-2026-88235.svg)


## CVE-2026-77229
 Camunda 8.9.0 before 8.9.18 and 8.10.0-alpha4 through 8.10.0-alpha5 contain an insecure deserialization vulnerability in the Zeebe cluster transport, where Namespaces.BASIC registers Kryo's JavaSerializer for the map entry type returned by Guava's Maps.immutableEntry. JavaSerializer delegates to java.io.ObjectInputStream, which ignores Kryo's registration allowlist, so any object graph nested in a map entry key or value is reconstructed despite setRegistrationRequired(true) on the SWIM gossip, cluster event, unicast and Raft paths. Attackers able to reach the unauthenticated cluster ports can send a crafted message that deserializes arbitrary classes and, combined with a gadget chain such as the bundled Commons Collections 3.1-RC1 library, can lead to code execution as the broker service account.

- [https://github.com/googlesky/CVE-2026-77229](https://github.com/googlesky/CVE-2026-77229) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-77229.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-77229.svg)


## CVE-2026-72585
 Red Hat CNA-LR concluded that this CVE is not valid.

- [https://github.com/cipheryx/CVE-2026-72585-PoC](https://github.com/cipheryx/CVE-2026-72585-PoC) :  ![starts](https://img.shields.io/github/stars/cipheryx/CVE-2026-72585-PoC.svg) ![forks](https://img.shields.io/github/forks/cipheryx/CVE-2026-72585-PoC.svg)


## CVE-2026-71206
 Shiori's CheckToken function (internal/domains/auth.go) validates only the JWT's HMAC signature and returns the embedded claims.Account object unmodified, never re-fetching the account from the database. No session store or token-revocation mechanism exists in the codebase.

- [https://github.com/cipheryx/CVE-2026-71206-PoC](https://github.com/cipheryx/CVE-2026-71206-PoC) :  ![starts](https://img.shields.io/github/stars/cipheryx/CVE-2026-71206-PoC.svg) ![forks](https://img.shields.io/github/forks/cipheryx/CVE-2026-71206-PoC.svg)


## CVE-2026-71205
 changedetection.io's /login route checks the submitted password against a single PBKDF2-HMAC-SHA256 hash with no per-IP or per-session rate limiting, failed-attempt counter, or lockout (no rate-limiting library is present in requirements.txt).

- [https://github.com/cipheryx/CVE-2026-71205-PoC](https://github.com/cipheryx/CVE-2026-71205-PoC) :  ![starts](https://img.shields.io/github/stars/cipheryx/CVE-2026-71205-PoC.svg) ![forks](https://img.shields.io/github/forks/cipheryx/CVE-2026-71205-PoC.svg)


## CVE-2026-71204
 changedetection.io's /settings save handler builds an update dict from form.data['application'] and blind-merges it into the stored application settings via .update.

- [https://github.com/cipheryx/CVE-2026-71204-PoC](https://github.com/cipheryx/CVE-2026-71204-PoC) :  ![starts](https://img.shields.io/github/stars/cipheryx/CVE-2026-71204-PoC.svg) ![forks](https://img.shields.io/github/forks/cipheryx/CVE-2026-71204-PoC.svg)


## CVE-2026-71203
 changedetection.io's REST API resources are protected by an @auth.check_token decorator validating the caller's x-api-key header, except the Spec resource registered at /api/v1/full-spec (changedetectionio/api/Spec.py), whose get method carries neither @auth.check_token nor @validate_openapi_request.

- [https://github.com/cipheryx/CVE-2026-71203-PoC](https://github.com/cipheryx/CVE-2026-71203-PoC) :  ![starts](https://img.shields.io/github/stars/cipheryx/CVE-2026-71203-PoC.svg) ![forks](https://img.shields.io/github/forks/cipheryx/CVE-2026-71203-PoC.svg)


## CVE-2026-59309
 VMware vCenter contains an authentication bypass vulnerability in the VMware Directory Service. A malicious actor with network access to vCenter may exploit this issue to bypass authentication and gain unauthorized access to the system.

- [https://github.com/nullbyter19/vcenter-vmdir-srp-bypass](https://github.com/nullbyter19/vcenter-vmdir-srp-bypass) :  ![starts](https://img.shields.io/github/stars/nullbyter19/vcenter-vmdir-srp-bypass.svg) ![forks](https://img.shields.io/github/forks/nullbyter19/vcenter-vmdir-srp-bypass.svg)


## CVE-2026-50522
 Deserialization of untrusted data in Microsoft Office SharePoint allows an unauthorized attacker to execute code over a network.

- [https://github.com/0x45dd/CVE-2026-50522](https://github.com/0x45dd/CVE-2026-50522) :  ![starts](https://img.shields.io/github/stars/0x45dd/CVE-2026-50522.svg) ![forks](https://img.shields.io/github/forks/0x45dd/CVE-2026-50522.svg)


## CVE-2026-41940
 cPanel and WHM versions after 11.40 contain an authentication bypass vulnerability in the login flow that allows unauthenticated remote attackers to gain unauthorized access to the control panel.

- [https://github.com/Keller-EC/CVE-2026-41940](https://github.com/Keller-EC/CVE-2026-41940) :  ![starts](https://img.shields.io/github/stars/Keller-EC/CVE-2026-41940.svg) ![forks](https://img.shields.io/github/forks/Keller-EC/CVE-2026-41940.svg)


## CVE-2026-40217
 LiteLLM through 2026-04-08 allows remote attackers to execute arbitrary code via bytecode rewriting at the /guardrails/test_custom_code URI.

- [https://github.com/hikmat-m/CVE-2026-40217-litellm-guardrail-sandbox-escape](https://github.com/hikmat-m/CVE-2026-40217-litellm-guardrail-sandbox-escape) :  ![starts](https://img.shields.io/github/stars/hikmat-m/CVE-2026-40217-litellm-guardrail-sandbox-escape.svg) ![forks](https://img.shields.io/github/forks/hikmat-m/CVE-2026-40217-litellm-guardrail-sandbox-escape.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/kishwordulal2005/CVE-2026-109618-and-CVE-2026-109619-Exploit](https://github.com/kishwordulal2005/CVE-2026-109618-and-CVE-2026-109619-Exploit) :  ![starts](https://img.shields.io/github/stars/kishwordulal2005/CVE-2026-109618-and-CVE-2026-109619-Exploit.svg) ![forks](https://img.shields.io/github/forks/kishwordulal2005/CVE-2026-109618-and-CVE-2026-109619-Exploit.svg)
- [https://github.com/dev-maple/php2shell-CVE-2026-109619](https://github.com/dev-maple/php2shell-CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/dev-maple/php2shell-CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/dev-maple/php2shell-CVE-2026-109619.svg)
- [https://github.com/MorphingYU/CVE-2026-109619](https://github.com/MorphingYU/CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/MorphingYU/CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/MorphingYU/CVE-2026-109619.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/thiagosmith/CVE-2026-142748](https://github.com/thiagosmith/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/thiagosmith/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/thiagosmith/CVE-2026-142748.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)


## CVE-2025-65015
 joserfc is a Python library that provides an implementation of several JSON Object Signing and Encryption (JOSE) standards. In versions from 1.3.3 to before 1.3.5 and from 1.4.0 to before 1.4.2, the ExceededSizeError exception messages are embedded with non-decoded JWT token parts and may cause Python logging to record an arbitrarily large, forged JWT payload. In situations where a misconfigured — or entirely absent — production-grade web server sits in front of a Python web application, an attacker may be able to send arbitrarily large bearer tokens in the HTTP request headers. When this occurs, Python logging or diagnostic tools (e.g., Sentry) may end up processing extremely large log messages containing the full JWT header during the joserfc.jwt.decode() operation. The same behavior also appears when validating claims and signature payload sizes, as the library raises joserfc.errors.ExceededSizeError() with the full payload embedded in the exception message. Since the payload is already fully loaded into memory at this stage, the library cannot prevent or reject it. This issue has been patched in versions 1.3.5 and 1.4.2.

- [https://github.com/mahdirakizadeh/CVE-2025-65015](https://github.com/mahdirakizadeh/CVE-2025-65015) :  ![starts](https://img.shields.io/github/stars/mahdirakizadeh/CVE-2025-65015.svg) ![forks](https://img.shields.io/github/forks/mahdirakizadeh/CVE-2025-65015.svg)


## CVE-2025-60458
 UxPlay 1.72 contains a double free vulnerability in its RTSP request handling. A specially crafted RTSP TEARDOWN request can trigger multiple calls to free() on the same memory address, potentially causing a Denial of Service.

- [https://github.com/ayjaytech/CVE-2025-60458](https://github.com/ayjaytech/CVE-2025-60458) :  ![starts](https://img.shields.io/github/stars/ayjaytech/CVE-2025-60458.svg) ![forks](https://img.shields.io/github/forks/ayjaytech/CVE-2025-60458.svg)


## CVE-2025-46337
 ADOdb is a PHP database class library that provides abstractions for performing queries and managing databases. Prior to version 5.22.9, improper escaping of a query parameter may allow an attacker to execute arbitrary SQL statements when the code using ADOdb connects to a PostgreSQL database and calls pg_insert_id() with user-supplied data. This issue has been patched in version 5.22.9.

- [https://github.com/mahdirakizadeh/CVE-2025-46337](https://github.com/mahdirakizadeh/CVE-2025-46337) :  ![starts](https://img.shields.io/github/stars/mahdirakizadeh/CVE-2025-46337.svg) ![forks](https://img.shields.io/github/forks/mahdirakizadeh/CVE-2025-46337.svg)


## CVE-2025-43300
 An out-of-bounds write issue was addressed with improved bounds checking. This issue is fixed in iOS 15.8.5 and iPadOS 15.8.5, iOS 16.7.12 and iPadOS 16.7.12, iOS 18.6.2 and iPadOS 18.6.2, iPadOS 17.7.10, macOS Sequoia 15.6.1, macOS Sonoma 14.7.8, macOS Ventura 13.7.8. Processing a malicious image file may result in memory corruption. Apple is aware of a report that this issue may have been exploited in an extremely sophisticated attack against specific targeted individuals.

- [https://github.com/ice21415/WebKitShield](https://github.com/ice21415/WebKitShield) :  ![starts](https://img.shields.io/github/stars/ice21415/WebKitShield.svg) ![forks](https://img.shields.io/github/forks/ice21415/WebKitShield.svg)


## CVE-2025-32463
 Sudo before 1.9.17p1 allows local users to obtain root access because /etc/nsswitch.conf from a user-controlled directory is used with the --chroot option.

- [https://github.com/jonathan-k05/CVE-2025-32463](https://github.com/jonathan-k05/CVE-2025-32463) :  ![starts](https://img.shields.io/github/stars/jonathan-k05/CVE-2025-32463.svg) ![forks](https://img.shields.io/github/forks/jonathan-k05/CVE-2025-32463.svg)


## CVE-2025-21479
 Memory corruption due to unauthorized command execution in GPU micronode while executing specific sequence of commands.

- [https://github.com/lzg134679/IQOO11Pro-root-unlock_bl](https://github.com/lzg134679/IQOO11Pro-root-unlock_bl) :  ![starts](https://img.shields.io/github/stars/lzg134679/IQOO11Pro-root-unlock_bl.svg) ![forks](https://img.shields.io/github/forks/lzg134679/IQOO11Pro-root-unlock_bl.svg)


## CVE-2025-20700
 In the Airoha Bluetooth audio SDK, there is a possible permission bypass that allows access critical data of RACE protocol through Bluetooth LE GATT service. This could lead to remote escalation of privilege with no additional execution privileges needed. User interaction is not needed for exploitation.

- [https://github.com/srioo10/budcheck](https://github.com/srioo10/budcheck) :  ![starts](https://img.shields.io/github/stars/srioo10/budcheck.svg) ![forks](https://img.shields.io/github/forks/srioo10/budcheck.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)


## CVE-2024-4913
 A vulnerability classified as critical was found in Campcodes Online Examination System 1.0. This vulnerability affects unknown code of the file exam.php. The manipulation of the argument id leads to sql injection. The attack can be initiated remotely. The exploit has been disclosed to the public and may be used. The identifier of this vulnerability is VDB-264448.

- [https://github.com/overgrowncarrot1/CVE-2024-49133_RoundCube_ReverseShell](https://github.com/overgrowncarrot1/CVE-2024-49133_RoundCube_ReverseShell) :  ![starts](https://img.shields.io/github/stars/overgrowncarrot1/CVE-2024-49133_RoundCube_ReverseShell.svg) ![forks](https://img.shields.io/github/forks/overgrowncarrot1/CVE-2024-49133_RoundCube_ReverseShell.svg)


## CVE-2024-4148
 A Regular Expression Denial of Service (ReDoS) vulnerability exists in the lunary-ai/lunary application, version 1.2.10. An attacker can exploit this vulnerability by maliciously manipulating regular expressions, which can significantly impact the response time of the application and potentially render it completely non-functional. Specifically, the vulnerability can be triggered by sending a specially crafted request to the application, leading to a denial of service where the application crashes.

- [https://github.com/kele2016/CVE-2024-41488](https://github.com/kele2016/CVE-2024-41488) :  ![starts](https://img.shields.io/github/stars/kele2016/CVE-2024-41488.svg) ![forks](https://img.shields.io/github/forks/kele2016/CVE-2024-41488.svg)


## CVE-2022-22965
 A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding. The specific exploit requires the application to run on Tomcat as a WAR deployment. If the application is deployed as a Spring Boot executable jar, i.e. the default, it is not vulnerable to the exploit. However, the nature of the vulnerability is more general, and there may be other ways to exploit it.

- [https://github.com/jonathan-k05/CVE-2022-22965](https://github.com/jonathan-k05/CVE-2022-22965) :  ![starts](https://img.shields.io/github/stars/jonathan-k05/CVE-2022-22965.svg) ![forks](https://img.shields.io/github/forks/jonathan-k05/CVE-2022-22965.svg)


## CVE-2022-2296
 Use after free in Chrome OS Shell in Google Chrome on Chrome OS prior to 103.0.5060.114 allowed a remote attacker who convinced a user to engage in specific user interactions to potentially exploit heap corruption via direct UI interactions.

- [https://github.com/te5t321/Spring4Shell-CVE-2022-22965.py](https://github.com/te5t321/Spring4Shell-CVE-2022-22965.py) :  ![starts](https://img.shields.io/github/stars/te5t321/Spring4Shell-CVE-2022-22965.py.svg) ![forks](https://img.shields.io/github/forks/te5t321/Spring4Shell-CVE-2022-22965.py.svg)


## CVE-2022-0847
 A flaw was found in the way the "flags" member of the new pipe buffer structure was lacking proper initialization in copy_page_to_iter_pipe and push_pipe functions in the Linux kernel and could thus contain stale values. An unprivileged local user could use this flaw to write to pages in the page cache backed by read only files and as such escalate their privileges on the system.

- [https://github.com/Greetdawn/CVE-2022-0847-DirtyPipe](https://github.com/Greetdawn/CVE-2022-0847-DirtyPipe) :  ![starts](https://img.shields.io/github/stars/Greetdawn/CVE-2022-0847-DirtyPipe.svg) ![forks](https://img.shields.io/github/forks/Greetdawn/CVE-2022-0847-DirtyPipe.svg)


## CVE-2021-44832
 Apache Log4j2 versions 2.0-beta7 through 2.17.0 (excluding security fix releases 2.3.2 and 2.12.4) are vulnerable to a remote code execution (RCE) attack when a configuration uses a JDBC Appender with a JNDI LDAP data source URI when an attacker has control of the target LDAP server. This issue is fixed by limiting JNDI data source names to the java protocol in Log4j2 versions 2.17.1, 2.12.4, and 2.3.2.

- [https://github.com/Amansinghrawat42/log4j](https://github.com/Amansinghrawat42/log4j) :  ![starts](https://img.shields.io/github/stars/Amansinghrawat42/log4j.svg) ![forks](https://img.shields.io/github/forks/Amansinghrawat42/log4j.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/LayarKacaSiber/CVE-2021-41773](https://github.com/LayarKacaSiber/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/LayarKacaSiber/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/LayarKacaSiber/CVE-2021-41773.svg)
- [https://github.com/redspy-sec/CVE-2021-41773](https://github.com/redspy-sec/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/redspy-sec/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/redspy-sec/CVE-2021-41773.svg)


## CVE-2019-16278
 Directory Traversal in the function http_verify in nostromo nhttpd through 1.9.6 allows an attacker to achieve remote code execution via a crafted HTTP request.

- [https://github.com/Root200X/CVE-2019-16278_Nostromo-1.9.6---Remote-Code-Execution](https://github.com/Root200X/CVE-2019-16278_Nostromo-1.9.6---Remote-Code-Execution) :  ![starts](https://img.shields.io/github/stars/Root200X/CVE-2019-16278_Nostromo-1.9.6---Remote-Code-Execution.svg) ![forks](https://img.shields.io/github/forks/Root200X/CVE-2019-16278_Nostromo-1.9.6---Remote-Code-Execution.svg)


## CVE-2016-6914
 Ubiquiti UniFi Video before 3.8.0 for Windows uses weak permissions for the installation directory, which allows local users to gain SYSTEM privileges via a Trojan horse taskkill.exe file.

- [https://github.com/Root200X/CVE-2016-6914-UniFiVideo-LPE](https://github.com/Root200X/CVE-2016-6914-UniFiVideo-LPE) :  ![starts](https://img.shields.io/github/stars/Root200X/CVE-2016-6914-UniFiVideo-LPE.svg) ![forks](https://img.shields.io/github/forks/Root200X/CVE-2016-6914-UniFiVideo-LPE.svg)


## CVE-2011-2523
 vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor which opens a shell on port 6200/tcp.

- [https://github.com/Riden-alta/vsftpd-cve-2011-2523-pentest](https://github.com/Riden-alta/vsftpd-cve-2011-2523-pentest) :  ![starts](https://img.shields.io/github/stars/Riden-alta/vsftpd-cve-2011-2523-pentest.svg) ![forks](https://img.shields.io/github/forks/Riden-alta/vsftpd-cve-2011-2523-pentest.svg)

