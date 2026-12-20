# Update 2026-12-20
## CVE-2026-155919
 Lightpanda Browser 1.0.2 before 1.0.10 contains an integer overflow vulnerability in the WebCodecs AudioData constructor that allows attackers to bypass buffer length checks via wrapped size calculations. Attackers can serve a crafted page passing numberOfFrames and numberOfChannels of 2^31, then call AudioData.copyTo() with a large planeIndex to trigger an out-of-bounds read that crashes the shared browser process in CDP mode.

- [https://github.com/Teycir/lightpanda-cve](https://github.com/Teycir/lightpanda-cve) :  ![starts](https://img.shields.io/github/stars/Teycir/lightpanda-cve.svg) ![forks](https://img.shields.io/github/forks/Teycir/lightpanda-cve.svg)


## CVE-2026-155908
 Agenta before 0.133.2 contains a use of default credentials vulnerability that allows unauthenticated remote attackers to gain administrator access when AGENTA_AUTH_KEY is unset or left as 'replace-me'. Attackers can send 'Authorization: Access replace-me' to /api/admin/ routes to reset passwords, create accounts and API keys, transfer organization ownership, and forge Secret tokens for any user.

- [https://github.com/googlesky/CVE-2026-155908](https://github.com/googlesky/CVE-2026-155908) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-155908.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-155908.svg)


## CVE-2026-155645
 phpxmlrpc before 4.11.7 contains a PHP code injection vulnerability in Wrapper::buildWrapMethodSource that allows malicious XML-RPC servers to execute code by supplying unescaped method names. Attackers controlling or intercepting a server can return a system.listMethods name containing a single quote and PHP code, which executes via eval() when the client wraps that server.

- [https://github.com/googlesky/CVE-2026-155645](https://github.com/googlesky/CVE-2026-155645) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-155645.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-155645.svg)


## CVE-2026-152976
 mcp-atlassian from 0.22.0 before 0.24.1 contains a JQL/CQL injection vulnerability that allows MCP server users to bypass the JIRA_PROJECTS_FILTER and CONFLUENCE_SPACES_FILTER allowlists by injecting unbalanced parentheses. Attackers can supply jql, cql, or project_key values containing ') OR (' to escape the allowlist wrapper and read Jira issues or Confluence pages from restricted projects and spaces.

- [https://github.com/ManoelVictorD/jira-sem-injecao-mcp](https://github.com/ManoelVictorD/jira-sem-injecao-mcp) :  ![starts](https://img.shields.io/github/stars/ManoelVictorD/jira-sem-injecao-mcp.svg) ![forks](https://img.shields.io/github/forks/ManoelVictorD/jira-sem-injecao-mcp.svg)


## CVE-2026-151056
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/Saku0512/CVE-2026-151056-poc](https://github.com/Saku0512/CVE-2026-151056-poc) :  ![starts](https://img.shields.io/github/stars/Saku0512/CVE-2026-151056-poc.svg) ![forks](https://img.shields.io/github/forks/Saku0512/CVE-2026-151056-poc.svg)


## CVE-2026-150447
 parse-nested-form-data from 1.0.0 before 1.1.0 contains an inefficient algorithmic complexity vulnerability in parseFormData that allows unauthenticated remote attackers to block the Node.js event loop. Attackers can submit a form field name with a large array index, forcing sparse array compaction via flat and splice to stall the server and deny service.

- [https://github.com/0x5t4l1n/CVE-2026-150447](https://github.com/0x5t4l1n/CVE-2026-150447) :  ![starts](https://img.shields.io/github/stars/0x5t4l1n/CVE-2026-150447.svg) ![forks](https://img.shields.io/github/forks/0x5t4l1n/CVE-2026-150447.svg)


## CVE-2026-148969
 Improper Neutralization of Input During Web Page Generation ("Cross-site Scripting") vulnerability in Drupal Webform allows Reflected XSS. This issue affects Webform versions: from 0.0.0 to 6.2.13, from 6.3.0 to 6.3.2.

- [https://github.com/wawdaneshankar/CVE-2026-148969](https://github.com/wawdaneshankar/CVE-2026-148969) :  ![starts](https://img.shields.io/github/stars/wawdaneshankar/CVE-2026-148969.svg) ![forks](https://img.shields.io/github/forks/wawdaneshankar/CVE-2026-148969.svg)


## CVE-2026-145930
Tsalolikhin independently reported it before and are credited below.

- [https://github.com/HoneyWhiteCloud/DirtyWrap-Android](https://github.com/HoneyWhiteCloud/DirtyWrap-Android) :  ![starts](https://img.shields.io/github/stars/HoneyWhiteCloud/DirtyWrap-Android.svg) ![forks](https://img.shields.io/github/forks/HoneyWhiteCloud/DirtyWrap-Android.svg)
- [https://github.com/gracecondition/CVE-2026-145930-POC](https://github.com/gracecondition/CVE-2026-145930-POC) :  ![starts](https://img.shields.io/github/stars/gracecondition/CVE-2026-145930-POC.svg) ![forks](https://img.shields.io/github/forks/gracecondition/CVE-2026-145930-POC.svg)
- [https://github.com/BusyBox13/CVE-2026-145930](https://github.com/BusyBox13/CVE-2026-145930) :  ![starts](https://img.shields.io/github/stars/BusyBox13/CVE-2026-145930.svg) ![forks](https://img.shields.io/github/forks/BusyBox13/CVE-2026-145930.svg)
- [https://github.com/coboliqcom/cve-2026-145930-dirty-wrap-ktls-safe-rust](https://github.com/coboliqcom/cve-2026-145930-dirty-wrap-ktls-safe-rust) :  ![starts](https://img.shields.io/github/stars/coboliqcom/cve-2026-145930-dirty-wrap-ktls-safe-rust.svg) ![forks](https://img.shields.io/github/forks/coboliqcom/cve-2026-145930-dirty-wrap-ktls-safe-rust.svg)
- [https://github.com/durck/dirtywrap-go](https://github.com/durck/dirtywrap-go) :  ![starts](https://img.shields.io/github/stars/durck/dirtywrap-go.svg) ![forks](https://img.shields.io/github/forks/durck/dirtywrap-go.svg)
- [https://github.com/The-DevOps-Daily/dirty-wrap-check](https://github.com/The-DevOps-Daily/dirty-wrap-check) :  ![starts](https://img.shields.io/github/stars/The-DevOps-Daily/dirty-wrap-check.svg) ![forks](https://img.shields.io/github/forks/The-DevOps-Daily/dirty-wrap-check.svg)


## CVE-2026-145717
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/dinosn/CVE-2026-145717](https://github.com/dinosn/CVE-2026-145717) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-145717.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-145717.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/amitkr9119/iis2bleed-cve-2026-145705-analysis](https://github.com/amitkr9119/iis2bleed-cve-2026-145705-analysis) :  ![starts](https://img.shields.io/github/stars/amitkr9119/iis2bleed-cve-2026-145705-analysis.svg) ![forks](https://img.shields.io/github/forks/amitkr9119/iis2bleed-cve-2026-145705-analysis.svg)


## CVE-2026-143945
 A use-after-free in the JSON parser of V8, the JavaScript engine bundled with Node.js, lets malformed input corrupt process memory. When JSON.parse() rejects certain deeply nested, malformed documents, the iterative parser in JsonParser::ParseJsonValue() returns early from several syntax error paths without unwinding its continuation stack, so the per-level HandleScopes are closed out of order and a handle block that is still in use is released and later reused. The call throws a SyntaxError as expected, and catching it does not help, but the process keeps running with corrupted memory. A remote, unauthenticated attacker who can send JSON to an application, for example through a request body parsed with JSON.parse() or a framework JSON body parser, can crash the process and, as demonstrated to the project, execute arbitrary code. This vulnerability affects Node.js 26.x.

- [https://github.com/scriptssniper/CVE-2026-143945](https://github.com/scriptssniper/CVE-2026-143945) :  ![starts](https://img.shields.io/github/stars/scriptssniper/CVE-2026-143945.svg) ![forks](https://img.shields.io/github/forks/scriptssniper/CVE-2026-143945.svg)
- [https://github.com/dringrayson/cve-2026-143945](https://github.com/dringrayson/cve-2026-143945) :  ![starts](https://img.shields.io/github/stars/dringrayson/cve-2026-143945.svg) ![forks](https://img.shields.io/github/forks/dringrayson/cve-2026-143945.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/Type010/CVE-2026-143204-vivo](https://github.com/Type010/CVE-2026-143204-vivo) :  ![starts](https://img.shields.io/github/stars/Type010/CVE-2026-143204-vivo.svg) ![forks](https://img.shields.io/github/forks/Type010/CVE-2026-143204-vivo.svg)
- [https://github.com/Mrqjj/uar-CVE-2026-143204](https://github.com/Mrqjj/uar-CVE-2026-143204) :  ![starts](https://img.shields.io/github/stars/Mrqjj/uar-CVE-2026-143204.svg) ![forks](https://img.shields.io/github/forks/Mrqjj/uar-CVE-2026-143204.svg)
- [https://github.com/CrystalXYN/cve-2026-143204](https://github.com/CrystalXYN/cve-2026-143204) :  ![starts](https://img.shields.io/github/stars/CrystalXYN/cve-2026-143204.svg) ![forks](https://img.shields.io/github/forks/CrystalXYN/cve-2026-143204.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/gam4er/NemesIIS-CVE-2026-142748](https://github.com/gam4er/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/gam4er/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/gam4er/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/monzaviman/CVE-2026-142748](https://github.com/monzaviman/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/monzaviman/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/monzaviman/CVE-2026-142748.svg)
- [https://github.com/alternat0r/nemesiis-detector](https://github.com/alternat0r/nemesiis-detector) :  ![starts](https://img.shields.io/github/stars/alternat0r/nemesiis-detector.svg) ![forks](https://img.shields.io/github/forks/alternat0r/nemesiis-detector.svg)


## CVE-2026-142383
 An improper limitation of a pathname to a restricted directory ('path traversal') vulnerability in Fortinet FortiWeb 8.0.2 through 8.0.5, FortiWeb 7.6.5 through 7.6.9, FortiWeb 7.4.10 through 7.4.13, FortiWeb 7.2.12 may allow a remote unauthenticated attacker to bypass the authentication and execute any requests as an administrator.

- [https://github.com/raikoit/CVE-2026-142383-fortiweb-admin-audit](https://github.com/raikoit/CVE-2026-142383-fortiweb-admin-audit) :  ![starts](https://img.shields.io/github/stars/raikoit/CVE-2026-142383-fortiweb-admin-audit.svg) ![forks](https://img.shields.io/github/forks/raikoit/CVE-2026-142383-fortiweb-admin-audit.svg)


## CVE-2026-140097
 Vite is a frontend tooling framework for JavaScript. From 4.0.0 until 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7 in Vite, and prior to 1.5.1 in vite-plus, a network-exposed development server embeds request-derived module identifiers from the __vite-browser-external:suffix and __vite-optional-peer-dep:suffix virtual modules into trusted generated JavaScript without escaping. A remote unauthenticated attacker can inject an import that adds an outside file to the server.fs module allow list and can reach server-side evaluation through new Worker or import.meta.glob processing, allowing disclosure of local files and arbitrary code execution in the development-server process. This issue is fixed in Vite 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7, and in vite-plus 1.5.1.

- [https://github.com/numoru-ia/vite-host-check](https://github.com/numoru-ia/vite-host-check) :  ![starts](https://img.shields.io/github/stars/numoru-ia/vite-host-check.svg) ![forks](https://img.shields.io/github/forks/numoru-ia/vite-host-check.svg)


## CVE-2026-133381
 Heap-based buffer overflow in SQL Server allows an authorized attacker to execute code over a network.

- [https://github.com/raikoit/december-2026-windows-patch-check](https://github.com/raikoit/december-2026-windows-patch-check) :  ![starts](https://img.shields.io/github/stars/raikoit/december-2026-windows-patch-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/december-2026-windows-patch-check.svg)


## CVE-2026-132409
 A use-after-free issue was addressed with improved memory management. This issue is fixed in HomeView Software Version 27.3, iOS 27.3 and iPadOS 27.3, macOS Golden Gate 27.3, tvOS 27.3, visionOS 27.3, watchOS 27.3. An app may be able to gain root privileges.

- [https://github.com/VladekTw/tvos273-root](https://github.com/VladekTw/tvos273-root) :  ![starts](https://img.shields.io/github/stars/VladekTw/tvos273-root.svg) ![forks](https://img.shields.io/github/forks/VladekTw/tvos273-root.svg)


## CVE-2026-131524
This vulnerability is due to improper handling of an internal buffer. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to trigger a crash, resulting in a denial of service (DoS) condition, or to execute arbitrary code as root, possibly resulting in the complete compromise of the affected device.

- [https://github.com/MrMusaaa/cve-2026-131524-recon](https://github.com/MrMusaaa/cve-2026-131524-recon) :  ![starts](https://img.shields.io/github/stars/MrMusaaa/cve-2026-131524-recon.svg) ![forks](https://img.shields.io/github/forks/MrMusaaa/cve-2026-131524-recon.svg)
- [https://github.com/raikoit/CVE-2026-131524-cisco-asa-check](https://github.com/raikoit/CVE-2026-131524-cisco-asa-check) :  ![starts](https://img.shields.io/github/stars/raikoit/CVE-2026-131524-cisco-asa-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/CVE-2026-131524-cisco-asa-check.svg)


## CVE-2026-128988
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/achrafzaryouh/CVE-2026-128988](https://github.com/achrafzaryouh/CVE-2026-128988) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-128988.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-128988.svg)


## CVE-2026-127507
 Vulnerability in the XML Database component of Oracle Database Server.  Supported versions that are affected are 19.3-19.32,   21.3-21.24 and   23.4.0-23.26.3. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTPS to compromise XML Database.  Successful attacks of this vulnerability can result in takeover of XML Database. CVSS 3.1 Base Score 9.8 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)
- [https://github.com/l3tchupkt/Oracle24Shell-CVE-2026-127507](https://github.com/l3tchupkt/Oracle24Shell-CVE-2026-127507) :  ![starts](https://img.shields.io/github/stars/l3tchupkt/Oracle24Shell-CVE-2026-127507.svg) ![forks](https://img.shields.io/github/forks/l3tchupkt/Oracle24Shell-CVE-2026-127507.svg)
- [https://github.com/shanon00/CVE-2026-127507-oracle19c-lab](https://github.com/shanon00/CVE-2026-127507-oracle19c-lab) :  ![starts](https://img.shields.io/github/stars/shanon00/CVE-2026-127507-oracle19c-lab.svg) ![forks](https://img.shields.io/github/forks/shanon00/CVE-2026-127507-oracle19c-lab.svg)


## CVE-2026-127227
 A flaw was found in Keycloak. When completing an identity provider broker login flow, Keycloak records that the flow was finished in the authentication session without tracking which user completed it. A remote attacker with a valid brokered account can manipulate the active user in the session to bypass authentication, allowing them to log in as any local user—including realm administrators—without requiring the victim's password or multi-factor authentication (MFA).

- [https://github.com/moldabekov/cve-2026-127227](https://github.com/moldabekov/cve-2026-127227) :  ![starts](https://img.shields.io/github/stars/moldabekov/cve-2026-127227.svg) ![forks](https://img.shields.io/github/forks/moldabekov/cve-2026-127227.svg)
- [https://github.com/Dancan254/keycloak-cve-2026-127227](https://github.com/Dancan254/keycloak-cve-2026-127227) :  ![starts](https://img.shields.io/github/stars/Dancan254/keycloak-cve-2026-127227.svg) ![forks](https://img.shields.io/github/forks/Dancan254/keycloak-cve-2026-127227.svg)
- [https://github.com/techdevfun/brokerreach](https://github.com/techdevfun/brokerreach) :  ![starts](https://img.shields.io/github/stars/techdevfun/brokerreach.svg) ![forks](https://img.shields.io/github/forks/techdevfun/brokerreach.svg)


## CVE-2026-125554
 Heap-based buffer overflow in Windows NetBIOS allows an unauthorized attacker to execute code over a network.

- [https://github.com/raikoit/december-2026-windows-patch-check](https://github.com/raikoit/december-2026-windows-patch-check) :  ![starts](https://img.shields.io/github/stars/raikoit/december-2026-windows-patch-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/december-2026-windows-patch-check.svg)


## CVE-2026-125148
 Authentication bypass by spoofing in Microsoft Purview allows an unauthorized attacker to elevate privileges over a network.

- [https://github.com/Fland0ru/CVE-2026-125148-Exploit](https://github.com/Fland0ru/CVE-2026-125148-Exploit) :  ![starts](https://img.shields.io/github/stars/Fland0ru/CVE-2026-125148-Exploit.svg) ![forks](https://img.shields.io/github/forks/Fland0ru/CVE-2026-125148-Exploit.svg)


## CVE-2026-123903
VMware Telco Cloud Infrastructure 3.0: fixed in KB463501

- [https://github.com/foxcornlab/vmware-vcenter-scanner](https://github.com/foxcornlab/vmware-vcenter-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/vmware-vcenter-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/vmware-vcenter-scanner.svg)


## CVE-2026-123007
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/NafiGit/nginx-cve-2026-123007-checker](https://github.com/NafiGit/nginx-cve-2026-123007-checker) :  ![starts](https://img.shields.io/github/stars/NafiGit/nginx-cve-2026-123007-checker.svg) ![forks](https://img.shields.io/github/forks/NafiGit/nginx-cve-2026-123007-checker.svg)


## CVE-2026-115423
records byte-by-byte without requiring Virtual List View access.

- [https://github.com/sweetpotatohack/CVE-2026-115423](https://github.com/sweetpotatohack/CVE-2026-115423) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-115423.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-115423.svg)


## CVE-2026-112705
 An out-of-bounds write issue was addressed with improved bounds checking. This issue is fixed in iOS 26.7.2 and iPadOS 26.7.2, iOS 27.2 and iPadOS 27.2, macOS Golden Gate 27.2, macOS Sequoia 15.8.2, macOS Tahoe 26.7.2, tvOS 27.2. An app may be able to cause unexpected system termination.

- [https://github.com/Szymon120000/0x1Break](https://github.com/Szymon120000/0x1Break) :  ![starts](https://img.shields.io/github/stars/Szymon120000/0x1Break.svg) ![forks](https://img.shields.io/github/forks/Szymon120000/0x1Break.svg)


## CVE-2026-111497
Users need to update any Brotli libraries or binaries between 1.0.3 through 1.2.0 to the latest available version: 1.0.10 or 1.1.1 or 1.2.1.

- [https://github.com/incu-tech/october-cyber-family](https://github.com/incu-tech/october-cyber-family) :  ![starts](https://img.shields.io/github/stars/incu-tech/october-cyber-family.svg) ![forks](https://img.shields.io/github/forks/incu-tech/october-cyber-family.svg)


## CVE-2026-108122
 A flaw was found in FreeIPA. When NT hash generation is disabled, the `ipaNTHash` attribute written on the next password change is a predictable all-zero value instead of being left unset. FreeIPA's Samba passdb backend accepts this value without validating its contents, allowing a remote attacker who knows a valid username to authenticate as that user via Samba NTLM pass-the-hash, without a password. On servers configured for Active Directory trust, this can allow impersonation of privileged accounts and unauthorized access to, or modification of, cross-forest trust configuration.

- [https://github.com/sweetpotatohack/CVE-2026-108122](https://github.com/sweetpotatohack/CVE-2026-108122) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-108122.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-108122.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/secplayground/cve-2026-105519-scanner](https://github.com/secplayground/cve-2026-105519-scanner) :  ![starts](https://img.shields.io/github/stars/secplayground/cve-2026-105519-scanner.svg) ![forks](https://img.shields.io/github/forks/secplayground/cve-2026-105519-scanner.svg)
- [https://github.com/araizcorp/CVE-2026-105519-JANUS-IIS](https://github.com/araizcorp/CVE-2026-105519-JANUS-IIS) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-105519-JANUS-IIS.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-105519-JANUS-IIS.svg)
- [https://github.com/raikoit/CVE-2026-142748-nemesiis-check](https://github.com/raikoit/CVE-2026-142748-nemesiis-check) :  ![starts](https://img.shields.io/github/stars/raikoit/CVE-2026-142748-nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/CVE-2026-142748-nemesiis-check.svg)


## CVE-2026-102498
 A flaw was found in FreeIPA. The VLV feature entry's ACI grants the proxy right to unauthenticated clients. An unauthenticated LDAP client can exploit this, combined with how the directory server evaluates proxied authorization, to be authorized as the built-in administrator for operations within the ACI's scope, and to add configuration entries there via a separately delegated permission. This allows a remote, unauthenticated attacker to obtain administrator-equivalent write access under cn=config, which can be further escalated to full FreeIPA administrator compromise once the planted configuration is loaded on the next server restart.

- [https://github.com/sweetpotatohack/CVE-2026-102498](https://github.com/sweetpotatohack/CVE-2026-102498) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-102498.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-102498.svg)


## CVE-2026-99490
   the latter remains a pre-existing issue).

- [https://github.com/lcx266/xiaojing-root](https://github.com/lcx266/xiaojing-root) :  ![starts](https://img.shields.io/github/stars/lcx266/xiaojing-root.svg) ![forks](https://img.shields.io/github/forks/lcx266/xiaojing-root.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/malachinum/SamTimerPrime](https://github.com/malachinum/SamTimerPrime) :  ![starts](https://img.shields.io/github/stars/malachinum/SamTimerPrime.svg) ![forks](https://img.shields.io/github/forks/malachinum/SamTimerPrime.svg)


## CVE-2026-90856
 A security vulnerability has been detected in SourceCodester College Notes Gallery Management System 1.0. This impacts an unknown function of the file signup.php of the component Registration Flow. Such manipulation of the argument role leads to improper privilege management. The attack can be launched remotely. The exploit has been disclosed publicly and may be used.

- [https://github.com/Andyov0/cve](https://github.com/Andyov0/cve) :  ![starts](https://img.shields.io/github/stars/Andyov0/cve.svg) ![forks](https://img.shields.io/github/forks/Andyov0/cve.svg)


## CVE-2026-85259
 A Code Injection vulnerability in automated triage workflows in Google Gemini CLI and run-gemini-cli GitHub Action versions prior to 2026-05-12 on GitHub Actions allows an unauthenticated remote attacker to execute arbitrary commands or read sensitive files using crafted GitHub issue inputs.

- [https://github.com/numoru-ia/gemini-actions-check](https://github.com/numoru-ia/gemini-actions-check) :  ![starts](https://img.shields.io/github/stars/numoru-ia/gemini-actions-check.svg) ![forks](https://img.shields.io/github/forks/numoru-ia/gemini-actions-check.svg)


## CVE-2026-85091
 zlib 1.2.11 through 1.3.2 contains a heap buffer overflow: after an underlying write() fails, gz_write() returns without resetting strm.next_in, leaving it pointed at the caller's buffer. A later gz* write call then derives a position from the stale pointer and writes past a heap allocation; any write() failure reaches it, including EPIPE on a blocking descriptor, and in versions before 1.3.1.2 the failed write must be followed by a gzclearerr() call.

- [https://github.com/coboliqcom/cve-2026-85091-zlib-safe-rust](https://github.com/coboliqcom/cve-2026-85091-zlib-safe-rust) :  ![starts](https://img.shields.io/github/stars/coboliqcom/cve-2026-85091-zlib-safe-rust.svg) ![forks](https://img.shields.io/github/forks/coboliqcom/cve-2026-85091-zlib-safe-rust.svg)
- [https://github.com/coboliqcom/zlib-hardened-c](https://github.com/coboliqcom/zlib-hardened-c) :  ![starts](https://img.shields.io/github/stars/coboliqcom/zlib-hardened-c.svg) ![forks](https://img.shields.io/github/forks/coboliqcom/zlib-hardened-c.svg)


## CVE-2026-76578
 A flaw was found in FreeIPA. The self-managed OTP token ACI does not require authentication and does not restrict which attributes may be added alongside the token entry. An unauthenticated LDAP client can exploit this, combined with a related flaw in the underlying directory server's ACI evaluation (tracked separately), to create an arbitrary attacker-controlled Kerberos principal and have it added to the administrators group. This allows a remote, unauthenticated attacker to obtain genuine FreeIPA administrator-group membership and perform administrative operations against the directory and, on SID-enabled deployments, other IdM services.

- [https://github.com/sweetpotatohack/CVE-2026-76578](https://github.com/sweetpotatohack/CVE-2026-76578) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-76578.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-76578.svg)


## CVE-2026-63077
 In JetBrains TeamCity before 2026.1.3, 2025.11.7 unauthenticated remote code execution was possible via the agent polling protocol

- [https://github.com/araizcorp/CVE-2026-63077-HADES-TC](https://github.com/araizcorp/CVE-2026-63077-HADES-TC) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-63077-HADES-TC.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-63077-HADES-TC.svg)


## CVE-2026-58222
 A security flaw combining LDAP filter injection and improper authorization checks was found in Samba Active Directory Domain Controller (AD DC). When processing LDAP Compare requests, Samba fails to properly validate user-supplied attribute names and executes the resulting internal database search in a trusted context, bypassing normal Access Control List (ACL) enforcement. An authenticated low-privilege domain user can exploit these flaws to disclose confidential Active Directory attributes that would normally be inaccessible. The disclosed information may be leveraged to derive sensitive authentication material, potentially leading to privilege escalation and complete domain compromise. For example: In deployments configured with Group Managed Service Accounts (gMSAs), an attacker can extract the "msKds-RootKeyData" attribute and derive gMSA passwords offline, potentially leading to complete domain compromise if privileged gMSAs are present.

- [https://github.com/sweetpotatohack/CVE-2026-58222](https://github.com/sweetpotatohack/CVE-2026-58222) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-58222.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-58222.svg)


## CVE-2026-58221
 A flaw was found in Samba Active Directory Domain Controller (AD DC). Improper authorization checks allow an authenticated low-privilege domain user to modify internal LDB special records through LDAP. By altering the DSDB module configuration, an attacker can bypass directory ACL enforcement on new LDAP connections and elevate privileges, potentially leading to complete domain compromise.

- [https://github.com/sweetpotatohack/CVE-2026-58221](https://github.com/sweetpotatohack/CVE-2026-58221) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-58221.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-58221.svg)


## CVE-2026-54121
 Improper authorization in Active Directory Certificate Services (AD CS) allows an authorized attacker to elevate privileges over a network.

- [https://github.com/araizcorp/MORRIGAN-ADCS](https://github.com/araizcorp/MORRIGAN-ADCS) :  ![starts](https://img.shields.io/github/stars/araizcorp/MORRIGAN-ADCS.svg) ![forks](https://img.shields.io/github/forks/araizcorp/MORRIGAN-ADCS.svg)


## CVE-2026-53488
 containerd is an open-source container runtime. In versions prior to 1.7.33, 2.3.2, 2.2.5, 2.1.9, and 2.0.10 the CRI plugin propagates labels from an image config (LABEL instruction in Dockerfile) to a container without validation. This may result in executing an arbitrary command on the host, via a plugin that consumes container labels for some operations. This issue has been fixed in versions 1.7.33, 2.3.2, 2.2.5, 2.1.9, and 2.0.10.

- [https://github.com/eveloverlord-commits/cve-2026-53488](https://github.com/eveloverlord-commits/cve-2026-53488) :  ![starts](https://img.shields.io/github/stars/eveloverlord-commits/cve-2026-53488.svg) ![forks](https://img.shields.io/github/forks/eveloverlord-commits/cve-2026-53488.svg)


## CVE-2026-44573
 Next.js is a React framework for building full-stack web applications. From 12.2.0 to before 15.5.16 and 16.2.5, Applications using the Pages Router with i18n configured and middleware/proxy-based authorization can allow unauthorized access to protected page data through locale-less /_next/data/buildId/page.json requests. In affected configurations, middleware does not run for the unprefixed data route, allowing an attacker to retrieve SSR JSON for protected pages without passing the intended authorization checks. This vulnerability is fixed in 15.5.16 and 16.2.5.

- [https://github.com/CrashizVok/CVE-2026-44573](https://github.com/CrashizVok/CVE-2026-44573) :  ![starts](https://img.shields.io/github/stars/CrashizVok/CVE-2026-44573.svg) ![forks](https://img.shields.io/github/forks/CrashizVok/CVE-2026-44573.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/seele0019/CVE-2026-43499-HBN-AL10-KernelSU](https://github.com/seele0019/CVE-2026-43499-HBN-AL10-KernelSU) :  ![starts](https://img.shields.io/github/stars/seele0019/CVE-2026-43499-HBN-AL10-KernelSU.svg) ![forks](https://img.shields.io/github/forks/seele0019/CVE-2026-43499-HBN-AL10-KernelSU.svg)


## CVE-2026-42271
 LiteLLM is a proxy server (AI Gateway) to call LLM APIs in OpenAI (or native) format. From version 1.74.2 to before version 1.83.7, two endpoints used to preview an MCP server before saving it — POST /mcp-rest/test/connection and POST /mcp-rest/test/tools/list — accepted a full server configuration in the request body, including the command, args, and env fields used by the stdio transport. When called with a stdio configuration, the endpoints attempted to connect, which spawned the supplied command as a subprocess on the proxy host with the privileges of the proxy process. The endpoints were gated only by a valid proxy API key, with no role check. Any authenticated user — including holders of low-privilege internal-user keys — could therefore run arbitrary commands on the host. This issue has been patched in version 1.83.7.

- [https://github.com/araizcorp/CVE-2026-42271-MCPFORGE](https://github.com/araizcorp/CVE-2026-42271-MCPFORGE) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-42271-MCPFORGE.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-42271-MCPFORGE.svg)


## CVE-2026-27171
 zlib before 1.3.2 allows CPU consumption via crc32_combine64 and crc32_combine_gen64 because x2nmodp can do right shifts within a loop that has no termination condition.

- [https://github.com/coboliqcom/cve-2026-85091-zlib-safe-rust](https://github.com/coboliqcom/cve-2026-85091-zlib-safe-rust) :  ![starts](https://img.shields.io/github/stars/coboliqcom/cve-2026-85091-zlib-safe-rust.svg) ![forks](https://img.shields.io/github/forks/coboliqcom/cve-2026-85091-zlib-safe-rust.svg)


## CVE-2026-22184
 zlib versions up to and including 1.3.1.2 include a global buffer overflow in the untgz utility located under contrib/untgz. The vulnerability is limited to the standalone demonstration utility and does not affect the core zlib compression library. The flaw occurs when a user executes the untgz command with an excessively long archive name supplied via the command line, leading to an out-of-bounds write in a fixed-size global buffer.

- [https://github.com/coboliqcom/cve-2026-85091-zlib-safe-rust](https://github.com/coboliqcom/cve-2026-85091-zlib-safe-rust) :  ![starts](https://img.shields.io/github/stars/coboliqcom/cve-2026-85091-zlib-safe-rust.svg) ![forks](https://img.shields.io/github/forks/coboliqcom/cve-2026-85091-zlib-safe-rust.svg)


## CVE-2026-19231
 A security flaw has been discovered in SourceCodester Simple Doctors Appointment System 1.0. This vulnerability affects unknown code of the file /admin/ajax.php?action=delete_appointment. The manipulation of the argument ID results in sql injection. The attack may be launched remotely. The exploit has been released to the public and may be used for attacks.

- [https://github.com/Andyov0/cve](https://github.com/Andyov0/cve) :  ![starts](https://img.shields.io/github/stars/Andyov0/cve.svg) ![forks](https://img.shields.io/github/forks/Andyov0/cve.svg)


## CVE-2026-19230
 A vulnerability was identified in SourceCodester Photo Share Website 1.0. This affects an unknown part of the file /social/ajax.php?action=save_upload of the component Comment Input Box. The manipulation of the argument content leads to cross site scripting. The attack may be initiated remotely. The exploit is publicly available and might be used.

- [https://github.com/Andyov0/cve](https://github.com/Andyov0/cve) :  ![starts](https://img.shields.io/github/stars/Andyov0/cve.svg) ![forks](https://img.shields.io/github/forks/Andyov0/cve.svg)


## CVE-2026-18147
 A flaw was found in FreeIPA. An unauthenticated remote attacker could exploit a DOM Cross-Site Scripting (XSS) vulnerability in the FreeIPA/IdM Web UI password reset page. By enticing a victim to click a specially crafted link and complete a password reset, the attacker could inject and execute arbitrary JavaScript code. This allows the attacker to perform actions within the victim's authenticated session, potentially leading to full administrative control if an IdM administrator is targeted.

- [https://github.com/sweetpotatohack/CVE-2026-18147](https://github.com/sweetpotatohack/CVE-2026-18147) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-18147.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-18147.svg)


## CVE-2026-15425
 The Yoast SEO – Advanced SEO with real-time guidance and built-in AI plugin for WordPress is vulnerable to Stored Cross-Site Scripting via Post Slug (post_name) in all versions up to, and including, 28.0 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with author-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page. This requires pretty permalinks to be enabled, as the exploit chain depends on get_permalink() embedding the stored percent-encoded post_name in the generated URL.

- [https://github.com/D7EAD/CVE-2026-154253](https://github.com/D7EAD/CVE-2026-154253) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-154253.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-154253.svg)


## CVE-2026-14882
 The Brizy – Page Builder plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'brizy-compiled-sections' parameter in all versions up to, and including, 2.8.18 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/hossamradwaneg87-max/cve-2026-148826](https://github.com/hossamradwaneg87-max/cve-2026-148826) :  ![starts](https://img.shields.io/github/stars/hossamradwaneg87-max/cve-2026-148826.svg) ![forks](https://img.shields.io/github/forks/hossamradwaneg87-max/cve-2026-148826.svg)


## CVE-2026-12388
 A flaw was found in the Identity Provider (IdP) mapper component of Keycloak, which is used to manage how user information from external services is mapped to Keycloak users. An administrator with limited permissions to manage identity providers can exploit this flaw by creating a "Hardcoded Role" mapper that assigns high-level administrative roles (like realm-admin) to themselves or others. This allows a restricted administrator to bypass security checks and gain full control over the entire realm.

- [https://github.com/daehyuh/CVE-2026-123884](https://github.com/daehyuh/CVE-2026-123884) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-123884.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-123884.svg)
- [https://github.com/daehyuh/CVE-2026-123888](https://github.com/daehyuh/CVE-2026-123888) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-123888.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-123888.svg)


## CVE-2026-11998
The AngularJS project was already End-of-Life when this CVE was published and will not receive any updates to address this issue. For more information see the  End-of-Life announcement https://docs.angularjs.org/misc/version-support-status .

- [https://github.com/sassoftware/angularjs](https://github.com/sassoftware/angularjs) :  ![starts](https://img.shields.io/github/stars/sassoftware/angularjs.svg) ![forks](https://img.shields.io/github/forks/sassoftware/angularjs.svg)


## CVE-2026-11734
 A buffer overflow vulnerability in the listed NETGEAR models allows an authenticated admin user to cause the affected device to become temporarily unavailable.

- [https://github.com/GuiSchet/CVE-2026-117348-research](https://github.com/GuiSchet/CVE-2026-117348-research) :  ![starts](https://img.shields.io/github/stars/GuiSchet/CVE-2026-117348-research.svg) ![forks](https://img.shields.io/github/forks/GuiSchet/CVE-2026-117348-research.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/marcusvinisantos/CVE-2026-109618-109619-php2shell-Exploit](https://github.com/marcusvinisantos/CVE-2026-109618-109619-php2shell-Exploit) :  ![starts](https://img.shields.io/github/stars/marcusvinisantos/CVE-2026-109618-109619-php2shell-Exploit.svg) ![forks](https://img.shields.io/github/forks/marcusvinisantos/CVE-2026-109618-109619-php2shell-Exploit.svg)


## CVE-2026-9198
 IBM Langflow OSS 1.0.0 through 1.10.0 allows unauthenticated attackers to chain /api/v1/auto_login (mints SUPERUSER tokens to any network caller) with /api/v1/validate/code (executes user code via exec()) to achieve full RCE on default Langflow deployments

- [https://github.com/araizcorp/CVE-2026-9198-FLOWWEAVER](https://github.com/araizcorp/CVE-2026-9198-FLOWWEAVER) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-9198-FLOWWEAVER.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-9198-FLOWWEAVER.svg)


## CVE-2026-5946
This issue affects BIND 9 versions 9.11.0 through 9.16.50, 9.18.0 through 9.18.48, 9.20.0 through 9.20.22, 9.21.0 through 9.21.21, 9.11.3-S1 through 9.16.50-S1, 9.18.11-S1 through 9.18.48-S1, and 9.20.9-S1 through 9.20.22-S1.

- [https://github.com/daehyuh/CVE-2026-59463](https://github.com/daehyuh/CVE-2026-59463) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-59463.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-59463.svg)
- [https://github.com/daehyuh/CVE-2026-59465](https://github.com/daehyuh/CVE-2026-59465) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-59465.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-59465.svg)
- [https://github.com/daehyuh/CVE-2026-59464](https://github.com/daehyuh/CVE-2026-59464) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-59464.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-59464.svg)
- [https://github.com/daehyuh/CVE-2026-59462](https://github.com/daehyuh/CVE-2026-59462) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-59462.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-59462.svg)


## CVE-2026-4480
substitution character without escaping shell meta characters. A remote attacker could exploit this vulnerability by sending a specially crafted print job description that contains unescaped shell characters. This could lead to remote code execution on the affected system.

- [https://github.com/sweetpotatohack/CVE-2026-4480](https://github.com/sweetpotatohack/CVE-2026-4480) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-4480.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-4480.svg)


## CVE-2026-4408
 A flaw was found in Samba. A remote attacker can exploit a misconfiguration in Samba file servers and classic domain controllers that use the "check password script" feature. If this script is configured with the %u substitution character, the client-controlled username is passed without proper escaping of shell meta-characters. This vulnerability allows an attacker to achieve remote command execution on the affected system. This issue primarily affects non-standard configurations where the "check password script" is used with %u and the samba-dcerpcd service is started as a system service.

- [https://github.com/sweetpotatohack/CVE-2026-4408](https://github.com/sweetpotatohack/CVE-2026-4408) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-4408.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-4408.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/accessmodifier364/cve-2026-43499-firetv-sheldonp-writeup](https://github.com/accessmodifier364/cve-2026-43499-firetv-sheldonp-writeup) :  ![starts](https://img.shields.io/github/stars/accessmodifier364/cve-2026-43499-firetv-sheldonp-writeup.svg) ![forks](https://img.shields.io/github/forks/accessmodifier364/cve-2026-43499-firetv-sheldonp-writeup.svg)
- [https://github.com/67yttuyt/CVE-2026-43499-OCE-AN50-TempRoot](https://github.com/67yttuyt/CVE-2026-43499-OCE-AN50-TempRoot) :  ![starts](https://img.shields.io/github/stars/67yttuyt/CVE-2026-43499-OCE-AN50-TempRoot.svg) ![forks](https://img.shields.io/github/forks/67yttuyt/CVE-2026-43499-OCE-AN50-TempRoot.svg)


## CVE-2026-3012
 A flaw was found in Samba’s certificate auto-enrollment Group Policy handling. When certificate auto-enrollment is enabled, Samba may retrieve a CA certificate over an unencrypted HTTP connection and install it into the local trust store without proper verification. An attacker with the ability to intercept or redirect network traffic could exploit this behavior to supply a malicious certificate authority certificate, potentially allowing interception or spoofing of trusted communications.

- [https://github.com/sweetpotatohack/CVE-2026-3012](https://github.com/sweetpotatohack/CVE-2026-3012) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-3012.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-3012.svg)


## CVE-2026-2340
 A flaw was found in Samba’s vfs_worm module. The module is intended to provide write-once, read-many (WORM) protections by preventing modification of files after a configurable grace period. Due to insufficient validation during rename operations, an authenticated user with write access to a share could overwrite a protected file by renaming a newly created file over the existing WORM-protected file.

- [https://github.com/sweetpotatohack/CVE-2026-2340](https://github.com/sweetpotatohack/CVE-2026-2340) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-2340.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-2340.svg)


## CVE-2026-1933
 A flaw was found in Samba’s handling of NTFS-style reparse points on shares configured with read only = yes. Due to missing SMB-layer access checks, authenticated users with underlying filesystem write permissions may create or delete reparse point metadata through SMB operations even on read-only exports. This could allow modification of SMB-visible file behavior, including converting files into symbolic links or other reparse point types.

- [https://github.com/sweetpotatohack/CVE-2026-1933](https://github.com/sweetpotatohack/CVE-2026-1933) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-1933.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-1933.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/JustDanz/CVE-2026-142748](https://github.com/JustDanz/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/JustDanz/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/JustDanz/CVE-2026-142748.svg)
- [https://github.com/SAIM28826/NemesIIS-CVE-2026-142748](https://github.com/SAIM28826/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/SAIM28826/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/SAIM28826/NemesIIS-CVE-2026-142748.svg)


## CVE-2026-1338
 GitLab has remediated an issue in GitLab CE/EE affecting all versions from 17.10 before 18.9.7, 18.10 before 18.10.6, and 18.11 before 18.11.3 that could have allowed an authenticated user with developer-role permissions to delete protected container registry tags due to improper authorization checks.

- [https://github.com/Leandro-Kogan/CVE-2026-133866](https://github.com/Leandro-Kogan/CVE-2026-133866) :  ![starts](https://img.shields.io/github/stars/Leandro-Kogan/CVE-2026-133866.svg) ![forks](https://img.shields.io/github/forks/Leandro-Kogan/CVE-2026-133866.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619](https://github.com/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-32756
 A stack-based buffer overflow vulnerability [CWE-121] vulnerability in Fortinet FortiCamera 2.1.0 through 2.1.3, FortiCamera 2.0 all versions, FortiCamera 1.1 all versions, FortiMail 7.6.0 through 7.6.2, FortiMail 7.4.0 through 7.4.4, FortiMail 7.2.0 through 7.2.7, FortiMail 7.0.0 through 7.0.8, FortiNDR 7.6.0, FortiNDR 7.4.0 through 7.4.7, FortiNDR 7.2.0 through 7.2.4, FortiNDR 7.0.0 through 7.0.6, FortiRecorder 7.2.0 through 7.2.3, FortiRecorder 7.0.0 through 7.0.5, FortiRecorder 6.4.0 through 6.4.5, FortiVoice 7.2.0, FortiVoice 7.0.0 through 7.0.6, FortiVoice 6.4.0 through 6.4.10 allows a remote unauthenticated attacker to execute arbitrary code or commands via sending HTTP requests with specially crafted hash cookie.

- [https://github.com/khanhnguyen0x/CVE-2025-32756-POC](https://github.com/khanhnguyen0x/CVE-2025-32756-POC) :  ![starts](https://img.shields.io/github/stars/khanhnguyen0x/CVE-2025-32756-POC.svg) ![forks](https://img.shields.io/github/forks/khanhnguyen0x/CVE-2025-32756-POC.svg)


## CVE-2025-10230
 A flaw was found in Samba, in the front-end WINS hook handling: NetBIOS names from registration packets are passed to a shell without proper validation or escaping. Unsanitized NetBIOS name data from WINS registration packets are inserted into a shell command and executed by the Samba Active Directory Domain Controller’s wins hook, allowing an unauthenticated network attacker to achieve remote command execution as the Samba process.

- [https://github.com/sweetpotatohack/CVE-2025-10230](https://github.com/sweetpotatohack/CVE-2025-10230) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2025-10230.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2025-10230.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions.svg)


## CVE-2025-2026
An authenticated remote attacker with web read-only privileges can exploit the vulnerable API to inject malicious input. Successful exploitation may cause the device to reboot, disrupting normal operations and causing a temporary denial of service.

- [https://github.com/sweetpotatohack/ad-vulns-2025-2026](https://github.com/sweetpotatohack/ad-vulns-2025-2026) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/ad-vulns-2025-2026.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/ad-vulns-2025-2026.svg)


## CVE-2022-35918
 Streamlit is a data oriented application development framework for python. Users hosting Streamlit app(s) that use custom components are vulnerable to a directory traversal attack that could leak data from their web server file-system such as: server logs, world readable files, and potentially other sensitive information. An attacker can craft a malicious URL with file paths and the streamlit server would process that URL and return the contents of that file. This issue has been resolved in version 1.11.1. Users are advised to upgrade. There are no known workarounds for this issue.

- [https://github.com/vmilekhin/streamlit-cve-2022-35918](https://github.com/vmilekhin/streamlit-cve-2022-35918) :  ![starts](https://img.shields.io/github/stars/vmilekhin/streamlit-cve-2022-35918.svg) ![forks](https://img.shields.io/github/forks/vmilekhin/streamlit-cve-2022-35918.svg)


## CVE-2021-48030
 http-server-spa 1.0.0 through 1.3.0 contains a path traversal vulnerability in the server.js request handler that allows unauthenticated remote attackers to read files outside the served root. Attackers can send ../ or %2e%2e/ sequences in the request path to read dotted files such as .env, .npmrc, or .git-credentials readable by the process.

- [https://github.com/0xVyper/CVE-2021-48030-PoC](https://github.com/0xVyper/CVE-2021-48030-PoC) :  ![starts](https://img.shields.io/github/stars/0xVyper/CVE-2021-48030-PoC.svg) ![forks](https://img.shields.io/github/forks/0xVyper/CVE-2021-48030-PoC.svg)


## CVE-2021-22204
 Improper neutralization of user data in the DjVu file format in ExifTool versions 7.44 and up allows arbitrary code execution when parsing the malicious image

- [https://github.com/Exript/CVE-2021-22204-privesc](https://github.com/Exript/CVE-2021-22204-privesc) :  ![starts](https://img.shields.io/github/stars/Exript/CVE-2021-22204-privesc.svg) ![forks](https://img.shields.io/github/forks/Exript/CVE-2021-22204-privesc.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/Th3D4rkst4r/CVE-2021-41773](https://github.com/Th3D4rkst4r/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/Th3D4rkst4r/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/Th3D4rkst4r/CVE-2021-41773.svg)
- [https://github.com/tr3m0x/CVE-2021-41773](https://github.com/tr3m0x/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/tr3m0x/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/tr3m0x/CVE-2021-41773.svg)
- [https://github.com/sixpacksecurity/CVE-2021-41773](https://github.com/sixpacksecurity/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/sixpacksecurity/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/sixpacksecurity/CVE-2021-41773.svg)
- [https://github.com/xMohamed0/CVE-2021-41773](https://github.com/xMohamed0/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/xMohamed0/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/xMohamed0/CVE-2021-41773.svg)
- [https://github.com/YunesMa/CVE-2021-41773](https://github.com/YunesMa/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/YunesMa/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/YunesMa/CVE-2021-41773.svg)


## CVE-2021-1905
 Possible use after free due to improper handling of memory mapping of multiple processes simultaneously. in Snapdragon Auto, Snapdragon Compute, Snapdragon Connectivity, Snapdragon Consumer IOT, Snapdragon Industrial IOT, Snapdragon Mobile, Snapdragon Voice & Music, Snapdragon Wearables

- [https://github.com/jxfyouxiang/Redmi-note-7-root](https://github.com/jxfyouxiang/Redmi-note-7-root) :  ![starts](https://img.shields.io/github/stars/jxfyouxiang/Redmi-note-7-root.svg) ![forks](https://img.shields.io/github/forks/jxfyouxiang/Redmi-note-7-root.svg)


## CVE-2019-19783
 An issue was discovered in Cyrus IMAP before 2.5.15, 3.0.x before 3.0.13, and 3.1.x through 3.1.8. If sieve script uploading is allowed (3.x) or certain non-default sieve options are enabled (2.x), a user with a mail account on the service can use a sieve script containing a fileinto directive to create any mailbox with administrator privileges, because of folder mishandling in autosieve_createfolder() in imap/lmtp_sieve.c.

- [https://github.com/3453-315h/CVE-2019-19783](https://github.com/3453-315h/CVE-2019-19783) :  ![starts](https://img.shields.io/github/stars/3453-315h/CVE-2019-19783.svg) ![forks](https://img.shields.io/github/forks/3453-315h/CVE-2019-19783.svg)

