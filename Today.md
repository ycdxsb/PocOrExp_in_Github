# Update 2026-12-22
## CVE-2026-156237
 A vulnerability has been found in Hangzhou Shandong Information Service Shandong School App up to 8.8.1 on Android. Impacted is an unknown function of the component com.huachenjie.shandong_school. The manipulation of the argument url leads to permissive list of allowed inputs. Remote exploitation of the attack is possible. The attack's complexity is rated as high. The exploitability is considered difficult. The exploit has been disclosed to the public and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/tyldx/shandong-school-deeplink-jsbridge](https://github.com/tyldx/shandong-school-deeplink-jsbridge) :  ![starts](https://img.shields.io/github/stars/tyldx/shandong-school-deeplink-jsbridge.svg) ![forks](https://img.shields.io/github/forks/tyldx/shandong-school-deeplink-jsbridge.svg)


## CVE-2026-156125
 Grokability Snipe-IT before 8.8.1 contains an authentication bypass vulnerability in LoginController::loginViaRemoteUser that allows unauthenticated attackers to log in as any user by spoofing HTTP headers. When login_remote_user_header_name is set to an HTTP_-prefixed value, attackers can send the matching header on GET /login to hijack superuser sessions without MFA or audit logging.

- [https://github.com/googlesky/CVE-2026-156125](https://github.com/googlesky/CVE-2026-156125) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-156125.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-156125.svg)


## CVE-2026-155970
 A vulnerability was found in MitraStar GPT-2741GNAC ES_g8.10_110WVI0b47. Affected by this vulnerability is an unknown functionality of the file mhs_diagnose.cgi of the component minihttpd_root. Performing a manipulation of the argument diagAddr results in os command injection. The attack is possible to be carried out remotely. The exploit has been made public and could be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/miguelgonpam/CVE-2026-155970](https://github.com/miguelgonpam/CVE-2026-155970) :  ![starts](https://img.shields.io/github/stars/miguelgonpam/CVE-2026-155970.svg) ![forks](https://img.shields.io/github/forks/miguelgonpam/CVE-2026-155970.svg)


## CVE-2026-155441
 In MIT krb5 (aka Kerberos 5) 1.22.4, an authenticated attacker can cause kadmind to free an invalid pointer during a password-change request.

- [https://github.com/gh5sty/CVE-2026-155441-](https://github.com/gh5sty/CVE-2026-155441-) :  ![starts](https://img.shields.io/github/stars/gh5sty/CVE-2026-155441-.svg) ![forks](https://img.shields.io/github/forks/gh5sty/CVE-2026-155441-.svg)


## CVE-2026-155121
 A command injection vulnerability in the NuPoint Unified Messaging (NPM) component of Mitel MiCollab through 10.3 (10.3.0.18) could allow an unauthenticated attacker to execute arbitrary commands within the context of the system due to insufficient parameter sanitization in user and mailbox management functions. A successful exploit could allow the attacker to achieve remote code execution, with impacts to the confidentiality, integrity, and availability of the system.

- [https://github.com/dinosn/CVE-2026-155121](https://github.com/dinosn/CVE-2026-155121) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-155121.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-155121.svg)


## CVE-2026-152079
 Local privilege escalation due to OS command injection vulnerability. The following products are affected: Acronis Backup plugin for cPanel & WHM (Linux) before build 1.9.3.1039.

- [https://github.com/Christbowel/CVE-2026-152070-152079-POC](https://github.com/Christbowel/CVE-2026-152070-152079-POC) :  ![starts](https://img.shields.io/github/stars/Christbowel/CVE-2026-152070-152079-POC.svg) ![forks](https://img.shields.io/github/forks/Christbowel/CVE-2026-152070-152079-POC.svg)


## CVE-2026-152070
 Local privilege escalation due to improper authorization in system log collection. The following products are affected: Acronis Backup plugin for cPanel & WHM (Linux) before build 1.9.3.1039.

- [https://github.com/Christbowel/CVE-2026-152070-152079-POC](https://github.com/Christbowel/CVE-2026-152070-152079-POC) :  ![starts](https://img.shields.io/github/stars/Christbowel/CVE-2026-152070-152079-POC.svg) ![forks](https://img.shields.io/github/forks/Christbowel/CVE-2026-152070-152079-POC.svg)


## CVE-2026-151754
 Improper neutralization of special elements used in an OS command in a mail log-related web endpoint in Barracuda Email Security Gateway builds before 9.4.0.033 allows unauthenticated remote attackers to execute operating-system commands with the privileges of the web service via causing crafted mail metadata to appear in a log processed by this endpoint. Exploitation requires the crafted log entry to be accepted and processed.

- [https://github.com/Orideum-Inc/VULDEC202026SCAN](https://github.com/Orideum-Inc/VULDEC202026SCAN) :  ![starts](https://img.shields.io/github/stars/Orideum-Inc/VULDEC202026SCAN.svg) ![forks](https://img.shields.io/github/forks/Orideum-Inc/VULDEC202026SCAN.svg)


## CVE-2026-151113
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/everythingBlackkk/CVE-2026-151113-POC](https://github.com/everythingBlackkk/CVE-2026-151113-POC) :  ![starts](https://img.shields.io/github/stars/everythingBlackkk/CVE-2026-151113-POC.svg) ![forks](https://img.shields.io/github/forks/everythingBlackkk/CVE-2026-151113-POC.svg)


## CVE-2026-150238
 @agent-infra/mcp-server-filesystem through 1.2.29, an MCP filesystem server in the archived ByteDance UI-TARS-desktop project, contains a path traversal vulnerability in validatePath() that allows MCP clients, including AI agents acting on a chat prompt, to read files outside the configured allowed directories through the read_file tool. The allowed-directory check compares the normalized requested path with String.prototype.startsWith() against each allowed directory without enforcing a path separator boundary, so a sibling directory whose name begins with an allowed directory's name passes validation. For example, with --allowed-directories /home/ubuntu/folder, a read_file request for /home/ubuntu/folder_backup/test_backup.txt, or the relative path folder_backup/test_backup.txt, returns the file contents, while paths outside the shared prefix such as /home/ubuntu/another_folder are correctly denied.

- [https://github.com/ManoelVictorD/pasta-sem-fuga-mcp](https://github.com/ManoelVictorD/pasta-sem-fuga-mcp) :  ![starts](https://img.shields.io/github/stars/ManoelVictorD/pasta-sem-fuga-mcp.svg) ![forks](https://img.shields.io/github/forks/ManoelVictorD/pasta-sem-fuga-mcp.svg)


## CVE-2026-146888
 A command injection vulnerability in the Audio, Web, and Video (AWV) conferencing component of Mitel MiCollab through 10.3 (10.3.0.18) could allow an unauthenticated remote attacker with prior knowledge of an active conference call identifier to execute arbitrary commands within the context of the system due to insufficient parameter sanitization. A successful exploit could allow the attacker to achieve remote code execution, with impacts to the confidentiality, integrity, and availability of the system. It was exploited in the wild in December 2026.

- [https://github.com/dinosn/CVE-2026-146888](https://github.com/dinosn/CVE-2026-146888) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-146888.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-146888.svg)


## CVE-2026-145930
Tsalolikhin independently reported it before and are credited below.

- [https://github.com/Cubiaa/CVE-2026-145930-go](https://github.com/Cubiaa/CVE-2026-145930-go) :  ![starts](https://img.shields.io/github/stars/Cubiaa/CVE-2026-145930-go.svg) ![forks](https://img.shields.io/github/forks/Cubiaa/CVE-2026-145930-go.svg)


## CVE-2026-143945
 A use-after-free in the JSON parser of V8, the JavaScript engine bundled with Node.js, lets malformed input corrupt process memory. When JSON.parse() rejects certain deeply nested, malformed documents, the iterative parser in JsonParser::ParseJsonValue() returns early from several syntax error paths without unwinding its continuation stack, so the per-level HandleScopes are closed out of order and a handle block that is still in use is released and later reused. The call throws a SyntaxError as expected, and catching it does not help, but the process keeps running with corrupted memory. A remote, unauthenticated attacker who can send JSON to an application, for example through a request body parsed with JSON.parse() or a framework JSON body parser, can crash the process and, as demonstrated to the project, execute arbitrary code. This vulnerability affects Node.js 26.x.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-143466
c26c192c3d48 ("udp: properly deal with xfrm encap and ADDRFORM").

- [https://github.com/FuckYourAndroid/CVE-2026-143466](https://github.com/FuckYourAndroid/CVE-2026-143466) :  ![starts](https://img.shields.io/github/stars/FuckYourAndroid/CVE-2026-143466.svg) ![forks](https://img.shields.io/github/forks/FuckYourAndroid/CVE-2026-143466.svg)
- [https://github.com/mingyu0401/CVE-2026-143466-6.12.81](https://github.com/mingyu0401/CVE-2026-143466-6.12.81) :  ![starts](https://img.shields.io/github/stars/mingyu0401/CVE-2026-143466-6.12.81.svg) ![forks](https://img.shields.io/github/forks/mingyu0401/CVE-2026-143466-6.12.81.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/mingyu0401/CVE-2026-143204-WinPad](https://github.com/mingyu0401/CVE-2026-143204-WinPad) :  ![starts](https://img.shields.io/github/stars/mingyu0401/CVE-2026-143204-WinPad.svg) ![forks](https://img.shields.io/github/forks/mingyu0401/CVE-2026-143204-WinPad.svg)
- [https://github.com/FuckYourAndroid/CVE-2026-143204](https://github.com/FuckYourAndroid/CVE-2026-143204) :  ![starts](https://img.shields.io/github/stars/FuckYourAndroid/CVE-2026-143204.svg) ![forks](https://img.shields.io/github/forks/FuckYourAndroid/CVE-2026-143204.svg)


## CVE-2026-143147
use the corrected accounting.

- [https://github.com/tsalulsatou/CVE-2026-143147-PoC-pagecache](https://github.com/tsalulsatou/CVE-2026-143147-PoC-pagecache) :  ![starts](https://img.shields.io/github/stars/tsalulsatou/CVE-2026-143147-PoC-pagecache.svg) ![forks](https://img.shields.io/github/forks/tsalulsatou/CVE-2026-143147-PoC-pagecache.svg)
- [https://github.com/tsalulsatou/CVE-2026-143147-PoC-SMAP-OFF-2](https://github.com/tsalulsatou/CVE-2026-143147-PoC-SMAP-OFF-2) :  ![starts](https://img.shields.io/github/stars/tsalulsatou/CVE-2026-143147-PoC-SMAP-OFF-2.svg) ![forks](https://img.shields.io/github/forks/tsalulsatou/CVE-2026-143147-PoC-SMAP-OFF-2.svg)
- [https://github.com/tsalulsatou/CVE-2026-143147-PoC-SMAP-OFF-1](https://github.com/tsalulsatou/CVE-2026-143147-PoC-SMAP-OFF-1) :  ![starts](https://img.shields.io/github/stars/tsalulsatou/CVE-2026-143147-PoC-SMAP-OFF-1.svg) ![forks](https://img.shields.io/github/forks/tsalulsatou/CVE-2026-143147-PoC-SMAP-OFF-1.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/cicinauramaya/NemesIIS-Mitigation](https://github.com/cicinauramaya/NemesIIS-Mitigation) :  ![starts](https://img.shields.io/github/stars/cicinauramaya/NemesIIS-Mitigation.svg) ![forks](https://img.shields.io/github/forks/cicinauramaya/NemesIIS-Mitigation.svg)


## CVE-2026-136858
 In JetBrains TeamCity before 2026.3, 2026.2.3, 2026.1.7 authentication bypass during agent registration allowed takeover of authorized build agents

- [https://github.com/pr0metheusunbound/teamcity-agent-check](https://github.com/pr0metheusunbound/teamcity-agent-check) :  ![starts](https://img.shields.io/github/stars/pr0metheusunbound/teamcity-agent-check.svg) ![forks](https://img.shields.io/github/forks/pr0metheusunbound/teamcity-agent-check.svg)


## CVE-2026-133146
 An improper validation vulnerability exists within default, unhardened self-hosted platform deployments of PingAM (including deployments where PingIDM is configured for user management, as well as ForgeOps deployments) when self-service registration journeys are exposed in the top-level realm. Under these conditions, an attacker can register a username that collides with a reserved identity to gain temporary, unintended elevated access.

- [https://github.com/foxcornlab/pingam-scanner](https://github.com/foxcornlab/pingam-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/pingam-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/pingam-scanner.svg)


## CVE-2026-127227
 A flaw was found in Keycloak. When completing an identity provider broker login flow, Keycloak records that the flow was finished in the authentication session without tracking which user completed it. A remote attacker with a valid brokered account can manipulate the active user in the session to bypass authentication, allowing them to log in as any local user—including realm administrators—without requiring the victim's password or multi-factor authentication (MFA).

- [https://github.com/BlackHatExploitation/CVE-2026-127227](https://github.com/BlackHatExploitation/CVE-2026-127227) :  ![starts](https://img.shields.io/github/stars/BlackHatExploitation/CVE-2026-127227.svg) ![forks](https://img.shields.io/github/forks/BlackHatExploitation/CVE-2026-127227.svg)


## CVE-2026-125812
 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') vulnerability in WP Media WP Rocket wp-rocket allows Path Traversal.This issue affects WP Rocket: from n/a before 3.24.2.

- [https://github.com/alsoftspoken/CVE-2026-125812](https://github.com/alsoftspoken/CVE-2026-125812) :  ![starts](https://img.shields.io/github/stars/alsoftspoken/CVE-2026-125812.svg) ![forks](https://img.shields.io/github/forks/alsoftspoken/CVE-2026-125812.svg)


## CVE-2026-120017
 SAP NetWeaver AS ABAP and ABAP Platform does not perform sufficient verification of incoming authentication assertions under certain configurations. An unauthenticated attacker could submit specially crafted data to bypass authentication and impersonate arbitrary users, including privileged accounts. Successful exploitation could cause a full system compromise, with the impact potentially extending to connected components and systems beyond the affected system. This results in a high impact on confidentiality, integrity, and availability of the application.

- [https://github.com/helixml/sap-saml-ebpf-shield](https://github.com/helixml/sap-saml-ebpf-shield) :  ![starts](https://img.shields.io/github/stars/helixml/sap-saml-ebpf-shield.svg) ![forks](https://img.shields.io/github/forks/helixml/sap-saml-ebpf-shield.svg)


## CVE-2026-114461
 A flaw was found in the WebAuthn Passwordless Authenticator component of Keycloak, which provides secure, password-free login capabilities. The issue occurs when the system fails to verify if a user identity is already set before accepting a new username during the authentication process. This allows an attacker to silently swap their identity for a victim's identity, leading to a complete account takeover without needing the victim's credentials.

- [https://github.com/shinyColumn/CVE-2026-114461](https://github.com/shinyColumn/CVE-2026-114461) :  ![starts](https://img.shields.io/github/stars/shinyColumn/CVE-2026-114461.svg) ![forks](https://img.shields.io/github/forks/shinyColumn/CVE-2026-114461.svg)


## CVE-2026-109619
 PHP has various global state that temporarily points into request memory. In some scenarios, global state may not be correctly reset, or may be repopulated after being reset. The global state may then refer to request memory even after it has been freed. Subsequent requests may read or branch on this stale state before it is fully initialized. Multiple strategies can trigger this condition and produce remote code execution (RCE).

- [https://github.com/fleajion/PHP2shell-Labs](https://github.com/fleajion/PHP2shell-Labs) :  ![starts](https://img.shields.io/github/stars/fleajion/PHP2shell-Labs.svg) ![forks](https://img.shields.io/github/forks/fleajion/PHP2shell-Labs.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/cicinauramaya/NemesIIS-Mitigation](https://github.com/cicinauramaya/NemesIIS-Mitigation) :  ![starts](https://img.shields.io/github/stars/cicinauramaya/NemesIIS-Mitigation.svg) ![forks](https://img.shields.io/github/forks/cicinauramaya/NemesIIS-Mitigation.svg)
- [https://github.com/um3b0shi/CVE-2026-105519](https://github.com/um3b0shi/CVE-2026-105519) :  ![starts](https://img.shields.io/github/stars/um3b0shi/CVE-2026-105519.svg) ![forks](https://img.shields.io/github/forks/um3b0shi/CVE-2026-105519.svg)
- [https://github.com/Orideum-Inc/VULDEC202026SCAN](https://github.com/Orideum-Inc/VULDEC202026SCAN) :  ![starts](https://img.shields.io/github/stars/Orideum-Inc/VULDEC202026SCAN.svg) ![forks](https://img.shields.io/github/forks/Orideum-Inc/VULDEC202026SCAN.svg)


## CVE-2026-103091
 Missing Authorization (CWE-862) and Initialization of a Resource with an Insecure Default (CWE-1188) in the MCP proxy (HandleStreamPassThrough in mcp_service.go) and OIDC registration flow (GET /info and POST /register in internal/controlplane/server.go) in Google OSS Agent Mesh (SAM) versions 0.1.0-alpha.1 through 0.1.0-alpha.8 allow a remote attacker to self-enroll into the mesh and invoke arbitrary tools across all connected MCP backend nodes. Because GET /info publicly discloses OIDC configuration, POST /register auto-enrolls any valid OIDC token holder without claim filtering or ban checks, and the default policy binds sam:system:authenticated to wildcard services and targets, an attacker can obtain a mesh credential with full read, write, and execution access on backend services. Users should upgrade to version 0.1.0-alpha.9 or later, which enforces a fail-closed default policy, explicit policy-binding requirements on enrollment, and ban checks.

- [https://github.com/Oviainc/sam-mcp-check-ovia-inc](https://github.com/Oviainc/sam-mcp-check-ovia-inc) :  ![starts](https://img.shields.io/github/stars/Oviainc/sam-mcp-check-ovia-inc.svg) ![forks](https://img.shields.io/github/forks/Oviainc/sam-mcp-check-ovia-inc.svg)


## CVE-2026-102503
 Missing Authentication for Critical Function (CWE-306) and Missing Authorization (CWE-862) in the /libp2p-http ingress server (StartIngressServer in cmd/sam-node/node.go) in Google OSS Agent Mesh (SAM) versions 0.1.0-alpha.1 through 0.1.0-alpha.2 allow an unauthenticated remote libp2p peer to bypass Biscuit capability policy enforcement and invoke arbitrary registered backend services (including command/stdio-backed MCP servers, A2A, and inference endpoints). While the MCP protocol stream handler enforces WithBiscuitAuth and Authorize checks, the parallel /libp2p-http ingress routes requests directly to backend service handlers without verifying a Biscuit token or mesh enrollment. Users should upgrade to version 0.1.0-alpha.3 or later.

- [https://github.com/Oviainc/sam-mcp-check-ovia-inc](https://github.com/Oviainc/sam-mcp-check-ovia-inc) :  ![starts](https://img.shields.io/github/stars/Oviainc/sam-mcp-check-ovia-inc.svg) ![forks](https://img.shields.io/github/forks/Oviainc/sam-mcp-check-ovia-inc.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/shunyungwang/Root-My-Lenovo-TB375FC](https://github.com/shunyungwang/Root-My-Lenovo-TB375FC) :  ![starts](https://img.shields.io/github/stars/shunyungwang/Root-My-Lenovo-TB375FC.svg) ![forks](https://img.shields.io/github/forks/shunyungwang/Root-My-Lenovo-TB375FC.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/Yukaneko520/RootMyZ9Turbo](https://github.com/Yukaneko520/RootMyZ9Turbo) :  ![starts](https://img.shields.io/github/stars/Yukaneko520/RootMyZ9Turbo.svg) ![forks](https://img.shields.io/github/forks/Yukaneko520/RootMyZ9Turbo.svg)


## CVE-2026-98432
will be addressed in a separate patch.

- [https://github.com/cyberpanda/CVE-2026-98432-checker](https://github.com/cyberpanda/CVE-2026-98432-checker) :  ![starts](https://img.shields.io/github/stars/cyberpanda/CVE-2026-98432-checker.svg) ![forks](https://img.shields.io/github/forks/cyberpanda/CVE-2026-98432-checker.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/shunyungwang/Root-My-Lenovo-TB375FC](https://github.com/shunyungwang/Root-My-Lenovo-TB375FC) :  ![starts](https://img.shields.io/github/stars/shunyungwang/Root-My-Lenovo-TB375FC.svg) ![forks](https://img.shields.io/github/forks/shunyungwang/Root-My-Lenovo-TB375FC.svg)


## CVE-2026-98232
require the five bytes needed to access the CDL field.

- [https://github.com/donxud/USB2Shell-CVE-2026-98232-Defensive-Playbook](https://github.com/donxud/USB2Shell-CVE-2026-98232-Defensive-Playbook) :  ![starts](https://img.shields.io/github/stars/donxud/USB2Shell-CVE-2026-98232-Defensive-Playbook.svg) ![forks](https://img.shields.io/github/forks/donxud/USB2Shell-CVE-2026-98232-Defensive-Playbook.svg)


## CVE-2026-79724
 IBM Langflow OSS 1.0.0 through 1.11.5 could allow a remote attacker to execute arbitrary OS commands due to improper neutralization of special elements used in an OS command.

- [https://github.com/zenniskayy2k4/CVE-2026-79724](https://github.com/zenniskayy2k4/CVE-2026-79724) :  ![starts](https://img.shields.io/github/stars/zenniskayy2k4/CVE-2026-79724.svg) ![forks](https://img.shields.io/github/forks/zenniskayy2k4/CVE-2026-79724.svg)


## CVE-2026-75127
 mx-space mx-core before 15.2.0 contains a server-side request forgery vulnerability in the isPrivateIpv6() check of the shared outbound URL guard in apps/core/src/processors/agent-browser/url-guard.ts that allows unauthenticated attackers to reach loopback, private network, and cloud metadata services. The check only recognizes IPv4-mapped IPv6 addresses in dotted-decimal form, so a URL whose host is a hex-compressed IPv4-mapped IPv6 literal such as [::ffff:7f00:1] passes validation. Attackers can send such a URL to GET /api/v3/enrichment/resolve with a spoofed Origin or Referer header and read the Open Graph metadata of internal HTML responses reflected back by the server; the same guard protects other outbound fetchers, including link avatar auditing and markdown image metadata retrieval.

- [https://github.com/IlhomjonR/CVE-2026-75127](https://github.com/IlhomjonR/CVE-2026-75127) :  ![starts](https://img.shields.io/github/stars/IlhomjonR/CVE-2026-75127.svg) ![forks](https://img.shields.io/github/forks/IlhomjonR/CVE-2026-75127.svg)


## CVE-2026-67601
 Rotor CMS before 14.9.0 contains a server-side request forgery vulnerability in the resolveImage method of AjaxController that allows authenticated users with the lowest user role to make the server issue arbitrary outbound requests by supplying a crafted url parameter to the /ajax/resolve-image endpoint. Attackers can target loopback, private network, or cloud metadata addresses, since the url is validated only syntactically and redirects are followed without re-validation, and read the og:image meta content of the fetched internal response from the JSON reply.

- [https://github.com/IlhomjonR/CVE-2026-67601](https://github.com/IlhomjonR/CVE-2026-67601) :  ![starts](https://img.shields.io/github/stars/IlhomjonR/CVE-2026-67601.svg) ![forks](https://img.shields.io/github/forks/IlhomjonR/CVE-2026-67601.svg)


## CVE-2026-54121
 Improper authorization in Active Directory Certificate Services (AD CS) allows an authorized attacker to elevate privileges over a network.

- [https://github.com/araizcorp/CVE-2026-54121-MORRIGAN-ADCS](https://github.com/araizcorp/CVE-2026-54121-MORRIGAN-ADCS) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-54121-MORRIGAN-ADCS.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-54121-MORRIGAN-ADCS.svg)


## CVE-2026-45033
 GitHub Copilot CLI brings AI-powered coding assistance directly to your command line. Prior to 1.0.43, a  security vulnerability has been identified in GitHub Copilot CLI where a malicious bare git repository nested inside a project directory can achieve arbitrary code execution when the agent performs git operations. By exploiting git's automatic bare repository discovery during directory traversal, an attacker can set core.fsmonitor or other executable config keys to run arbitrary commands without user awareness or approval. The vulnerability arises because git's core.fsmonitor config key (and 15+ similar keys such as core.hookspath, diff.external, merge.tool, etc.) can specify arbitrary shell commands that git will execute as part of normal operations like status, diff, or rev-parse. This vulnerability is fixed in 1.0.43.

- [https://github.com/toshicloud/safe-git](https://github.com/toshicloud/safe-git) :  ![starts](https://img.shields.io/github/stars/toshicloud/safe-git.svg) ![forks](https://img.shields.io/github/forks/toshicloud/safe-git.svg)


## CVE-2026-23744
 MCPJam inspector is the local-first development platform for MCP servers. Versions 1.4.2 and earlier are vulnerable to remote code execution (RCE) vulnerability, which allows an attacker to send a crafted HTTP request that triggers the installation of an MCP server, leading to RCE. Since MCPJam inspector by default listens on 0.0.0.0 instead of 127.0.0.1, an attacker can trigger the RCE remotely via a simple HTTP request. Version 1.4.3 contains a patch.

- [https://github.com/dua2z3rr/CVE-2026-23744-PoC](https://github.com/dua2z3rr/CVE-2026-23744-PoC) :  ![starts](https://img.shields.io/github/stars/dua2z3rr/CVE-2026-23744-PoC.svg) ![forks](https://img.shields.io/github/forks/dua2z3rr/CVE-2026-23744-PoC.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/MorphingYU/CVE-2026-109619](https://github.com/MorphingYU/CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/MorphingYU/CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/MorphingYU/CVE-2026-109619.svg)


## CVE-2026-5747
To remediate this, users should upgrade to Firecracker 1.14.4 or 1.15.1 and later.

- [https://github.com/qyz-pi/cve-2026-5747-arm64](https://github.com/qyz-pi/cve-2026-5747-arm64) :  ![starts](https://img.shields.io/github/stars/qyz-pi/cve-2026-5747-arm64.svg) ![forks](https://img.shields.io/github/forks/qyz-pi/cve-2026-5747-arm64.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/raikoit/CVE-2026-142748-nemesiis-check](https://github.com/raikoit/CVE-2026-142748-nemesiis-check) :  ![starts](https://img.shields.io/github/stars/raikoit/CVE-2026-142748-nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/CVE-2026-142748-nemesiis-check.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619](https://github.com/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions.svg)


## CVE-2025-55680
 Time-of-check time-of-use (toctou) race condition in Windows Cloud Files Mini Filter Driver allows an authorized attacker to elevate privileges locally.

- [https://github.com/y637F9QQ2x/ioctl-amm-pairing](https://github.com/y637F9QQ2x/ioctl-amm-pairing) :  ![starts](https://img.shields.io/github/stars/y637F9QQ2x/ioctl-amm-pairing.svg) ![forks](https://img.shields.io/github/forks/y637F9QQ2x/ioctl-amm-pairing.svg)
- [https://github.com/y637F9QQ2x/double-fetch-userbuffer](https://github.com/y637F9QQ2x/double-fetch-userbuffer) :  ![starts](https://img.shields.io/github/stars/y637F9QQ2x/double-fetch-userbuffer.svg) ![forks](https://img.shields.io/github/forks/y637F9QQ2x/double-fetch-userbuffer.svg)


## CVE-2025-55182
 A pre-authentication remote code execution vulnerability exists in React Server Components versions 19.0.0, 19.1.0, 19.1.1, and 19.2.0 including the following packages: react-server-dom-parcel, react-server-dom-turbopack, and react-server-dom-webpack. The vulnerable code unsafely deserializes payloads from HTTP requests to Server Function endpoints.

- [https://github.com/MuhammadWaseem29/React2Shell_Rce-cve-2025-55182](https://github.com/MuhammadWaseem29/React2Shell_Rce-cve-2025-55182) :  ![starts](https://img.shields.io/github/stars/MuhammadWaseem29/React2Shell_Rce-cve-2025-55182.svg) ![forks](https://img.shields.io/github/forks/MuhammadWaseem29/React2Shell_Rce-cve-2025-55182.svg)


## CVE-2025-48572
 In multiple locations, there is a possible way to launch activities from the background due to a permissions bypass. This could lead to local escalation of privilege with no additional execution privileges needed. User interaction is not needed for exploitation.

- [https://github.com/StevenCCCCC/CVE-2025-48572-vulnerability-exp](https://github.com/StevenCCCCC/CVE-2025-48572-vulnerability-exp) :  ![starts](https://img.shields.io/github/stars/StevenCCCCC/CVE-2025-48572-vulnerability-exp.svg) ![forks](https://img.shields.io/github/forks/StevenCCCCC/CVE-2025-48572-vulnerability-exp.svg)


## CVE-2025-32432
 Craft is a flexible, user-friendly CMS for creating custom digital experiences on the web and beyond. Starting from version 3.0.0-RC1 to before 3.9.15, 4.0.0-RC1 to before 4.14.15, and 5.0.0-RC1 to before 5.6.17, Craft is vulnerable to remote code execution. This is a high-impact, low-complexity attack vector. This issue has been patched in versions 3.9.15, 4.14.15, and 5.6.17, and is an additional fix for CVE-2023-41892.

- [https://github.com/batj44/CVE-2025-32432-CraftCMS-5.6.16](https://github.com/batj44/CVE-2025-32432-CraftCMS-5.6.16) :  ![starts](https://img.shields.io/github/stars/batj44/CVE-2025-32432-CraftCMS-5.6.16.svg) ![forks](https://img.shields.io/github/forks/batj44/CVE-2025-32432-CraftCMS-5.6.16.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-5518
This issue affects BILGER: before 2.4.6.

- [https://github.com/xkillbit/cve-2025-55182-scanner](https://github.com/xkillbit/cve-2025-55182-scanner) :  ![starts](https://img.shields.io/github/stars/xkillbit/cve-2025-55182-scanner.svg) ![forks](https://img.shields.io/github/forks/xkillbit/cve-2025-55182-scanner.svg)


## CVE-2025-2992
 A vulnerability classified as critical was found in Tenda FH1202 1.2.0.14(408). Affected by this vulnerability is an unknown functionality of the file /goform/AdvSetWrlsafeset of the component Web Management Interface. The manipulation leads to improper access controls. The attack can be launched remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/adjscent/vulnerable-nextjs-14-CVE-2025-29927](https://github.com/adjscent/vulnerable-nextjs-14-CVE-2025-29927) :  ![starts](https://img.shields.io/github/stars/adjscent/vulnerable-nextjs-14-CVE-2025-29927.svg) ![forks](https://img.shields.io/github/forks/adjscent/vulnerable-nextjs-14-CVE-2025-29927.svg)


## CVE-2024-42483
 ESP-NOW Component provides a connectionless Wi-Fi communication protocol. An replay attacks vulnerability was discovered in the implementation of the ESP-NOW because the caches is not differentiated by message types, it is a single, shared resource for all kinds of messages, whether they are broadcast or unicast, and regardless of whether they are ciphertext or plaintext. This can result an attacker to clear the cache of its legitimate entries, there by creating an opportunity to re-inject previously captured packets. This vulnerability is fixed in 2.5.2.

- [https://github.com/KLOIDx0/ESP-NOW-Cache-Flood-Attack-and-Defense-](https://github.com/KLOIDx0/ESP-NOW-Cache-Flood-Attack-and-Defense-) :  ![starts](https://img.shields.io/github/stars/KLOIDx0/ESP-NOW-Cache-Flood-Attack-and-Defense-.svg) ![forks](https://img.shields.io/github/forks/KLOIDx0/ESP-NOW-Cache-Flood-Attack-and-Defense-.svg)


## CVE-2022-30216
 Windows Server Service Tampering Vulnerability

- [https://github.com/y637F9QQ2x/rpc-opnum-range-gap](https://github.com/y637F9QQ2x/rpc-opnum-range-gap) :  ![starts](https://img.shields.io/github/stars/y637F9QQ2x/rpc-opnum-range-gap.svg) ![forks](https://img.shields.io/github/forks/y637F9QQ2x/rpc-opnum-range-gap.svg)


## CVE-2021-42287
 Active Directory Domain Services Elevation of Privilege Vulnerability

- [https://github.com/araizcorp/CVE-2021-42278-CVE-2021-42287-FROSTPAC](https://github.com/araizcorp/CVE-2021-42278-CVE-2021-42287-FROSTPAC) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2021-42278-CVE-2021-42287-FROSTPAC.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2021-42278-CVE-2021-42287-FROSTPAC.svg)


## CVE-2021-42278
 Active Directory Domain Services Elevation of Privilege Vulnerability

- [https://github.com/araizcorp/CVE-2021-42278-CVE-2021-42287-FROSTPAC](https://github.com/araizcorp/CVE-2021-42278-CVE-2021-42287-FROSTPAC) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2021-42278-CVE-2021-42287-FROSTPAC.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2021-42278-CVE-2021-42287-FROSTPAC.svg)


## CVE-2021-1905
 Possible use after free due to improper handling of memory mapping of multiple processes simultaneously. in Snapdragon Auto, Snapdragon Compute, Snapdragon Connectivity, Snapdragon Consumer IOT, Snapdragon Industrial IOT, Snapdragon Mobile, Snapdragon Voice & Music, Snapdragon Wearables

- [https://github.com/kaislate/lg-g7-thinq-root](https://github.com/kaislate/lg-g7-thinq-root) :  ![starts](https://img.shields.io/github/stars/kaislate/lg-g7-thinq-root.svg) ![forks](https://img.shields.io/github/forks/kaislate/lg-g7-thinq-root.svg)


## CVE-2020-17136
 Windows Cloud Files Mini Filter Driver Elevation of Privilege Vulnerability

- [https://github.com/y637F9QQ2x/minifilter-forced-access](https://github.com/y637F9QQ2x/minifilter-forced-access) :  ![starts](https://img.shields.io/github/stars/y637F9QQ2x/minifilter-forced-access.svg) ![forks](https://img.shields.io/github/forks/y637F9QQ2x/minifilter-forced-access.svg)


## CVE-2019-13627
 It was discovered that there was a ECDSA timing attack in the libgcrypt20 cryptographic library. Version affected: 1.8.4-5, 1.7.6-2+deb9u3, and 1.6.3-2+deb8u4. Versions fixed: 1.8.5-2 and 1.6.3-2+deb8u7.

- [https://github.com/adilalperenciftci/libgcrypt-minerva-p256](https://github.com/adilalperenciftci/libgcrypt-minerva-p256) :  ![starts](https://img.shields.io/github/stars/adilalperenciftci/libgcrypt-minerva-p256.svg) ![forks](https://img.shields.io/github/forks/adilalperenciftci/libgcrypt-minerva-p256.svg)


## CVE-2019-2215
 A use-after-free in binder.c allows an elevation of privilege from an application to the Linux Kernel. No user interaction is required to exploit this vulnerability, however exploitation does require either the installation of a malicious local application or a separate vulnerability in a network facing application.Product: AndroidAndroid ID: A-141720095

- [https://github.com/lyzyyds66/mi-max2-cve-2019-2215](https://github.com/lyzyyds66/mi-max2-cve-2019-2215) :  ![starts](https://img.shields.io/github/stars/lyzyyds66/mi-max2-cve-2019-2215.svg) ![forks](https://img.shields.io/github/forks/lyzyyds66/mi-max2-cve-2019-2215.svg)
- [https://github.com/cnwc/lg-g6-h870s-temp-root](https://github.com/cnwc/lg-g6-h870s-temp-root) :  ![starts](https://img.shields.io/github/stars/cnwc/lg-g6-h870s-temp-root.svg) ![forks](https://img.shields.io/github/forks/cnwc/lg-g6-h870s-temp-root.svg)


## CVE-2018-1002200
 plexus-archiver before 3.6.0 is vulnerable to directory traversal, allowing attackers to write to arbitrary files via a ../ (dot dot slash) in an archive entry that is mishandled during extraction. This vulnerability is also known as 'Zip-Slip'.

- [https://github.com/johnyProDev/CVE-2018-1002200-Essay](https://github.com/johnyProDev/CVE-2018-1002200-Essay) :  ![starts](https://img.shields.io/github/stars/johnyProDev/CVE-2018-1002200-Essay.svg) ![forks](https://img.shields.io/github/forks/johnyProDev/CVE-2018-1002200-Essay.svg)


## CVE-2018-8611
 An elevation of privilege vulnerability exists when the Windows kernel fails to properly handle objects in memory, aka "Windows Kernel Elevation of Privilege Vulnerability." This affects Windows 7, Windows Server 2012 R2, Windows RT 8.1, Windows Server 2008, Windows Server 2019, Windows Server 2012, Windows 8.1, Windows Server 2016, Windows Server 2008 R2, Windows 10, Windows 10 Servers.

- [https://github.com/0xNullShadow/CVE-2018-8611-PoC](https://github.com/0xNullShadow/CVE-2018-8611-PoC) :  ![starts](https://img.shields.io/github/stars/0xNullShadow/CVE-2018-8611-PoC.svg) ![forks](https://img.shields.io/github/forks/0xNullShadow/CVE-2018-8611-PoC.svg)

