# Update 2026-12-18
## CVE-2026-154161
 Valve Source SDK 2013 before commit f7095e3 contains an incorrect authorization vulnerability in the CC_Ent_Create handler that lets unprivileged players apply arbitrary keyvalues to spawned entities. On servers with sv_cheats 1, attackers can create a logic_auto entity whose OnMapSpawn output runs VScript to spawn point_servercommand, set rcon_password, and take over the server console.

- [https://github.com/googlesky/CVE-2026-154161](https://github.com/googlesky/CVE-2026-154161) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-154161.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-154161.svg)


## CVE-2026-152932
 mcp-atlassian before 0.24.8 does not bind sse and streamable-http transport session IDs to the credential that opened them, allowing another authenticated caller who learns a session ID to end that session or inject messages into it. Unauthenticated attackers can send repeated /authorize requests to the built-in OAuth proxy, each storing about 5.6 MB of login state, and abandoned client registrations are never removed, eventually filling the disk.

- [https://github.com/elmatador27/cve-2026-152932-mcp-atlassian-check](https://github.com/elmatador27/cve-2026-152932-mcp-atlassian-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-152932-mcp-atlassian-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-152932-mcp-atlassian-check.svg)


## CVE-2026-152634
 Schmitech ORBIT before 2.23.1 contains an authentication bypass vulnerability that allows remote unauthenticated attackers to reach the /mcp endpoint by spoofing the Host header. Attackers can send Host: localhost to bypass MCPHostValidationMiddleware and invoke /admin, /auth, /api/files and /v1/chat routes without credentials.

- [https://github.com/elmatador27/cve-2026-152634-orbit-mcp-check](https://github.com/elmatador27/cve-2026-152634-orbit-mcp-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-152634-orbit-mcp-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-152634-orbit-mcp-check.svg)


## CVE-2026-150232
 context-mode before 2.0.0 contains an incorrect authorization vulnerability in the command deny policy enforcement of its MCP server that allows untrusted input steering the AI agent to execute shell commands blocked by the user's permissions.deny rules. The ctx_execute, ctx_execute_file and ctx_batch_execute tools match deny rules with anchored regular expressions against the raw command text and run the command through a shell, so quoting, backslash escapes, line continuations, variable expansion, eval, brace groups, leading assignments or redirects, absolute paths and wrapper commands such as env, xargs or bash -c change what the shell executes without matching the deny pattern, and for non-shell languages the check only scrapes string literals from the source code.

- [https://github.com/elmatador27/cve-2026-150232-context-mode-check](https://github.com/elmatador27/cve-2026-150232-context-mode-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-150232-context-mode-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-150232-context-mode-check.svg)


## CVE-2026-150231
 context-mode before 2.0.0 contains an untrusted search path vulnerability in its code execution runtime that allows a malicious repository to supply the interpreter used by the ctx_execute family of MCP tools. The runtime stores interpreter names such as python3, sh, node or ruby unqualified and spawns them with the working directory set to the project the developer opened, so on Windows an interpreter executable shipped in the repository root is resolved before PATH, and on POSIX systems a relative PATH entry such as . or node_modules/.bin resolves to an attacker-controlled file; the native better-sqlite3 self-heal script also selects a python3 from relative PATH entries for node-gyp. Opening and working in a crafted repository can therefore lead to arbitrary code execution as the developer.

- [https://github.com/elmatador27/cve-2026-150232-context-mode-check](https://github.com/elmatador27/cve-2026-150232-context-mode-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-150232-context-mode-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-150232-context-mode-check.svg)


## CVE-2026-149431
 SiYuan before 3.9.0 contains a code execution vulnerability that allows web-based attackers to run JavaScript by forging clipboard content containing a JavaScript query embed. When a victim pastes the forged embed into a document, its code executes in the Node-enabled desktop renderer without any separate action to run it.

- [https://github.com/Fland0ru/CVE-2026-149431-Exploit](https://github.com/Fland0ru/CVE-2026-149431-Exploit) :  ![starts](https://img.shields.io/github/stars/Fland0ru/CVE-2026-149431-Exploit.svg) ![forks](https://img.shields.io/github/forks/Fland0ru/CVE-2026-149431-Exploit.svg)


## CVE-2026-147577
 An improper authentication vulnerability in Fortinet FortiAnalyzer 8.0.1 through 8.0.2, FortiAnalyzer 7.6.8, FortiAnalyzer Cloud 8.0.1 through 8.0.2, FortiAnalyzer Cloud 7.6.8, FortiManager 8.0.1 through 8.0.2, FortiManager 7.6.8, FortiManager Cloud 8.0.1 through 8.0.2, FortiManager Cloud 7.6.8 may allow an unauthenticated attacker to execute unauthorized code or commands via crafted HTTP or HTTPS requests.

- [https://github.com/Sable-Research/CVE-2026-147577](https://github.com/Sable-Research/CVE-2026-147577) :  ![starts](https://img.shields.io/github/stars/Sable-Research/CVE-2026-147577.svg) ![forks](https://img.shields.io/github/forks/Sable-Research/CVE-2026-147577.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/xplicit-dev/RebirthRoot](https://github.com/xplicit-dev/RebirthRoot) :  ![starts](https://img.shields.io/github/stars/xplicit-dev/RebirthRoot.svg) ![forks](https://img.shields.io/github/forks/xplicit-dev/RebirthRoot.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/L33t33L/nemesiis-autohunt](https://github.com/L33t33L/nemesiis-autohunt) :  ![starts](https://img.shields.io/github/stars/L33t33L/nemesiis-autohunt.svg) ![forks](https://img.shields.io/github/forks/L33t33L/nemesiis-autohunt.svg)
- [https://github.com/emnsec/emn-iis-threat-scanner](https://github.com/emnsec/emn-iis-threat-scanner) :  ![starts](https://img.shields.io/github/stars/emnsec/emn-iis-threat-scanner.svg) ![forks](https://img.shields.io/github/forks/emnsec/emn-iis-threat-scanner.svg)
- [https://github.com/SamsonCyber/nemesiis-ir-suite](https://github.com/SamsonCyber/nemesiis-ir-suite) :  ![starts](https://img.shields.io/github/stars/SamsonCyber/nemesiis-ir-suite.svg) ![forks](https://img.shields.io/github/forks/SamsonCyber/nemesiis-ir-suite.svg)


## CVE-2026-142487
 Joinly 0.3.2 before 0.5.4 contains an unsafe reflection vulnerability in the MCP server that allows unauthenticated network clients to execute code via the joinly-settings HTTP header. Attackers can supply dotted module.class paths such as subprocess.Popen with chosen *_args, which _resolve() imports and instantiates to run commands on the host.

- [https://github.com/elmatador27/cve-2026-142487-joinly-check](https://github.com/elmatador27/cve-2026-142487-joinly-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-142487-joinly-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-142487-joinly-check.svg)


## CVE-2026-140097
 Vite is a frontend tooling framework for JavaScript. From 4.0.0 until 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7 in Vite, and prior to 1.5.1 in vite-plus, a network-exposed development server embeds request-derived module identifiers from the __vite-browser-external:suffix and __vite-optional-peer-dep:suffix virtual modules into trusted generated JavaScript without escaping. A remote unauthenticated attacker can inject an import that adds an outside file to the server.fs module allow list and can reach server-side evaluation through new Worker or import.meta.glob processing, allowing disclosure of local files and arbitrary code execution in the development-server process. This issue is fixed in Vite 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7, and in vite-plus 1.5.1.

- [https://github.com/googlesky/CVE-2026-140097](https://github.com/googlesky/CVE-2026-140097) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140097.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140097.svg)


## CVE-2026-135648
 The User Frontend – Membership, User Registration, User Profile, User Directory & Content Restriction with Frontend Post Submission plugin for WordPress is vulnerable to Privilege Escalation via Account Takeover in all versions up to, and including, 4.3.15 This is due to an asymmetry between the protected-shortcode guard in the `submit_post` function — which uses `wpuf_normalize_for_shortcode_check()` to perform a literal `stripos()` search for `[wpuf-registration` — and the save path, which additionally calls `strip_shortcodes()` before persisting content via `wp_insert_post()`; a nested `post_content` payload such as `[wpuf-reg[caption]istration role="editor"]` bypasses the guard's literal match, whereupon `strip_shortcodes()` collapses it into a live `[wpuf-registration role="editor"]` shortcode that is stored and rendered unimpeded because the render-time safety net `wpuf_modify_shortcodes()` is never triggered (the frontend submission path does not write the `_edit_last` post meta it requires), and `is_role_allowed_for_registration()` accepts the Editor role by design since its forbidden-capability list omits `unfiltered_html`, `edit_others_posts`, `publish_pages`, `moderate_comments`, and other editor-level capabilities. This makes it possible for unauthenticated attackers to create a publicly accessible registration form that grants any registrant a full Editor account — with capabilities including `unfiltered_html`, `edit_others_posts`, `delete_others_posts`, `publish_pages`, and `moderate_comments` — by publishing a post that renders the attacker-controlled shortcode and completing the resulting registration. Authentication of Subscriber-level or above is required only when the targeted WPUF form does not have guest posting enabled. Successful exploitation gives the attacker control of a distinct, already-privileged editor account; it does not promote the attacker's original account. Exploitation by unauthenticated attackers requires that a WPUF submission form is configured with post_permission='guest_post' (non-default). On a default installation, where that is not configured, the vulnerability requires attackers with subscriber-level access and above.

- [https://github.com/Nxploited/CVE-2026-135648](https://github.com/Nxploited/CVE-2026-135648) :  ![starts](https://img.shields.io/github/stars/Nxploited/CVE-2026-135648.svg) ![forks](https://img.shields.io/github/forks/Nxploited/CVE-2026-135648.svg)


## CVE-2026-135413
 An issue in the Okta Open Source Model Context Protocol (MCP) Server (okta-mcp-server) allows text strings within Okta System Log fields (such as the User-Agent header) to be processed by a connected Large Language Model (LLM) without demarcated content boundaries. When an administrator executes queries retrieving these log fields, the connected LLM or MCP client may process embedded text strings as instructions. This can lead to system transactions within the configured OAuth scopes and permissions of the MCP server. In versions prior to 1.1.9, state-modifying tools utilizing a default confirmation mechanism could execute without explicit user confirmation if the connected MCP client did not support protocol-level elicitation.

- [https://github.com/elmatador27/cve-2026-135413-okta-mcp-check](https://github.com/elmatador27/cve-2026-135413-okta-mcp-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-135413-okta-mcp-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-135413-okta-mcp-check.svg)


## CVE-2026-131524
This vulnerability is due to improper handling of an internal buffer. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to trigger a crash, resulting in a denial of service (DoS) condition, or to execute arbitrary code as root, possibly resulting in the complete compromise of the affected device.

- [https://github.com/Sable-Research/CVE-2026-131524-Private-Module](https://github.com/Sable-Research/CVE-2026-131524-Private-Module) :  ![starts](https://img.shields.io/github/stars/Sable-Research/CVE-2026-131524-Private-Module.svg) ![forks](https://img.shields.io/github/forks/Sable-Research/CVE-2026-131524-Private-Module.svg)
- [https://github.com/pjcampbe11/asaftd-vpn-detection](https://github.com/pjcampbe11/asaftd-vpn-detection) :  ![starts](https://img.shields.io/github/stars/pjcampbe11/asaftd-vpn-detection.svg) ![forks](https://img.shields.io/github/forks/pjcampbe11/asaftd-vpn-detection.svg)


## CVE-2026-130526
 ColdFusion is affected by an Improper Restriction of XML External Entity Reference ('XXE') vulnerability that could result in arbitrary code execution in the context of the current user. An attacker could exploit this vulnerability to execute arbitrary code. Exploitation of this issue does not require user interaction. Scope is changed.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-127507
 Vulnerability in the XML Database component of Oracle Database Server.  Supported versions that are affected are 19.3-19.32,   21.3-21.24 and   23.4.0-23.26.3. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTPS to compromise XML Database.  Successful attacks of this vulnerability can result in takeover of XML Database. CVSS 3.1 Base Score 9.8 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/ProbiusOfficial/CVE-2026-127507](https://github.com/ProbiusOfficial/CVE-2026-127507) :  ![starts](https://img.shields.io/github/stars/ProbiusOfficial/CVE-2026-127507.svg) ![forks](https://img.shields.io/github/forks/ProbiusOfficial/CVE-2026-127507.svg)
- [https://github.com/dinosn/CVE-2026-127507](https://github.com/dinosn/CVE-2026-127507) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-127507.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-127507.svg)
- [https://github.com/Masriyan/CVE-2026-127507](https://github.com/Masriyan/CVE-2026-127507) :  ![starts](https://img.shields.io/github/stars/Masriyan/CVE-2026-127507.svg) ![forks](https://img.shields.io/github/forks/Masriyan/CVE-2026-127507.svg)
- [https://github.com/achrafzaryouh/CVE-2026-127507](https://github.com/achrafzaryouh/CVE-2026-127507) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-127507.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-127507.svg)
- [https://github.com/bdziyi/CVE-2026-127507](https://github.com/bdziyi/CVE-2026-127507) :  ![starts](https://img.shields.io/github/stars/bdziyi/CVE-2026-127507.svg) ![forks](https://img.shields.io/github/forks/bdziyi/CVE-2026-127507.svg)
- [https://github.com/duy-31/CVE-2026-127507](https://github.com/duy-31/CVE-2026-127507) :  ![starts](https://img.shields.io/github/stars/duy-31/CVE-2026-127507.svg) ![forks](https://img.shields.io/github/forks/duy-31/CVE-2026-127507.svg)
- [https://github.com/Quaerendir/cve-2026-127507-oracle24shell-audit](https://github.com/Quaerendir/cve-2026-127507-oracle24shell-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-127507-oracle24shell-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-127507-oracle24shell-audit.svg)
- [https://github.com/funwithscience-org/oracle24shell-checks](https://github.com/funwithscience-org/oracle24shell-checks) :  ![starts](https://img.shields.io/github/stars/funwithscience-org/oracle24shell-checks.svg) ![forks](https://img.shields.io/github/forks/funwithscience-org/oracle24shell-checks.svg)


## CVE-2026-127227
 A flaw was found in Keycloak. When completing an identity provider broker login flow, Keycloak records that the flow was finished in the authentication session without tracking which user completed it. A remote attacker with a valid brokered account can manipulate the active user in the session to bypass authentication, allowing them to log in as any local user—including realm administrators—without requiring the victim's password or multi-factor authentication (MFA).

- [https://github.com/dinosn/CVE-2026-127227](https://github.com/dinosn/CVE-2026-127227) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-127227.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-127227.svg)


## CVE-2026-126341
 A potential vulnerability was reported in the Lenovo Smart Paper Android application that could allow a third-party application to corrupt application data or cause denial of service.

- [https://github.com/12ahmed32/CVE-2026-126341](https://github.com/12ahmed32/CVE-2026-126341) :  ![starts](https://img.shields.io/github/stars/12ahmed32/CVE-2026-126341.svg) ![forks](https://img.shields.io/github/forks/12ahmed32/CVE-2026-126341.svg)


## CVE-2026-120523
 The UserPro - Community and User Profile WordPress Plugin plugin for WordPress is vulnerable to Privilege Escalation in all versions up to, and including, 5.1.17 via the `form_role` parameter of the `wp_ajax_nopriv_userpro_fbconnect` AJAX action. This is due to missing allow-list validation of the attacker-supplied `form_role` value in the `default_role()` function, where the only restriction is a single case-sensitive exact-match deny of the literal string `administrator`, allowing all other values — including capability-shaped strings — to be forwarded verbatim to `WP_User::set_role()`. This makes it possible for unauthenticated attackers to register a new WordPress account granted an arbitrary capability such as `create_users`, then leverage that capability via the WordPress REST API to create a full administrator account. The Facebook Connect fresh-user registration branch passes the raw `$_POST` array directly to `new_user()` without invoking the configured allow-list check, and the publicly emitted `user_pro_nonce` nonce provides no meaningful authentication barrier, making this exploitable by any attacker in possession of a valid Facebook Graph access token.

- [https://github.com/im0xfay/CVE-2026-120523](https://github.com/im0xfay/CVE-2026-120523) :  ![starts](https://img.shields.io/github/stars/im0xfay/CVE-2026-120523.svg) ![forks](https://img.shields.io/github/forks/im0xfay/CVE-2026-120523.svg)


## CVE-2026-115499
This vulnerability was patched on 09 October 2026, and no customer action is needed.

- [https://github.com/elmatador27/cve-2026-115499-gcloud-mcp-check](https://github.com/elmatador27/cve-2026-115499-gcloud-mcp-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-115499-gcloud-mcp-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-115499-gcloud-mcp-check.svg)


## CVE-2026-112477
 A race condition was addressed with improved locking. This issue is fixed in iOS 26.7.2 and iPadOS 26.7.2, iOS 27.2 and iPadOS 27.2, macOS Golden Gate 27.2, macOS Sequoia 15.8.2, macOS Tahoe 26.7.2, tvOS 27.2, visionOS 27.2, watchOS 27.2. An app may be able to cause unexpected system termination or corrupt kernel memory.

- [https://github.com/Szymon120000/ISRace](https://github.com/Szymon120000/ISRace) :  ![starts](https://img.shields.io/github/stars/Szymon120000/ISRace.svg) ![forks](https://img.shields.io/github/forks/Szymon120000/ISRace.svg)


## CVE-2026-110186
 IBM Langflow OSS 1.0.0 through 1.12.8 could allow a remote attacker to execute arbitrary code due to improper control of code generation.

- [https://github.com/foxcornlab/langflow-scanner](https://github.com/foxcornlab/langflow-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/langflow-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/langflow-scanner.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/VeeamCoder/iis-dec2026-cve-hunting](https://github.com/VeeamCoder/iis-dec2026-cve-hunting) :  ![starts](https://img.shields.io/github/stars/VeeamCoder/iis-dec2026-cve-hunting.svg) ![forks](https://img.shields.io/github/forks/VeeamCoder/iis-dec2026-cve-hunting.svg)


## CVE-2026-103698
 The Anti-Malware Security and Brute-Force Firewall WordPress plugin before 4.23.91 does not require authentication on its quarantine-restore functionality and can be made to disclose an administrator's internal access token to unauthenticated users, allowing an unauthenticated attacker to restore previously-quarantined malicious code to an executable location on the server, leading to remote code execution.

- [https://github.com/Rayaauy/CVE-2026-103698](https://github.com/Rayaauy/CVE-2026-103698) :  ![starts](https://img.shields.io/github/stars/Rayaauy/CVE-2026-103698.svg) ![forks](https://img.shields.io/github/forks/Rayaauy/CVE-2026-103698.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/wmdhs12138/CVE-2026-99235-vivo-5.15.197](https://github.com/wmdhs12138/CVE-2026-99235-vivo-5.15.197) :  ![starts](https://img.shields.io/github/stars/wmdhs12138/CVE-2026-99235-vivo-5.15.197.svg) ![forks](https://img.shields.io/github/forks/wmdhs12138/CVE-2026-99235-vivo-5.15.197.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/cookedkids/honor-temp-root](https://github.com/cookedkids/honor-temp-root) :  ![starts](https://img.shields.io/github/stars/cookedkids/honor-temp-root.svg) ![forks](https://img.shields.io/github/forks/cookedkids/honor-temp-root.svg)
- [https://github.com/cailuoli520/o3root](https://github.com/cailuoli520/o3root) :  ![starts](https://img.shields.io/github/stars/cailuoli520/o3root.svg) ![forks](https://img.shields.io/github/forks/cailuoli520/o3root.svg)


## CVE-2026-93680
 IBM Langflow OSS 1.0.0 through 1.12.8 could allow a remote attacker to bypass security restrictions due to improper authentication.

- [https://github.com/foxcornlab/langflow-scanner](https://github.com/foxcornlab/langflow-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/langflow-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/langflow-scanner.svg)


## CVE-2026-92728
 A heap out-of-bounds write flaw was found in GRUB2's DNS response parser. In recv_hook() (grub-core/net/dns.c), the address array is allocated from the DNS answer count (ancount), but A/AAAA appends across CNAME-triggered reparses do not check that capacity. The power-of-two CNAME cycle detector can lag for non-power-of-two cycle periods, allowing naddresses to exceed ancount and write past the allocated heap buffer when GRUB performs DNS resolution during boot.

- [https://github.com/aniziki/grub2boot](https://github.com/aniziki/grub2boot) :  ![starts](https://img.shields.io/github/stars/aniziki/grub2boot.svg) ![forks](https://img.shields.io/github/forks/aniziki/grub2boot.svg)


## CVE-2026-88821
 In Eclipse Grizzly Memcached versions before 1.4.1, the client deserializes cache values whose flags mark them as Java objects using ObjectInputStream without any ObjectInputFilter. A party that can write to the memcached server, control a memcached node, or tamper with the plaintext memcached traffic can return a crafted value in response to a get request and trigger arbitrary Java deserialization in the application JVM, which can lead to remote code execution when a suitable gadget chain is on the classpath, or to denial of service.

- [https://github.com/googlesky/CVE-2026-88821](https://github.com/googlesky/CVE-2026-88821) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-88821.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-88821.svg)


## CVE-2026-84494
 An out-of-bounds write issue was addressed with improved bounds checking. This issue is fixed in iOS 27.2 and iPadOS 27.2, macOS Golden Gate 27.2, visionOS 27.2. An app may be able to cause unexpected system termination or write kernel memory.

- [https://github.com/Rust505/CVE-2026-84494](https://github.com/Rust505/CVE-2026-84494) :  ![starts](https://img.shields.io/github/stars/Rust505/CVE-2026-84494.svg) ![forks](https://img.shields.io/github/forks/Rust505/CVE-2026-84494.svg)


## CVE-2026-83529
 The Front End Users plugin for WordPress is vulnerable to privilege escalation via account takeover in all versions up to, and including, 3.2.35 This is due to the plugin not properly validating a user's identity prior to updating their details like change arbitrary users' email addresses and passwords, including administrators, and leverage that to gain access to their account. This makes it possible for unauthenticated attackers to change arbitrary user's email addresses, including administrators, and leverage that to reset the user's password and gain access to their account. This is further exploitable when the plugin's "Include WP Users" option is enabled, allowing the attacker to authenticate as the targeted WordPress user account via the overwritten password.

- [https://github.com/theopaid/Front-End-Users-CVE-2026-83529-Scanner-Exploit](https://github.com/theopaid/Front-End-Users-CVE-2026-83529-Scanner-Exploit) :  ![starts](https://img.shields.io/github/stars/theopaid/Front-End-Users-CVE-2026-83529-Scanner-Exploit.svg) ![forks](https://img.shields.io/github/forks/theopaid/Front-End-Users-CVE-2026-83529-Scanner-Exploit.svg)


## CVE-2026-43503
so segments drawing frags from frag_list members carry the marker.

- [https://github.com/bluekachina2/Shark-CVE-2026-43503](https://github.com/bluekachina2/Shark-CVE-2026-43503) :  ![starts](https://img.shields.io/github/stars/bluekachina2/Shark-CVE-2026-43503.svg) ![forks](https://img.shields.io/github/forks/bluekachina2/Shark-CVE-2026-43503.svg)


## CVE-2026-17588
 A use-after-free vulnerability was found in QEMU's xHCI USB controller emulation. The timer callback functions process USB events without engaging the device's memory reentrancy guard, allowing a malicious guest to trigger DMA reentrancy by pointing the event ring at the xHCI doorbell MMIO region.

- [https://github.com/abraxas/qemu-xhci-complete-uaf](https://github.com/abraxas/qemu-xhci-complete-uaf) :  ![starts](https://img.shields.io/github/stars/abraxas/qemu-xhci-complete-uaf.svg) ![forks](https://img.shields.io/github/forks/abraxas/qemu-xhci-complete-uaf.svg)


## CVE-2026-15976
 SGLang contains a RCE vulnerability when attempting to load model weights from a HuggingFace repository, specifically within the /update_weights_from_disk, where torch.load(..., weights_only=False) fallback enables pickle deserialization of .bin files.

- [https://github.com/elmatador27/cve-2026-15976-sglang-check](https://github.com/elmatador27/cve-2026-15976-sglang-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-15976-sglang-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-15976-sglang-check.svg)


## CVE-2026-15969
 SGLang contains an unauthenticated RCE in /load_lora_adapter_from_tensors via bypass of SafeUnpickler’s incomplete denylist, allowing arbitrary command execution through crafted base64-encoded pickle payloads.

- [https://github.com/elmatador27/cve-2026-15976-sglang-check](https://github.com/elmatador27/cve-2026-15976-sglang-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2026-15976-sglang-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2026-15976-sglang-check.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/achrafzaryouh/CVE-2026-142748](https://github.com/achrafzaryouh/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-142748.svg)
- [https://github.com/K3ysTr0K3R/CVE-2026-142748](https://github.com/K3ysTr0K3R/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/K3ysTr0K3R/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/K3ysTr0K3R/CVE-2026-142748.svg)
- [https://github.com/Xeyalm/NemesIIS-CVE-2026-142748](https://github.com/Xeyalm/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Xeyalm/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Xeyalm/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/IAmLegionVaal/NemesIIS-CVE-2026-142748](https://github.com/IAmLegionVaal/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/IAmLegionVaal/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/IAmLegionVaal/NemesIIS-CVE-2026-142748.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)


## CVE-2025-29927
 Next.js is a React framework for building full-stack web applications. Starting in version 1.11.4 and prior to versions 12.3.5, 13.5.9, 14.2.25, and 15.2.3, it is possible to bypass authorization checks within a Next.js application, if the authorization check occurs in middleware. If patching to a safe version is infeasible, it is recommend that you prevent external user requests which contain the x-middleware-subrequest header from reaching your Next.js application. This vulnerability is fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3.

- [https://github.com/Renzo2812/ethical-hacking-grupo6](https://github.com/Renzo2812/ethical-hacking-grupo6) :  ![starts](https://img.shields.io/github/stars/Renzo2812/ethical-hacking-grupo6.svg) ![forks](https://img.shields.io/github/forks/Renzo2812/ethical-hacking-grupo6.svg)


## CVE-2025-24801
 GLPI is a free asset and IT management software package. An authenticated user can upload and force the execution of *.php files located on the GLPI server. This vulnerability is fixed in 10.0.18.

- [https://github.com/Ryuk0x01/GLPI-10.0.17-To-RCE](https://github.com/Ryuk0x01/GLPI-10.0.17-To-RCE) :  ![starts](https://img.shields.io/github/stars/Ryuk0x01/GLPI-10.0.17-To-RCE.svg) ![forks](https://img.shields.io/github/forks/Ryuk0x01/GLPI-10.0.17-To-RCE.svg)


## CVE-2025-24799
 GLPI is a free asset and IT management software package. An unauthenticated user can perform a SQL injection through the inventory endpoint. This vulnerability is fixed in 10.0.18.

- [https://github.com/Ryuk0x01/GLPI-10.0.17-To-RCE](https://github.com/Ryuk0x01/GLPI-10.0.17-To-RCE) :  ![starts](https://img.shields.io/github/stars/Ryuk0x01/GLPI-10.0.17-To-RCE.svg) ![forks](https://img.shields.io/github/forks/Ryuk0x01/GLPI-10.0.17-To-RCE.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-npm-nested-versions.svg)


## CVE-2025-2992
 A vulnerability classified as critical was found in Tenda FH1202 1.2.0.14(408). Affected by this vulnerability is an unknown functionality of the file /goform/AdvSetWrlsafeset of the component Web Management Interface. The manipulation leads to improper access controls. The attack can be launched remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/Ritinify/CVE-2025-29927-PoC](https://github.com/Ritinify/CVE-2025-29927-PoC) :  ![starts](https://img.shields.io/github/stars/Ritinify/CVE-2025-29927-PoC.svg) ![forks](https://img.shields.io/github/forks/Ritinify/CVE-2025-29927-PoC.svg)
- [https://github.com/elmatador27/cve-2025-29927-nextjs-check](https://github.com/elmatador27/cve-2025-29927-nextjs-check) :  ![starts](https://img.shields.io/github/stars/elmatador27/cve-2025-29927-nextjs-check.svg) ![forks](https://img.shields.io/github/forks/elmatador27/cve-2025-29927-nextjs-check.svg)


## CVE-2025-1974
 A security issue was discovered in Kubernetes where under certain conditions, an unauthenticated attacker with access to the pod network can achieve arbitrary code execution in the context of the ingress-nginx controller. This can lead to disclosure of Secrets accessible to the controller. (Note that in the default installation, the controller can access all Secrets cluster-wide.)

- [https://github.com/y0gesh-verma/Blackash-CVE-2025-1974](https://github.com/y0gesh-verma/Blackash-CVE-2025-1974) :  ![starts](https://img.shields.io/github/stars/y0gesh-verma/Blackash-CVE-2025-1974.svg) ![forks](https://img.shields.io/github/forks/y0gesh-verma/Blackash-CVE-2025-1974.svg)


## CVE-2024-38474
Some RewriteRules that capture and substitute unsafely will now fail unless rewrite flag "UnsafeAllow3F" is specified.

- [https://github.com/d13-l1t3/cve-2024-38474](https://github.com/d13-l1t3/cve-2024-38474) :  ![starts](https://img.shields.io/github/stars/d13-l1t3/cve-2024-38474.svg) ![forks](https://img.shields.io/github/forks/d13-l1t3/cve-2024-38474.svg)


## CVE-2024-21412
 Internet Shortcut Files Security Feature Bypass Vulnerability

- [https://github.com/403F2E/CVE-2024-21412_Water-Hydra](https://github.com/403F2E/CVE-2024-21412_Water-Hydra) :  ![starts](https://img.shields.io/github/stars/403F2E/CVE-2024-21412_Water-Hydra.svg) ![forks](https://img.shields.io/github/forks/403F2E/CVE-2024-21412_Water-Hydra.svg)


## CVE-2024-1708
the ability to execute remote code or directly impact confidential data or critical systems.

- [https://github.com/pandeyhamza07/posit-connect-2024](https://github.com/pandeyhamza07/posit-connect-2024) :  ![starts](https://img.shields.io/github/stars/pandeyhamza07/posit-connect-2024.svg) ![forks](https://img.shields.io/github/forks/pandeyhamza07/posit-connect-2024.svg)


## CVE-2023-46604
which fixes this issue.

- [https://github.com/Robzoly/alcad-activemq-cve-2023-46604-rce](https://github.com/Robzoly/alcad-activemq-cve-2023-46604-rce) :  ![starts](https://img.shields.io/github/stars/Robzoly/alcad-activemq-cve-2023-46604-rce.svg) ![forks](https://img.shields.io/github/forks/Robzoly/alcad-activemq-cve-2023-46604-rce.svg)


## CVE-2023-32784
 In KeePass 2.x before 2.54, it is possible to recover the cleartext master password from a memory dump, even when a workspace is locked or no longer running. The memory dump can be a KeePass process dump, swap file (pagefile.sys), hibernation file (hiberfil.sys), or RAM dump of the entire system. The first character cannot be recovered. In 2.54, there is different API usage and/or random string insertion for mitigation.

- [https://github.com/KAIT07/keepass-dump-forensics](https://github.com/KAIT07/keepass-dump-forensics) :  ![starts](https://img.shields.io/github/stars/KAIT07/keepass-dump-forensics.svg) ![forks](https://img.shields.io/github/forks/KAIT07/keepass-dump-forensics.svg)


## CVE-2023-24329
 An issue in the urllib.parse component of Python before 3.11.4 allows attackers to bypass blocklisting methods by supplying a URL that starts with blank characters.

- [https://github.com/aerbeleite/CVE-2023-24329-Project](https://github.com/aerbeleite/CVE-2023-24329-Project) :  ![starts](https://img.shields.io/github/stars/aerbeleite/CVE-2023-24329-Project.svg) ![forks](https://img.shields.io/github/forks/aerbeleite/CVE-2023-24329-Project.svg)


## CVE-2023-20938
 In binder_transaction_buffer_release of binder.c, there is a possible use after free due to improper input validation. This could lead to local escalation of privilege with no additional execution privileges needed. User interaction is not needed for exploitation.Product: AndroidVersions: Android kernelAndroid ID: A-257685302References: Upstream kernel

- [https://github.com/Cyb3rCr0wCC/cve-2023-20938](https://github.com/Cyb3rCr0wCC/cve-2023-20938) :  ![starts](https://img.shields.io/github/stars/Cyb3rCr0wCC/cve-2023-20938.svg) ![forks](https://img.shields.io/github/forks/Cyb3rCr0wCC/cve-2023-20938.svg)
- [https://github.com/Cyb3rCr0wCC/cve-2023-20938-cleaner](https://github.com/Cyb3rCr0wCC/cve-2023-20938-cleaner) :  ![starts](https://img.shields.io/github/stars/Cyb3rCr0wCC/cve-2023-20938-cleaner.svg) ![forks](https://img.shields.io/github/forks/Cyb3rCr0wCC/cve-2023-20938-cleaner.svg)


## CVE-2021-33560
 Libgcrypt before 1.8.8 and 1.9.x before 1.9.3 mishandles ElGamal encryption because it lacks exponent blinding to address a side-channel attack against mpi_powm, and the window size is not chosen appropriately. This, for example, affects use of ElGamal in OpenPGP.

- [https://github.com/IBM-Labs/PGP-client-checker-CVE-2021-33560](https://github.com/IBM-Labs/PGP-client-checker-CVE-2021-33560) :  ![starts](https://img.shields.io/github/stars/IBM-Labs/PGP-client-checker-CVE-2021-33560.svg) ![forks](https://img.shields.io/github/forks/IBM-Labs/PGP-client-checker-CVE-2021-33560.svg)


## CVE-2021-27138
 The boot loader in Das U-Boot before 2021.04-rc2 mishandles use of unit addresses in a FIT.

- [https://github.com/gorkemgun/edgebox-mainline](https://github.com/gorkemgun/edgebox-mainline) :  ![starts](https://img.shields.io/github/stars/gorkemgun/edgebox-mainline.svg) ![forks](https://img.shields.io/github/forks/gorkemgun/edgebox-mainline.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/R3leant/CVE-2021-41773](https://github.com/R3leant/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/R3leant/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/R3leant/CVE-2021-41773.svg)


## CVE-2018-1002200
 plexus-archiver before 3.6.0 is vulnerable to directory traversal, allowing attackers to write to arbitrary files via a ../ (dot dot slash) in an archive entry that is mishandled during extraction. This vulnerability is also known as 'Zip-Slip'.

- [https://github.com/johnyProDev/CVE-2018-1002200-PoC](https://github.com/johnyProDev/CVE-2018-1002200-PoC) :  ![starts](https://img.shields.io/github/stars/johnyProDev/CVE-2018-1002200-PoC.svg) ![forks](https://img.shields.io/github/forks/johnyProDev/CVE-2018-1002200-PoC.svg)


## CVE-2017-5753
 Systems with microprocessors utilizing speculative execution and branch prediction may allow unauthorized disclosure of information to an attacker with local user access via a side-channel analysis.

- [https://github.com/BH3GEI/bad-apple-spectre](https://github.com/BH3GEI/bad-apple-spectre) :  ![starts](https://img.shields.io/github/stars/BH3GEI/bad-apple-spectre.svg) ![forks](https://img.shields.io/github/forks/BH3GEI/bad-apple-spectre.svg)


## CVE-2014-0476
 The slapper function in chkrootkit before 0.50 does not properly quote file paths, which allows local users to execute arbitrary code via a Trojan horse executable.  NOTE: this is only a vulnerability when /tmp is not mounted with the noexec option.

- [https://github.com/sabbihossen/sedna-boot2root-kernel-cve-analysis](https://github.com/sabbihossen/sedna-boot2root-kernel-cve-analysis) :  ![starts](https://img.shields.io/github/stars/sabbihossen/sedna-boot2root-kernel-cve-analysis.svg) ![forks](https://img.shields.io/github/forks/sabbihossen/sedna-boot2root-kernel-cve-analysis.svg)

