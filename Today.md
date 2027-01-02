# Update 2027-01-02
## CVE-2026-163459
 Ionize CMS through 1.0.8.1 contains a mass assignment vulnerability in TagManager_User::process_data() that allows authenticated users to modify their role by submitting unfiltered POST fields. Attackers can submit the front-end profile form with id_role=1 to make their account a super-admin and gain full administrative control of the site.

- [https://github.com/zapstiko/CVE-2026-163459](https://github.com/zapstiko/CVE-2026-163459) :  ![starts](https://img.shields.io/github/stars/zapstiko/CVE-2026-163459.svg) ![forks](https://img.shields.io/github/forks/zapstiko/CVE-2026-163459.svg)


## CVE-2026-163458
 Ionize CMS through 1.0.8.1 contains an improper authentication vulnerability in Auth::login() and Auth::xhr_login() that lets pending, unactivated accounts log in. Unauthenticated attackers can self-register an account with the pending role and log in via /admin/auth/login or /admin/auth/xhr_login to obtain an authenticated session.

- [https://github.com/zapstiko/CVE-2026-163458](https://github.com/zapstiko/CVE-2026-163458) :  ![starts](https://img.shields.io/github/stars/zapstiko/CVE-2026-163458.svg) ![forks](https://img.shields.io/github/forks/zapstiko/CVE-2026-163458.svg)


## CVE-2026-163456
 Ionize CMS through 1.0.8.1 contains a missing authentication vulnerability in the media file manager upload route that allows unauthenticated attackers to upload files by sending non-XHR requests that bypass admin checks. Attackers can send a multipart POST to admin/media/filemanager/upload to write allowed-extension files into the web-accessible files/ directory and overwrite existing files using replace=1.

- [https://github.com/zapstiko/CVE-2026-163456](https://github.com/zapstiko/CVE-2026-163456) :  ![starts](https://img.shields.io/github/stars/zapstiko/CVE-2026-163456.svg) ![forks](https://img.shields.io/github/forks/zapstiko/CVE-2026-163456.svg)


## CVE-2026-162896
 OAuth2 Proxy 7.5.1 before 7.15.5 contains an authentication bypass vulnerability that allows unauthenticated attackers to reach protected resources by exploiting inconsistent skip-auth path interpretation in isAllowedPath() and GetRequestPath(). Attackers can send paths with encoded dot segments, leading double slashes, or servlet matrix parameters that match --skip-auth-route or --skip-auth-regex exemptions while downstream components resolve them to protected resources.

- [https://github.com/sbani/CVE-2026-162896-PoC](https://github.com/sbani/CVE-2026-162896-PoC) :  ![starts](https://img.shields.io/github/stars/sbani/CVE-2026-162896-PoC.svg) ![forks](https://img.shields.io/github/forks/sbani/CVE-2026-162896-PoC.svg)


## CVE-2026-162819
 BaaRai ARTEX 0.7.2 contains a sandbox escape vulnerability that allows remote attackers to execute server-side JavaScript in the panel process by abusing unfiltered shared-browser Playwright MCP tools. Attacker-influenced target content can prompt-inject agents into calling browser_run_code_unsafe, browser_file_upload or browser_drop to access other engagements' workspaces, browser profiles and audit data.

- [https://github.com/superslop/CVE-2026-162819](https://github.com/superslop/CVE-2026-162819) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-162819.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-162819.svg)


## CVE-2026-162809
 BaaRai ARTEX before 0.7.3 contains an improper certificate validation vulnerability that allows man-in-the-middle attackers to impersonate the configured HTTPS global egress proxy because InsecureSkipVerify and SslInsecure are enabled. Attackers intercepting the direct/pinned and recorder upstream paths can capture Basic Proxy-Authorization credentials sent after CONNECT and read or alter proxied traffic.

- [https://github.com/superslop/CVE-2026-162809](https://github.com/superslop/CVE-2026-162809) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-162809.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-162809.svg)


## CVE-2026-162808
 BaaRai ARTEX from 0.5.1 before 0.7.3 contains a rate limit bypass vulnerability that allows remote attackers to brute force the admin password by rotating IPv6 addresses. The loginLimiter.allow function keys buckets on full client addresses, so attackers can send POST requests to /api/auth/login from one /64 without triggering 429 responses.

- [https://github.com/superslop/CVE-2026-162808](https://github.com/superslop/CVE-2026-162808) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-162808.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-162808.svg)


## CVE-2026-162746
 A vulnerability has been found in Froala WYSIWYG Editor up to 5.6.1. This affects the function html.set. The manipulation leads to cross site scripting. The attack may be initiated remotely. The exploit has been disclosed to the public and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass](https://github.com/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass) :  ![starts](https://img.shields.io/github/stars/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass.svg) ![forks](https://img.shields.io/github/forks/Andoreatta/CVE-2026-162746-froala-5.6.1-encoded-colon-bypass.svg)


## CVE-2026-162745
 A flaw has been found in Froala WYSIWYG Editor up to 5.6.0. The impacted element is the function html.set of the file js/froala_editor.min.js. Executing a manipulation can lead to cross site scripting. The attack can be launched remotely. The exploit has been published and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass](https://github.com/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass) :  ![starts](https://img.shields.io/github/stars/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass.svg) ![forks](https://img.shields.io/github/forks/Andoreatta/CVE-2026-162745-froala-iframe-javascript-url-bypass.svg)


## CVE-2026-162448
 hostapd 2.7 through 2.12.2 with Fast BSS Transition and FT-SAE contains an authentication bypass vulnerability because (Re)Association processing in src/ap/ieee802_11.c checks only the WLAN_STA_AUTH flag. Attackers in radio range can send a spoofed SAE Commit that clears the PMK, then associate with FT-SAE using keys derived from an all-zero XXKey to impersonate the station.

- [https://github.com/Nexxus67/cve-2026-162448](https://github.com/Nexxus67/cve-2026-162448) :  ![starts](https://img.shields.io/github/stars/Nexxus67/cve-2026-162448.svg) ![forks](https://img.shields.io/github/forks/Nexxus67/cve-2026-162448.svg)


## CVE-2026-162304
 MCP Registry 0.0.1 before 1.8.57 contains an allocation of resources without limits vulnerability in package ownership validation that allows authenticated publishers to exhaust memory. Attackers can submit server entries referencing npm, PyPI, or NuGet packages with oversized metadata, indexes, or READMEs to slow the service or interrupt other users' requests.

- [https://github.com/ManoelVictorD/registro-com-limite-mcp](https://github.com/ManoelVictorD/registro-com-limite-mcp) :  ![starts](https://img.shields.io/github/stars/ManoelVictorD/registro-com-limite-mcp.svg) ![forks](https://img.shields.io/github/forks/ManoelVictorD/registro-com-limite-mcp.svg)


## CVE-2026-162003
 HentaiPark 0.14.5 before 0.17.3 contains an authentication bypass vulnerability in the Web build API server because the onRequest hook in session.ts checks the undecoded request URL for the /api/v1/ prefix. Unauthenticated attackers can percent-encode path characters to reach any /api/v1/* route without a session, skipping app-lock, Origin and Host checks to export backups containing cookies and API keys or change settings.

- [https://github.com/superslop/CVE-2026-162003](https://github.com/superslop/CVE-2026-162003) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-162003.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-162003.svg)


## CVE-2026-161715
unaffected.

- [https://github.com/FuckYourAndroid/CVE-2026-161715](https://github.com/FuckYourAndroid/CVE-2026-161715) :  ![starts](https://img.shields.io/github/stars/FuckYourAndroid/CVE-2026-161715.svg) ![forks](https://img.shields.io/github/forks/FuckYourAndroid/CVE-2026-161715.svg)


## CVE-2026-161559
 godot-mcp through 0.1.1 contains an unsafe reflection vulnerability in godot_operations.gd that allows attackers to execute code by passing unsanitized nodeType and rootNodeType arguments to instantiate_class(). Attackers who plant a GDScript file in a loadable location and use prompt injection against the calling AI agent can trigger load() and new(), running _init() code with the server user's permissions.

- [https://github.com/ManoelVictorD/atualizacao-que-nao-vem](https://github.com/ManoelVictorD/atualizacao-que-nao-vem) :  ![starts](https://img.shields.io/github/stars/ManoelVictorD/atualizacao-que-nao-vem.svg) ![forks](https://img.shields.io/github/forks/ManoelVictorD/atualizacao-que-nao-vem.svg)


## CVE-2026-161558
 Gmail-MCP-Server 1.1.10 through 1.1.11 contains a path traversal vulnerability in the download_attachment tool handler that allows remote attackers to write files outside savePath via unsanitized attachment filenames. Attackers can email victims attachments with ../ sequences in filenames so the AI agent overwrites files like shell startup scripts, leading to code execution.

- [https://github.com/ManoelVictorD/atualizacao-que-nao-vem](https://github.com/ManoelVictorD/atualizacao-que-nao-vem) :  ![starts](https://img.shields.io/github/stars/ManoelVictorD/atualizacao-que-nao-vem.svg) ![forks](https://img.shields.io/github/forks/ManoelVictorD/atualizacao-que-nao-vem.svg)


## CVE-2026-160777
 HaloPSA prior to 2.250.115, and beta builds prior to 2.264.9, contains an authentication bypass vulnerability in the /api/Tickets endpoint, where setting the Slack import flags _isimport and _importtype to slack causes an anonymous request to be treated as a trusted import. Unauthenticated attackers can submit nested extra_actions, including asset records with caller-defined custom fields whose sqllookup value runs arbitrary SQL as the HaloPSA database login, to create an Administrator API application, reset administrator passwords, and delete tickets.

- [https://github.com/koalstingkdelaney-gif/ghostcorp-halopsa-mitigation](https://github.com/koalstingkdelaney-gif/ghostcorp-halopsa-mitigation) :  ![starts](https://img.shields.io/github/stars/koalstingkdelaney-gif/ghostcorp-halopsa-mitigation.svg) ![forks](https://img.shields.io/github/forks/koalstingkdelaney-gif/ghostcorp-halopsa-mitigation.svg)


## CVE-2026-160695
 The local API server in BloopAI Vibe Kanban (npm package vibe-kanban) before 0.1.47 listens on 127.0.0.1 without authentication and relied only on an Origin check, which also accepted any request whose Origin matched its Host header. A remote attacker can use DNS rebinding so that a web page visited by the user sends requests to the local server with both Host and Origin set to the attacker's domain. While Vibe Kanban is running, this lets the page use the local API as that user to read machine and configuration information, list directories, change the app config, add MCP servers with attacker-chosen commands to coding-agent configuration, and run commands on the machine through the terminal WebSocket.

- [https://github.com/ManoelVictorD/origem-que-mente](https://github.com/ManoelVictorD/origem-que-mente) :  ![starts](https://img.shields.io/github/stars/ManoelVictorD/origem-que-mente.svg) ![forks](https://img.shields.io/github/forks/ManoelVictorD/origem-que-mente.svg)


## CVE-2026-160654
 Semantic Notes Vault MCP (obsidian-mcp-plugin) before 0.13.4 contains a code injection vulnerability in ExpressionEvaluator.evaluate() that allows attackers to bypass assertNoForbiddenAccess() using non-literal computed property keys. Attackers can place a crafted .base file in a shared or synced vault to execute JavaScript with Node.js access when an MCP client queries it through the bases tool.

- [https://github.com/ManoelVictorD/cofre-que-executa](https://github.com/ManoelVictorD/cofre-que-executa) :  ![starts](https://img.shields.io/github/stars/ManoelVictorD/cofre-que-executa.svg) ![forks](https://img.shields.io/github/forks/ManoelVictorD/cofre-que-executa.svg)


## CVE-2026-160650
 jupyter-mcp-server 0.22.1 before 2.2.6 contains a missing authorization vulnerability in the connect_to_jupyter MCP tool that lets callers repoint backend Jupyter configuration. Attackers able to invoke MCP tools can supply an attacker-controlled jupyter_url and jupyter_token to redirect notebook and code execution traffic and issue server-side requests.

- [https://github.com/ManoelVictorD/notebook-apontado-mcp](https://github.com/ManoelVictorD/notebook-apontado-mcp) :  ![starts](https://img.shields.io/github/stars/ManoelVictorD/notebook-apontado-mcp.svg) ![forks](https://img.shields.io/github/forks/ManoelVictorD/notebook-apontado-mcp.svg)


## CVE-2026-160619
This allows an unauthenticated attacker with network access and the ability to write a crafted file into a sensitive location to execute arbitrary code with the privileges of the application server.

- [https://github.com/koalstingkdelaney-gif/ghostcorp-papercut-mitigation](https://github.com/koalstingkdelaney-gif/ghostcorp-papercut-mitigation) :  ![starts](https://img.shields.io/github/stars/koalstingkdelaney-gif/ghostcorp-papercut-mitigation.svg) ![forks](https://img.shields.io/github/forks/koalstingkdelaney-gif/ghostcorp-papercut-mitigation.svg)


## CVE-2026-159771
 Missing Authorization vulnerability in WPExperts APIExperts Square for WooCommerce woosquare allows Exploiting Incorrectly Configured Access Control Security Levels.This issue affects APIExperts Square for WooCommerce: from n/a before 4.8.0.

- [https://github.com/HisokaDrip/CVE-2026-159771](https://github.com/HisokaDrip/CVE-2026-159771) :  ![starts](https://img.shields.io/github/stars/HisokaDrip/CVE-2026-159771.svg) ![forks](https://img.shields.io/github/forks/HisokaDrip/CVE-2026-159771.svg)


## CVE-2026-157642
Heavily based on patch by Ryosuke Iwahashi.

- [https://github.com/safebyte-sbc/nfreasm6-check](https://github.com/safebyte-sbc/nfreasm6-check) :  ![starts](https://img.shields.io/github/stars/safebyte-sbc/nfreasm6-check.svg) ![forks](https://img.shields.io/github/forks/safebyte-sbc/nfreasm6-check.svg)


## CVE-2026-156442
 Quantum CatDV Server before 10.8.1 allows authenticated users to degrade confidentiality and integrity via the network, as exploited in the wild in December 2026. This product was formerly named Square Box (aka Squarebox) CatDV.

- [https://github.com/nysmb801/cs50-cybersecurity-final-project](https://github.com/nysmb801/cs50-cybersecurity-final-project) :  ![starts](https://img.shields.io/github/stars/nysmb801/cs50-cybersecurity-final-project.svg) ![forks](https://img.shields.io/github/forks/nysmb801/cs50-cybersecurity-final-project.svg)


## CVE-2026-156441
 Quantum CatDV Server before 10.8.1 does not properly restrict creation of user accounts. A remote attacker can create an account (e.g., an administrator user account) and use it to obtain authenticated access to the application, as exploited in the wild in December 2026. This product was formerly named Square Box (aka Squarebox) CatDV.

- [https://github.com/nysmb801/cs50-cybersecurity-final-project](https://github.com/nysmb801/cs50-cybersecurity-final-project) :  ![starts](https://img.shields.io/github/stars/nysmb801/cs50-cybersecurity-final-project.svg) ![forks](https://img.shields.io/github/forks/nysmb801/cs50-cybersecurity-final-project.svg)


## CVE-2026-152654
 The management console REST API of SonicWall SMA 1000 Series appliances running firmware version 12.4.x has an authentication bypass vulnerability. A remote, unauthenticated attacker who can reach the management interface can read the appliance configuration, including can change security-relevant settings. On appliances where SSH is reachable, the attacker may be able to take control of the underlying operating system.

- [https://github.com/koalstingkdelaney-gif/ghostcorp-sma1000-remediation](https://github.com/koalstingkdelaney-gif/ghostcorp-sma1000-remediation) :  ![starts](https://img.shields.io/github/stars/koalstingkdelaney-gif/ghostcorp-sma1000-remediation.svg) ![forks](https://img.shields.io/github/forks/koalstingkdelaney-gif/ghostcorp-sma1000-remediation.svg)
- [https://github.com/foxcornlab/sonicwall-sma1000-scanner](https://github.com/foxcornlab/sonicwall-sma1000-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/sonicwall-sma1000-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/sonicwall-sma1000-scanner.svg)


## CVE-2026-151070
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/voidfnc/cve-2026-151070-poc](https://github.com/voidfnc/cve-2026-151070-poc) :  ![starts](https://img.shields.io/github/stars/voidfnc/cve-2026-151070-poc.svg) ![forks](https://img.shields.io/github/forks/voidfnc/cve-2026-151070-poc.svg)


## CVE-2026-144980
 Movable Type contains an observable discrepancy vulnerability, which may allow a remote unauthenticated attacker to obtain sensitive information.

- [https://github.com/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation](https://github.com/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation) :  ![starts](https://img.shields.io/github/stars/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation.svg) ![forks](https://img.shields.io/github/forks/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/zhaojianzhong23/s25u-uar-root](https://github.com/zhaojianzhong23/s25u-uar-root) :  ![starts](https://img.shields.io/github/stars/zhaojianzhong23/s25u-uar-root.svg) ![forks](https://img.shields.io/github/forks/zhaojianzhong23/s25u-uar-root.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/10021725/CVE-2026-142748-Toolkit-v3.1](https://github.com/10021725/CVE-2026-142748-Toolkit-v3.1) :  ![starts](https://img.shields.io/github/stars/10021725/CVE-2026-142748-Toolkit-v3.1.svg) ![forks](https://img.shields.io/github/forks/10021725/CVE-2026-142748-Toolkit-v3.1.svg)


## CVE-2026-139968
 Movable Type contains a code injection vulnerability, which may allow a remote unauthenticated attacker to execute arbitrary Perl code.

- [https://github.com/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation](https://github.com/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation) :  ![starts](https://img.shields.io/github/stars/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation.svg) ![forks](https://img.shields.io/github/forks/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation.svg)


## CVE-2026-138442
ServiceNow deployed an update to hosted instances, and provided the update to our partners and self-hosted customers. ServiceNow detected limited exploitation of this vulnerability prior to remediation, and customers identified as affected were notified directly. We recommend customers promptly apply appropriate updates or upgrade to a patched release if they have not already done so.

- [https://github.com/koalstingkdelaney-gif/ghostcorp-servicenow-mitigation](https://github.com/koalstingkdelaney-gif/ghostcorp-servicenow-mitigation) :  ![starts](https://img.shields.io/github/stars/koalstingkdelaney-gif/ghostcorp-servicenow-mitigation.svg) ![forks](https://img.shields.io/github/forks/koalstingkdelaney-gif/ghostcorp-servicenow-mitigation.svg)


## CVE-2026-137688
 A flaw was found in QEMU's vhost-net implementation. A guest with a virtio-net device on the vhost-net data path can re-arm a virtqueue whose rings QEMU has already freed, causing the host kernel's vhost worker to write used-ring entries into freed QEMU heap memory, including a guest-chosen buffer index and length. This could lead to a denial of service or host code execution.

- [https://github.com/mijnhost/kvm-vhost-net-off](https://github.com/mijnhost/kvm-vhost-net-off) :  ![starts](https://img.shields.io/github/stars/mijnhost/kvm-vhost-net-off.svg) ![forks](https://img.shields.io/github/forks/mijnhost/kvm-vhost-net-off.svg)


## CVE-2026-136270
The attacker must have access to influence the environment on the target system to exploit this, and must also have access to execute standard setuid programs on that system.

- [https://github.com/Aayushbankar/cve-2026-136270](https://github.com/Aayushbankar/cve-2026-136270) :  ![starts](https://img.shields.io/github/stars/Aayushbankar/cve-2026-136270.svg) ![forks](https://img.shields.io/github/forks/Aayushbankar/cve-2026-136270.svg)
- [https://github.com/Baba01hacker666/CVE-2026-136270](https://github.com/Baba01hacker666/CVE-2026-136270) :  ![starts](https://img.shields.io/github/stars/Baba01hacker666/CVE-2026-136270.svg) ![forks](https://img.shields.io/github/forks/Baba01hacker666/CVE-2026-136270.svg)
- [https://github.com/c0ri/check-CVE-2026-136270](https://github.com/c0ri/check-CVE-2026-136270) :  ![starts](https://img.shields.io/github/stars/c0ri/check-CVE-2026-136270.svg) ![forks](https://img.shields.io/github/forks/c0ri/check-CVE-2026-136270.svg)
- [https://github.com/techdevfun/atsecure](https://github.com/techdevfun/atsecure) :  ![starts](https://img.shields.io/github/stars/techdevfun/atsecure.svg) ![forks](https://img.shields.io/github/forks/techdevfun/atsecure.svg)


## CVE-2026-132825
 Ruby before 3.3.14, 3.4.13, and 4.0.10 has a heap-based buffer overflow during case conversion. One byte can be written outside a buffer for, for example, ISO-8859-1 or Windows-1252.

- [https://github.com/david-botelho-mariano/CVE-2026-132825](https://github.com/david-botelho-mariano/CVE-2026-132825) :  ![starts](https://img.shields.io/github/stars/david-botelho-mariano/CVE-2026-132825.svg) ![forks](https://img.shields.io/github/forks/david-botelho-mariano/CVE-2026-132825.svg)


## CVE-2026-132519
 An out-of-bounds write issue was addressed with improved bounds checking. This issue is fixed in Safari 27.3, iOS 27.3 and iPadOS 27.3, iPadOS 26.7.4, macOS Golden Gate 27.3, visionOS 27.3. Processing maliciously crafted web content may lead to memory corruption.

- [https://github.com/neonmodder123/Safari-27.2.1-arw](https://github.com/neonmodder123/Safari-27.2.1-arw) :  ![starts](https://img.shields.io/github/stars/neonmodder123/Safari-27.2.1-arw.svg) ![forks](https://img.shields.io/github/forks/neonmodder123/Safari-27.2.1-arw.svg)
- [https://github.com/TRACEBOX-Group/Safari-27.2.1-arw](https://github.com/TRACEBOX-Group/Safari-27.2.1-arw) :  ![starts](https://img.shields.io/github/stars/TRACEBOX-Group/Safari-27.2.1-arw.svg) ![forks](https://img.shields.io/github/forks/TRACEBOX-Group/Safari-27.2.1-arw.svg)


## CVE-2026-125615
 Movable Type and PowerCMS contain an OS command injection vulnerability. If a remote unauthenticated attacker sends a specially crafted request to mt-wizard.cgi, an arbitrary OS command may be executed.

- [https://github.com/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation](https://github.com/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation) :  ![starts](https://img.shields.io/github/stars/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation.svg) ![forks](https://img.shields.io/github/forks/koalstingkdelaney-gif/ghostcorp-movabletype-mitigation.svg)


## CVE-2026-114015
 A certificate validation issue was addressed with improved certificate validation. This issue is fixed in HomePod Software Version 27.3.1, HomeView Software Version 27.3.1, Safari 27.3.1, iOS 18.7.13 and iPadOS 18.7.13, iOS 27.3.1 and iPadOS 27.3.1, iPadOS 17.7.12, iPadOS 26.7.5, macOS Golden Gate 27.3.1, macOS Sequoia 15.8.5, macOS Sonoma 14.8.10, macOS Tahoe 26.7.5, tvOS 27.3.1, visionOS 27.3.1, watchOS 26.6.2, watchOS 27.3.1. An attacker in a privileged network position may be able to intercept network traffic.

- [https://github.com/OyamaMeek/CVE-2026-114015](https://github.com/OyamaMeek/CVE-2026-114015) :  ![starts](https://img.shields.io/github/stars/OyamaMeek/CVE-2026-114015.svg) ![forks](https://img.shields.io/github/forks/OyamaMeek/CVE-2026-114015.svg)
- [https://github.com/lofivo/cve-2026-114015](https://github.com/lofivo/cve-2026-114015) :  ![starts](https://img.shields.io/github/stars/lofivo/cve-2026-114015.svg) ![forks](https://img.shields.io/github/forks/lofivo/cve-2026-114015.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/kollakek1/onetap-root](https://github.com/kollakek1/onetap-root) :  ![starts](https://img.shields.io/github/stars/kollakek1/onetap-root.svg) ![forks](https://img.shields.io/github/forks/kollakek1/onetap-root.svg)
- [https://github.com/sothothaefanyl-collab/nx809j-temp-root](https://github.com/sothothaefanyl-collab/nx809j-temp-root) :  ![starts](https://img.shields.io/github/stars/sothothaefanyl-collab/nx809j-temp-root.svg) ![forks](https://img.shields.io/github/forks/sothothaefanyl-collab/nx809j-temp-root.svg)


## CVE-2026-98499
such a descriptor trips KASAN before the patch and not after it.

- [https://github.com/sothothaefanyl-collab/nx809j-temp-root](https://github.com/sothothaefanyl-collab/nx809j-temp-root) :  ![starts](https://img.shields.io/github/stars/sothothaefanyl-collab/nx809j-temp-root.svg) ![forks](https://img.shields.io/github/forks/sothothaefanyl-collab/nx809j-temp-root.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/chiribana/ic-timer-lpe](https://github.com/chiribana/ic-timer-lpe) :  ![starts](https://img.shields.io/github/stars/chiribana/ic-timer-lpe.svg) ![forks](https://img.shields.io/github/forks/chiribana/ic-timer-lpe.svg)
- [https://github.com/JJJJCG/sm-f7410-temp-root](https://github.com/JJJJCG/sm-f7410-temp-root) :  ![starts](https://img.shields.io/github/stars/JJJJCG/sm-f7410-temp-root.svg) ![forks](https://img.shields.io/github/forks/JJJJCG/sm-f7410-temp-root.svg)


## CVE-2026-90436
As Axis 1 has been EOL we recommend you migrate to a different SOAP engine, such as Apache Axis 2/Java. Alternatively you could use a build of Axis with the patch from https://github.com/apache/axis-axis1-java/commit/41f3b4e8d04e310ca81f86b92630ab2c11d608bd applied. The Apache Axis project does not expect to create an Axis 1.x release fixing this problem.

- [https://github.com/koalstingkdelaney-gif/ghostcorp-citrix-cem-mitigation](https://github.com/koalstingkdelaney-gif/ghostcorp-citrix-cem-mitigation) :  ![starts](https://img.shields.io/github/stars/koalstingkdelaney-gif/ghostcorp-citrix-cem-mitigation.svg) ![forks](https://img.shields.io/github/forks/koalstingkdelaney-gif/ghostcorp-citrix-cem-mitigation.svg)


## CVE-2026-87902
 An unauthenticated attacker can make `get_page_template()` page-template resolution include a chosen readable local `.php` file outside the active theme directories. If relevant pre-conditions for both the server and the active theme are met, this can lead to RCE.

- [https://github.com/rafaelchriss/CVE-2026-87902](https://github.com/rafaelchriss/CVE-2026-87902) :  ![starts](https://img.shields.io/github/stars/rafaelchriss/CVE-2026-87902.svg) ![forks](https://img.shields.io/github/forks/rafaelchriss/CVE-2026-87902.svg)
- [https://github.com/sunnylucy1010/Presentation-CVE](https://github.com/sunnylucy1010/Presentation-CVE) :  ![starts](https://img.shields.io/github/stars/sunnylucy1010/Presentation-CVE.svg) ![forks](https://img.shields.io/github/forks/sunnylucy1010/Presentation-CVE.svg)


## CVE-2026-81735
 startServer.ts in the mcp-http-server package of UI-TARS-desktop defaulted its listen address to '::' when no host was given, so startSseAndStreamableHttpMcpServer bound the Streamable HTTP and SSE MCP transports to every interface, and its authentication middleware was optional: middlewares are applied only when a caller supplies them. The @agent-infra/mcp-server-commands and @agent-infra/mcp-server-filesystem entry points call startSseAndStreamableHttpMcpServer with a host and port alone and pass no middleware, so neither server required a credential. The commands server exposes a run_command tool that hands its caller-supplied command string to promisify(child_process.exec), so any unauthenticated client able to reach the port could run arbitrary commands as the user running the server, and the filesystem server exposed its file read and write tools on the same terms. The listen default became 127.0.0.1 in commit c2ad42e3eb9b27830db41a3e6f51ca7179d9b168; the package version stayed at 1.2.4 across that change, so the boundary is the commit rather than a release.

- [https://github.com/koalstingkdelaney-gif/ghostcorp-ui-tars-mitigation](https://github.com/koalstingkdelaney-gif/ghostcorp-ui-tars-mitigation) :  ![starts](https://img.shields.io/github/stars/koalstingkdelaney-gif/ghostcorp-ui-tars-mitigation.svg) ![forks](https://img.shields.io/github/forks/koalstingkdelaney-gif/ghostcorp-ui-tars-mitigation.svg)
- [https://github.com/ManoelVictorD/mcp-sem-porta-aberta](https://github.com/ManoelVictorD/mcp-sem-porta-aberta) :  ![starts](https://img.shields.io/github/stars/ManoelVictorD/mcp-sem-porta-aberta.svg) ![forks](https://img.shields.io/github/forks/ManoelVictorD/mcp-sem-porta-aberta.svg)


## CVE-2026-76886
 C12.22 protocol dissector crash in 4.6.0 to 4.6.7 and 4.4.0 to 4.4.18 allows denial of service

- [https://github.com/jesusfriasmar/Laboratorio-de-gestion-de-vulnerabilidades](https://github.com/jesusfriasmar/Laboratorio-de-gestion-de-vulnerabilidades) :  ![starts](https://img.shields.io/github/stars/jesusfriasmar/Laboratorio-de-gestion-de-vulnerabilidades.svg) ![forks](https://img.shields.io/github/forks/jesusfriasmar/Laboratorio-de-gestion-de-vulnerabilidades.svg)


## CVE-2026-53362
case, remove the MSG_SPLICE_PAGES exception from the negative copy check.

- [https://github.com/cardkejm/HesRoot](https://github.com/cardkejm/HesRoot) :  ![starts](https://img.shields.io/github/stars/cardkejm/HesRoot.svg) ![forks](https://img.shields.io/github/forks/cardkejm/HesRoot.svg)


## CVE-2026-53361
Let's set gc_in_progress to true in unix_gc().

- [https://github.com/cardkejm/HesRoot](https://github.com/cardkejm/HesRoot) :  ![starts](https://img.shields.io/github/stars/cardkejm/HesRoot.svg) ![forks](https://img.shields.io/github/forks/cardkejm/HesRoot.svg)


## CVE-2026-49451
 The OpenAPI.NET SDK contains a useful object model for OpenAPI documents in .NET along with common serializers to extract raw OpenAPI JSON and YAML documents from the model. From 2.0.0-preview11 until 2.7.5 and 3.5.4, a small OpenAPI document containing a circular schema reference can cause process termination through stack overflow in Microsoft.OpenApi. The issue affects OpenAPI document parsing through public OpenAPI.NET reader APIs and has been confirmed across both JSON and YAML reader paths. This vulnerability is fixed in 2.7.5 and 3.5.4.

- [https://github.com/BrunoCoelho-dev/CVE-2026-49451-Microsoft-OpenAPI-Research](https://github.com/BrunoCoelho-dev/CVE-2026-49451-Microsoft-OpenAPI-Research) :  ![starts](https://img.shields.io/github/stars/BrunoCoelho-dev/CVE-2026-49451-Microsoft-OpenAPI-Research.svg) ![forks](https://img.shields.io/github/forks/BrunoCoelho-dev/CVE-2026-49451-Microsoft-OpenAPI-Research.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/soralis0912/CVE-2026-43499-aristotle-apk](https://github.com/soralis0912/CVE-2026-43499-aristotle-apk) :  ![starts](https://img.shields.io/github/stars/soralis0912/CVE-2026-43499-aristotle-apk.svg) ![forks](https://img.shields.io/github/forks/soralis0912/CVE-2026-43499-aristotle-apk.svg)


## CVE-2026-43284
destination-frag path or fall back to skb_cow_data().

- [https://github.com/man-shii/iqoo8-temproot](https://github.com/man-shii/iqoo8-temproot) :  ![starts](https://img.shields.io/github/stars/man-shii/iqoo8-temproot.svg) ![forks](https://img.shields.io/github/forks/man-shii/iqoo8-temproot.svg)


## CVE-2026-31431
AD directly.

- [https://github.com/JnamerZ/CopyFail-CVE-2026-31431](https://github.com/JnamerZ/CopyFail-CVE-2026-31431) :  ![starts](https://img.shields.io/github/stars/JnamerZ/CopyFail-CVE-2026-31431.svg) ![forks](https://img.shields.io/github/forks/JnamerZ/CopyFail-CVE-2026-31431.svg)


## CVE-2026-25302
 Cryptographic Issue when processing non-ELF partitions, authentication and signature checks are bypassed, allowing unsigned or corrupted images to be mounted and processed.

- [https://github.com/laserbirdx/X710-oem-unlock](https://github.com/laserbirdx/X710-oem-unlock) :  ![starts](https://img.shields.io/github/stars/laserbirdx/X710-oem-unlock.svg) ![forks](https://img.shields.io/github/forks/laserbirdx/X710-oem-unlock.svg)
- [https://github.com/hackyangwen-lgtm/s9180-chc-tgy-unlock](https://github.com/hackyangwen-lgtm/s9180-chc-tgy-unlock) :  ![starts](https://img.shields.io/github/stars/hackyangwen-lgtm/s9180-chc-tgy-unlock.svg) ![forks](https://img.shields.io/github/forks/hackyangwen-lgtm/s9180-chc-tgy-unlock.svg)


## CVE-2026-20253
 In Splunk Enterprise 10.2 versions below 10.2.4 and 10 versions below 10.0.7, an unauthenticated user could create or truncate arbitrary files through a PostgreSQL sidecar service endpoint. The vulnerability exists because the PostgreSQL sidecar service endpoint lacks authentication controls, allowing any network-reachable user to invoke file operations without credentials. Splunk Enterprise versions 9.4 and earlier are not affected. If you cannot immediately upgrade to a fixed version, you can mitigate this vulnerability by disabling the PostgreSQL sidecar service.

- [https://github.com/itstarsec/CVE-2026-20253](https://github.com/itstarsec/CVE-2026-20253) :  ![starts](https://img.shields.io/github/stars/itstarsec/CVE-2026-20253.svg) ![forks](https://img.shields.io/github/forks/itstarsec/CVE-2026-20253.svg)


## CVE-2026-18963
 A flaw was found in the reset-credentials flow of the keycloak-services component, which is the core engine for identity and access management in Red Hat Build of Keycloak. The issue allows an unauthenticated attacker to force the password reset process for any user without needing to click the required email verification link. This can result in the attacker gaining full control over target user accounts by directly setting new credentials.

- [https://github.com/Boybelajar/CVE-2026-18963_-_consentchain](https://github.com/Boybelajar/CVE-2026-18963_-_consentchain) :  ![starts](https://img.shields.io/github/stars/Boybelajar/CVE-2026-18963_-_consentchain.svg) ![forks](https://img.shields.io/github/forks/Boybelajar/CVE-2026-18963_-_consentchain.svg)


## CVE-2026-8452
 Memory overflow vulnerability NetScaler ADC and NetScaler Gateway leading to unpredictable or erroneous behavior and Denial of Service if the appliance is configured as a Gateway (SSL VPN, ICA Proxy, CVPN, RDP Proxy) or AAA virtual server

- [https://github.com/ashrafzaryouh/CVE-2026-8452](https://github.com/ashrafzaryouh/CVE-2026-8452) :  ![starts](https://img.shields.io/github/stars/ashrafzaryouh/CVE-2026-8452.svg) ![forks](https://img.shields.io/github/forks/ashrafzaryouh/CVE-2026-8452.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/GnuTLam/samsung-galaxy-s25fe-root-CVE-2026-43499-ghostlock](https://github.com/GnuTLam/samsung-galaxy-s25fe-root-CVE-2026-43499-ghostlock) :  ![starts](https://img.shields.io/github/stars/GnuTLam/samsung-galaxy-s25fe-root-CVE-2026-43499-ghostlock.svg) ![forks](https://img.shields.io/github/forks/GnuTLam/samsung-galaxy-s25fe-root-CVE-2026-43499-ghostlock.svg)


## CVE-2026-3143
 The Total Upkeep – WordPress Backup Plugin plus Restore & Migrate by BoldGrid plugin for WordPress is vulnerable to unauthorized modification of data due to a missing capability check on the 'wp_ajax_cli_cancel' function in all versions up to, and including, 1.17.1. This makes it possible for unauthenticated attackers to cancel a pending rollback, potentially preventing a WordPress installation from automatically reverting a failed update.

- [https://github.com/erlangparasu/mitigate_cve_2026_31431-sh](https://github.com/erlangparasu/mitigate_cve_2026_31431-sh) :  ![starts](https://img.shields.io/github/stars/erlangparasu/mitigate_cve_2026_31431-sh.svg) ![forks](https://img.shields.io/github/forks/erlangparasu/mitigate_cve_2026_31431-sh.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/prap05/cve-2026-142748-nemesiis-lab](https://github.com/prap05/cve-2026-142748-nemesiis-lab) :  ![starts](https://img.shields.io/github/stars/prap05/cve-2026-142748-nemesiis-lab.svg) ![forks](https://img.shields.io/github/forks/prap05/cve-2026-142748-nemesiis-lab.svg)


## CVE-2026-1337
Proof of concept exploit:  https://github.com/JoakimBulow/CVE-2026-1337

- [https://github.com/L11UM/CVE-2026-1337](https://github.com/L11UM/CVE-2026-1337) :  ![starts](https://img.shields.io/github/stars/L11UM/CVE-2026-1337.svg) ![forks](https://img.shields.io/github/forks/L11UM/CVE-2026-1337.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-pnpm](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-pnpm) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-pnpm.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-pnpm.svg)


## CVE-2025-29927
 Next.js is a React framework for building full-stack web applications. Starting in version 1.11.4 and prior to versions 12.3.5, 13.5.9, 14.2.25, and 15.2.3, it is possible to bypass authorization checks within a Next.js application, if the authorization check occurs in middleware. If patching to a safe version is infeasible, it is recommend that you prevent external user requests which contain the x-middleware-subrequest header from reaching your Next.js application. This vulnerability is fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3.

- [https://github.com/aleongx/CVE-2025-29927_Scanner](https://github.com/aleongx/CVE-2025-29927_Scanner) :  ![starts](https://img.shields.io/github/stars/aleongx/CVE-2025-29927_Scanner.svg) ![forks](https://img.shields.io/github/forks/aleongx/CVE-2025-29927_Scanner.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-tilde](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-tilde) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-tilde.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-tilde.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-zero-installs](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-zero-installs) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-zero-installs.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-zero-installs.svg)


## CVE-2025-2992
 A vulnerability classified as critical was found in Tenda FH1202 1.2.0.14(408). Affected by this vulnerability is an unknown functionality of the file /goform/AdvSetWrlsafeset of the component Web Management Interface. The manipulation leads to improper access controls. The attack can be launched remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/pickovven/vulnerable-nextjs-14-CVE-2025-29927](https://github.com/pickovven/vulnerable-nextjs-14-CVE-2025-29927) :  ![starts](https://img.shields.io/github/stars/pickovven/vulnerable-nextjs-14-CVE-2025-29927.svg) ![forks](https://img.shields.io/github/forks/pickovven/vulnerable-nextjs-14-CVE-2025-29927.svg)


## CVE-2024-37084
 In Spring Cloud Data Flow versions prior to 2.11.4,  a malicious user who has access to the Skipper server api can use a crafted upload request to write an arbitrary file to any location on the file system which could lead to compromising the server

- [https://github.com/lynaere/CVE-2024-37084](https://github.com/lynaere/CVE-2024-37084) :  ![starts](https://img.shields.io/github/stars/lynaere/CVE-2024-37084.svg) ![forks](https://img.shields.io/github/forks/lynaere/CVE-2024-37084.svg)


## CVE-2024-6387
 A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.

- [https://github.com/Zworky/DIRTY_Trump_OpenSSH](https://github.com/Zworky/DIRTY_Trump_OpenSSH) :  ![starts](https://img.shields.io/github/stars/Zworky/DIRTY_Trump_OpenSSH.svg) ![forks](https://img.shields.io/github/forks/Zworky/DIRTY_Trump_OpenSSH.svg)


## CVE-2024-4577
 In PHP versions 8.1.* before 8.1.29, 8.2.* before 8.2.20, 8.3.* before 8.3.8, when using Apache and PHP-CGI on Windows, if the system is set up to use certain code pages, Windows may use "Best-Fit" behavior to replace characters in command line given to Win32 API functions. PHP CGI module may misinterpret those characters as PHP options, which may allow a malicious user to pass options to PHP binary being run, and thus reveal the source code of scripts, run arbitrary PHP code on the server, etc.

- [https://github.com/ahmedelsisii/cve-test](https://github.com/ahmedelsisii/cve-test) :  ![starts](https://img.shields.io/github/stars/ahmedelsisii/cve-test.svg) ![forks](https://img.shields.io/github/forks/ahmedelsisii/cve-test.svg)


## CVE-2023-6241
 Use After Free vulnerability in Arm Ltd Midgard GPU Kernel Driver, Arm Ltd Bifrost GPU Kernel Driver, Arm Ltd Valhall GPU Kernel Driver, Arm Ltd Arm 5th Gen GPU Architecture Kernel Driver allows a local non-privileged user to exploit a software race condition to perform improper memory processing operations. If the system’s memory is carefully prepared by the user, then this in turn cause a use-after-free.This issue affects Midgard GPU Kernel Driver: from r13p0 through r32p0; Bifrost GPU Kernel Driver: from r11p0 through r25p0; Valhall GPU Kernel Driver: from r19p0 through r25p0, from r29p0 through r46p0; Arm 5th Gen GPU Architecture Kernel Driver: from r41p0 through r46p0.

- [https://github.com/benchu985/jsn-al00-temp-root](https://github.com/benchu985/jsn-al00-temp-root) :  ![starts](https://img.shields.io/github/stars/benchu985/jsn-al00-temp-root.svg) ![forks](https://img.shields.io/github/forks/benchu985/jsn-al00-temp-root.svg)


## CVE-2022-0847
 A flaw was found in the way the "flags" member of the new pipe buffer structure was lacking proper initialization in copy_page_to_iter_pipe and push_pipe functions in the Linux kernel and could thus contain stale values. An unprivileged local user could use this flaw to write to pages in the page cache backed by read only files and as such escalate their privileges on the system.

- [https://github.com/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-](https://github.com/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-) :  ![starts](https://img.shields.io/github/stars/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-.svg) ![forks](https://img.shields.io/github/forks/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-.svg)


## CVE-2022-0492
 A vulnerability was found in the Linux kernel’s cgroup_release_agent_write in the kernel/cgroup/cgroup-v1.c function. This flaw, under certain circumstances, allows the use of the cgroups v1 release_agent feature to escalate privileges and bypass the namespace isolation unexpectedly.

- [https://github.com/Frank-lab-hash/syssec-lab4-cve-2022-0492](https://github.com/Frank-lab-hash/syssec-lab4-cve-2022-0492) :  ![starts](https://img.shields.io/github/stars/Frank-lab-hash/syssec-lab4-cve-2022-0492.svg) ![forks](https://img.shields.io/github/forks/Frank-lab-hash/syssec-lab4-cve-2022-0492.svg)


## CVE-2021-42574
 An issue was discovered in the Bidirectional Algorithm in the Unicode Specification through 14.0. It permits the visual reordering of characters via control sequences, which can be used to craft source code that renders different logic than the logical ordering of tokens ingested by compilers and interpreters. Adversaries can leverage this to encode source code for compilers accepting Unicode such that targeted vulnerabilities are introduced invisibly to human reviewers. NOTE: the Unicode Consortium offers the following alternative approach to presenting this concern. An issue is noted in the nature of international text that can affect applications that implement support for The Unicode Standard and the Unicode Bidirectional Algorithm (all versions). Due to text display behavior when text includes left-to-right and right-to-left characters, the visual order of tokens may be different from their logical order. Additionally, control characters needed to fully support the requirements of bidirectional text can further obfuscate the logical order of tokens. Unless mitigated, an adversary could craft source code such that the ordering of tokens perceived by human reviewers does not match what will be processed by a compiler/interpreter/etc. The Unicode Consortium has documented this class of vulnerability in its document, Unicode Technical Report #36, Unicode Security Considerations. The Unicode Consortium also provides guidance on mitigations for this class of issues in Unicode Technical Standard #39, Unicode Security Mechanisms, and in Unicode Standard Annex #31, Unicode Identifier and Pattern Syntax. Also, the BIDI specification allows applications to tailor the implementation in ways that can mitigate misleading visual reordering in program text; see HL4 in Unicode Standard Annex #9, Unicode Bidirectional Algorithm.

- [https://github.com/ta-amps/utf8-bidi-trojan-scan](https://github.com/ta-amps/utf8-bidi-trojan-scan) :  ![starts](https://img.shields.io/github/stars/ta-amps/utf8-bidi-trojan-scan.svg) ![forks](https://img.shields.io/github/forks/ta-amps/utf8-bidi-trojan-scan.svg)


## CVE-2020-15175
 In GLPI before version 9.5.2, the `​pluginimage.send.php​` endpoint allows a user to specify an image from a plugin. The parameters can be maliciously crafted to instead delete the .htaccess file for the files directory. Any user becomes able to read all the files and folders contained in “/files/”. Some of the sensitive information that is compromised are the user sessions, logs, and more. An attacker would be able to get the Administrators session token and use that to authenticate. The issue is patched in version 9.5.2.

- [https://github.com/foxcornlab/glpi-scanner](https://github.com/foxcornlab/glpi-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/glpi-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/glpi-scanner.svg)


## CVE-2020-1938
 When using the Apache JServ Protocol (AJP), care must be taken when trusting incoming connections to Apache Tomcat. Tomcat treats AJP connections as having higher trust than, for example, a similar HTTP connection. If such connections are available to an attacker, they can be exploited in ways that may be surprising. In Apache Tomcat 9.0.0.M1 to 9.0.0.30, 8.5.0 to 8.5.50 and 7.0.0 to 7.0.99, Tomcat shipped with an AJP Connector enabled by default that listened on all configured IP addresses. It was expected (and recommended in the security guide) that this Connector would be disabled if not required. This vulnerability report identified a mechanism that allowed: - returning arbitrary files from anywhere in the web application - processing any file in the web application as a JSP Further, if the web application allowed file upload and stored those files within the web application (or the attacker was able to control the content of the web application by some other means) then this, along with the ability to process a file as a JSP, made remote code execution possible. It is important to note that mitigation is only required if an AJP port is accessible to untrusted users. Users wishing to take a defence-in-depth approach and block the vector that permits returning arbitrary files and execution as JSP may upgrade to Apache Tomcat 9.0.31, 8.5.51 or 7.0.100 or later. A number of changes were made to the default AJP Connector configuration in 9.0.31 to harden the default configuration. It is likely that users upgrading to 9.0.31, 8.5.51 or 7.0.100 or later will need to make small changes to their configurations.

- [https://github.com/younestasra/CVE-2020-1938](https://github.com/younestasra/CVE-2020-1938) :  ![starts](https://img.shields.io/github/stars/younestasra/CVE-2020-1938.svg) ![forks](https://img.shields.io/github/forks/younestasra/CVE-2020-1938.svg)


## CVE-2017-6548
 Buffer overflows in networkmap on ASUS RT-N56U, RT-N66U, RT-AC66U, RT-N66R, RT-AC66R, RT-AC68U, RT-AC68R, RT-N66W, RT-AC66W, RT-AC87R, RT-AC87U, RT-AC51U, RT-AC68P, RT-N11P, RT-N12+, RT-N12E B1, RT-AC3200, RT-AC53U, RT-AC1750, RT-AC1900P, RT-N300, and RT-AC750 routers with firmware before 3.0.0.4.380.7378; RT-AC68W routers with firmware before 3.0.0.4.380.7266; and RT-N600, RT-N12+ B1, RT-N11P B1, RT-N12VP B1, RT-N12E C1, RT-N300 B1, and RT-N12+ Pro routers with firmware before 3.0.0.4.380.9488; and Asuswrt-Merlin firmware before 380.65_2 allow remote attackers to execute arbitrary code on the router via a long host or port in crafted multicast messages.

- [https://github.com/Igor-Pupk0/CVE-2017-6548](https://github.com/Igor-Pupk0/CVE-2017-6548) :  ![starts](https://img.shields.io/github/stars/Igor-Pupk0/CVE-2017-6548.svg) ![forks](https://img.shields.io/github/forks/Igor-Pupk0/CVE-2017-6548.svg)

