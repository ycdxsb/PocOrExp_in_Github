# Update 2026-12-21
## CVE-2026-152654
 The management console REST API of SonicWall SMA 1000 Series appliances running firmware version 12.4.x has an authentication bypass vulnerability. A remote, unauthenticated attacker who can reach the management interface can read the appliance configuration, including can change security-relevant settings. On appliances where SSH is reachable, the attacker may be able to take control of the underlying operating system.

- [https://github.com/0x45dd/CVE-2026-152654](https://github.com/0x45dd/CVE-2026-152654) :  ![starts](https://img.shields.io/github/stars/0x45dd/CVE-2026-152654.svg) ![forks](https://img.shields.io/github/forks/0x45dd/CVE-2026-152654.svg)


## CVE-2026-151113
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-151070
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-150630
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-150185
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-149818
 A use after free and an uncaught exception in the AsyncIO server (grpc.aio) of gRPC Python (grpcio) allow a remote attacker who can connect to the server to cause a denial of service and, on servers with registered methods, memory corruption that can lead to remote code execution, via an HTTP/2 request whose :path header (the method name) is not valid UTF-8. The request is processed before server interceptors and handlers run, including any authentication they perform. Turning the memory corruption into code execution also requires other RPCs that the attacker has open on the same server.

- [https://github.com/jeanmmiguel/CVE-2026-149818-POC](https://github.com/jeanmmiguel/CVE-2026-149818-POC) :  ![starts](https://img.shields.io/github/stars/jeanmmiguel/CVE-2026-149818-POC.svg) ![forks](https://img.shields.io/github/forks/jeanmmiguel/CVE-2026-149818-POC.svg)


## CVE-2026-147579
 AIO Sandbox through 1.11.0 contains an authentication bypass vulnerability that allows unauthenticated remote attackers to skip API-key checks because the nginx static-file exemption regex matches $request_uri including the query string. Attackers can append ?x=.json to protected GET endpoints like /v1/file/download and /v1/shell/ws to read arbitrary files and obtain a gem user shell with passwordless sudo to root.

- [https://github.com/numoru-ia/aio-sandbox-gateway-check](https://github.com/numoru-ia/aio-sandbox-gateway-check) :  ![starts](https://img.shields.io/github/stars/numoru-ia/aio-sandbox-gateway-check.svg) ![forks](https://img.shields.io/github/forks/numoru-ia/aio-sandbox-gateway-check.svg)


## CVE-2026-145930
Tsalolikhin independently reported it before and are credited below.

- [https://github.com/gagaltotal/CVE-2026-145930-poc](https://github.com/gagaltotal/CVE-2026-145930-poc) :  ![starts](https://img.shields.io/github/stars/gagaltotal/CVE-2026-145930-poc.svg) ![forks](https://img.shields.io/github/forks/gagaltotal/CVE-2026-145930-poc.svg)
- [https://github.com/leon1006965/PuraRoot](https://github.com/leon1006965/PuraRoot) :  ![starts](https://img.shields.io/github/stars/leon1006965/PuraRoot.svg) ![forks](https://img.shields.io/github/forks/leon1006965/PuraRoot.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/cybernerddd/IIS2Bleed-CVE-2026-145705-PoC-Toolkit](https://github.com/cybernerddd/IIS2Bleed-CVE-2026-145705-PoC-Toolkit) :  ![starts](https://img.shields.io/github/stars/cybernerddd/IIS2Bleed-CVE-2026-145705-PoC-Toolkit.svg) ![forks](https://img.shields.io/github/forks/cybernerddd/IIS2Bleed-CVE-2026-145705-PoC-Toolkit.svg)


## CVE-2026-143945
 A use-after-free in the JSON parser of V8, the JavaScript engine bundled with Node.js, lets malformed input corrupt process memory. When JSON.parse() rejects certain deeply nested, malformed documents, the iterative parser in JsonParser::ParseJsonValue() returns early from several syntax error paths without unwinding its continuation stack, so the per-level HandleScopes are closed out of order and a handle block that is still in use is released and later reused. The call throws a SyntaxError as expected, and catching it does not help, but the process keeps running with corrupted memory. A remote, unauthenticated attacker who can send JSON to an application, for example through a request body parsed with JSON.parse() or a framework JSON body parser, can crash the process and, as demonstrated to the project, execute arbitrary code. This vulnerability affects Node.js 26.x.

- [https://github.com/olise-j/CVE-2026-143945-poc](https://github.com/olise-j/CVE-2026-143945-poc) :  ![starts](https://img.shields.io/github/stars/olise-j/CVE-2026-143945-poc.svg) ![forks](https://img.shields.io/github/forks/olise-j/CVE-2026-143945-poc.svg)


## CVE-2026-143466
c26c192c3d48 ("udp: properly deal with xfrm encap and ADDRFORM").

- [https://github.com/BeiChouA/UAR-Android-CVE-2026-143466](https://github.com/BeiChouA/UAR-Android-CVE-2026-143466) :  ![starts](https://img.shields.io/github/stars/BeiChouA/UAR-Android-CVE-2026-143466.svg) ![forks](https://img.shields.io/github/forks/BeiChouA/UAR-Android-CVE-2026-143466.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/AwesomeHyper/CVE-2026-143204](https://github.com/AwesomeHyper/CVE-2026-143204) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-143204.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-143204.svg)
- [https://github.com/evnrowa/vivo-x500-lpe](https://github.com/evnrowa/vivo-x500-lpe) :  ![starts](https://img.shields.io/github/stars/evnrowa/vivo-x500-lpe.svg) ![forks](https://img.shields.io/github/forks/evnrowa/vivo-x500-lpe.svg)
- [https://github.com/caodaxian007/uar-419](https://github.com/caodaxian007/uar-419) :  ![starts](https://img.shields.io/github/stars/caodaxian007/uar-419.svg) ![forks](https://img.shields.io/github/forks/caodaxian007/uar-419.svg)
- [https://github.com/Ki123e/143204](https://github.com/Ki123e/143204) :  ![starts](https://img.shields.io/github/stars/Ki123e/143204.svg) ![forks](https://img.shields.io/github/forks/Ki123e/143204.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/johnlodan/nemesiis-rce](https://github.com/johnlodan/nemesiis-rce) :  ![starts](https://img.shields.io/github/stars/johnlodan/nemesiis-rce.svg) ![forks](https://img.shields.io/github/forks/johnlodan/nemesiis-rce.svg)
- [https://github.com/JustDanz/CVE-2026-142748](https://github.com/JustDanz/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/JustDanz/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/JustDanz/CVE-2026-142748.svg)
- [https://github.com/Cytadel-Cyber/nemesiis-checker](https://github.com/Cytadel-Cyber/nemesiis-checker) :  ![starts](https://img.shields.io/github/stars/Cytadel-Cyber/nemesiis-checker.svg) ![forks](https://img.shields.io/github/forks/Cytadel-Cyber/nemesiis-checker.svg)
- [https://github.com/lidrissiwalid/NemesIIS-CVE-2026-142748](https://github.com/lidrissiwalid/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/lidrissiwalid/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/lidrissiwalid/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/araizcorp/CVE-2026-142748-ORPHEUS-IIS](https://github.com/araizcorp/CVE-2026-142748-ORPHEUS-IIS) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-142748-ORPHEUS-IIS.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-142748-ORPHEUS-IIS.svg)
- [https://github.com/Iaramsri/NemesIIS-CVE-2026-142748](https://github.com/Iaramsri/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Iaramsri/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Iaramsri/NemesIIS-CVE-2026-142748.svg)


## CVE-2026-140097
 Vite is a frontend tooling framework for JavaScript. From 4.0.0 until 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7 in Vite, and prior to 1.5.1 in vite-plus, a network-exposed development server embeds request-derived module identifiers from the __vite-browser-external:suffix and __vite-optional-peer-dep:suffix virtual modules into trusted generated JavaScript without escaping. A remote unauthenticated attacker can inject an import that adds an outside file to the server.fs module allow list and can reach server-side evaluation through new Worker or import.meta.glob processing, allowing disclosure of local files and arbitrary code execution in the development-server process. This issue is fixed in Vite 6.4.6, 7.3.8, 8.1.7, 8.2.5, and 8.3.7, and in vite-plus 1.5.1.

- [https://github.com/Quaerendir/cve-2026-140097-vite-audit](https://github.com/Quaerendir/cve-2026-140097-vite-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-140097-vite-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-140097-vite-audit.svg)


## CVE-2026-131525
This vulnerability is due to a logic error during user authentication. An attacker could exploit this vulnerability by authenticating with a password that could be rejected and leave a stale remote access VPN authentication handle. A successful exploit could allow the attacker to reuse the remote access VPN authentication handle and connect with no authentication.

- [https://github.com/foxcornlab/cisco-asa-ftd-scanner](https://github.com/foxcornlab/cisco-asa-ftd-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/cisco-asa-ftd-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/cisco-asa-ftd-scanner.svg)


## CVE-2026-131524
This vulnerability is due to improper handling of an internal buffer. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to trigger a crash, resulting in a denial of service (DoS) condition, or to execute arbitrary code as root, possibly resulting in the complete compromise of the affected device.

- [https://github.com/foxcornlab/cisco-asa-ftd-scanner](https://github.com/foxcornlab/cisco-asa-ftd-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/cisco-asa-ftd-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/cisco-asa-ftd-scanner.svg)


## CVE-2026-128988
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-105537
 Use of uninitialized resource in Mailslot File System allows an authorized attacker to disclose information locally.

- [https://github.com/adilalperenciftci/msfs-cve-2026-105537](https://github.com/adilalperenciftci/msfs-cve-2026-105537) :  ![starts](https://img.shields.io/github/stars/adilalperenciftci/msfs-cve-2026-105537.svg) ![forks](https://img.shields.io/github/forks/adilalperenciftci/msfs-cve-2026-105537.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/aeroheaven/cve-2026-99491-kernel-elevate](https://github.com/aeroheaven/cve-2026-99491-kernel-elevate) :  ![starts](https://img.shields.io/github/stars/aeroheaven/cve-2026-99491-kernel-elevate.svg) ![forks](https://img.shields.io/github/forks/aeroheaven/cve-2026-99491-kernel-elevate.svg)
- [https://github.com/MaheshSharan/Vivo-T3Ultra-CVE-2026-99491](https://github.com/MaheshSharan/Vivo-T3Ultra-CVE-2026-99491) :  ![starts](https://img.shields.io/github/stars/MaheshSharan/Vivo-T3Ultra-CVE-2026-99491.svg) ![forks](https://img.shields.io/github/forks/MaheshSharan/Vivo-T3Ultra-CVE-2026-99491.svg)
- [https://github.com/shunyungwang/Root-My-Galaxy-S25](https://github.com/shunyungwang/Root-My-Galaxy-S25) :  ![starts](https://img.shields.io/github/stars/shunyungwang/Root-My-Galaxy-S25.svg) ![forks](https://img.shields.io/github/forks/shunyungwang/Root-My-Galaxy-S25.svg)
- [https://github.com/mense/S24U-99491-RootTimer](https://github.com/mense/S24U-99491-RootTimer) :  ![starts](https://img.shields.io/github/stars/mense/S24U-99491-RootTimer.svg) ![forks](https://img.shields.io/github/forks/mense/S24U-99491-RootTimer.svg)
- [https://github.com/cv-superding/stepx-neo-temp-root](https://github.com/cv-superding/stepx-neo-temp-root) :  ![starts](https://img.shields.io/github/stars/cv-superding/stepx-neo-temp-root.svg) ![forks](https://img.shields.io/github/forks/cv-superding/stepx-neo-temp-root.svg)
- [https://github.com/Cast131/uhidroot](https://github.com/Cast131/uhidroot) :  ![starts](https://img.shields.io/github/stars/Cast131/uhidroot.svg) ![forks](https://img.shields.io/github/forks/Cast131/uhidroot.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/xiaohainb666/cve-2026-99235-vivo6.12](https://github.com/xiaohainb666/cve-2026-99235-vivo6.12) :  ![starts](https://img.shields.io/github/stars/xiaohainb666/cve-2026-99235-vivo6.12.svg) ![forks](https://img.shields.io/github/forks/xiaohainb666/cve-2026-99235-vivo6.12.svg)
- [https://github.com/MaheshSharan/CVE-2026-99235-Vivo-T3_Ultra](https://github.com/MaheshSharan/CVE-2026-99235-Vivo-T3_Ultra) :  ![starts](https://img.shields.io/github/stars/MaheshSharan/CVE-2026-99235-Vivo-T3_Ultra.svg) ![forks](https://img.shields.io/github/forks/MaheshSharan/CVE-2026-99235-Vivo-T3_Ultra.svg)


## CVE-2026-98499
such a descriptor trips KASAN before the patch and not after it.

- [https://github.com/MaheshSharan/Vivo-T3Ultra-CVE-2026-99491](https://github.com/MaheshSharan/Vivo-T3Ultra-CVE-2026-99491) :  ![starts](https://img.shields.io/github/stars/MaheshSharan/Vivo-T3Ultra-CVE-2026-99491.svg) ![forks](https://img.shields.io/github/forks/MaheshSharan/Vivo-T3Ultra-CVE-2026-99491.svg)
- [https://github.com/Cast131/uhidroot](https://github.com/Cast131/uhidroot) :  ![starts](https://img.shields.io/github/stars/Cast131/uhidroot.svg) ![forks](https://img.shields.io/github/forks/Cast131/uhidroot.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/shunyungwang/Root-My-Galaxy-S25](https://github.com/shunyungwang/Root-My-Galaxy-S25) :  ![starts](https://img.shields.io/github/stars/shunyungwang/Root-My-Galaxy-S25.svg) ![forks](https://img.shields.io/github/forks/shunyungwang/Root-My-Galaxy-S25.svg)


## CVE-2026-95855
 CircleCI MCP Server enables MCP-compatible clients to interact with CircleCI. Prior to 0.17.0, the local HTTP transport does not validate Host and Origin headers, allowing a malicious webpage to use DNS rebinding to reach a victim local MCP endpoint and invoke tools with the server-held CircleCI Personal Access Token after the victim visits the page. The attacker can run pipelines, rerun workflows, or initiate rollbacks with the victim token permissions. This issue is fixed in version 0.17.0.

- [https://github.com/ManoelVictorD/mcp-sem-rebinding](https://github.com/ManoelVictorD/mcp-sem-rebinding) :  ![starts](https://img.shields.io/github/stars/ManoelVictorD/mcp-sem-rebinding.svg) ![forks](https://img.shields.io/github/forks/ManoelVictorD/mcp-sem-rebinding.svg)


## CVE-2026-66748
 Camaleon CMS versions 2.1.1 through 2.9.1 contains an authenticated remote code execution vulnerability that allows users with custom_fields manage permission to execute arbitrary Ruby code by supplying a malicious expression through the select_eval custom field type. Attackers can store an attacker-controlled Ruby expression in the field options command parameter, which is evaluated via instance_eval within an ERB view whenever a post edit page is rendered, achieving server-side code execution with web server process privileges.

- [https://github.com/arielmazor/CVE-2026-66748](https://github.com/arielmazor/CVE-2026-66748) :  ![starts](https://img.shields.io/github/stars/arielmazor/CVE-2026-66748.svg) ![forks](https://img.shields.io/github/forks/arielmazor/CVE-2026-66748.svg)


## CVE-2026-43720
 A use-after-free issue was addressed with improved memory management. This issue is fixed in Safari 26.5.2, iOS 18.7.10 and iPadOS 18.7.10, iOS 26.5.2 and iPadOS 26.5.2, macOS Tahoe 26.5.2, tvOS 26.6, visionOS 26.6, watchOS 26.6. Processing maliciously crafted web content may lead to an unexpected Safari crash.

- [https://github.com/pinkythegawd/PS5-14.23-Research](https://github.com/pinkythegawd/PS5-14.23-Research) :  ![starts](https://img.shields.io/github/stars/pinkythegawd/PS5-14.23-Research.svg) ![forks](https://img.shields.io/github/forks/pinkythegawd/PS5-14.23-Research.svg)


## CVE-2026-43503
so segments drawing frags from frag_list members carry the marker.

- [https://github.com/nu11thing/px4tmproot](https://github.com/nu11thing/px4tmproot) :  ![starts](https://img.shields.io/github/stars/nu11thing/px4tmproot.svg) ![forks](https://img.shields.io/github/forks/nu11thing/px4tmproot.svg)


## CVE-2026-30007
 XnSoft NConvert 7.230 is vulnerable to Use-After-Free via a crafted .tiff file

- [https://github.com/lordjerry0x01/nconvert-cve-2026-30007-rce-poc](https://github.com/lordjerry0x01/nconvert-cve-2026-30007-rce-poc) :  ![starts](https://img.shields.io/github/stars/lordjerry0x01/nconvert-cve-2026-30007-rce-poc.svg) ![forks](https://img.shields.io/github/forks/lordjerry0x01/nconvert-cve-2026-30007-rce-poc.svg)


## CVE-2026-24061
 telnetd in GNU Inetutils through 2.7 allows remote authentication bypass via a "-f root" value for the USER environment variable.

- [https://github.com/araizcorp/CVE-2026-24061-ROOTLINE](https://github.com/araizcorp/CVE-2026-24061-ROOTLINE) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-24061-ROOTLINE.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-24061-ROOTLINE.svg)


## CVE-2026-23448
express the NDP-plus-DPE-array size more clearly.

- [https://github.com/tobgaertner/cdc-ncm-ndp-bounds-check](https://github.com/tobgaertner/cdc-ncm-ndp-bounds-check) :  ![starts](https://img.shields.io/github/stars/tobgaertner/cdc-ncm-ndp-bounds-check.svg) ![forks](https://img.shields.io/github/forks/tobgaertner/cdc-ncm-ndp-bounds-check.svg)


## CVE-2026-23447
Compile-tested only.

- [https://github.com/tobgaertner/cdc-ncm-ndp-bounds-check](https://github.com/tobgaertner/cdc-ncm-ndp-bounds-check) :  ![starts](https://img.shields.io/github/stars/tobgaertner/cdc-ncm-ndp-bounds-check.svg) ![forks](https://img.shields.io/github/forks/tobgaertner/cdc-ncm-ndp-bounds-check.svg)


## CVE-2026-22200
 Enhancesoft osTicket versions 1.18.x prior to 1.18.3 and 1.17.x prior to 1.17.7 contain an arbitrary file read vulnerability in the ticket PDF export functionality. A remote attacker can submit a ticket containing crafted rich-text HTML that includes PHP filter expressions which are insufficiently sanitized before being processed by the mPDF PDF generator during export. When the attacker exports the ticket to PDF, the generated PDF can embed the contents of attacker-selected files from the server filesystem as bitmap images, allowing disclosure of sensitive local files in the context of the osTicket application user. This issue is exploitable in default configurations where guests may create tickets and access ticket status, or where self-registration is enabled.

- [https://github.com/araizcorp/CVE-2026-22200-THREADFALL](https://github.com/araizcorp/CVE-2026-22200-THREADFALL) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-22200-THREADFALL.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-22200-THREADFALL.svg)


## CVE-2026-15597
 A security flaw has been discovered in SourceCodester Class and Exam Timetabling System 1.0/2.php. This affects an unknown function of the file /edit_exam2.php. Performing a manipulation of the argument ID results in sql injection. The attack can be initiated remotely. The exploit has been released to the public and may be used for attacks.

- [https://github.com/miguelgonpam/CVE-2026-155970](https://github.com/miguelgonpam/CVE-2026-155970) :  ![starts](https://img.shields.io/github/stars/miguelgonpam/CVE-2026-155970.svg) ![forks](https://img.shields.io/github/forks/miguelgonpam/CVE-2026-155970.svg)


## CVE-2026-12537
 Improper Neutralization used in an OS Command in the container launcher in Google Gemini CLI (versions prior to 0.39.1) and run-gemini-cli GitHub Action (versions prior to 0.1.22) on headless CI platforms allows an unprivileged attacker to achieve pre-sandbox host-level code execution a maliciously crafted .gemini/.env file.

- [https://github.com/intius/preagent-gate](https://github.com/intius/preagent-gate) :  ![starts](https://img.shields.io/github/stars/intius/preagent-gate.svg) ![forks](https://img.shields.io/github/forks/intius/preagent-gate.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619](https://github.com/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/nurlanchip/PHP2SHELL-POC-Lab-CVE-2026-109618-CVE-2026-109619.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/heyang1743/JAD-AL80-CVE-2026-43499](https://github.com/heyang1743/JAD-AL80-CVE-2026-43499) :  ![starts](https://img.shields.io/github/stars/heyang1743/JAD-AL80-CVE-2026-43499.svg) ![forks](https://img.shields.io/github/forks/heyang1743/JAD-AL80-CVE-2026-43499.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)


## CVE-2025-24071
 Exposure of sensitive information to an unauthorized actor in Windows File Explorer allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/ravensec-co-uk/CVE-2025-24054_PoC](https://github.com/ravensec-co-uk/CVE-2025-24054_PoC) :  ![starts](https://img.shields.io/github/stars/ravensec-co-uk/CVE-2025-24054_PoC.svg) ![forks](https://img.shields.io/github/forks/ravensec-co-uk/CVE-2025-24054_PoC.svg)


## CVE-2025-24054
 External control of file name or path in Windows NTLM allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/ravensec-co-uk/CVE-2025-24054_PoC](https://github.com/ravensec-co-uk/CVE-2025-24054_PoC) :  ![starts](https://img.shields.io/github/stars/ravensec-co-uk/CVE-2025-24054_PoC.svg) ![forks](https://img.shields.io/github/forks/ravensec-co-uk/CVE-2025-24054_PoC.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg)


## CVE-2025-2992
 A vulnerability classified as critical was found in Tenda FH1202 1.2.0.14(408). Affected by this vulnerability is an unknown functionality of the file /goform/AdvSetWrlsafeset of the component Web Management Interface. The manipulation leads to improper access controls. The attack can be launched remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/Afrika-Vuln-Lab/js-web-nextjs-cve-2025-29927](https://github.com/Afrika-Vuln-Lab/js-web-nextjs-cve-2025-29927) :  ![starts](https://img.shields.io/github/stars/Afrika-Vuln-Lab/js-web-nextjs-cve-2025-29927.svg) ![forks](https://img.shields.io/github/forks/Afrika-Vuln-Lab/js-web-nextjs-cve-2025-29927.svg)


## CVE-2021-44595
 Wondershare Dr. Fone Latest version as of 2021-12-06 is vulnerable to Incorrect Access Control. A normal user can send manually crafted packets to the ElevationService.exe and execute arbitrary code without any validation with SYSTEM privileges.

- [https://github.com/hackpatato/cve-2021-44595](https://github.com/hackpatato/cve-2021-44595) :  ![starts](https://img.shields.io/github/stars/hackpatato/cve-2021-44595.svg) ![forks](https://img.shields.io/github/forks/hackpatato/cve-2021-44595.svg)


## CVE-2021-43798
 Grafana is an open-source platform for monitoring and observability. Grafana versions 8.0.0-beta1 through 8.3.0 (except for patched versions) iss vulnerable to directory traversal, allowing access to local files. The vulnerable URL path is: `grafana_host_url/public/plugins//`, where is the plugin ID for any installed plugin. At no time has Grafana Cloud been vulnerable. Users are advised to upgrade to patched versions 8.0.7, 8.1.8, 8.2.7, or 8.3.1. The GitHub Security Advisory contains more information about vulnerable URL paths, mitigation, and the disclosure timeline.

- [https://github.com/airou999/CVE-2021-43798-Grafana-Directory-Traversal-PoC](https://github.com/airou999/CVE-2021-43798-Grafana-Directory-Traversal-PoC) :  ![starts](https://img.shields.io/github/stars/airou999/CVE-2021-43798-Grafana-Directory-Traversal-PoC.svg) ![forks](https://img.shields.io/github/forks/airou999/CVE-2021-43798-Grafana-Directory-Traversal-PoC.svg)


## CVE-2021-42013
 It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue only affects Apache 2.4.49 and Apache 2.4.50 and not earlier versions.

- [https://github.com/ilostmypassword/Melissae-Honeypot-Framework](https://github.com/ilostmypassword/Melissae-Honeypot-Framework) :  ![starts](https://img.shields.io/github/stars/ilostmypassword/Melissae-Honeypot-Framework.svg) ![forks](https://img.shields.io/github/forks/ilostmypassword/Melissae-Honeypot-Framework.svg)


## CVE-2021-41773
 A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.

- [https://github.com/ilostmypassword/Melissae-Honeypot-Framework](https://github.com/ilostmypassword/Melissae-Honeypot-Framework) :  ![starts](https://img.shields.io/github/stars/ilostmypassword/Melissae-Honeypot-Framework.svg) ![forks](https://img.shields.io/github/forks/ilostmypassword/Melissae-Honeypot-Framework.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/skentagon/CVE-2021-41773](https://github.com/skentagon/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/skentagon/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/skentagon/CVE-2021-41773.svg)
- [https://github.com/vuongnv3389-sec/cve-2021-41773](https://github.com/vuongnv3389-sec/cve-2021-41773) :  ![starts](https://img.shields.io/github/stars/vuongnv3389-sec/cve-2021-41773.svg) ![forks](https://img.shields.io/github/forks/vuongnv3389-sec/cve-2021-41773.svg)
- [https://github.com/Fa1c0n35/CVE-2021-41773](https://github.com/Fa1c0n35/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/Fa1c0n35/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/Fa1c0n35/CVE-2021-41773.svg)
- [https://github.com/0xrogg/CVE-2021-41773](https://github.com/0xrogg/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/0xrogg/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/0xrogg/CVE-2021-41773.svg)
- [https://github.com/ch4os443/CVE-2021-41773](https://github.com/ch4os443/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/ch4os443/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/ch4os443/CVE-2021-41773.svg)


## CVE-2020-29661
 A locking issue was discovered in the tty subsystem of the Linux kernel through 5.9.13. drivers/tty/tty_jobctrl.c allows a use-after-free attack against TIOCSPGRP, aka CID-54ffccbf053b.

- [https://github.com/kellyelton/gillbreak](https://github.com/kellyelton/gillbreak) :  ![starts](https://img.shields.io/github/stars/kellyelton/gillbreak.svg) ![forks](https://img.shields.io/github/forks/kellyelton/gillbreak.svg)


## CVE-2020-19248
 SQL Injection vulnerability in PbootCMS 1.4.1 in parsing if statements in templates, resulting in a malicious user's ability to contaminate template content by searching for page contamination URLs, thus triggering vulnerabilities when the program uses eval statements to parse templates.

- [https://github.com/six5coins/pbootcms-1x-ssti-research](https://github.com/six5coins/pbootcms-1x-ssti-research) :  ![starts](https://img.shields.io/github/stars/six5coins/pbootcms-1x-ssti-research.svg) ![forks](https://img.shields.io/github/forks/six5coins/pbootcms-1x-ssti-research.svg)


## CVE-2018-1002200
 plexus-archiver before 3.6.0 is vulnerable to directory traversal, allowing attackers to write to arbitrary files via a ../ (dot dot slash) in an archive entry that is mishandled during extraction. This vulnerability is also known as 'Zip-Slip'.

- [https://github.com/johnyProDev/CVE-2018-1002200-Analysis-Detection-Modelling](https://github.com/johnyProDev/CVE-2018-1002200-Analysis-Detection-Modelling) :  ![starts](https://img.shields.io/github/stars/johnyProDev/CVE-2018-1002200-Analysis-Detection-Modelling.svg) ![forks](https://img.shields.io/github/forks/johnyProDev/CVE-2018-1002200-Analysis-Detection-Modelling.svg)


## CVE-2017-11882
 Microsoft Office 2007 Service Pack 3, Microsoft Office 2010 Service Pack 2, Microsoft Office 2013 Service Pack 1, and Microsoft Office 2016 allow an attacker to run arbitrary code in the context of the current user by failing to properly handle objects in memory, aka "Microsoft Office Memory Corruption Vulnerability". This CVE ID is unique from CVE-2017-11884.

- [https://github.com/crycetmostesia/CVE-2017-11882-py3](https://github.com/crycetmostesia/CVE-2017-11882-py3) :  ![starts](https://img.shields.io/github/stars/crycetmostesia/CVE-2017-11882-py3.svg) ![forks](https://img.shields.io/github/forks/crycetmostesia/CVE-2017-11882-py3.svg)


## CVE-2016-5195
 Race condition in mm/gup.c in the Linux kernel 2.x through 4.x before 4.8.3 allows local users to gain privileges by leveraging incorrect handling of a copy-on-write (COW) feature to write to a read-only memory mapping, as exploited in the wild in October 2016, aka "Dirty COW."

- [https://github.com/vluxdev/lenovo-a1000g-mt8317-A412_01_09_130907-kernel-3.4.0-root-cve-2016-5195](https://github.com/vluxdev/lenovo-a1000g-mt8317-A412_01_09_130907-kernel-3.4.0-root-cve-2016-5195) :  ![starts](https://img.shields.io/github/stars/vluxdev/lenovo-a1000g-mt8317-A412_01_09_130907-kernel-3.4.0-root-cve-2016-5195.svg) ![forks](https://img.shields.io/github/forks/vluxdev/lenovo-a1000g-mt8317-A412_01_09_130907-kernel-3.4.0-root-cve-2016-5195.svg)


## CVE-2014-3704
 The expandArguments function in the database abstraction API in Drupal core 7.x before 7.32 does not properly construct prepared statements, which allows remote attackers to conduct SQL injection attacks via an array containing crafted keys.

- [https://github.com/Mohamed-Koko/vulnhub-DC1-pentest-lab](https://github.com/Mohamed-Koko/vulnhub-DC1-pentest-lab) :  ![starts](https://img.shields.io/github/stars/Mohamed-Koko/vulnhub-DC1-pentest-lab.svg) ![forks](https://img.shields.io/github/forks/Mohamed-Koko/vulnhub-DC1-pentest-lab.svg)

