# Update 2026-12-28
## CVE-2026-160212
 MySqlConnector 2.4.0 before 3.1.0 contains an improper certificate validation vulnerability in ServerSession that accepts any TLS certificate before authentication with SslMode=VerifyCA or VerifyFull. Network-positioned attackers can present any certificate, relay the server scramble and replay the client response to obtain authenticated database sessions as the application's account.

- [https://github.com/superslop/CVE-2026-160212](https://github.com/superslop/CVE-2026-160212) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160212.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160212.svg)


## CVE-2026-160203
 The Indie Stone Project Zomboid before Build 42.23 contains a path traversal vulnerability in ServerSettings.saveSpawnPointsFile that allows malicious Lua mods to write files outside the server settings folder. Attackers can supply a ../ relative path and newline-injected profession names to write attacker-controlled lines into the Windows Startup folder, achieving code execution outside the Lua sandbox.

- [https://github.com/drbloop2000/Project-Zomboid-RCE](https://github.com/drbloop2000/Project-Zomboid-RCE) :  ![starts](https://img.shields.io/github/stars/drbloop2000/Project-Zomboid-RCE.svg) ![forks](https://img.shields.io/github/forks/drbloop2000/Project-Zomboid-RCE.svg)


## CVE-2026-160093
 OpenSign before 3.3.1 contains a missing authorization vulnerability in the Parse class defaultdata_Otp that allows unauthenticated attackers to forge email login codes for any account. Attackers holding the public Parse application ID can write a chosen code via the Parse REST API, then call AuthLoginAsMail to obtain the victim's session token.

- [https://github.com/superslop/CVE-2026-160093](https://github.com/superslop/CVE-2026-160093) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160093.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160093.svg)


## CVE-2026-160089
 CharLS 1.0 before 2.4.6 contains a heap buffer over-read in jls_codec_factory::create_codec() that selects a single-component codec for sample-interleaved scans with non-default RESET values. Remote attackers can supply crafted JPEG-LS files to read past heap line buffers on every row, leaking heap memory as pixel data while decoding reports success.

- [https://github.com/D7EAD/CVE-2026-160089](https://github.com/D7EAD/CVE-2026-160089) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-160089.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-160089.svg)


## CVE-2026-160088
 Teable before 2026-11-26T23-38-15Z.4093 contains an improper authentication vulnerability in AppleStrategy.readProfile() that trusts the unsigned user email field in the Apple callback. Unauthenticated attackers can omit the email scope and submit a victim's email to POST /api/auth/apple/callback, taking over any account including the admin.

- [https://github.com/superslop/CVE-2026-160088](https://github.com/superslop/CVE-2026-160088) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160088.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160088.svg)


## CVE-2026-160087
 authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication bypass vulnerability in OAuth2 federated JWT handling that matches users only by username. Attackers who get a federated OIDC source to issue a JWT with a chosen username can obtain tokens as that existing user and convert the account into a service account.

- [https://github.com/googlesky/CVE-2026-160087](https://github.com/googlesky/CVE-2026-160087) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-160087.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-160087.svg)
- [https://github.com/superslop/CVE-2026-160087](https://github.com/superslop/CVE-2026-160087) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160087.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160087.svg)


## CVE-2026-160086
 authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication bypass vulnerability in the proxy outpost's nginx forward-auth handler that lets requests skip session checks. Unauthenticated attackers can send crafted paths beginning with /outpost.goauthentik.io containing encoded traversal sequences, which nginx resolves to protected upstream resources, gaining anonymous read and write access to protected applications.

- [https://github.com/superslop/CVE-2026-160086](https://github.com/superslop/CVE-2026-160086) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160086.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160086.svg)


## CVE-2026-160082
 jackc pgx 5.0.0 before 5.14.0 contains an improper certificate host validation vulnerability in configTLS() in pgconn/config.go when sslmode=verify-ca is used without a root certificate. Network attackers holding any publicly trusted certificate can impersonate the PostgreSQL server to capture client passwords and read or alter query traffic.

- [https://github.com/googlesky/CVE-2026-160082](https://github.com/googlesky/CVE-2026-160082) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-160082.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-160082.svg)
- [https://github.com/superslop/CVE-2026-160082](https://github.com/superslop/CVE-2026-160082) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160082.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160082.svg)


## CVE-2026-159710
 An authorization bypass in the getNotes WebSocket command handler (meshuser.js) in MeshCentral before 1.3.3 allows a remote authenticated user who has the "Manage Users" permission and is restricted to specific user groups to read the notes of users outside those groups, including full administrators, by sending a getNotes request with the target user's ID. The setNotes handler enforced this group restriction, but getNotes did not. Notes may contain sensitive information such as credentials.

- [https://github.com/tarxtuga/CVE-2026-159710](https://github.com/tarxtuga/CVE-2026-159710) :  ![starts](https://img.shields.io/github/stars/tarxtuga/CVE-2026-159710.svg) ![forks](https://img.shields.io/github/forks/tarxtuga/CVE-2026-159710.svg)


## CVE-2026-159651
 anacron 2.3-46 through 2.3-53, including 2.3 before 2.3-50ubuntu1.1 in Ubuntu 26.10 (Stonking), has a local code-execution backdoor, exploitable by a user able to create /tmp content that matches a specific SHA-256 hash. This backdoored software executed by default, as root, in a current production non-LTS Linux desktop distribution (on initial release; later patched). A mitigating factor is that exploitation generally requires local access, and the content that matches the specific hash may realistically only be known by the backdoor's author. 2.3-53.1 is a fixed version.

- [https://github.com/superslop/CVE-2026-159651](https://github.com/superslop/CVE-2026-159651) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-159651.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-159651.svg)
- [https://github.com/sweetpotatohack/CVE-2026-159651](https://github.com/sweetpotatohack/CVE-2026-159651) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-159651.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-159651.svg)
- [https://github.com/joomo-enterprises/anacron-cve-2026-159651](https://github.com/joomo-enterprises/anacron-cve-2026-159651) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/anacron-cve-2026-159651.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/anacron-cve-2026-159651.svg)
- [https://github.com/XsanFlip/anacron-cve-2026-159651-checker](https://github.com/XsanFlip/anacron-cve-2026-159651-checker) :  ![starts](https://img.shields.io/github/stars/XsanFlip/anacron-cve-2026-159651-checker.svg) ![forks](https://img.shields.io/github/forks/XsanFlip/anacron-cve-2026-159651-checker.svg)
- [https://github.com/williamdocarmo/lab-porta-na-mensagem](https://github.com/williamdocarmo/lab-porta-na-mensagem) :  ![starts](https://img.shields.io/github/stars/williamdocarmo/lab-porta-na-mensagem.svg) ![forks](https://img.shields.io/github/forks/williamdocarmo/lab-porta-na-mensagem.svg)
- [https://github.com/nhh/anacron-backdoor-research](https://github.com/nhh/anacron-backdoor-research) :  ![starts](https://img.shields.io/github/stars/nhh/anacron-backdoor-research.svg) ![forks](https://img.shields.io/github/forks/nhh/anacron-backdoor-research.svg)


## CVE-2026-159640
 Dokploy 0.28.0 before 0.31.0 contains an OS command injection and path traversal vulnerability in generateApplyPatchesCommand() that allows authenticated users to inject shell commands via an unsanitized patch filePath. Attackers with service create permission can store a patch via patch.create or patch.saveFileAsPatch containing command substitution or ../ sequences to execute commands or modify files outside the code directory during deployment.

- [https://github.com/googlesky/CVE-2026-159640](https://github.com/googlesky/CVE-2026-159640) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-159640.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-159640.svg)
- [https://github.com/superslop/CVE-2026-159640](https://github.com/superslop/CVE-2026-159640) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-159640.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-159640.svg)


## CVE-2026-159626
 HAProxy 3.5.0 before 3.5.2 contains a heap-based buffer overflow in ssl_ocsp_create_request_details() that serializes OCSP requests into a fixed-size buffer without length checks. Remote attackers can present a client certificate with an oversized serialNumber to a TLS frontend running do-ocsp-request, overflowing the heap and crashing the worker process.

- [https://github.com/superslop/CVE-2026-159626](https://github.com/superslop/CVE-2026-159626) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-159626.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-159626.svg)


## CVE-2026-159580
 Argo CD from 2.8.0 before 2.10.0 fails to enforce the --allowed-scm-providers allowlist for Bitbucket Cloud and Azure DevOps pull request generators. Non-admin users who can manage ApplicationSets can point generators at attacker-controlled hosts with a tokenRef to leak secrets like argocd-secret and mint admin tokens.

- [https://github.com/googlesky/CVE-2026-159580](https://github.com/googlesky/CVE-2026-159580) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-159580.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-159580.svg)


## CVE-2026-159430
 phpRedisAdmin through 1.29.0 contains a command injection vulnerability in export_redis() in export.php that escapes exported keys and values only with addslashes(), leaving newline characters intact. Attackers who can store keys or values in Redis can embed newlines followed by Redis commands that execute when an administrator replays the export with redis-cli.

- [https://github.com/yora1928/CVE-2026-159430-phpRedisAdmin-Export-Injection](https://github.com/yora1928/CVE-2026-159430-phpRedisAdmin-Export-Injection) :  ![starts](https://img.shields.io/github/stars/yora1928/CVE-2026-159430-phpRedisAdmin-Export-Injection.svg) ![forks](https://img.shields.io/github/forks/yora1928/CVE-2026-159430-phpRedisAdmin-Export-Injection.svg)


## CVE-2026-157312
 Proxmox VE spiceterm before 3.4.3 contains an integer overflow in init_spiceterm() that allows users with VM.Console permission to overflow the heap by sending unclamped terminal dimensions. Attackers can send a crafted VD_AGENT_MONITORS_CONFIG message over a SPICE console to wrap the cell buffer size and execute commands as root on the host.

- [https://github.com/momika233/CVE-2026-157312](https://github.com/momika233/CVE-2026-157312) :  ![starts](https://img.shields.io/github/stars/momika233/CVE-2026-157312.svg) ![forks](https://img.shields.io/github/forks/momika233/CVE-2026-157312.svg)


## CVE-2026-156569
 Webmin through 2.680 contains an authentication bypass vulnerability in miniserv's full PAM conversation login that allows unauthenticated attackers to forge successful logins via whitespace field injection. Attackers can insert spaces and extra fields into the Host header or username so a failed PAM login is parsed as success, gaining root sessions and executing OS commands.

- [https://github.com/Nxploited/CVE-2026-156569](https://github.com/Nxploited/CVE-2026-156569) :  ![starts](https://img.shields.io/github/stars/Nxploited/CVE-2026-156569.svg) ![forks](https://img.shields.io/github/forks/Nxploited/CVE-2026-156569.svg)


## CVE-2026-155101
 A Unicode case-handling mismatch in the password reset feature of MongoDB Ops Manager lets an unauthenticated party, on installations where self-registration is enabled (the default), set the password of another local user account, including the Global Owner. This may result in full administrative access to the Ops Manager installation, unauthorized reading and changing of data in every organization and project, and loss of access for the affected user.

- [https://github.com/gagaltotal/CVE-2026-155101-poc](https://github.com/gagaltotal/CVE-2026-155101-poc) :  ![starts](https://img.shields.io/github/stars/gagaltotal/CVE-2026-155101-poc.svg) ![forks](https://img.shields.io/github/forks/gagaltotal/CVE-2026-155101-poc.svg)


## CVE-2026-151083
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-150728
This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-147724
 The Bricksforge plugin for WordPress is vulnerable to Unauthenticated Arbitrary File Upload leading to Remote Code Execution in all versions up to, and including, 4.1.0. Bricksforge's 3D Model element registers an 'add_attachment' hook that, for any newly created attachment ending in .zip, extracts the archive server-side with ZipArchive::extractTo() into the web-served directory wp-content/uploads/bricksforge/models/{attachment_id}/ (which has no .htaccess or index.php guard). The plugin only CHECKS that one archive entry name contains '.glb'/'.gltf'; it then extracts ALL entries - arbitrary .php files included - without validating entry names or extensions. Separately, the Pro Forms upload routes /wp-json/bricksforge/v1/form_file_upload and /form_submit are gated only by a wp_rest nonce, which is exposed to unauthenticated visitors. Chaining both, an unauthenticated attacker submits a crafted ZIP (a dummy .glb plus a PHP webshell) through a public Pro Form whose file field accepts the 'zip' type; the file is added to the Media Library, add_attachment fires, unzip_model() extracts the webshell to a publicly reachable path, and requesting it yields remote code execution in the web-server context.

- [https://github.com/im0xfay/CVE-2026-147724](https://github.com/im0xfay/CVE-2026-147724) :  ![starts](https://img.shields.io/github/stars/im0xfay/CVE-2026-147724.svg) ![forks](https://img.shields.io/github/forks/im0xfay/CVE-2026-147724.svg)


## CVE-2026-146294
exec, so no new dependency is introduced.

- [https://github.com/tsalulsatou/CVE-2026-146294-PoC-perf-remove-on-exec-UAF](https://github.com/tsalulsatou/CVE-2026-146294-PoC-perf-remove-on-exec-UAF) :  ![starts](https://img.shields.io/github/stars/tsalulsatou/CVE-2026-146294-PoC-perf-remove-on-exec-UAF.svg) ![forks](https://img.shields.io/github/forks/tsalulsatou/CVE-2026-146294-PoC-perf-remove-on-exec-UAF.svg)


## CVE-2026-145930
Tsalolikhin independently reported it before and are credited below.

- [https://github.com/Luscious8/-CVE-2026-145930](https://github.com/Luscious8/-CVE-2026-145930) :  ![starts](https://img.shields.io/github/stars/Luscious8/-CVE-2026-145930.svg) ![forks](https://img.shields.io/github/forks/Luscious8/-CVE-2026-145930.svg)
- [https://github.com/Koshmare-Blossom/DirtyWrap-go](https://github.com/Koshmare-Blossom/DirtyWrap-go) :  ![starts](https://img.shields.io/github/stars/Koshmare-Blossom/DirtyWrap-go.svg) ![forks](https://img.shields.io/github/forks/Koshmare-Blossom/DirtyWrap-go.svg)


## CVE-2026-145459
 The issue was addressed by restricting folders where SQLite databases are processed during backup. This issue is fixed in iOS 27.3.1 and iPadOS 27.3.1. Processing a maliciously crafted SQLite database may lead to arbitrary code execution. Apple is aware of a report that this issue may have been exploited in an extremely sophisticated attack against specific targeted individuals on versions of iOS before iOS 27.3.

- [https://github.com/joomo-enterprises/ios-cve-2026-145459](https://github.com/joomo-enterprises/ios-cve-2026-145459) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/ios-cve-2026-145459.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/ios-cve-2026-145459.svg)


## CVE-2026-143466
c26c192c3d48 ("udp: properly deal with xfrm encap and ADDRFORM").

- [https://github.com/NanalyCollins/cve-2026-143466-sukisu-nova](https://github.com/NanalyCollins/cve-2026-143466-sukisu-nova) :  ![starts](https://img.shields.io/github/stars/NanalyCollins/cve-2026-143466-sukisu-nova.svg) ![forks](https://img.shields.io/github/forks/NanalyCollins/cve-2026-143466-sukisu-nova.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/lingling1145145/K90Max-Dimensity-Root](https://github.com/lingling1145145/K90Max-Dimensity-Root) :  ![starts](https://img.shields.io/github/stars/lingling1145145/K90Max-Dimensity-Root.svg) ![forks](https://img.shields.io/github/forks/lingling1145145/K90Max-Dimensity-Root.svg)
- [https://github.com/carry1173567519/honor-ptp-rootone-three-channel](https://github.com/carry1173567519/honor-ptp-rootone-three-channel) :  ![starts](https://img.shields.io/github/stars/carry1173567519/honor-ptp-rootone-three-channel.svg) ![forks](https://img.shields.io/github/forks/carry1173567519/honor-ptp-rootone-three-channel.svg)
- [https://github.com/imeiplus/cve-2026-143204](https://github.com/imeiplus/cve-2026-143204) :  ![starts](https://img.shields.io/github/stars/imeiplus/cve-2026-143204.svg) ![forks](https://img.shields.io/github/forks/imeiplus/cve-2026-143204.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/IroncladSec/NemesIIS-Mitigation](https://github.com/IroncladSec/NemesIIS-Mitigation) :  ![starts](https://img.shields.io/github/stars/IroncladSec/NemesIIS-Mitigation.svg) ![forks](https://img.shields.io/github/forks/IroncladSec/NemesIIS-Mitigation.svg)
- [https://github.com/shakiba-cp/CVE-2026-142748](https://github.com/shakiba-cp/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/shakiba-cp/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/shakiba-cp/CVE-2026-142748.svg)
- [https://github.com/markmini1234/CVE-2026-142748-EXP](https://github.com/markmini1234/CVE-2026-142748-EXP) :  ![starts](https://img.shields.io/github/stars/markmini1234/CVE-2026-142748-EXP.svg) ![forks](https://img.shields.io/github/forks/markmini1234/CVE-2026-142748-EXP.svg)
- [https://github.com/EynaExp/CVE-2026-142748-Nuclei-Template](https://github.com/EynaExp/CVE-2026-142748-Nuclei-Template) :  ![starts](https://img.shields.io/github/stars/EynaExp/CVE-2026-142748-Nuclei-Template.svg) ![forks](https://img.shields.io/github/forks/EynaExp/CVE-2026-142748-Nuclei-Template.svg)
- [https://github.com/tangxiaofeng7/CVE-2026-142748-NemesIIS](https://github.com/tangxiaofeng7/CVE-2026-142748-NemesIIS) :  ![starts](https://img.shields.io/github/stars/tangxiaofeng7/CVE-2026-142748-NemesIIS.svg) ![forks](https://img.shields.io/github/forks/tangxiaofeng7/CVE-2026-142748-NemesIIS.svg)


## CVE-2026-142621
SQL expressions are enabled by default from Grafana 13.1.0. Earlier affected versions are vulnerable only when the sqlExpressions feature toggle is enabled. Disabling the sqlExpressions feature toggle prevents the issue.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-139968
 Movable Type contains a code injection vulnerability, which may allow a remote unauthenticated attacker to execute arbitrary Perl code.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-138442
ServiceNow deployed an update to hosted instances, and provided the update to our partners and self-hosted customers. ServiceNow detected limited exploitation of this vulnerability prior to remediation, and customers identified as affected were notified directly. We recommend customers promptly apply appropriate updates or upgrade to a patched release if they have not already done so.

- [https://github.com/foxcornlab/servicenow-scanner](https://github.com/foxcornlab/servicenow-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/servicenow-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/servicenow-scanner.svg)


## CVE-2026-132470
 A memory initialization issue was addressed with improved memory handling. This issue is fixed in HomeView Software Version 27.3, iOS 27.3 and iPadOS 27.3, iPadOS 26.7.4, macOS Golden Gate 27.3, macOS Sequoia 15.8.4, macOS Tahoe 26.7.4, tvOS 27.3, visionOS 27.3, watchOS 27.3. An app may be able to disclose kernel memory.

- [https://github.com/ecc521/CVE-2026-132470](https://github.com/ecc521/CVE-2026-132470) :  ![starts](https://img.shields.io/github/stars/ecc521/CVE-2026-132470.svg) ![forks](https://img.shields.io/github/forks/ecc521/CVE-2026-132470.svg)


## CVE-2026-132450
 An authorization issue was addressed with improved state management. This issue is fixed in iOS 27.3 and iPadOS 27.3, macOS Golden Gate 27.3, visionOS 27.3. A shortcut may be able to use sensitive data with certain actions without prompting the user.

- [https://github.com/OwenPawling/CVE-2026-132450](https://github.com/OwenPawling/CVE-2026-132450) :  ![starts](https://img.shields.io/github/stars/OwenPawling/CVE-2026-132450.svg) ![forks](https://img.shields.io/github/forks/OwenPawling/CVE-2026-132450.svg)


## CVE-2026-128062
 The default installations of Mirth Connect, Open Integration Engine, and BridgeLink have no minimum length or minimum upper/lower/numeric/special character requirements set for passwords, unless you set those limits in the Install Wizard (Mirth Connect only) or in the mirth.properties configuration file

- [https://github.com/foxcornlab/mirth-connect-scanner](https://github.com/foxcornlab/mirth-connect-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/mirth-connect-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/mirth-connect-scanner.svg)


## CVE-2026-128061
 When keystore credentials are not explicitly set by the system administrator, those credentials may be left as default values and are not automatically changed to secure random values. In the case of Mirth Connect, this applies only to the official Docker image.

- [https://github.com/foxcornlab/mirth-connect-scanner](https://github.com/foxcornlab/mirth-connect-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/mirth-connect-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/mirth-connect-scanner.svg)


## CVE-2026-128050
 If a new instance of Mirth Connect, Open Integration Engine, or BridgeLink is installed but remains default admin password is not changed and its API port is left exposed on the network, and the Role Based Access Control extension (Mirth Connect only) is not installed or configured to limit API privileges. A potential attacker could login to that server with the default admin credentials and create channels that execute arbitrary scripts that will run on that local machine.

- [https://github.com/foxcornlab/mirth-connect-scanner](https://github.com/foxcornlab/mirth-connect-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/mirth-connect-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/mirth-connect-scanner.svg)


## CVE-2026-127584
 Vulnerability in the Oracle VM VirtualBox product of Oracle Virtualization (component: Core).   The supported version that is affected is 7.2.22. Easily exploitable vulnerability allows unauthenticated attacker with logon to the infrastructure where Oracle VM VirtualBox executes to compromise Oracle VM VirtualBox.  Successful attacks require human interaction from a person other than the attacker. Successful attacks of this vulnerability can result in unauthorized ability to cause a hang or frequently repeatable crash (complete DOS) of Oracle VM VirtualBox. CVSS 3.1 Base Score 5.5 (Availability impacts).  CVSS Vector: (CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H).

- [https://github.com/gatekeeperrr/CVE-2026-127584](https://github.com/gatekeeperrr/CVE-2026-127584) :  ![starts](https://img.shields.io/github/stars/gatekeeperrr/CVE-2026-127584.svg) ![forks](https://img.shields.io/github/forks/gatekeeperrr/CVE-2026-127584.svg)


## CVE-2026-127507
 Vulnerability in the XML Database component of Oracle Database Server.  Supported versions that are affected are 19.3-19.32,   21.3-21.24 and   23.4.0-23.26.3. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTPS to compromise XML Database.  Successful attacks of this vulnerability can result in takeover of XML Database. CVSS 3.1 Base Score 9.8 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/Skidware-osint-dc/CVE-2026-127507](https://github.com/Skidware-osint-dc/CVE-2026-127507) :  ![starts](https://img.shields.io/github/stars/Skidware-osint-dc/CVE-2026-127507.svg) ![forks](https://img.shields.io/github/forks/Skidware-osint-dc/CVE-2026-127507.svg)


## CVE-2026-127227
 A flaw was found in Keycloak. When completing an identity provider broker login flow, Keycloak records that the flow was finished in the authentication session without tracking which user completed it. A remote attacker with a valid brokered account can manipulate the active user in the session to bypass authentication, allowing them to log in as any local user—including realm administrators—without requiring the victim's password or multi-factor authentication (MFA).

- [https://github.com/Th4n9H04n9/CVE-2026-127227-poc](https://github.com/Th4n9H04n9/CVE-2026-127227-poc) :  ![starts](https://img.shields.io/github/stars/Th4n9H04n9/CVE-2026-127227-poc.svg) ![forks](https://img.shields.io/github/forks/Th4n9H04n9/CVE-2026-127227-poc.svg)


## CVE-2026-118633
 A path traversal vulnerability allows a remote unauthenticated attacker to execute arbitrary code as root in Sophos UTM (all versions) after winning a race condition by sustaining repeated attacks for a few minutes when the email proxy is used with scanning enabled. Sophos UTM is end-of-life and the patch must be installed manually.

- [https://github.com/jjjeanmax/cve-2026-118633](https://github.com/jjjeanmax/cve-2026-118633) :  ![starts](https://img.shields.io/github/stars/jjjeanmax/cve-2026-118633.svg) ![forks](https://img.shields.io/github/forks/jjjeanmax/cve-2026-118633.svg)


## CVE-2026-118028
Note: Tomcat 11.0.28 was not released

- [https://github.com/Dannners/CVE-2026-118028_POC](https://github.com/Dannners/CVE-2026-118028_POC) :  ![starts](https://img.shields.io/github/stars/Dannners/CVE-2026-118028_POC.svg) ![forks](https://img.shields.io/github/forks/Dannners/CVE-2026-118028_POC.svg)


## CVE-2026-114015
 A certificate validation issue was addressed with improved certificate validation. This issue is fixed in HomePod Software Version 27.3.1, HomeView Software Version 27.3.1, Safari 27.3.1, iOS 18.7.13 and iPadOS 18.7.13, iOS 27.3.1 and iPadOS 27.3.1, iPadOS 17.7.12, iPadOS 26.7.5, macOS Golden Gate 27.3.1, macOS Sequoia 15.8.5, macOS Sonoma 14.8.10, macOS Tahoe 26.7.5, tvOS 27.3.1, visionOS 27.3.1, watchOS 26.6.2, watchOS 27.3.1. An attacker in a privileged network position may be able to intercept network traffic.

- [https://github.com/123xiao/cve-2026-114015-hotspot](https://github.com/123xiao/cve-2026-114015-hotspot) :  ![starts](https://img.shields.io/github/stars/123xiao/cve-2026-114015-hotspot.svg) ![forks](https://img.shields.io/github/forks/123xiao/cve-2026-114015-hotspot.svg)
- [https://github.com/hackersden09/CVE-2026-114015-openwrt-mitmcap](https://github.com/hackersden09/CVE-2026-114015-openwrt-mitmcap) :  ![starts](https://img.shields.io/github/stars/hackersden09/CVE-2026-114015-openwrt-mitmcap.svg) ![forks](https://img.shields.io/github/forks/hackersden09/CVE-2026-114015-openwrt-mitmcap.svg)
- [https://github.com/xiki45/airdrop-ios-cve-2026-114015](https://github.com/xiki45/airdrop-ios-cve-2026-114015) :  ![starts](https://img.shields.io/github/stars/xiki45/airdrop-ios-cve-2026-114015.svg) ![forks](https://img.shields.io/github/forks/xiki45/airdrop-ios-cve-2026-114015.svg)
- [https://github.com/viniedodo/CVE-2026-114015-openwrt-mitmcap-x86_64](https://github.com/viniedodo/CVE-2026-114015-openwrt-mitmcap-x86_64) :  ![starts](https://img.shields.io/github/stars/viniedodo/CVE-2026-114015-openwrt-mitmcap-x86_64.svg) ![forks](https://img.shields.io/github/forks/viniedodo/CVE-2026-114015-openwrt-mitmcap-x86_64.svg)
- [https://github.com/Conan924/BoringLoc](https://github.com/Conan924/BoringLoc) :  ![starts](https://img.shields.io/github/stars/Conan924/BoringLoc.svg) ![forks](https://img.shields.io/github/forks/Conan924/BoringLoc.svg)
- [https://github.com/stevenyu113228/cve-2026-114015-unifi-mitm](https://github.com/stevenyu113228/cve-2026-114015-unifi-mitm) :  ![starts](https://img.shields.io/github/stars/stevenyu113228/cve-2026-114015-unifi-mitm.svg) ![forks](https://img.shields.io/github/forks/stevenyu113228/cve-2026-114015-unifi-mitm.svg)
- [https://github.com/HuJK/BoringSuccessVPN](https://github.com/HuJK/BoringSuccessVPN) :  ![starts](https://img.shields.io/github/stars/HuJK/BoringSuccessVPN.svg) ![forks](https://img.shields.io/github/forks/HuJK/BoringSuccessVPN.svg)


## CVE-2026-113897
 This issue was addressed by removing the vulnerable code. This issue is fixed in Safari 27.2, iOS 27.2 and iPadOS 27.2, macOS Golden Gate 27.2, visionOS 27.2. A remote attacker may be able to break out of Web Content sandbox.

- [https://github.com/3j27/sl0pra1n](https://github.com/3j27/sl0pra1n) :  ![starts](https://img.shields.io/github/stars/3j27/sl0pra1n.svg) ![forks](https://img.shields.io/github/forks/3j27/sl0pra1n.svg)


## CVE-2026-112615
 A use-after-free issue was addressed with improved memory management. This issue is fixed in Safari 27.2, iOS 26.7.2 and iPadOS 26.7.2, iOS 27.2 and iPadOS 27.2, macOS Golden Gate 27.2, tvOS 27.2, visionOS 27.2, watchOS 27.2. Processing maliciously crafted web content may lead to an unexpected process termination.

- [https://github.com/3j27/sl0pra1n](https://github.com/3j27/sl0pra1n) :  ![starts](https://img.shields.io/github/stars/3j27/sl0pra1n.svg) ![forks](https://img.shields.io/github/forks/3j27/sl0pra1n.svg)


## CVE-2026-111497
Users need to update any Brotli libraries or binaries between 1.0.3 through 1.2.0 to the latest available version: 1.0.10 or 1.1.1 or 1.2.1.

- [https://github.com/3j27/sl0pra1n](https://github.com/3j27/sl0pra1n) :  ![starts](https://img.shields.io/github/stars/3j27/sl0pra1n.svg) ![forks](https://img.shields.io/github/forks/3j27/sl0pra1n.svg)


## CVE-2026-111437
 IntegerWidget.clean() in import_export/widgets.py in django-import-export 2.7.0 through 4.x before 4.4.3 processes numeric cell values via int(Decimal(sanitize_separators(value))) without validating length or exponent limits. An authenticated staff user with import permissions can supply a crafted numeric string with a large exponent (e.g., 1e1000000), forcing an unbounded decimal-to-integer conversion that causes CPU resource exhaustion and leads to a Denial of Service (DoS) on server worker processes.

- [https://github.com/ulvigulmaliyev/CVE-2026-111437-Denial-of-Service-Advisory-Technical-Report](https://github.com/ulvigulmaliyev/CVE-2026-111437-Denial-of-Service-Advisory-Technical-Report) :  ![starts](https://img.shields.io/github/stars/ulvigulmaliyev/CVE-2026-111437-Denial-of-Service-Advisory-Technical-Report.svg) ![forks](https://img.shields.io/github/forks/ulvigulmaliyev/CVE-2026-111437-Denial-of-Service-Advisory-Technical-Report.svg)


## CVE-2026-109618
 PHP uses longjmp() for out-of-memory (OOM) errors to exit the current context and abort handling of the request. Some contexts may not properly account for this scenario and leave request memory in an uninitialized state before performing an allocation. The subsequent request cleanup procedure may read or branch on this memory. Multiple OOM strategies can consistently trigger this condition and lead to remote code execution (RCE).

- [https://github.com/Anwar0904/php2shell-guard](https://github.com/Anwar0904/php2shell-guard) :  ![starts](https://img.shields.io/github/stars/Anwar0904/php2shell-guard.svg) ![forks](https://img.shields.io/github/forks/Anwar0904/php2shell-guard.svg)


## CVE-2026-107846
 bitcoinjs-lib is a JavaScript Bitcoin library for Node.js and browsers. From 2.3.0 until 5.2.1, 6.1.8, and 7.0.2, fastMerkleRoot pads odd Merkle-tree levels by hashing the final node with itself but does not report adjacent duplicate hashes. The affected block-root verifier was introduced as Block.checkMerkleRoot() alongside Block.calculateMerkleRoot(), while later versions expose validation through checkTxRoots() and __checkMerkleRoot; these validation paths can accept a recomputed root without checking for mutation. A peer can append duplicate transactions so a different transaction list retains the original Merkle root, block header, proof of work, and block identifier. Consumers that rely on block-root validation, including explorers, exchange indexers, or SPV clients, can process a duplicated transaction twice or blacklist the shared block hash and reject the honest block. This issue is fixed in versions 5.2.1, 6.1.8, and 7.0.2.

- [https://github.com/0xgn-stack/bitcoinjs-merkle-poc](https://github.com/0xgn-stack/bitcoinjs-merkle-poc) :  ![starts](https://img.shields.io/github/stars/0xgn-stack/bitcoinjs-merkle-poc.svg) ![forks](https://img.shields.io/github/forks/0xgn-stack/bitcoinjs-merkle-poc.svg)


## CVE-2026-107803
 ProcessMaker is an open source workflow management software suite. Prior to 2026.14.3, the `GET /api/1.0/tasks` endpoint in ProcessMaker is vulnerable to SQL injection through the order_by parameter because `ProcessMaker\Traits\TaskControllerIndexMethods::applyColumnOrdering()` concatenates a user-controlled process_requests column name into a DB::raw() SQL subquery without validation or parameter binding. Any authenticated user can use blind, time-based queries to infer and extract data accessible to the ProcessMaker database account. This issue is fixed in version 2026.14.3.

- [https://github.com/TurkiTheCreator/CVE-2026-107803](https://github.com/TurkiTheCreator/CVE-2026-107803) :  ![starts](https://img.shields.io/github/stars/TurkiTheCreator/CVE-2026-107803.svg) ![forks](https://img.shields.io/github/forks/TurkiTheCreator/CVE-2026-107803.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/IroncladSec/NemesIIS-Mitigation](https://github.com/IroncladSec/NemesIIS-Mitigation) :  ![starts](https://img.shields.io/github/stars/IroncladSec/NemesIIS-Mitigation.svg) ![forks](https://img.shields.io/github/forks/IroncladSec/NemesIIS-Mitigation.svg)


## CVE-2026-101107
 An OS command Injection issue exists in Air Terminal 6 provided by SoftBank Corp. Arbitrary commands may be executed with the root privilege by a user who can connect to the affected product via a wired or Wi-Fi connection.

- [https://github.com/ogatomo21/CVE-2026-101107](https://github.com/ogatomo21/CVE-2026-101107) :  ![starts](https://img.shields.io/github/stars/ogatomo21/CVE-2026-101107.svg) ![forks](https://img.shields.io/github/forks/ogatomo21/CVE-2026-101107.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/R0rt1z2/CVE-2026-99491](https://github.com/R0rt1z2/CVE-2026-99491) :  ![starts](https://img.shields.io/github/stars/R0rt1z2/CVE-2026-99491.svg) ![forks](https://img.shields.io/github/forks/R0rt1z2/CVE-2026-99491.svg)


## CVE-2026-99490
   the latter remains a pre-existing issue).

- [https://github.com/carry1173567519/honor-ptp-rootone-three-channel](https://github.com/carry1173567519/honor-ptp-rootone-three-channel) :  ![starts](https://img.shields.io/github/stars/carry1173567519/honor-ptp-rootone-three-channel.svg) ![forks](https://img.shields.io/github/forks/carry1173567519/honor-ptp-rootone-three-channel.svg)
- [https://github.com/bili2233-bili/cve-2026-99490-shizuku-root](https://github.com/bili2233-bili/cve-2026-99490-shizuku-root) :  ![starts](https://img.shields.io/github/stars/bili2233-bili/cve-2026-99490-shizuku-root.svg) ![forks](https://img.shields.io/github/forks/bili2233-bili/cve-2026-99490-shizuku-root.svg)
- [https://github.com/sofa7320/CVE-2026-99490-for-nova6](https://github.com/sofa7320/CVE-2026-99490-for-nova6) :  ![starts](https://img.shields.io/github/stars/sofa7320/CVE-2026-99490-for-nova6.svg) ![forks](https://img.shields.io/github/forks/sofa7320/CVE-2026-99490-for-nova6.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/wmdhs12138/CVE-2026-97935-vivo-5.15.197](https://github.com/wmdhs12138/CVE-2026-97935-vivo-5.15.197) :  ![starts](https://img.shields.io/github/stars/wmdhs12138/CVE-2026-97935-vivo-5.15.197.svg) ![forks](https://img.shields.io/github/forks/wmdhs12138/CVE-2026-97935-vivo-5.15.197.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/alex193a/Root-My-Pixel](https://github.com/alex193a/Root-My-Pixel) :  ![starts](https://img.shields.io/github/stars/alex193a/Root-My-Pixel.svg) ![forks](https://img.shields.io/github/forks/alex193a/Root-My-Pixel.svg)
- [https://github.com/p0rt39/98260AutoBreacher](https://github.com/p0rt39/98260AutoBreacher) :  ![starts](https://img.shields.io/github/stars/p0rt39/98260AutoBreacher.svg) ![forks](https://img.shields.io/github/forks/p0rt39/98260AutoBreacher.svg)
- [https://github.com/GetLogBy/HNMTN-Q-Jailbreak](https://github.com/GetLogBy/HNMTN-Q-Jailbreak) :  ![starts](https://img.shields.io/github/stars/GetLogBy/HNMTN-Q-Jailbreak.svg) ![forks](https://img.shields.io/github/forks/GetLogBy/HNMTN-Q-Jailbreak.svg)


## CVE-2026-97935
path has to drop the reference that the clock block now takes first.

- [https://github.com/wmdhs12138/CVE-2026-97935-vivo-5.15.197](https://github.com/wmdhs12138/CVE-2026-97935-vivo-5.15.197) :  ![starts](https://img.shields.io/github/stars/wmdhs12138/CVE-2026-97935-vivo-5.15.197.svg) ![forks](https://img.shields.io/github/forks/wmdhs12138/CVE-2026-97935-vivo-5.15.197.svg)
- [https://github.com/carry1173567519/honor-ptp-rootone-three-channel](https://github.com/carry1173567519/honor-ptp-rootone-three-channel) :  ![starts](https://img.shields.io/github/stars/carry1173567519/honor-ptp-rootone-three-channel.svg) ![forks](https://img.shields.io/github/forks/carry1173567519/honor-ptp-rootone-three-channel.svg)


## CVE-2026-93603
 vm2 through 3.12.0 (fixed in 3.12.1) does not correctly handle a nullish `this` receiver in the apply trap of its bridge (lib/bridge.js): when sandboxed code calls a host-provided non-strict (sloppy-mode) function without a receiver — e.g. `fn()`, a detached method, `fn.call()`, `fn.apply(undefined)`, `Reflect.apply(fn, undefined, [])`, or `fn.bind()()` — the undefined receiver is passed straight through to the host call, and V8 substitutes the host realm's global object for `this`. vm2 then wraps and returns that object to the sandbox, giving sandboxed script a live proxy of the host global. This allows a complete sandbox escape: untrusted script can reach `process` and execute arbitrary code/commands on the host (for example via `process.getBuiltinModule('child_process').execSync`). Exploitation requires that the embedding application expose at least one non-strict host function to the sandbox; strict-mode and ES module host functions are not affected.

- [https://github.com/olise-j/CVE-2026-93603](https://github.com/olise-j/CVE-2026-93603) :  ![starts](https://img.shields.io/github/stars/olise-j/CVE-2026-93603.svg) ![forks](https://img.shields.io/github/forks/olise-j/CVE-2026-93603.svg)


## CVE-2026-92543
 Docker Engine classifies a registry hostname as insecure using an any-match DNS check. loadInsecureRegistries() injects 127.0.0.0/8 and ::1/128 as insecure CIDRs by default. isCIDRMatch resolves all of the hostname's addresses and returns true if a single address is in the insecure CIDR list. Because the transport re-dials the hostname rather than the CIDR-matching address, a DNS answer set of one loopback IP plus a non-loopback attacker IP disables certificate verification and enables HTTP fallback for the registry connection.

- [https://github.com/joomo-enterprises/docker-engine-cve-2026-92543](https://github.com/joomo-enterprises/docker-engine-cve-2026-92543) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/docker-engine-cve-2026-92543.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/docker-engine-cve-2026-92543.svg)


## CVE-2026-63077
 In JetBrains TeamCity before 2026.1.3, 2025.11.7 unauthenticated remote code execution was possible via the agent polling protocol

- [https://github.com/estebanzarate/CVE-2026-63077-JetBrains-TeamCity-Unauthenticated-RCE-PoC](https://github.com/estebanzarate/CVE-2026-63077-JetBrains-TeamCity-Unauthenticated-RCE-PoC) :  ![starts](https://img.shields.io/github/stars/estebanzarate/CVE-2026-63077-JetBrains-TeamCity-Unauthenticated-RCE-PoC.svg) ![forks](https://img.shields.io/github/forks/estebanzarate/CVE-2026-63077-JetBrains-TeamCity-Unauthenticated-RCE-PoC.svg)


## CVE-2026-53362
case, remove the MSG_SPLICE_PAGES exception from the negative copy check.

- [https://github.com/aix567/ipv6-fraggap-lab](https://github.com/aix567/ipv6-fraggap-lab) :  ![starts](https://img.shields.io/github/stars/aix567/ipv6-fraggap-lab.svg) ![forks](https://img.shields.io/github/forks/aix567/ipv6-fraggap-lab.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/YUE546/IQOO-neo7-ghostlock-43499](https://github.com/YUE546/IQOO-neo7-ghostlock-43499) :  ![starts](https://img.shields.io/github/stars/YUE546/IQOO-neo7-ghostlock-43499.svg) ![forks](https://img.shields.io/github/forks/YUE546/IQOO-neo7-ghostlock-43499.svg)
- [https://github.com/heikeyangle-code/mi11-venus-temproot](https://github.com/heikeyangle-code/mi11-venus-temproot) :  ![starts](https://img.shields.io/github/stars/heikeyangle-code/mi11-venus-temproot.svg) ![forks](https://img.shields.io/github/forks/heikeyangle-code/mi11-venus-temproot.svg)


## CVE-2026-43494
rds_message_zcopy_from_user().

- [https://github.com/Koshmare-Blossom/PinTheft-go](https://github.com/Koshmare-Blossom/PinTheft-go) :  ![starts](https://img.shields.io/github/stars/Koshmare-Blossom/PinTheft-go.svg) ![forks](https://img.shields.io/github/forks/Koshmare-Blossom/PinTheft-go.svg)


## CVE-2026-41940
 cPanel and WHM versions after 11.40 contain an authentication bypass vulnerability in the login flow that allows unauthenticated remote attackers to gain unauthorized access to the control panel.

- [https://github.com/Keller-EC/CP-41940](https://github.com/Keller-EC/CP-41940) :  ![starts](https://img.shields.io/github/stars/Keller-EC/CP-41940.svg) ![forks](https://img.shields.io/github/forks/Keller-EC/CP-41940.svg)


## CVE-2026-35628
 OpenClaw before 2026.3.25 contains a missing rate limiting vulnerability in Telegram webhook authentication that allows attackers to brute-force weak webhook secrets. The vulnerability enables repeated authentication guesses without throttling, permitting attackers to systematically guess webhook secrets through brute-force attacks.

- [https://github.com/GaelzinLucky/CVE-2026-35628-Demon-Atack](https://github.com/GaelzinLucky/CVE-2026-35628-Demon-Atack) :  ![starts](https://img.shields.io/github/stars/GaelzinLucky/CVE-2026-35628-Demon-Atack.svg) ![forks](https://img.shields.io/github/forks/GaelzinLucky/CVE-2026-35628-Demon-Atack.svg)


## CVE-2026-34182
The FIPS modules are not affected by this issue.

- [https://github.com/kutumin/CVE-2026-34182-cms-authenvelopeddata-poc](https://github.com/kutumin/CVE-2026-34182-cms-authenvelopeddata-poc) :  ![starts](https://img.shields.io/github/stars/kutumin/CVE-2026-34182-cms-authenvelopeddata-poc.svg) ![forks](https://img.shields.io/github/forks/kutumin/CVE-2026-34182-cms-authenvelopeddata-poc.svg)


## CVE-2026-33439
 Open Access Management (OpenAM) is an access management solution. Prior to 16.0.6, OpenIdentityPlatform OpenAM is vulnerable to pre-authentication Remote Code Execution (RCE) via unsafe Java deserialization of the jato.clientSession HTTP parameter. This bypasses the WhitelistObjectInputStream mitigation that was applied to the jato.pageSession parameter after CVE-2021-35464. An unauthenticated attacker can achieve arbitrary command execution on the server by sending a crafted serialized Java object as the jato.clientSession GET/POST parameter to any JATO ViewBean endpoint whose JSP contains jato:form tags (e.g., the Password Reset pages). This vulnerability is fixed in 16.0.6.

- [https://github.com/waelswaid/CVE-2026-33439](https://github.com/waelswaid/CVE-2026-33439) :  ![starts](https://img.shields.io/github/stars/waelswaid/CVE-2026-33439.svg) ![forks](https://img.shields.io/github/forks/waelswaid/CVE-2026-33439.svg)


## CVE-2026-15459
 The WPMU DEV Dashboard plugin for WordPress is vulnerable to Authentication Bypass in all versions up to, and including, 5.0.0. On sites not yet connected to the WPMU DEV Hub — the default state after installation — the site API key that keys the WDP-AUTH request signature is empty, making the signature verified by validate_hash() trivially forgeable; version 5.0.0 additionally removed the replay check in validate_nonce(), and the remote handler is bound to the public init hook with no capability check. This makes it possible for unauthenticated attackers to invoke privileged Hub actions — including installing and activating a plugin from an attacker-supplied URL (resulting in remote code execution), deleting plugins and themes, upgrading WordPress core, or logging in as an administrator via SSO. Sites connected to a WPMU DEV account, which have a non-empty 64-character API key, are not affected.

- [https://github.com/SomratChandraRoy/CVE-2026-15459-shell-zip](https://github.com/SomratChandraRoy/CVE-2026-15459-shell-zip) :  ![starts](https://img.shields.io/github/stars/SomratChandraRoy/CVE-2026-15459-shell-zip.svg) ![forks](https://img.shields.io/github/forks/SomratChandraRoy/CVE-2026-15459-shell-zip.svg)


## CVE-2026-15409
 A Server-side request forgery (SSRF) vulnerability has been identified in the SMA1000 Appliance Work Place interface. A remote unauthenticated attacker could potentially cause the appliance to make requests to unintended location.

- [https://github.com/Keller-EC/SMA-15409](https://github.com/Keller-EC/SMA-15409) :  ![starts](https://img.shields.io/github/stars/Keller-EC/SMA-15409.svg) ![forks](https://img.shields.io/github/forks/Keller-EC/SMA-15409.svg)


## CVE-2026-14284
 A vulnerability in keras-team/keras versions prior to 3.12.3 and 3.15.0 allows for arbitrary code execution when deserializing attacker-controlled configurations using keras.Model.from_config() or keras.Sequential.from_config(). Specifically, a Lambda layer configuration that omits the 'module' key is routed to a legacy deserializer, which fails to enforce safe-mode protections. This results in the execution of marshalled Python bytecode during model graph construction. The issue arises because the safe_mode parameter defaults to None, which is treated as falsy, allowing the deserialization to proceed without safeguards. Other deserialization methods, such as keras.saving.load_model() and keras.models.model_from_json(), are not affected as they establish a SafeModeScope(True).

- [https://github.com/Nxploited/CVE-2026-14284](https://github.com/Nxploited/CVE-2026-14284) :  ![starts](https://img.shields.io/github/stars/Nxploited/CVE-2026-14284.svg) ![forks](https://img.shields.io/github/forks/Nxploited/CVE-2026-14284.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/skydwn/CVE-2026-109618](https://github.com/skydwn/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/skydwn/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/skydwn/CVE-2026-109618.svg)
- [https://github.com/vitalelele/CVE-2026-109618-PoC](https://github.com/vitalelele/CVE-2026-109618-PoC) :  ![starts](https://img.shields.io/github/stars/vitalelele/CVE-2026-109618-PoC.svg) ![forks](https://img.shields.io/github/forks/vitalelele/CVE-2026-109618-PoC.svg)


## CVE-2026-8846
 The Tuxquote plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'TUXQUOTE' shortcode in versions up to, and including, 1.3. This is due to insufficient input sanitization and output escaping on user supplied attributes ('title', 'align', and 'width') in the tuxquote_build_format() function, which are concatenated into the rendered HTML without being passed through esc_attr() or esc_html(). This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/BinopsyAI/Mikrotik-CVE-2026-88464](https://github.com/BinopsyAI/Mikrotik-CVE-2026-88464) :  ![starts](https://img.shields.io/github/stars/BinopsyAI/Mikrotik-CVE-2026-88464.svg) ![forks](https://img.shields.io/github/forks/BinopsyAI/Mikrotik-CVE-2026-88464.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/HYCQAQ/Logitech-G-Cloud-GhostLock-CVE-2026-43499](https://github.com/HYCQAQ/Logitech-G-Cloud-GhostLock-CVE-2026-43499) :  ![starts](https://img.shields.io/github/stars/HYCQAQ/Logitech-G-Cloud-GhostLock-CVE-2026-43499.svg) ![forks](https://img.shields.io/github/forks/HYCQAQ/Logitech-G-Cloud-GhostLock-CVE-2026-43499.svg)
- [https://github.com/djakh564/CVE-2026-43499-FullRoot-Chain](https://github.com/djakh564/CVE-2026-43499-FullRoot-Chain) :  ![starts](https://img.shields.io/github/stars/djakh564/CVE-2026-43499-FullRoot-Chain.svg) ![forks](https://img.shields.io/github/forks/djakh564/CVE-2026-43499-FullRoot-Chain.svg)
- [https://github.com/av1acp/CVE-2026-43499-root-KernelSU-nabu](https://github.com/av1acp/CVE-2026-43499-root-KernelSU-nabu) :  ![starts](https://img.shields.io/github/stars/av1acp/CVE-2026-43499-root-KernelSU-nabu.svg) ![forks](https://img.shields.io/github/forks/av1acp/CVE-2026-43499-root-KernelSU-nabu.svg)


## CVE-2026-3494
 In MariaDB server version through 11.8.5, when server audit plugin is enabled with server_audit_events variable configured with QUERY_DCL, QUERY_DDL, or QUERY_DML filtering, if an authenticated database user invokes a SQL statement prefixed with double-hyphen (—) or hash (#) style comments, the statement is not logged.

- [https://github.com/Kelnor/CVE-2026-3494_Verification](https://github.com/Kelnor/CVE-2026-3494_Verification) :  ![starts](https://img.shields.io/github/stars/Kelnor/CVE-2026-3494_Verification.svg) ![forks](https://img.shields.io/github/forks/Kelnor/CVE-2026-3494_Verification.svg)


## CVE-2026-0124
 There is a possible out of bounds write due to a missing bounds check. This could lead to local escalation of privilege with no additional execution privileges needed. User interaction is not needed for exploitation.

- [https://github.com/z905888415-beep/pixel8pro-arb-unbrick-guide](https://github.com/z905888415-beep/pixel8pro-arb-unbrick-guide) :  ![starts](https://img.shields.io/github/stars/z905888415-beep/pixel8pro-arb-unbrick-guide.svg) ![forks](https://img.shields.io/github/forks/z905888415-beep/pixel8pro-arb-unbrick-guide.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-31207
 A logic issue was addressed with improved checks. This issue is fixed in iOS 18.5 and iPadOS 18.5. An app may be able to enumerate a user's installed apps.

- [https://github.com/jsjsjwieje658-spec/AppEnumGuard](https://github.com/jsjsjwieje658-spec/AppEnumGuard) :  ![starts](https://img.shields.io/github/stars/jsjsjwieje658-spec/AppEnumGuard.svg) ![forks](https://img.shields.io/github/forks/jsjsjwieje658-spec/AppEnumGuard.svg)


## CVE-2025-29891
This CVE is related to the CVE-2025-27636: while they have the same root cause and are fixed with the same fix, CVE-2025-27636 was assumed to only be exploitable if an attacker could add malicious HTTP headers, while we have now determined that it is also exploitable via HTTP parameters. Like in CVE-2025-27636, exploitation is only possible if the Camel route uses particular vulnerable components.

- [https://github.com/DilshanAberathna/offsec-CVE-2025-29891](https://github.com/DilshanAberathna/offsec-CVE-2025-29891) :  ![starts](https://img.shields.io/github/stars/DilshanAberathna/offsec-CVE-2025-29891.svg) ![forks](https://img.shields.io/github/forks/DilshanAberathna/offsec-CVE-2025-29891.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)


## CVE-2024-5932
 The GiveWP – Donation Plugin and Fundraising Platform plugin for WordPress is vulnerable to PHP Object Injection in all versions up to, and including, 3.14.1 via deserialization of untrusted input from the 'give_title' parameter. This makes it possible for unauthenticated attackers to inject a PHP Object. The additional presence of a POP chain allows attackers to execute code remotely, and to delete arbitrary files.

- [https://github.com/ribeirosiddharth/eclipse-php-2024-12](https://github.com/ribeirosiddharth/eclipse-php-2024-12) :  ![starts](https://img.shields.io/github/stars/ribeirosiddharth/eclipse-php-2024-12.svg) ![forks](https://img.shields.io/github/forks/ribeirosiddharth/eclipse-php-2024-12.svg)


## CVE-2023-54429
 http-proxy 0.5.10 through 1.18.1 contains an uncaught exception vulnerability in setupOutgoing() in lib/http-proxy/common.js that copies the Trailer header into non-chunked outgoing requests. Remote unauthenticated attackers can send one HTTP request with a Trailer header to trigger ERR_HTTP_TRAILER_INVALID and crash the proxying Node.js process.

- [https://github.com/zebbernCVE/CVE-2023-54429](https://github.com/zebbernCVE/CVE-2023-54429) :  ![starts](https://img.shields.io/github/stars/zebbernCVE/CVE-2023-54429.svg) ![forks](https://img.shields.io/github/forks/zebbernCVE/CVE-2023-54429.svg)


## CVE-2023-33107
 Memory corruption in Graphics Linux while assigning shared virtual memory region during IOCTL call.

- [https://github.com/Angelkawaii2/byd-dilink3-root](https://github.com/Angelkawaii2/byd-dilink3-root) :  ![starts](https://img.shields.io/github/stars/Angelkawaii2/byd-dilink3-root.svg) ![forks](https://img.shields.io/github/forks/Angelkawaii2/byd-dilink3-root.svg)


## CVE-2023-6931
We recommend upgrading past commit 382c27f4ed28f803b1f1473ac2d8db0afc795a1b.

- [https://github.com/R0rt1z2/CVE-2023-6931](https://github.com/R0rt1z2/CVE-2023-6931) :  ![starts](https://img.shields.io/github/stars/R0rt1z2/CVE-2023-6931.svg) ![forks](https://img.shields.io/github/forks/R0rt1z2/CVE-2023-6931.svg)


## CVE-2023-6241
 Use After Free vulnerability in Arm Ltd Midgard GPU Kernel Driver, Arm Ltd Bifrost GPU Kernel Driver, Arm Ltd Valhall GPU Kernel Driver, Arm Ltd Arm 5th Gen GPU Architecture Kernel Driver allows a local non-privileged user to exploit a software race condition to perform improper memory processing operations. If the system’s memory is carefully prepared by the user, then this in turn cause a use-after-free.This issue affects Midgard GPU Kernel Driver: from r13p0 through r32p0; Bifrost GPU Kernel Driver: from r11p0 through r25p0; Valhall GPU Kernel Driver: from r19p0 through r25p0, from r29p0 through r46p0; Arm 5th Gen GPU Architecture Kernel Driver: from r41p0 through r46p0.

- [https://github.com/CommandPrompt-Wang/JITBreak](https://github.com/CommandPrompt-Wang/JITBreak) :  ![starts](https://img.shields.io/github/stars/CommandPrompt-Wang/JITBreak.svg) ![forks](https://img.shields.io/github/forks/CommandPrompt-Wang/JITBreak.svg)
- [https://github.com/XSlimeWazReal/mali-root-termux](https://github.com/XSlimeWazReal/mali-root-termux) :  ![starts](https://img.shields.io/github/stars/XSlimeWazReal/mali-root-termux.svg) ![forks](https://img.shields.io/github/forks/XSlimeWazReal/mali-root-termux.svg)


## CVE-2023-0669
 Fortra (formerly, HelpSystems) GoAnywhere MFT suffers from a pre-authentication command injection vulnerability in the License Response Servlet due to deserializing an arbitrary attacker-controlled object. This issue was patched in version 7.1.2.

- [https://github.com/deniselopez1994/goanywhere-mft-pro](https://github.com/deniselopez1994/goanywhere-mft-pro) :  ![starts](https://img.shields.io/github/stars/deniselopez1994/goanywhere-mft-pro.svg) ![forks](https://img.shields.io/github/forks/deniselopez1994/goanywhere-mft-pro.svg)


## CVE-2022-51037
 node-fetch 3.0.0 through 3.3.2 and 4.0.0-beta.1 through 4.0.0-beta.4 contains an uncaught exception vulnerability in the fetch() redirect response listener in src/index.js. Attackers controlling a server or redirect target can send a redirect with credentials in the Location URL, or chain redirects, to crash the Node.js process.

- [https://github.com/zebbernCVE/CVE-2022-51037](https://github.com/zebbernCVE/CVE-2022-51037) :  ![starts](https://img.shields.io/github/stars/zebbernCVE/CVE-2022-51037.svg) ![forks](https://img.shields.io/github/forks/zebbernCVE/CVE-2022-51037.svg)


## CVE-2022-38694
 In BootRom, there is a possible unchecked write address. This could lead to local escalation of privilege with no additional execution privileges needed.

- [https://github.com/FORA444/Nokia-C01-Plus-TA1396-Bootloader-Unlock](https://github.com/FORA444/Nokia-C01-Plus-TA1396-Bootloader-Unlock) :  ![starts](https://img.shields.io/github/stars/FORA444/Nokia-C01-Plus-TA1396-Bootloader-Unlock.svg) ![forks](https://img.shields.io/github/forks/FORA444/Nokia-C01-Plus-TA1396-Bootloader-Unlock.svg)


## CVE-2022-32845
 This issue was addressed with improved checks. This issue is fixed in watchOS 8.7, iOS 15.6 and iPadOS 15.6, macOS Monterey 12.5. An app may be able to break out of its sandbox.

- [https://github.com/ghh-jb/anedPathTraversalFix](https://github.com/ghh-jb/anedPathTraversalFix) :  ![starts](https://img.shields.io/github/stars/ghh-jb/anedPathTraversalFix.svg) ![forks](https://img.shields.io/github/forks/ghh-jb/anedPathTraversalFix.svg)


## CVE-2022-28672
 This vulnerability allows remote attackers to execute arbitrary code on affected installations of Foxit PDF Reader 11.2.1.53537. User interaction is required to exploit this vulnerability in that the target must visit a malicious page or open a malicious file. The specific flaw exists within the handling of Doc objects. The issue results from the lack of validating the existence of an object prior to performing operations on the object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-16640.

- [https://github.com/Farai-williams/foxit-pdf-editor-pro-2026](https://github.com/Farai-williams/foxit-pdf-editor-pro-2026) :  ![starts](https://img.shields.io/github/stars/Farai-williams/foxit-pdf-editor-pro-2026.svg) ![forks](https://img.shields.io/github/forks/Farai-williams/foxit-pdf-editor-pro-2026.svg)


## CVE-2022-22965
 A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding. The specific exploit requires the application to run on Tomcat as a WAR deployment. If the application is deployed as a Spring Boot executable jar, i.e. the default, it is not vulnerable to the exploit. However, the nature of the vulnerability is more general, and there may be other ways to exploit it.

- [https://github.com/amal-antony-alex/Telstra-AU-Cybersecurity-Job](https://github.com/amal-antony-alex/Telstra-AU-Cybersecurity-Job) :  ![starts](https://img.shields.io/github/stars/amal-antony-alex/Telstra-AU-Cybersecurity-Job.svg) ![forks](https://img.shields.io/github/forks/amal-antony-alex/Telstra-AU-Cybersecurity-Job.svg)


## CVE-2022-2296
 Use after free in Chrome OS Shell in Google Chrome on Chrome OS prior to 103.0.5060.114 allowed a remote attacker who convinced a user to engage in specific user interactions to potentially exploit heap corruption via direct UI interactions.

- [https://github.com/march0n/PoC-CVE-2022-22965-Spring4Shell](https://github.com/march0n/PoC-CVE-2022-22965-Spring4Shell) :  ![starts](https://img.shields.io/github/stars/march0n/PoC-CVE-2022-22965-Spring4Shell.svg) ![forks](https://img.shields.io/github/forks/march0n/PoC-CVE-2022-22965-Spring4Shell.svg)


## CVE-2022-0847
 A flaw was found in the way the "flags" member of the new pipe buffer structure was lacking proper initialization in copy_page_to_iter_pipe and push_pipe functions in the Linux kernel and could thus contain stale values. An unprivileged local user could use this flaw to write to pages in the page cache backed by read only files and as such escalate their privileges on the system.

- [https://github.com/Greetdawn/CVE-2022-0847-DirtyPipe](https://github.com/Greetdawn/CVE-2022-0847-DirtyPipe) :  ![starts](https://img.shields.io/github/stars/Greetdawn/CVE-2022-0847-DirtyPipe.svg) ![forks](https://img.shields.io/github/forks/Greetdawn/CVE-2022-0847-DirtyPipe.svg)


## CVE-2022-0594
 The Professional Social Sharing Buttons, Icons & Related Posts WordPress plugin before 9.7.6 does not have proper authorisation check in one of the AJAX action, available to unauthenticated (in v  9.7.5) and author+ (in v9.7.5) users, allowing them to call it and retrieve various information such as the list of active plugins, various version like PHP, cURL, WP etc.

- [https://github.com/noctasecurity/NL-2026-002](https://github.com/noctasecurity/NL-2026-002) :  ![starts](https://img.shields.io/github/stars/noctasecurity/NL-2026-002.svg) ![forks](https://img.shields.io/github/forks/noctasecurity/NL-2026-002.svg)


## CVE-2021-43798
 Grafana is an open-source platform for monitoring and observability. Grafana versions 8.0.0-beta1 through 8.3.0 (except for patched versions) iss vulnerable to directory traversal, allowing access to local files. The vulnerable URL path is: `grafana_host_url/public/plugins//`, where is the plugin ID for any installed plugin. At no time has Grafana Cloud been vulnerable. Users are advised to upgrade to patched versions 8.0.7, 8.1.8, 8.2.7, or 8.3.1. The GitHub Security Advisory contains more information about vulnerable URL paths, mitigation, and the disclosure timeline.

- [https://github.com/sideswipeishacking/dotdot-grafana](https://github.com/sideswipeishacking/dotdot-grafana) :  ![starts](https://img.shields.io/github/stars/sideswipeishacking/dotdot-grafana.svg) ![forks](https://img.shields.io/github/forks/sideswipeishacking/dotdot-grafana.svg)


## CVE-2021-36050
 XMP Toolkit SDK version 2020.1 (and earlier) is affected by a buffer overflow vulnerability potentially resulting in arbitrary code execution in the context of the current user. Exploitation requires user interaction in that a victim must open a crafted file.

- [https://github.com/phishdestroy/taylor-wessing-data-breach-toolkit](https://github.com/phishdestroy/taylor-wessing-data-breach-toolkit) :  ![starts](https://img.shields.io/github/stars/phishdestroy/taylor-wessing-data-breach-toolkit.svg) ![forks](https://img.shields.io/github/forks/phishdestroy/taylor-wessing-data-breach-toolkit.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/LayarKacaSiber/CVE-2021-41773](https://github.com/LayarKacaSiber/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/LayarKacaSiber/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/LayarKacaSiber/CVE-2021-41773.svg)
- [https://github.com/redspy-sec/CVE-2021-41773](https://github.com/redspy-sec/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/redspy-sec/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/redspy-sec/CVE-2021-41773.svg)


## CVE-2021-4034
 A local privilege escalation vulnerability was found on polkit's pkexec utility. The pkexec application is a setuid tool designed to allow unprivileged users to run commands as privileged users according predefined policies. The current version of pkexec doesn't handle the calling parameters count correctly and ends trying to execute environment variables as commands. An attacker can leverage this by crafting environment variables in such a way it'll induce pkexec to execute arbitrary code. When successfully executed the attack can cause a local privilege escalation given unprivileged users administrative rights on the target machine.

- [https://github.com/Abbykito/KERNELexploits](https://github.com/Abbykito/KERNELexploits) :  ![starts](https://img.shields.io/github/stars/Abbykito/KERNELexploits.svg) ![forks](https://img.shields.io/github/forks/Abbykito/KERNELexploits.svg)


## CVE-2020-14871
 Vulnerability in the Oracle Solaris product of Oracle Systems (component: Pluggable authentication module). Supported versions that are affected are 10 and 11. Easily exploitable vulnerability allows unauthenticated attacker with network access via multiple protocols to compromise Oracle Solaris. While the vulnerability is in Oracle Solaris, attacks may significantly impact additional products. Successful attacks of this vulnerability can result in takeover of Oracle Solaris. Note: This CVE is not exploitable for Solaris 11.1 and later releases, and ZFSSA 8.7 and later releases, thus the CVSS Base Score is 0.0. CVSS 3.1 Base Score 10.0 (Confidentiality, Integrity and Availability impacts). CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H).

- [https://github.com/SeanBurford/cve-2020-14871](https://github.com/SeanBurford/cve-2020-14871) :  ![starts](https://img.shields.io/github/stars/SeanBurford/cve-2020-14871.svg) ![forks](https://img.shields.io/github/forks/SeanBurford/cve-2020-14871.svg)


## CVE-2019-14287
 In Sudo before 1.8.28, an attacker with access to a Runas ALL sudoer account can bypass certain policy blacklists and session PAM modules, and can cause incorrect logging, by invoking sudo with a crafted user ID. For example, this allows bypass of !root configuration, and USER= logging, for a "sudo -u \#$((0xffffffff))" command.

- [https://github.com/Wingleszy/THM-Agent-Sudo-walkthrough](https://github.com/Wingleszy/THM-Agent-Sudo-walkthrough) :  ![starts](https://img.shields.io/github/stars/Wingleszy/THM-Agent-Sudo-walkthrough.svg) ![forks](https://img.shields.io/github/forks/Wingleszy/THM-Agent-Sudo-walkthrough.svg)


## CVE-2019-9053
 An issue was discovered in CMS Made Simple 2.2.8. It is possible with the News module, through a crafted URL, to achieve unauthenticated blind time-based SQL injection via the m1_idlist parameter.

- [https://github.com/Wingleszy/THM-Simple-CTF-walkthrough](https://github.com/Wingleszy/THM-Simple-CTF-walkthrough) :  ![starts](https://img.shields.io/github/stars/Wingleszy/THM-Simple-CTF-walkthrough.svg) ![forks](https://img.shields.io/github/forks/Wingleszy/THM-Simple-CTF-walkthrough.svg)


## CVE-2018-25031
 Swagger UI 4.1.2 and earlier could allow a remote attacker to conduct spoofing attacks. By persuading a victim to open a crafted URL, an attacker could exploit this vulnerability to display remote OpenAPI definitions. Note: This was originally claimed to be resolved in 4.1.3. However, third parties have indicated this is not resolved in 4.1.3 and even occurs in that version and possibly others.

- [https://github.com/sp1r1tt/swagger-CVE-2018-25031](https://github.com/sp1r1tt/swagger-CVE-2018-25031) :  ![starts](https://img.shields.io/github/stars/sp1r1tt/swagger-CVE-2018-25031.svg) ![forks](https://img.shields.io/github/forks/sp1r1tt/swagger-CVE-2018-25031.svg)


## CVE-2016-5195
 Race condition in mm/gup.c in the Linux kernel 2.x through 4.x before 4.8.3 allows local users to gain privileges by leveraging incorrect handling of a copy-on-write (COW) feature to write to a read-only memory mapping, as exploited in the wild in October 2016, aka "Dirty COW."

- [https://github.com/Snat87-M/sm-t210-dirtycow-root](https://github.com/Snat87-M/sm-t210-dirtycow-root) :  ![starts](https://img.shields.io/github/stars/Snat87-M/sm-t210-dirtycow-root.svg) ![forks](https://img.shields.io/github/forks/Snat87-M/sm-t210-dirtycow-root.svg)


## CVE-2011-2523
 vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor which opens a shell on port 6200/tcp.

- [https://github.com/Panchakarla-Manideep/metasploitable2-vulnerability-assessment](https://github.com/Panchakarla-Manideep/metasploitable2-vulnerability-assessment) :  ![starts](https://img.shields.io/github/stars/Panchakarla-Manideep/metasploitable2-vulnerability-assessment.svg) ![forks](https://img.shields.io/github/forks/Panchakarla-Manideep/metasploitable2-vulnerability-assessment.svg)


## CVE-2010-2075
 UnrealIRCd 3.2.8.1, as distributed on certain mirror sites from November 2009 through June 2010, contains an externally introduced modification (Trojan Horse) in the DEBUG3_DOLOG_SYSTEM macro, which allows remote attackers to execute arbitrary commands.

- [https://github.com/Panchakarla-Manideep/metasploitable2-vulnerability-assessment](https://github.com/Panchakarla-Manideep/metasploitable2-vulnerability-assessment) :  ![starts](https://img.shields.io/github/stars/Panchakarla-Manideep/metasploitable2-vulnerability-assessment.svg) ![forks](https://img.shields.io/github/forks/Panchakarla-Manideep/metasploitable2-vulnerability-assessment.svg)

