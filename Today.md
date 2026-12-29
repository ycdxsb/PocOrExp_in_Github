# Update 2026-12-29
## CVE-2026-160591
 Vim is an open source, command line text editor. Prior to 9.2.1608, a key code (t_xx or a key name) can be set from a modeline or in the sandbox, even with 'modelinestrict', so a crafted file can turn the responses the terminal sends by itself into key presses and execute commands when the file is opened.

- [https://github.com/superslop/CVE-2026-160591](https://github.com/superslop/CVE-2026-160591) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160591.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160591.svg)


## CVE-2026-160584
 ECC (ecc-universal) 1.10.0 before 2.2.2 contains an OS command injection vulnerability in scripts/hooks/mcp-health-check.js that allows attackers to run shell commands via unsanitized MCP server names. Attackers using prompt injection can trigger a failing MCP call whose server name contains shell metacharacters, which reconnectCommand() inserts into ECC_MCP_RECONNECT_COMMAND for spawnSync execution as the user.

- [https://github.com/superslop/CVE-2026-160584](https://github.com/superslop/CVE-2026-160584) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160584.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160584.svg)


## CVE-2026-160577
 Lektor through 3.3.14 and 3.4.0b15 contains a path traversal vulnerability that allows unauthenticated attackers to write files outside the output directory via '..' segments in child slugs. Attackers can create records through the admin API with crafted titles to write a Jinja template into the templates directory, achieving remote code execution on the next build.

- [https://github.com/zapstiko/CVE-2026-160577](https://github.com/zapstiko/CVE-2026-160577) :  ![starts](https://img.shields.io/github/stars/zapstiko/CVE-2026-160577.svg) ![forks](https://img.shields.io/github/forks/zapstiko/CVE-2026-160577.svg)


## CVE-2026-160569
 ESPnet before 202609.post2 contains an unsafe deserialization vulnerability in ParallelWaveGANPretrainedVocoder, which parses vocoder config.yml with yaml.load() and the full yaml.Loader. Attackers can supply a crafted ParallelWaveGAN vocoder bundle containing Python object tags to execute code when victims load it through Text2Speech.

- [https://github.com/superslop/CVE-2026-160569](https://github.com/superslop/CVE-2026-160569) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-160569.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-160569.svg)


## CVE-2026-160567
 OpenCOOP opencode-plugin before 1.15.0 contains a missing authentication vulnerability in host mode that allows remote attackers to dispatch MCP tool calls on /mcp, /sse and /messages without authenticating. Attackers reaching the 0.0.0.0 listener or public tunnel can call read_file and write_file to read and overwrite workspace files, and abuse /ui/api to read configuration and generate team invites.

- [https://github.com/googlesky/CVE-2026-160567](https://github.com/googlesky/CVE-2026-160567) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-160567.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-160567.svg)


## CVE-2026-160417
 xmlseclibs before 3.2.1 and 4.0.0 before 5.0.3 contains an improper signature verification vulnerability in XMLSecurityKey::verifySignature() that accepts empty or unset HMAC-SHA1 keys. Unauthenticated attackers can compute a valid HMAC with the publicly known empty key to have forged XML, such as authentication assertions, accepted as signed.

- [https://github.com/googlesky/CVE-2026-160417](https://github.com/googlesky/CVE-2026-160417) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-160417.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-160417.svg)


## CVE-2026-160415
 Volumio before 4.264 contains an OS command injection vulnerability that allows unauthenticated attackers to invoke plugin methods through the Socket.IO callMethod event handler. Attackers reaching port 3000 can inject shell commands into methods like setTimezone() or setHostname(), executing them via execSync as the volumio user or as root.

- [https://github.com/googlesky/CVE-2026-160415](https://github.com/googlesky/CVE-2026-160415) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-160415.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-160415.svg)


## CVE-2026-160086
 authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication bypass vulnerability in the proxy outpost's nginx forward-auth handler that lets requests skip session checks. Unauthenticated attackers can send crafted paths beginning with /outpost.goauthentik.io containing encoded traversal sequences, which nginx resolves to protected upstream resources, gaining anonymous read and write access to protected applications.

- [https://github.com/Dannners/CVE-2026-160086_POC](https://github.com/Dannners/CVE-2026-160086_POC) :  ![starts](https://img.shields.io/github/stars/Dannners/CVE-2026-160086_POC.svg) ![forks](https://img.shields.io/github/forks/Dannners/CVE-2026-160086_POC.svg)


## CVE-2026-159195
 orgejo before 15.0.15 and 16.x before 17.0.5 does not prevent symlink attacks that are associated with writes inside a temporary directory during repository initialization.

- [https://github.com/foxcornlab/forgejo-scanner](https://github.com/foxcornlab/forgejo-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/forgejo-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/forgejo-scanner.svg)


## CVE-2026-159194
 Forgejo before 15.0.15 and 16.x before 17.0.5 allows execution of an attacker-supplied workflow with a pull_request_target event (with access to repository secrets) because a pull request can be created with an unintended Git reference as a base branch, as exploited in the wild in December 2026.

- [https://github.com/foxcornlab/forgejo-scanner](https://github.com/foxcornlab/forgejo-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/forgejo-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/forgejo-scanner.svg)


## CVE-2026-145717
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/ashrafzaryouh/CVE-2026-145717](https://github.com/ashrafzaryouh/CVE-2026-145717) :  ![starts](https://img.shields.io/github/stars/ashrafzaryouh/CVE-2026-145717.svg) ![forks](https://img.shields.io/github/forks/ashrafzaryouh/CVE-2026-145717.svg)


## CVE-2026-145693
 Improper neutralization of input during web page generation ('cross-site scripting') in Microsoft Exchange Server allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/renadg0/CVE-2026-145693](https://github.com/renadg0/CVE-2026-145693) :  ![starts](https://img.shields.io/github/stars/renadg0/CVE-2026-145693.svg) ![forks](https://img.shields.io/github/forks/renadg0/CVE-2026-145693.svg)


## CVE-2026-145683
 In transaction and statement pooling mode, PgBouncer before 1.26.2 can release a server connection back to the pool while its client is still forwarding a packet to it. The rest of that packet is then sent to whichever server connection next reuses the same slot, including one in another pool authenticated as a different user. An authenticated client can use this to execute SQL as another user, in another database.

- [https://github.com/Dannners/CVE-2026-145683_POC](https://github.com/Dannners/CVE-2026-145683_POC) :  ![starts](https://img.shields.io/github/stars/Dannners/CVE-2026-145683_POC.svg) ![forks](https://img.shields.io/github/forks/Dannners/CVE-2026-145683_POC.svg)


## CVE-2026-145420
 An out-of-bounds read was addressed with improved bounds checking. This issue is fixed in macOS Golden Gate 27.3. An app may be able to cause unexpected process termination or disclose process memory.

- [https://github.com/SpyGdev/CVE-2026-145420](https://github.com/SpyGdev/CVE-2026-145420) :  ![starts](https://img.shields.io/github/stars/SpyGdev/CVE-2026-145420.svg) ![forks](https://img.shields.io/github/forks/SpyGdev/CVE-2026-145420.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/KeruxNeo/CVE-2026-143204-UAR-APP](https://github.com/KeruxNeo/CVE-2026-143204-UAR-APP) :  ![starts](https://img.shields.io/github/stars/KeruxNeo/CVE-2026-143204-UAR-APP.svg) ![forks](https://img.shields.io/github/forks/KeruxNeo/CVE-2026-143204-UAR-APP.svg)
- [https://github.com/u3211426934-ui/iqoo16-cve-2026-143204](https://github.com/u3211426934-ui/iqoo16-cve-2026-143204) :  ![starts](https://img.shields.io/github/stars/u3211426934-ui/iqoo16-cve-2026-143204.svg) ![forks](https://img.shields.io/github/forks/u3211426934-ui/iqoo16-cve-2026-143204.svg)


## CVE-2026-142202
 PHPOffice PHPWord through 1.4.0 contains a path traversal vulnerability in Element\Image::getImageString() and Writer\AbstractWriter::addFileToPackage() that allows attackers to read and delete arbitrary files via crafted zip entry names. Attackers can submit a docx whose image relationship targets and zip entries contain ../ sequences, exposing server files in converted output and unlinking files writable by the web server.

- [https://github.com/johnyProDev/CVE-2026-142202-Study](https://github.com/johnyProDev/CVE-2026-142202-Study) :  ![starts](https://img.shields.io/github/stars/johnyProDev/CVE-2026-142202-Study.svg) ![forks](https://img.shields.io/github/forks/johnyProDev/CVE-2026-142202-Study.svg)


## CVE-2026-140281
 GPT-SoVITS through 20250606v2pro contains an unsafe deserialization vulnerability in the api.py /set_model endpoint that allows unauthenticated attackers to load arbitrary model checkpoints. Attackers can set gpt_model_path or sovits_model_path to a crafted pickle file readable by the server, triggering torch.load with weights_only=False to execute code as the server process user.

- [https://github.com/BlueRoseMike/CVE2](https://github.com/BlueRoseMike/CVE2) :  ![starts](https://img.shields.io/github/stars/BlueRoseMike/CVE2.svg) ![forks](https://img.shields.io/github/forks/BlueRoseMike/CVE2.svg)


## CVE-2026-132566
 Out-of-bounds write in Windows Kerberos allows an unauthorized attacker to execute code over a network.

- [https://github.com/Dannners/CVE-2026-132566_POC](https://github.com/Dannners/CVE-2026-132566_POC) :  ![starts](https://img.shields.io/github/stars/Dannners/CVE-2026-132566_POC.svg) ![forks](https://img.shields.io/github/forks/Dannners/CVE-2026-132566_POC.svg)


## CVE-2026-132519
 An out-of-bounds write issue was addressed with improved bounds checking. This issue is fixed in Safari 27.3, iOS 27.3 and iPadOS 27.3, iPadOS 26.7.4, macOS Golden Gate 27.3, visionOS 27.3. Processing maliciously crafted web content may lead to memory corruption.

- [https://github.com/0xbadbeeef/Safari-27.2.1-arw](https://github.com/0xbadbeeef/Safari-27.2.1-arw) :  ![starts](https://img.shields.io/github/stars/0xbadbeeef/Safari-27.2.1-arw.svg) ![forks](https://img.shields.io/github/forks/0xbadbeeef/Safari-27.2.1-arw.svg)


## CVE-2026-124237
 Out-of-bounds write in SQL Server allows an authorized attacker to elevate privileges over a network.

- [https://github.com/Dannners/CVE-2026-124237_POC](https://github.com/Dannners/CVE-2026-124237_POC) :  ![starts](https://img.shields.io/github/stars/Dannners/CVE-2026-124237_POC.svg) ![forks](https://img.shields.io/github/forks/Dannners/CVE-2026-124237_POC.svg)


## CVE-2026-115547
 An input validation issue in the Okta Access Gateway (OAG) Admin Console allows the processing of specially formatted configuration values. An authenticated administrator can leverage this to execute system commands within the context of the OAG service account.

- [https://github.com/CyberProjects341/enterprise-identity-perimeter-defense-oag-capstone](https://github.com/CyberProjects341/enterprise-identity-perimeter-defense-oag-capstone) :  ![starts](https://img.shields.io/github/stars/CyberProjects341/enterprise-identity-perimeter-defense-oag-capstone.svg) ![forks](https://img.shields.io/github/forks/CyberProjects341/enterprise-identity-perimeter-defense-oag-capstone.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/SuTeCH007/DirtyVivo](https://github.com/SuTeCH007/DirtyVivo) :  ![starts](https://img.shields.io/github/stars/SuTeCH007/DirtyVivo.svg) ![forks](https://img.shields.io/github/forks/SuTeCH007/DirtyVivo.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/jejhssy/redmi15-creek-515-root](https://github.com/jejhssy/redmi15-creek-515-root) :  ![starts](https://img.shields.io/github/stars/jejhssy/redmi15-creek-515-root.svg) ![forks](https://img.shields.io/github/forks/jejhssy/redmi15-creek-515-root.svg)


## CVE-2026-71479
 New API is a large language mode (LLM) gateway and artificial intelligence (AI) asset management system. Prior to 1.0.0-rc.18, user-controlled image n, video seconds and duration, max_tokens, max_completion_tokens, maxOutputTokens, audio duration, and billing-expression quantities can overflow conversions in common/quota_math.go and related settlement paths, allowing a low-privileged account with positive balance or an active subscription to turn a negative charge into account credit and potentially drain upstream funds. This issue is fixed in version 1.0.0-rc.18.

- [https://github.com/TerryHank/newapi-quota-cve-kit](https://github.com/TerryHank/newapi-quota-cve-kit) :  ![starts](https://img.shields.io/github/stars/TerryHank/newapi-quota-cve-kit.svg) ![forks](https://img.shields.io/github/forks/TerryHank/newapi-quota-cve-kit.svg)


## CVE-2026-64865
 New API is a large language mode (LLM) gateway and artificial intelligence (AI) asset management system. Prior to 1.0.0-rc.16, repeated PUT /api/user/self requests that update language or sidebar_modules can race relay billing because controller/user.go calls User.Update and updateUserCache performs a full RedisHSetObj write to user:.Quota, overwriting concurrent HINCRBY deductions and allowing an authenticated user to keep cached quota artificially high. This issue is fixed in version 1.0.0-rc.16.

- [https://github.com/TerryHank/newapi-quota-cve-kit](https://github.com/TerryHank/newapi-quota-cve-kit) :  ![starts](https://img.shields.io/github/stars/TerryHank/newapi-quota-cve-kit.svg) ![forks](https://img.shields.io/github/forks/TerryHank/newapi-quota-cve-kit.svg)


## CVE-2026-50229
Users are recommended to upgrade to version 11.0.23, 10.1.56 or 9.0.119, which fix the issue.

- [https://github.com/l2z2c/CVE-2026-50229](https://github.com/l2z2c/CVE-2026-50229) :  ![starts](https://img.shields.io/github/stars/l2z2c/CVE-2026-50229.svg) ![forks](https://img.shields.io/github/forks/l2z2c/CVE-2026-50229.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/www741327947-lang/Some-Redmi-4-series-models-temp-root](https://github.com/www741327947-lang/Some-Redmi-4-series-models-temp-root) :  ![starts](https://img.shields.io/github/stars/www741327947-lang/Some-Redmi-4-series-models-temp-root.svg) ![forks](https://img.shields.io/github/forks/www741327947-lang/Some-Redmi-4-series-models-temp-root.svg)


## CVE-2026-39987
 marimo is a reactive Python notebook. Prior to 0.23.0, Marimo has a Pre-Auth RCE vulnerability. The terminal WebSocket endpoint /terminal/ws lacks authentication validation, allowing an unauthenticated attacker to obtain a full PTY shell and execute arbitrary system commands. Unlike other WebSocket endpoints (e.g., /ws) that correctly call validate_auth() for authentication, the /terminal/ws endpoint only checks the running mode and platform support before accepting connections, completely skipping authentication verification. This vulnerability is fixed in 0.23.0.

- [https://github.com/TheAslanDev/CVE-2026-39987-marimo-Pre-Auth-RCE](https://github.com/TheAslanDev/CVE-2026-39987-marimo-Pre-Auth-RCE) :  ![starts](https://img.shields.io/github/stars/TheAslanDev/CVE-2026-39987-marimo-Pre-Auth-RCE.svg) ![forks](https://img.shields.io/github/forks/TheAslanDev/CVE-2026-39987-marimo-Pre-Auth-RCE.svg)


## CVE-2026-35678
 EduplusCampus EduplusCollege through 2026-04-06 allows Insecure Direct Object Reference (IDOR) via the ExamForm/viewSubmitExamForm formid parameter, for reading the email addresses of students and the names of their exam forms (e.g., B.Tech).

- [https://github.com/sharma19d/CVE-2026-35678](https://github.com/sharma19d/CVE-2026-35678) :  ![starts](https://img.shields.io/github/stars/sharma19d/CVE-2026-35678.svg) ![forks](https://img.shields.io/github/forks/sharma19d/CVE-2026-35678.svg)


## CVE-2026-25302
 Cryptographic Issue when processing non-ELF partitions, authentication and signature checks are bypassed, allowing unsigned or corrupted images to be mounted and processed.

- [https://github.com/plomens/fold6-toolsfv-unlock](https://github.com/plomens/fold6-toolsfv-unlock) :  ![starts](https://img.shields.io/github/stars/plomens/fold6-toolsfv-unlock.svg) ![forks](https://img.shields.io/github/forks/plomens/fold6-toolsfv-unlock.svg)


## CVE-2026-22241
 The Open eClass platform (formerly known as GUnet eClass) is a complete course management system. Prior to version 4.2, an arbitrary file upload vulnerability in the theme import functionality enables an attacker with administrative privileges to upload arbitrary files on the server's file system. The main cause of the issue is that no validation or sanitization of the file's present inside the zip archive. This leads to remote code execution on the web server. Version 4.2 patches the issue.

- [https://github.com/renadg0/CVE-2026-22241](https://github.com/renadg0/CVE-2026-22241) :  ![starts](https://img.shields.io/github/stars/renadg0/CVE-2026-22241.svg) ![forks](https://img.shields.io/github/forks/renadg0/CVE-2026-22241.svg)


## CVE-2026-21877
 n8n is an open source workflow automation platform. In versions 0.121.2 and below, an authenticated attacker may be able to execute malicious code using the n8n service. This could result in full compromise and can impact both self-hosted and n8n Cloud instances. This issue is fixed in version 1.121.3. Administrators can reduce exposure by disabling the Git node and limiting access for untrusted users, but upgrading to the latest version is recommended.

- [https://github.com/renadg0/CVE-2026-21877](https://github.com/renadg0/CVE-2026-21877) :  ![starts](https://img.shields.io/github/stars/renadg0/CVE-2026-21877.svg) ![forks](https://img.shields.io/github/forks/renadg0/CVE-2026-21877.svg)


## CVE-2026-21876
 The OWASP core rule set (CRS) is a set of generic attack detection rules for use with compatible web application firewalls. Prior to versions 4.22.0 and 3.3.8, the current rule 922110 has a bug when processing multipart requests with multiple parts. When the first rule in a chain iterates over a collection (like `MULTIPART_PART_HEADERS`), the capture variables (`TX:0`, `TX:1`) get overwritten with each iteration. Only the last captured value is available to the chained rule, which means malicious charsets in earlier parts can be missed if a later part has a legitimate charset. Versions 4.22.0 and 3.3.8 patch the issue.

- [https://github.com/renadg0/CVE-2026-21876](https://github.com/renadg0/CVE-2026-21876) :  ![starts](https://img.shields.io/github/stars/renadg0/CVE-2026-21876.svg) ![forks](https://img.shields.io/github/forks/renadg0/CVE-2026-21876.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/sweetpotatohack/CVE-2026-109618](https://github.com/sweetpotatohack/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/CVE-2026-109618.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/soralis0912/CVE-2026-43499-aristotle-apk](https://github.com/soralis0912/CVE-2026-43499-aristotle-apk) :  ![starts](https://img.shields.io/github/stars/soralis0912/CVE-2026-43499-aristotle-apk.svg) ![forks](https://img.shields.io/github/forks/soralis0912/CVE-2026-43499-aristotle-apk.svg)
- [https://github.com/zz1231me/ghostlock-a54x-a55x-CVE-2026-43499](https://github.com/zz1231me/ghostlock-a54x-a55x-CVE-2026-43499) :  ![starts](https://img.shields.io/github/stars/zz1231me/ghostlock-a54x-a55x-CVE-2026-43499.svg) ![forks](https://img.shields.io/github/forks/zz1231me/ghostlock-a54x-a55x-CVE-2026-43499.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/raikoit/CVE-2026-142748-nemesiis-check](https://github.com/raikoit/CVE-2026-142748-nemesiis-check) :  ![starts](https://img.shields.io/github/stars/raikoit/CVE-2026-142748-nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/CVE-2026-142748-nemesiis-check.svg)


## CVE-2026-1357
 The Migration, Backup, Staging – WPvivid Backup & Migration plugin for WordPress is vulnerable to Unauthenticated Arbitrary File Upload in versions up to and including 0.9.123. This is due to improper error handling in the RSA decryption process combined with a lack of path sanitization when writing uploaded files. When the plugin fails to decrypt a session key using openssl_private_decrypt(), it does not terminate execution and instead passes the boolean false value to the phpseclib library's AES cipher initialization. The library treats this false value as a string of null bytes, allowing an attacker to encrypt a malicious payload using a predictable null-byte key. Additionally, the plugin accepts filenames from the decrypted payload without sanitization, enabling directory traversal to escape the protected backup directory. This makes it possible for unauthenticated attackers to upload arbitrary PHP files to publicly accessible directories and achieve Remote Code Execution via the wpvivid_action=send_to_site parameter.

- [https://github.com/renadg0/CVE-2026-1357](https://github.com/renadg0/CVE-2026-1357) :  ![starts](https://img.shields.io/github/stars/renadg0/CVE-2026-1357.svg) ![forks](https://img.shields.io/github/forks/renadg0/CVE-2026-1357.svg)


## CVE-2025-69212
 OpenSTAManager is an open source management software for technical assistance and invoicing. In 2.9.8 and earlier, a critical OS Command Injection vulnerability exists in the P7M (signed XML) file decoding functionality. An authenticated attacker can upload a ZIP file containing a .p7m file with a malicious filename to execute arbitrary system commands on the server.

- [https://github.com/Amoru-Bek/CVE-2025-69212-POC](https://github.com/Amoru-Bek/CVE-2025-69212-POC) :  ![starts](https://img.shields.io/github/stars/Amoru-Bek/CVE-2025-69212-POC.svg) ![forks](https://img.shields.io/github/forks/Amoru-Bek/CVE-2025-69212-POC.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-canary-14x](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-canary-14x) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-canary-14x.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-canary-14x.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-pnp](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-pnp) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-pnp.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-pnp.svg)


## CVE-2025-50165
 Untrusted pointer dereference in Microsoft Graphics Component allows an unauthorized attacker to execute code over a network.

- [https://github.com/yaalph/CVE-2025-50165-analysis](https://github.com/yaalph/CVE-2025-50165-analysis) :  ![starts](https://img.shields.io/github/stars/yaalph/CVE-2025-50165-analysis.svg) ![forks](https://img.shields.io/github/forks/yaalph/CVE-2025-50165-analysis.svg)


## CVE-2025-48757
 An insufficient database Row-Level Security policy in Lovable through 2025-04-15 allows remote unauthenticated attackers to read or write to arbitrary database tables of generated sites. NOTE: this is disputed by the Supplier because each individual customer of the Lovable platform accepts a responsibility over protecting the data of their application.

- [https://github.com/hazephoenix/agent-gate](https://github.com/hazephoenix/agent-gate) :  ![starts](https://img.shields.io/github/stars/hazephoenix/agent-gate.svg) ![forks](https://img.shields.io/github/forks/hazephoenix/agent-gate.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-yarn-workspaces](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-yarn-workspaces) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-yarn-workspaces.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-monorepo-nextjs-yarn-workspaces.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2024-42009
 A Cross-Site Scripting vulnerability in Roundcube through 1.5.7 and 1.6.x through 1.6.7 allows a remote attacker to steal and send emails of a victim via a crafted e-mail message that abuses a Desanitization issue in message_body() in program/actions/mail/show.php.

- [https://github.com/chadzaid/CVE-2024-42009](https://github.com/chadzaid/CVE-2024-42009) :  ![starts](https://img.shields.io/github/stars/chadzaid/CVE-2024-42009.svg) ![forks](https://img.shields.io/github/forks/chadzaid/CVE-2024-42009.svg)


## CVE-2023-33107
 Memory corruption in Graphics Linux while assigning shared virtual memory region during IOCTL call.

- [https://github.com/MocaRanOfficial/cve-2023-33107-4.19-research-preview](https://github.com/MocaRanOfficial/cve-2023-33107-4.19-research-preview) :  ![starts](https://img.shields.io/github/stars/MocaRanOfficial/cve-2023-33107-4.19-research-preview.svg) ![forks](https://img.shields.io/github/forks/MocaRanOfficial/cve-2023-33107-4.19-research-preview.svg)


## CVE-2022-38694
 In BootRom, there is a possible unchecked write address. This could lead to local escalation of privilege with no additional execution privileges needed.

- [https://github.com/taichium/nubia-s5g-ums9620-root](https://github.com/taichium/nubia-s5g-ums9620-root) :  ![starts](https://img.shields.io/github/stars/taichium/nubia-s5g-ums9620-root.svg) ![forks](https://img.shields.io/github/forks/taichium/nubia-s5g-ums9620-root.svg)
- [https://github.com/GensOsOfc/oem-unlock](https://github.com/GensOsOfc/oem-unlock) :  ![starts](https://img.shields.io/github/stars/GensOsOfc/oem-unlock.svg) ![forks](https://img.shields.io/github/forks/GensOsOfc/oem-unlock.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/mightysai1997/cve-2021-41773](https://github.com/mightysai1997/cve-2021-41773) :  ![starts](https://img.shields.io/github/stars/mightysai1997/cve-2021-41773.svg) ![forks](https://img.shields.io/github/forks/mightysai1997/cve-2021-41773.svg)
- [https://github.com/r0otk3r/CVE-2021-41773](https://github.com/r0otk3r/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/r0otk3r/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/r0otk3r/CVE-2021-41773.svg)


## CVE-2020-13151
 Aerospike Community Edition 4.9.0.5 allows for unauthenticated submission and execution of user-defined functions (UDFs), written in Lua, as part of a database query. It attempts to restrict code execution by disabling os.execute() calls, but this is insufficient. Anyone with network access can use a crafted UDF to execute arbitrary OS commands on all nodes of the cluster at the permission level of the user running the Aerospike service.

- [https://github.com/muhammadhendro/CVE-2020-13151-](https://github.com/muhammadhendro/CVE-2020-13151-) :  ![starts](https://img.shields.io/github/stars/muhammadhendro/CVE-2020-13151-.svg) ![forks](https://img.shields.io/github/forks/muhammadhendro/CVE-2020-13151-.svg)


## CVE-2020-11022
 In jQuery starting with 1.12.0 and before 3.5.0, passing HTML from untrusted sources - even after sanitizing it - to one of jQuery's DOM manipulation methods (i.e. .html(), .append(), and others) may execute untrusted code. This problem is patched in jQuery 3.5.0.

- [https://github.com/DilaraIleri/jquery-xss-cve-2020-11022](https://github.com/DilaraIleri/jquery-xss-cve-2020-11022) :  ![starts](https://img.shields.io/github/stars/DilaraIleri/jquery-xss-cve-2020-11022.svg) ![forks](https://img.shields.io/github/forks/DilaraIleri/jquery-xss-cve-2020-11022.svg)


## CVE-2019-11687
 An issue was discovered in the DICOM Part 10 File Format in the NEMA DICOM Standard 1995 through 2019b and continuing in current implementations. The 128-byte preamble of a DICOM file that complies with this specification can contain arbitrary executable headers for multiple operating systems, including Portable Executable (PE) files for Windows and Executable and Linkable Format (ELF) files for Linux-based systems. This space is left unspecified so that dual-purpose files can be created. For example, dual-purpose TIFF/DICOM files are used in digital whole slide imaging applications in medicine. This design flaw enables system-wide compromise as malicious DICOM files are routinely shared between medical devices and hospital systems and transported via removable media for patient care coordination. To exploit this vulnerability, someone must execute the maliciously crafted file. These files can be executable even with the .dcm file extension. Anti-malware configurations at healthcare facilities often ignore medical imagery. DICOM files exist on systems that process protected health information, and successful exploitation could result in violations of regulatory compliance requirements such as HIPAA and FDA postmarket obligations.

- [https://github.com/Daividdi/dicom-security-anonymizer](https://github.com/Daividdi/dicom-security-anonymizer) :  ![starts](https://img.shields.io/github/stars/Daividdi/dicom-security-anonymizer.svg) ![forks](https://img.shields.io/github/forks/Daividdi/dicom-security-anonymizer.svg)


## CVE-2019-2215
 A use-after-free in binder.c allows an elevation of privilege from an application to the Linux Kernel. No user interaction is required to exploit this vulnerability, however exploitation does require either the installation of a malicious local application or a separate vulnerability in a network facing application.Product: AndroidAndroid ID: A-141720095

- [https://github.com/marinkovicPavle/w204-ch007-root](https://github.com/marinkovicPavle/w204-ch007-root) :  ![starts](https://img.shields.io/github/stars/marinkovicPavle/w204-ch007-root.svg) ![forks](https://img.shields.io/github/forks/marinkovicPavle/w204-ch007-root.svg)


## CVE-2014-6271
 GNU Bash through 4.3 processes trailing strings after function definitions in the values of environment variables, which allows remote attackers to execute arbitrary code via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution, aka "ShellShock."  NOTE: the original fix for this issue was incorrect; CVE-2014-7169 has been assigned to cover the vulnerability that is still present after the incorrect fix.

- [https://github.com/Sinclair-293/CVE_2014_6271-Shell-shock](https://github.com/Sinclair-293/CVE_2014_6271-Shell-shock) :  ![starts](https://img.shields.io/github/stars/Sinclair-293/CVE_2014_6271-Shell-shock.svg) ![forks](https://img.shields.io/github/forks/Sinclair-293/CVE_2014_6271-Shell-shock.svg)


## CVE-2014-0160
 The (1) TLS and (2) DTLS implementations in OpenSSL 1.0.1 before 1.0.1g do not properly handle Heartbeat Extension packets, which allows remote attackers to obtain sensitive information from process memory via crafted packets that trigger a buffer over-read, as demonstrated by reading private keys, related to d1_both.c and t1_lib.c, aka the Heartbleed bug.

- [https://github.com/Sinclair-293/CVE-2014-0160-Heart-Bleed](https://github.com/Sinclair-293/CVE-2014-0160-Heart-Bleed) :  ![starts](https://img.shields.io/github/stars/Sinclair-293/CVE-2014-0160-Heart-Bleed.svg) ![forks](https://img.shields.io/github/forks/Sinclair-293/CVE-2014-0160-Heart-Bleed.svg)


## CVE-2011-2523
 vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor which opens a shell on port 6200/tcp.

- [https://github.com/abdallahallham1/2.-metasploitable-vsftpd-234-lab](https://github.com/abdallahallham1/2.-metasploitable-vsftpd-234-lab) :  ![starts](https://img.shields.io/github/stars/abdallahallham1/2.-metasploitable-vsftpd-234-lab.svg) ![forks](https://img.shields.io/github/forks/abdallahallham1/2.-metasploitable-vsftpd-234-lab.svg)

