# Update 2026-12-16
## CVE-2026-151641
 ToolJet before 4.0.11-lts contains an sql injection vulnerability that allows builder accounts to execute SQL as the ToolJet Database admin by injecting unescaped join and column default values. Attackers can inject SQL through buildJoinQuery() join_tables fields, column defaults, or privilege-check schema names to access other workspaces' tables or execute host commands when superuser.

- [https://github.com/googlesky/CVE-2026-151641](https://github.com/googlesky/CVE-2026-151641) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-151641.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-151641.svg)


## CVE-2026-151154
 FusionPBX through 5.6.5 contains an OS command injection vulnerability in the inbound fax hangup hook hangup_rx.lua that allows unauthenticated remote attackers to execute commands via a crafted caller ID name. Attackers can call an inbound fax destination with a whitespace-free shell payload that bypasses quote() and shell_esc() escaping, so os.execute() runs it as the FreeSWITCH service account.

- [https://github.com/googlesky/CVE-2026-151154](https://github.com/googlesky/CVE-2026-151154) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-151154.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-151154.svg)
- [https://github.com/hashgraph-online/fusionpbx-151154-caller-id-injection](https://github.com/hashgraph-online/fusionpbx-151154-caller-id-injection) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/fusionpbx-151154-caller-id-injection.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/fusionpbx-151154-caller-id-injection.svg)


## CVE-2026-151114
 A security vulnerability has been detected in BeikeShop up to 2.0.0.32. This impacts the function verifyAndChangePassword of the file beike/Shop/Services/AccountService.php of the component Password Recovery. Such manipulation of the argument code leads to incorrect comparison. The attack may be performed from remote. The exploit has been disclosed publicly and may be used. The name of the patch is 1d0d946e992522b748d44818335d8a7af21708a3. Upgrading the affected component is advised.

- [https://github.com/Usama-Hanif131/CVE-2026-151114](https://github.com/Usama-Hanif131/CVE-2026-151114) :  ![starts](https://img.shields.io/github/stars/Usama-Hanif131/CVE-2026-151114.svg) ![forks](https://img.shields.io/github/forks/Usama-Hanif131/CVE-2026-151114.svg)


## CVE-2026-150220
 Pathway versions 0.17.0 through 0.34.0 contain an insecure deserialization vulnerability in its input connectors that unpickles pw.PyObjectWrapper column values without integrity verification. Attackers who can write data to a source that a pipeline reads into a PyObjectWrapper column, such as a Kafka topic, object store bucket, file, or database table, can supply a crafted base64-encoded bincode payload that is passed to pickle.loads, executing arbitrary Python code in the Pathway engine process.

- [https://github.com/dotlinux26/pathway-disclosure](https://github.com/dotlinux26/pathway-disclosure) :  ![starts](https://img.shields.io/github/stars/dotlinux26/pathway-disclosure.svg) ![forks](https://img.shields.io/github/forks/dotlinux26/pathway-disclosure.svg)


## CVE-2026-149781
pydantic-ai-slim and pydantic-ai 2.80.0 and pydantic-ai-harness 0.80.0 fix this. CodeMode rebuilds only the file items it handed into the sandbox, and a plain value answering a deferred tool call stays data across the round trip. Until you can upgrade, leave CodeMode off for agents whose tools return third-party data or whose prompts include third-party content, and answer deferred tool calls through a handler without a resume token, or in the next run with deferred_tool_results.

- [https://github.com/xuange-hu/typesmuggle](https://github.com/xuange-hu/typesmuggle) :  ![starts](https://img.shields.io/github/stars/xuange-hu/typesmuggle.svg) ![forks](https://img.shields.io/github/forks/xuange-hu/typesmuggle.svg)


## CVE-2026-149771
The solution is to upgrade to Meridian 2024.3.16, 2025.0.13, 2026.0.3 and Horizon 37.0.0 or newer. Meridian and Horizon installation instructions state that they are intended for installation within an organization's private networks and should not be directly accessible from the Internet.

- [https://github.com/msoneri/CVE-2026-149771](https://github.com/msoneri/CVE-2026-149771) :  ![starts](https://img.shields.io/github/stars/msoneri/CVE-2026-149771.svg) ![forks](https://img.shields.io/github/forks/msoneri/CVE-2026-149771.svg)


## CVE-2026-148833
 Many Notes before 0.19.0 contains an improper authorization vulnerability in the vault rename functionality that allows an accepted collaborator to rename a shared vault to match the name of a victim's private vault due to a uniqueness check validated against the requester's vaults instead of the vault owner's vaults. Attackers can exploit the resulting database and filesystem desynchronization caused by a swallowed file move error to read the private vault's attachments, and subsequent deletion by the victim can destroy their private files on disk while leaving orphaned database records.

- [https://github.com/mansurmavlankulov/CVE-2026-148833](https://github.com/mansurmavlankulov/CVE-2026-148833) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-148833.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-148833.svg)


## CVE-2026-148830
 many-notes before 0.19.0 contains an incomplete fix for a prior path traversal vulnerability, allowing authenticated attackers to escape the vault boundary by uploading a ZIP archive whose filename (e.g. '...zip') is used unvalidated as the vault name, since the VaultNodeName validation rule is never applied to the import path. Attackers can exploit this to read and overwrite other users' attachments or delete every user's vault files on the instance via a single DELETE /vaults/{id} request, with no user interaction required.

- [https://github.com/mansurmavlankulov/CVE-2026-148830](https://github.com/mansurmavlankulov/CVE-2026-148830) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-148830.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-148830.svg)


## CVE-2026-147453
 In Eclipse Mojarra versions 2.3.3.102 through 4.0.31, 4.1.0 through 4.1.22 and 5.0.0-M1 through 5.0.0-M14, the Facelets `c:set` tag evaluates the expressions in its body and then evaluates the resulting text a second time as an Expression Language expression. When the body of a `c:set` tag refers to data which a client can influence, such as a request parameter or a stored value, a client can supply an expression which the server evaluates, with access to the objects and methods reachable from the Expression Language context of the application.

- [https://github.com/googlesky/CVE-2026-147453](https://github.com/googlesky/CVE-2026-147453) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-147453.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-147453.svg)


## CVE-2026-146431
 Dropbear SSH before 2026.95 allows rapid extraction of private keys over a network, in part because ECDSA signing in libtomcrypt leaks information through timing. This can allow extracting host private keys or user authentication keys, by making a number of connections and observing timing differences. On 32-bit systems about 1500 connections are required, and on 64-bit systems about 1.5 million, for nistp256. The timing difference is feasible to observe over a network. (If Dropbear SSH is linked against libtomcrypt from an OS, then a patched libtomcrypt is required to address this issue.)

- [https://github.com/pppkz/cve-2026-146431-dropbear](https://github.com/pppkz/cve-2026-146431-dropbear) :  ![starts](https://img.shields.io/github/stars/pppkz/cve-2026-146431-dropbear.svg) ![forks](https://img.shields.io/github/forks/pppkz/cve-2026-146431-dropbear.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/hashgraph-online/cve-2026-145705-iis2bleed-machinekey-leak](https://github.com/hashgraph-online/cve-2026-145705-iis2bleed-machinekey-leak) :  ![starts](https://img.shields.io/github/stars/hashgraph-online/cve-2026-145705-iis2bleed-machinekey-leak.svg) ![forks](https://img.shields.io/github/forks/hashgraph-online/cve-2026-145705-iis2bleed-machinekey-leak.svg)
- [https://github.com/hazartaspinar/IIS-Exploit-Pack](https://github.com/hazartaspinar/IIS-Exploit-Pack) :  ![starts](https://img.shields.io/github/stars/hazartaspinar/IIS-Exploit-Pack.svg) ![forks](https://img.shields.io/github/forks/hazartaspinar/IIS-Exploit-Pack.svg)
- [https://github.com/shipbrew/nemesiis-triage](https://github.com/shipbrew/nemesiis-triage) :  ![starts](https://img.shields.io/github/stars/shipbrew/nemesiis-triage.svg) ![forks](https://img.shields.io/github/forks/shipbrew/nemesiis-triage.svg)
- [https://github.com/SamsonCyber/nemesiis-ir-suite](https://github.com/SamsonCyber/nemesiis-ir-suite) :  ![starts](https://img.shields.io/github/stars/SamsonCyber/nemesiis-ir-suite.svg) ![forks](https://img.shields.io/github/forks/SamsonCyber/nemesiis-ir-suite.svg)
- [https://github.com/BDSuspiciouS/IIS-Check](https://github.com/BDSuspiciouS/IIS-Check) :  ![starts](https://img.shields.io/github/stars/BDSuspiciouS/IIS-Check.svg) ![forks](https://img.shields.io/github/forks/BDSuspiciouS/IIS-Check.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/dexteon/cve-2026-143204-linux-socket-uaf-poc](https://github.com/dexteon/cve-2026-143204-linux-socket-uaf-poc) :  ![starts](https://img.shields.io/github/stars/dexteon/cve-2026-143204-linux-socket-uaf-poc.svg) ![forks](https://img.shields.io/github/forks/dexteon/cve-2026-143204-linux-socket-uaf-poc.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/L33t33L/NemesIIS-CVE-2026-142748-Honeypot](https://github.com/L33t33L/NemesIIS-CVE-2026-142748-Honeypot) :  ![starts](https://img.shields.io/github/stars/L33t33L/NemesIIS-CVE-2026-142748-Honeypot.svg) ![forks](https://img.shields.io/github/forks/L33t33L/NemesIIS-CVE-2026-142748-Honeypot.svg)
- [https://github.com/pseudosu/nemesiis-iocs](https://github.com/pseudosu/nemesiis-iocs) :  ![starts](https://img.shields.io/github/stars/pseudosu/nemesiis-iocs.svg) ![forks](https://img.shields.io/github/forks/pseudosu/nemesiis-iocs.svg)
- [https://github.com/r4vencrane/Zero-NemesIIS](https://github.com/r4vencrane/Zero-NemesIIS) :  ![starts](https://img.shields.io/github/stars/r4vencrane/Zero-NemesIIS.svg) ![forks](https://img.shields.io/github/forks/r4vencrane/Zero-NemesIIS.svg)
- [https://github.com/lasitha-b/windows-iis-lab](https://github.com/lasitha-b/windows-iis-lab) :  ![starts](https://img.shields.io/github/stars/lasitha-b/windows-iis-lab.svg) ![forks](https://img.shields.io/github/forks/lasitha-b/windows-iis-lab.svg)
- [https://github.com/cloud-secure-ai/nemesiis-machine-key-rotation](https://github.com/cloud-secure-ai/nemesiis-machine-key-rotation) :  ![starts](https://img.shields.io/github/stars/cloud-secure-ai/nemesiis-machine-key-rotation.svg) ![forks](https://img.shields.io/github/forks/cloud-secure-ai/nemesiis-machine-key-rotation.svg)
- [https://github.com/orjanj/NemesIIS_threat_hunter](https://github.com/orjanj/NemesIIS_threat_hunter) :  ![starts](https://img.shields.io/github/stars/orjanj/NemesIIS_threat_hunter.svg) ![forks](https://img.shields.io/github/forks/orjanj/NemesIIS_threat_hunter.svg)
- [https://github.com/pjcampbe11/nemesiis-detection](https://github.com/pjcampbe11/nemesiis-detection) :  ![starts](https://img.shields.io/github/stars/pjcampbe11/nemesiis-detection.svg) ![forks](https://img.shields.io/github/forks/pjcampbe11/nemesiis-detection.svg)
- [https://github.com/secuvera/security-tools](https://github.com/secuvera/security-tools) :  ![starts](https://img.shields.io/github/stars/secuvera/security-tools.svg) ![forks](https://img.shields.io/github/forks/secuvera/security-tools.svg)
- [https://github.com/nemo1991/CVE-2026-142748](https://github.com/nemo1991/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/nemo1991/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/nemo1991/CVE-2026-142748.svg)
- [https://github.com/aymenoppa/CVE-2026-142748](https://github.com/aymenoppa/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/aymenoppa/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/aymenoppa/CVE-2026-142748.svg)


## CVE-2026-142383
 An improper limitation of a pathname to a restricted directory ('path traversal') vulnerability in Fortinet FortiWeb 8.0.2 through 8.0.5, FortiWeb 7.6.5 through 7.6.9, FortiWeb 7.4.10 through 7.4.13, FortiWeb 7.2.12 may allow a remote unauthenticated attacker to bypass the authentication and execute any requests as an administrator.

- [https://github.com/achrafzaryouh/CVE-2026-142383](https://github.com/achrafzaryouh/CVE-2026-142383) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-142383.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-142383.svg)
- [https://github.com/I3IT/CVE-2026-142383_FG-IR-26-280](https://github.com/I3IT/CVE-2026-142383_FG-IR-26-280) :  ![starts](https://img.shields.io/github/stars/I3IT/CVE-2026-142383_FG-IR-26-280.svg) ![forks](https://img.shields.io/github/forks/I3IT/CVE-2026-142383_FG-IR-26-280.svg)
- [https://github.com/Hika-sec/Forti-Kill](https://github.com/Hika-sec/Forti-Kill) :  ![starts](https://img.shields.io/github/stars/Hika-sec/Forti-Kill.svg) ![forks](https://img.shields.io/github/forks/Hika-sec/Forti-Kill.svg)


## CVE-2026-137827
Users are recommended to upgrade to version 2.4.72, which fixes this issue.

- [https://github.com/basesixtythree/B63-POC-CVE-2026-137827](https://github.com/basesixtythree/B63-POC-CVE-2026-137827) :  ![starts](https://img.shields.io/github/stars/basesixtythree/B63-POC-CVE-2026-137827.svg) ![forks](https://img.shields.io/github/forks/basesixtythree/B63-POC-CVE-2026-137827.svg)


## CVE-2026-137010
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. From 1.6.0 until 1.9.8, web/inc/main.php initializes a missing $_SESSION["look"] value to an empty string, making the !isset branch in web/edit/user/index.php unreachable while the alternate impersonation branch is also false in a normal administrator session. A non-ROOT_USER administrator can consequently open and submit the account named by $_SESSION["ROOT_USER"], change that account's password, and obtain ROOT_USER-only panel capabilities. This issue is fixed in version 1.9.8.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-137009
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. From 1.9.0 until 1.9.8, an authenticated non-admin HestiaCP user can supply crafted snapshot or restore-target values to web/schedule/restore/incremental/index.php. bin/v-schedule-user-restore-restic receives the original argument bytes after the first shell hop and writes them unescaped into the root-executed $HESTIA/data/queue/backup.pipe queue, allowing a single quote to terminate the queued argument and inject commands that execute as root when the backup queue runs. This issue is fixed in version 1.9.8.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-136177
 RayLabsHQ gitea-mirror before 3.38.1 contains a server-side request forgery vulnerability that allows unauthenticated attackers to make the server send HTTP requests by supplying a url to /api/gitea/test-connection or /api/github/test-connection. Attackers can target internal network services and cloud instance metadata endpoints, reading response content leaked through upstream error messages returned by httpGet.

- [https://github.com/mansurmavlankulov/CVE-2026-136177](https://github.com/mansurmavlankulov/CVE-2026-136177) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-136177.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-136177.svg)


## CVE-2026-132412
 A memory initialization issue was addressed with improved memory handling. This issue is fixed in iOS 27.2 and iPadOS 27.2, macOS Golden Gate 27.2. An app may be able to disclose kernel memory.

- [https://github.com/ecc521/CVE-2026-132412](https://github.com/ecc521/CVE-2026-132412) :  ![starts](https://img.shields.io/github/stars/ecc521/CVE-2026-132412.svg) ![forks](https://img.shields.io/github/forks/ecc521/CVE-2026-132412.svg)


## CVE-2026-123158
 sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be a password hash). For some configurations of accounts, any password between 256 and 1024 characters succeeds. An example of a platform using musl libc without PAM is Alpine Linux.

- [https://github.com/araizcorp/CVE-2026-123158-SALTPHANTOM-SSH](https://github.com/araizcorp/CVE-2026-123158-SALTPHANTOM-SSH) :  ![starts](https://img.shields.io/github/stars/araizcorp/CVE-2026-123158-SALTPHANTOM-SSH.svg) ![forks](https://img.shields.io/github/forks/araizcorp/CVE-2026-123158-SALTPHANTOM-SSH.svg)


## CVE-2026-122008
 Oqtane Framework before 10.3.0 contains a server-side request forgery vulnerability in the UploadFile endpoint of FileController.cs that allows authenticated registered users to make the server fetch arbitrary URLs by supplying a caller-controlled url parameter to HttpClient.GetStreamAsync without validating the scheme, host, or IP address. Attackers can request internal resources such as cloud instance metadata services or localhost-bound management interfaces, save the fetched response as a file in their own user folder, and retrieve it via the download endpoint to exfiltrate sensitive internal data or enumerate internal network hosts and ports.

- [https://github.com/mansurmavlankulov/CVE-2026-122008](https://github.com/mansurmavlankulov/CVE-2026-122008) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-122008.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-122008.svg)


## CVE-2026-122007
 Oqtane Framework before 10.3.0 contains a broken access control vulnerability in SettingController.cs that allows an authenticated site administrator to read and modify settings belonging to other sites within the same tenant database by supplying an arbitrary entityId for Site or Role type settings, since IsAuthorized and FilterPrivate fail to verify the requested site matches the current alias SiteId. Attackers can exploit the /api/setting endpoints to disclose private values such as SMTPPassword, SMTPClientSecret, and ExternalLogin ClientSecret, and to alter another site's OIDC/OAuth2 authentication configuration without requiring host privileges.

- [https://github.com/mansurmavlankulov/CVE-2026-122007](https://github.com/mansurmavlankulov/CVE-2026-122007) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-122007.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-122007.svg)


## CVE-2026-121730
 emailflare before commit cf31f33 contains a missing authorization vulnerability in POST /api/inbox/compose that allows authenticated members to send mail as any sender address. Attackers can supply an arbitrary from field, which is passed unchecked to the Cloudflare send call, to impersonate other users or the organization to external recipients.

- [https://github.com/mansurmavlankulov/CVE-2026-121730](https://github.com/mansurmavlankulov/CVE-2026-121730) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-121730.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-121730.svg)


## CVE-2026-121729
 emailflare before commit cf31f33 contains a missing authorization vulnerability in the inbox service /api/keys routes that allows any authenticated member to list, create and revoke API keys. Attackers can mint a global live API key accepted by /v1/send to send mail from any domain, or revoke existing keys to disable integrations.

- [https://github.com/mansurmavlankulov/CVE-2026-121729](https://github.com/mansurmavlankulov/CVE-2026-121729) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-121729.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-121729.svg)


## CVE-2026-120972
 A **missing check** of the session user during SMB reauthentication has been found in the smbd_smb2_reauth_generic_return() function in smb2_sesssetup.c of the SMB file server in the **Samba** package. This occurs because reauthentication keeps the session the first client opened and assigns that session to the user from the new login. A network attacker can open an anonymous session on the file server without an account. The victim has to connect to an SMB or HTTP server that the attacker controls. While that connection is still in progress, the attacker forwards the victim's NTLM login to the file server and submits it as a reauthentication of the session the attacker already opened, without learning the victim's password. The attacker can also do this with Kerberos login that the victim client produces for this file server, and the attacker can submit that login in the same reauthentication. The server then treats the attacker's session as the victim, including when the victim is an administrator. The attacker can read, change, create, and delete that victim's files. When the attacker has victim's domain administrator login, the attacker can also disconnect the other clients of the file server. Those clients can connect again. The attacker cannot stop the file server.

- [https://github.com/piratemoo/CVE-2026-120972-nday-smbmoo](https://github.com/piratemoo/CVE-2026-120972-nday-smbmoo) :  ![starts](https://img.shields.io/github/stars/piratemoo/CVE-2026-120972-nday-smbmoo.svg) ![forks](https://img.shields.io/github/forks/piratemoo/CVE-2026-120972-nday-smbmoo.svg)


## CVE-2026-116845
 NetBox from 2.9.0 before 4.7.4 contains a broken access control vulnerability in BulkComponentCreateView that allows authenticated users to bypass view permissions on parent devices and virtual machines. Attackers with add-component permission can submit arbitrary device or VM IDs, or _all with filters, to view out-of-scope device details and create components on them.

- [https://github.com/mansurmavlankulov/CVE-2026-116845](https://github.com/mansurmavlankulov/CVE-2026-116845) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-116845.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-116845.svg)


## CVE-2026-115718
 Frappe Builder versions 1.33.0 before 1.36.0 contain a missing authorization vulnerability in the improve_prompt endpoint that allows any authenticated non-Guest session to invoke LLM completions without proper permission checks. Attackers can call the improve_prompt API to leverage the site owner's stored OpenRouter API key via resolve_api_key, consuming paid LLM credits and effectively turning the site into a free LLM proxy.

- [https://github.com/mansurmavlankulov/CVE-2026-115718](https://github.com/mansurmavlankulov/CVE-2026-115718) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-115718.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-115718.svg)


## CVE-2026-115717
 Frappe Builder versions before 1.36.1 contain a server-side request forgery vulnerability in the convert_to_webp API endpoint, which lacks the has_page_write access control applied to similar asset-ingest handlers and performs an unprotected requests.get call that follows redirects without re-validating resolved IP addresses. A low-privilege authenticated user can supply an image_url pointing to an internal address or use DNS rebinding and open redirects to make the server fetch internal network resources or cloud metadata endpoints, with successful image responses saved to a world-readable /files/ URL enabling data exfiltration or blind probing of internal hosts.

- [https://github.com/mansurmavlankulov/CVE-2026-115717](https://github.com/mansurmavlankulov/CVE-2026-115717) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-115717.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-115717.svg)


## CVE-2026-115411
 crawlseo before version 0.2.4 contains a server-side request forgery vulnerability in its crawler engine where isPrivateIp() fails to block reserved IP ranges such as RFC 6598 Carrier-Grade NAT, RFC 6890, TEST-NET ranges and certain IPv6 addresses, and additionally fails to pin the validated address for the actual outbound connection, allowing a TOCTOU DNS rebinding bypass. An authenticated attacker can add a malicious domain that resolves to an internal or restricted address, trigger a crawl to reach internal services or cloud metadata endpoints like 169.254.169.254, and retrieve the fetched page's title, description, headings, status code and links through the crawl results API, enabling internal network reconnaissance.

- [https://github.com/mansurmavlankulov/CVE-2026-115411](https://github.com/mansurmavlankulov/CVE-2026-115411) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-115411.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-115411.svg)


## CVE-2026-115400
 crawlseo before version 0.2.5 contains a cleartext storage vulnerability that allows attackers with database read access to obtain Google OAuth access and refresh tokens stored unencrypted in the User.googleTokens column. Attackers can read the plaintext long-lived refresh tokens from a compromised or exposed Postgres database to gain indefinite, unauthenticated access to all registered users' Google Search Console data.

- [https://github.com/mansurmavlankulov/CVE-2026-115400](https://github.com/mansurmavlankulov/CVE-2026-115400) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-115400.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-115400.svg)


## CVE-2026-112445
 A permissions issue was addressed with additional restrictions. This issue is fixed in macOS Golden Gate 27.2, macOS Sequoia 15.8.4, macOS Tahoe 26.7.4. An app may be able to gain root privileges.

- [https://github.com/Mas0nShi/CVE-2026-112445](https://github.com/Mas0nShi/CVE-2026-112445) :  ![starts](https://img.shields.io/github/stars/Mas0nShi/CVE-2026-112445.svg) ![forks](https://img.shields.io/github/forks/Mas0nShi/CVE-2026-112445.svg)
- [https://github.com/therealcoiffeur/uscwoaPWN](https://github.com/therealcoiffeur/uscwoaPWN) :  ![starts](https://img.shields.io/github/stars/therealcoiffeur/uscwoaPWN.svg) ![forks](https://img.shields.io/github/forks/therealcoiffeur/uscwoaPWN.svg)


## CVE-2026-111497
Users need to update any Brotli libraries or binaries between 1.0.3 through 1.2.0 to the latest available version: 1.0.10 or 1.1.1 or 1.2.1.

- [https://github.com/basesixtythree/B63-POC-CVE-2026-111497](https://github.com/basesixtythree/B63-POC-CVE-2026-111497) :  ![starts](https://img.shields.io/github/stars/basesixtythree/B63-POC-CVE-2026-111497.svg) ![forks](https://img.shields.io/github/forks/basesixtythree/B63-POC-CVE-2026-111497.svg)


## CVE-2026-111169
 La Suite Docs through 6.0.1 contains an authorization bypass vulnerability that allows authenticated users to write comments into threads of documents they cannot access. Attackers who know a thread UUID can route a POST comment request through their own document's resource_id, inserting comments into another document's thread without access.

- [https://github.com/mansurmavlankulov/CVE-2026-111169](https://github.com/mansurmavlankulov/CVE-2026-111169) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-111169.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-111169.svg)


## CVE-2026-110690
 Cloud Commander (cloudcmd) versions 19.20.2 through 19.21.1 contains a path traversal vulnerability in the GET /api/v1/pack endpoint where the onGET handler at server/rest/index.js:130 calls the unguarded root() function instead of the root.resolve() validation wrapper used elsewhere. Attackers can send percent-encoded directory traversal sequences in the pack request path to read arbitrary files outside the configured --root directory, such as /etc/passwd or SSH private keys, which are archived and streamed back as a downloadable tar.gz file.

- [https://github.com/mansurmavlankulov/CVE-2026-110690](https://github.com/mansurmavlankulov/CVE-2026-110690) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-110690.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-110690.svg)


## CVE-2026-109619
 PHP has various global state that temporarily points into request memory. In some scenarios, global state may not be correctly reset, or may be repopulated after being reset. The global state may then refer to request memory even after it has been freed. Subsequent requests may read or branch on this stale state before it is fully initialized. Multiple strategies can trigger this condition and produce remote code execution (RCE).

- [https://github.com/AmpedWasTaken/PHP2Shell-CVE-2026-109618-CVE-2026-109619](https://github.com/AmpedWasTaken/PHP2Shell-CVE-2026-109618-CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/AmpedWasTaken/PHP2Shell-CVE-2026-109618-CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/AmpedWasTaken/PHP2Shell-CVE-2026-109618-CVE-2026-109619.svg)


## CVE-2026-109564
 LearnHouse before 1.4.0 contains a missing authorization vulnerability in POST /api/v1/playgrounds/{uuid}/duplicate that skips the read-access and draft checks enforced by get_playground. Authenticated users with playground creation rights, such as Instructors, who know a RESTRICTED or unpublished playground UUID can copy its html_content and republish it publicly.

- [https://github.com/mansurmavlankulov/CVE-2026-109564](https://github.com/mansurmavlankulov/CVE-2026-109564) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-109564.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-109564.svg)


## CVE-2026-109427
 Telegram-Stremio through 5.1.0 contains a broken object-level authorization vulnerability that allows authenticated token holders to access arbitrary chat messages by forging unsigned, unauthenticated stream IDs decoded via encode_string/decode_string functions. Attackers can craft or enumerate sequential msg_id values and set a global flag in the stream_handler endpoint to route requests through the operator's personal Userbot account, exposing private channels, groups, and Saved Messages, while the unauthenticated thumb_handler endpoint further discloses thumbnails from those same chats without any token validation.

- [https://github.com/mansurmavlankulov/CVE-2026-109427](https://github.com/mansurmavlankulov/CVE-2026-109427) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-109427.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-109427.svg)


## CVE-2026-109426
 Telegram-Stremio through 5.1.0 contains an insecure storage vulnerability that allows attackers with access to the MongoDB database, backups, or logs to recover the operator's authenticated Telegram session string, which is protected only by a keyless, reversible encoding transform rather than actual encryption. Attackers can round-trip the stored value through the repository's own decode_string function with no secret key to obtain a fully authenticated Telegram session, granting complete control of the operator's Telegram account even when two-step verification is enabled.

- [https://github.com/mansurmavlankulov/CVE-2026-109426](https://github.com/mansurmavlankulov/CVE-2026-109426) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-109426.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-109426.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/hazartaspinar/IIS-Exploit-Pack](https://github.com/hazartaspinar/IIS-Exploit-Pack) :  ![starts](https://img.shields.io/github/stars/hazartaspinar/IIS-Exploit-Pack.svg) ![forks](https://img.shields.io/github/forks/hazartaspinar/IIS-Exploit-Pack.svg)
- [https://github.com/shipbrew/nemesiis-triage](https://github.com/shipbrew/nemesiis-triage) :  ![starts](https://img.shields.io/github/stars/shipbrew/nemesiis-triage.svg) ![forks](https://img.shields.io/github/forks/shipbrew/nemesiis-triage.svg)
- [https://github.com/SamsonCyber/nemesiis-ir-suite](https://github.com/SamsonCyber/nemesiis-ir-suite) :  ![starts](https://img.shields.io/github/stars/SamsonCyber/nemesiis-ir-suite.svg) ![forks](https://img.shields.io/github/forks/SamsonCyber/nemesiis-ir-suite.svg)
- [https://github.com/chandrapati/csw-iis-workloads](https://github.com/chandrapati/csw-iis-workloads) :  ![starts](https://img.shields.io/github/stars/chandrapati/csw-iis-workloads.svg) ![forks](https://img.shields.io/github/forks/chandrapati/csw-iis-workloads.svg)
- [https://github.com/BDSuspiciouS/IIS-Check](https://github.com/BDSuspiciouS/IIS-Check) :  ![starts](https://img.shields.io/github/stars/BDSuspiciouS/IIS-Check.svg) ![forks](https://img.shields.io/github/forks/BDSuspiciouS/IIS-Check.svg)


## CVE-2026-104059
 Lektor 3.3.14 and 3.4.0b15 contains a cross-site request forgery vulnerability in the admin API blueprint that allows unauthenticated attackers to perform state-changing actions by sending cross-origin requests without CSRF tokens, Origin/Referer validation, CORS configuration, or Host allowlisting. Attackers can exploit the newattachment, deleterecord, build, clean, and publish endpoints from a malicious web page to write arbitrary files, delete pages, wipe build output, trigger deployment publication, and via DNS rebinding reach read endpoints to disclose data.

- [https://github.com/mansurmavlankulov/CVE-2026-104059](https://github.com/mansurmavlankulov/CVE-2026-104059) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-104059.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-104059.svg)


## CVE-2026-104058
 Podgrab contains a missing authentication vulnerability in which the /ws WebSocket route is registered on the root gin engine instead of the BasicAuth-protected router group, allowing unauthenticated network clients to connect even when PASSWORD is configured. Attackers can join the allConnections set, capture PlayerExists broadcasts containing client-supplied player identifiers, and replay them in a RegisterPlayer message to hijack queue payloads intended for authenticated users, exposing episode IDs, titles, and server-side file paths while potentially disrupting legitimate playback.

- [https://github.com/mansurmavlankulov/CVE-2026-104058](https://github.com/mansurmavlankulov/CVE-2026-104058) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-104058.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-104058.svg)


## CVE-2026-104057
 Podgrab contains an unauthenticated denial-of-service vulnerability caused by unsynchronized concurrent access to shared maps (activePlayers and allConnections) in its WebSocket handler, where Wshandler and HandleWebsocketMessages goroutines read and write these maps without a mutex. A remote attacker can open multiple WebSocket connections to the /ws endpoint and send messages in a loop to trigger a Go runtime data race that crashes the process, causing a denial of service that requires operator intervention to restore service.

- [https://github.com/mansurmavlankulov/CVE-2026-104057](https://github.com/mansurmavlankulov/CVE-2026-104057) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-104057.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-104057.svg)


## CVE-2026-103934
 Enclave is a secure JavaScript sandbox designed for safe AI agent code execution. Prior to 2.15.1, two weaknesses in the sandbox could be combined to escape it. Property names computed at runtime, such as a constructor string built with String.fromCharCode, were not checked by the static property access rules, and the secure proxy that wraps host values returned the raw underlying object once its recursion depth exceeded 10. Starting from the then property of the promise returned by callTool, a script could read Function.prototype.bind repeatedly to exceed that depth, obtain an unwrapped host function, and read its constructor to reach the host Function constructor. This allows untrusted code to execute arbitrary code outside the sandbox, for example to read the environment of the host process. This issue is fixed in version 2.15.1.

- [https://github.com/xuange-hu/protoworm](https://github.com/xuange-hu/protoworm) :  ![starts](https://img.shields.io/github/stars/xuange-hu/protoworm.svg) ![forks](https://img.shields.io/github/forks/xuange-hu/protoworm.svg)


## CVE-2026-103398
 OpenSave through 2.4.0 fails to properly validate save paths supplied by paired peers in the manifest request handler. Attackers can specify arbitrary directories outside configured save locations to read and write files through manifest and sync routes.

- [https://github.com/mansurmavlankulov/CVE-2026-103398](https://github.com/mansurmavlankulov/CVE-2026-103398) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-103398.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-103398.svg)


## CVE-2026-103397
 OpenSave before 2.4.0-beta.1 fails to validate sender identity in WAN relay requests, allowing unpaired room members to impersonate paired devices by spoofing the RelayMessage From field. Attackers who know the room code can join, read paired peer identifiers from announcements, and send forged requests to access protected sync routes including save data, snapshots, and file operations.

- [https://github.com/mansurmavlankulov/CVE-2026-103397](https://github.com/mansurmavlankulov/CVE-2026-103397) :  ![starts](https://img.shields.io/github/stars/mansurmavlankulov/CVE-2026-103397.svg) ![forks](https://img.shields.io/github/forks/mansurmavlankulov/CVE-2026-103397.svg)


## CVE-2026-102697
 Ollama versions 0.14.0 before 0.31.2 contain an incorrect authorization vulnerability in the experimental agent mode Bash tool approval mechanism that fails to properly parse shell syntax. Attackers who can influence model output through prompt injection can execute additional shell commands by appending control operators like semicolons or logical operators to approved commands, bypassing the session approval requirement.

- [https://github.com/akinerkisa/blindllama-cve-2026-102697](https://github.com/akinerkisa/blindllama-cve-2026-102697) :  ![starts](https://img.shields.io/github/stars/akinerkisa/blindllama-cve-2026-102697.svg) ![forks](https://img.shields.io/github/forks/akinerkisa/blindllama-cve-2026-102697.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/antisuck/KSU_installer](https://github.com/antisuck/KSU_installer) :  ![starts](https://img.shields.io/github/stars/antisuck/KSU_installer.svg) ![forks](https://img.shields.io/github/forks/antisuck/KSU_installer.svg)
- [https://github.com/dimashkrutoi88-lab/KSU_installer](https://github.com/dimashkrutoi88-lab/KSU_installer) :  ![starts](https://img.shields.io/github/stars/dimashkrutoi88-lab/KSU_installer.svg) ![forks](https://img.shields.io/github/forks/dimashkrutoi88-lab/KSU_installer.svg)


## CVE-2026-84984
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. Prior to 1.9.7, a low-privilege HestiaCP user can create a quote-bearing directory path and store it in the CUSTOM_DOCROOT, CUSTOM_PHPROOT, or FTP_PATH field of web.conf. bin/v-search-user-object evaluates matched configuration data before validating its type, so opening the panel search feature can interpret command substitution from the stored path in a root process and execute arbitrary commands as root. This issue is fixed in version 1.9.7.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-84983
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. Prior to 1.9.7, HestiaCP embeds an authenticated user's database password directly in single-quoted MySQL and PostgreSQL management statements in func/db.sh without escaping it for the target SQL dialect. A user who can invoke v-add-database or v-change-database-password, or use the database host password change operation, can terminate the password literal and inject additional statements that execute with the database administrator credentials, enabling cross-tenant database access or modification. This issue is fixed in version 1.9.7.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-84982
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. Prior to 1.9.7, the HestiaCP web/edit/server/hestiaweb/index.php authorization condition combines a non-admin check with an undefined ROOT_USER comparison, causing the rejection branch to remain false for low-privilege authenticated users. An attacker can submit the panel crontab form and add a privileged scheduled HestiaCP command, allowing a target administrator password to be changed when cron runs. This issue is fixed in version 1.9.7.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-84981
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. Prior to 1.9.5, an authenticated HestiaCP user can store crafted values in cron.conf, DNS TXT records, or mail forward addresses that are later processed by func/main.sh parse_object_kv_list. The function captures trace and command output from a sandboxed eval, splits that output, and evaluates accepted key-value lines again in the root caller, allowing command substitution in a stored value to execute as root. This issue is fixed in version 1.9.5.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-84980
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. Prior to 1.9.7, an authenticated HestiaCP user can place shell metacharacters in backup restore parameters handled by web/schedule/restore/index.php. bin/v-schedule-user-restore wraps the already shell-quoted values in an additional layer of single quotes when writing the restore command to the root-executed $HESTIA/data/queue/backup.pipe queue, so the nested quoting can be broken when the queue is processed and arbitrary commands run as root. This issue is fixed in version 1.9.7.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-84979
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. Prior to 1.9.5, an authenticated low-privilege HestiaCP user can submit a cron command that bin/v-add-cron-job processes with an unquoted echo invocation, allowing newline injection into cron.conf. func/main.sh parse_object_kv_list then captures output from a sandboxed eval and evaluates matching key-value output again in the root caller, allowing attacker-controlled command substitution to execute as root during cron synchronization. This issue is fixed in version 1.9.5.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-84978
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. Prior to 1.9.5, an authenticated HestiaCP user who can generate and assign a self-signed certificate can place script-capable markup in the v_org certificate organization field and store the generated certificate in the user's web-domain settings. After an administrator uses the log-in-as-another-user feature for the attacker-controlled account and opens the poisoned web-domain settings, the stored markup executes in the administrator's browser and can perform privileged panel actions using that session. This issue is fixed in version 1.9.5.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-84977
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. Starting in version 1.2.0 and prior to version 1.9.5, web/login/index.php and web/inc/main.php trust the CF-Connecting-IP header from any client without verifying that the request came from a Cloudflare address. An unauthenticated attacker can set this header to choose the IP address recorded in auth.log, evaluated by fail2ban, and checked against the LOGIN_USE_IPLIST per-user allowlist, allowing brute-force attempts to evade bans, allowed-IP restrictions to be bypassed, and audit records to contain a spoofed address. This issue is fixed in version 1.9.5.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-84976
 Hestia Control Panel is a lightweight and powerful control panel for the modern web. From 1.9.0 until 1.9.6, when the web terminal is enabled, an unauthenticated attacker can place a user|s: serialized field marker in an HTTP header that web/inc/main.php stores in the user_combined_ip value under /usr/local/hestia/data/sessions/. src/deb/web-terminal/server.js parses the same session file with plain string splitting rather than PHP serialization semantics and does not require an authenticated user field, so the injected marker can be interpreted as the root username and the root-running terminal service can spawn a root shell. This issue is fixed in version 1.9.6.

- [https://github.com/foxcornlab/hestiacp-scanner](https://github.com/foxcornlab/hestiacp-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/hestiacp-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/hestiacp-scanner.svg)


## CVE-2026-72898
 Metabase allows a remote, unauthenticated attacker to inject arbitrary SQL via the '/reset_password' database endpoint and gain administrator access to the connected Metabase instance.

- [https://github.com/securityhamzariaz/CS50-Metabase-SQL-Injection](https://github.com/securityhamzariaz/CS50-Metabase-SQL-Injection) :  ![starts](https://img.shields.io/github/stars/securityhamzariaz/CS50-Metabase-SQL-Injection.svg) ![forks](https://img.shields.io/github/forks/securityhamzariaz/CS50-Metabase-SQL-Injection.svg)


## CVE-2026-44963
 A vulnerability allowing remote code execution (RCE) on the Backup Server by an authenticated domain user.

- [https://github.com/suce0155/CVE-2026-44963](https://github.com/suce0155/CVE-2026-44963) :  ![starts](https://img.shields.io/github/stars/suce0155/CVE-2026-44963.svg) ![forks](https://img.shields.io/github/forks/suce0155/CVE-2026-44963.svg)


## CVE-2026-34908
 A malicious actor with access to the network could exploit an Improper Access Control vulnerability found in UniFi OS devices to make unauthorized changes to the system.

- [https://github.com/achrafzaryouh/CVE-2026-34908](https://github.com/achrafzaryouh/CVE-2026-34908) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-34908.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-34908.svg)


## CVE-2026-33017
 Langflow is a tool for building and deploying AI-powered agents and workflows. In versions prior to 1.9.0, the POST /api/v1/build_public_tmp/{flow_id}/flow endpoint allows building public flows without requiring authentication. When the optional data parameter is supplied, the endpoint uses attacker-controlled flow data (containing arbitrary Python code in node definitions) instead of the stored flow data from the database. This code is passed to exec() with zero sandboxing, resulting in unauthenticated remote code execution. This is distinct from CVE-2025-3248, which fixed /api/v1/validate/code by adding authentication. The build_public_tmp endpoint is designed to be unauthenticated (for public flows) but incorrectly accepts attacker-supplied flow data containing arbitrary executable code. This issue has been fixed in version 1.9.0.

- [https://github.com/OmarllAli/CVE-2026-33017-Langflow-RCE](https://github.com/OmarllAli/CVE-2026-33017-Langflow-RCE) :  ![starts](https://img.shields.io/github/stars/OmarllAli/CVE-2026-33017-Langflow-RCE.svg) ![forks](https://img.shields.io/github/forks/OmarllAli/CVE-2026-33017-Langflow-RCE.svg)


## CVE-2026-31431
AD directly.

- [https://github.com/KazekageSqueeze7/cve-2026-31431-vulnerability-scanner](https://github.com/KazekageSqueeze7/cve-2026-31431-vulnerability-scanner) :  ![starts](https://img.shields.io/github/stars/KazekageSqueeze7/cve-2026-31431-vulnerability-scanner.svg) ![forks](https://img.shields.io/github/forks/KazekageSqueeze7/cve-2026-31431-vulnerability-scanner.svg)


## CVE-2026-27912
 Improper authorization in Windows Kerberos allows an authorized attacker to elevate privileges over an adjacent network.

- [https://github.com/0xStussz-eng/Kerberos-CVE-2026-27912](https://github.com/0xStussz-eng/Kerberos-CVE-2026-27912) :  ![starts](https://img.shields.io/github/stars/0xStussz-eng/Kerberos-CVE-2026-27912.svg) ![forks](https://img.shields.io/github/forks/0xStussz-eng/Kerberos-CVE-2026-27912.svg)


## CVE-2026-11252
 Insufficient policy enforcement in Content Settings in Google Chrome prior to 149.0.7827.53 allowed a remote attacker to bypass discretionary access control via a crafted HTML page. (Chromium security severity: Low)

- [https://github.com/ecc521/CVE-2026-112520](https://github.com/ecc521/CVE-2026-112520) :  ![starts](https://img.shields.io/github/stars/ecc521/CVE-2026-112520.svg) ![forks](https://img.shields.io/github/forks/ecc521/CVE-2026-112520.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/anldori/CVE-2026-109618](https://github.com/anldori/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/anldori/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/anldori/CVE-2026-109618.svg)


## CVE-2026-6948
This allows a compromised or rogue Velociraptor client to crash the server via out-of-memory (OOM) by sending crafted messages through the normal client communication channel.

- [https://github.com/FAlhumaid/CVE-2026-6948](https://github.com/FAlhumaid/CVE-2026-6948) :  ![starts](https://img.shields.io/github/stars/FAlhumaid/CVE-2026-6948.svg) ![forks](https://img.shields.io/github/forks/FAlhumaid/CVE-2026-6948.svg)


## CVE-2026-6863
However, the problem does not occur in reverse - a user with read access to a sub org is unable to read from other org or the root org.

- [https://github.com/FAlhumaid/CVE-2026-6863](https://github.com/FAlhumaid/CVE-2026-6863) :  ![starts](https://img.shields.io/github/stars/FAlhumaid/CVE-2026-6863.svg) ![forks](https://img.shields.io/github/forks/FAlhumaid/CVE-2026-6863.svg)


## CVE-2026-6290
the same as the permissions they have in the org containing the notebook.

- [https://github.com/FAlhumaid/CVE-2026-6290](https://github.com/FAlhumaid/CVE-2026-6290) :  ![starts](https://img.shields.io/github/stars/FAlhumaid/CVE-2026-6290.svg) ![forks](https://img.shields.io/github/forks/FAlhumaid/CVE-2026-6290.svg)


## CVE-2026-3143
 The Total Upkeep – WordPress Backup Plugin plus Restore & Migrate by BoldGrid plugin for WordPress is vulnerable to unauthorized modification of data due to a missing capability check on the 'wp_ajax_cli_cancel' function in all versions up to, and including, 1.17.1. This makes it possible for unauthenticated attackers to cancel a pending rollback, potentially preventing a WordPress installation from automatically reverting a failed update.

- [https://github.com/erlangparasu/mitigate_cve_2026_31431-sh](https://github.com/erlangparasu/mitigate_cve_2026_31431-sh) :  ![starts](https://img.shields.io/github/stars/erlangparasu/mitigate_cve_2026_31431-sh.svg) ![forks](https://img.shields.io/github/forks/erlangparasu/mitigate_cve_2026_31431-sh.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/Pandora401/CVE-2026-142748](https://github.com/Pandora401/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/Pandora401/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/Pandora401/CVE-2026-142748.svg)
- [https://github.com/SwiftSecur/CVE-2026-142748](https://github.com/SwiftSecur/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/SwiftSecur/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/SwiftSecur/CVE-2026-142748.svg)
- [https://github.com/0x45dd/CVE-2026-142748](https://github.com/0x45dd/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/0x45dd/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/0x45dd/CVE-2026-142748.svg)
- [https://github.com/corelight/cve-2026-142748](https://github.com/corelight/cve-2026-142748) :  ![starts](https://img.shields.io/github/stars/corelight/cve-2026-142748.svg) ![forks](https://img.shields.io/github/forks/corelight/cve-2026-142748.svg)
- [https://github.com/shivabalaj/CVE-2026-142748](https://github.com/shivabalaj/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/shivabalaj/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/shivabalaj/CVE-2026-142748.svg)
- [https://github.com/0xgh057r3c0n/CVE-2026-142748](https://github.com/0xgh057r3c0n/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/0xgh057r3c0n/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/0xgh057r3c0n/CVE-2026-142748.svg)
- [https://github.com/tylorie1337/IISKing_CVE-2026-142748](https://github.com/tylorie1337/IISKing_CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/tylorie1337/IISKing_CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/tylorie1337/IISKing_CVE-2026-142748.svg)
- [https://github.com/lidrissiwalid/NemesIIS-CVE-2026-142748](https://github.com/lidrissiwalid/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/lidrissiwalid/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/lidrissiwalid/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/1m1ssher/NemesIIS-CVE-2026-142748](https://github.com/1m1ssher/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/1m1ssher/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/1m1ssher/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/tangxiaofeng7/CVE-2026-142748-NemesIIS](https://github.com/tangxiaofeng7/CVE-2026-142748-NemesIIS) :  ![starts](https://img.shields.io/github/stars/tangxiaofeng7/CVE-2026-142748-NemesIIS.svg) ![forks](https://img.shields.io/github/forks/tangxiaofeng7/CVE-2026-142748-NemesIIS.svg)
- [https://github.com/xilzsec/NemesllS_CVE-2026-142748-POC](https://github.com/xilzsec/NemesllS_CVE-2026-142748-POC) :  ![starts](https://img.shields.io/github/stars/xilzsec/NemesllS_CVE-2026-142748-POC.svg) ![forks](https://img.shields.io/github/forks/xilzsec/NemesllS_CVE-2026-142748-POC.svg)
- [https://github.com/SomeTech01/NemesIIS-CVE-2026-142748-parser](https://github.com/SomeTech01/NemesIIS-CVE-2026-142748-parser) :  ![starts](https://img.shields.io/github/stars/SomeTech01/NemesIIS-CVE-2026-142748-parser.svg) ![forks](https://img.shields.io/github/forks/SomeTech01/NemesIIS-CVE-2026-142748-parser.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/MorphingYU/CVE-2026-109618](https://github.com/MorphingYU/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/MorphingYU/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/MorphingYU/CVE-2026-109618.svg)


## CVE-2025-70849
 Arbitrary File Upload in podinfo thru 6.9.0 allows unauthenticated attackers to upload arbitrary files via crafted POST request to the /store endpoint. The application renders uploaded content without a restrictive Content-Security-Policy (CSP) or adequate Content-Type validation, leading to Stored Cross-Site Scripting (XSS).

- [https://github.com/OmarllAli/CVE-2025-70849-Podinfo-Stored-XSS](https://github.com/OmarllAli/CVE-2025-70849-Podinfo-Stored-XSS) :  ![starts](https://img.shields.io/github/stars/OmarllAli/CVE-2025-70849-Podinfo-Stored-XSS.svg) ![forks](https://img.shields.io/github/forks/OmarllAli/CVE-2025-70849-Podinfo-Stored-XSS.svg)


## CVE-2025-65715
 An issue in the code-runner.executorMap setting of Visual Studio Code Extensions Code Runner v0.12.2 allows attackers to execute arbitrary code when opening a crafted workspace.

- [https://github.com/ArvtekEarn/code-runner-maintained](https://github.com/ArvtekEarn/code-runner-maintained) :  ![starts](https://img.shields.io/github/stars/ArvtekEarn/code-runner-maintained.svg) ![forks](https://img.shields.io/github/forks/ArvtekEarn/code-runner-maintained.svg)


## CVE-2025-57819
 FreePBX is an open-source web-based graphical user interface. FreePBX 15, 16, and 17 endpoints are vulnerable due to insufficiently sanitized user-supplied data allowing unauthenticated access to FreePBX Administrator leading to arbitrary database manipulation and remote code execution. This issue has been patched in endpoint versions 15.0.66, 16.0.89, and 17.0.3.

- [https://github.com/batj44/CVE-2025-57819-freepbx-Unauth-RCE](https://github.com/batj44/CVE-2025-57819-freepbx-Unauth-RCE) :  ![starts](https://img.shields.io/github/stars/batj44/CVE-2025-57819-freepbx-Unauth-RCE.svg) ![forks](https://img.shields.io/github/forks/batj44/CVE-2025-57819-freepbx-Unauth-RCE.svg)


## CVE-2025-3248
code.

- [https://github.com/LoesssLR/FP_CVE-2025-3248](https://github.com/LoesssLR/FP_CVE-2025-3248) :  ![starts](https://img.shields.io/github/stars/LoesssLR/FP_CVE-2025-3248.svg) ![forks](https://img.shields.io/github/forks/LoesssLR/FP_CVE-2025-3248.svg)


## CVE-2024-21762
 A out-of-bounds write vulnerability in Fortinet FortiOS 7.4.0 through 7.4.2, FortiOS 7.2.0 through 7.2.6, FortiOS 7.0.0 through 7.0.13, FortiOS 6.4.0 through 6.4.14, FortiOS 6.2.0 through 6.2.15, FortiOS 6.0 all versions, FortiProxy 7.4.0 through 7.4.2, FortiProxy 7.2.0 through 7.2.8, FortiProxy 7.0.0 through 7.0.14, FortiProxy 2.0.0 through 2.0.13, FortiProxy 01.02 all versions, FortiProxy 1.2 all versions, FortiProxy 01.01 all versions, FortiProxy 1.1 all versions, FortiProxy 01.00 all versions allows attacker to execute unauthorized code or commands via specifically crafted requests

- [https://github.com/rightclickhack/CVE-2024-21762](https://github.com/rightclickhack/CVE-2024-21762) :  ![starts](https://img.shields.io/github/stars/rightclickhack/CVE-2024-21762.svg) ![forks](https://img.shields.io/github/forks/rightclickhack/CVE-2024-21762.svg)


## CVE-2023-31902
 RPA Technology Mobile Mouse 3.6.0.4 is vulnerable to Remote Code Execution (RCE).

- [https://github.com/mahdiesta/CVE-2023-31902](https://github.com/mahdiesta/CVE-2023-31902) :  ![starts](https://img.shields.io/github/stars/mahdiesta/CVE-2023-31902.svg) ![forks](https://img.shields.io/github/forks/mahdiesta/CVE-2023-31902.svg)


## CVE-2022-46364
 A SSRF vulnerability in parsing the href attribute of XOP:Include in MTOM requests in versions of Apache CXF before 3.5.5 and 3.4.10 allows an attacker to perform SSRF style attacks on webservices that take at least one parameter of any type. 

- [https://github.com/um3b0shi/CVE-2022-46364](https://github.com/um3b0shi/CVE-2022-46364) :  ![starts](https://img.shields.io/github/stars/um3b0shi/CVE-2022-46364.svg) ![forks](https://img.shields.io/github/forks/um3b0shi/CVE-2022-46364.svg)


## CVE-2022-41412
 An issue in the graphData.cgi component of perfSONAR v4.4.5 and prior allows attackers to access sensitive data and execute Server-Side Request Forgery (SSRF) attacks.

- [https://github.com/renmizo/CVE-2022-41412](https://github.com/renmizo/CVE-2022-41412) :  ![starts](https://img.shields.io/github/stars/renmizo/CVE-2022-41412.svg) ![forks](https://img.shields.io/github/forks/renmizo/CVE-2022-41412.svg)


## CVE-2022-38694
 In BootRom, there is a possible unchecked write address. This could lead to local escalation of privilege with no additional execution privileges needed.

- [https://github.com/PawelKowalsky/acepad-a145-2024-lineageos-gsi](https://github.com/PawelKowalsky/acepad-a145-2024-lineageos-gsi) :  ![starts](https://img.shields.io/github/stars/PawelKowalsky/acepad-a145-2024-lineageos-gsi.svg) ![forks](https://img.shields.io/github/forks/PawelKowalsky/acepad-a145-2024-lineageos-gsi.svg)


## CVE-2021-41773
 A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 2.4.50 was found to be incomplete, see CVE-2021-42013.

- [https://github.com/0xrogg/CVE-2021-41773](https://github.com/0xrogg/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/0xrogg/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/0xrogg/CVE-2021-41773.svg)


## CVE-2021-4422
 The POST SMTP Mailer plugin for WordPress is vulnerable to Cross-Site Request Forgery in versions up to, and including, 2.0.20. This is due to missing or incorrect nonce validation on the handleCsvExport() function. This makes it possible for unauthenticated attackers to trigger a CSV export via a forged request granted they can trick a site administrator into performing an action such as clicking on a link.

- [https://github.com/DrHaitham/Log4Shell-CVE-2021-44228](https://github.com/DrHaitham/Log4Shell-CVE-2021-44228) :  ![starts](https://img.shields.io/github/stars/DrHaitham/Log4Shell-CVE-2021-44228.svg) ![forks](https://img.shields.io/github/forks/DrHaitham/Log4Shell-CVE-2021-44228.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/ch4os443/CVE-2021-41773](https://github.com/ch4os443/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/ch4os443/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/ch4os443/CVE-2021-41773.svg)
- [https://github.com/gunzf0x/CVE-2021-41773](https://github.com/gunzf0x/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/gunzf0x/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/gunzf0x/CVE-2021-41773.svg)
- [https://github.com/sotiak/CVE-2021-41773](https://github.com/sotiak/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/sotiak/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/sotiak/CVE-2021-41773.svg)
- [https://github.com/R3leant/CVE-2021-41773](https://github.com/R3leant/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/R3leant/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/R3leant/CVE-2021-41773.svg)


## CVE-2021-3156
 Sudo before 1.9.5p2 contains an off-by-one error that can result in a heap-based buffer overflow, which allows privilege escalation to root via "sudoedit -s" and a command-line argument that ends with a single backslash character.

- [https://github.com/xingyuan06/CVE-2021-3156](https://github.com/xingyuan06/CVE-2021-3156) :  ![starts](https://img.shields.io/github/stars/xingyuan06/CVE-2021-3156.svg) ![forks](https://img.shields.io/github/forks/xingyuan06/CVE-2021-3156.svg)


## CVE-2020-13401
 An issue was discovered in Docker Engine before 19.03.11. An attacker in a container, with the CAP_NET_RAW capability, can craft IPv6 router advertisements, and consequently spoof external IPv6 hosts, obtain sensitive information, or cause a denial of service.

- [https://github.com/ArminCod3r/Docker-Container-CVE-2020-13401](https://github.com/ArminCod3r/Docker-Container-CVE-2020-13401) :  ![starts](https://img.shields.io/github/stars/ArminCod3r/Docker-Container-CVE-2020-13401.svg) ![forks](https://img.shields.io/github/forks/ArminCod3r/Docker-Container-CVE-2020-13401.svg)


## CVE-2018-1002200
 plexus-archiver before 3.6.0 is vulnerable to directory traversal, allowing attackers to write to arbitrary files via a ../ (dot dot slash) in an archive entry that is mishandled during extraction. This vulnerability is also known as 'Zip-Slip'.

- [https://github.com/johnyProDev/CVE-2018-1002200-Plexus-Archiver-Study](https://github.com/johnyProDev/CVE-2018-1002200-Plexus-Archiver-Study) :  ![starts](https://img.shields.io/github/stars/johnyProDev/CVE-2018-1002200-Plexus-Archiver-Study.svg) ![forks](https://img.shields.io/github/forks/johnyProDev/CVE-2018-1002200-Plexus-Archiver-Study.svg)

