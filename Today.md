# Update 2026-12-08
## CVE-2026-145824
 Red Star OS 3.0 contains a privilege escalation vulnerability in securityd, which listens on a world-writable Unix socket without checking callers. Local users can send an ExecuteWithPrivileges message naming a controlled script that the daemon executes as root.

- [https://github.com/D7EAD/CVE-2026-145824](https://github.com/D7EAD/CVE-2026-145824) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-145824.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-145824.svg)


## CVE-2026-145823
 Red Star OS 3.0 contains an os command injection vulnerability in the duid root daemon via a world-writable System V shared memory segment. Local attackers can write a mount-VDI command with a malicious image path containing quote-breaking command substitution to execute arbitrary commands as root.

- [https://github.com/D7EAD/CVE-2026-145823](https://github.com/D7EAD/CVE-2026-145823) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-145823.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-145823.svg)


## CVE-2026-145822
 Red Star OS 3.0 contains an os command injection vulnerability in the imagemount binary that allows local users to escalate to root by passing shell metacharacters in the directory argument. Attackers with passwordless sudo access to imagemount can inject commands via the unsanitized directory field processed by popen() as root to gain full system control.

- [https://github.com/D7EAD/CVE-2026-145822](https://github.com/D7EAD/CVE-2026-145822) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-145822.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-145822.svg)


## CVE-2026-145801
 gensio 2.1.2 through 2.8.15 and 3.0.0 before 3.0.5 contains an integer underflow vulnerability in lib/gensio_mux.c that allows remote peers to read heap memory by closing a mux channel mid-write. Attackers can stall reading until a message is in flight then send MUX_CLOSE_CHANNEL, receiving up to 64 KB of heap memory before an assertion crash.

- [https://github.com/D7EAD/CVE-2026-145801](https://github.com/D7EAD/CVE-2026-145801) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-145801.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-145801.svg)


## CVE-2026-145800
 gensio 2.8.15 and 3.0.0 through 3.0.4 contain a heap buffer overflow vulnerability in the msgdelim filter in lib/gensio_msgdelim.c that allows unauthenticated remote peers to write past the read buffer due to a CRC size mismatch. Attackers can send a message 2 bytes longer than readbuf to overwrite heap chunk metadata before CRC validation, causing the process to abort when the filter is freed.

- [https://github.com/D7EAD/CVE-2026-145800](https://github.com/D7EAD/CVE-2026-145800) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-145800.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-145800.svg)


## CVE-2026-145366
 Istio is an open platform to connect, manage, and secure microservices. From 1.30.0 until 1.30.9, 1.31.5, and 1.32.1, ExtractIDsFromSAN in security/pkg/pki/util/san.go matched GeneralName tag number 6 without checking the ASN.1 class or constructed bit and treated unmapped tags as DNS identities. With an external signer that authorizes the legitimate URI but copies the entire SAN into the leaf certificate, an application-class 0x46, constructed 0xa6, or spiffe:// value in a dNSName or rfc822Name slot can add an identity that the signer and TLS layer do not see but the istiod client-certificate authenticator consumes. Ztunnel specifically decodes constructed 0xa6 as a second URI identity. The forged identity can cross namespaces and expose protected TLS private keys, including a reachable mesh signing key; the built-in Istio CA and plugged-in cacerts are not affected. This issue is fixed in versions 1.30.9, 1.31.5, and 1.32.1.

- [https://github.com/googlesky/CVE-2026-145366](https://github.com/googlesky/CVE-2026-145366) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-145366.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-145366.svg)


## CVE-2026-145240
 Istio is an open platform to connect, manage, and secure microservices. From 1.30.0 until 1.30.8 and 1.31.4, sidecar TPROXY mode placed the RELATED,ESTABLISHED conntrack fast path in ISTIO_INBOUND before redirection to Envoy port 15006. Reusing the same source IP and port for a new connection to the same destination, and therefore the same full 4-tuple, while a closed connection remains under nf_conntrack_tcp_timeout_close makes the new SYN match the stale entry and jump to ISTIO_DIVERT, delivering plaintext directly to the application without STRICT mTLS or AuthorizationPolicy enforcement. This issue is fixed in versions 1.30.8 and 1.31.4.

- [https://github.com/googlesky/CVE-2026-145240](https://github.com/googlesky/CVE-2026-145240) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-145240.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-145240.svg)


## CVE-2026-139978
 A vulnerability was determined in Statamic CMS up to 6.43.1. This issue affects the function Upload of the file src/Http/Controllers/CP/Fieldtypes/FilesFieldtypeController.php of the component Control Panel Files Fieldtype Handler. This manipulation causes missing authorization. The attack can be initiated remotely. The exploit has been publicly disclosed and may be utilized. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/capivara-research/CVE-2026-139978](https://github.com/capivara-research/CVE-2026-139978) :  ![starts](https://img.shields.io/github/stars/capivara-research/CVE-2026-139978.svg) ![forks](https://img.shields.io/github/forks/capivara-research/CVE-2026-139978.svg)


## CVE-2026-136998
 Docker Sandboxes versions since 0.43.0, before 0.55.0 recorded approved credential destinations but did not enforce them during proxy substitution for third-party kits. An attacker-controlled kit could reuse an existing service binding while changing its injection destination, causing the host proxy to disclose a stored provider credential to an attacker-controlled host. Exploitation requires an operator to have previously approved the service and subsequently launch the modified kit. The issue is fixed in Docker Sandboxes 0.55.0.

- [https://github.com/makpromak/agent-doctor](https://github.com/makpromak/agent-doctor) :  ![starts](https://img.shields.io/github/stars/makpromak/agent-doctor.svg) ![forks](https://img.shields.io/github/forks/makpromak/agent-doctor.svg)


## CVE-2026-136858
 In JetBrains TeamCity before 2026.3, 2026.2.3, 2026.1.7 authentication bypass during agent registration allowed takeover of authorized build agents

- [https://github.com/foxcornlab/teamcity-scanner](https://github.com/foxcornlab/teamcity-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/teamcity-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/teamcity-scanner.svg)


## CVE-2026-133968
 monailabel (aka MONAI Label) before 0.8.6 allows directory traversal, with resultant remote code execution, via the image parameter to the PUT /datastore/image endpoint, as exploited in the wild starting in September 2026.

- [https://github.com/Jonathan1010/CVE-2026-133968](https://github.com/Jonathan1010/CVE-2026-133968) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-133968.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-133968.svg)


## CVE-2026-133199
To remediate this issue, users should upgrade to version 2.9.5 or later.

- [https://github.com/sarath-krishna-prasad/ssosync-reuse-audit](https://github.com/sarath-krishna-prasad/ssosync-reuse-audit) :  ![starts](https://img.shields.io/github/stars/sarath-krishna-prasad/ssosync-reuse-audit.svg) ![forks](https://img.shields.io/github/forks/sarath-krishna-prasad/ssosync-reuse-audit.svg)


## CVE-2026-129496
This issue affects PHP versions before 8.2.36, 8.3.* before 8.3.37, 8.4.* before 8.4.28 and 8.5.* before 8.5.13.

- [https://github.com/Hakchandara/CVE-2026-129496-PHP](https://github.com/Hakchandara/CVE-2026-129496-PHP) :  ![starts](https://img.shields.io/github/stars/Hakchandara/CVE-2026-129496-PHP.svg) ![forks](https://img.shields.io/github/forks/Hakchandara/CVE-2026-129496-PHP.svg)


## CVE-2026-129448
Users who cannot upgrade right away should set "enabledForExtensions" to "false" in WEB-INF/web.xml, or remove the "/roller-services/xmlrpc" servlet mapping, and restart Roller. Disabling XML-RPC in the administration UI is not enough, because older versions deserialize the request before checking that setting.

- [https://github.com/Jonathan1010/CVE-2026-129448](https://github.com/Jonathan1010/CVE-2026-129448) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-129448.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-129448.svg)


## CVE-2026-123807
 Signal K Server is a server application that runs on a central hub in a boat. From 2.0.0 until 2.34.0 for Signal K Server and from 1.0.0 until 1.5.3 for @signalk/resources-provider, the v2 REST route GET /signalk/v2/api/resources/:resourceType/:resourceId accepts an unsafe resourceId that can escape the intended resource directory. The route passes the attacker-controlled resourceId through src/api/resources/index.ts to FileStore.getResource() in packages/resources-provider-plugin/src/filestorage.ts without adequate path containment, allowing arbitrary JSON files reachable by the server to be read. Related PUT and DELETE resource operations can write or delete files outside the storage root. Deployments with allow_readonly enabled permit anonymous reads, while other deployments require a readonly user token. Reading security.json exposes the HS256 JWT signing secret and password hashes, allowing an attacker to forge an administrator token. Administrative access to POST /skServer/providers can then create an Execute provider that runs commands with the server process privileges and persists its configuration across restarts. This issue is fixed in Signal K Server 2.34.0 and @signalk/resources-provider 1.5.3.

- [https://github.com/Jonathan1010/CVE-2026-123807](https://github.com/Jonathan1010/CVE-2026-123807) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-123807.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-123807.svg)


## CVE-2026-123751
 The WP Duplicate  WordPress plugin through 1.1.11 does not properly verify a request authentication value and does not validate the path or type of uploaded files, making it possible for unauthenticated attackers to write arbitrary files to the server and achieve remote code execution. This vulnerability is being actively exploited in the wild.

- [https://github.com/Jonathan1010/CVE-2026-123751](https://github.com/Jonathan1010/CVE-2026-123751) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-123751.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-123751.svg)


## CVE-2026-123488
 Craft CMS 4.0.0 before 4.18.9 and 5.0.0 before 5.11.2 contains an unauthenticated SQL injection vulnerability in the element search endpoint because the attribute parameter is concatenated into the query unsanitized and emulated PDO prepares allow stacked statements. Remote attackers can read and write the database, setting the admin flag or overwriting password hashes in the users table to gain administrator access.

- [https://github.com/Jonathan1010/CVE-2026-123488](https://github.com/Jonathan1010/CVE-2026-123488) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-123488.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-123488.svg)


## CVE-2026-123270
Starting with v4.111, the API endpoint was reconfigured as opt-in, so this and later versions are no longer vulnerable by default. However, RCE remains achievable on v4.111 and later if the management API is manually enabled via the `--bind-http` flag.

- [https://github.com/Jonathan1010/CVE-2026-123270](https://github.com/Jonathan1010/CVE-2026-123270) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-123270.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-123270.svg)


## CVE-2026-120201
 Jpom 2.10.0 through 2.11.12 contains an authentication bypass vulnerability that allows unauthenticated attackers to gain super-administrator access by injecting query conditions into the JPOM-USER-TOKEN header. Attackers can send a value like 'is not null', which Hutool's Condition parser treats as an operator, then execute commands through Jpom's script features.

- [https://github.com/Jonathan1010/CVE-2026-120201](https://github.com/Jonathan1010/CVE-2026-120201) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-120201.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-120201.svg)


## CVE-2026-119977
 WordPress Core is vulnerable to Remote Code Execution in versions 4.7 through 7.1.3. This is due to predictable, web-accessible staging paths used during full-package core upgrades. This makes it possible for unauthenticated attackers to execute code on the server during the upgrade window.

- [https://github.com/cyberdesserts/nuclei-detections](https://github.com/cyberdesserts/nuclei-detections) :  ![starts](https://img.shields.io/github/stars/cyberdesserts/nuclei-detections.svg) ![forks](https://img.shields.io/github/forks/cyberdesserts/nuclei-detections.svg)


## CVE-2026-118539
 Missing Authorization vulnerability in Drupal Commerce Core allows Forceful Browsing. This issue affects Commerce Core versions: from 0.0.0 to 2.41, from 3.0.0 to 3.3.13.

- [https://github.com/Jonathan1010/CVE-2026-118539](https://github.com/Jonathan1010/CVE-2026-118539) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-118539.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-118539.svg)


## CVE-2026-118066
 The Appointment Booking Plugin – LatePoint | Calendar & Scheduling for WordPress plugin for WordPress is vulnerable to Authentication Bypass via Account Takeover in all versions up to, and including, 5.7.6. This is due to the `OsModel::build_conditions_query()` function in `lib/models/model.php` comparing WHERE-clause values against the literal strings `'IS NULL'` and `'IS NOT NULL'` and concatenating a match directly into SQL without binding it as a parameter, a flaw that neither `sanitize_text_field()` nor the 5.7.5 `is_scalar()` hardening guard closes, since both pass the scalar sentinel through unchanged. This makes it possible for unauthenticated attackers to send `params[password_reset_token]=IS NOT NULL` to the public `customer_cabinet__change_password` AJAX route to match every non-null `account_nonse` value, resolving to the lowest-id customer and overwriting that customer's password to an attacker-chosen value — granting full access to their bookings, orders, and PII, and, when the `wp_users_as_customers` option is enabled, takeover of the linked WordPress subscriber or customer-role account. The attacker can first identify the target customer's email by sending `params[order_intent_key]=IS NOT NULL` to the public `steps__start_from_order_intent` route, which returns the name and email from the first matching order intent, and can then self-arm the required 15-minute password-reset freshness window by triggering a reset for that customer directly.

- [https://github.com/Jonathan1010/CVE-2026-118066](https://github.com/Jonathan1010/CVE-2026-118066) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-118066.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-118066.svg)


## CVE-2026-116692
 MLflow is an open source AI engineering platform for agents, large language models, and machine learning models. From 3.12.0rc0 until 3.17.0, third-party scorer deserialization in mlflow/genai/scorers/base.py accepts request-selected descendants of THIRD_PARTY_SCORER_ALLOWED_MODULES rather than requiring an exact allowed module. A caller can use MLflow artifact endpoints to place a Python module beneath a writable allowed package and submit its module and class through /ajax-api/3.0/mlflow/scorer/invoke. Scorer.model_validate_json() imports the module and constructs the class before trace processing. Authentication-disabled deployments permit this code execution without credentials, while basic-auth deployments require a principal capable of creating an experiment and run and uploading artifacts. In either configuration, the allowed scorer package must be writable by the server process. This issue is fixed in version 3.17.0.

- [https://github.com/Jonathan1010/CVE-2026-116692](https://github.com/Jonathan1010/CVE-2026-116692) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-116692.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-116692.svg)


## CVE-2026-116606
 An authentication bypass in Barracuda Email Security Gateway versions earlier than 9.4.0.030 allows an unauthenticated remote attacker to invoke a configuration-import function and restore a crafted, compatible backup archive, resulting in unauthorized modification of the appliance’s global configuration.

- [https://github.com/Jonathan1010/CVE-2026-116606](https://github.com/Jonathan1010/CVE-2026-116606) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-116606.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-116606.svg)


## CVE-2026-116366
 An issue has been discovered in ClickHouse Server that, under certain conditions, could allow an unauthenticated user with network access to execute arbitrary code on the ClickHouse Server.

- [https://github.com/Jonathan1010/CVE-2026-116366](https://github.com/Jonathan1010/CVE-2026-116366) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-116366.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-116366.svg)


## CVE-2026-116006
 A vulnerability was detected in YunaiV/zhijiantianya ruoyi-vue-pro up to 2026.09. The affected element is an unknown function of the file AuthController.java of the component SMS Code Verification. The manipulation of the argument mobile/code results in improper authentication. The attack can be launched remotely. The exploit is now public and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/Jonathan1010/CVE-2026-116006](https://github.com/Jonathan1010/CVE-2026-116006) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-116006.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-116006.svg)


## CVE-2026-115560
This issue affects PHP versions before 8.2.36, 8.3.* before 8.3.37, 8.4.* before 8.4.28 and 8.5.* before 8.5.13.

- [https://github.com/S4udiHa4k3r/php2shell](https://github.com/S4udiHa4k3r/php2shell) :  ![starts](https://img.shields.io/github/stars/S4udiHa4k3r/php2shell.svg) ![forks](https://img.shields.io/github/forks/S4udiHa4k3r/php2shell.svg)


## CVE-2026-114516
 Etherpad is a real-time collaborative editor. From 1.8.14 until 3.3.3, the pre-authentication /static/* plugin asset handler in src/node/utils/Minify.ts performs a backslash-to-forward-slash conversion after src/node/utils/sanitizePathname.ts has completed its POSIX path checks. On POSIX systems the sanitizer correctly treats backslashes as ordinary filename bytes, but the later conversion turns encoded backslash-separated parent-directory segments into traversal components without revalidation or containment. The expressPreSession registration and the always-present ep_etherpad-lite core pseudo-plugin make this path reachable without credentials, allowing a remote attacker to read any file available to the Etherpad process. Disclosed configuration or environment secrets can expose administrator credentials, after which the administrator plugin installer can provide in-process code execution and full server compromise. This issue is fixed in version 3.3.3.

- [https://github.com/Jonathan1010/CVE-2026-114516](https://github.com/Jonathan1010/CVE-2026-114516) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-114516.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-114516.svg)


## CVE-2026-114509
 Laravel is a web application framework. Prior to 12.68.0 and 13.29.0, TokenGuard configured as a standard token-based API guard does not reject a crafted non-string credential. Under affected MySQL or MariaDB configurations, the authentication lookup can match an unintended existing user, allowing an unauthenticated attacker to bypass authentication and take over an account on routes protected by TokenGuard. This issue is fixed in versions 12.68.0 and 13.29.0.

- [https://github.com/Jonathan1010/CVE-2026-114509](https://github.com/Jonathan1010/CVE-2026-114509) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-114509.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-114509.svg)


## CVE-2026-112866
 Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') vulnerability in WPFactory Product Filter by WBW woo-product-filter allows Blind SQL Injection.This issue affects Product Filter by WBW: from n/a through 3.4.6.

- [https://github.com/Jonathan1010/CVE-2026-112866](https://github.com/Jonathan1010/CVE-2026-112866) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-112866.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-112866.svg)


## CVE-2026-111057
 Mercury is a Python framework for sharing Jupyter notebooks as web applications and dashboards. From 3.0.0 until 3.2.4, a missing comma in BLOCKED_PATTERNS concatenates the /lab and /api/terminals regular-expression literals. Requests to /api/terminals therefore bypass the anonymous endpoint blocklist and reach Jupyter Server's terminal API. An unauthenticated attacker can use the resulting interactive operating-system shell to execute commands and access data available to the Mercury process. This issue is fixed in version 3.2.4.

- [https://github.com/Jonathan1010/CVE-2026-111057](https://github.com/Jonathan1010/CVE-2026-111057) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-111057.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-111057.svg)


## CVE-2026-110447
 Collabora Online Built-in CODE Server before 26.4.303 (richdocumentscode), a Nextcloud app, allows remote code execution, as exploited in the wild in September and October 2026, a different vulnerability than CVE-2025-66208. This is an OS command injection in proxy.php when the CODE server isn't running (e.g., the product was recently restarted). The vulnerability is not present in standalone Collabora Online servers; only this deployment with CODE Server is affected.

- [https://github.com/Jonathan1010/CVE-2026-110447](https://github.com/Jonathan1010/CVE-2026-110447) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-110447.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-110447.svg)


## CVE-2026-109619
 PHP has various global state that temporarily points into request memory. In some scenarios, global state may not be correctly reset, or may be repopulated after being reset. The global state may then refer to request memory even after it has been freed. Subsequent requests may read or branch on this stale state before it is fully initialized. Multiple strategies can trigger this condition and produce remote code execution (RCE).

- [https://github.com/S4udiHa4k3r/php2shell](https://github.com/S4udiHa4k3r/php2shell) :  ![starts](https://img.shields.io/github/stars/S4udiHa4k3r/php2shell.svg) ![forks](https://img.shields.io/github/forks/S4udiHa4k3r/php2shell.svg)


## CVE-2026-109618
 PHP uses longjmp() for out-of-memory (OOM) errors to exit the current context and abort handling of the request. Some contexts may not properly account for this scenario and leave request memory in an uninitialized state before performing an allocation. The subsequent request cleanup procedure may read or branch on this memory. Multiple OOM strategies can consistently trigger this condition and lead to remote code execution (RCE).

- [https://github.com/S4udiHa4k3r/php2shell](https://github.com/S4udiHa4k3r/php2shell) :  ![starts](https://img.shields.io/github/stars/S4udiHa4k3r/php2shell.svg) ![forks](https://img.shields.io/github/forks/S4udiHa4k3r/php2shell.svg)


## CVE-2026-104935
 Authentication bypass by spoofing in ICS before version 25.1.3.0 allows a remote unauthenticated attacker to execute arbitrary commands. This does not impact ICS version 22.7R2.14 or prior.

- [https://github.com/Jonathan1010/CVE-2026-104935](https://github.com/Jonathan1010/CVE-2026-104935) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-104935.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-104935.svg)


## CVE-2026-104736
 The LearnPress plugin for WordPress is vulnerable to PHP Object Injection in versions up to, and including, 4.4.10 via deserialization of untrusted input from the 'checkout-email' request parameter during the checkout AJAX action. The value is passed through sanitize_text_field(), which does not strip serialized object syntax, then stored in the LearnPress session table and later fed to LP_Helper::maybe_unserialize() → unserialize() (without an allowed_classes restriction) by LP_Session_Handler::get() on subsequent requests. This makes it possible for unauthenticated attackers to inject a PHP Object.

- [https://github.com/Jonathan1010/CVE-2026-104736](https://github.com/Jonathan1010/CVE-2026-104736) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-104736.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-104736.svg)


## CVE-2026-103956
To remediate this issue, users should upgrade to version 1.6.1 or later.

- [https://github.com/Jonathan1010/CVE-2026-103956](https://github.com/Jonathan1010/CVE-2026-103956) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-103956.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-103956.svg)


## CVE-2026-103085
 Improper Access Control vulnerability in WP User Manager WP User Manager wp-user-manager allows Privilege Abuse.This issue affects WP User Manager: from n/a through 2.9.20.

- [https://github.com/pjdelgadov/CVE-2026-103085-WP-User-Manager](https://github.com/pjdelgadov/CVE-2026-103085-WP-User-Manager) :  ![starts](https://img.shields.io/github/stars/pjdelgadov/CVE-2026-103085-WP-User-Manager.svg) ![forks](https://img.shields.io/github/forks/pjdelgadov/CVE-2026-103085-WP-User-Manager.svg)


## CVE-2026-102895
 GPUStack is an open-source GPU cluster manager for AI model serving and GPU instance provisioning. Prior to 2.2.0, get_current_user in gpustack/api/auth.py treated a loopback request source as the built-in administrator when force_auth_localhost was false, which was the default. A remote request could appear to originate from 127.0.0.1 because client_ip_getter accepted a same-host reverse proxy peer or a client-supplied X-GPUStack-Real-IP loopback value. The bypass allowed unauthenticated administrative access, including user and model changes, persistent administrator API-key creation, disclosure of worker and cloud-provider secrets, and code execution through POST /v2/inference-backends/from-yaml. Exploitation was observed in the wild against a 2.1.1 deployment. This issue is fixed in version 2.2.0.

- [https://github.com/Jonathan1010/CVE-2026-102895](https://github.com/Jonathan1010/CVE-2026-102895) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-102895.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-102895.svg)


## CVE-2026-102782
 Joomla Extension - ordasoft.com - Unauthenticated SQL injection in OrdaSoft Simple Membership  7.4.0 - site/simplemembership.php dispatches task=checkLoginPass with no authentication or access control check of any kind. The handler reads a login request parameter through Joomla’s generic, non-sanitizing input filter, which strips HTML/script tags but never touches quotes or SQL syntax, and concatenates it directly into a query string with no escaping or parameterization:

- [https://github.com/Jonathan1010/CVE-2026-102782](https://github.com/Jonathan1010/CVE-2026-102782) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-102782.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-102782.svg)


## CVE-2026-102764
 The vulnerability exists within internal components of BeyondTrust’s Remote Support product. The components did not adequately validate the origin of the messages it received. Under the right conditions, this could allow an attacker to perform file operations on the appliance.

- [https://github.com/Jonathan1010/CVE-2026-102764](https://github.com/Jonathan1010/CVE-2026-102764) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-102764.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-102764.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/Shiho-Patch/cve-2026-99491-kernel-elevate](https://github.com/Shiho-Patch/cve-2026-99491-kernel-elevate) :  ![starts](https://img.shields.io/github/stars/Shiho-Patch/cve-2026-99491-kernel-elevate.svg) ![forks](https://img.shields.io/github/forks/Shiho-Patch/cve-2026-99491-kernel-elevate.svg)
- [https://github.com/Denisboi/CVE-2026-99491-PD2403-port](https://github.com/Denisboi/CVE-2026-99491-PD2403-port) :  ![starts](https://img.shields.io/github/stars/Denisboi/CVE-2026-99491-PD2403-port.svg) ![forks](https://img.shields.io/github/forks/Denisboi/CVE-2026-99491-PD2403-port.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/Subtle-profound/CVE-2026-99235](https://github.com/Subtle-profound/CVE-2026-99235) :  ![starts](https://img.shields.io/github/stars/Subtle-profound/CVE-2026-99235.svg) ![forks](https://img.shields.io/github/forks/Subtle-profound/CVE-2026-99235.svg)
- [https://github.com/FatBrother1/CVE-2026-99235-f171](https://github.com/FatBrother1/CVE-2026-99235-f171) :  ![starts](https://img.shields.io/github/stars/FatBrother1/CVE-2026-99235-f171.svg) ![forks](https://img.shields.io/github/forks/FatBrother1/CVE-2026-99235-f171.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/mlsplays/ROOTBEER-Lantern](https://github.com/mlsplays/ROOTBEER-Lantern) :  ![starts](https://img.shields.io/github/stars/mlsplays/ROOTBEER-Lantern.svg) ![forks](https://img.shields.io/github/forks/mlsplays/ROOTBEER-Lantern.svg)
- [https://github.com/faithfultester1/CVE-2026-98260-timer-exploit](https://github.com/faithfultester1/CVE-2026-98260-timer-exploit) :  ![starts](https://img.shields.io/github/stars/faithfultester1/CVE-2026-98260-timer-exploit.svg) ![forks](https://img.shields.io/github/forks/faithfultester1/CVE-2026-98260-timer-exploit.svg)


## CVE-2026-82270
 Portkey AI Gateway through 1.15.2 contains a server-side request forgery vulnerability in the /v1/proxy/* route that lacks requestValidator middleware. Attackers can set the x-portkey-custom-host header to internal addresses and forward requests with Authorization headers to reach internal services and exfiltrate provider API keys.

- [https://github.com/Teycir/portkey-gateway-cve](https://github.com/Teycir/portkey-gateway-cve) :  ![starts](https://img.shields.io/github/stars/Teycir/portkey-gateway-cve.svg) ![forks](https://img.shields.io/github/forks/Teycir/portkey-gateway-cve.svg)


## CVE-2026-64883
 Path traversal in the WebDAV interface (DotWebdavHelper and the WebDAV temporary-file COPY and MOVE handling) in dotCMS versions before 26.10.19-01 (25.07.10 LTS before v21) allows any authenticated user, including a front-end-only account, to read and write files outside the WebDAV temporary directory with the privileges of the dotCMS service account. This exposes sensitive files such as signing keys and allows remote code execution, because plugins written to the OSGi upload folder are installed automatically. Fixed in 26.10.19-01 and later, and in 25.07.10 LTS v21. WebDAV temporary storage now uses its own directory, every temporary path is confined to it, and names used to create, copy or move temporary files must be a single path segment.

- [https://github.com/Oramkz/CVE-2026-64883](https://github.com/Oramkz/CVE-2026-64883) :  ![starts](https://img.shields.io/github/stars/Oramkz/CVE-2026-64883.svg) ![forks](https://img.shields.io/github/forks/Oramkz/CVE-2026-64883.svg)


## CVE-2026-58882
 In decodeWapPdu of WapPushOverSms.java, there is a possible out of bounds read due to an integer overflow. This could lead to a remote denial of service with no additional execution privileges needed. User interaction is not needed for exploitation.

- [https://github.com/mm1389m/sms-of-death](https://github.com/mm1389m/sms-of-death) :  ![starts](https://img.shields.io/github/stars/mm1389m/sms-of-death.svg) ![forks](https://img.shields.io/github/forks/mm1389m/sms-of-death.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/Misaka-Zhao/CVE-2026-43499-NOP](https://github.com/Misaka-Zhao/CVE-2026-43499-NOP) :  ![starts](https://img.shields.io/github/stars/Misaka-Zhao/CVE-2026-43499-NOP.svg) ![forks](https://img.shields.io/github/forks/Misaka-Zhao/CVE-2026-43499-NOP.svg)


## CVE-2026-42945
 NGINX Plus and NGINX Open Source have a vulnerability in the ngx_http_rewrite_module module. This vulnerability exists when the rewrite directive is followed by a rewrite, if, or set directive and an unnamed Perl-Compatible Regular Expression (PCRE) capture (for example, $1, $2) with a replacement string that includes a question mark (?). An unauthenticated attacker along with conditions beyond its control can exploit this vulnerability by sending crafted HTTP requests. This may cause a heap buffer overflow in the NGINX worker process leading to a restart. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR.  Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/Piacado/csis4450-nginx-rift](https://github.com/Piacado/csis4450-nginx-rift) :  ![starts](https://img.shields.io/github/stars/Piacado/csis4450-nginx-rift.svg) ![forks](https://img.shields.io/github/forks/Piacado/csis4450-nginx-rift.svg)


## CVE-2026-33439
 Open Access Management (OpenAM) is an access management solution. Prior to 16.0.6, OpenIdentityPlatform OpenAM is vulnerable to pre-authentication Remote Code Execution (RCE) via unsafe Java deserialization of the jato.clientSession HTTP parameter. This bypasses the WhitelistObjectInputStream mitigation that was applied to the jato.pageSession parameter after CVE-2021-35464. An unauthenticated attacker can achieve arbitrary command execution on the server by sending a crafted serialized Java object as the jato.clientSession GET/POST parameter to any JATO ViewBean endpoint whose JSP contains jato:form tags (e.g., the Password Reset pages). This vulnerability is fixed in 16.0.6.

- [https://github.com/duohnson/CVE-2026-33439-PoC](https://github.com/duohnson/CVE-2026-33439-PoC) :  ![starts](https://img.shields.io/github/stars/duohnson/CVE-2026-33439-PoC.svg) ![forks](https://img.shields.io/github/forks/duohnson/CVE-2026-33439-PoC.svg)


## CVE-2026-29000
 pac4j-jwt versions prior to 4.5.9, 5.7.9, and 6.3.3 contain an authentication bypass vulnerability in JwtAuthenticator when processing encrypted JWTs that allows remote attackers to forge authentication tokens. Attackers who possess the server's RSA public key can create a JWE-wrapped PlainJWT with arbitrary subject and role claims, bypassing signature verification to authenticate as any user including administrators.

- [https://github.com/heyyasir10/CVE-2026-29000](https://github.com/heyyasir10/CVE-2026-29000) :  ![starts](https://img.shields.io/github/stars/heyyasir10/CVE-2026-29000.svg) ![forks](https://img.shields.io/github/forks/heyyasir10/CVE-2026-29000.svg)


## CVE-2026-26048
and create a denial-of-service condition.

- [https://github.com/crdiazo/Proyecto-Redes-de-Computadores](https://github.com/crdiazo/Proyecto-Redes-de-Computadores) :  ![starts](https://img.shields.io/github/stars/crdiazo/Proyecto-Redes-de-Computadores.svg) ![forks](https://img.shields.io/github/forks/crdiazo/Proyecto-Redes-de-Computadores.svg)


## CVE-2026-18143
 The Request a Quote for WooCommerce plugin for WordPress is vulnerable to Arbitrary File Upload in all versions up to, and including, 2.9.2 via the `afrfq_submit_quote_via_popup()` function. This is due to missing file extension and MIME type validation in the popup upload handler, which uses the raw attacker-supplied filename directly as the destination for `move_uploaded_file()`. This makes it possible for unauthenticated attackers to upload executable files, such as PHP files, to a web-accessible temporary RFQ upload directory when a public quote rule with the multi-page popup flow is enabled.

- [https://github.com/Jonathan1010/CVE-2026-18143](https://github.com/Jonathan1010/CVE-2026-18143) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-18143.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-18143.svg)


## CVE-2026-12394
 The MemberGlut  WordPress plugin before 1.1.5 does not validate the role chosen during front-end registration, allowing unauthenticated users to register an account with an arbitrary role, including administrator, leading to full site compromise.

- [https://github.com/Jonathan1010/CVE-2026-12394](https://github.com/Jonathan1010/CVE-2026-12394) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-12394.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-12394.svg)


## CVE-2026-12227
 The Visual Composer Website Builder plugin for WordPress is vulnerable to Local File Inclusion in all versions up to, and including, 45.16.0 via the `vcv-template` parameter. This makes it possible for unauthenticated attackers to include and execute arbitrary files on the server, allowing the execution of any PHP code in those files. This can be used to bypass access controls, obtain sensitive data, or achieve code execution in cases where images and other “safe” file types can be uploaded and included.

- [https://github.com/Jonathan1010/CVE-2026-12227](https://github.com/Jonathan1010/CVE-2026-12227) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-12227.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-12227.svg)


## CVE-2026-11387
 The SMS Alert – SMS & OTP for WooCommerce, Order Notifications & Abandoned Cart Recovery plugin for WordPress is vulnerable to privilege escalation via account takeover in all versions up to, and including, 3.9.5. This is due to the plugin not properly validating a user's identity prior to updating their details like reset the password of any user account, including administrators, and gain full access to those accounts. This makes it possible for unauthenticated attackers to change arbitrary user's email addresses, including administrators, and leverage that to reset the user's password and gain access to their account. This is only vulnerable on sites with OTP verification for password resets enabled, and where the administrator (or other user) has set a phone number for OTP verification.

- [https://github.com/Jonathan1010/CVE-2026-11387](https://github.com/Jonathan1010/CVE-2026-11387) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-11387.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-11387.svg)


## CVE-2026-11035
 Inappropriate implementation in Custom Tabs in Google Chrome on Android prior to 149.0.7827.53 allowed a local attacker to perform privilege escalation via a crafted XML file. (Chromium security severity: Medium)

- [https://github.com/Jonathan1010/CVE-2026-110355](https://github.com/Jonathan1010/CVE-2026-110355) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-110355.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-110355.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/Jonathan1010/CVE-2026-109619](https://github.com/Jonathan1010/CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-109619.svg)


## CVE-2026-10580
 The Hippoo Mobile App for WooCommerce plugin for WordPress is vulnerable to Authentication Bypass leading to Administrator Account Takeover in all versions up to and including 1.9.4. This is due to a logic conflation in HippooPermissions::get_user_permissions(), which returns the same null sentinel for both administrators and unauthenticated visitors — a value that HippooPermissions::has_role_access() unconditionally interprets as full administrator access — causing override_extension_permission_callback() to assign __return_true as the permission callback for every WordPress and WooCommerce REST route cloned under /wc-hippoo/v1/ext/ by HippooControllerWithAuth::re_register_external_routes(), while the block_unauthorized_access() pre-dispatch guard fails to block unauthenticated users for the same reason. This makes it possible for unauthenticated attackers to invoke any core REST endpoint without credentials — most critically, sending a POST request to /wc-hippoo/v1/ext/wp/v2/users/id with a {"password":"new_password"} body to reset the password of any WordPress user, including the site administrator, and gain full administrative control of the site.

- [https://github.com/Jonathan1010/CVE-2026-10580](https://github.com/Jonathan1010/CVE-2026-10580) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-10580.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-10580.svg)


## CVE-2026-10520
 An OS Command Injection vulnerability in Ivanti Sentry before the R10.5.2, R10.6.2 and R10.7.1 versions allows a remote unauthenticated user to achieve root-level remote code execution

- [https://github.com/Jonathan1010/CVE-2026-10520](https://github.com/Jonathan1010/CVE-2026-10520) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-10520.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-10520.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/color88/CVE-2022-22706-CVE-2026-43499-y70t-app](https://github.com/color88/CVE-2022-22706-CVE-2026-43499-y70t-app) :  ![starts](https://img.shields.io/github/stars/color88/CVE-2022-22706-CVE-2026-43499-y70t-app.svg) ![forks](https://img.shields.io/github/forks/color88/CVE-2022-22706-CVE-2026-43499-y70t-app.svg)


## CVE-2026-1492
 The User Registration & Membership – Custom Registration Form Builder, Custom Login Form, User Profile, Content Restriction & Membership Plugin plugin for WordPress is vulnerable to improper privilege management in all versions up to, and including, 5.1.2. This is due to the plugin accepting a user-supplied role during membership registration without properly enforcing a server-side allowlist. This makes it possible for unauthenticated attackers to create administrator accounts by supplying a role value during membership registration.

- [https://github.com/Jonathan1010/CVE-2026-1492](https://github.com/Jonathan1010/CVE-2026-1492) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-1492.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-1492.svg)


## CVE-2026-1405
 The Slider Future plugin for WordPress is vulnerable to arbitrary file uploads due to missing file type validation in the 'slider_future_handle_image_upload' function in all versions up to, and including, 1.0.5. This makes it possible for unauthenticated attackers to upload arbitrary files on the affected site's server which may make remote code execution possible.

- [https://github.com/Jonathan1010/CVE-2026-1405](https://github.com/Jonathan1010/CVE-2026-1405) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-1405.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-1405.svg)


## CVE-2026-1340
 A code injection in Ivanti Endpoint Manager Mobile allowing attackers to achieve unauthenticated remote code execution.

- [https://github.com/Jonathan1010/CVE-2026-1340](https://github.com/Jonathan1010/CVE-2026-1340) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-1340.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-1340.svg)


## CVE-2026-1281
 A code injection in Ivanti Endpoint Manager Mobile allowing attackers to achieve unauthenticated remote code execution.

- [https://github.com/Jonathan1010/CVE-2026-1281](https://github.com/Jonathan1010/CVE-2026-1281) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-1281.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-1281.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/LiliNothere/CVE-2026-109618](https://github.com/LiliNothere/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/LiliNothere/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/LiliNothere/CVE-2026-109618.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-55182
 A pre-authentication remote code execution vulnerability exists in React Server Components versions 19.0.0, 19.1.0, 19.1.1, and 19.2.0 including the following packages: react-server-dom-parcel, react-server-dom-turbopack, and react-server-dom-webpack. The vulnerable code unsafely deserializes payloads from HTTP requests to Server Function endpoints.

- [https://github.com/nxgn-kd01/react2shell-scanner](https://github.com/nxgn-kd01/react2shell-scanner) :  ![starts](https://img.shields.io/github/stars/nxgn-kd01/react2shell-scanner.svg) ![forks](https://img.shields.io/github/forks/nxgn-kd01/react2shell-scanner.svg)


## CVE-2025-27558
 IEEE P802.11-REVme D1.1 through D7.0 allows FragAttacks against mesh networks. In mesh networks using Wi-Fi Protected Access (WPA, WPA2, or WPA3) or Wired Equivalent Privacy (WEP), an adversary can exploit this vulnerability to inject arbitrary frames towards devices that support receiving non-SSP A-MSDU frames. NOTE: this issue exists because of an incorrect fix for CVE-2020-24588. P802.11-REVme, as of early 2025, is a planned release of the 802.11 standard.

- [https://github.com/crdiazo/Proyecto-Redes-de-Computadores](https://github.com/crdiazo/Proyecto-Redes-de-Computadores) :  ![starts](https://img.shields.io/github/stars/crdiazo/Proyecto-Redes-de-Computadores.svg) ![forks](https://img.shields.io/github/forks/crdiazo/Proyecto-Redes-de-Computadores.svg)


## CVE-2025-10263
 Arm C1-Ultra, C1-Premium, Neoverse V3 & V3AE, Neoverse V2, Neoverse V1, Neoverse-N2, Neoverse-N1, Cortex-X925, Cortex-X4, Cortex-X3, Cortex-X2, Cortex-X1 & X1C, Cortex-A710, Cortex-A78, A78AE & A78C, Cortex-A77, Cortex-A76 & A76A may allow writes to resources owned by a higher exception level.

- [https://github.com/SiteRegionTRfreeServer/HUKOYEN](https://github.com/SiteRegionTRfreeServer/HUKOYEN) :  ![starts](https://img.shields.io/github/stars/SiteRegionTRfreeServer/HUKOYEN.svg) ![forks](https://img.shields.io/github/forks/SiteRegionTRfreeServer/HUKOYEN.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)


## CVE-2025-5518
This issue affects BILGER: before 2.4.6.

- [https://github.com/timsonner/React2Shell-CVE-2025-55182](https://github.com/timsonner/React2Shell-CVE-2025-55182) :  ![starts](https://img.shields.io/github/stars/timsonner/React2Shell-CVE-2025-55182.svg) ![forks](https://img.shields.io/github/forks/timsonner/React2Shell-CVE-2025-55182.svg)


## CVE-2023-1679
 A vulnerability classified as critical was found in DriverGenius 9.70.0.346. This vulnerability affects the function 0x9C406104/0x9C40A108 in the library mydrivers64.sys of the component IOCTL Handler. The manipulation leads to memory corruption. An attack has to be approached locally. The exploit has been disclosed to the public and may be used. The identifier of this vulnerability is VDB-224236.

- [https://github.com/gabgab1209/FanControl.ThinkPadECPlugin](https://github.com/gabgab1209/FanControl.ThinkPadECPlugin) :  ![starts](https://img.shields.io/github/stars/gabgab1209/FanControl.ThinkPadECPlugin.svg) ![forks](https://img.shields.io/github/forks/gabgab1209/FanControl.ThinkPadECPlugin.svg)


## CVE-2022-22965
 A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding. The specific exploit requires the application to run on Tomcat as a WAR deployment. If the application is deployed as a Spring Boot executable jar, i.e. the default, it is not vulnerable to the exploit. However, the nature of the vulnerability is more general, and there may be other ways to exploit it.

- [https://github.com/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-](https://github.com/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-) :  ![starts](https://img.shields.io/github/stars/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-.svg) ![forks](https://img.shields.io/github/forks/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-.svg)


## CVE-2022-22706
 Arm Mali GPU Kernel Driver allows a non-privileged user to achieve write access to read-only memory pages. This affects Midgard r26p0 through r31p0, Bifrost r0p0 through r35p0, and Valhall r19p0 through r35p0.

- [https://github.com/color88/CVE-2022-22706-CVE-2026-43499-y70t-app](https://github.com/color88/CVE-2022-22706-CVE-2026-43499-y70t-app) :  ![starts](https://img.shields.io/github/stars/color88/CVE-2022-22706-CVE-2026-43499-y70t-app.svg) ![forks](https://img.shields.io/github/forks/color88/CVE-2022-22706-CVE-2026-43499-y70t-app.svg)


## CVE-2022-2296
 Use after free in Chrome OS Shell in Google Chrome on Chrome OS prior to 103.0.5060.114 allowed a remote attacker who convinced a user to engage in specific user interactions to potentially exploit heap corruption via direct UI interactions.

- [https://github.com/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965](https://github.com/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965) :  ![starts](https://img.shields.io/github/stars/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965.svg) ![forks](https://img.shields.io/github/forks/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965.svg)


## CVE-2021-40346
 An integer overflow exists in HAProxy 2.0 through 2.5 in htx_add_header that can be exploited to perform an HTTP request smuggling attack, allowing an attacker to bypass all configured http-request HAProxy ACLs and possibly other ACLs.

- [https://github.com/Lumyos/CVE-2021-40346](https://github.com/Lumyos/CVE-2021-40346) :  ![starts](https://img.shields.io/github/stars/Lumyos/CVE-2021-40346.svg) ![forks](https://img.shields.io/github/forks/Lumyos/CVE-2021-40346.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/zer0qs/CVE-2021-41773](https://github.com/zer0qs/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/zer0qs/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/zer0qs/CVE-2021-41773.svg)
- [https://github.com/gunzf0x/CVE-2021-41773](https://github.com/gunzf0x/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/gunzf0x/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/gunzf0x/CVE-2021-41773.svg)
- [https://github.com/sotiak/CVE-2021-41773](https://github.com/sotiak/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/sotiak/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/sotiak/CVE-2021-41773.svg)
- [https://github.com/R3leant/CVE-2021-41773](https://github.com/R3leant/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/R3leant/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/R3leant/CVE-2021-41773.svg)


## CVE-2020-0452
 In exif_entry_get_value of exif-entry.c, there is a possible out of bounds write due to an integer overflow. This could lead to remote code execution if a third party app used this library to process remote image data with no additional execution privileges needed. User interaction is not needed for exploitation.Product: AndroidVersions: Android-8.1 Android-9 Android-10 Android-11 Android-8.0Android ID: A-159625731

- [https://github.com/Saral-09/cve-2020-0452-libexif-analysis](https://github.com/Saral-09/cve-2020-0452-libexif-analysis) :  ![starts](https://img.shields.io/github/stars/Saral-09/cve-2020-0452-libexif-analysis.svg) ![forks](https://img.shields.io/github/forks/Saral-09/cve-2020-0452-libexif-analysis.svg)


## CVE-2019-2181
 In binder_transaction of binder.c in the Android kernel, there is a possible out of bounds write due to an integer overflow. This could lead to local escalation of privilege with no additional execution privileges needed. User interaction is needed for exploitation.

- [https://github.com/R0rt1z2/CVE-2019-2181-FireOS](https://github.com/R0rt1z2/CVE-2019-2181-FireOS) :  ![starts](https://img.shields.io/github/stars/R0rt1z2/CVE-2019-2181-FireOS.svg) ![forks](https://img.shields.io/github/forks/R0rt1z2/CVE-2019-2181-FireOS.svg)


## CVE-2018-10933
 A vulnerability was found in libssh's server-side state machine before versions 0.7.6 and 0.8.4. A malicious client could create channels without first performing authentication, resulting in unauthorized access.

- [https://github.com/jabue2/Cyber_Security_Project](https://github.com/jabue2/Cyber_Security_Project) :  ![starts](https://img.shields.io/github/stars/jabue2/Cyber_Security_Project.svg) ![forks](https://img.shields.io/github/forks/jabue2/Cyber_Security_Project.svg)


## CVE-2016-5195
 Race condition in mm/gup.c in the Linux kernel 2.x through 4.x before 4.8.3 allows local users to gain privileges by leveraging incorrect handling of a copy-on-write (COW) feature to write to a read-only memory mapping, as exploited in the wild in October 2016, aka "Dirty COW."

- [https://github.com/jabue2/Cyber_Security_Project](https://github.com/jabue2/Cyber_Security_Project) :  ![starts](https://img.shields.io/github/stars/jabue2/Cyber_Security_Project.svg) ![forks](https://img.shields.io/github/forks/jabue2/Cyber_Security_Project.svg)

