# Update 2026-12-09
## CVE-2026-146594
 FreeRDP 2.0.0 before 3.34.0 contains a heap-based buffer overflow in freerdp_dsp_decode_mp3 that allows malicious RDP servers to corrupt client memory by sending oversized MP3 audio. Attackers can send an rdpsnd Wave PDU with roughly 30 KiB of low-bitrate MP3 so LAME writes attacker-chosen samples past the PCM heap buffer on clients with sound redirection enabled.

- [https://github.com/D7EAD/CVE-2026-146594](https://github.com/D7EAD/CVE-2026-146594) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-146594.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-146594.svg)


## CVE-2026-146593
 FreeRDP before 3.34.0 contains a heap out-of-bounds read vulnerability in smartcard_Transmit_Call that allows malicious RDP servers to read client heap memory when smartcard redirection is enabled. Attackers can send ESTABLISHCONTEXT, CONNECT and a TRANSMIT with a small cbRecvLength, causing the unchecked full answer length to serialize heap bytes back to the server.

- [https://github.com/D7EAD/CVE-2026-146593](https://github.com/D7EAD/CVE-2026-146593) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-146593.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-146593.svg)


## CVE-2026-145693
 Improper neutralization of input during web page generation ('cross-site scripting') in Microsoft Exchange Server allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/AmesianX/CVE-2026-145693-poc](https://github.com/AmesianX/CVE-2026-145693-poc) :  ![starts](https://img.shields.io/github/stars/AmesianX/CVE-2026-145693-poc.svg) ![forks](https://img.shields.io/github/forks/AmesianX/CVE-2026-145693-poc.svg)
- [https://github.com/ubitquity/cve-2026-145693-exchange-virtual-patch](https://github.com/ubitquity/cve-2026-145693-exchange-virtual-patch) :  ![starts](https://img.shields.io/github/stars/ubitquity/cve-2026-145693-exchange-virtual-patch.svg) ![forks](https://img.shields.io/github/forks/ubitquity/cve-2026-145693-exchange-virtual-patch.svg)


## CVE-2026-145672
 BerriAI LiteLLM before 1.103.10, 1.104.x before 1.104.8, 1.105.x before 1.105.6, and 1.106.x before 1.106.5 contains an unauthenticated file read vulnerability on Enterprise-licensed proxies, where callback parameters such as gcs_path_service_account in requests to LLM routes control a local file path that the proxy reads and sends to an attacker-chosen URL. Remote attackers can exfiltrate /proc/self/environ to obtain LITELLM_MASTER_KEY and provider API keys, gaining full admin access to the proxy.

- [https://github.com/markmini1234/CVE-2026-145672-poc](https://github.com/markmini1234/CVE-2026-145672-poc) :  ![starts](https://img.shields.io/github/stars/markmini1234/CVE-2026-145672-poc.svg) ![forks](https://img.shields.io/github/forks/markmini1234/CVE-2026-145672-poc.svg)


## CVE-2026-145650
 pnpm from 12.0.0 before 12.10.0 contains a path traversal vulnerability that allows malicious dependencies to write files outside the store via a crafted manifest version string. When enable-global-virtual-store is enabled, fresh or resolving installs build slot paths from the unvalidated version, letting attackers overwrite files such as git hooks for code execution.

- [https://github.com/markmini1234/CVE-2026-145650-poc](https://github.com/markmini1234/CVE-2026-145650-poc) :  ![starts](https://img.shields.io/github/stars/markmini1234/CVE-2026-145650-poc.svg) ![forks](https://img.shields.io/github/forks/markmini1234/CVE-2026-145650-poc.svg)


## CVE-2026-144509
 A weakness has been identified in W3 Eden Premium Packages Plugin up to 7.3.0 on WordPress. The impacted element is an unknown function of the file src/Api/Endpoints/CheckoutEndpoint.php of the component Checkout REST API. Executing a manipulation of the argument order_id can lead to missing authorization. It is possible to launch the attack remotely. The exploit has been made available to the public and could be used for attacks. Upgrading to version 7.3.1 is sufficient to resolve this issue. You should upgrade the affected component.

- [https://github.com/QiLiLab/wpdm-premium-packages-unauthenticated-subscription-activation](https://github.com/QiLiLab/wpdm-premium-packages-unauthenticated-subscription-activation) :  ![starts](https://img.shields.io/github/stars/QiLiLab/wpdm-premium-packages-unauthenticated-subscription-activation.svg) ![forks](https://img.shields.io/github/forks/QiLiLab/wpdm-premium-packages-unauthenticated-subscription-activation.svg)


## CVE-2026-144503
 Jirafeau 4.7.1 allows an unauthenticated attacker to abuse the asynchronous upload workflow to write attacker-controlled data outside the intended VAR_ASYNC directory and finalize it as a real Jirafeau file/link object. The resulting public link is immediately considered expired because of degraded metadata. The administrative cleanup skips it because the link has an empty time value. To fix this, Jirafeau now validates upload references and the corresponding files before opening. Jirafeau now also an empty time value stored in a reference now invalidates this file and marks it for deletion.

- [https://github.com/pjdelgadov/CVE-2026-144503-Jirafeau](https://github.com/pjdelgadov/CVE-2026-144503-Jirafeau) :  ![starts](https://img.shields.io/github/stars/pjdelgadov/CVE-2026-144503-Jirafeau.svg) ![forks](https://img.shields.io/github/forks/pjdelgadov/CVE-2026-144503-Jirafeau.svg)


## CVE-2026-143532
5874 ms with the full check every time).

- [https://github.com/suominen/CVE-2026-143532](https://github.com/suominen/CVE-2026-143532) :  ![starts](https://img.shields.io/github/stars/suominen/CVE-2026-143532.svg) ![forks](https://img.shields.io/github/forks/suominen/CVE-2026-143532.svg)


## CVE-2026-142119
 ONLYOFFICE Workspace versions 12.8 and earlier running on Mono do not validate the integrity of ViewState data on the affected authentication page. An unauthenticated remote attacker can exploit this weakness to execute arbitrary commands with the privileges of the ONLYOFFICE service account.

- [https://github.com/himfatihoner/CVE-2026-142119](https://github.com/himfatihoner/CVE-2026-142119) :  ![starts](https://img.shields.io/github/stars/himfatihoner/CVE-2026-142119.svg) ![forks](https://img.shields.io/github/forks/himfatihoner/CVE-2026-142119.svg)


## CVE-2026-142118
 ONLYOFFICE Workspace versions 12.8.0 and earlier use a shared default key to sign authentication tokens. An unauthenticated remote attacker who knows this key can forge authentication tokens and obtain administrator-level access to the Workspace portal.

- [https://github.com/himfatihoner/CVE-2026-142118](https://github.com/himfatihoner/CVE-2026-142118) :  ![starts](https://img.shields.io/github/stars/himfatihoner/CVE-2026-142118.svg) ![forks](https://img.shields.io/github/forks/himfatihoner/CVE-2026-142118.svg)


## CVE-2026-140348
 PraisonAI before 0.3.155 contains an authentication bypass vulnerability that allows unauthenticated attackers to access protected handlers by requesting unprefixed routes. AuthEnforcementMiddleware only checks paths under /api/, so attackers can call /agents, /teams, /sessions and /run to read configuration, create sessions and execute agents.

- [https://github.com/Jonathan1010/CVE-2026-140348](https://github.com/Jonathan1010/CVE-2026-140348) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-140348.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-140348.svg)


## CVE-2026-139995
 React Router is a router for React. From 7.0.0 until 7.18.5 and 8.5.1, React Router applications performing server-side route discovery may consume excessive server resources when processing specially crafted requests, causing denial of service. In Framework mode, exposure requires server-side rendering with lazy route discovery enabled. In unstable RSC Data and unstable RSC Framework modes, affected processing can also occur while handling RSC data requests. This issue is fixed in versions 7.18.5 and 8.5.1.

- [https://github.com/googlesky/CVE-2026-139995](https://github.com/googlesky/CVE-2026-139995) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-139995.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-139995.svg)


## CVE-2026-136716
 Improper Check for Unusual or Exceptional Conditions vulnerability in Drupal Drupal core allows Forceful Browsing. This issue affects Drupal core versions: from 0.0.0 to 10.6.23, from 11.0.0 to 11.3.23, from 11.4.0 to 11.4.14.

- [https://github.com/Jonathan1010/CVE-2026-136716](https://github.com/Jonathan1010/CVE-2026-136716) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-136716.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-136716.svg)


## CVE-2026-133336
 Joomla Extension - chronoengine.com - Unauthenticated arbitrary file upload in ChronoForms extension 8.0.0-8.0.53 - When the Filename Provider option of a file field is used, the file extension check is performed against the original client filename instead of the final stored filename, allowing unauthenticated users to upload files with dangerous extensions. Fixed in 8.0.54.

- [https://github.com/SangSenimanWartefak/CVE-2026-133336](https://github.com/SangSenimanWartefak/CVE-2026-133336) :  ![starts](https://img.shields.io/github/stars/SangSenimanWartefak/CVE-2026-133336.svg) ![forks](https://img.shields.io/github/forks/SangSenimanWartefak/CVE-2026-133336.svg)


## CVE-2026-133335
 Joomla Extension - virtuemart.net - Unauthenticated local file inclusion leading to remote code execution via controller fallback in VirtueMart extension 4.0.0-4.8.7 - The main controller of the component fell back to including a controller file derived from the request without filtering the name, allowing path traversal to arbitrary local PHP files. Depending on the server setup, for example an available pearcmd.php, this could be used to execute code. The issue has been exploited in the wild. Fixed in 4.8.8.

- [https://github.com/Jonathan1010/CVE-2026-133335](https://github.com/Jonathan1010/CVE-2026-133335) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-133335.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-133335.svg)


## CVE-2026-130001
 Mustache for Ruby is a logic-less template library for Ruby. Prior to 1.1.3, an attacker who controls a template string can chain built-in reflection and metaprogramming methods, including class, superclass and subclasses, to reach objects and functions not explicitly passed to the template. The advisory demonstrates arbitrary code execution in the Ruby application's context on Ruby 3.3 and later without additional dependencies or configuration, as well as file access and resource exhaustion. Additional methods provided by the application or installed gems can expand the attack surface. The advisory reports this issue fixed in version 1.1.3.

- [https://github.com/cveForge/CVE-2026-130001](https://github.com/cveForge/CVE-2026-130001) :  ![starts](https://img.shields.io/github/stars/cveForge/CVE-2026-130001.svg) ![forks](https://img.shields.io/github/forks/cveForge/CVE-2026-130001.svg)


## CVE-2026-129171
 NginxPulse 1.5.0 before 1.6.26 contains an unauthenticated sql injection vulnerability that allows remote attackers to append SQL via the id and locationType parameters of /api/stats/:type. Attackers can close the quoted table-name identifier and use error-based output to read database contents, and read or write server files via PostgreSQL superuser functions.

- [https://github.com/Jonathan1010/CVE-2026-129171](https://github.com/Jonathan1010/CVE-2026-129171) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-129171.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-129171.svg)


## CVE-2026-127027
This issue was fixed in version 2.5.22.

- [https://github.com/Jonathan1010/CVE-2026-127027](https://github.com/Jonathan1010/CVE-2026-127027) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-127027.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-127027.svg)


## CVE-2026-126752
 Dagu 1.23.0 before 2.0.0 defaults auth.mode to none, allowing unauthenticated attackers to execute OS commands through the /api/v2/dag-runs endpoint. Attackers can send a POST request with an inline spec defining steps containing arbitrary shell commands to achieve remote code execution. Exploitation evidence was first observed by the Shadowserver Foundation on 2026-03-11.

- [https://github.com/Jonathan1010/CVE-2026-126752](https://github.com/Jonathan1010/CVE-2026-126752) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-126752.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-126752.svg)


## CVE-2026-125812
 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') vulnerability in WP Media WP Rocket wp-rocket allows Path Traversal.This issue affects WP Rocket: from n/a before 3.24.2.

- [https://github.com/Jonathan1010/CVE-2026-125812](https://github.com/Jonathan1010/CVE-2026-125812) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-125812.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-125812.svg)


## CVE-2026-125690
exploitation.

- [https://github.com/CoreUpdate-com/CVE-2026-125690-selfassessment](https://github.com/CoreUpdate-com/CVE-2026-125690-selfassessment) :  ![starts](https://img.shields.io/github/stars/CoreUpdate-com/CVE-2026-125690-selfassessment.svg) ![forks](https://img.shields.io/github/forks/CoreUpdate-com/CVE-2026-125690-selfassessment.svg)


## CVE-2026-124002
 XWEB EVO versions 5.2.3 through before 5.7.0 contains a pre-authentication OS command injection vulnerability that allows unauthenticated remote attackers to execute arbitrary OS commands by injecting shell metacharacters into the username field of login.lua, cleanout.lua, or api.lua before the password check occurs. Attackers can exploit this flaw combined with the setuid-root wlua interpreter to execute commands with root privileges, achieving full system compromise. This product line reached it's end of service date in March 2026.

- [https://github.com/Jonathan1010/CVE-2026-124002](https://github.com/Jonathan1010/CVE-2026-124002) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-124002.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-124002.svg)


## CVE-2026-123903
VMware Telco Cloud Infrastructure 3.0: fixed in KB463501

- [https://github.com/Jonathan1010/CVE-2026-123903](https://github.com/Jonathan1010/CVE-2026-123903) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-123903.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-123903.svg)


## CVE-2026-120442
 ape-volo-admin before 3.6.1 contains an authentication bypass vulnerability that allows unauthenticated attackers to forge administrator tokens using a hardcoded JWT signing key in appsettings.json. Attackers can sign tokens offline with the jti claim set to the seeded administrator id to gain full API control over users, roles, permissions and data.

- [https://github.com/Jonathan1010/CVE-2026-120442](https://github.com/Jonathan1010/CVE-2026-120442) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-120442.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-120442.svg)


## CVE-2026-119757
 BTCPay Server before 2.4.2, including 2.4.2 release candidates, contains an information disclosure vulnerability that allows unauthenticated remote attackers to retrieve .macaroon credential files for an LND (Lightning Network Daemon) node. Attackers can use the exposed macaroon to gain full control of the LND node, including moving funds, resulting in theft of funds from affected deployments.

- [https://github.com/Jonathan1010/CVE-2026-119757](https://github.com/Jonathan1010/CVE-2026-119757) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-119757.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-119757.svg)


## CVE-2026-118423
 The WP Libre Form WordPress plugin 1.5.0.1 does not validate the type of files uploaded through its form submissions, allowing unauthenticated attackers to upload PHP files to a web-accessible location and execute them, leading to remote code execution.

- [https://github.com/Jonathan1010/CVE-2026-118423](https://github.com/Jonathan1010/CVE-2026-118423) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-118423.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-118423.svg)


## CVE-2026-116779
 FreeSWITCH is a Software Defined Telecom Stack enabling the digital transformation from proprietary telecom switches to a software implementation that runs on any commodity hardware. Prior to 1.11.3, sofia_presence_handle_sip_i_message() split the To user of an inbound SIP MESSAGE on a plus sign and treated the left side as a chat protocol selector. Selecting the api chat proto reached switch_api_execute(), allowing a peer whose MESSAGE was accepted to run FreeSWITCH API commands, including operating-system command sinks, with the daemon's privileges. Inbound chat is enabled on the stock internal and external profiles, and any authenticated profile account is sufficient; stock directory users without password material can also remove that barrier in affected configurations. The flaw permits configuration and credential disclosure, arbitrary call control, and command execution, and exploitation has been observed in the wild. This issue is fixed in version 1.11.3.

- [https://github.com/Jonathan1010/CVE-2026-116779](https://github.com/Jonathan1010/CVE-2026-116779) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-116779.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-116779.svg)


## CVE-2026-116747
 Kener 3.0.0 before 4.1.10 contains an authentication bypass vulnerability that allows unauthenticated attackers to forge session tokens by using the hardcoded DUMMY_SECRET fallback key. When KENER_SECRET_KEY is empty or unset, attackers knowing an administrator email can sign a kener-user cookie to access /manage/api with full administrative privileges or forge password-reset tokens.

- [https://github.com/Jonathan1010/CVE-2026-116747](https://github.com/Jonathan1010/CVE-2026-116747) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-116747.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-116747.svg)


## CVE-2026-116512
 The Project Manager – AI Powered Project Management, Task Management, Kanban Board & Time Tracker plugin for WordPress is vulnerable to Remote Code Execution in all versions up to, and including, 4.1.1 via the 'id' parameter parameter. This is due to unsanitized 'id' parameter value concatenated directly into the pipe-delimited validation rule string, which is then split and each token invoked as a dynamic PHP function with no allowlist check. This makes it possible for unauthenticated attackers to execute code on the server. This is exploitable by unauthenticated attackers because WordPress core executes the route argument's validate_callback inside WP_REST_Server::dispatch() before the route's permission_callback is invoked, meaning the Project_Manage_Capability authorization gate is never reached on the vulnerable code path.

- [https://github.com/Jonathan1010/CVE-2026-116512](https://github.com/Jonathan1010/CVE-2026-116512) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-116512.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-116512.svg)


## CVE-2026-110372
 Incorrect Privilege Assignment vulnerability in Brainstorm Force OttoKit suretriggers allows Privilege Escalation.This issue affects OttoKit: from n/a through 1.1.40.

- [https://github.com/Jonathan1010/CVE-2026-110372](https://github.com/Jonathan1010/CVE-2026-110372) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-110372.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-110372.svg)


## CVE-2026-107328
 IBM Langflow OSS 1.0.0 through 1.12.4 could allow a remote authenticated attacker to execute arbitrary code due to improper neutralization of code in eval/exec.

- [https://github.com/Jonathan1010/CVE-2026-107328](https://github.com/Jonathan1010/CVE-2026-107328) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-107328.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-107328.svg)


## CVE-2026-106125
 The Sneeit Framework plugin for WordPress is vulnerable to Remote Code Execution in versions up to, and including, 8.7 via the 'callback' parameter of the sneeit_compact_menu_mega_content AJAX action. The handler sneeit_compact_menu_mega_content_callback() is registered on the wp_ajax_nopriv_ hook and passes the attacker-supplied 'callback' value directly into call_user_func() after only a function_exists() check, with the single argument also attacker-controlled via a JSON-decoded 'args' parameter. There is no authentication, no capability check, no nonce, and no allow-list of callable functions. This makes it possible for unauthenticated attackers to execute arbitrary existing PHP/WordPress functions with controlled arguments.

- [https://github.com/Mushr00w/CVE-2026-106125](https://github.com/Mushr00w/CVE-2026-106125) :  ![starts](https://img.shields.io/github/stars/Mushr00w/CVE-2026-106125.svg) ![forks](https://img.shields.io/github/forks/Mushr00w/CVE-2026-106125.svg)


## CVE-2026-105740
 Langflow is a tool for building and deploying AI-powered agents and workflows. Prior to 1.9.0, any authenticated Langflow user can achieve Remote Code Execution (RCE) on the server by adding an MCP server with the "Stdio" transport. The user-supplied command field is passed directly to bash -c "exec {command}" with zero validation, no allowlisting, and no sandboxing. The command executes immediately when the server list is fetched. Additionally, the env field allows arbitrary environment variable injection (e.g., LD_PRELOAD, PATH override). This vulnerability is fixed in 1.9.0.

- [https://github.com/Jonathan1010/CVE-2026-105740](https://github.com/Jonathan1010/CVE-2026-105740) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-105740.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-105740.svg)


## CVE-2026-104884
 Contao is an Open Source CMS. From 4.9.0 until 5.3.50 and 5.7.12, ModuleSearch::compile() assigns the entity-decoded indexed page title of each front end search result to the link template variable without escaping it. An earlier hardening change escaped only the separate title template variable, but the legacy search_default.html5 search result template does not use title and prints the raw link variable instead. A back end user who can edit pages can therefore store script in a page title that executes in the browsers of anonymous front end visitors and administrators who view the search results, resulting in stored cross-site scripting. Exploitation requires the legacy search_default.html5 template to be active for the search module; the Twig search_default.html.twig template, which is the default in 5.7, does not use the link variable and escapes its output automatically. This issue is fixed in versions 5.3.50 and 5.7.12.

- [https://github.com/googlesky/CVE-2026-104884](https://github.com/googlesky/CVE-2026-104884) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-104884.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-104884.svg)


## CVE-2026-104883
 Contao is an Open Source CMS. From 5.0.0 until 5.3.50 and 5.7.12, a non-admin back end user who can manage users or user groups can grant the theme_import permission in the themes field of tl_user and tl_user_group to their own or a managed account. The protection that prevents non-admin users from self-granting the template editor, TemplateEditorModuleVoter together with CheckTemplateEditorSaveListener, only checks the tpl_editor value of the modules field, and the themes field has no save callback or voter. Because the theme_import permission is as capable of leading to code execution as the template editor, a delegated user or group manager who adds the themes module and the theme_import permission can escalate to arbitrary PHP execution on the server and fully compromise the installation, bypassing the restriction intended to keep such users away from code execution capabilities. This issue is fixed in versions 5.3.50 and 5.7.12.

- [https://github.com/googlesky/CVE-2026-104883](https://github.com/googlesky/CVE-2026-104883) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-104883.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-104883.svg)


## CVE-2026-104882
 Contao is an Open Source CMS. From 5.0.0 until 5.3.50 and 5.7.12, the CSV import wizard used by the list, table, and option wizards is dispatched as a custom back end module key action by Backend::getBackendModule() after only the module level USER_CAN_ACCESS_MODULE check, and no per-record access voter runs before the imported data is written to the target record. A non-admin back end editor whose permissions are limited to certain pages or forms can therefore use the CSV import to overwrite the tableitems, listitems, or options fields of arbitrary tl_content and tl_form_field records outside that scope, defeating per-record access control. The stored value is the serialized array of plain strings parsed from the uploaded CSV file, so the impact is limited to blind modification of record content and does not allow object injection. This issue is fixed in versions 5.3.50 and 5.7.12.

- [https://github.com/googlesky/CVE-2026-104882](https://github.com/googlesky/CVE-2026-104882) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-104882.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-104882.svg)


## CVE-2026-104881
 Contao is an Open Source CMS. From 5.0.0 until 5.3.50 and 5.7.12, the newsletter module enforces channel access only through the DataContainer voters NewsletterChannelAccessVoter and NewsletterRecipientsAccessVoter, which require USER_CAN_EDIT_CHANNEL but only run for create, read, update, and delete actions dispatched inside DC_Table operations. The newsletter custom key actions are dispatched directly by Backend::getBackendModule() after only the module level USER_CAN_ACCESS_MODULE check, no per-record read vote is performed for a key action, and the key action handlers in Newsletter.php perform no permission checks of their own. A newsletter editor restricted to specific channels can therefore inject recipients into and send mass mailings for channels that editor is not authorized to edit and, on release lines that provide the recipient deny-list action, delete or deny-list recipients of those channels, defeating the per-channel permission model and abusing the mail-sending capability. This issue is fixed in versions 5.3.50 and 5.7.12.

- [https://github.com/googlesky/CVE-2026-104881](https://github.com/googlesky/CVE-2026-104881) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-104881.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-104881.svg)


## CVE-2026-104286
 An improper limitation of a pathname to a restricted directory ('path traversal') vulnerability in Fortinet FortiMail 8.0.0 through 8.0.1, FortiMail 7.6.0 through 7.6.6, FortiMail 7.4.0 through 7.4.8, FortiMail 7.2.0 through 7.2.9, FortiMail 7.0 all versions may allow an unauthenticated attacker to write arbitrary files on the underlying system via crafted HTTP or HTTPS requests.

- [https://github.com/Jonathan1010/CVE-2026-104286](https://github.com/Jonathan1010/CVE-2026-104286) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-104286.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-104286.svg)


## CVE-2026-104088
 OpenBao is an open source identity-based secrets management system. Prior to 2.6.2, non-HTTP requests created through inline authentication or workflows did not validate the operation type. Certain internal operations handled as login requests could issue tokens, and identity entity resolution could attach policies to those tokens. Community-maintained plugins did not resolve policies for internal operations, limiting token scope by default. This issue is fixed in version 2.6.2.

- [https://github.com/googlesky/CVE-2026-104088](https://github.com/googlesky/CVE-2026-104088) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-104088.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-104088.svg)


## CVE-2026-100397
 Rucio is a scientific data management framework. From 1.14.0 until 35.9.1, 38.6.1, 40.4.2, and 41.1.1, validate_auth_token in lib/rucio/core/authentication.py does not distinguish short-lived SSH challenge nonces from authentication tokens stored in the same token table. An unauthenticated attacker can request /auth/ssh_challenge_token for an arbitrary account by supplying X-Rucio-Account, then present the returned X-Rucio-SSH-Challenge-Token as X-Rucio-Auth-Token to authenticate to other API endpoints as that account, including an administrative account. This issue is fixed in versions 35.9.1, 38.6.1, 40.4.2, and 41.1.1.

- [https://github.com/Jonathan1010/CVE-2026-100397](https://github.com/Jonathan1010/CVE-2026-100397) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-100397.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-100397.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/Aoki-Shinshi/CVE-2026-99491-FANXIAOCHAO](https://github.com/Aoki-Shinshi/CVE-2026-99491-FANXIAOCHAO) :  ![starts](https://img.shields.io/github/stars/Aoki-Shinshi/CVE-2026-99491-FANXIAOCHAO.svg) ![forks](https://img.shields.io/github/forks/Aoki-Shinshi/CVE-2026-99491-FANXIAOCHAO.svg)


## CVE-2026-99362
an error returned from SEQUENCE.

- [https://github.com/Jonathan1010/CVE-2026-99362](https://github.com/Jonathan1010/CVE-2026-99362) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-99362.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-99362.svg)


## CVE-2026-98432
will be addressed in a separate patch.

- [https://github.com/CaptainAI-Labs/CaptainAILAbs-LPE-CVE-2026-98432](https://github.com/CaptainAI-Labs/CaptainAILAbs-LPE-CVE-2026-98432) :  ![starts](https://img.shields.io/github/stars/CaptainAI-Labs/CaptainAILAbs-LPE-CVE-2026-98432.svg) ![forks](https://img.shields.io/github/forks/CaptainAI-Labs/CaptainAILAbs-LPE-CVE-2026-98432.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/ch1y1z1/cve-2026-98260-timer-build](https://github.com/ch1y1z1/cve-2026-98260-timer-build) :  ![starts](https://img.shields.io/github/stars/ch1y1z1/cve-2026-98260-timer-build.svg) ![forks](https://img.shields.io/github/forks/ch1y1z1/cve-2026-98260-timer-build.svg)


## CVE-2026-97631
and Availability.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-97359
 HFS2 version 2.4.0 and earlier contains a template injection vulnerability in the multipart upload handler that allows unauthenticated attackers to achieve remote code execution by embedding malicious template syntax in a filename. Attackers can craft a filename containing a closing template quoting sequence followed by an exec macro, which bypasses the authorization check in the dispatcher to execute arbitrary commands on the underlying host system.

- [https://github.com/Jonathan1010/CVE-2026-97359](https://github.com/Jonathan1010/CVE-2026-97359) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-97359.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-97359.svg)


## CVE-2026-97229
 GitLab has remediated an issue in GitLab CE/EE affecting all versions from 19.2 before 19.2.8, 19.3 before 19.3.5, and 19.4 before 19.4.2 that, under certain conditions, could have allowed an unauthenticated user to execute arbitrary code on the GitLab server via a specially crafted regular expression in a CI/CD configuration, due to insufficient regular expression validation.

- [https://github.com/Jonathan1010/CVE-2026-97229](https://github.com/Jonathan1010/CVE-2026-97229) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-97229.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-97229.svg)


## CVE-2026-94169
 Improper Control of Generation of Code ('Code Injection') vulnerability in Theme-one The Grid the-grid allows Command Injection.This issue affects The Grid: from n/a through 2.8.1.

- [https://github.com/Jonathan1010/CVE-2026-94169](https://github.com/Jonathan1010/CVE-2026-94169) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-94169.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-94169.svg)


## CVE-2026-93674
 IBM Langflow OSS 1.0.0 through 1.12.2 could allow a remote attacker to execute arbitrary code due to improper neutralization of special elements used in an OS command.

- [https://github.com/Jonathan1010/CVE-2026-93674](https://github.com/Jonathan1010/CVE-2026-93674) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-93674.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-93674.svg)


## CVE-2026-93616
 A directory traversal and file upload vulnerability allows an unauthenticated attacker to upload and execute arbitrary scripts on Check Point Management Server.

- [https://github.com/Jonathan1010/CVE-2026-93616](https://github.com/Jonathan1010/CVE-2026-93616) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-93616.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-93616.svg)


## CVE-2026-90898
 transports/v2.1.0 refuses an unauthenticated stdio registration with 403. transports/v2.0.0 still allows it.

- [https://github.com/Jonathan1010/CVE-2026-90898](https://github.com/Jonathan1010/CVE-2026-90898) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-90898.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-90898.svg)


## CVE-2026-90436
As Axis 1 has been EOL we recommend you migrate to a different SOAP engine, such as Apache Axis 2/Java. Alternatively you could use a build of Axis with the patch from https://github.com/apache/axis-axis1-java/commit/41f3b4e8d04e310ca81f86b92630ab2c11d608bd applied. The Apache Axis project does not expect to create an Axis 1.x release fixing this problem.

- [https://github.com/Jonathan1010/CVE-2026-90436](https://github.com/Jonathan1010/CVE-2026-90436) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-90436.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-90436.svg)


## CVE-2026-89026
 The Issabel Framework, the web framework supporting Issabel PBX software, before commit b97dbaf contains a hard-coded HS256 JWT signing key in the pbxapi index.php file that is identical across every installation, allowing unauthenticated remote attackers to forge valid bearer tokens. Attackers can use the forged token to call the manager originate endpoint with the System application parameter, causing Asterisk to execute arbitrary OS commands as the Asterisk user. Exploitation evidence was first observed by the Shadowserver Foundation on 2026-09-09.

- [https://github.com/Jonathan1010/CVE-2026-89026](https://github.com/Jonathan1010/CVE-2026-89026) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-89026.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-89026.svg)


## CVE-2026-88771
This issue affects ADC: before 14.1-73.37, before 13.1-64.23, before 14.1-73.37 FIPS, and before 13.1.37.279 FIPS and NDcPP; Gateway: before 14.1-73.37 and before 13.1-64.23 leading to an unauthenticated attacker to execute arbitrary commands.

- [https://github.com/Jonathan1010/CVE-2026-88771](https://github.com/Jonathan1010/CVE-2026-88771) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-88771.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-88771.svg)


## CVE-2026-88062
 OmniRoute is an open-source AI gateway providing a single endpoint for multiple model providers. In 3.8.49 and earlier, the OmniRoute POST /api/acp/agents custom ACP agent endpoint accepted attacker-controlled binary and versionCommand values and used only a self-consistency check before execFileSync executed the selected interpreter and arguments. The same request called refreshAgentCache, and resolveVersionProbe accepted the matched command before the execFileSync sink ran it. The tokenizeVersionCommand function and DISALLOWED_VERSION_COMMAND_CHARS filter rejected a limited set of shell metacharacters but still allowed interpreter evaluation arguments. The isAuthenticated function relied on isAuthRequired, which accepted anonymous requests when requireLogin was false, while api/acp/ was absent from LOCAL_ONLY_API_PREFIXES and SPAWN_CAPABLE_PREFIXES. With requireLogin=false or during a fresh-instance bootstrap window, a remote anonymous request could supply an interpreter evaluation argument and execute arbitrary code in the server container. With requireLogin=true and a configured management password, exploitation instead required a management session or management-scoped API key. No fixed version is available as of this review.

- [https://github.com/Jonathan1010/CVE-2026-88062](https://github.com/Jonathan1010/CVE-2026-88062) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-88062.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-88062.svg)


## CVE-2026-87902
 An unauthenticated attacker can make `get_page_template()` page-template resolution include a chosen readable local `.php` file outside the active theme directories. If relevant pre-conditions for both the server and the active theme are met, this can lead to RCE.

- [https://github.com/Jonathan1010/CVE-2026-87902](https://github.com/Jonathan1010/CVE-2026-87902) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-87902.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-87902.svg)


## CVE-2026-87491
 Out of bounds write in V8 in Google Chrome prior to 153.0.8010.36 allowed a remote attacker to execute arbitrary code inside the sandbox via a crafted HTML page. (Chromium security severity: Medium)

- [https://github.com/prince-unk/bluemoon-exploit-chain-research](https://github.com/prince-unk/bluemoon-exploit-chain-research) :  ![starts](https://img.shields.io/github/stars/prince-unk/bluemoon-exploit-chain-research.svg) ![forks](https://img.shields.io/github/forks/prince-unk/bluemoon-exploit-chain-research.svg)


## CVE-2026-86974
 A type confusion issue was addressed with improved checks. This issue is fixed in Safari 27.2, iOS 26.7.2 and iPadOS 26.7.2, iOS 27.2 and iPadOS 27.2, macOS Golden Gate 27.2, visionOS 27.2. Processing maliciously crafted web content may lead to memory corruption.

- [https://github.com/3j27/jsToWasm-CVE-2026-86974-partial-register-control](https://github.com/3j27/jsToWasm-CVE-2026-86974-partial-register-control) :  ![starts](https://img.shields.io/github/stars/3j27/jsToWasm-CVE-2026-86974-partial-register-control.svg) ![forks](https://img.shields.io/github/forks/3j27/jsToWasm-CVE-2026-86974-partial-register-control.svg)


## CVE-2026-86426
 LibreNMS before 26.8.0 contains an authentication bypass vulnerability in the REST API that allows unauthenticated attackers to access protected endpoints by sending numeric values instead of string tokens. Attackers can exploit MySQL type coercion by sending small integers like 0 through 9 to match token hashes, gaining access to API functionality including device credentials and administrative features that enable remote code execution through alert templates.

- [https://github.com/Jonathan1010/CVE-2026-86426](https://github.com/Jonathan1010/CVE-2026-86426) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-86426.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-86426.svg)


## CVE-2026-86218
 N-central is vulnerable to a pre-auth remote code execution This issue affects N-central: before 2026.3.1.14.

- [https://github.com/Jonathan1010/CVE-2026-86218](https://github.com/Jonathan1010/CVE-2026-86218) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-86218.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-86218.svg)


## CVE-2026-86207
 An authentication bypass in N-central  2026.3 HF 3 leads to authentication bypass in internal only APIs

- [https://github.com/Jonathan1010/CVE-2026-86207](https://github.com/Jonathan1010/CVE-2026-86207) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-86207.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-86207.svg)


## CVE-2026-86206
 A vulnerability in the N-central internal API access control filter allows unauthorised access to internal APIs. This is fixed in N-central 2026.3 HF3 and 2026.4

- [https://github.com/Jonathan1010/CVE-2026-86206](https://github.com/Jonathan1010/CVE-2026-86206) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-86206.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-86206.svg)


## CVE-2026-85880
 Heap-based buffer overflow in Windows ALPC allows an authorized attacker to elevate privileges locally.

- [https://github.com/prince-unk/bluemoon-exploit-chain-research](https://github.com/prince-unk/bluemoon-exploit-chain-research) :  ![starts](https://img.shields.io/github/stars/prince-unk/bluemoon-exploit-chain-research.svg) ![forks](https://img.shields.io/github/forks/prince-unk/bluemoon-exploit-chain-research.svg)


## CVE-2026-85714
 Stirling-PDF is a locally hosted web application that facilitates various operations on PDF files. Prior to 2.13.2, an authenticated administrator using the default H2 database and security mode can upload a crafted SQL file to POST /api/v1/database/import-database. DatabaseService.validateSqlContent() splits normalized input on semicolons and accepts a statement when it contains any allowed keyword, allowing dangerous H2 functions such as FILE_READ and CSVWRITE, plus CREATE ALIAS, to bypass the insufficient whitelist and execute side effects when RUNSCRIPT processes the file. This permits arbitrary file access. The demonstrated operating-system command execution chain writes attacker-controlled startup files to a user-site location and then triggers an application Python interpreter configured to load those startup files, resulting in command execution as the JVM service account. This issue is fixed in version 2.13.2.

- [https://github.com/Jonathan1010/CVE-2026-85714](https://github.com/Jonathan1010/CVE-2026-85714) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-85714.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-85714.svg)


## CVE-2026-85706
 GitLab has remediated an issue in GitLab CE/EE affecting all versions from 18.7 before 18.11.12, 19.0 before 19.0.9, 19.1 before 19.1.8, 19.2 before 19.2.6, and 19.3 before 19.3.2 that, under certain conditions, an unauthenticated user could have read arbitrary files from the GitLab server due to improper path confinement and missing authentication enforcement in the repository commits API.

- [https://github.com/Jonathan1010/CVE-2026-85706](https://github.com/Jonathan1010/CVE-2026-85706) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-85706.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-85706.svg)


## CVE-2026-85688
 TEN Framework 0.11.71 contains unauthenticated arbitrary file read and write vulnerabilities in the TMAN Designer file-content API endpoints. Attackers can submit POST and PUT requests to the /api/designer/v1/file-content endpoints to read arbitrary files or write malicious content to system paths, enabling code execution through authorized_keys, cron files, or executable graph files.

- [https://github.com/Jonathan1010/CVE-2026-85688](https://github.com/Jonathan1010/CVE-2026-85688) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-85688.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-85688.svg)


## CVE-2026-85595
 Traefik versions before v2.11.55 and versions v3.0.0 before v3.7.11 contain an authentication bypass vulnerability in the digestAuth middleware where unknown usernames receive an empty secret instead of rejection. Attackers can compute a valid digest response using the empty secret and arbitrary credentials to bypass authentication on any digestAuth-protected route without a valid username or password.

- [https://github.com/Jonathan1010/CVE-2026-85595](https://github.com/Jonathan1010/CVE-2026-85595) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-85595.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-85595.svg)


## CVE-2026-85097
 The Bricksforge plugin for WordPress is vulnerable to unauthenticated arbitrary file upload in versions up to, and including, 3.1.8.9. This is due to insufficient validation of the attacker-controlled URL field in the 'temporaryFileUploads' parameter during form submission. An unauthenticated attacker can first obtain a valid nonce via the bricksforge_regenerate_nonce AJAX endpoint, then upload a GIF/PHP polyglot file to the temporary upload directory where MIME type validation is correctly performed. Subsequently, the attacker can submit a form with a crafted 'temporaryFileUploads' parameter where the server-side file path points to the validated GIF file, but the attacker-controlled url field ends with a .php extension. This makes it possible for unauthenticated attackers to upload and execute arbitrary PHP code on the server.

- [https://github.com/Jonathan1010/CVE-2026-85097](https://github.com/Jonathan1010/CVE-2026-85097) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-85097.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-85097.svg)


## CVE-2026-85046
 Type confusion in V8 in Google Chrome prior to 152.0.7977.82 allowed a remote attacker to execute arbitrary code inside the sandbox via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/prince-unk/bluemoon-exploit-chain-research](https://github.com/prince-unk/bluemoon-exploit-chain-research) :  ![starts](https://img.shields.io/github/stars/prince-unk/bluemoon-exploit-chain-research.svg) ![forks](https://img.shields.io/github/forks/prince-unk/bluemoon-exploit-chain-research.svg)


## CVE-2026-84434
 The Gravity Forms plugin for WordPress is vulnerable to Arbitrary File Upload in all versions up to, and including, 3.1.0.4 via the upload_file function. This is due to a mismatch between the field validation pipeline and the file persistence pipeline, where hidden file upload fields bypass extension validation and a rejected file's intact upload state is later passed to upload_file() without re-validation. This makes it possible for unauthenticated attackers to upload files that may be executable, which makes remote code execution possible. Exploitation requires the targeted form to contain a File Upload field with its Visibility set to 'Hidden'; the vulnerability is reachable by unauthenticated attackers on any publicly accessible form meeting this condition.

- [https://github.com/Jonathan1010/CVE-2026-84434](https://github.com/Jonathan1010/CVE-2026-84434) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-84434.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-84434.svg)


## CVE-2026-83548
 A Pre-authentication SSRF vulnerability exists in the SMA1000 Appliance Work Place interface due to an unintended alternate access path. A remote unauthenticated attacker could potentially exploit this vulnerability to gain unauthorized access to sensitive functionality and perform unauthorized operations.

- [https://github.com/Jonathan1010/CVE-2026-83548](https://github.com/Jonathan1010/CVE-2026-83548) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-83548.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-83548.svg)


## CVE-2026-82456
 argocd-mcp 0.8.0 binds its HTTP transport to every network interface and accepts MCP sessions without requiring caller credentials when ARGOCD_API_TOKEN is configured. Attackers who can reach the listener can invoke the full tool surface using the operator's stored token to create applications, request syncs, and modify Argo CD resources.

- [https://github.com/Jonathan1010/CVE-2026-82456](https://github.com/Jonathan1010/CVE-2026-82456) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-82456.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-82456.svg)


## CVE-2026-82329
 JFrog Artifactory contains an authentication weakness that, under default configuration, may allow an unauthenticated attacker with network access to obtain administrative privileges.

- [https://github.com/Jonathan1010/CVE-2026-82329](https://github.com/Jonathan1010/CVE-2026-82329) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-82329.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-82329.svg)


## CVE-2026-82222
This issue affects GiveWP: from n/a through 4.16.7.1.

- [https://github.com/Jonathan1010/CVE-2026-82222](https://github.com/Jonathan1010/CVE-2026-82222) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-82222.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-82222.svg)


## CVE-2026-82078
 An unsafe dynamic class loading vulnerability exists in the database connection utilities of PaperCut MF and PaperCut NG. The application instantiates database driver classes based on configurable driver names without validating against an allowlist of approved drivers. If an attacker can manipulate system configuration parameters, this enables the execution of arbitrary Java bytecode residing on the application classpath under the security context of the PaperCut server process.

- [https://github.com/pap4yo/papercut-RCE-2026](https://github.com/pap4yo/papercut-RCE-2026) :  ![starts](https://img.shields.io/github/stars/pap4yo/papercut-RCE-2026.svg) ![forks](https://img.shields.io/github/forks/pap4yo/papercut-RCE-2026.svg)


## CVE-2026-81578
 An improper access control vulnerability exists in the web management interface of PaperCut MF and PaperCut NG. Under specific conditions, unauthenticated remote requests targeting administrative functions can trigger backend actions prior to the  completion of access validation checks. This allows an unauthenticated remote attacker to modify certain system configurations.

- [https://github.com/Jonathan1010/CVE-2026-81578](https://github.com/Jonathan1010/CVE-2026-81578) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-81578.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-81578.svg)
- [https://github.com/pap4yo/papercut-RCE-2026](https://github.com/pap4yo/papercut-RCE-2026) :  ![starts](https://img.shields.io/github/stars/pap4yo/papercut-RCE-2026.svg) ![forks](https://img.shields.io/github/forks/pap4yo/papercut-RCE-2026.svg)


## CVE-2026-80462
 A vulnerability in the Chef Automate API gateway and identity validation path may allow an unauthenticated actor to gain elevated access to protected Chef Automate functionality under specific conditions.

- [https://github.com/Jonathan1010/CVE-2026-80462](https://github.com/Jonathan1010/CVE-2026-80462) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-80462.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-80462.svg)


## CVE-2026-77806
 SPIP before 4.4.21 allows unauthenticated remote attackers to execute arbitrary code, as exploited in the wild in August 2026. This is related to code injection via an X-Spip-Filtre HTTP request header that is mishandled by analyse_resultat_skel.

- [https://github.com/Jonathan1010/CVE-2026-77806](https://github.com/Jonathan1010/CVE-2026-77806) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-77806.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-77806.svg)


## CVE-2026-77367
 Daptin is a GraphQL/JSON-API headless CMS. Prior to 0.12.30, the generic GET /api/{entity} list endpoint accepts attacker-controlled sort values in PaginatedFindAllWithoutFilters in server/resource/resource_findallpaginated.go without validating the requested column against the table schema. The code uses those values for SELECT and ORDER BY identifier construction, so an embedded identifier quote can terminate the quoted identifier and make the remainder parse as SQL, allowing an unauthenticated attacker to extract unauthorized table data through blind or error-based behavior or repeatedly trigger query failures. This issue is fixed in version 0.12.30.

- [https://github.com/Jonathan1010/CVE-2026-77367](https://github.com/Jonathan1010/CVE-2026-77367) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-77367.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-77367.svg)


## CVE-2026-76904
 GeoTools is an open source Java library that provides tools for geospatial data. Starting in version 30.5 and prior to versions 33.6, 34.5, and 33.6, an SQL Injection Vulnerability is present when executing OGC Filters with PostGIS DataStore implementation: `jsonArrayContains` function; Requires PostGIS 12 or greater with a String or JSON field. For PostGIS 12 and greater `jsonArrayContains(column, pointer, value)` function writes `value` into generated SQL without escaping. Patches are available in versions 33.6, 34.5, and 33.6. No known workaround is available. To limit scope of SQL Injection the PostGIS connection pool should be configured with limited rights.

- [https://github.com/Jonathan1010/CVE-2026-76904](https://github.com/Jonathan1010/CVE-2026-76904) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-76904.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-76904.svg)


## CVE-2026-76460
This vulnerability is due to insufficient authentication control on an API endpoint. An attacker could exploit this vulnerability by sending a crafted request to an affected API endpoint. A successful exploit could allow the attacker to gain unauthorized access to the affected device by bypassing the web-based management interface.

- [https://github.com/Jonathan1010/CVE-2026-76460](https://github.com/Jonathan1010/CVE-2026-76460) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-76460.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-76460.svg)


## CVE-2026-76268
Splunk Enterprise versions 10.0.x and 9.4.x are not affected.

- [https://github.com/Jonathan1010/CVE-2026-76268](https://github.com/Jonathan1010/CVE-2026-76268) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-76268.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-76268.svg)


## CVE-2026-75650
 Adobe Commerce is affected by an Improper Neutralization of Special Elements Used in a Template Engine vulnerability that could result in arbitrary code execution in the context of the current user. An attacker could exploit this vulnerability to execute arbitrary code. Exploitation of this issue does not require user interaction. Scope is changed.

- [https://github.com/Jonathan1010/CVE-2026-75650](https://github.com/Jonathan1010/CVE-2026-75650) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-75650.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-75650.svg)


## CVE-2026-75128
 Langchain-Chatchat through 0.3.1.3 exposes a POST /tools/call API endpoint that invokes any registered tool by name without authentication, leaving the always-registered shell tool callable. Remote attackers can send a single request naming the shell tool to execute arbitrary OS commands as the server user (root in the shipped Docker image).

- [https://github.com/Jonathan1010/CVE-2026-75128](https://github.com/Jonathan1010/CVE-2026-75128) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-75128.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-75128.svg)


## CVE-2026-73969
 AnsibleForms is a self-hosted web application that turns automation into self-service forms. Prior to 6.2.1, AnsibleForms uses a public hard-coded fallback JWT signing secret from server/config/auth.config.js when ACCESS_TOKEN_SECRET is unset. An unauthenticated attacker can sign a self-contained token with privileged claims because server/src/auth/auth_jwt.js verifies the signature without reloading the user from the database, and server/src/lib/middleware.js trusts the token's roles and options for authorization. A forged token can therefore be accepted as an administrator session, resulting in authentication bypass and full privileged API access. This issue is fixed in version 6.2.1.

- [https://github.com/Jonathan1010/CVE-2026-73969](https://github.com/Jonathan1010/CVE-2026-73969) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-73969.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-73969.svg)


## CVE-2026-73665
 FreePBX is an open source IP PBX. Prior to 17.0.9, the UCP Node server on ports 8001 and 8003 uses io.use(checkAuth) in node/lib/server.js, but Socket.IO version 4 applies that middleware only to the default namespace. An unauthenticated client can connect to custom namespaces that do not consistently invoke checkAuth in node/lib/auth.js and send crafted event values containing carriage-return or newline characters through the Asterisk Manager Interface action path patched by node/lib/asterisk-manager-patch.js, allowing arbitrary commands to execute as the asterisk service user. This issue is fixed in version 17.0.9.

- [https://github.com/Jonathan1010/CVE-2026-73665](https://github.com/Jonathan1010/CVE-2026-73665) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-73665.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-73665.svg)


## CVE-2026-73034
 DB-GPT v0.8.1 contains an unauthenticated path traversal vulnerability that allows remote attackers to write arbitrary files to any location on the server by injecting directory traversal sequences into the user_id HTTP header of the Python file-upload endpoint. Attackers can send a crafted multipart upload request with a traversal-poisoned user_id header to escape the intended upload directory and write attacker-controlled content to locations such as Python startup hooks, cron directories, or agent scripts, resulting in remote code execution.

- [https://github.com/Jonathan1010/CVE-2026-73034](https://github.com/Jonathan1010/CVE-2026-73034) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-73034.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-73034.svg)


## CVE-2026-72898
 Metabase allows a remote, unauthenticated attacker to inject arbitrary SQL via the '/reset_password' database endpoint and gain administrator access to the connected Metabase instance.

- [https://github.com/Jonathan1010/CVE-2026-72898](https://github.com/Jonathan1010/CVE-2026-72898) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-72898.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-72898.svg)


## CVE-2026-72867
 Dokploy is a free, self-hostable Platform as a Service (PaaS). From 0.29.3 until 0.29.13, the incomplete fix for CVE-2026-45628 leaves packages/server/src/db/schema/compose.ts branch fields without server-side validation, allowing a direct compose.update request to store a malicious customGitBranch, branch, gitlabBranch, bitbucketBranch, or giteaBranch. A low-privileged authenticated user can trigger compose.deploy, which passes the stored branch to shell-based Git clone commands in packages/server/src/utils/providers/git.ts, github.ts, gitlab.ts, bitbucket.ts, and gitea.ts, resulting in arbitrary host command execution. This issue is fixed in version 0.29.13.

- [https://github.com/Jonathan1010/CVE-2026-72867](https://github.com/Jonathan1010/CVE-2026-72867) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-72867.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-72867.svg)


## CVE-2026-72529
 A remote unauthorized attacker with network access via port 4307/TCP to the TrueConf server versions 5.3.X to 5.3.9, 5.4.X to 5.4.9, 5.5.X to 5.5.5, and earlier could execute an arbitrary script by calling an undocumented function.

- [https://github.com/Jonathan1010/CVE-2026-72529](https://github.com/Jonathan1010/CVE-2026-72529) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-72529.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-72529.svg)


## CVE-2026-71851
 crypto-js is a JavaScript library of crypto standards. Versions of crypto-js prior to 4.0.0 generate randomness in CryptoJS.lib.WordArray.random() using a custom variation of the Multiply-With-Carry pseudorandom number generator, seeded from Math.random(), instead of a cryptographically secure source. This generator was introduced in version 3.1.2-4 and remained present in nearly every 3.x release. Nominal requests for 128 or 256 bits of entropy through this function produce effective search spaces of approximately 2 to the 39th and 2 to the 47th possibilities, small enough to enumerate on commodity hardware. Downstream wallet applications that used CryptoJS.lib.WordArray.random() as the entropy source for BIP39 recovery phrases are affected, and an attacker who enumerates the reduced output space can recover the resulting private keys and control the associated funds. This issue is fixed in version 4.0.0.

- [https://github.com/nftboy07/illbloom-hunt](https://github.com/nftboy07/illbloom-hunt) :  ![starts](https://img.shields.io/github/stars/nftboy07/illbloom-hunt.svg) ![forks](https://img.shields.io/github/forks/nftboy07/illbloom-hunt.svg)


## CVE-2026-69251
 Flowise is a drag & drop user interface to build a customized large language model flow. Prior to 3.1.3, Flowise record manager and agent memory nodes allowed users to set arbitrary TypeORM DataSource options through the additionalConfig input in packages/components/nodes/recordmanager/MySQLRecordManager/MySQLrecordManager.ts, packages/components/nodes/recordmanager/PostgresRecordManager/PostgresRecordManager.ts, packages/components/nodes/recordmanager/SQLiteRecordManager/SQLiteRecordManager.ts, packages/components/nodes/memory/AgentMemory/MySQLAgentMemory/MySQLAgentMemory.ts, and packages/components/nodes/memory/AgentMemory/AgentMemory.ts. TypeORM DataSource options such as entities, subscribers, and migrations can load local JavaScript files, allowing an authenticated user to execute arbitrary code on the server by uploading a JavaScript payload and referencing it from additionalConfig.entities. This issue is fixed in version 3.1.3.

- [https://github.com/Jonathan1010/CVE-2026-69251](https://github.com/Jonathan1010/CVE-2026-69251) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-69251.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-69251.svg)


## CVE-2026-69085
 SiYuan before v3.7.3 contains a SQL injection vulnerability in the /api/filetree/searchDocs endpoint, where the caller-supplied keyword parameter is concatenated directly into SQL statements with no escaping or parameter binding. The endpoint is reachable by a publish RoleReader token, or unauthenticated when publish mode is enabled with Publish.Auth.Enable set to false. Because the statement executes on a read-write SQLite handle via a driver that supports stacked (semicolon-separated) statements, an attacker can read and modify database content across all cleartext (non-encrypted) notebooks on the instance.

- [https://github.com/Jonathan1010/CVE-2026-69085](https://github.com/Jonathan1010/CVE-2026-69085) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-69085.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-69085.svg)


## CVE-2026-69083
 SiYuan versions before v3.7.3 contain SQL injection vulnerabilities in the fullTextSearchAssetContent endpoint reachable by unauthenticated users and publish RoleReader tokens. Attackers can execute arbitrary SQL on the read-write asset-content database via unescaped method parameters and REGEXP clauses to read, modify, or delete cross-notebook data.

- [https://github.com/Jonathan1010/CVE-2026-69083](https://github.com/Jonathan1010/CVE-2026-69083) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-69083.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-69083.svg)


## CVE-2026-68548
 Algernon is a small self-contained pure-Go web server. Prior to version 1.17.10, Algernon's URL-prefix authorization gate matches its protected prefixes (/admin, /repo, /data) with case-sensitive strings.HasPrefix, while the exact same raw req.URL.Path is later resolved against the filesystem. On case-insensitive filesystems (Windows NTFS — always; macOS APFS/HFS+ — default), a request for /Admin/secret.lua evades every protected-prefix check, falls through to the public-prefix accept branch, and then resolves on disk to admin/secret.lua. The result is an unauthenticated bypass of the /admin, /repo, and /data authorization boundary, enabling read (and, for Lua files, execution) of protected content. The permission system is active in the default configuration. This issue has been patched in version 1.17.10.

- [https://github.com/googlesky/CVE-2026-68548](https://github.com/googlesky/CVE-2026-68548) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-68548.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-68548.svg)


## CVE-2026-67208
 Juggle through 1.6.0 contains a remote code execution vulnerability that allows unauthenticated remote attackers to execute arbitrary OS commands by connecting to the exposed H2 database web console using default shipped credentials. Attackers can access the unprotected /h2-console endpoint, authenticate with default credentials, and leverage the H2 CREATE ALIAS Runtime.exec() technique to execute arbitrary commands, resulting in root-level code execution when running the stock Docker image.

- [https://github.com/Jonathan1010/CVE-2026-67208](https://github.com/Jonathan1010/CVE-2026-67208) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-67208.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-67208.svg)


## CVE-2026-65761
 Joomla Extension - joomshaper.com - Unauthenticated SQL injection in Easy Store extension 1.0.0-2.0.1 - Improper validation of order parameters lead to an unauthenticated SQL injection in easystore, allowing full DB read access including credentials and sessions.

- [https://github.com/Jonathan1010/CVE-2026-65761](https://github.com/Jonathan1010/CVE-2026-65761) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-65761.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-65761.svg)


## CVE-2026-63077
 In JetBrains TeamCity before 2026.1.3, 2025.11.7 unauthenticated remote code execution was possible via the agent polling protocol

- [https://github.com/Jonathan1010/CVE-2026-63077](https://github.com/Jonathan1010/CVE-2026-63077) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-63077.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-63077.svg)


## CVE-2026-63030
 WordPress 6.9.x before 6.9.5 and 7.0.x before 7.0.2 is affected by a REST API batch endpoint route confusion issue which, combined with the author__not_in WP_Query SQL Injection (CVE-2026-60137), could allow an attacker to perform SQL Injection and achieve Remote Code Execution.

- [https://github.com/Jonathan1010/CVE-2026-63030](https://github.com/Jonathan1010/CVE-2026-63030) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-63030.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-63030.svg)


## CVE-2026-62032
 Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion') vulnerability in Designinvento DirectoryPress directorypress allows PHP Local File Inclusion.This issue affects DirectoryPress: from n/a through 3.6.27.

- [https://github.com/Jonathan1010/CVE-2026-62032](https://github.com/Jonathan1010/CVE-2026-62032) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-62032.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-62032.svg)


## CVE-2026-61740
 LightRAG provides simple and fast retrieval-augmented generation. Prior to 1.5.4, when LightRAG is deployed with LIGHTRAG_API_KEY set but AUTH_ACCOUNTS unset, X-API-Key protection can be bypassed because lightrag/api/auth.py falls back to a hardcoded DEFAULT_TOKEN_SECRET, /auth-status and /login can mint guest JWTs, and combined_dependency in lightrag/api/utils_api.py accepts a valid guest token before checking the API key. A remote unauthenticated attacker can call endpoints guarded by combined_auth, including document read, upload, deletion, graph mutation, and query endpoints. This vulnerability is fixed in 1.5.4.

- [https://github.com/Jonathan1010/CVE-2026-61740](https://github.com/Jonathan1010/CVE-2026-61740) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-61740.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-61740.svg)


## CVE-2026-61560
 `@zereight/mcp-gitlab` is a Model Context Protocol server for GitLab. Prior to version 2.1.27, the SSE transport mode (`SSE=true`) exposes all MCP tools without any authentication. The `upload_markdown` tool reads arbitrary files from the server's local filesystem via an unsanitized `file_path` parameter and uploads them to a GitLab project. Combined, any unauthenticated network-reachable attacker can read `/proc/self/environ` to steal the server's `GITLAB_PERSONAL_ACCESS_TOKEN` and achieve full GitLab account takeover. This is the default configuration for Docker deployments. Version 2.1.27 contains a patch.

- [https://github.com/Jonathan1010/CVE-2026-61560](https://github.com/Jonathan1010/CVE-2026-61560) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-61560.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-61560.svg)


## CVE-2026-61511
 vBulletin 5.x through 5.7.5 and 6.x through 6.2.1 contains an eval injection vulnerability in the vB5_Template_Runtime::runMaths() method within the template runtime that allows unauthenticated remote attackers to execute arbitrary PHP code by supplying crafted input through the pagenav[pagenumber] parameter. Attackers can exploit the insufficiently restrictive regex filter by using phpfuck-style encoding with permitted characters to inject and execute arbitrary PHP code via the unauthenticated ajax/render template route without any authentication.

- [https://github.com/Jonathan1010/CVE-2026-61511](https://github.com/Jonathan1010/CVE-2026-61511) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-61511.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-61511.svg)


## CVE-2026-61500
 Rejetto HFS 3.0.0 through 3.2.0 derives its session-cookie signing key from the non-cryptographic Math.random() generator and discloses outputs of the same generator to unauthenticated clients during login. A remote attacker can collect a small number of login responses, reconstruct the generator's state, recover the signing key, and forge a valid administrator session cookie, leading to full administrative access and remote code execution via the server_code configuration feature.

- [https://github.com/Jonathan1010/CVE-2026-61500](https://github.com/Jonathan1010/CVE-2026-61500) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-61500.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-61500.svg)


## CVE-2026-60004
 Gitea before 1.27.1 allows remote code execution via the diffpatch API through Git hook installation.

- [https://github.com/Jonathan1010/CVE-2026-60004](https://github.com/Jonathan1010/CVE-2026-60004) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-60004.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-60004.svg)


## CVE-2026-59774
 Gitea's Org-mode markup renderer processes INCLUDE directives supplied to the repository markup endpoint without preventing access to server-side files. An unauthenticated attacker can use a suitable public repository to read files accessible to the Gitea service account. If the disclosed files include app.ini and its INTERNAL_TOKEN, the attacker can chain the disclosure with internal logger access to modify a Git hook and execute commands as the Gitea service account.

- [https://github.com/Jonathan1010/CVE-2026-59774](https://github.com/Jonathan1010/CVE-2026-59774) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-59774.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-59774.svg)


## CVE-2026-59726
 Ruflo is an agent meta-harness for Claude Code and Codex. Prior to 3.16.3, ruflo's default docker-compose deployment exposed the MCP bridge POST /mcp and POST /mcp/:group endpoints without authentication, allowing an unauthenticated network attacker to invoke tools/call to terminal_execute, obtain a shell in the bridge container, read provider API keys, and poison AgentDB learning-store patterns. This issue is fixed in version 3.16.3.

- [https://github.com/Jonathan1010/CVE-2026-59726](https://github.com/Jonathan1010/CVE-2026-59726) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-59726.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-59726.svg)


## CVE-2026-59707
 LocalAI contains an unauthenticated server-side request forgery vulnerability in the POST /models/apply endpoint that allows attackers to fetch arbitrary internal URLs. The endpoint passes unsanitized gallery URL fields directly to gallery.GetGalleryConfigFromURLWithContext without proper validation, enabling attackers to force the server to issue HTTP GET requests to private and loopback ranges with partial response content leaked through error messages.

- [https://github.com/Jonathan1010/CVE-2026-59707](https://github.com/Jonathan1010/CVE-2026-59707) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-59707.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-59707.svg)


## CVE-2026-59509
 An unauthenticated improper input validation vulnerability in the POST /fetch_cve_data endpoint in cve-search. A remote attacker can manipulate request parameters controlling the MongoDB collection, projected fields, and regular-expression filters to read arbitrary application MongoDB collections. This can expose administrative usernames and password hashes from the mgmt_users collection, enabling offline password cracking and potential administrative account compromise.

- [https://github.com/Jonathan1010/CVE-2026-59509](https://github.com/Jonathan1010/CVE-2026-59509) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-59509.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-59509.svg)


## CVE-2026-59310
 VMware vCenter contains a directory traversal vulnerability in the Syslog server. A malicious actor with network access to vCenter may exploit this issue to execute arbitrary code.

- [https://github.com/Jonathan1010/CVE-2026-59310](https://github.com/Jonathan1010/CVE-2026-59310) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-59310.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-59310.svg)


## CVE-2026-58644
 Deserialization of untrusted data in Microsoft Office SharePoint allows an unauthorized attacker to execute code over a network.

- [https://github.com/Jonathan1010/CVE-2026-58644](https://github.com/Jonathan1010/CVE-2026-58644) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-58644.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-58644.svg)


## CVE-2026-58455
 Dockwatch through 0.6.567 contains an unauthenticated OS command injection vulnerability that allows remote attackers to execute arbitrary shell commands by exploiting a missing exit() after an authentication redirect in loader.php combined with unsanitized input passed to shell_exec() in ajax/compose.php. Attackers can seed the required session flag through the incomplete auth check, then inject arbitrary commands via the composePath POST parameter in the composePull action to achieve full host compromise, facilitated by the standard deployment mounting of the Docker socket.

- [https://github.com/Jonathan1010/CVE-2026-58455](https://github.com/Jonathan1010/CVE-2026-58455) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-58455.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-58455.svg)


## CVE-2026-58400
`java.lang.Runtime.exec()` or `java.lang.ProcessBuilder` directly, achieving arbitrary command execution as the GeoNetwork process user. A user with sufficient privileges to upload a formatter can deliver a `.xsl` file containing Java extension call that execute arbitrary OS commands with the privileges of the GeoNetwork process. The issue is patched in GeoNetwork versions 4.4.12 and 4.2.17.

- [https://github.com/Jonathan1010/CVE-2026-58400](https://github.com/Jonathan1010/CVE-2026-58400) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-58400.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-58400.svg)


## CVE-2026-58138
 Orkes Conductor 3.21.21 before 3.30.2 contains an unauthenticated remote code execution vulnerability that allows remote attackers to execute arbitrary OS commands by submitting inline workflow definitions containing malicious JavaScript or Python expressions to the workflow API endpoint prior to authentication. Attackers can exploit unsandboxed GraalVM evaluators configured with HostAccess.ALL or allowAllAccess(true) through INLINE, LAMBDA, DO_WHILE, and SWITCH task types to invoke arbitrary system commands via Java reflection or direct subprocess calls.

- [https://github.com/Jonathan1010/CVE-2026-58138](https://github.com/Jonathan1010/CVE-2026-58138) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-58138.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-58138.svg)


## CVE-2026-58123
 Hermes WebUI before 0.51.788 contains an unauthenticated remote code execution vulnerability that allows remote attackers to execute arbitrary shell commands by accessing the embedded terminal API endpoints without credentials. Attackers can create a session, attach a PTY shell, and write arbitrary commands through the terminal input endpoint to achieve full command execution as the server process user via four sequential unauthenticated HTTP requests.

- [https://github.com/Jonathan1010/CVE-2026-58123](https://github.com/Jonathan1010/CVE-2026-58123) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-58123.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-58123.svg)


## CVE-2026-57827
 Joomla Extension - rsjoomla.com - Unauthenticated file upload in RSFiles component  1.17.12 - The Joomla extension RSFiles is vulnerable to an unauthenticated arbitrary file upload that allows uploading executable files and leads to full RCE.

- [https://github.com/Jonathan1010/CVE-2026-57827](https://github.com/Jonathan1010/CVE-2026-57827) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-57827.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-57827.svg)


## CVE-2026-56291
 Joomla Extension - balbooa.com - Unauthenticated file upload in Balbooa Forms extension  2.4.1 - The Joomla extension Balbooa Forms is vulnerable to an unauthenticated arbitrary file upload that allows uploading executable files and leads to full RCE.

- [https://github.com/Jonathan1010/CVE-2026-56291](https://github.com/Jonathan1010/CVE-2026-56291) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-56291.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-56291.svg)


## CVE-2026-56290
 Joomla Extension - joomlack.fr - Unauthenticated file upload in Page Builder CK extension  3.6.0 - The Joomla extension Page Builder CK is vulnerable to an unauthenticated arbitrary file upload that allows uploading executable files and leads to full RCE.

- [https://github.com/Jonathan1010/CVE-2026-56290](https://github.com/Jonathan1010/CVE-2026-56290) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-56290.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-56290.svg)


## CVE-2026-56265
 Crawl4AI before 0.8.7 contains an authentication bypass vulnerability due to a hardcoded default JWT signing key in the Docker API server. Attackers who know the default key can forge valid authentication tokens for any user, bypassing authentication and gaining full access to protected functionality.

- [https://github.com/Jonathan1010/CVE-2026-56265](https://github.com/Jonathan1010/CVE-2026-56265) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-56265.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-56265.svg)


## CVE-2026-56164
 Missing authentication for critical function in Microsoft Office SharePoint allows an unauthorized attacker to elevate privileges over a network.

- [https://github.com/Jonathan1010/CVE-2026-56164](https://github.com/Jonathan1010/CVE-2026-56164) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-56164.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-56164.svg)


## CVE-2026-56070
 Unauthenticated SQL Injection in Advance Product Search = 1.4.4 versions.

- [https://github.com/Jonathan1010/CVE-2026-56070](https://github.com/Jonathan1010/CVE-2026-56070) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-56070.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-56070.svg)


## CVE-2026-56062
 Unauthenticated SQL Injection in Quotes llama = 3.1.5 versions.

- [https://github.com/Jonathan1010/CVE-2026-56062](https://github.com/Jonathan1010/CVE-2026-56062) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-56062.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-56062.svg)


## CVE-2026-55040
 Weak authentication in Microsoft Office SharePoint allows an unauthorized attacker to bypass a security feature over a network.

- [https://github.com/Jonathan1010/CVE-2026-55040](https://github.com/Jonathan1010/CVE-2026-55040) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-55040.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-55040.svg)


## CVE-2026-54836
This issue affects YMC Filter: from n/a through 3.11.5.

- [https://github.com/Jonathan1010/CVE-2026-54836](https://github.com/Jonathan1010/CVE-2026-54836) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-54836.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-54836.svg)


## CVE-2026-54617
 GravitLauncher is an open-source Minecraft launcher based on sashok724's v3. Prior to 5.7.12, an unauthenticated remote actor can send a raw HTTP request target without a leading slash to the default LaunchServer file server on port 9274. FileServerHandler.channelRead0 in components/launchserver/src/main/java/pro/gravit/launchserver/socket/handlers/fileserver/FileServerHandler.java strips the first request-target character and resolves the remaining path against updatesDir without re-normalizing and verifying containment. This leaves parent-directory components in a no-leading-slash request and allows reading any file accessible to the LaunchServer process, including .keys/ecdsa_id, .keys/legacySalt, and LaunchServer.json. Disclosure of those files can expose signing keys, refresh-token material, and database credentials, enabling forged administrative access tokens and full authentication bypass. A normalizing L7 proxy may block the primary request form, but direct exposure and L4/TCP proxies remain affected, and netty.fileServerEnabled is enabled by default. This issue is fixed in 5.7.12.

- [https://github.com/Jonathan1010/CVE-2026-54617](https://github.com/Jonathan1010/CVE-2026-54617) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-54617.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-54617.svg)


## CVE-2026-54419
 claudiopizzillo PIAF-HMS (PBX-In-A-Flash Hotel Management System; no released versions, latest commit 389d2633441b65ced1c104212cd62be2bfca21e5) contains multiple unauthenticated SQL injection vulnerabilities. The application has no authentication mechanism and passes user-supplied HTTP parameters directly into deprecated mysql_query calls via string concatenation, without sanitization, escaping, or parameterization.

- [https://github.com/Jonathan1010/CVE-2026-54419](https://github.com/Jonathan1010/CVE-2026-54419) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-54419.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-54419.svg)


## CVE-2026-53998
 Phoenix is an AI observability and evaluation platform. From 13.0.0 until 15.7.0, the applyChatTemplate GraphQL query passed attacker-controlled F-string templates to FStringTemplateFormatter._format, while DotDict.__getattr__ did not prevent traversal through Python private attributes. A crafted field could traverse object internals such as __class__, __init__, and __globals__ to read process environment variables and internal module state. The endpoint is unauthenticated on default installations, and any account can reach it when authentication is enabled. Exposure of PHOENIX_SECRET can allow administrative session-token forgery and decryption of credentials protected by keys derived from that secret. This issue is fixed in version 15.7.0.

- [https://github.com/Jonathan1010/CVE-2026-53998](https://github.com/Jonathan1010/CVE-2026-53998) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-53998.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-53998.svg)


## CVE-2026-53787
 Amasty Order Attributes for Magento 2 before version 4.0.0 contains an unauthenticated arbitrary file upload vulnerability that allows unauthenticated attackers to write arbitrary files to the store's media directory by submitting files of any type or name to the upload endpoint without authentication, session validation, or cart context. Attackers can upload PHP files to achieve remote code execution on servers where the media directory permits PHP execution, or alternatively enable malware hosting, stored cross-site scripting via HTML or SVG uploads, and path traversal to write files outside the intended upload directory.

- [https://github.com/Jonathan1010/CVE-2026-53787](https://github.com/Jonathan1010/CVE-2026-53787) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-53787.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-53787.svg)


## CVE-2026-53753
 Crawl4AI is an open-source LLM friendly web crawler & scraper. Prior to 0.8.7, the _safe_eval_expression() function in the computed fields feature uses an AST validator that only blocks attributes starting with underscore. Python generator and frame object attributes (gi_frame, f_back, f_builtins) do NOT start with underscore, enabling a complete sandbox escape to achieve arbitrary code execution. The attack requires no authentication (JWT disabled by default) and is triggered via POST /crawl with a crafted extraction schema. This vulnerability is fixed in 0.8.7.

- [https://github.com/Jonathan1010/CVE-2026-53753](https://github.com/Jonathan1010/CVE-2026-53753) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-53753.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-53753.svg)


## CVE-2026-53576
 Kestra is an open-source, event-driven orchestration platform. Prior to 1.0.45 and 1.3.21, the authentication filter for the REST API (@Filter("/api/v1/**")) treats any request whose path ends in /configs as the public instance-config endpoint and forwards it without a credential check. kestra addresses its resources by URL path segments that the caller chooses (/api/v1/{tenant}/flows/{namespace}, /api/v1/{tenant}/executions/{namespace}/{id}, /api/v1/{tenant}/namespaces/{namespace}/kv/{key}). An anonymous caller picks the literal configs as the final segment, and the request bypasses Basic-Auth entirely. Because the bypass reaches the flow-create and execution-trigger routes, an unauthenticated caller creates a flow containing a Shell or Process task and runs it. The task executes as root inside the kestra container. The official docker-compose.yml mounts /var/run/docker.sock, so root in the container reaches the host Docker daemon. This vulnerability is fixed in 1.0.45 and 1.3.21.

- [https://github.com/Jonathan1010/CVE-2026-53576](https://github.com/Jonathan1010/CVE-2026-53576) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-53576.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-53576.svg)


## CVE-2026-53519
 Nezha Monitoring is a self-hostable, lightweight, servers and websites monitoring and O&M tool. Prior to version 2.0.13, fallbackToFrontend in the dashboard's NoRoute handler treats any URL whose raw string starts with /dashboard as an admin-frontend asset request. The check uses strings.HasPrefix, not a path-segment match, so the input /dashboard../data/config.yaml is accepted; strings.TrimPrefix leaves ../data/config.yaml; and path.Join("admin-dist", "../data/config.yaml") normalizes to data/config.yaml — which os.Stat finds and http.ServeFile returns. No authentication required. This issue has been patched in version 2.0.13.

- [https://github.com/Jonathan1010/CVE-2026-53519](https://github.com/Jonathan1010/CVE-2026-53519) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-53519.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-53519.svg)


## CVE-2026-53362
case, remove the MSG_SPLICE_PAGES exception from the negative copy check.

- [https://github.com/fax77829yz/CVE-2026-53362_ipv6_frag_escape](https://github.com/fax77829yz/CVE-2026-53362_ipv6_frag_escape) :  ![starts](https://img.shields.io/github/stars/fax77829yz/CVE-2026-53362_ipv6_frag_escape.svg) ![forks](https://img.shields.io/github/forks/fax77829yz/CVE-2026-53362_ipv6_frag_escape.svg)


## CVE-2026-49094
 Uncontrolled Resource Consumption (CWE-400) in Kibana can lead to denial of service via Excessive Allocation (CAPEC-130). An authenticated user with viewer-level access can submit a request containing an oversized input value to an analytics collections management endpoint. Kibana will consume excessive CPU and memory resources while processing the request. This results in Kibana becoming unavailable to all users until the service is manually recovered.

- [https://github.com/SangSenimanWartefak/CVE-2026-490949](https://github.com/SangSenimanWartefak/CVE-2026-490949) :  ![starts](https://img.shields.io/github/stars/SangSenimanWartefak/CVE-2026-490949.svg) ![forks](https://img.shields.io/github/forks/SangSenimanWartefak/CVE-2026-490949.svg)


## CVE-2026-45051
 Open Access Management (OpenAM) is an access management solution. Prior to 16.1.1, WebAuthnAuthentication loads a serialized AuthenticatorImpl object graph from the configured userAttribute through loadAuthenticators without an ObjectInputFilter. Exploitation requires the WebAuthn flow to be reachable and an attacker to have previously written controlled data to that attribute through delegated administration, provisioning, directory access, legacy REST self-registration, or unsafe configuration. When those non-default conditions hold, the data is deserialized before assertion verification and can execute a classpath gadget in the application server process. This issue is fixed in version 16.1.1.

- [https://github.com/googlesky/CVE-2026-45051](https://github.com/googlesky/CVE-2026-45051) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-45051.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-45051.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/ak47king/ghostlock](https://github.com/ak47king/ghostlock) :  ![starts](https://img.shields.io/github/stars/ak47king/ghostlock.svg) ![forks](https://img.shields.io/github/forks/ak47king/ghostlock.svg)


## CVE-2026-42897
 Improper neutralization of input during web page generation ('cross-site scripting') in Microsoft Exchange Server allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/dinosn/CVE-2026-42897](https://github.com/dinosn/CVE-2026-42897) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-42897.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-42897.svg)
- [https://github.com/AmesianX/CVE-2026-145693-poc](https://github.com/AmesianX/CVE-2026-145693-poc) :  ![starts](https://img.shields.io/github/stars/AmesianX/CVE-2026-145693-poc.svg) ![forks](https://img.shields.io/github/forks/AmesianX/CVE-2026-145693-poc.svg)


## CVE-2026-35418
 Use after free in Windows Cloud Files Mini Filter Driver allows an authorized attacker to elevate privileges locally.

- [https://github.com/0xUnd3adBeef/CVE-2026-35418-rePOC](https://github.com/0xUnd3adBeef/CVE-2026-35418-rePOC) :  ![starts](https://img.shields.io/github/stars/0xUnd3adBeef/CVE-2026-35418-rePOC.svg) ![forks](https://img.shields.io/github/forks/0xUnd3adBeef/CVE-2026-35418-rePOC.svg)


## CVE-2026-29116
resulting in a denial of service.

- [https://github.com/bigbodytonka22282/CVE-2026-29116](https://github.com/bigbodytonka22282/CVE-2026-29116) :  ![starts](https://img.shields.io/github/stars/bigbodytonka22282/CVE-2026-29116.svg) ![forks](https://img.shields.io/github/forks/bigbodytonka22282/CVE-2026-29116.svg)


## CVE-2026-29115
 A vulnerability has been found in some Dahua products could allow an authenticated remote attacker to send a specially crafted packet, triggering an exception that causes the system to reboot unexpectedly, resulting in a denial of service.

- [https://github.com/bigbodytonka22282/CVE-2026-29115](https://github.com/bigbodytonka22282/CVE-2026-29115) :  ![starts](https://img.shields.io/github/stars/bigbodytonka22282/CVE-2026-29115.svg) ![forks](https://img.shields.io/github/forks/bigbodytonka22282/CVE-2026-29115.svg)


## CVE-2026-29114
trusted by those clients and undermine the certificate trust chain.

- [https://github.com/bigbodytonka22282/CVE-2026-29114](https://github.com/bigbodytonka22282/CVE-2026-29114) :  ![starts](https://img.shields.io/github/stars/bigbodytonka22282/CVE-2026-29114.svg) ![forks](https://img.shields.io/github/forks/bigbodytonka22282/CVE-2026-29114.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/anldori/CVE-2026-109618](https://github.com/anldori/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/anldori/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/anldori/CVE-2026-109618.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/a23bc/ALI-AN00-cve-2026-43499](https://github.com/a23bc/ALI-AN00-cve-2026-43499) :  ![starts](https://img.shields.io/github/stars/a23bc/ALI-AN00-cve-2026-43499.svg) ![forks](https://img.shields.io/github/forks/a23bc/ALI-AN00-cve-2026-43499.svg)


## CVE-2026-3770
 A flaw has been found in SourceCodester Computer Laboratory Management System 1.0. This affects an unknown part. This manipulation causes cross-site request forgery. The attack is possible to be carried out remotely. The exploit has been published and may be used.

- [https://github.com/p0dalirius/CVE-2026-37702-LimeSurvey-SQLi-to-PHP-PopChain-to-RCE](https://github.com/p0dalirius/CVE-2026-37702-LimeSurvey-SQLi-to-PHP-PopChain-to-RCE) :  ![starts](https://img.shields.io/github/stars/p0dalirius/CVE-2026-37702-LimeSurvey-SQLi-to-PHP-PopChain-to-RCE.svg) ![forks](https://img.shields.io/github/forks/p0dalirius/CVE-2026-37702-LimeSurvey-SQLi-to-PHP-PopChain-to-RCE.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)


## CVE-2025-30066
 tj-actions changed-files before 46 allows remote attackers to discover secrets by reading actions logs. (The tags v1 through v45.0.7 were affected on 2025-03-14 and 2025-03-15 because they were modified by a threat actor to point at commit 0e58ed8, which contained malicious updateFeatures code.)

- [https://github.com/oriancy/runnerproof](https://github.com/oriancy/runnerproof) :  ![starts](https://img.shields.io/github/stars/oriancy/runnerproof.svg) ![forks](https://img.shields.io/github/forks/oriancy/runnerproof.svg)


## CVE-2025-29927
 Next.js is a React framework for building full-stack web applications. Starting in version 1.11.4 and prior to versions 12.3.5, 13.5.9, 14.2.25, and 15.2.3, it is possible to bypass authorization checks within a Next.js application, if the authorization check occurs in middleware. If patching to a safe version is infeasible, it is recommend that you prevent external user requests which contain the x-middleware-subrequest header from reaching your Next.js application. This vulnerability is fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3.

- [https://github.com/Hacck3y/CVE-2025-29927-POC](https://github.com/Hacck3y/CVE-2025-29927-POC) :  ![starts](https://img.shields.io/github/stars/Hacck3y/CVE-2025-29927-POC.svg) ![forks](https://img.shields.io/github/forks/Hacck3y/CVE-2025-29927-POC.svg)


## CVE-2025-24813
Users are recommended to upgrade to version 11.0.3, 10.1.35 or 9.0.99, which fixes the issue.

- [https://github.com/Jonathan1010/CVE-2025-24813](https://github.com/Jonathan1010/CVE-2025-24813) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-24813.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-24813.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg)


## CVE-2025-2992
 A vulnerability classified as critical was found in Tenda FH1202 1.2.0.14(408). Affected by this vulnerability is an unknown functionality of the file /goform/AdvSetWrlsafeset of the component Web Management Interface. The manipulation leads to improper access controls. The attack can be launched remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/Tw0side/cve-2025-29927-lab](https://github.com/Tw0side/cve-2025-29927-lab) :  ![starts](https://img.shields.io/github/stars/Tw0side/cve-2025-29927-lab.svg) ![forks](https://img.shields.io/github/forks/Tw0side/cve-2025-29927-lab.svg)


## CVE-2025-2611
Versions 7.4 and below are known to be vulnerable.

- [https://github.com/Jonathan1010/CVE-2025-2611](https://github.com/Jonathan1010/CVE-2025-2611) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-2611.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-2611.svg)


## CVE-2025-2563
 The User Registration & Membership  WordPress plugin before 4.1.2 does not prevent users to set their account role when the Membership Addon is enabled, leading to a privilege escalation issue and allowing unauthenticated users to gain admin privileges

- [https://github.com/Jonathan1010/CVE-2025-2563](https://github.com/Jonathan1010/CVE-2025-2563) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-2563.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-2563.svg)


## CVE-2024-27840
 The issue was addressed with improved memory handling. This issue is fixed in iOS 16.7.8 and iPadOS 16.7.8, iOS 17.5 and iPadOS 17.5, macOS Monterey 12.7.5, macOS Ventura 13.6.7, tvOS 17.5, visionOS 1.2, watchOS 10.5. An attacker that has already achieved kernel code execution may be able to bypass kernel memory protections.

- [https://github.com/marianJeez/CVE-2024-27840](https://github.com/marianJeez/CVE-2024-27840) :  ![starts](https://img.shields.io/github/stars/marianJeez/CVE-2024-27840.svg) ![forks](https://img.shields.io/github/forks/marianJeez/CVE-2024-27840.svg)


## CVE-2024-13985
 A command injection vulnerability in Dahua EIMS versions prior to 2240008 allows unauthenticated remote attackers to execute arbitrary system commands via the capture_handle.action interface. The flaw stems from improper input validation in the captureCommand parameter, which is processed without sanitization or authentication. By sending crafted HTTP requests, attackers can inject OS-level commands that are executed on the server, leading to full system compromise. Exploitation evidence was first observed by the Shadowserver Foundation on 2024-04-06 UTC.

- [https://github.com/bigbodytonka22282/CVE-2024-13985](https://github.com/bigbodytonka22282/CVE-2024-13985) :  ![starts](https://img.shields.io/github/stars/bigbodytonka22282/CVE-2024-13985.svg) ![forks](https://img.shields.io/github/forks/bigbodytonka22282/CVE-2024-13985.svg)


## CVE-2022-22965
 A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding. The specific exploit requires the application to run on Tomcat as a WAR deployment. If the application is deployed as a Spring Boot executable jar, i.e. the default, it is not vulnerable to the exploit. However, the nature of the vulnerability is more general, and there may be other ways to exploit it.

- [https://github.com/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965](https://github.com/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965) :  ![starts](https://img.shields.io/github/stars/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965.svg) ![forks](https://img.shields.io/github/forks/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965.svg)


## CVE-2022-2296
 Use after free in Chrome OS Shell in Google Chrome on Chrome OS prior to 103.0.5060.114 allowed a remote attacker who convinced a user to engage in specific user interactions to potentially exploit heap corruption via direct UI interactions.

- [https://github.com/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-](https://github.com/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-) :  ![starts](https://img.shields.io/github/stars/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-.svg) ![forks](https://img.shields.io/github/forks/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-.svg)


## CVE-2021-28139
 The Bluetooth Classic implementation in Espressif ESP-IDF 4.4 and earlier does not properly restrict the Feature Page upon reception of an LMP Feature Response Extended packet, allowing attackers in radio range to trigger arbitrary code execution in ESP32 via a crafted Extended Features bitfield payload.

- [https://github.com/guilhermefernandesk/CVE-2021-28139](https://github.com/guilhermefernandesk/CVE-2021-28139) :  ![starts](https://img.shields.io/github/stars/guilhermefernandesk/CVE-2021-28139.svg) ![forks](https://img.shields.io/github/forks/guilhermefernandesk/CVE-2021-28139.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/LayarKacaSiber/CVE-2021-41773](https://github.com/LayarKacaSiber/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/LayarKacaSiber/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/LayarKacaSiber/CVE-2021-41773.svg)
- [https://github.com/redspy-sec/CVE-2021-41773](https://github.com/redspy-sec/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/redspy-sec/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/redspy-sec/CVE-2021-41773.svg)


## CVE-2019-2215
 A use-after-free in binder.c allows an elevation of privilege from an application to the Linux Kernel. No user interaction is required to exploit this vulnerability, however exploitation does require either the installation of a malicious local application or a separate vulnerability in a network facing application.Product: AndroidAndroid ID: A-141720095

- [https://github.com/PerDaw/CVE-2019-2215-Samsung-SM-G930F](https://github.com/PerDaw/CVE-2019-2215-Samsung-SM-G930F) :  ![starts](https://img.shields.io/github/stars/PerDaw/CVE-2019-2215-Samsung-SM-G930F.svg) ![forks](https://img.shields.io/github/forks/PerDaw/CVE-2019-2215-Samsung-SM-G930F.svg)


## CVE-2019-0567
 A remote code execution vulnerability exists in the way that the Chakra scripting engine handles objects in memory in Microsoft Edge, aka "Chakra Scripting Engine Memory Corruption Vulnerability." This affects Microsoft Edge, ChakraCore. This CVE ID is unique from CVE-2019-0539, CVE-2019-0568.

- [https://github.com/00xAuto/MSEdge-CVE-2019-0567-Type-Confusion](https://github.com/00xAuto/MSEdge-CVE-2019-0567-Type-Confusion) :  ![starts](https://img.shields.io/github/stars/00xAuto/MSEdge-CVE-2019-0567-Type-Confusion.svg) ![forks](https://img.shields.io/github/forks/00xAuto/MSEdge-CVE-2019-0567-Type-Confusion.svg)

