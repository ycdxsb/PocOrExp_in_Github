# Update 2026-12-07
## CVE-2026-145364
 Istio is an open platform to connect, manage, and secure microservices. From 1.30.0 until 1.30.8 and 1.31.4, an operator-precedence error in convertPeerAuthentication() in pilot/pkg/serviceregistry/ambient/authorization.go omitted the workload-policy-unset guard from the mesh-level STRICT check. When a workload-level PeerAuthentication is PERMISSIVE or DISABLE with portLevelMtls: STRICT, the namespace has no STRICT policy, and the root-namespace mesh policy is STRICT, the converter can leave a dangling policy reference and let ztunnel accept plaintext on the port configured for mTLS. This issue is fixed in versions 1.30.8 and 1.31.4.

- [https://github.com/googlesky/CVE-2026-145364](https://github.com/googlesky/CVE-2026-145364) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-145364.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-145364.svg)


## CVE-2026-144944
 Dolibarr ERP CRM versions 22.0.0 through 24.0.3 contain a broken object-level authorization vulnerability in the EventAttendees REST API that allows authenticated users with generic project permissions, but without access to all projects, to bypass project-level access checks. The create, update, and delete methods call the access check with a project ID of 0, which the check treats as authorized, instead of validating the attendee's actual project. Attackers with a valid low-privilege API token can create, modify, and delete event attendees in private projects they cannot read, and can move attendees into a project they can access to expose private notes, resulting in unauthorized data disclosure, persistent unauthorized modification, and deletion of other users' project data.

- [https://github.com/rahulreddykarne/CVE-2026-144944-dolibarr](https://github.com/rahulreddykarne/CVE-2026-144944-dolibarr) :  ![starts](https://img.shields.io/github/stars/rahulreddykarne/CVE-2026-144944-dolibarr.svg) ![forks](https://img.shields.io/github/forks/rahulreddykarne/CVE-2026-144944-dolibarr.svg)


## CVE-2026-144419
 Istio is an open platform to connect, manage, and secure microservices. From 1.29.0 until 1.29.9, 1.30.6, and 1.31.2, AuthorizationPolicy rules using methods in DENY policies or notMethods in ALLOW policies compile to a case-sensitive :method matcher. An HTTP/2 request can change only the method case, such as post instead of POST, avoid the rule, and reach the workload. HTTP/1.1 is not affected because its codec rejects non-uppercase methods. This issue is fixed in versions 1.29.9, 1.30.6, and 1.31.2.

- [https://github.com/googlesky/CVE-2026-144419](https://github.com/googlesky/CVE-2026-144419) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-144419.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-144419.svg)


## CVE-2026-144408
 Vue I18n is the internationalization plugin for Vue.js. In versions 9.14.5 and 10.0.8, and from 11.1.10 until 11.4.19 and 12.0.0-alpha.4 until 12.0.0-alpha.10, sanitizeTranslatedHtml() in packages/shared/src/sanitize.ts fails to inspect a javascript: URL when escapeParameter is enabled and an attacker-controlled translation ends with an unterminated href or src attribute value. When that translation is rendered as HTML during SSR, the browser continues tokenizing the value into later page markup, closes it at a later quote, and emits the element with the executable URL. This can cause stored XSS in the application origin, including an iframe variant that needs no user interaction. Client-only innerHTML fragment parsing is not affected because the incomplete tag is dropped at the end of the fragment. This issue is fixed in versions 11.4.19 and 12.0.0-alpha.10.

- [https://github.com/googlesky/CVE-2026-144408](https://github.com/googlesky/CVE-2026-144408) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-144408.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-144408.svg)


## CVE-2026-144337
 osTicket before 1.17.9 and 1.18.0 before 1.18.5 contains an unauthenticated stored cross-site scripting vulnerability in email-derived collaborator display names. User::fromVars() applies Format::htmldecode() after Format::sanitize(), so a double-encoded HTML payload in a To or Cc display name survives sanitization and is stored as active markup. The staff ticket preview (ticket-preview.tmpl.php) then renders the name via getName() without escaping. Attackers can send a crafted inbound email to execute arbitrary JavaScript in an administrator's session when the administrator previews the ticket, allowing them to read the CSRF token and create a persistent, attacker-controlled administrator account.

- [https://github.com/rahulreddykarne/CVE-2026-144337-osticket](https://github.com/rahulreddykarne/CVE-2026-144337-osticket) :  ![starts](https://img.shields.io/github/stars/rahulreddykarne/CVE-2026-144337-osticket.svg) ![forks](https://img.shields.io/github/forks/rahulreddykarne/CVE-2026-144337-osticket.svg)


## CVE-2026-142700
 ModStartCMS before 10.2.0 contains an open redirect vulnerability that allows unauthenticated attackers to redirect users externally via the redirect parameter of admin/util/switch_lang. Attackers can craft links on the trusted ModStartCMS domain using absolute or protocol-relative URLs, which UtilController::switchLang() passes unvalidated to Response::redirect(), enabling phishing and credential harvesting.

- [https://github.com/vaibhav1466/CVE-2026-142700](https://github.com/vaibhav1466/CVE-2026-142700) :  ![starts](https://img.shields.io/github/stars/vaibhav1466/CVE-2026-142700.svg) ![forks](https://img.shields.io/github/forks/vaibhav1466/CVE-2026-142700.svg)


## CVE-2026-142699
 ModStartCMS before 10.2.0 contains a stored cross-site scripting vulnerability that allows unauthenticated attackers to upload unsanitized SVG files through the member_data/ueditor_guest endpoint. Attackers can upload SVGs with script elements or event handlers, then lure administrators to the public URL to run script with their session.

- [https://github.com/vaibhav1466/CVE-2026-142699](https://github.com/vaibhav1466/CVE-2026-142699) :  ![starts](https://img.shields.io/github/stars/vaibhav1466/CVE-2026-142699.svg) ![forks](https://img.shields.io/github/forks/vaibhav1466/CVE-2026-142699.svg)


## CVE-2026-142698
 ModStartCMS before 10.2.0 contains a server-side request forgery vulnerability that allows unauthenticated attackers to make the server issue arbitrary requests via the member_data/ueditor_guest route's catch action. Attackers can supply URLs in the source[] parameter to reach internal services and cloud metadata endpoints, with image-typed responses saved to storage and publicly retrievable.

- [https://github.com/vaibhav1466/CVE-2026-142698](https://github.com/vaibhav1466/CVE-2026-142698) :  ![starts](https://img.shields.io/github/stars/vaibhav1466/CVE-2026-142698.svg) ![forks](https://img.shields.io/github/forks/vaibhav1466/CVE-2026-142698.svg)


## CVE-2026-141047
 Deserialization of Untrusted Data vulnerability in Tribulant Software Newsletters newsletters-lite allows Object Injection.This issue affects Newsletters: from n/a before 4.18.3.

- [https://github.com/rxsklife/CVE-2026-141047](https://github.com/rxsklife/CVE-2026-141047) :  ![starts](https://img.shields.io/github/stars/rxsklife/CVE-2026-141047.svg) ![forks](https://img.shields.io/github/forks/rxsklife/CVE-2026-141047.svg)


## CVE-2026-140229
 node-tar is a tar archive manipulation library for Node.js. Prior to 8.0.0, when node-tar processes compressed attacker-controlled input, node zlib can materialize the inflated output before maxDecompressionRatio is evaluated. The guard therefore observes an allocation after it occurred rather than bounding it, allowing memory exhaustion despite the configured ratio limit. This issue is fixed in version 8.0.0.

- [https://github.com/googlesky/CVE-2026-140229](https://github.com/googlesky/CVE-2026-140229) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140229.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140229.svg)


## CVE-2026-138480
 Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') vulnerability in Booknetic Booknetic booknetic allows SQL Injection.This issue affects Booknetic: from n/a before 6.2.0.

- [https://github.com/rxsklife/CVE-2026-138480](https://github.com/rxsklife/CVE-2026-138480) :  ![starts](https://img.shields.io/github/stars/rxsklife/CVE-2026-138480.svg) ![forks](https://img.shields.io/github/forks/rxsklife/CVE-2026-138480.svg)


## CVE-2026-133113
 Gogs through 0.14.4 contains an authorization bypass vulnerability that allows collaborators with write access to push to protected branches by merging pull requests. Because MergePullRequest skips branch protection checks and PullRequest.Merge omits hook environment variables, attackers can merge commits into branches restricted to allowlisted users.

- [https://github.com/z3r0s6/CVE-2026-133113](https://github.com/z3r0s6/CVE-2026-133113) :  ![starts](https://img.shields.io/github/stars/z3r0s6/CVE-2026-133113.svg) ![forks](https://img.shields.io/github/forks/z3r0s6/CVE-2026-133113.svg)


## CVE-2026-125736
 ZohoCorp ManageEngine Applications Manager versions 182000 and below were affected by an denial-of-service vulnerability in the management shutdown socket, allowing user to shut down the server by exploiting a default account password used in the challenge-response authentication mechanism.

- [https://github.com/foxcornlab/applications-manager-scanner](https://github.com/foxcornlab/applications-manager-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/applications-manager-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/applications-manager-scanner.svg)


## CVE-2026-125615
 Movable Type contains an OS command injection vulnerability. Arbitrary OS commands may be executed by sending a specially crafted request to mt-wizard.cgi.

- [https://github.com/Augmaster/POC-CVE-2026-125615](https://github.com/Augmaster/POC-CVE-2026-125615) :  ![starts](https://img.shields.io/github/stars/Augmaster/POC-CVE-2026-125615.svg) ![forks](https://img.shields.io/github/forks/Augmaster/POC-CVE-2026-125615.svg)


## CVE-2026-121827
 ZohoCorp ManageEngine Applications Manager versions 182800 and below were affected by an remote command execution vulnerability in the management socket.

- [https://github.com/foxcornlab/applications-manager-scanner](https://github.com/foxcornlab/applications-manager-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/applications-manager-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/applications-manager-scanner.svg)


## CVE-2026-114432
 The Contact Form 7 WordPress plugin before 6.2.4 does not validate the type or extension of files uploaded through a form file field, and a flaw in its temporary-file cleanup leaves the uploaded file on disk, allowing unauthenticated users to upload arbitrary files to the site. On a stock Debian or Ubuntu Apache configuration, which lists directory contents and maps .phar to the PHP handler, the stored file can be located and executed, leading to Remote Code Execution. On other configurations, including nginx and Apache with .htaccess overrides enabled, the issue is limited to an arbitrary file written into the uploads directory, which may still be served as active content such as HTML or SVG from the site's own origin.

- [https://github.com/5ilver-bullet/cve-2026-114432-lab](https://github.com/5ilver-bullet/cve-2026-114432-lab) :  ![starts](https://img.shields.io/github/stars/5ilver-bullet/cve-2026-114432-lab.svg) ![forks](https://img.shields.io/github/forks/5ilver-bullet/cve-2026-114432-lab.svg)


## CVE-2026-107493
The affected code is outside the FIPS module boundary.

- [https://github.com/suominen/CVE-2026-107493](https://github.com/suominen/CVE-2026-107493) :  ![starts](https://img.shields.io/github/stars/suominen/CVE-2026-107493.svg) ![forks](https://img.shields.io/github/forks/suominen/CVE-2026-107493.svg)


## CVE-2026-105134
 A flaw has been found in Ahsay AhsayCBS up to 9.15.2.69/10.3.4.44. This vulnerability affects unknown code of the file /rps/api/json/UpdateReceivers.do of the component Replication Receiver. Executing a manipulation of the argument random can lead to os command injection. It is possible to launch the attack remotely. The exploit has been published and may be used. Upgrading to version 9.15.2.70 and 10.3.4.45 is able to resolve this issue. Upgrading the affected component is advised. The initial patch did not fix the security vulnerability properly. An update of the CVE entry to reflect this became necessary.

- [https://github.com/Jonathan1010/CVE-2026-105134](https://github.com/Jonathan1010/CVE-2026-105134) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-105134.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-105134.svg)


## CVE-2026-99490
   the latter remains a pre-existing issue).

- [https://github.com/Aoki-Shinshi/CVE-2026-99490](https://github.com/Aoki-Shinshi/CVE-2026-99490) :  ![starts](https://img.shields.io/github/stars/Aoki-Shinshi/CVE-2026-99490.svg) ![forks](https://img.shields.io/github/forks/Aoki-Shinshi/CVE-2026-99490.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/Aoki-Shinshi/CVE-2026-99235](https://github.com/Aoki-Shinshi/CVE-2026-99235) :  ![starts](https://img.shields.io/github/stars/Aoki-Shinshi/CVE-2026-99235.svg) ![forks](https://img.shields.io/github/forks/Aoki-Shinshi/CVE-2026-99235.svg)


## CVE-2026-77918
 Gogs through 0.14.4 contains an information disclosure vulnerability that allows authenticated users to view private forks by querying fork listings without per-fork read checks. Attackers with read access to a private base repository can call GET /api/v1/repos/{owner}/{repo}/forks or the Forks web handler to obtain other users' private fork owners, names, descriptions and clone URLs.

- [https://github.com/z3r0s6/CVE-2026-77918](https://github.com/z3r0s6/CVE-2026-77918) :  ![starts](https://img.shields.io/github/stars/z3r0s6/CVE-2026-77918.svg) ![forks](https://img.shields.io/github/forks/z3r0s6/CVE-2026-77918.svg)


## CVE-2026-77647
 SPIP before 4.4.20 allows unauthenticated remote attackers to execute arbitrary code, as exploited in the wild in August 2026. This is related to incorrect identification of ?php blocks, and var_export's mishandling of certain cases such as presence of a '' character.

- [https://github.com/SangSenimanWartefak/CVE-2026-77647](https://github.com/SangSenimanWartefak/CVE-2026-77647) :  ![starts](https://img.shields.io/github/stars/SangSenimanWartefak/CVE-2026-77647.svg) ![forks](https://img.shields.io/github/forks/SangSenimanWartefak/CVE-2026-77647.svg)


## CVE-2026-61500
 Rejetto HFS 3.0.0 through 3.2.0 derives its session-cookie signing key from the non-cryptographic Math.random() generator and discloses outputs of the same generator to unauthenticated clients during login. A remote attacker can collect a small number of login responses, reconstruct the generator's state, recover the signing key, and forge a valid administrator session cookie, leading to full administrative access and remote code execution via the server_code configuration feature.

- [https://github.com/Nostraxiten/CVE-2026-61500](https://github.com/Nostraxiten/CVE-2026-61500) :  ![starts](https://img.shields.io/github/stars/Nostraxiten/CVE-2026-61500.svg) ![forks](https://img.shields.io/github/forks/Nostraxiten/CVE-2026-61500.svg)


## CVE-2026-57516
 Ray prior to 2.56.0 contains an unsafe deserialization vulnerability in the WebDataset reader that allows attackers to achieve remote code execution by supplying a malicious tar archive to the read_webdataset() function. The _default_decoder() function in webdataset_datasource.py unconditionally calls pickle.loads() on tar entries with .pkl/.pickle extensions and torch.load() with weights_only=False on .pt/.pth entries, executing arbitrary code inside Ray remote workers on every worker that processes the malicious archive.

- [https://github.com/rahulreddykarne/CVE-2026-57516-ray](https://github.com/rahulreddykarne/CVE-2026-57516-ray) :  ![starts](https://img.shields.io/github/stars/rahulreddykarne/CVE-2026-57516-ray.svg) ![forks](https://img.shields.io/github/forks/rahulreddykarne/CVE-2026-57516-ray.svg)


## CVE-2026-53361
Let's set gc_in_progress to true in unix_gc().

- [https://github.com/fvhfn-ai/CVE-2026-53361](https://github.com/fvhfn-ai/CVE-2026-53361) :  ![starts](https://img.shields.io/github/stars/fvhfn-ai/CVE-2026-53361.svg) ![forks](https://img.shields.io/github/forks/fvhfn-ai/CVE-2026-53361.svg)


## CVE-2026-45321
 On 2026-05-11, between approximately 19:20 and 19:26 UTC, 84 malicious versions across 42 @tanstack/* packages were published to the npm registry. The publishes were authenticated via the legitimate GitHub Actions OIDC trusted-publisher binding for TanStack/router, but the publish workflow itself was not modified. The attacker chained three known vulnerability classes — a pull_request_target "Pwn Request" misconfiguration, GitHub Actions cache poisoning across the fork↔base trust boundary, and runtime memory extraction of the OIDC token from the Actions runner process — to publish credential-stealing malware under a trusted identity. Each affected package received exactly two malicious versions, published a few minutes apart.

- [https://github.com/Lappy000/lockfile-lint](https://github.com/Lappy000/lockfile-lint) :  ![starts](https://img.shields.io/github/stars/Lappy000/lockfile-lint.svg) ![forks](https://img.shields.io/github/forks/Lappy000/lockfile-lint.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/Misaka-Zhao/CVE-2026-43499-ALN](https://github.com/Misaka-Zhao/CVE-2026-43499-ALN) :  ![starts](https://img.shields.io/github/stars/Misaka-Zhao/CVE-2026-43499-ALN.svg) ![forks](https://img.shields.io/github/forks/Misaka-Zhao/CVE-2026-43499-ALN.svg)


## CVE-2026-21858
 n8n is an open source workflow automation platform. Versions starting with 1.65.0 and below 1.121.0 enable an attacker to access files on the underlying server through execution of certain form-based workflows. A vulnerable workflow could grant access to an unauthenticated remote attacker, resulting in exposure of sensitive information stored on the system and may enable further compromise depending on deployment configuration and workflow usage. This issue is fixed in version 1.121.0.

- [https://github.com/spleyapp/n8n-hardened-railway](https://github.com/spleyapp/n8n-hardened-railway) :  ![starts](https://img.shields.io/github/stars/spleyapp/n8n-hardened-railway.svg) ![forks](https://img.shields.io/github/forks/spleyapp/n8n-hardened-railway.svg)
- [https://github.com/spleyapp/stackbay-mcp](https://github.com/spleyapp/stackbay-mcp) :  ![starts](https://img.shields.io/github/stars/spleyapp/stackbay-mcp.svg) ![forks](https://img.shields.io/github/forks/spleyapp/stackbay-mcp.svg)


## CVE-2026-19900
 A vulnerability was identified in LB-LINK X-PRO 1.0.22-20231206. The impacted element is an unknown function of the file /etc/shadow. The manipulation leads to hard-coded credentials. It is possible to initiate the attack remotely. A high degree of complexity is needed for the attack. The exploitability is regarded as difficult. The exploit is publicly available and might be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/K3ysTr0K3R/CVE-2026-19900](https://github.com/K3ysTr0K3R/CVE-2026-19900) :  ![starts](https://img.shields.io/github/stars/K3ysTr0K3R/CVE-2026-19900.svg) ![forks](https://img.shields.io/github/forks/K3ysTr0K3R/CVE-2026-19900.svg)


## CVE-2026-18322
 The Smart Popup by Supsystic plugin for WordPress is vulnerable to Privilege Escalation in all versions up to, and including, 1.12.0. This is due to a permission map collision in the `havePermissions()` function in `classes/frame.php`, where `array_merge()` overwrites the popup module's administrator-restricted method list with the base controller's value, silently removing `save` from protected actions; this is compounded by the subscription confirmation email embedding the same generic `pps_nonce` that the unauthenticated `wp_ajax_nopriv_save` endpoint accepts, and by the complete absence of any server-side role allowlist in `createWpSubscriber()`. This makes it possible for unauthenticated attackers to submit a crafted POST request to `admin-ajax.php` using a nonce obtained from a public subscription confirmation email, setting `params[tpl][sub_wp_create_user_role]` to `administrator` via the exposed `popupControllerPps::save()` action, and then triggering the stored confirmation flow to create a persistent WordPress Administrator account with attacker-chosen credentials.

- [https://github.com/SangSenimanWartefak/CVE-2026-18322](https://github.com/SangSenimanWartefak/CVE-2026-18322) :  ![starts](https://img.shields.io/github/stars/SangSenimanWartefak/CVE-2026-18322.svg) ![forks](https://img.shields.io/github/forks/SangSenimanWartefak/CVE-2026-18322.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/MorphingYU/CVE-2026-109619](https://github.com/MorphingYU/CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/MorphingYU/CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/MorphingYU/CVE-2026-109619.svg)


## CVE-2026-5059
The specific flaw exists within the handling of the allowed commands list. The issue results from the lack of proper validation of a user-supplied string before using it to execute a system call. An attacker can leverage this vulnerability to execute code in the context of the MCP server. Was ZDI-CAN-27969.

- [https://github.com/0xmuh/CVE-2026-5059-poc](https://github.com/0xmuh/CVE-2026-5059-poc) :  ![starts](https://img.shields.io/github/stars/0xmuh/CVE-2026-5059-poc.svg) ![forks](https://img.shields.io/github/forks/0xmuh/CVE-2026-5059-poc.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/MorphingYU/CVE-2026-109618](https://github.com/MorphingYU/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/MorphingYU/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/MorphingYU/CVE-2026-109618.svg)


## CVE-2025-67494
 ZITADEL is an open-source identity infrastructure tool. Versions 4.7.0 and below are vulnerable to an unauthenticated, full-read SSRF vulnerability. The ZITADEL Login UI (V2) treats the x-zitadel-forward-host header as a trusted fallback for all deployments, including self-hosted instances. This allows an unauthenticated attacker to force the server to make HTTP requests to arbitrary domains, such as internal addresses, and read the responses, enabling data exfiltration and bypassing network-segmentation controls. This issue is fixed in version 4.7.1.

- [https://github.com/Augmaster/POC-CVE-2025-67494](https://github.com/Augmaster/POC-CVE-2025-67494) :  ![starts](https://img.shields.io/github/stars/Augmaster/POC-CVE-2025-67494.svg) ![forks](https://img.shields.io/github/forks/Augmaster/POC-CVE-2025-67494.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)


## CVE-2025-64512
 Pdfminer.six is a community maintained fork of the original PDFMiner, a tool for extracting information from PDF documents. Prior to version 20251107, pdfminer.six will execute arbitrary code from a malicious pickle file if provided with a malicious PDF file. The `CMapDB._load_data()` function in pdfminer.six uses `pickle.loads()` to deserialize pickle files. These pickle files are supposed to be part of the pdfminer.six distribution stored in the `cmap/` directory, but a malicious PDF can specify an alternative directory and filename as long as the filename ends in `.pickle.gz`. A malicious, zipped pickle file can then contain code which will automatically execute when the PDF is processed. Version 20251107 fixes the issue.

- [https://github.com/frexyy8989/CVE-2025-64512-Exploit-PoC](https://github.com/frexyy8989/CVE-2025-64512-Exploit-PoC) :  ![starts](https://img.shields.io/github/stars/frexyy8989/CVE-2025-64512-Exploit-PoC.svg) ![forks](https://img.shields.io/github/forks/frexyy8989/CVE-2025-64512-Exploit-PoC.svg)


## CVE-2025-25570
 Vue Vben Admin 2.10.1 allows unauthorized login to the backend due to an issue with hardcoded credentials.

- [https://github.com/Jonathan1010/CVE-2025-25570](https://github.com/Jonathan1010/CVE-2025-25570) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-25570.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-25570.svg)


## CVE-2025-24813
Users are recommended to upgrade to version 11.0.3, 10.1.35 or 9.0.99, which fixes the issue.

- [https://github.com/wazuhuserwazuh-afk/CVE-2025-24813](https://github.com/wazuhuserwazuh-afk/CVE-2025-24813) :  ![starts](https://img.shields.io/github/stars/wazuhuserwazuh-afk/CVE-2025-24813.svg) ![forks](https://img.shields.io/github/forks/wazuhuserwazuh-afk/CVE-2025-24813.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)


## CVE-2025-1562
 The Recover WooCommerce Cart Abandonment, Newsletter, Email Marketing, Marketing Automation By FunnelKit plugin for WordPress is vulnerable to unauthorized arbitrary plugin installation due to a missing capability check on the install_or_activate_addon_plugins() function and a weak nonce hash in all versions up to, and including, 3.5.3. This makes it possible for unauthenticated attackers to install arbitrary plugins on the site that can be leveraged to further infect a vulnerable site.

- [https://github.com/Jonathan1010/CVE-2025-1562](https://github.com/Jonathan1010/CVE-2025-1562) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-1562.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-1562.svg)


## CVE-2024-6387
 A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.

- [https://github.com/GabrieleDattile/CVE-2024-6387](https://github.com/GabrieleDattile/CVE-2024-6387) :  ![starts](https://img.shields.io/github/stars/GabrieleDattile/CVE-2024-6387.svg) ![forks](https://img.shields.io/github/forks/GabrieleDattile/CVE-2024-6387.svg)


## CVE-2023-33107
 Memory corruption in Graphics Linux while assigning shared virtual memory region during IOCTL call.

- [https://github.com/Ray9426/sog02-temp-root](https://github.com/Ray9426/sog02-temp-root) :  ![starts](https://img.shields.io/github/stars/Ray9426/sog02-temp-root.svg) ![forks](https://img.shields.io/github/forks/Ray9426/sog02-temp-root.svg)


## CVE-2023-6931
We recommend upgrading past commit 382c27f4ed28f803b1f1473ac2d8db0afc795a1b.

- [https://github.com/salvere002/sony-tv-root](https://github.com/salvere002/sony-tv-root) :  ![starts](https://img.shields.io/github/stars/salvere002/sony-tv-root.svg) ![forks](https://img.shields.io/github/forks/salvere002/sony-tv-root.svg)


## CVE-2023-4911
 A buffer overflow was discovered in the GNU C Library's dynamic loader ld.so while processing the GLIBC_TUNABLES environment variable. This issue could allow a local attacker to use maliciously crafted GLIBC_TUNABLES environment variables when launching binaries with SUID permission to execute code with elevated privileges.

- [https://github.com/LuciaSantibanez/Looney-Tunables-Security-Lab](https://github.com/LuciaSantibanez/Looney-Tunables-Security-Lab) :  ![starts](https://img.shields.io/github/stars/LuciaSantibanez/Looney-Tunables-Security-Lab.svg) ![forks](https://img.shields.io/github/forks/LuciaSantibanez/Looney-Tunables-Security-Lab.svg)


## CVE-2022-46169
This command injection vulnerability allows an unauthenticated user to execute arbitrary commands if a `poller_item` with the `action` type `POLLER_ACTION_SCRIPT_PHP` (`2`) is configured. The authorization bypass should be prevented by not allowing an attacker to make `get_client_addr` (file `lib/functions.php`) return an arbitrary IP address. This could be done by not honoring the `HTTP_...` `$_SERVER` variables. If these should be kept for compatibility reasons it should at least be prevented to fake the IP address of the server running Cacti. This vulnerability has been addressed in both the 1.2.x and 1.3.x release branches with `1.2.23` being the first release containing the patch.

- [https://github.com/Natow7/monitorstwo-csec-lab](https://github.com/Natow7/monitorstwo-csec-lab) :  ![starts](https://img.shields.io/github/stars/Natow7/monitorstwo-csec-lab.svg) ![forks](https://img.shields.io/github/forks/Natow7/monitorstwo-csec-lab.svg)


## CVE-2021-41091
 Moby is an open-source project created by Docker to enable software containerization. A bug was found in Moby (Docker Engine) where the data directory (typically `/var/lib/docker`) contained subdirectories with insufficiently restricted permissions, allowing otherwise unprivileged Linux users to traverse directory contents and execute programs. When containers included executable programs with extended permission bits (such as `setuid`), unprivileged Linux users could discover and execute those programs. When the UID of an unprivileged Linux user on the host collided with the file owner or group inside a container, the unprivileged Linux user on the host could discover, read, and modify those files. This bug has been fixed in Moby (Docker Engine) 20.10.9. Users should update to this version as soon as possible. Running containers should be stopped and restarted for the permissions to be fixed. For users unable to upgrade limit access to the host to trusted users. Limit access to host volumes to trusted containers.

- [https://github.com/Natow7/monitorstwo-csec-lab](https://github.com/Natow7/monitorstwo-csec-lab) :  ![starts](https://img.shields.io/github/stars/Natow7/monitorstwo-csec-lab.svg) ![forks](https://img.shields.io/github/forks/Natow7/monitorstwo-csec-lab.svg)


## CVE-2021-22205
 An issue has been discovered in GitLab CE/EE affecting all versions starting from 11.9. GitLab was not properly validating image files that were passed to a file parser which resulted in a remote command execution.

- [https://github.com/sedstef/CVE-2021-22205-GitLab-RCE](https://github.com/sedstef/CVE-2021-22205-GitLab-RCE) :  ![starts](https://img.shields.io/github/stars/sedstef/CVE-2021-22205-GitLab-RCE.svg) ![forks](https://img.shields.io/github/forks/sedstef/CVE-2021-22205-GitLab-RCE.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/LayarKacaSiber/CVE-2021-41773](https://github.com/LayarKacaSiber/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/LayarKacaSiber/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/LayarKacaSiber/CVE-2021-41773.svg)
- [https://github.com/redspy-sec/CVE-2021-41773](https://github.com/redspy-sec/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/redspy-sec/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/redspy-sec/CVE-2021-41773.svg)

