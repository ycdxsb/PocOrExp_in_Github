# Update 2026-12-02
## CVE-2026-138445
 Umami through 3.5.0 contains an sql injection vulnerability that allows share token holders or authenticated users to inject SQL by supplying a crafted prefix field in Reports API object filters. Attackers can send crafted filters to /api/reports/ endpoints, which getFilterQuery concatenates unquoted into Postgres WHERE clauses, to read or modify data beyond the requested website.

- [https://github.com/googlesky/CVE-2026-138445](https://github.com/googlesky/CVE-2026-138445) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-138445.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-138445.svg)


## CVE-2026-138444
 CHGNet through 0.4.2 contains an insecure deserialization vulnerability that allows attackers to execute code because CHGNet.from_file() calls torch.load() with weights_only=False. Attackers can supply a crafted .pth.tar model file containing a pickle __reduce__ gadget to execute code with the privileges of the user loading it.

- [https://github.com/googlesky/CVE-2026-138444](https://github.com/googlesky/CVE-2026-138444) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-138444.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-138444.svg)


## CVE-2026-138378
 react-native-pure-jwt before 3.1.1 on Android contains a signature verification bypass vulnerability that allows unauthenticated attackers to forge tokens because RNPureJwtModule decode() calls JJWT parse() without algorithm pinning. Attackers can craft a token with header alg none and an empty signature to have arbitrary claims accepted as verified, forging identities or roles.

- [https://github.com/muba76ma/CVE-2026-138378-react-native-pure-jwt](https://github.com/muba76ma/CVE-2026-138378-react-native-pure-jwt) :  ![starts](https://img.shields.io/github/stars/muba76ma/CVE-2026-138378-react-native-pure-jwt.svg) ![forks](https://img.shields.io/github/forks/muba76ma/CVE-2026-138378-react-native-pure-jwt.svg)


## CVE-2026-138286
 A vulnerability was detected in ComputerUseAgent AutoCua up to 0.1.9. The affected element is the function _is_owner_chat of the file AutoCua/mac/remote_connection/telegram/service.py of the component Telegram Remote-Control Service. The manipulation results in improper authentication. It is possible to launch the attack remotely. Upgrading to version 0.2.0 is sufficient to fix this issue. The patch is identified as c3191faadf0922f0a446196a0f4aec6877431a6f. It is advisable to upgrade the affected component.

- [https://github.com/googlesky/CVE-2026-138286](https://github.com/googlesky/CVE-2026-138286) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-138286.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-138286.svg)


## CVE-2026-138223
 A security vulnerability has been detected in David-Crty Databasement up to 1.7.12. This impacts the function toast of the file app/Traits/Toast.php of the component Toast Notification Helper. The manipulation of the argument icon leads to improper neutralization of special elements used in a template engine. The attack can be initiated remotely. Upgrading to version 1.7.13 will fix this issue. The identifier of the patch is 713f71f5336663493e8c4dc07e7f3e96a291775b. The affected component should be upgraded.

- [https://github.com/googlesky/CVE-2026-138223](https://github.com/googlesky/CVE-2026-138223) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-138223.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-138223.svg)


## CVE-2026-138163
 Gammu before 1.45.2 contains a heap-based buffer overflow in ReadWAPSettingsEntry() that allows attackers to corrupt heap memory via crafted backup files with excess WAP or MMS settings entries. Attackers can supply a backup with more than four TitleNN keys in a [WAPSettings] or [MMSSettings] section, loaded via convertbackup, restore, or GSM_ReadBackupFile, causing crashes or potential code execution.

- [https://github.com/googlesky/CVE-2026-138163](https://github.com/googlesky/CVE-2026-138163) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-138163.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-138163.svg)


## CVE-2026-131924
 LiteSpeed Web Server (LSWS) before 6.3.7 build 10 allows a shared-hosting tenant to execute code under a specific unintended account, which might have important privileges. Specifically, it mishandles PHP script handler selection after a per-directory configuration file (.htaccess) is removed or renamed, letting a low-privileged tenant execute code as the server-level script handler account instead of their own.

- [https://github.com/kristupasp/CVE-2026-131924](https://github.com/kristupasp/CVE-2026-131924) :  ![starts](https://img.shields.io/github/stars/kristupasp/CVE-2026-131924.svg) ![forks](https://img.shields.io/github/forks/kristupasp/CVE-2026-131924.svg)


## CVE-2026-131914
 Deserialization of untrusted data in double-submit cookie vs. form field validation in Idunno.AntiCsrf versions through 0.9.1 Beta on ASP.NET allows remote unauthenticated attackers to execute code via object injection

- [https://github.com/eh-amish/CVE-2026-131914-Advanced-Vulnerability-Scanner-Exploit-Framework](https://github.com/eh-amish/CVE-2026-131914-Advanced-Vulnerability-Scanner-Exploit-Framework) :  ![starts](https://img.shields.io/github/stars/eh-amish/CVE-2026-131914-Advanced-Vulnerability-Scanner-Exploit-Framework.svg) ![forks](https://img.shields.io/github/forks/eh-amish/CVE-2026-131914-Advanced-Vulnerability-Scanner-Exploit-Framework.svg)


## CVE-2026-129243
 GeoServer is an open source server that allows users to share and edit geospatial data. Prior to "org.geoserver:gs-ows" versions 2.27.7, 2.28.6, and 3.0.2, a service parameter with a prefix, such as service=x/WFS, was resolved to the WFS service by the dispatcher, but service security checked the unresolved name x/WFS. No rule matched, so operations restricted in service security ran without a role check. The default configuration restricts CreateStoredQuery and DropStoredQuery to administrators, so anonymous users could create and delete WFS stored queries. This issue has been patched in versions 2.27.7, 2.28.6, and 3.0.2.

- [https://github.com/Crypto-Cat/geoserver-unauth-rce-poc](https://github.com/Crypto-Cat/geoserver-unauth-rce-poc) :  ![starts](https://img.shields.io/github/stars/Crypto-Cat/geoserver-unauth-rce-poc.svg) ![forks](https://img.shields.io/github/forks/Crypto-Cat/geoserver-unauth-rce-poc.svg)
- [https://github.com/foxcornlab/geoserver-scanner](https://github.com/foxcornlab/geoserver-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/geoserver-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/geoserver-scanner.svg)


## CVE-2026-125958
This issue affects N-central: through 24.6.1.

- [https://github.com/sfewer-r7/n-central-rce-chain](https://github.com/sfewer-r7/n-central-rce-chain) :  ![starts](https://img.shields.io/github/stars/sfewer-r7/n-central-rce-chain.svg) ![forks](https://img.shields.io/github/forks/sfewer-r7/n-central-rce-chain.svg)


## CVE-2026-123491
 Craft CMS 4.0.0 before 4.18.9 and 5.0.0 before 5.11.2 contains an SQL injection vulnerability in GraphQL eager-loading: arguments on eager-loadable nodes absent from the public schema are copied into EagerLoadPlan criteria without cleansing. Unauthenticated attackers can supply a parenthesized select argument to inject SQL expressions and read arbitrary database content, including password hashes and session tokens.

- [https://github.com/Crypto-Cat/craftcms-2026-pocs](https://github.com/Crypto-Cat/craftcms-2026-pocs) :  ![starts](https://img.shields.io/github/stars/Crypto-Cat/craftcms-2026-pocs.svg) ![forks](https://img.shields.io/github/forks/Crypto-Cat/craftcms-2026-pocs.svg)


## CVE-2026-123158
 sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be a password hash). For some configurations of accounts, any password between 256 and 1024 characters succeeds. An example of a platform using musl libc without PAM is Alpine Linux.

- [https://github.com/zanarelkov/CVE-2026-123158_SSHole_PoC](https://github.com/zanarelkov/CVE-2026-123158_SSHole_PoC) :  ![starts](https://img.shields.io/github/stars/zanarelkov/CVE-2026-123158_SSHole_PoC.svg) ![forks](https://img.shields.io/github/forks/zanarelkov/CVE-2026-123158_SSHole_PoC.svg)
- [https://github.com/ch3m1cl/CVE-2026-123158](https://github.com/ch3m1cl/CVE-2026-123158) :  ![starts](https://img.shields.io/github/stars/ch3m1cl/CVE-2026-123158.svg) ![forks](https://img.shields.io/github/forks/ch3m1cl/CVE-2026-123158.svg)
- [https://github.com/hosun-hwang/CVE-2026-123158_PoC](https://github.com/hosun-hwang/CVE-2026-123158_PoC) :  ![starts](https://img.shields.io/github/stars/hosun-hwang/CVE-2026-123158_PoC.svg) ![forks](https://img.shields.io/github/forks/hosun-hwang/CVE-2026-123158_PoC.svg)
- [https://github.com/alpha-bet-404/SSHole-CVE-2026-123158-Exploit](https://github.com/alpha-bet-404/SSHole-CVE-2026-123158-Exploit) :  ![starts](https://img.shields.io/github/stars/alpha-bet-404/SSHole-CVE-2026-123158-Exploit.svg) ![forks](https://img.shields.io/github/forks/alpha-bet-404/SSHole-CVE-2026-123158-Exploit.svg)


## CVE-2026-120705
 GeoServer is an open source server that allows users to share and edit geospatial data. Prior to "org.geoserver:gs-wfs-core" versions 2.27.7, 2.28.6, and 3.0.2 and prior to "org.geotools:gt-metadata" versions 33.7, 34.6, and 35.2, GeoServer exposes the built-in WFS 2.0 stored query urn:ogc:def:query:OGC-WFS::GetFeatureById through the public GetFeature operation. The stored query substituted the caller's ID parameter into an XML template without escaping, then parsed the result without GeoServer's entity resolver. An unauthenticated caller could inject XML, including an xi:include, into the query. This issue has been patched in "org.geoserver:gs-wfs-core" versions 2.27.7, 2.28.6, and 3.0.2 and "org.geotools:gt-metadata" versions 33.7, 34.6, and 35.2.

- [https://github.com/Crypto-Cat/geoserver-unauth-rce-poc](https://github.com/Crypto-Cat/geoserver-unauth-rce-poc) :  ![starts](https://img.shields.io/github/stars/Crypto-Cat/geoserver-unauth-rce-poc.svg) ![forks](https://img.shields.io/github/forks/Crypto-Cat/geoserver-unauth-rce-poc.svg)
- [https://github.com/foxcornlab/geoserver-scanner](https://github.com/foxcornlab/geoserver-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/geoserver-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/geoserver-scanner.svg)


## CVE-2026-120438
 QuickJS-NG before 0.16.0 contains an integer overflow in js_proxy_get_own_property_names() in quickjs.c that causes a heap buffer overflow on 32-bit hosts. Attackers running JavaScript can return a large array-like object from a Proxy ownKeys trap to wrap the allocation size, causing crashes or potential code execution.

- [https://github.com/googlesky/CVE-2026-120438](https://github.com/googlesky/CVE-2026-120438) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-120438.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-120438.svg)


## CVE-2026-120435
 Netpbm before 10.86.51, 11.x before 11.02.30, and 11.03 before 11.15.08 contains a heap buffer overflow in xpmtoppm caused by an unvalidated characters-per-pixel value in the XPM header. Attackers can supply a crafted XPM file with characters-per-pixel greater than 3 to overrun fixed 3-byte colorName hash entries, causing crashes or potentially code execution.

- [https://github.com/googlesky/CVE-2026-120435](https://github.com/googlesky/CVE-2026-120435) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-120435.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-120435.svg)


## CVE-2026-120431
 Netpbm before 10.86.51, 11.x before 11.02.29, and 11.03 before 11.15.07 contains a heap-based buffer overflow in sgitopnm's readChannels() function when processing RLE-compressed SGI images. Attackers can supply crafted SGI files with oversized offset table lengths to write controlled data past the heap buffer, causing crashes or potential code execution.

- [https://github.com/googlesky/CVE-2026-120431](https://github.com/googlesky/CVE-2026-120431) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-120431.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-120431.svg)


## CVE-2026-119977
 WordPress Core is vulnerable to Remote Code Execution in versions 4.7 through 7.1.3. This is due to predictable, web-accessible staging paths used during full-package core upgrades. This makes it possible for unauthenticated attackers to execute code on the server during the upgrade window.

- [https://github.com/raoufmaklouf/CVE-2026-119977-PoC-](https://github.com/raoufmaklouf/CVE-2026-119977-PoC-) :  ![starts](https://img.shields.io/github/stars/raoufmaklouf/CVE-2026-119977-PoC-.svg) ![forks](https://img.shields.io/github/forks/raoufmaklouf/CVE-2026-119977-PoC-.svg)


## CVE-2026-114938
 Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product of Oracle Java SE (component: Compiler).  Supported versions that are affected are Oracle Java SE: 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3, 25.0.5.0.3, 27.0.1.0.3; Oracle GraalVM for JDK: 17.0.21.0.3 and  21.0.13.0.3; Oracle GraalVM Enterprise Edition: 21.3.20.0.3. Difficult to exploit vulnerability allows unauthenticated attacker with network access via multiple protocols to compromise Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition.  Successful attacks of this vulnerability can result in takeover of Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition. Note: This vulnerability can only be exploited by supplying data to APIs in the specified Component without using Untrusted Java Web Start applications or Untrusted Java applets, such as through a web service. CVSS 3.1 Base Score 8.1 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/Oviainc/java4shell-check-ovia-inc](https://github.com/Oviainc/java4shell-check-ovia-inc) :  ![starts](https://img.shields.io/github/stars/Oviainc/java4shell-check-ovia-inc.svg) ![forks](https://img.shields.io/github/forks/Oviainc/java4shell-check-ovia-inc.svg)


## CVE-2026-113915
 A race condition was addressed with additional validation. This issue is fixed in iOS 26.7.2 and iPadOS 26.7.2, iOS 27.2 and iPadOS 27.2, macOS Golden Gate 27.2, macOS Sequoia 15.8.2, macOS Tahoe 26.7.2, tvOS 27.2, visionOS 27.2, watchOS 27.2. An app may be able to access sensitive user data.

- [https://github.com/andrd3v/CVE-2026-113915](https://github.com/andrd3v/CVE-2026-113915) :  ![starts](https://img.shields.io/github/stars/andrd3v/CVE-2026-113915.svg) ![forks](https://img.shields.io/github/forks/andrd3v/CVE-2026-113915.svg)


## CVE-2026-109908
 A heap buffer overflow in reading encoding files in X.Org libfontenc before 1.11.0 could be used by local attackers able to inject enc files to the X server could crash or escalate privileges.

- [https://github.com/googlesky/CVE-2026-109908](https://github.com/googlesky/CVE-2026-109908) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-109908.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-109908.svg)


## CVE-2026-109883
 Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') vulnerability in Elementor Elementor Website Builder elementor allows Code Injection.This issue affects Elementor Website Builder: from n/a through 4.3.5.

- [https://github.com/Z6ugl6u/elementor-cve-2026-109883-poc](https://github.com/Z6ugl6u/elementor-cve-2026-109883-poc) :  ![starts](https://img.shields.io/github/stars/Z6ugl6u/elementor-cve-2026-109883-poc.svg) ![forks](https://img.shields.io/github/forks/Z6ugl6u/elementor-cve-2026-109883-poc.svg)


## CVE-2026-109619
 PHP has various global state that temporarily points into request memory. In some scenarios, global state may not be correctly reset, or may be repopulated after being reset. The global state may then refer to request memory even after it has been freed. Subsequent requests may read or branch on this stale state before it is fully initialized. Multiple strategies can trigger this condition and produce remote code execution (RCE).

- [https://github.com/NELDI24git/php2shell-lab](https://github.com/NELDI24git/php2shell-lab) :  ![starts](https://img.shields.io/github/stars/NELDI24git/php2shell-lab.svg) ![forks](https://img.shields.io/github/forks/NELDI24git/php2shell-lab.svg)


## CVE-2026-106125
 The Sneeit Framework plugin for WordPress is vulnerable to Remote Code Execution in versions up to, and including, 8.7 via the 'callback' parameter of the sneeit_compact_menu_mega_content AJAX action. The handler sneeit_compact_menu_mega_content_callback() is registered on the wp_ajax_nopriv_ hook and passes the attacker-supplied 'callback' value directly into call_user_func() after only a function_exists() check, with the single argument also attacker-controlled via a JSON-decoded 'args' parameter. There is no authentication, no capability check, no nonce, and no allow-list of callable functions. This makes it possible for unauthenticated attackers to execute arbitrary existing PHP/WordPress functions with controlled arguments.

- [https://github.com/Xeyalm/-CVE-2026-106125-](https://github.com/Xeyalm/-CVE-2026-106125-) :  ![starts](https://img.shields.io/github/stars/Xeyalm/-CVE-2026-106125-.svg) ![forks](https://img.shields.io/github/forks/Xeyalm/-CVE-2026-106125-.svg)


## CVE-2026-105968
Users are recommended to upgrade to 4.18.6 for the 4.18.x LTS releases stream, to 4.22.2 for the 4.22.x LTS releases stream, or to 4.23.0.

- [https://github.com/oscerd/CVE-2026-105968](https://github.com/oscerd/CVE-2026-105968) :  ![starts](https://img.shields.io/github/stars/oscerd/CVE-2026-105968.svg) ![forks](https://img.shields.io/github/forks/oscerd/CVE-2026-105968.svg)


## CVE-2026-105966
Users are recommended to upgrade to 4.18.6 for the 4.18.x LTS releases stream, to 4.22.2 for the 4.22.x LTS releases stream, or to 4.23.0.

- [https://github.com/oscerd/CVE-2026-105966](https://github.com/oscerd/CVE-2026-105966) :  ![starts](https://img.shields.io/github/stars/oscerd/CVE-2026-105966.svg) ![forks](https://img.shields.io/github/forks/oscerd/CVE-2026-105966.svg)


## CVE-2026-105482
This vulnerability affects Node.js 26.x, 24.x, and 22.x.

- [https://github.com/EtanZ0/CVE-2026-105482-Reproduce](https://github.com/EtanZ0/CVE-2026-105482-Reproduce) :  ![starts](https://img.shields.io/github/stars/EtanZ0/CVE-2026-105482-Reproduce.svg) ![forks](https://img.shields.io/github/forks/EtanZ0/CVE-2026-105482-Reproduce.svg)


## CVE-2026-103873
Users are recommended to upgrade to 4.18.6 for the 4.18.x LTS releases stream, to 4.22.2 for the 4.22.x LTS releases stream, or to 4.23.0. As a workaround, a removeHeaders EIP can be used before the response is produced to strip the Camel-internal headers.

- [https://github.com/oscerd/CVE-2026-103873](https://github.com/oscerd/CVE-2026-103873) :  ![starts](https://img.shields.io/github/stars/oscerd/CVE-2026-103873.svg) ![forks](https://img.shields.io/github/forks/oscerd/CVE-2026-103873.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/wsztdd-ui/StepX-Neo-CVE-2026-99491](https://github.com/wsztdd-ui/StepX-Neo-CVE-2026-99491) :  ![starts](https://img.shields.io/github/stars/wsztdd-ui/StepX-Neo-CVE-2026-99491.svg) ![forks](https://img.shields.io/github/forks/wsztdd-ui/StepX-Neo-CVE-2026-99491.svg)


## CVE-2026-99362
an error returned from SEQUENCE.

- [https://github.com/dinosn/CVE-2026-99362](https://github.com/dinosn/CVE-2026-99362) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-99362.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-99362.svg)
- [https://github.com/sirakshar-max/cve-2026-99362](https://github.com/sirakshar-max/cve-2026-99362) :  ![starts](https://img.shields.io/github/stars/sirakshar-max/cve-2026-99362.svg) ![forks](https://img.shields.io/github/forks/sirakshar-max/cve-2026-99362.svg)
- [https://github.com/Oviainc/nfs2root-check-ovia-inc](https://github.com/Oviainc/nfs2root-check-ovia-inc) :  ![starts](https://img.shields.io/github/stars/Oviainc/nfs2root-check-ovia-inc.svg) ![forks](https://img.shields.io/github/forks/Oviainc/nfs2root-check-ovia-inc.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/cv-superding/vivo-pad5-temp-root](https://github.com/cv-superding/vivo-pad5-temp-root) :  ![starts](https://img.shields.io/github/stars/cv-superding/vivo-pad5-temp-root.svg) ![forks](https://img.shields.io/github/forks/cv-superding/vivo-pad5-temp-root.svg)
- [https://github.com/kirito787-neet/k90-temp-root](https://github.com/kirito787-neet/k90-temp-root) :  ![starts](https://img.shields.io/github/stars/kirito787-neet/k90-temp-root.svg) ![forks](https://img.shields.io/github/forks/kirito787-neet/k90-temp-root.svg)
- [https://github.com/askyh-aa/ROL-W60-temp-root](https://github.com/askyh-aa/ROL-W60-temp-root) :  ![starts](https://img.shields.io/github/stars/askyh-aa/ROL-W60-temp-root.svg) ![forks](https://img.shields.io/github/forks/askyh-aa/ROL-W60-temp-root.svg)


## CVE-2026-97152
 Nanomsg versions 0.5-beta through 1.x before 1.2.3 has a remotely exploitable buffer overflow in the WebSocket transport, due to an unchecked copy of the Sec-WebSocket-Version header, through snprintf.

- [https://github.com/googlesky/CVE-2026-97152](https://github.com/googlesky/CVE-2026-97152) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-97152.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-97152.svg)


## CVE-2026-92592
 Craft CMS 4.8.0 through 4.18.5 and 5.0.0 through 5.10.12 sign an authenticated user's attacker-controlled license-shun cookie with the same key and format used to validate signed redirect parameters, because the HMAC signature is not bound to its purpose (Yii's cookieValidationKey is derived from the same Craft securityKey used for signed request parameters). An authenticated, non-administrator user (Control Panel access is not required) can set the cookie via the license-shun endpoint and transplant the signed envelope into the redirect parameter; on a successful login, Craft validates the signature and renders the authenticated bytes as an unsandboxed Twig template, where Twig's map filter accepts a string callback and allows PHP system() to execute arbitrary operating-system commands as the web-server user. Exploitation requires an account using password authentication without active 2FA, the default request configuration, and availability of PHP system(). The issue is fixed in 4.18.6 and 5.10.13.

- [https://github.com/Crypto-Cat/craftcms-2026-pocs](https://github.com/Crypto-Cat/craftcms-2026-pocs) :  ![starts](https://img.shields.io/github/stars/Crypto-Cat/craftcms-2026-pocs.svg) ![forks](https://img.shields.io/github/forks/Crypto-Cat/craftcms-2026-pocs.svg)


## CVE-2026-92591
 Craft CMS 5.0.0 through 5.10.12 treats a database connection failure as meaning that Craft is not installed, which makes anonymous installer actions — including install/validate-site — reachable on an installed production site whenever PHP remains available but the configured MySQL endpoint does not. The action accepts a site name, serializes it through Site::getName(), and expands ${NAME} expressions using App::env(). An unauthenticated attacker who obtained a guest session cookie and matching CSRF token before the outage and whose session remains valid during it can submit a predictable variable name (for example Craft's conventional CRAFT_SECURITY_KEY) and receive its value, disclosing Craft secrets, process environment variables, $_SERVER entries, or PHP constants such as the security key, database credentials, or API keys. The issue requires an independently occurring database outage; the vulnerability itself provides no way to induce it. Fixed in 5.10.13.

- [https://github.com/Crypto-Cat/craftcms-2026-pocs](https://github.com/Crypto-Cat/craftcms-2026-pocs) :  ![starts](https://img.shields.io/github/stars/Crypto-Cat/craftcms-2026-pocs.svg) ![forks](https://img.shields.io/github/forks/Crypto-Cat/craftcms-2026-pocs.svg)


## CVE-2026-86207
 An authentication bypass in N-central  2026.3 HF 3 leads to authentication bypass in internal only APIs

- [https://github.com/sfewer-r7/n-central-rce-chain](https://github.com/sfewer-r7/n-central-rce-chain) :  ![starts](https://img.shields.io/github/stars/sfewer-r7/n-central-rce-chain.svg) ![forks](https://img.shields.io/github/forks/sfewer-r7/n-central-rce-chain.svg)


## CVE-2026-86206
 A vulnerability in the N-central internal API access control filter allows unauthorised access to internal APIs. This is fixed in N-central 2026.3 HF3 and 2026.4

- [https://github.com/sfewer-r7/n-central-rce-chain](https://github.com/sfewer-r7/n-central-rce-chain) :  ![starts](https://img.shields.io/github/stars/sfewer-r7/n-central-rce-chain.svg) ![forks](https://img.shields.io/github/forks/sfewer-r7/n-central-rce-chain.svg)


## CVE-2026-79987
 A remote, authenticated, non-admin Craft CMS Control Panel user with only the accessCp permission can execute operating system commands as the PHP web worker.

- [https://github.com/Crypto-Cat/craftcms-2026-pocs](https://github.com/Crypto-Cat/craftcms-2026-pocs) :  ![starts](https://img.shields.io/github/stars/Crypto-Cat/craftcms-2026-pocs.svg) ![forks](https://img.shields.io/github/forks/Crypto-Cat/craftcms-2026-pocs.svg)


## CVE-2026-79591
 A heap-buffer-overflow and use-after-free vulnerability exists in the xls_getCSS() function of libxls 1.6.3 due to insufficient validation of a file-controlled font index.

- [https://github.com/googlesky/CVE-2026-79591](https://github.com/googlesky/CVE-2026-79591) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-79591.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-79591.svg)


## CVE-2026-62144
 An authentication bypass vulnerability in Check Point Security Management and Multi-Domain Security Management allows an unauthenticated remote attacker to execute administrative commands on the Management Server. Successful exploitation may also allow command execution on managed Security Gateways. Exploitation requires network access to the Management Server without firewall protection or a configuration that does not restrict Trusted Clients.

- [https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc) :  ![starts](https://img.shields.io/github/stars/Oviainc/gt13-checkpoint-check-ovia-inc.svg) ![forks](https://img.shields.io/github/forks/Oviainc/gt13-checkpoint-check-ovia-inc.svg)


## CVE-2026-60002
 ssh in OpenSSH before 10.4 can have a use-after-free when a server changes its host key during a key re-exchange. (This outcome occurs only on the client side.)

- [https://github.com/PedroAugOliveira/CVE-2026-60002](https://github.com/PedroAugOliveira/CVE-2026-60002) :  ![starts](https://img.shields.io/github/stars/PedroAugOliveira/CVE-2026-60002.svg) ![forks](https://img.shields.io/github/forks/PedroAugOliveira/CVE-2026-60002.svg)


## CVE-2026-58882
 In decodeWapPdu of WapPushOverSms.java, there is a possible out of bounds read due to an integer overflow. This could lead to a remote denial of service with no additional execution privileges needed. User interaction is not needed for exploitation.

- [https://github.com/zian10001/cve-2026-58882-poc-apk](https://github.com/zian10001/cve-2026-58882-poc-apk) :  ![starts](https://img.shields.io/github/stars/zian10001/cve-2026-58882-poc-apk.svg) ![forks](https://img.shields.io/github/forks/zian10001/cve-2026-58882-poc-apk.svg)


## CVE-2026-53361
Let's set gc_in_progress to true in unix_gc().

- [https://github.com/woshigenm/CVE-2026-53361](https://github.com/woshigenm/CVE-2026-53361) :  ![starts](https://img.shields.io/github/stars/woshigenm/CVE-2026-53361.svg) ![forks](https://img.shields.io/github/forks/woshigenm/CVE-2026-53361.svg)


## CVE-2026-48908
 A vulnerability in SP Page Builder for Joomla allows unauthenticated users to upload arbitrary files, ultimately resulting in the upload and execution of PHP code.

- [https://github.com/xksd/CVE-2026-48908](https://github.com/xksd/CVE-2026-48908) :  ![starts](https://img.shields.io/github/stars/xksd/CVE-2026-48908.svg) ![forks](https://img.shields.io/github/forks/xksd/CVE-2026-48908.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/djakh564/LIO-AL00-Proot](https://github.com/djakh564/LIO-AL00-Proot) :  ![starts](https://img.shields.io/github/stars/djakh564/LIO-AL00-Proot.svg) ![forks](https://img.shields.io/github/forks/djakh564/LIO-AL00-Proot.svg)
- [https://github.com/Viper-Boss/iqoo-neo5-temp-root](https://github.com/Viper-Boss/iqoo-neo5-temp-root) :  ![starts](https://img.shields.io/github/stars/Viper-Boss/iqoo-neo5-temp-root.svg) ![forks](https://img.shields.io/github/forks/Viper-Boss/iqoo-neo5-temp-root.svg)


## CVE-2026-42922
 A authorization bypass vulnerability exists in the /nodered functionality of FUXA (version(s): 1.3.2-2809). A specially crafted HTTP request can lead to a arbitrary code execution. An attacker can make an unauthenticated HTTP request to trigger this vulnerability.

- [https://github.com/Oviainc/fuxa-check-ovia-inc](https://github.com/Oviainc/fuxa-check-ovia-inc) :  ![starts](https://img.shields.io/github/stars/Oviainc/fuxa-check-ovia-inc.svg) ![forks](https://img.shields.io/github/forks/Oviainc/fuxa-check-ovia-inc.svg)


## CVE-2026-34990
 OpenPrinting CUPS is an open source printing system for Linux and other Unix-like operating systems. In versions 2.4.16 and prior, a local unprivileged user can coerce cupsd into authenticating to an attacker-controlled localhost IPP service with a reusable Authorization: Local ... token. That token is enough to drive /admin/ requests on localhost, and the attacker can combine CUPS-Create-Local-Printer with printer-is-shared=true to persist a file:///... queue even though the normal FileDevice policy rejects such URIs. Printing to that queue gives an arbitrary root file overwrite; the PoC below uses that primitive to drop a sudoers fragment and demonstrate root command execution. At time of publication, there are no publicly available patches.

- [https://github.com/wayne47188/CVE-2026-34990-Check](https://github.com/wayne47188/CVE-2026-34990-Check) :  ![starts](https://img.shields.io/github/stars/wayne47188/CVE-2026-34990-Check.svg) ![forks](https://img.shields.io/github/forks/wayne47188/CVE-2026-34990-Check.svg)


## CVE-2026-30956
 OneUptime is a solution for monitoring and managing online services. Prior to 10.0.21, a low‑privileged user can bypass authorization and tenant isolation in OneUptime v10.0.20 and earlier by sending a forged is-multi-tenant-query header together with a controlled projectid header. Because the server trusts this client-supplied header, internal permission checks in BasePermission are skipped and tenant scoping is disabled. This allows attackers to access project data belonging to other tenants, read sensitive User fields via nested relations, leak plaintext resetPasswordToken, and reset the victim’s password and fully take over the account. This results in cross‑tenant data exposure and full account takeover. This vulnerability is fixed in 10.0.21.

- [https://github.com/Zwique/CVE-2026-30956](https://github.com/Zwique/CVE-2026-30956) :  ![starts](https://img.shields.io/github/stars/Zwique/CVE-2026-30956.svg) ![forks](https://img.shields.io/github/forks/Zwique/CVE-2026-30956.svg)


## CVE-2026-23876
 ImageMagick is free and open-source software used for editing and manipulating digital images. Prior to versions 7.1.2-13 and 6.9.13-38, a heap buffer overflow vulnerability in the XBM image decoder (ReadXBMImage) allows an attacker to write controlled data past the allocated heap buffer when processing a maliciously crafted image file. Any operation that reads or identifies an image can trigger the overflow, making it exploitable via common image upload and processing pipelines. Versions 7.1.2-13 and 6.9.13-38 fix the issue.

- [https://github.com/googlesky/CVE-2026-23876](https://github.com/googlesky/CVE-2026-23876) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-23876.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-23876.svg)


## CVE-2026-23369
---truncated---

- [https://github.com/shiner-chen/rhel9_8_i801_issue](https://github.com/shiner-chen/rhel9_8_i801_issue) :  ![starts](https://img.shields.io/github/stars/shiner-chen/rhel9_8_i801_issue.svg) ![forks](https://img.shields.io/github/forks/shiner-chen/rhel9_8_i801_issue.svg)


## CVE-2026-16232
 An authentication bypass vulnerability in the Check Point SmartConsole login process allows an unauthenticated remote attacker to obtain an application login token and use it to authenticate with full administrative privileges. Successful exploitation allows the attacker to modify security policies and security configurations. Remote exploitation requires internet access to the Management Server IP address and a configuration that does not restrict Trusted Clients. Check Point is aware that this vulnerability is being exploited and has affected a very small number of customers.

- [https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc) :  ![starts](https://img.shields.io/github/stars/Oviainc/gt13-checkpoint-check-ovia-inc.svg) ![forks](https://img.shields.io/github/forks/Oviainc/gt13-checkpoint-check-ovia-inc.svg)


## CVE-2026-12775
 A vulnerability was detected in Montodel House-Rental-Management up to 90010017b81265eb1ef3810268909f7719a33863. Affected by this issue is some unknown functionality of the file /login.php. The manipulation of the argument Username results in sql injection. The attack can be executed remotely. The exploit is now public and may be used. This product implements a rolling release for ongoing delivery, which means version information for affected or updated releases is unavailable. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/protonnegativo/CVE-2026-127750](https://github.com/protonnegativo/CVE-2026-127750) :  ![starts](https://img.shields.io/github/stars/protonnegativo/CVE-2026-127750.svg) ![forks](https://img.shields.io/github/forks/protonnegativo/CVE-2026-127750.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/xaviware/go-php2shell-scanner-CVE-2026-109618-CVE-2026-109619](https://github.com/xaviware/go-php2shell-scanner-CVE-2026-109618-CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/xaviware/go-php2shell-scanner-CVE-2026-109618-CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/xaviware/go-php2shell-scanner-CVE-2026-109618-CVE-2026-109619.svg)
- [https://github.com/1Nightlovel/CVE-2026-109619](https://github.com/1Nightlovel/CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/1Nightlovel/CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/1Nightlovel/CVE-2026-109619.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/Bugel/cve-2026-43499-m3q-azf1](https://github.com/Bugel/cve-2026-43499-m3q-azf1) :  ![starts](https://img.shields.io/github/stars/Bugel/cve-2026-43499-m3q-azf1.svg) ![forks](https://img.shields.io/github/forks/Bugel/cve-2026-43499-m3q-azf1.svg)
- [https://github.com/iamcuteclaw/cve-2026-43499](https://github.com/iamcuteclaw/cve-2026-43499) :  ![starts](https://img.shields.io/github/stars/iamcuteclaw/cve-2026-43499.svg) ![forks](https://img.shields.io/github/forks/iamcuteclaw/cve-2026-43499.svg)


## CVE-2025-47916
 Invision Community 5.0.0 before 5.0.7 allows remote code execution via crafted template strings to themeeditor.php. The issue lies within the themeeditor controller (file: /applications/core/modules/front/system/themeeditor.php), where a protected method named customCss can be invoked by unauthenticated users. This method passes the value of the content parameter to the Theme::makeProcessFunction() method; hence it is evaluated by the template engine. Accordingly, this can be exploited by unauthenticated attackers to inject and execute arbitrary PHP code by providing crafted template strings.

- [https://github.com/mrserializer/CVE-2025-47916](https://github.com/mrserializer/CVE-2025-47916) :  ![starts](https://img.shields.io/github/stars/mrserializer/CVE-2025-47916.svg) ![forks](https://img.shields.io/github/forks/mrserializer/CVE-2025-47916.svg)


## CVE-2025-29927
 Next.js is a React framework for building full-stack web applications. Starting in version 1.11.4 and prior to versions 12.3.5, 13.5.9, 14.2.25, and 15.2.3, it is possible to bypass authorization checks within a Next.js application, if the authorization check occurs in middleware. If patching to a safe version is infeasible, it is recommend that you prevent external user requests which contain the x-middleware-subrequest header from reaching your Next.js application. This vulnerability is fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3.

- [https://github.com/aleongx/CVE-2025-29927_Scanner](https://github.com/aleongx/CVE-2025-29927_Scanner) :  ![starts](https://img.shields.io/github/stars/aleongx/CVE-2025-29927_Scanner.svg) ![forks](https://img.shields.io/github/forks/aleongx/CVE-2025-29927_Scanner.svg)


## CVE-2025-24813
Users are recommended to upgrade to version 11.0.3, 10.1.35 or 9.0.99, which fixes the issue.

- [https://github.com/johnyProDev/CVE-2025-24813-PoC](https://github.com/johnyProDev/CVE-2025-24813-PoC) :  ![starts](https://img.shields.io/github/stars/johnyProDev/CVE-2025-24813-PoC.svg) ![forks](https://img.shields.io/github/forks/johnyProDev/CVE-2025-24813-PoC.svg)


## CVE-2025-21042
 Out-of-bounds write in libimagecodec.quram.so prior to SMR Apr-2025 Release 1 allows remote attackers to execute arbitrary code.

- [https://github.com/patricnilackshan/Samsung-CVE-2025-21042-Analysis](https://github.com/patricnilackshan/Samsung-CVE-2025-21042-Analysis) :  ![starts](https://img.shields.io/github/stars/patricnilackshan/Samsung-CVE-2025-21042-Analysis.svg) ![forks](https://img.shields.io/github/forks/patricnilackshan/Samsung-CVE-2025-21042-Analysis.svg)


## CVE-2025-10263
 Arm C1-Ultra, C1-Premium, Neoverse V3 & V3AE, Neoverse V2, Neoverse V1, Neoverse-N2, Neoverse-N1, Cortex-X925, Cortex-X4, Cortex-X3, Cortex-X2, Cortex-X1 & X1C, Cortex-A710, Cortex-A78, A78AE & A78C, Cortex-A77, Cortex-A76 & A76A may allow writes to resources owned by a higher exception level.

- [https://github.com/OkBruh/erratum4193794-ounce](https://github.com/OkBruh/erratum4193794-ounce) :  ![starts](https://img.shields.io/github/stars/OkBruh/erratum4193794-ounce.svg) ![forks](https://img.shields.io/github/forks/OkBruh/erratum4193794-ounce.svg)


## CVE-2025-2992
 A vulnerability classified as critical was found in Tenda FH1202 1.2.0.14(408). Affected by this vulnerability is an unknown functionality of the file /goform/AdvSetWrlsafeset of the component Web Management Interface. The manipulation leads to improper access controls. The attack can be launched remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/dexteon/nextjs-middleware-auth-bypass-cve-2025-29927](https://github.com/dexteon/nextjs-middleware-auth-bypass-cve-2025-29927) :  ![starts](https://img.shields.io/github/stars/dexteon/nextjs-middleware-auth-bypass-cve-2025-29927.svg) ![forks](https://img.shields.io/github/forks/dexteon/nextjs-middleware-auth-bypass-cve-2025-29927.svg)


## CVE-2024-58258
 SugarCRM before 13.0.4 and 14.x before 14.0.1 allows SSRF in the API module because a limited type of code injection can occur.

- [https://github.com/mrserializer/CVE-2024-58258](https://github.com/mrserializer/CVE-2024-58258) :  ![starts](https://img.shields.io/github/stars/mrserializer/CVE-2024-58258.svg) ![forks](https://img.shields.io/github/forks/mrserializer/CVE-2024-58258.svg)


## CVE-2024-39205
 An issue in pyload-ng v0.5.0b3.dev85 running under python3.11 or below allows attackers to execute arbitrary code via a crafted HTTP request.

- [https://github.com/tar1gan/exploit_CVE-2024-39205](https://github.com/tar1gan/exploit_CVE-2024-39205) :  ![starts](https://img.shields.io/github/stars/tar1gan/exploit_CVE-2024-39205.svg) ![forks](https://img.shields.io/github/forks/tar1gan/exploit_CVE-2024-39205.svg)


## CVE-2024-6387
 A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.

- [https://github.com/vkaushik-chef/regreSSHion](https://github.com/vkaushik-chef/regreSSHion) :  ![starts](https://img.shields.io/github/stars/vkaushik-chef/regreSSHion.svg) ![forks](https://img.shields.io/github/forks/vkaushik-chef/regreSSHion.svg)


## CVE-2023-33831
 A remote command execution (RCE) vulnerability in the /api/runscript endpoint of FUXA 1.1.13 allows attackers to execute arbitrary commands via a crafted POST request.

- [https://github.com/tar1gan/exploit_CVE-2023-33831](https://github.com/tar1gan/exploit_CVE-2023-33831) :  ![starts](https://img.shields.io/github/stars/tar1gan/exploit_CVE-2023-33831.svg) ![forks](https://img.shields.io/github/forks/tar1gan/exploit_CVE-2023-33831.svg)


## CVE-2023-27163
 request-baskets up to v1.2.1 was discovered to contain a Server-Side Request Forgery (SSRF) via the component /api/baskets/{name}. This vulnerability allows attackers to access network resources and sensitive information via a crafted API request.

- [https://github.com/tar1gan/exploit_CVE-2023-27163](https://github.com/tar1gan/exploit_CVE-2023-27163) :  ![starts](https://img.shields.io/github/stars/tar1gan/exploit_CVE-2023-27163.svg) ![forks](https://img.shields.io/github/forks/tar1gan/exploit_CVE-2023-27163.svg)


## CVE-2023-0297
 Code Injection in GitHub repository pyload/pyload prior to 0.5.0b3.dev31.

- [https://github.com/tar1gan/exploit_CVE-2023-0297](https://github.com/tar1gan/exploit_CVE-2023-0297) :  ![starts](https://img.shields.io/github/stars/tar1gan/exploit_CVE-2023-0297.svg) ![forks](https://img.shields.io/github/forks/tar1gan/exploit_CVE-2023-0297.svg)


## CVE-2022-35914
 /vendor/htmlawed/htmlawed/htmLawedTest.php in the htmlawed module for GLPI through 10.0.2 allows PHP code injection.

- [https://github.com/tar1gan/exploit_CVE-2022-35914](https://github.com/tar1gan/exploit_CVE-2022-35914) :  ![starts](https://img.shields.io/github/stars/tar1gan/exploit_CVE-2022-35914.svg) ![forks](https://img.shields.io/github/forks/tar1gan/exploit_CVE-2022-35914.svg)


## CVE-2022-24112
 An attacker can abuse the batch-requests plugin to send requests to bypass the IP restriction of Admin API. A default configuration of Apache APISIX (with default API key) is vulnerable to remote code execution. When the admin key was changed or the port of Admin API was changed to a port different from the data panel, the impact is lower. But there is still a risk to bypass the IP restriction of Apache APISIX's data panel. There is a check in the batch-requests plugin which overrides the client IP with its real remote IP. But due to a bug in the code, this check can be bypassed.

- [https://github.com/tar1gan/exploit_CVE-2022-24112](https://github.com/tar1gan/exploit_CVE-2022-24112) :  ![starts](https://img.shields.io/github/stars/tar1gan/exploit_CVE-2022-24112.svg) ![forks](https://img.shields.io/github/forks/tar1gan/exploit_CVE-2022-24112.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/LayarKacaSiber/CVE-2021-41773](https://github.com/LayarKacaSiber/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/LayarKacaSiber/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/LayarKacaSiber/CVE-2021-41773.svg)
- [https://github.com/redspy-sec/CVE-2021-41773](https://github.com/redspy-sec/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/redspy-sec/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/redspy-sec/CVE-2021-41773.svg)


## CVE-2017-7494
 Samba since version 3.5.0 and before 4.6.4, 4.5.10 and 4.4.14 is vulnerable to remote code execution vulnerability, allowing a malicious client to upload a shared library to a writable share, and then cause the server to load and execute it.

- [https://github.com/TarunYenni/Sambacry-exploit-CVE-2017-7494-go](https://github.com/TarunYenni/Sambacry-exploit-CVE-2017-7494-go) :  ![starts](https://img.shields.io/github/stars/TarunYenni/Sambacry-exploit-CVE-2017-7494-go.svg) ![forks](https://img.shields.io/github/forks/TarunYenni/Sambacry-exploit-CVE-2017-7494-go.svg)


## CVE-2014-6271
 GNU Bash through 4.3 processes trailing strings after function definitions in the values of environment variables, which allows remote attackers to execute arbitrary code via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution, aka "ShellShock."  NOTE: the original fix for this issue was incorrect; CVE-2014-7169 has been assigned to cover the vulnerability that is still present after the incorrect fix.

- [https://github.com/ambjlou/it355-lab4-enterprise-lan-security](https://github.com/ambjlou/it355-lab4-enterprise-lan-security) :  ![starts](https://img.shields.io/github/stars/ambjlou/it355-lab4-enterprise-lan-security.svg) ![forks](https://img.shields.io/github/forks/ambjlou/it355-lab4-enterprise-lan-security.svg)


## CVE-2013-4786
 The IPMI 2.0 specification supports RMCP+ Authenticated Key-Exchange Protocol (RAKP) authentication, which allows remote attackers to obtain password hashes and conduct offline password guessing attacks by obtaining the HMAC from a RAKP message 2 response from a BMC.

- [https://github.com/FraiOnTheNet/Writeup-Baremetal-Dockerlabs](https://github.com/FraiOnTheNet/Writeup-Baremetal-Dockerlabs) :  ![starts](https://img.shields.io/github/stars/FraiOnTheNet/Writeup-Baremetal-Dockerlabs.svg) ![forks](https://img.shields.io/github/forks/FraiOnTheNet/Writeup-Baremetal-Dockerlabs.svg)

