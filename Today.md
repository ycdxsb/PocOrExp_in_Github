# Update 2026-11-30
## CVE-2026-138154
 POSTAL 2 before build 26810491 contains a sandbox escape vulnerability that allows malicious Steam Workshop mods to execute code by calling ConsoleCommand with a start file URI. Attackers can ship a batch file in a mod at the predictable workshop install path and launch it via ShellExecuteW, executing commands as the player on Windows.

- [https://github.com/drbloop2000/Postal2-RCE](https://github.com/drbloop2000/Postal2-RCE) :  ![starts](https://img.shields.io/github/stars/drbloop2000/Postal2-RCE.svg) ![forks](https://img.shields.io/github/forks/drbloop2000/Postal2-RCE.svg)


## CVE-2026-137974
 A flaw was found in tuned. This vulnerability allows local privilege escalation because the spindown-disk profile script does not properly validate filesystem mount sources before executing remount operations with root privileges. A local user capable of creating user-space filesystems can craft a malicious mount entry to execute arbitrary commands as root.

- [https://github.com/D7EAD/CVE-2026-137974](https://github.com/D7EAD/CVE-2026-137974) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-137974.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-137974.svg)


## CVE-2026-137907
 FFmpeg 3.0 before 8.1.3 contains a heap buffer overflow vulnerability in libavfilter/vf_boxblur.c because query_formats() accepts pixel formats deeper than 16 bits while the blur temporary buffers hold only 2 bytes per pixel. Attackers can supply crafted 32-bit float media, such as PFM or OpenEXR images, that when processed by the boxblur filter overflow the temporary buffers, crashing applications or possibly executing code.

- [https://github.com/googlesky/CVE-2026-137907](https://github.com/googlesky/CVE-2026-137907) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-137907.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-137907.svg)


## CVE-2026-133742
 Incorrect permission assignment for critical resource in the media management functionality of Progress Software Sitefinity versions before 14.4.8154, from 15.0.8200 before 15.0.8236, from 15.1.8300 before 15.1.8337, from 15.2.8400 before 15.2.8444, from 15.3.8500 before 15.3.8533, and from 15.4.8600 before 15.4.8642 allows unauthorized modification of media library content under certain configurations.

- [https://github.com/tryformy/CVE-2026-133742](https://github.com/tryformy/CVE-2026-133742) :  ![starts](https://img.shields.io/github/stars/tryformy/CVE-2026-133742.svg) ![forks](https://img.shields.io/github/forks/tryformy/CVE-2026-133742.svg)


## CVE-2026-133336
 Joomla Extension - chronoengine.com - Unauthenticated arbitrary file upload in ChronoForms extension 8.0.0-8.0.53 - When the Filename Provider option of a file field is used, the file extension check is performed against the original client filename instead of the final stored filename, allowing unauthenticated users to upload files with dangerous extensions. Fixed in 8.0.54.

- [https://github.com/Rayaauy/CVE-2026-133336](https://github.com/Rayaauy/CVE-2026-133336) :  ![starts](https://img.shields.io/github/stars/Rayaauy/CVE-2026-133336.svg) ![forks](https://img.shields.io/github/forks/Rayaauy/CVE-2026-133336.svg)


## CVE-2026-133250
 @fastify/middie is the middleware engine for the Fastify web framework. In versions up to and including 9.3.7, middie matches path-scoped middleware against its own reading of the request path, which can differ from the path Fastify's router uses to dispatch the request. When the two disagree, the router can route a request to a handler covered by a middleware mount while middie skips that middleware, so an unauthenticated client reaches a handler that an authentication, authorization, or rate-limiting middleware was meant to protect, with no special configuration required. The mismatch is triggered by empty parameter or wildcard values, request targets that do not begin with a slash, and literal percent characters in a mount path. The issue is fixed in @fastify/middie 9.3.8, and users should upgrade to 9.3.8 or later.

- [https://github.com/googlesky/CVE-2026-133250](https://github.com/googlesky/CVE-2026-133250) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-133250.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-133250.svg)


## CVE-2026-129863
 GitBucket through 4.48.0 contains an incorrect authorization vulnerability that allows authenticated users to edit and merge other users' pull requests because the PATCH pulls and PUT pulls merge REST API endpoints only check read access. Attackers can close, reopen, retitle, retarget, or merge pull requests into the base branch without write permission on public repositories or as private-repository guest collaborators.

- [https://github.com/n4n45h1/CVE-2026-129863](https://github.com/n4n45h1/CVE-2026-129863) :  ![starts](https://img.shields.io/github/stars/n4n45h1/CVE-2026-129863.svg) ![forks](https://img.shields.io/github/forks/n4n45h1/CVE-2026-129863.svg)


## CVE-2026-129496
This issue affects PHP versions before 8.2.36, 8.3.* before 8.3.37, 8.4.* before 8.4.28 and 8.5.* before 8.5.13.

- [https://github.com/trustrgb/cve-2026-129496-poc](https://github.com/trustrgb/cve-2026-129496-poc) :  ![starts](https://img.shields.io/github/stars/trustrgb/cve-2026-129496-poc.svg) ![forks](https://img.shields.io/github/forks/trustrgb/cve-2026-129496-poc.svg)


## CVE-2026-125812
 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') vulnerability in WP Media WP Rocket wp-rocket allows Path Traversal.This issue affects WP Rocket: from n/a before 3.24.2.

- [https://github.com/dinosn/cve-2026-125812-poc](https://github.com/dinosn/cve-2026-125812-poc) :  ![starts](https://img.shields.io/github/stars/dinosn/cve-2026-125812-poc.svg) ![forks](https://img.shields.io/github/forks/dinosn/cve-2026-125812-poc.svg)


## CVE-2026-111497
Users need to update any Brotli libraries or binaries between 1.0.3 through 1.2.0 to the latest available version: 1.0.10 or 1.1.1 or 1.2.1.

- [https://github.com/Tenrion618/brscan](https://github.com/Tenrion618/brscan) :  ![starts](https://img.shields.io/github/stars/Tenrion618/brscan.svg) ![forks](https://img.shields.io/github/forks/Tenrion618/brscan.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/aapplle/uhidroot](https://github.com/aapplle/uhidroot) :  ![starts](https://img.shields.io/github/stars/aapplle/uhidroot.svg) ![forks](https://img.shields.io/github/forks/aapplle/uhidroot.svg)


## CVE-2026-99362
an error returned from SEQUENCE.

- [https://github.com/Quaerendir/cve-2026-99362-audit](https://github.com/Quaerendir/cve-2026-99362-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-99362-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-99362-audit.svg)
- [https://github.com/al00000000al/nfs2root_demo](https://github.com/al00000000al/nfs2root_demo) :  ![starts](https://img.shields.io/github/stars/al00000000al/nfs2root_demo.svg) ![forks](https://img.shields.io/github/forks/al00000000al/nfs2root_demo.svg)


## CVE-2026-99233
file-event_call before adjusting se-ref.

- [https://github.com/gsymasd/CVE-2026-99233](https://github.com/gsymasd/CVE-2026-99233) :  ![starts](https://img.shields.io/github/stars/gsymasd/CVE-2026-99233.svg) ![forks](https://img.shields.io/github/forks/gsymasd/CVE-2026-99233.svg)


## CVE-2026-98499
such a descriptor trips KASAN before the patch and not after it.

- [https://github.com/aapplle/uhidroot](https://github.com/aapplle/uhidroot) :  ![starts](https://img.shields.io/github/stars/aapplle/uhidroot.svg) ![forks](https://img.shields.io/github/forks/aapplle/uhidroot.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/laobinggunzhao-lab/TimerRoot-Next](https://github.com/laobinggunzhao-lab/TimerRoot-Next) :  ![starts](https://img.shields.io/github/stars/laobinggunzhao-lab/TimerRoot-Next.svg) ![forks](https://img.shields.io/github/forks/laobinggunzhao-lab/TimerRoot-Next.svg)


## CVE-2026-53361
Let's set gc_in_progress to true in unix_gc().

- [https://github.com/Subtle-profound/ExtractKit-53361](https://github.com/Subtle-profound/ExtractKit-53361) :  ![starts](https://img.shields.io/github/stars/Subtle-profound/ExtractKit-53361.svg) ![forks](https://img.shields.io/github/forks/Subtle-profound/ExtractKit-53361.svg)


## CVE-2026-48907
 A vulnerability in the JCE editor extension for Joomla allows the creation of new editor profiles for unauthenticated users, ultimately resulting in PHP code upload and execution.

- [https://github.com/aramosf/poc-cve-2026-48907](https://github.com/aramosf/poc-cve-2026-48907) :  ![starts](https://img.shields.io/github/stars/aramosf/poc-cve-2026-48907.svg) ![forks](https://img.shields.io/github/forks/aramosf/poc-cve-2026-48907.svg)


## CVE-2026-43366
checks.

- [https://github.com/hiighbob/yoc-probe](https://github.com/hiighbob/yoc-probe) :  ![starts](https://img.shields.io/github/stars/hiighbob/yoc-probe.svg) ![forks](https://img.shields.io/github/forks/hiighbob/yoc-probe.svg)


## CVE-2026-18322
 The Smart Popup by Supsystic plugin for WordPress is vulnerable to Privilege Escalation in all versions up to, and including, 1.12.0. This is due to a permission map collision in the `havePermissions()` function in `classes/frame.php`, where `array_merge()` overwrites the popup module's administrator-restricted method list with the base controller's value, silently removing `save` from protected actions; this is compounded by the subscription confirmation email embedding the same generic `pps_nonce` that the unauthenticated `wp_ajax_nopriv_save` endpoint accepts, and by the complete absence of any server-side role allowlist in `createWpSubscriber()`. This makes it possible for unauthenticated attackers to submit a crafted POST request to `admin-ajax.php` using a nonce obtained from a public subscription confirmation email, setting `params[tpl][sub_wp_create_user_role]` to `administrator` via the exposed `popupControllerPps::save()` action, and then triggering the stored confirmation flow to create a persistent WordPress Administrator account with attacker-chosen credentials.

- [https://github.com/im0xfay/CVE-2026-18322](https://github.com/im0xfay/CVE-2026-18322) :  ![starts](https://img.shields.io/github/stars/im0xfay/CVE-2026-18322.svg) ![forks](https://img.shields.io/github/forks/im0xfay/CVE-2026-18322.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/MorphingYU/CVE-2026-109619](https://github.com/MorphingYU/CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/MorphingYU/CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/MorphingYU/CVE-2026-109619.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/MoisesTapia/http-react2shell](https://github.com/MoisesTapia/http-react2shell) :  ![starts](https://img.shields.io/github/stars/MoisesTapia/http-react2shell.svg) ![forks](https://img.shields.io/github/forks/MoisesTapia/http-react2shell.svg)


## CVE-2025-54416
 tj-actions/branch-names is a Github actions repository that contains workflows to retrieve branch or tag names with support for all events. In versions 8.2.1 and below, a critical vulnerability has been identified in the tj-actions/branch-names' GitHub Action workflow which allows arbitrary command execution in downstream workflows. This issue arises due to inconsistent input sanitization and unescaped output, enabling malicious actors to exploit specially crafted branch names or tags. While internal sanitization mechanisms have been implemented, the action outputs remain vulnerable, exposing consuming workflows to significant security risks. This is fixed in version 9.0.0

- [https://github.com/Sayre-Tnunu/actions-hardening-showcase](https://github.com/Sayre-Tnunu/actions-hardening-showcase) :  ![starts](https://img.shields.io/github/stars/Sayre-Tnunu/actions-hardening-showcase.svg) ![forks](https://img.shields.io/github/forks/Sayre-Tnunu/actions-hardening-showcase.svg)


## CVE-2025-43529
 A use-after-free issue was addressed with improved memory management. This issue is fixed in Safari 26.2, iOS 18.7.3 and iPadOS 18.7.3, iOS 26.2 and iPadOS 26.2, macOS Tahoe 26.2, tvOS 26.2, visionOS 26.2, watchOS 26.2. Processing maliciously crafted web content may lead to arbitrary code execution. Apple is aware of a report that this issue may have been exploited in an extremely sophisticated attack against specific targeted individuals on versions of iOS before iOS 26. CVE-2025-14174 was also issued in response to this report.

- [https://github.com/bromhobit/WebKitShield-RootHide](https://github.com/bromhobit/WebKitShield-RootHide) :  ![starts](https://img.shields.io/github/stars/bromhobit/WebKitShield-RootHide.svg) ![forks](https://img.shields.io/github/forks/bromhobit/WebKitShield-RootHide.svg)


## CVE-2025-31277
 The issue was addressed with improved memory handling. This issue is fixed in Safari 18.6, iOS 18.6 and iPadOS 18.6, macOS Sequoia 15.6, tvOS 18.6, visionOS 2.6, watchOS 11.6. Processing maliciously crafted web content may lead to memory corruption.

- [https://github.com/bromhobit/WebKitShield-RootHide](https://github.com/bromhobit/WebKitShield-RootHide) :  ![starts](https://img.shields.io/github/stars/bromhobit/WebKitShield-RootHide.svg) ![forks](https://img.shields.io/github/forks/bromhobit/WebKitShield-RootHide.svg)


## CVE-2025-14174
 Out of bounds memory access in ANGLE in Google Chrome on Mac prior to 143.0.7499.110 allowed a remote attacker to perform out of bounds memory access via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/bromhobit/WebKitShield-RootHide](https://github.com/bromhobit/WebKitShield-RootHide) :  ![starts](https://img.shields.io/github/stars/bromhobit/WebKitShield-RootHide.svg) ![forks](https://img.shields.io/github/forks/bromhobit/WebKitShield-RootHide.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-build-metadata](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-build-metadata) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-build-metadata.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-build-metadata.svg)


## CVE-2024-3661
 DHCP can add routes to a client’s routing table via the classless static route option (121). VPN-based security solutions that rely on routes to redirect traffic can be forced to leak traffic over the physical interface. An attacker on the same local network can read, disrupt, or possibly modify network traffic that was expected to be protected by the VPN.

- [https://github.com/stevenhainley/frameeagle](https://github.com/stevenhainley/frameeagle) :  ![starts](https://img.shields.io/github/stars/stevenhainley/frameeagle.svg) ![forks](https://img.shields.io/github/forks/stevenhainley/frameeagle.svg)


## CVE-2024-2319
 Cross-Site Scripting (XSS) vulnerability in the Django MarkdownX project, affecting version 4.0.2. An attacker could store a specially crafted JavaScript payload in the upload functionality due to lack of proper sanitisation of JavaScript elements.

- [https://github.com/Yasinnozbek/django-markdownx-cve-2024-2319-poc](https://github.com/Yasinnozbek/django-markdownx-cve-2024-2319-poc) :  ![starts](https://img.shields.io/github/stars/Yasinnozbek/django-markdownx-cve-2024-2319-poc.svg) ![forks](https://img.shields.io/github/forks/Yasinnozbek/django-markdownx-cve-2024-2319-poc.svg)


## CVE-2022-42889
 Apache Commons Text performs variable interpolation, allowing properties to be dynamically evaluated and expanded. The standard format for interpolation is "${prefix:name}", where "prefix" is used to locate an instance of org.apache.commons.text.lookup.StringLookup that performs the interpolation. Starting with version 1.5 and continuing through 1.9, the set of default Lookup instances included interpolators that could result in arbitrary code execution or contact with remote servers. These lookups are: - "script" - execute expressions using the JVM script execution engine (javax.script) - "dns" - resolve dns records - "url" - load values from urls, including from remote servers Applications using the interpolation defaults in the affected versions may be vulnerable to remote code execution or unintentional contact with remote servers if untrusted configuration values are used. Users are recommended to upgrade to Apache Commons Text 1.10.0, which disables the problematic interpolators by default.

- [https://github.com/Zhaoyi-Fan/text4shell-request-poc](https://github.com/Zhaoyi-Fan/text4shell-request-poc) :  ![starts](https://img.shields.io/github/stars/Zhaoyi-Fan/text4shell-request-poc.svg) ![forks](https://img.shields.io/github/forks/Zhaoyi-Fan/text4shell-request-poc.svg)


## CVE-2021-42574
 An issue was discovered in the Bidirectional Algorithm in the Unicode Specification through 14.0. It permits the visual reordering of characters via control sequences, which can be used to craft source code that renders different logic than the logical ordering of tokens ingested by compilers and interpreters. Adversaries can leverage this to encode source code for compilers accepting Unicode such that targeted vulnerabilities are introduced invisibly to human reviewers. NOTE: the Unicode Consortium offers the following alternative approach to presenting this concern. An issue is noted in the nature of international text that can affect applications that implement support for The Unicode Standard and the Unicode Bidirectional Algorithm (all versions). Due to text display behavior when text includes left-to-right and right-to-left characters, the visual order of tokens may be different from their logical order. Additionally, control characters needed to fully support the requirements of bidirectional text can further obfuscate the logical order of tokens. Unless mitigated, an adversary could craft source code such that the ordering of tokens perceived by human reviewers does not match what will be processed by a compiler/interpreter/etc. The Unicode Consortium has documented this class of vulnerability in its document, Unicode Technical Report #36, Unicode Security Considerations. The Unicode Consortium also provides guidance on mitigations for this class of issues in Unicode Technical Standard #39, Unicode Security Mechanisms, and in Unicode Standard Annex #31, Unicode Identifier and Pattern Syntax. Also, the BIDI specification allows applications to tailor the implementation in ways that can mitigate misleading visual reordering in program text; see HL4 in Unicode Standard Annex #9, Unicode Bidirectional Algorithm.

- [https://github.com/Kishan-shah12/Personal-Data-Leak-Detector](https://github.com/Kishan-shah12/Personal-Data-Leak-Detector) :  ![starts](https://img.shields.io/github/stars/Kishan-shah12/Personal-Data-Leak-Detector.svg) ![forks](https://img.shields.io/github/forks/Kishan-shah12/Personal-Data-Leak-Detector.svg)


## CVE-2020-25213
 The File Manager (wp-file-manager) plugin before 6.9 for WordPress allows remote attackers to upload and execute arbitrary PHP code because it renames an unsafe example elFinder connector file to have the .php extension. This, for example, allows attackers to run the elFinder upload (or mkfile and put) command to write PHP code into the wp-content/plugins/wp-file-manager/lib/files/ directory. This was exploited in the wild in August and September 2020.

- [https://github.com/yaikgz18/wp-file-manager-cve-2020-25213](https://github.com/yaikgz18/wp-file-manager-cve-2020-25213) :  ![starts](https://img.shields.io/github/stars/yaikgz18/wp-file-manager-cve-2020-25213.svg) ![forks](https://img.shields.io/github/forks/yaikgz18/wp-file-manager-cve-2020-25213.svg)


## CVE-2019-16098
 The driver in Micro-Star MSI Afterburner 4.6.2.15658 (aka RTCore64.sys and RTCore32.sys) allows any authenticated user to read and write to arbitrary memory, I/O ports, and MSRs. This can be exploited for privilege escalation, code execution under high privileges, and information disclosure. These signed drivers can also be used to bypass the Microsoft driver-signing policy to deploy malicious code.

- [https://github.com/00xAuto/RTCore64.sys-CVE-2019-16098-Writeup](https://github.com/00xAuto/RTCore64.sys-CVE-2019-16098-Writeup) :  ![starts](https://img.shields.io/github/stars/00xAuto/RTCore64.sys-CVE-2019-16098-Writeup.svg) ![forks](https://img.shields.io/github/forks/00xAuto/RTCore64.sys-CVE-2019-16098-Writeup.svg)


## CVE-2017-11882
 Microsoft Office 2007 Service Pack 3, Microsoft Office 2010 Service Pack 2, Microsoft Office 2013 Service Pack 1, and Microsoft Office 2016 allow an attacker to run arbitrary code in the context of the current user by failing to properly handle objects in memory, aka "Microsoft Office Memory Corruption Vulnerability". This CVE ID is unique from CVE-2017-11884.

- [https://github.com/ugartificalg8djpg/SOC114-Phishing-Malware-Containment](https://github.com/ugartificalg8djpg/SOC114-Phishing-Malware-Containment) :  ![starts](https://img.shields.io/github/stars/ugartificalg8djpg/SOC114-Phishing-Malware-Containment.svg) ![forks](https://img.shields.io/github/forks/ugartificalg8djpg/SOC114-Phishing-Malware-Containment.svg)


## CVE-2012-5958
 Stack-based buffer overflow in the unique_service_name function in ssdp/ssdp_server.c in the SSDP parser in the portable SDK for UPnP Devices (aka libupnp, formerly the Intel SDK for UPnP devices) before 1.6.18 allows remote attackers to execute arbitrary code via a UDP packet with a crafted string that is not properly handled after a certain pointer subtraction.

- [https://github.com/T4EY4NN/upnp-cve-2012-lab](https://github.com/T4EY4NN/upnp-cve-2012-lab) :  ![starts](https://img.shields.io/github/stars/T4EY4NN/upnp-cve-2012-lab.svg) ![forks](https://img.shields.io/github/forks/T4EY4NN/upnp-cve-2012-lab.svg)


## CVE-2012-2982
 file/show.cgi in Webmin 1.590 and earlier allows remote authenticated users to execute arbitrary commands via an invalid character in a pathname, as demonstrated by a | (pipe) character.

- [https://github.com/YunesMa/CVE-2012-2982-PoC](https://github.com/YunesMa/CVE-2012-2982-PoC) :  ![starts](https://img.shields.io/github/stars/YunesMa/CVE-2012-2982-PoC.svg) ![forks](https://img.shields.io/github/forks/YunesMa/CVE-2012-2982-PoC.svg)


## CVE-2006-3464
 TIFF library (libtiff) before 3.8.2 allows context-dependent attackers to pass numeric range checks and possibly execute code, and trigger assert errors, via large offset values in a TIFF directory that lead to an integer overflow and other unspecified vectors involving "unchecked arithmetic operations".

- [https://github.com/vitural2904/libtiff-cve-2006-3464](https://github.com/vitural2904/libtiff-cve-2006-3464) :  ![starts](https://img.shields.io/github/stars/vitural2904/libtiff-cve-2006-3464.svg) ![forks](https://img.shields.io/github/forks/vitural2904/libtiff-cve-2006-3464.svg)

