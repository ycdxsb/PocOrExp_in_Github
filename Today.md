# Update 2026-12-01
## CVE-2026-138294
 GPAC before 26.07.0 contains a path traversal vulnerability in the httpout filter that allows unauthenticated remote attackers to read files outside the rdirs root by sending unnormalized request paths. Attackers can send GET or HEAD requests containing ../ or %2e%2e%2f sequences to read configuration files, TLS private keys, or credentials readable by the gpac process.

- [https://github.com/rxsklife/CVE-2026-138294](https://github.com/rxsklife/CVE-2026-138294) :  ![starts](https://img.shields.io/github/stars/rxsklife/CVE-2026-138294.svg) ![forks](https://img.shields.io/github/forks/rxsklife/CVE-2026-138294.svg)


## CVE-2026-133323
 A vulnerability in the Audio, Web, and Video Conferencing (AWV) component of Mitel MiCollab through 10.3 (10.3.0.18) could allow an unauthenticated attacker to conduct a blind command injection attack due to insufficient parameter sanitization. A successful exploit could allow an attacker to execute arbitrary commands within the context of the system. This is MTLVULN-1864.

- [https://github.com/mehmet-emir-eroglu/CVE-2026-133323](https://github.com/mehmet-emir-eroglu/CVE-2026-133323) :  ![starts](https://img.shields.io/github/stars/mehmet-emir-eroglu/CVE-2026-133323.svg) ![forks](https://img.shields.io/github/forks/mehmet-emir-eroglu/CVE-2026-133323.svg)


## CVE-2026-125812
 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') vulnerability in WP Media WP Rocket wp-rocket allows Path Traversal.This issue affects WP Rocket: from n/a before 3.24.2.

- [https://github.com/foxcornlab/wp-rocket-scanner](https://github.com/foxcornlab/wp-rocket-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/wp-rocket-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/wp-rocket-scanner.svg)


## CVE-2026-123890
Telco Cloud Platform 3.0, 4.x, 5.0.x, 5.1.x, 5.2 and Telco Cloud Infrastructure 3.0 are also affected (see KB463116).

- [https://github.com/mehmet-emir-eroglu/CVE-2026-123890](https://github.com/mehmet-emir-eroglu/CVE-2026-123890) :  ![starts](https://img.shields.io/github/stars/mehmet-emir-eroglu/CVE-2026-123890.svg) ![forks](https://img.shields.io/github/forks/mehmet-emir-eroglu/CVE-2026-123890.svg)


## CVE-2026-114509
 Laravel is a web application framework. Prior to 12.68.0 and 13.29.0, TokenGuard configured as a standard token-based API guard does not reject a crafted non-string credential. Under affected MySQL or MariaDB configurations, the authentication lookup can match an unintended existing user, allowing an unauthenticated attacker to bypass authentication and take over an account on routes protected by TokenGuard. This issue is fixed in versions 12.68.0 and 13.29.0.

- [https://github.com/douglasmun/CVE-2026-114509-LaravelGuard-lab](https://github.com/douglasmun/CVE-2026-114509-LaravelGuard-lab) :  ![starts](https://img.shields.io/github/stars/douglasmun/CVE-2026-114509-LaravelGuard-lab.svg) ![forks](https://img.shields.io/github/forks/douglasmun/CVE-2026-114509-LaravelGuard-lab.svg)


## CVE-2026-113425
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/OV-0-VO/CVE-2026-113425-RCE-PoC](https://github.com/OV-0-VO/CVE-2026-113425-RCE-PoC) :  ![starts](https://img.shields.io/github/stars/OV-0-VO/CVE-2026-113425-RCE-PoC.svg) ![forks](https://img.shields.io/github/forks/OV-0-VO/CVE-2026-113425-RCE-PoC.svg)


## CVE-2026-112393
 Pillow is a Python imaging library. From 2.0.0 until 13.0.0, Pillow has a heap buffer overflow and stale-heap disclosure in _tiffWriteProc when saving compressed TIFF data through libtiff to a target without a usable fileno(), such as BytesIO. The callback sizes its allocation from the prior buffer size instead of the current write position, allowing an attacker-controlled out-of-line TIFF tag or retained ICC profile to be copied beyond the allocation after libtiff seeks forward. This overflow can crash the process and may allow code execution. Independently, unwritten alignment gaps in compressed TIFF output larger than 64 KiB can disclose stale heap bytes without a crafted tag. File paths and targets with real file descriptors are unaffected. This issue is fixed in version 13.0.0.

- [https://github.com/googlesky/CVE-2026-112393](https://github.com/googlesky/CVE-2026-112393) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-112393.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-112393.svg)


## CVE-2026-111183
The specific flaw exists within the processing of RTP payload elements. The issue results from the lack of proper validation of the length of user-supplied data prior to copying it to a heap-based buffer. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-31143.

- [https://github.com/googlesky/CVE-2026-111183](https://github.com/googlesky/CVE-2026-111183) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-111183.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-111183.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/jing032-ai/pd2505-oneroot](https://github.com/jing032-ai/pd2505-oneroot) :  ![starts](https://img.shields.io/github/stars/jing032-ai/pd2505-oneroot.svg) ![forks](https://img.shields.io/github/forks/jing032-ai/pd2505-oneroot.svg)


## CVE-2026-99477
[akpm@linux-foundation.org: remove unneeded & undesirable test for !mm]

- [https://github.com/Adiakys/CVE-2026-99477](https://github.com/Adiakys/CVE-2026-99477) :  ![starts](https://img.shields.io/github/stars/Adiakys/CVE-2026-99477.svg) ![forks](https://img.shields.io/github/forks/Adiakys/CVE-2026-99477.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/AwesomeHyper/HyperBreak-App](https://github.com/AwesomeHyper/HyperBreak-App) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/HyperBreak-App.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/HyperBreak-App.svg)
- [https://github.com/lovelisy/CVE-2026-98260-GhostKey](https://github.com/lovelisy/CVE-2026-98260-GhostKey) :  ![starts](https://img.shields.io/github/stars/lovelisy/CVE-2026-98260-GhostKey.svg) ![forks](https://img.shields.io/github/forks/lovelisy/CVE-2026-98260-GhostKey.svg)


## CVE-2026-97689
 urllib3 is an HTTP client library for Python. From 1.10.3 until 2.8.0, the HTTPResponse.read_chunked and HTTPResponse.stream methods can allocate unbounded memory because the streaming chunk parser buffers the chunk-size field until newline or EOF without a length bound. The trigger is that a malicious server returns Transfer-Encoding: chunked followed by a very long run of bytes without a newline. The attack mechanism is that a malicious HTTP server sends a very long unterminated chunk-size line. The impact is that unbounded memory allocation can exhaust the client process. This issue is fixed in version 2.8.0.

- [https://github.com/SSH-PuR66/afterimage](https://github.com/SSH-PuR66/afterimage) :  ![starts](https://img.shields.io/github/stars/SSH-PuR66/afterimage.svg) ![forks](https://img.shields.io/github/forks/SSH-PuR66/afterimage.svg)


## CVE-2026-88771
This issue affects ADC: before 14.1-73.37, before 13.1-64.23, before 14.1-73.37 FIPS, and before 13.1.37.279 FIPS and NDcPP; Gateway: before 14.1-73.37 and before 13.1-64.23 leading to an unauthenticated attacker to execute arbitrary commands.

- [https://github.com/joomo-enterprises/netscaler](https://github.com/joomo-enterprises/netscaler) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/netscaler.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/netscaler.svg)


## CVE-2026-88235
 Unintended proxy or intermediary ('confused deputy') in Servicing Stack Updates allows an authorized attacker to elevate privileges locally.

- [https://github.com/wa6n3r/CVE-2026-88235](https://github.com/wa6n3r/CVE-2026-88235) :  ![starts](https://img.shields.io/github/stars/wa6n3r/CVE-2026-88235.svg) ![forks](https://img.shields.io/github/forks/wa6n3r/CVE-2026-88235.svg)


## CVE-2026-85046
 Type confusion in V8 in Google Chrome prior to 152.0.7977.82 allowed a remote attacker to execute arbitrary code inside the sandbox via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/joomo-enterprises/chrome](https://github.com/joomo-enterprises/chrome) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/chrome.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/chrome.svg)


## CVE-2026-44431
 urllib3 is an HTTP client library for Python. From 1.23 to before 2.7.0, cross-origin redirects followed from the low-level API via ProxyManager.connection_from_url().urlopen(..., assert_same_host=False) still forward these sensitive headers. This vulnerability is fixed in 2.7.0.

- [https://github.com/SSH-PuR66/afterimage](https://github.com/SSH-PuR66/afterimage) :  ![starts](https://img.shields.io/github/stars/SSH-PuR66/afterimage.svg) ![forks](https://img.shields.io/github/forks/SSH-PuR66/afterimage.svg)


## CVE-2026-43964
 Postfix before 3.8.16, 3.9 before 3.9.10, and 3.10 before 3.10.9 sometimes allows a buffer over-read and process crash via an enhanced status code that lacks text after the third number.

- [https://github.com/joomo-enterprises/postfix](https://github.com/joomo-enterprises/postfix) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/postfix.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/postfix.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/a23bc/ALI-AN00-cve-2026-43499](https://github.com/a23bc/ALI-AN00-cve-2026-43499) :  ![starts](https://img.shields.io/github/stars/a23bc/ALI-AN00-cve-2026-43499.svg) ![forks](https://img.shields.io/github/forks/a23bc/ALI-AN00-cve-2026-43499.svg)


## CVE-2026-43284
destination-frag path or fall back to skb_cow_data().

- [https://github.com/nmsglmg/temproot-tools-backup](https://github.com/nmsglmg/temproot-tools-backup) :  ![starts](https://img.shields.io/github/stars/nmsglmg/temproot-tools-backup.svg) ![forks](https://img.shields.io/github/forks/nmsglmg/temproot-tools-backup.svg)


## CVE-2026-41642
 GoBGP is an open source Border Gateway Protocol (BGP) implementation in the Go Programming Language. In version 4.3.0, a remote Denial of Service (DoS) vulnerability exists in GoBGP due to a nil pointer dereference. When a malformed BGP UPDATE message contains an unrecognized Path Attribute marked as "Well-known," the daemon fails to interrupt the message handling flow. This results in an illegal memory access and a full process crash (panic). This issue has been patched in version 4.4.0.

- [https://github.com/joomo-enterprises/gobgp](https://github.com/joomo-enterprises/gobgp) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/gobgp.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/gobgp.svg)


## CVE-2026-11824
 SQLite before 3.53.2 contains a heap-based buffer overflow vulnerability in the FTS5 full-text search extension that allows attackers to cause a crash or execute arbitrary code by supplying a crafted database with malicious continuation page metadata specifying a szLeaf value smaller than 4. Attackers can trigger an integer underflow in fts5ChunkIterate() causing an inflated remaining byte count during FTS5 MATCH query processing, leading to a heap buffer overflow of attacker-controlled data in applications compiled with SQLITE_ENABLE_FTS5.

- [https://github.com/googlesky/CVE-2026-11824](https://github.com/googlesky/CVE-2026-11824) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-11824.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-11824.svg)


## CVE-2026-9447
 A vulnerability was found in SourceCodester Simple POS and Inventory System 1.0. The impacted element is an unknown function of the file /user/search.php. Performing a manipulation of the argument Name results in sql injection. The attack is possible to be carried out remotely. The exploit has been made public and could be used.

- [https://github.com/toanln-cov/CVE-2026-94476](https://github.com/toanln-cov/CVE-2026-94476) :  ![starts](https://img.shields.io/github/stars/toanln-cov/CVE-2026-94476.svg) ![forks](https://img.shields.io/github/forks/toanln-cov/CVE-2026-94476.svg)


## CVE-2026-8933
Due to a flaw in how privilege boundaries or security sandboxes are initialized when the binary runs under limited ambient capabilities, a local, unprivileged attacker can exploit this behavior to bypass intended restrictions and execute arbitrary code. Successful exploitation allows the local user to elevate their privileges to full root authority.

- [https://github.com/d4ytox/CVE-2026-8933](https://github.com/d4ytox/CVE-2026-8933) :  ![starts](https://img.shields.io/github/stars/d4ytox/CVE-2026-8933.svg) ![forks](https://img.shields.io/github/forks/d4ytox/CVE-2026-8933.svg)


## CVE-2026-7473
This issue has been reported as being exploited in the wild.

- [https://github.com/joomo-enterprises/arista-eos](https://github.com/joomo-enterprises/arista-eos) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/arista-eos.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/arista-eos.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/TheMursalin/CVE-2026-109618](https://github.com/TheMursalin/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/TheMursalin/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/TheMursalin/CVE-2026-109618.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-build-metadata](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-build-metadata) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-build-metadata.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-build-metadata.svg)


## CVE-2025-47812
 In Wing FTP Server before 7.4.4. the user and admin web interfaces mishandle '\0' bytes, ultimately allowing injection of arbitrary Lua code into user session files. This can be used to execute arbitrary system commands with the privileges of the FTP service (root or SYSTEM by default). This is thus a remote code execution vulnerability that guarantees a total server compromise. This is also exploitable via anonymous FTP accounts.

- [https://github.com/0xrevers3r/CVE-2025-47812](https://github.com/0xrevers3r/CVE-2025-47812) :  ![starts](https://img.shields.io/github/stars/0xrevers3r/CVE-2025-47812.svg) ![forks](https://img.shields.io/github/forks/0xrevers3r/CVE-2025-47812.svg)


## CVE-2025-23061
 Mongoose before 8.9.5 can improperly use a nested $where filter with a populate() match, leading to search injection. NOTE: this issue exists because of an incomplete fix for CVE-2024-53900.

- [https://github.com/avgustavo/cve-2025-23061-usp](https://github.com/avgustavo/cve-2025-23061-usp) :  ![starts](https://img.shields.io/github/stars/avgustavo/cve-2025-23061-usp.svg) ![forks](https://img.shields.io/github/forks/avgustavo/cve-2025-23061-usp.svg)


## CVE-2025-21042
 Out-of-bounds write in libimagecodec.quram.so prior to SMR Apr-2025 Release 1 allows remote attackers to execute arbitrary code.

- [https://github.com/patricnilackshan/CVE-2025-21042-Analysis](https://github.com/patricnilackshan/CVE-2025-21042-Analysis) :  ![starts](https://img.shields.io/github/stars/patricnilackshan/CVE-2025-21042-Analysis.svg) ![forks](https://img.shields.io/github/forks/patricnilackshan/CVE-2025-21042-Analysis.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-3612
 A vulnerability, which was classified as problematic, was found in Demtec Graphytics 5.0.7. This affects an unknown part of the file /visualization of the component HTTP GET Parameter Handler. The manipulation leads to cross site scripting. It is possible to initiate the attack remotely. The exploit has been disclosed to the public and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/securifera/CVE-2025-36129_CVE-2023-27869](https://github.com/securifera/CVE-2025-36129_CVE-2023-27869) :  ![starts](https://img.shields.io/github/stars/securifera/CVE-2025-36129_CVE-2023-27869.svg) ![forks](https://img.shields.io/github/forks/securifera/CVE-2025-36129_CVE-2023-27869.svg)


## CVE-2024-0582
 A memory leak flaw was found in the Linux kernel’s io_uring functionality in how a user registers a buffer ring with IORING_REGISTER_PBUF_RING, mmap() it, and then frees it. This flaw allows a local user to crash or potentially escalate their privileges on the system.

- [https://github.com/river-kris/CVE-2024-0582](https://github.com/river-kris/CVE-2024-0582) :  ![starts](https://img.shields.io/github/stars/river-kris/CVE-2024-0582.svg) ![forks](https://img.shields.io/github/forks/river-kris/CVE-2024-0582.svg)


## CVE-2023-27869
 IBM Db2 JDBC Driver for Db2 for Linux, UNIX and Windows 10.5, 11.1, and 11.5 could allow a remote authenticated attacker to execute arbitrary code on the system, caused by an unchecked logger injection. By sending a specially crafted request using the named traceFile property, an attacker could exploit this vulnerability to execute arbitrary code on the system.  IBM X-Force ID:  249517.

- [https://github.com/securifera/CVE-2025-36129_CVE-2023-27869](https://github.com/securifera/CVE-2025-36129_CVE-2023-27869) :  ![starts](https://img.shields.io/github/stars/securifera/CVE-2025-36129_CVE-2023-27869.svg) ![forks](https://img.shields.io/github/forks/securifera/CVE-2025-36129_CVE-2023-27869.svg)


## CVE-2023-20198
 Cisco is providing an update for the ongoing investigation into observed exploitation of the web UI feature in Cisco IOS XE Software. We are updating the list of fixed releases and adding the Software Checker. Our investigation has determined that the actors exploited two previously unknown issues. The attacker first exploited CVE-2023-20198 to gain initial access and issued a privilege 15 command to create a local user and password combination. This allowed the user to log in with normal user access. The attacker then exploited another component of the web UI feature, leveraging the new local user to elevate privilege to root and write the implant to the file system. Cisco has assigned CVE-2023-20273 to this issue. CVE-2023-20198 has been assigned a CVSS Score of 10.0. CVE-2023-20273 has been assigned a CVSS Score of 7.2. Both of these CVEs are being tracked by CSCwh87343.

- [https://github.com/sweetpotatohack/cisco-iosxe-cve-2023-20198-poc](https://github.com/sweetpotatohack/cisco-iosxe-cve-2023-20198-poc) :  ![starts](https://img.shields.io/github/stars/sweetpotatohack/cisco-iosxe-cve-2023-20198-poc.svg) ![forks](https://img.shields.io/github/forks/sweetpotatohack/cisco-iosxe-cve-2023-20198-poc.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/Axe1592-code/CVE-2021-41773](https://github.com/Axe1592-code/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/Axe1592-code/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/Axe1592-code/CVE-2021-41773.svg)
- [https://github.com/YunesMa/CVE-2021-41773](https://github.com/YunesMa/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/YunesMa/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/YunesMa/CVE-2021-41773.svg)


## CVE-2016-5195
 Race condition in mm/gup.c in the Linux kernel 2.x through 4.x before 4.8.3 allows local users to gain privileges by leveraging incorrect handling of a copy-on-write (COW) feature to write to a read-only memory mapping, as exploited in the wild in October 2016, aka "Dirty COW."

- [https://github.com/im-mohammad-hosseini/dirtycow-lab](https://github.com/im-mohammad-hosseini/dirtycow-lab) :  ![starts](https://img.shields.io/github/stars/im-mohammad-hosseini/dirtycow-lab.svg) ![forks](https://img.shields.io/github/forks/im-mohammad-hosseini/dirtycow-lab.svg)

