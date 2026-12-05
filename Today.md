# Update 2026-12-05
## CVE-2026-144438
 PAPPL 1.2.0 through 1.4.13 contains an integer overflow vulnerability in papplJobFilterImage() in pappl/job-filter.c when computing source rows for fill-scaled images. Unauthenticated remote attackers can submit an IPP Print-Job with a crafted tall, narrow PNG or JPEG and print-scaling=fill to trigger an out-of-bounds heap read that crashes the printer application.

- [https://github.com/D7EAD/CVE-2026-144438](https://github.com/D7EAD/CVE-2026-144438) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-144438.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-144438.svg)


## CVE-2026-144437
 PAPPL through 1.4.13 contains a divide-by-zero vulnerability in papplJobFilterImage() in pappl/job-filter.c that allows unauthenticated remote attackers to crash the printer application. Attackers can submit an IPP Print-Job with a tiny image declaring very high resolution, yielding a zero scaled dimension that triggers SIGFPE and aborts all in-progress jobs.

- [https://github.com/D7EAD/CVE-2026-144437](https://github.com/D7EAD/CVE-2026-144437) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-144437.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-144437.svg)


## CVE-2026-143961
 Foodle Add-on for Democracy Poll before 2.6.1.3 contains an sql injection vulnerability that allows unauthenticated attackers to inject SQL through the foodle_id parameter of the foodle_copy_non_voters_to_tooltip AJAX action. Attackers can append boolean or time-based SQL to the unquoted numeric query context to extract database contents such as WordPress user password hashes.

- [https://github.com/rxsklife/CVE-2026-143961](https://github.com/rxsklife/CVE-2026-143961) :  ![starts](https://img.shields.io/github/stars/rxsklife/CVE-2026-143961.svg) ![forks](https://img.shields.io/github/forks/rxsklife/CVE-2026-143961.svg)


## CVE-2026-142711
 A vulnerability was determined in YouPin898 UURent 3.2.39.232. This impacts an unknown function in the library usafe.sys of the component Minifilter Driver. This manipulation causes improper authentication. The attack is restricted to local execution. The exploit has been publicly disclosed and may be utilized.

- [https://github.com/Element2023H/USafe-CVE-2026-142711](https://github.com/Element2023H/USafe-CVE-2026-142711) :  ![starts](https://img.shields.io/github/stars/Element2023H/USafe-CVE-2026-142711.svg) ![forks](https://img.shields.io/github/forks/Element2023H/USafe-CVE-2026-142711.svg)


## CVE-2026-142612
 Laravel is a web application framework. Prior to 13.38.0 and 12.74.0, A specially crafted JSON request of ordinary size can make a Laravel application use far too much CPU and memory while it handles the request. An unauthenticated attacker can send a small number of these requests at once to use up every PHP worker and take the application offline. This issue is fixed in versions 13.38.0 and 12.74.0.

- [https://github.com/googlesky/CVE-2026-142612](https://github.com/googlesky/CVE-2026-142612) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-142612.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-142612.svg)


## CVE-2026-140245
 node-tar is a tar archive manipulation library for Node.js. From 7.5.5 until 8.0.0, symlink linkpath containment bypass via entry paths ending in '/.'. A crafted archive can create a symlink pointing outside the extraction directory using default options and without any warning. The affected security path includes [STRIPABSOLUTEPATH], linkpath, path.posix.dirname(entry.path). This issue is fixed in version 8.0.0.

- [https://github.com/googlesky/CVE-2026-140245](https://github.com/googlesky/CVE-2026-140245) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140245.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140245.svg)


## CVE-2026-140240
 node-tar is a tar archive manipulation library for Node.js. Prior to 8.0.2, a small crafted archive can exhaust memory or CPU through several path bookkeeping paths. Asynchronous PathReservations performs excessive work for unbounded linkpath depth and long path components, retains completed reservation state, and stores long names in the normalizeUnicode cache whose entry-count limit does not bound bytes. Separately, filesFilter memoizes path prefixes when the caller supplies a file list. This issue is fixed in version 8.0.2.

- [https://github.com/googlesky/CVE-2026-140240](https://github.com/googlesky/CVE-2026-140240) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140240.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140240.svg)


## CVE-2026-140239
 node-tar is a tar archive manipulation library for Node.js. Prior to 8.0.0, a PAX Global Extended Header containing linkpath can populate entry.linkpath on every entry returned by tar.Parser without a strict-mode warning. Direct tar.Parser or tar.list consumers that trust this value can create paths or symlinks outside their intended directory, resulting in arbitrary file read or write. Node-tar's own tar.x and tar.extract operations are not affected because Unpack separately rejects an escaping linkpath. This issue is fixed in version 8.0.0.

- [https://github.com/googlesky/CVE-2026-140239](https://github.com/googlesky/CVE-2026-140239) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140239.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140239.svg)


## CVE-2026-140235
 node-tar is a tar archive manipulation library for Node.js. From 7.5.0 until 8.0.0, parseKV splits length-delimited PAX records on newline characters, so a newline inside a record value can drop the original field and turn a trailing fragment into a forged path, size, linkpath, or other entry attribute. Default extraction confines a forged path to the extraction root. When preservePaths is enabled, the forged path may instead be absolute or contain a parent-directory component. This issue is fixed in version 8.0.0.

- [https://github.com/googlesky/CVE-2026-140235](https://github.com/googlesky/CVE-2026-140235) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140235.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140235.svg)


## CVE-2026-137330
 vBulletin before 6.2.2 Patch Level 1, 6.2.3 Patch Level 1 and 6.2.4 Patch Level 1 contains a PHP object injection vulnerability in BBCode attachment settings parsed via the contententry_editor render endpoint. Unauthenticated attackers can send an [ATTACH=CONFIG] tag with a serialized object chain passed to unserialize() to call arbitrary PHP functions and execute operating system commands.

- [https://github.com/Christbowel/CVE-2026-137330-POC](https://github.com/Christbowel/CVE-2026-137330-POC) :  ![starts](https://img.shields.io/github/stars/Christbowel/CVE-2026-137330-POC.svg) ![forks](https://img.shields.io/github/forks/Christbowel/CVE-2026-137330-POC.svg)
- [https://github.com/zepilintraleet/CVE-2026-137330](https://github.com/zepilintraleet/CVE-2026-137330) :  ![starts](https://img.shields.io/github/stars/zepilintraleet/CVE-2026-137330.svg) ![forks](https://img.shields.io/github/forks/zepilintraleet/CVE-2026-137330.svg)


## CVE-2026-137328
 vBulletin before 6.2.2 Patch Level 1, 6.2.3 Patch Level 1 and 6.2.4 Patch Level 1 contains a missing authorization vulnerability that allows unauthenticated guests to read private messages via AJAX API paths lacking sentto checks. Attackers can use the guest security token to read messages by node id or bypass the json2criteria filter with a channel value suffixed by a letter, exposing every private conversation including bodies, recipients, and attachment metadata.

- [https://github.com/rxsklife/CVE-2026-137328](https://github.com/rxsklife/CVE-2026-137328) :  ![starts](https://img.shields.io/github/stars/rxsklife/CVE-2026-137328.svg) ![forks](https://img.shields.io/github/forks/rxsklife/CVE-2026-137328.svg)


## CVE-2026-136998
 Docker Sandboxes versions since 0.43.0, before 0.55.0 recorded approved credential destinations but did not enforce them during proxy substitution for third-party kits. An attacker-controlled kit could reuse an existing service binding while changing its injection destination, causing the host proxy to disclose a stored provider credential to an attacker-controlled host. Exploitation requires an operator to have previously approved the service and subsequently launch the modified kit. The issue is fixed in Docker Sandboxes 0.55.0.

- [https://github.com/makpromak/ai-dev-security-kit](https://github.com/makpromak/ai-dev-security-kit) :  ![starts](https://img.shields.io/github/stars/makpromak/ai-dev-security-kit.svg) ![forks](https://img.shields.io/github/forks/makpromak/ai-dev-security-kit.svg)


## CVE-2026-136716
 Improper Check for Unusual or Exceptional Conditions vulnerability in Drupal Drupal core allows Forceful Browsing. This issue affects Drupal core versions: from 0.0.0 to 10.6.23, from 11.0.0 to 11.3.23, from 11.4.0 to 11.4.14.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-135414
 Server-side request forgery in Amazon OpenSearch Service service software before R20260720 might allow an authenticated user with permission to manage snapshots to make the service send requests to network destinations of their choosing via the snapshot repository endpoint setting. This issue is addressed in service software R20260720. Customers should update their domains to R20260720 or later.

- [https://github.com/HeshamASH/CVE-2026-135414-AWS-OpenSearch-SSRF](https://github.com/HeshamASH/CVE-2026-135414-AWS-OpenSearch-SSRF) :  ![starts](https://img.shields.io/github/stars/HeshamASH/CVE-2026-135414-AWS-OpenSearch-SSRF.svg) ![forks](https://img.shields.io/github/forks/HeshamASH/CVE-2026-135414-AWS-OpenSearch-SSRF.svg)


## CVE-2026-135390
 Pion DTLS is a Go implementation of Datagram Transport Layer Security. From 2.1.0 until 3.1.14, a listener performing DTLS 1.2 resumption accepted a session created by an outbound client connection without checking which role created it. A malicious server previously contacted by the application can retain the outbound session secret, select the client-side cached session through its session key, and present it to the application's reachable listener when both connections share a SessionStore. The attacker must first complete an outbound connection. WebRTC users are not affected. The listener can accept application data without running its normal PSK callback or client-certificate authentication checks, allowing a peer trusted only for an outbound connection to gain unauthorized listener access. The issue is fixed in version 3.1.14.

- [https://github.com/googlesky/CVE-2026-135390](https://github.com/googlesky/CVE-2026-135390) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-135390.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-135390.svg)


## CVE-2026-135389
 Pion DTLS is a Go implementation of Datagram Transport Layer Security. From 2.1.0 until 3.1.14, a server with a SessionStore saved the session ID and master secret after ClientKeyExchange, before receiving a valid Finished message and before enforcing the configured client-authentication checks. A remote client can omit its Certificate message, send ClientKeyExchange, leave the first handshake unfinished, and then resume the cached session using the master secret it learned during key exchange. The server must use a SessionStore and negotiate a certificate-based cipher suite. The attack can bypass client certificates required through RequireAnyClientCert or RequireAndVerifyClientCert, or a rejecting VerifyConnection callback. WebRTC users are not affected. The abbreviated handshake can allow unauthorized access to application data. The issue is fixed in version 3.1.14.

- [https://github.com/googlesky/CVE-2026-135389](https://github.com/googlesky/CVE-2026-135389) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-135389.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-135389.svg)


## CVE-2026-135273
 The WP Directory Kit plugin for WordPress is vulnerable to SQL Injection via the 'post_id' parameter of the 'map_infowindow' action of the 'wdk_public_action' AJAX handler in versions up to, and including, 1.6.3 This is due to insufficient escaping on the user supplied parameter and lack of sufficient preparation on the existing SQL query — $_POST['post_id'] is stripslashed, passed through a tag-stripping filter that performs no SQL escaping, promoted to the global $wdk_listing_id inside wdk_listing_card(), and then concatenated raw (no quotes, no cast, no $wpdb-prepare()) into the WHERE clause of the Similar Listings widget query that is executed via $wpdb-query(). This makes it possible for unauthenticated attackers to append additional SQL queries into already existing queries that can be used to extract sensitive information from the database.

- [https://github.com/rxsklife/CVE-2026-135273](https://github.com/rxsklife/CVE-2026-135273) :  ![starts](https://img.shields.io/github/stars/rxsklife/CVE-2026-135273.svg) ![forks](https://img.shields.io/github/forks/rxsklife/CVE-2026-135273.svg)


## CVE-2026-134815
 simple-git before 4.1.0 contains an argument injection vulnerability that allows attackers to bypass the allowUnsafePack guard by supplying the --exec option to non-push git operations. Attackers who influence arguments passed to listRemote() or raw() can inject --exec for ls-remote, archive, fetch-pack or send-pack to execute commands on the host.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-134401
 Improper input validation in Variations in Google Chrome prior to 158.0.8127.88 allowed a remote attacker to potentially execute arbitrary code outside the sandbox via a crafted HTML page. (Chromium security severity: Critical)

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-133347
 Joomla! Core - [20261201] - Core - PHP object injection through file cache guard handling in Joomla 1.5.0-5.4.11, 6.0.0-6.2.1 - The file cache storage removed every occurrence of its protection header from cached data instead of only the leading one, leading to PHP object injection vectors.

- [https://github.com/joshuavanderpoll/CVE-2026-133347](https://github.com/joshuavanderpoll/CVE-2026-133347) :  ![starts](https://img.shields.io/github/stars/joshuavanderpoll/CVE-2026-133347.svg) ![forks](https://img.shields.io/github/forks/joshuavanderpoll/CVE-2026-133347.svg)


## CVE-2026-132825
 Ruby before 3.3.14, 3.4.13, and 4.0.10 has a heap-based buffer overflow during case conversion. One byte can be written outside a buffer for, for example, ISO-8859-1 or Windows-1252.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-128067
 Pillow is a Python imaging library. From 2.3.0 through 12.3.0, Pillow applications that save compressed TIFF images through libtiff can pass attacker-controlled image geometry tags to the encoder while allocating its row buffer from the actual image dimensions. The affected TiffImagePlugin._save path allows ImageWidth, ImageLength, or SamplesPerPixel from exif=, tiffinfo=, or a source TIFF IFD to make libtiff consume a larger scanline than the buffer supplied by ImagingLibTiffEncode. This can read heap memory into the generated TIFF or crash the process. When TIFF Predictor 2 is enabled, libtiff can rewrite the oversized scanline in place and corrupt memory beyond the buffer. A carried-over PlanarConfiguration value of 2 instead makes libtiff use a shorter scanline and can produce an undecodable output file, but is not established to cause the out-of-bounds access. This issue is fixed in version 13.0.0.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-127148
 The CmpChannelMgr and CmpChannelMgrEmbedded components of the CODESYS Control runtime system performs improper length checking when handling online service packets, resulting in an out-of-bounds write. By sending a specially crafted packet, an unauthenticated remote attacker can exploit this flaw to execute arbitrary code on the affected product.

- [https://github.com/dinosn/cve-2026-127148-poc](https://github.com/dinosn/cve-2026-127148-poc) :  ![starts](https://img.shields.io/github/stars/dinosn/cve-2026-127148-poc.svg) ![forks](https://img.shields.io/github/forks/dinosn/cve-2026-127148-poc.svg)


## CVE-2026-125812
 Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') vulnerability in WP Media WP Rocket wp-rocket allows Path Traversal.This issue affects WP Rocket: from n/a before 3.24.2.

- [https://github.com/kurumisanz/CVE-2026-125812](https://github.com/kurumisanz/CVE-2026-125812) :  ![starts](https://img.shields.io/github/stars/kurumisanz/CVE-2026-125812.svg) ![forks](https://img.shields.io/github/forks/kurumisanz/CVE-2026-125812.svg)
- [https://github.com/3tternp/wp-rocket-cve-2026-125812-check](https://github.com/3tternp/wp-rocket-cve-2026-125812-check) :  ![starts](https://img.shields.io/github/stars/3tternp/wp-rocket-cve-2026-125812-check.svg) ![forks](https://img.shields.io/github/forks/3tternp/wp-rocket-cve-2026-125812-check.svg)


## CVE-2026-125615
 Movable Type contains an OS command injection vulnerability. Arbitrary OS commands may be executed by sending a specially crafted request to mt-wizard.cgi.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-124827
Django would like to thank Mohammed Fathy for reporting this issue.

- [https://github.com/kaizensecurity/CVE-2026-124827](https://github.com/kaizensecurity/CVE-2026-124827) :  ![starts](https://img.shields.io/github/stars/kaizensecurity/CVE-2026-124827.svg) ![forks](https://img.shields.io/github/forks/kaizensecurity/CVE-2026-124827.svg)
- [https://github.com/Christbowel/CVE-2026-124827-POC](https://github.com/Christbowel/CVE-2026-124827-POC) :  ![starts](https://img.shields.io/github/stars/Christbowel/CVE-2026-124827-POC.svg) ![forks](https://img.shields.io/github/forks/Christbowel/CVE-2026-124827-POC.svg)
- [https://github.com/Luscious8/Django4shell](https://github.com/Luscious8/Django4shell) :  ![starts](https://img.shields.io/github/stars/Luscious8/Django4shell.svg) ![forks](https://img.shields.io/github/forks/Luscious8/Django4shell.svg)
- [https://github.com/flexEST/django4shell-checker](https://github.com/flexEST/django4shell-checker) :  ![starts](https://img.shields.io/github/stars/flexEST/django4shell-checker.svg) ![forks](https://img.shields.io/github/forks/flexEST/django4shell-checker.svg)


## CVE-2026-123874
 A use-after-free in Node.js HTTP/2 lets an unauthenticated client corrupt server memory, over both TLS and cleartext, when the server serves files with respondWithFile() or respondWithFD(). A client can make the server free an Http2Stream while a write request that points to it is still queued on the socket; when that write completes, the code dereferences and makes a virtual call through the freed object. The only precondition is that the application serves a file with stream.respondWithFile() or stream.respondWithFD(), with default settings otherwise. This vulnerability affects Node.js 26.x (since 26.9.0) and 24.x (since 24.22.0).

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-118148
 Incorrect authorization in Active Directory Domain Services allows an authorized attacker to elevate privileges over a network.

- [https://github.com/Dannners/CVE-2026-118148_POC](https://github.com/Dannners/CVE-2026-118148_POC) :  ![starts](https://img.shields.io/github/stars/Dannners/CVE-2026-118148_POC.svg) ![forks](https://img.shields.io/github/forks/Dannners/CVE-2026-118148_POC.svg)


## CVE-2026-116591
 compress provides various compression algorithms. Prior to 1.20.2, the zstd DecodeAll and streaming decoder paths can panic when a crafted two-block frame reaches huff0.ReadTable with an FSE normalized count of 32768 that readNCount stores in int16 as -32768. The wrapped count allows buildDtable to retain stale fse.Scratch decode-table state from the prior block, and nextFast then derives an out-of-range state and indexes beyond the table instead of returning a decode error. Both blocks are required to preserve and then reuse the stale state, allowing untrusted zstd input to crash an application. This issue is fixed in version 1.20.2.

- [https://github.com/0417jinze-glitch/xianzhi_CVE-2026-116591](https://github.com/0417jinze-glitch/xianzhi_CVE-2026-116591) :  ![starts](https://img.shields.io/github/stars/0417jinze-glitch/xianzhi_CVE-2026-116591.svg) ![forks](https://img.shields.io/github/forks/0417jinze-glitch/xianzhi_CVE-2026-116591.svg)


## CVE-2026-115252
 The Confection WordPress Cable WordPress plugin from 0.4.0 to 0.4.7 does not perform any capability or nonce checks before saving its settings and writing one of them, unmodified, into a standalone PHP file that it then serves, allowing unauthenticated users to execute arbitrary PHP code on the server.

- [https://github.com/SangSenimanWartefak/CVE-2026-115252](https://github.com/SangSenimanWartefak/CVE-2026-115252) :  ![starts](https://img.shields.io/github/stars/SangSenimanWartefak/CVE-2026-115252.svg) ![forks](https://img.shields.io/github/forks/SangSenimanWartefak/CVE-2026-115252.svg)


## CVE-2026-114938
 Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product of Oracle Java SE (component: Compiler).  Supported versions that are affected are Oracle Java SE: 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3, 25.0.5.0.3, 27.0.1.0.3; Oracle GraalVM for JDK: 17.0.21.0.3 and  21.0.13.0.3; Oracle GraalVM Enterprise Edition: 21.3.20.0.3. Difficult to exploit vulnerability allows unauthenticated attacker with network access via multiple protocols to compromise Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition.  Successful attacks of this vulnerability can result in takeover of Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition. Note: This vulnerability can only be exploited by supplying data to APIs in the specified Component without using Untrusted Java Web Start applications or Untrusted Java applets, such as through a web service. CVSS 3.1 Base Score 8.1 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-111944
 The Custom CSS and JS WordPress plugin through 1.0 does not sanitise or escape custom CSS and JavaScript stored as post meta before outputting it in the page head, allowing users with the contributor role and above to perform Stored Cross-Site Scripting attacks.

- [https://github.com/shaofeihuang/emuddler](https://github.com/shaofeihuang/emuddler) :  ![starts](https://img.shields.io/github/stars/shaofeihuang/emuddler.svg) ![forks](https://img.shields.io/github/forks/shaofeihuang/emuddler.svg)


## CVE-2026-109652
 Frappe ERPNext before 15.119.1 and 16.x before 16.32.0 contains a server-side template injection vulnerability because user-controlled message fields are not validated before template rendering, allowing expressions to run in an unrestricted context. Authenticated attackers holding a common operational role can inject template expressions to read and write arbitrary database data, delete documents, send outbound requests from the server, and send mail from the site.

- [https://github.com/lukasz-rybak/erpnext-cve](https://github.com/lukasz-rybak/erpnext-cve) :  ![starts](https://img.shields.io/github/stars/lukasz-rybak/erpnext-cve.svg) ![forks](https://img.shields.io/github/forks/lukasz-rybak/erpnext-cve.svg)


## CVE-2026-107934
 A privilege escalation from host to domain admin vulnerability was found in the FreeIPA project. The krbPrincipalMatch matching rule used to enforce Kerberos principal name uniqueness does not perform RFC 4517 insignificant-space normalization, allowing a user who controls a service principal (such as an enrolled host) to create a principal whose krbCanonicalName, krbPrincipalName, or ipaKrbPrincipalAlias differs from a protected name (e.g. admin@REALM) only by leading, trailing, or duplicated whitespace. Uniqueness enforcement treats this as a different name and permits the write, while the KDC, the native LDAP attribute comparison, and the SASL-to-DN identity map all treat the whitespace as insignificant and resolve the padded name to the real privileged principal. This allows an attacker to obtain a Kerberos ticket for the impersonated identity, leading to full administrative access over the realm.

- [https://github.com/piratemoo/CVE-2026-107934-nday-mooipa](https://github.com/piratemoo/CVE-2026-107934-nday-mooipa) :  ![starts](https://img.shields.io/github/stars/piratemoo/CVE-2026-107934-nday-mooipa.svg) ![forks](https://img.shields.io/github/forks/piratemoo/CVE-2026-107934-nday-mooipa.svg)


## CVE-2026-104007
 LibreOffice can connect to databases through JDBC drivers written in Java. A spreadsheet can use a database as the source of a pivot table, and the database document that describes the connection names the driver to use. The location the driver was loaded from was taken from the database document itself, so a crafted document could make LibreOffice load and run Java code that the document supplied when it was opened. This is a different route to the problem fixed for CVE-2026-63277. In fixed versions the driver location is taken only from the driver configuration of the user, and a pivot table whose source is a database document named by a URL connects only once the user allows links to be updated.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/gsmchen/CVE-2026-99491-SAMSUNG-S25-POC](https://github.com/gsmchen/CVE-2026-99491-SAMSUNG-S25-POC) :  ![starts](https://img.shields.io/github/stars/gsmchen/CVE-2026-99491-SAMSUNG-S25-POC.svg) ![forks](https://img.shields.io/github/forks/gsmchen/CVE-2026-99491-SAMSUNG-S25-POC.svg)
- [https://github.com/MaheshSharan/T3Ultra-CVE-2026-99491](https://github.com/MaheshSharan/T3Ultra-CVE-2026-99491) :  ![starts](https://img.shields.io/github/stars/MaheshSharan/T3Ultra-CVE-2026-99491.svg) ![forks](https://img.shields.io/github/forks/MaheshSharan/T3Ultra-CVE-2026-99491.svg)


## CVE-2026-98499
such a descriptor trips KASAN before the patch and not after it.

- [https://github.com/MaheshSharan/T3Ultra-CVE-2026-99491](https://github.com/MaheshSharan/T3Ultra-CVE-2026-99491) :  ![starts](https://img.shields.io/github/stars/MaheshSharan/T3Ultra-CVE-2026-99491.svg) ![forks](https://img.shields.io/github/forks/MaheshSharan/T3Ultra-CVE-2026-99491.svg)


## CVE-2026-98232
require the five bytes needed to access the CDL field.

- [https://github.com/SanWRoot/USB2Shell-POC](https://github.com/SanWRoot/USB2Shell-POC) :  ![starts](https://img.shields.io/github/stars/SanWRoot/USB2Shell-POC.svg) ![forks](https://img.shields.io/github/forks/SanWRoot/USB2Shell-POC.svg)
- [https://github.com/3tternp/usb2shell-cve-2026-98232-check](https://github.com/3tternp/usb2shell-cve-2026-98232-check) :  ![starts](https://img.shields.io/github/stars/3tternp/usb2shell-cve-2026-98232-check.svg) ![forks](https://img.shields.io/github/forks/3tternp/usb2shell-cve-2026-98232-check.svg)


## CVE-2026-85259
 A Code Injection vulnerability in automated triage workflows in Google Gemini CLI and run-gemini-cli GitHub Action versions prior to 2026-05-12 on GitHub Actions allows an unauthenticated remote attacker to execute arbitrary commands or read sensitive files using crafted GitHub issue inputs.

- [https://github.com/xiangmaster/cve-2026-85259-repro](https://github.com/xiangmaster/cve-2026-85259-repro) :  ![starts](https://img.shields.io/github/stars/xiangmaster/cve-2026-85259-repro.svg) ![forks](https://img.shields.io/github/forks/xiangmaster/cve-2026-85259-repro.svg)


## CVE-2026-71851
 crypto-js is a JavaScript library of crypto standards. Versions of crypto-js prior to 4.0.0 generate randomness in CryptoJS.lib.WordArray.random() using a custom variation of the Multiply-With-Carry pseudorandom number generator, seeded from Math.random(), instead of a cryptographically secure source. This generator was introduced in version 3.1.2-4 and remained present in nearly every 3.x release. Nominal requests for 128 or 256 bits of entropy through this function produce effective search spaces of approximately 2 to the 39th and 2 to the 47th possibilities, small enough to enumerate on commodity hardware. Downstream wallet applications that used CryptoJS.lib.WordArray.random() as the entropy source for BIP39 recovery phrases are affected, and an attacker who enumerates the reduced output space can recover the resulting private keys and control the associated funds. This issue is fixed in version 4.0.0.

- [https://github.com/tasee1/weakrng-sweep](https://github.com/tasee1/weakrng-sweep) :  ![starts](https://img.shields.io/github/stars/tasee1/weakrng-sweep.svg) ![forks](https://img.shields.io/github/forks/tasee1/weakrng-sweep.svg)


## CVE-2026-69180
 TastyIgniter is an open-source online ordering, table reservation, and restaurant management system. From version 4.0.0 to before version 4.3.1, the Stripe payment gateway webhook handler accepts forged webhook payloads without signature verification when the webhook secret is not configured. Because the webhook secret is an optional field (not enforced by validation), an unauthenticated attacker can send a crafted payment_intent.succeeded webhook to mark any order as paid without making an actual payment. This issue has been patched in version 4.3.1.

- [https://github.com/googlesky/CVE-2026-69180](https://github.com/googlesky/CVE-2026-69180) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-69180.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-69180.svg)


## CVE-2026-66373
 Redis before 8.8.0, in the unusual case where an authenticated attacker can execute RESTORE, allows remote code execution via a RESTORE payload where the same NACK (pending entry) is referenced by more than one consumer, because deleting both consumers via XGROUP DELCONSUMER leads to a double free. NOTE: this issue exists because of an incomplete fix for CVE-2026-25243.

- [https://github.com/Ssss4562/redis-strike](https://github.com/Ssss4562/redis-strike) :  ![starts](https://img.shields.io/github/stars/Ssss4562/redis-strike.svg) ![forks](https://img.shields.io/github/forks/Ssss4562/redis-strike.svg)


## CVE-2026-65840
 Fider is a feedback portal for feature requests and suggestions. Prior to version 0.36.0, in multi-tenant mode (HOST_MODE=multi), an attacker can use an email verification key issued by Tenant A to authenticate as the same email address on Tenant B. This completely bypasses tenant isolation and allows unauthorized account takeover across tenants. Single-host deployments (HOST_MODE=single, the default) are NOT affected. This issue has been patched in version 0.36.0.

- [https://github.com/googlesky/CVE-2026-65840](https://github.com/googlesky/CVE-2026-65840) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-65840.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-65840.svg)


## CVE-2026-63194
 OpenMRS module bahmnicore contains Core OpenMRS modules for Bahmni (including ERP & ELIS Atom Feed Clients). In version 0.93, there is insufficient validation of input paths during the admin CSV import process, allowing for potential arbitrary file write. This issue has been patched in version 0.93.1.

- [https://github.com/googlesky/CVE-2026-63194](https://github.com/googlesky/CVE-2026-63194) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-63194.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-63194.svg)


## CVE-2026-63192
 OpenMRS module bahmnicore contains Core OpenMRS modules for Bahmni (including ERP & ELIS Atom Feed Clients). In version 0.93, an attacker with authenticated access could potentially exfiltrate sensitive data from the database. This issue has been patched in version 0.93.1.

- [https://github.com/googlesky/CVE-2026-63192](https://github.com/googlesky/CVE-2026-63192) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-63192.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-63192.svg)


## CVE-2026-61500
 Rejetto HFS 3.0.0 through 3.2.0 derives its session-cookie signing key from the non-cryptographic Math.random() generator and discloses outputs of the same generator to unauthenticated clients during login. A remote attacker can collect a small number of login responses, reconstruct the generator's state, recover the signing key, and forge a valid administrator session cookie, leading to full administrative access and remote code execution via the server_code configuration feature.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-56081
 Cap-go before 12.128.2 contains an authentication logic flaw that lets an attacker register and control an account bound to a victim's email address before that email is verified. By enabling two-factor authentication on the pre-registered account, the attacker gains control over the account claimed under the victim's identity, allowing them to read and modify its state and enforce organization-level policies, while the legitimate user is denied access to the account tied to their own email.

- [https://github.com/Theeherbie/theepikajayasekaran](https://github.com/Theeherbie/theepikajayasekaran) :  ![starts](https://img.shields.io/github/stars/Theeherbie/theepikajayasekaran.svg) ![forks](https://img.shields.io/github/forks/Theeherbie/theepikajayasekaran.svg)


## CVE-2026-49943
 CZ.NIC BIRD Internet Routing Daemon through 2.19.0 contains a stack-based buffer overflow in the BGP AS_PATH mask matching implementation in nest/a-path.c. The as_path_match() function uses a fixed-size stack array of 2048 + 1 pm_pos entries, while parse_path() expands AS_PATH segments from a received BGP UPDATE without enforcing a corresponding capacity limit. When RFC 8654 BGP Extended Messages are enabled and a BIRD filter evaluates an AS path mask expression such as "bgp_path ~ [= ... =]", an established BGP peer can send a long AS_PATH containing more than 2048 expanded ASNs. This causes parse_path()/as_path_match() to write beyond the fixed stack buffer, resulting in a crash of the daemon. NOTE: reportedly, the Supplier's position is that a fix is not being prioritized because all network operators should already be rejecting routes with unusually long attributes.

- [https://github.com/joomo-enterprises/bird](https://github.com/joomo-enterprises/bird) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/bird.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/bird.svg)


## CVE-2026-46728
 Das U-Boot before 2026.04 allows FIT (Flat Image Tree) signature verification bypass because hashed-nodes is omitted from a hash.

- [https://github.com/ZarQ00/echo-dot-4-brownie](https://github.com/ZarQ00/echo-dot-4-brownie) :  ![starts](https://img.shields.io/github/stars/ZarQ00/echo-dot-4-brownie.svg) ![forks](https://img.shields.io/github/forks/ZarQ00/echo-dot-4-brownie.svg)


## CVE-2026-46331
offset_valid() against INT_MIN, where negation is undefined.

- [https://github.com/zepilintraleet/pedit-cow](https://github.com/zepilintraleet/pedit-cow) :  ![starts](https://img.shields.io/github/stars/zepilintraleet/pedit-cow.svg) ![forks](https://img.shields.io/github/forks/zepilintraleet/pedit-cow.svg)


## CVE-2026-42140
 PlantUML Macro is a macro for rendering UML diagrams from simple textual schemes. Prior to version 2.4.1, the PlantUML Macro is vulnerable to Server-Side Request Forgery (SSRF). The macro allows users to specify an alternative PlantUML server via the server parameter. However, the application does not validate the supplied URL. An attacker can supply an internal IP address or a malicious external URL. The XWiki server will attempt to connect to this URL to "render" the diagram. This issue has been patched in version 2.4.1.

- [https://github.com/lukasz-rybak/xwiki-cve](https://github.com/lukasz-rybak/xwiki-cve) :  ![starts](https://img.shields.io/github/stars/lukasz-rybak/xwiki-cve.svg) ![forks](https://img.shields.io/github/forks/lukasz-rybak/xwiki-cve.svg)


## CVE-2026-33017
 Langflow is a tool for building and deploying AI-powered agents and workflows. In versions prior to 1.9.0, the POST /api/v1/build_public_tmp/{flow_id}/flow endpoint allows building public flows without requiring authentication. When the optional data parameter is supplied, the endpoint uses attacker-controlled flow data (containing arbitrary Python code in node definitions) instead of the stored flow data from the database. This code is passed to exec() with zero sandboxing, resulting in unauthenticated remote code execution. This is distinct from CVE-2025-3248, which fixed /api/v1/validate/code by adding authentication. The build_public_tmp endpoint is designed to be unauthenticated (for public flows) but incorrectly accepts attacker-supplied flow data containing arbitrary executable code. This issue has been fixed in version 1.9.0.

- [https://github.com/K3ysTr0K3R/CVE-2026-33017](https://github.com/K3ysTr0K3R/CVE-2026-33017) :  ![starts](https://img.shields.io/github/stars/K3ysTr0K3R/CVE-2026-33017.svg) ![forks](https://img.shields.io/github/forks/K3ysTr0K3R/CVE-2026-33017.svg)


## CVE-2026-20637
 A use after free issue was addressed with improved memory management. This issue is fixed in iOS 18.7.7 and iPadOS 18.7.7, iOS 26.3 and iPadOS 26.3, macOS Sequoia 15.7.5, macOS Sonoma 14.8.5, macOS Tahoe 26.3, tvOS 26.3, visionOS 26.3, watchOS 26.3. An app may be able to cause unexpected system termination.

- [https://github.com/carlosmenezes0209-rgb/CVE-2026-20637](https://github.com/carlosmenezes0209-rgb/CVE-2026-20637) :  ![starts](https://img.shields.io/github/stars/carlosmenezes0209-rgb/CVE-2026-20637.svg) ![forks](https://img.shields.io/github/forks/carlosmenezes0209-rgb/CVE-2026-20637.svg)


## CVE-2026-19667
This issue affects BIND 9 versions 9.11.0 through 9.18.50, 9.20.0 through 9.20.27, 9.21.0 through 9.21.25, 9.11.3-S1 through 9.18.50-S1, and 9.20.9-S1 through 9.20.27-S1.

- [https://github.com/joomo-enterprises/bind9](https://github.com/joomo-enterprises/bind9) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/bind9.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/bind9.svg)


## CVE-2026-19630
This issue affects BIND 9 versions 9.11.0 through 9.18.50, 9.20.0 through 9.20.29, 9.21.0 through 9.21.26, 9.11.3-S1 through 9.18.50-S1, and 9.20.9-S1 through 9.20.29-S1.

- [https://github.com/joomo-enterprises/bind9](https://github.com/joomo-enterprises/bind9) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/bind9.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/bind9.svg)


## CVE-2026-14535
 In Trail of Bits fickling versions up to and including 0.1.11, the UnsafeImportsML analysis pass unconditionally calls AnalysisContext.shorten_code(node) on every import node it inspects, regardless of whether the import is flagged as unsafe. This call registers the shortened code representation in the shared AnalysisContext.reported_shortened_code set. When the MLAllowlist analysis pass subsequently runs, it calls the same shorten_code() method, receives already_reported=True for every import, and executes a continue statement that skips its allowlist check entirely. This renders MLAllowlist dead code for all imports — it never evaluates whether an import is in the ML allowlist or not. The MLAllowlist pass was designed to catch imports of modules outside the known-safe ML ecosystem (torch, numpy, transformers, etc.) that slip past the UnsafeImports denylist. With MLAllowlist inoperative, any standard library module not in the UNSAFE_IMPORTS denylist can be invoked via pickle deserialization while fickling's check_safety() returns LIKELY_SAFE. The fickling.load() API chains check_safety() into pickle.loads() as an explicit security gate, meaning a LIKELY_SAFE verdict causes the payload to be deserialized and executed. The root cause is shared mutable state between independently-correct analysis passes — UnsafeImportsML works as designed in isolation, MLAllowlist works as designed in isolation, but the shared reported_shortened_code set causes UnsafeImportsML to poison MLAllowlist's deduplication logic.

- [https://github.com/googlesky/CVE-2026-14535](https://github.com/googlesky/CVE-2026-14535) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-14535.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-14535.svg)


## CVE-2026-14534
 Trail of Bits fickling versions up to and including 0.1.10 do not include the Python standard library modules _posixsubprocess, site, and atexit in the UNSAFE_IMPORTS denylist (fickle.py). Because these modules are absent from the denylist, fickling's check_safety() function returns LIKELY_SAFE with zero findings for pickle payloads that invoke dangerous functions including _posixsubprocess.fork_exec (C-level process spawner capable of executing arbitrary binaries), site.execsitecustomize (executes arbitrary site customization code), and atexit._run_exitfuncs (triggers all registered exit handler callbacks). The fickling.load() API chains check_safety() into pickle.loads() as an explicit security gate; a LIKELY_SAFE verdict causes the payload to be deserialized and executed. This shares the same root cause as CVE-2026-22607 (cProfile), CVE-2025-67748 (pty), and CVE-2025-67747 (marshal/types). OvertlyBadEvals does not flag these modules because they are standard library imports. UnsafeImports does not flag them because they are not in the denylist. The UnusedVariables heuristic is defeated by the SETITEMS opcode pattern.

- [https://github.com/googlesky/CVE-2026-14534](https://github.com/googlesky/CVE-2026-14534) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-14534.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-14534.svg)


## CVE-2026-14138
 Inappropriate implementation in WebAppInstalls in Google Chrome on Windows prior to 150.0.7871.47 allowed a remote attacker who convinced a user to engage in specific UI gestures to perform UI spoofing via a crafted HTML page. (Chromium security severity: Low)

- [https://github.com/L3V3C0/Scan_CVE-2026-141380](https://github.com/L3V3C0/Scan_CVE-2026-141380) :  ![starts](https://img.shields.io/github/stars/L3V3C0/Scan_CVE-2026-141380.svg) ![forks](https://img.shields.io/github/forks/L3V3C0/Scan_CVE-2026-141380.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/php2shell-cve/php2shell-cve-2026-109618-cve-2026-109619](https://github.com/php2shell-cve/php2shell-cve-2026-109618-cve-2026-109619) :  ![starts](https://img.shields.io/github/stars/php2shell-cve/php2shell-cve-2026-109618-cve-2026-109619.svg) ![forks](https://img.shields.io/github/forks/php2shell-cve/php2shell-cve-2026-109618-cve-2026-109619.svg)


## CVE-2026-10055
The vulnerability affects deployments where the Theia service connection is reachable by untrusted users (for example, multi-tenant or publicly-reachable Theia deployments).

- [https://github.com/googlesky/CVE-2026-10055](https://github.com/googlesky/CVE-2026-10055) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-10055.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-10055.svg)


## CVE-2026-10054
A fix is in development that enforces same-origin validation by default, removes trust in the fix-origin header, gates HTTP and WebSocket access on a SameSite=Strict; HttpOnly connection-token cookie, and sanitizes shell terminal creation options.

- [https://github.com/googlesky/CVE-2026-10054](https://github.com/googlesky/CVE-2026-10054) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-10054.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-10054.svg)


## CVE-2026-7383
boundary.

- [https://github.com/joomo-enterprises/openssl-7383](https://github.com/joomo-enterprises/openssl-7383) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/openssl-7383.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/openssl-7383.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/MaheshSharan/CVE-2026-43499-T3_Ultra](https://github.com/MaheshSharan/CVE-2026-43499-T3_Ultra) :  ![starts](https://img.shields.io/github/stars/MaheshSharan/CVE-2026-43499-T3_Ultra.svg) ![forks](https://img.shields.io/github/forks/MaheshSharan/CVE-2026-43499-T3_Ultra.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)


## CVE-2025-56762
 Paracrawl KeOPs v2 is vulnerable to Cross Site Scripting (XSS) in error.php.

- [https://github.com/sha25x/CVE-2025-56762](https://github.com/sha25x/CVE-2025-56762) :  ![starts](https://img.shields.io/github/stars/sha25x/CVE-2025-56762.svg) ![forks](https://img.shields.io/github/forks/sha25x/CVE-2025-56762.svg)


## CVE-2025-49844
 Redis is an open source, in-memory database that persists on disk. Versions 8.2.1 and below allow an authenticated user to use a specially crafted Lua script to manipulate the garbage collector, trigger a use-after-free and potentially lead to remote code execution. The problem exists in all versions of Redis with Lua scripting. This issue is fixed in version 8.2.2. To workaround this issue without patching the redis-server executable is to prevent users from executing Lua scripts. This can be done using ACL to restrict EVAL and EVALSHA commands.

- [https://github.com/Ssss4562/redis-strike](https://github.com/Ssss4562/redis-strike) :  ![starts](https://img.shields.io/github/stars/Ssss4562/redis-strike.svg) ![forks](https://img.shields.io/github/forks/Ssss4562/redis-strike.svg)


## CVE-2025-38616
should take place.

- [https://github.com/nanabingies/cve-2025-38616](https://github.com/nanabingies/cve-2025-38616) :  ![starts](https://img.shields.io/github/stars/nanabingies/cve-2025-38616.svg) ![forks](https://img.shields.io/github/forks/nanabingies/cve-2025-38616.svg)


## CVE-2025-32023
 Redis is an open source, in-memory database that persists on disk. From 2.8 to before 8.0.3, 7.4.5, 7.2.10, and 6.2.19, an authenticated user may use a specially crafted string to trigger a stack/heap out of bounds write on hyperloglog operations, potentially leading to remote code execution. The bug likely affects all Redis versions with hyperloglog operations implemented. This vulnerability is fixed in 8.0.3, 7.4.5, 7.2.10, and 6.2.19. An additional workaround to mitigate the problem without patching the redis-server executable is to prevent users from executing hyperloglog operations. This can be done using ACL to restrict HLL commands.

- [https://github.com/Ssss4562/redis-strike](https://github.com/Ssss4562/redis-strike) :  ![starts](https://img.shields.io/github/stars/Ssss4562/redis-strike.svg) ![forks](https://img.shields.io/github/forks/Ssss4562/redis-strike.svg)


## CVE-2025-24016
 Wazuh is a free and open source platform used for threat prevention, detection, and response. Starting in version 4.4.0 and prior to version 4.9.1, an unsafe deserialization vulnerability allows for remote code execution on Wazuh servers. DistributedAPI parameters are a serialized as JSON and deserialized using `as_wazuh_object` (in `framework/wazuh/core/cluster/common.py`). If an attacker manages to inject an unsanitized dictionary in DAPI request/response, they can forge an unhandled exception (`__unhandled_exc__`) to evaluate arbitrary python code. The vulnerability can be triggered by anybody with API access (compromised dashboard or Wazuh servers in the cluster) or, in certain configurations, even by a compromised agent. Version 4.9.1 contains a fix.

- [https://github.com/Jonathan1010/CVE-2025-24016](https://github.com/Jonathan1010/CVE-2025-24016) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-24016.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-24016.svg)


## CVE-2025-23211
 Tandoor Recipes is an application for managing recipes, planning meals, and building shopping lists. A Jinja2 SSTI vulnerability allows any user to execute commands on the server. In the case of the provided Docker Compose file as root. This vulnerability is fixed in 1.5.24.

- [https://github.com/Jonathan1010/CVE-2025-23211](https://github.com/Jonathan1010/CVE-2025-23211) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-23211.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-23211.svg)


## CVE-2025-22777
 Deserialization of Untrusted Data vulnerability in StellarWP GiveWP give allows Object Injection.This issue affects GiveWP: from n/a through = 3.19.3.

- [https://github.com/Jonathan1010/CVE-2025-22777](https://github.com/Jonathan1010/CVE-2025-22777) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-22777.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-22777.svg)


## CVE-2025-22457
 A stack-based buffer overflow in Ivanti Connect Secure before version 22.7R2.6, Ivanti Policy Secure before version 22.7R1.4, and Ivanti ZTA Gateways before version 22.8R2.2 allows a remote unauthenticated attacker to achieve remote code execution.

- [https://github.com/Jonathan1010/CVE-2025-22457](https://github.com/Jonathan1010/CVE-2025-22457) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-22457.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-22457.svg)


## CVE-2025-22214
 Landray EIS 2001 through 2006 allows Message/fi_message_receiver.aspx?replyid= SQL injection.

- [https://github.com/Jonathan1010/CVE-2025-22214](https://github.com/Jonathan1010/CVE-2025-22214) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-22214.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-22214.svg)


## CVE-2025-20282
This vulnerability is due a lack of file validation checks that would prevent uploaded files from being placed in privileged directories on an affected system. An attacker could exploit this vulnerability by uploading a crafted file to the affected device. A successful exploit could allow the attacker to store malicious files on the affected system and then execute arbitrary code or obtain root privileges on the system.

- [https://github.com/Jonathan1010/CVE-2025-20282](https://github.com/Jonathan1010/CVE-2025-20282) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-20282.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-20282.svg)


## CVE-2025-20281
This vulnerability is due to insufficient validation of user-supplied input. An attacker could exploit this vulnerability by submitting a crafted API request. A successful exploit could allow the attacker to obtain root privileges on an affected device.

- [https://github.com/Jonathan1010/CVE-2025-20281](https://github.com/Jonathan1010/CVE-2025-20281) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-20281.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-20281.svg)


## CVE-2025-20188
 This vulnerability is due to the presence of a hard-coded JSON Web Token (JWT) on an affected system.  An attacker could exploit this vulnerability by sending crafted HTTPS requests to the AP file upload interface. A successful exploit could allow the attacker to upload files, perform path traversal, and execute arbitrary commands with root privileges.

- [https://github.com/Jonathan1010/CVE-2025-20188](https://github.com/Jonathan1010/CVE-2025-20188) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-20188.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-20188.svg)


## CVE-2025-15503
 A security flaw has been discovered in Sangfor Operation and Maintenance Management System up to 3.0.8. The impacted element is an unknown function of the file /fort/trust/version/common/common.jsp. Performing a manipulation of the argument File results in unrestricted upload. The attack is possible to be carried out remotely. The exploit has been released to the public and may be used for attacks. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/Jonathan1010/CVE-2025-15503](https://github.com/Jonathan1010/CVE-2025-15503) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-15503.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-15503.svg)


## CVE-2025-13773
 The Print Invoice & Delivery Notes for WooCommerce plugin for WordPress is vulnerable to Remote Code Execution in all versions up to, and including, 5.8.0 via the 'WooCommerce_Delivery_Notes::update' function. This is due to missing capability check in the 'WooCommerce_Delivery_Notes::update' function, PHP enabled in Dompdf, and missing escape in the 'template.php' file. This makes it possible for unauthenticated attackers to execute code on the server.

- [https://github.com/Jonathan1010/CVE-2025-13773](https://github.com/Jonathan1010/CVE-2025-13773) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-13773.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-13773.svg)


## CVE-2025-13605
This issue has been resolved in firmware version 3.0.59B2024080600R4353

- [https://github.com/lukasz-rybak/3onedata-cve](https://github.com/lukasz-rybak/3onedata-cve) :  ![starts](https://img.shields.io/github/stars/lukasz-rybak/3onedata-cve.svg) ![forks](https://img.shields.io/github/forks/lukasz-rybak/3onedata-cve.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-6440
 The WooCommerce Designer Pro plugin for WordPress, used by the Pricom - Printing Company & Design Services WordPress theme, is vulnerable to arbitrary file uploads due to missing file type validation in the 'wcdp_save_canvas_design_ajax' function in all versions up to, and including, 1.9.26. This makes it possible for unauthenticated attackers to upload arbitrary files on the affected site's server which may make remote code execution possible.

- [https://github.com/SangSenimanWartefak/CVE_2025_6440](https://github.com/SangSenimanWartefak/CVE_2025_6440) :  ![starts](https://img.shields.io/github/stars/SangSenimanWartefak/CVE_2025_6440.svg) ![forks](https://img.shields.io/github/forks/SangSenimanWartefak/CVE_2025_6440.svg)


## CVE-2025-4609
 Incorrect handle provided in unspecified circumstances in Mojo in Google Chrome on Windows prior to 136.0.7103.113 allowed a remote attacker to potentially perform a sandbox escape via a malicious file. (Chromium security severity: High)

- [https://github.com/alexlingerie/cve-2025-4609-mojo-poc](https://github.com/alexlingerie/cve-2025-4609-mojo-poc) :  ![starts](https://img.shields.io/github/stars/alexlingerie/cve-2025-4609-mojo-poc.svg) ![forks](https://img.shields.io/github/forks/alexlingerie/cve-2025-4609-mojo-poc.svg)


## CVE-2025-2992
 A vulnerability classified as critical was found in Tenda FH1202 1.2.0.14(408). Affected by this vulnerability is an unknown functionality of the file /goform/AdvSetWrlsafeset of the component Web Management Interface. The manipulation leads to improper access controls. The attack can be launched remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/dante2798/nextjs-cve-2025-29927-lab](https://github.com/dante2798/nextjs-cve-2025-29927-lab) :  ![starts](https://img.shields.io/github/stars/dante2798/nextjs-cve-2025-29927-lab.svg) ![forks](https://img.shields.io/github/forks/dante2798/nextjs-cve-2025-29927-lab.svg)


## CVE-2025-2294
 The Kubio AI Page Builder plugin for WordPress is vulnerable to Local File Inclusion in all versions up to, and including, 2.5.1 via thekubio_hybrid_theme_load_template function. This makes it possible for unauthenticated attackers to include and execute arbitrary files on the server, allowing the execution of any PHP code in those files. This can be used to bypass access controls, obtain sensitive data, or achieve code execution in cases where images and other “safe” file types can be uploaded and included.

- [https://github.com/Jonathan1010/CVE-2025-2294](https://github.com/Jonathan1010/CVE-2025-2294) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-2294.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-2294.svg)


## CVE-2025-2010
 The JobWP – Job Board, Job Listing, Career Page and Recruitment Plugin plugin for WordPress is vulnerable to SQL Injection via the 'jobwp_upload_resume' parameter in all versions up to, and including, 2.3.9 due to insufficient escaping on the user supplied parameter and lack of sufficient preparation on the existing SQL query.  This makes it possible for unauthenticated attackers to append additional SQL queries into already existing queries that can be used to extract sensitive information from the database.

- [https://github.com/Jonathan1010/CVE-2025-2010](https://github.com/Jonathan1010/CVE-2025-2010) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-2010.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-2010.svg)


## CVE-2025-1974
 A security issue was discovered in Kubernetes where under certain conditions, an unauthenticated attacker with access to the pod network can achieve arbitrary code execution in the context of the ingress-nginx controller. This can lead to disclosure of Secrets accessible to the controller. (Note that in the default installation, the controller can access all Secrets cluster-wide.)

- [https://github.com/Jonathan1010/CVE-2025-1974](https://github.com/Jonathan1010/CVE-2025-1974) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-1974.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-1974.svg)


## CVE-2025-1661
 The HUSKY – Products Filter Professional for WooCommerce plugin for WordPress is vulnerable to Local File Inclusion in all versions up to, and including, 1.3.6.5 via the 'template' parameter of the woof_text_search AJAX action. This makes it possible for unauthenticated attackers to include and execute arbitrary files on the server, allowing the execution of any PHP code in those files. This can be used to bypass access controls, obtain sensitive data, or achieve code execution in cases where images and other “safe” file types can be uploaded and included.

- [https://github.com/Jonathan1010/CVE-2025-1661](https://github.com/Jonathan1010/CVE-2025-1661) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-1661.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-1661.svg)


## CVE-2023-33107
 Memory corruption in Graphics Linux while assigning shared virtual memory region during IOCTL call.

- [https://github.com/fenny-org/cve-2023-33107-pixel5-redfin](https://github.com/fenny-org/cve-2023-33107-pixel5-redfin) :  ![starts](https://img.shields.io/github/stars/fenny-org/cve-2023-33107-pixel5-redfin.svg) ![forks](https://img.shields.io/github/forks/fenny-org/cve-2023-33107-pixel5-redfin.svg)


## CVE-2022-0543
 It was discovered, that redis, a persistent key-value database, due to a packaging issue, is prone to a (Debian-specific) Lua sandbox escape, which could result in remote code execution.

- [https://github.com/Ssss4562/redis-strike](https://github.com/Ssss4562/redis-strike) :  ![starts](https://img.shields.io/github/stars/Ssss4562/redis-strike.svg) ![forks](https://img.shields.io/github/forks/Ssss4562/redis-strike.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/12345qwert123456/CVE-2021-41773](https://github.com/12345qwert123456/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/12345qwert123456/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/12345qwert123456/CVE-2021-41773.svg)
- [https://github.com/zer0qs/CVE-2021-41773](https://github.com/zer0qs/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/zer0qs/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/zer0qs/CVE-2021-41773.svg)
- [https://github.com/gunzf0x/CVE-2021-41773](https://github.com/gunzf0x/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/gunzf0x/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/gunzf0x/CVE-2021-41773.svg)
- [https://github.com/sotiak/CVE-2021-41773](https://github.com/sotiak/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/sotiak/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/sotiak/CVE-2021-41773.svg)


## CVE-2019-16098
 The driver in Micro-Star MSI Afterburner 4.6.2.15658 (aka RTCore64.sys and RTCore32.sys) allows any authenticated user to read and write to arbitrary memory, I/O ports, and MSRs. This can be exploited for privilege escalation, code execution under high privileges, and information disclosure. These signed drivers can also be used to bypass the Microsoft driver-signing policy to deploy malicious code.

- [https://github.com/00xAuto/RTCore64.sys-CVE-2019-16098-Writeup](https://github.com/00xAuto/RTCore64.sys-CVE-2019-16098-Writeup) :  ![starts](https://img.shields.io/github/stars/00xAuto/RTCore64.sys-CVE-2019-16098-Writeup.svg) ![forks](https://img.shields.io/github/forks/00xAuto/RTCore64.sys-CVE-2019-16098-Writeup.svg)


## CVE-2010-4239
 Tiki Wiki CMS Groupware 5.2 has Local File Inclusion

- [https://github.com/Jonathan1010/CVE-2010-4239](https://github.com/Jonathan1010/CVE-2010-4239) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2010-4239.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2010-4239.svg)


## CVE-2010-0738
 The JMX-Console web application in JBossAs in Red Hat JBoss Enterprise Application Platform (aka JBoss EAP or JBEAP) 4.2 before 4.2.0.CP09 and 4.3 before 4.3.0.CP08 performs access control only for the GET and POST methods, which allows remote attackers to send requests to this application's GET handler by using a different method.

- [https://github.com/Jonathan1010/CVE-2010-0738](https://github.com/Jonathan1010/CVE-2010-0738) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2010-0738.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2010-0738.svg)


## CVE-2008-4668
 Directory traversal vulnerability in the Image Browser (com_imagebrowser) 0.1.5 component for Joomla! allows remote attackers to include and execute arbitrary local files via a .. (dot dot) in the folder parameter to index.php.

- [https://github.com/Jonathan1010/CVE-2008-4668](https://github.com/Jonathan1010/CVE-2008-4668) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2008-4668.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2008-4668.svg)

