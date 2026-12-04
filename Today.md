# Update 2026-12-04
## CVE-2026-142507
 CyberPanel 2.4.2 before 3.0.12 contains a missing authentication vulnerability in the AI Scanner live-progress endpoint that allows unauthenticated attackers to read scan status data. Attackers can request /api/ai-scanner/scan/scan_id/live-progress with a known or guessed scan identifier to read scan phase, progress, scanned file paths, threat counts, and confirm scan existence.

- [https://github.com/dquangpt/CVE-2026-142507-CyberPanel-AI-Scanner-Live-Progress-Auth](https://github.com/dquangpt/CVE-2026-142507-CyberPanel-AI-Scanner-Live-Progress-Auth) :  ![starts](https://img.shields.io/github/stars/dquangpt/CVE-2026-142507-CyberPanel-AI-Scanner-Live-Progress-Auth.svg) ![forks](https://img.shields.io/github/forks/dquangpt/CVE-2026-142507-CyberPanel-AI-Scanner-Live-Progress-Auth.svg)


## CVE-2026-142506
 CyberPanel before 3.0.9 contains a path traversal vulnerability in the cancelRemoteBackup handler in backup/backupManager.py that allows users with the remoteBackups permission to delete arbitrary directories via the unvalidated dir parameter. Attackers can send traversal sequences or space-separated paths in dir to POST /backup/cancelRemoteBackup, causing root-executed rm -rf to delete arbitrary server directories.

- [https://github.com/dquangpt/CVE-2026-142506-CyberPanel-cancelRemoteBackup-Traversal](https://github.com/dquangpt/CVE-2026-142506-CyberPanel-cancelRemoteBackup-Traversal) :  ![starts](https://img.shields.io/github/stars/dquangpt/CVE-2026-142506-CyberPanel-cancelRemoteBackup-Traversal.svg) ![forks](https://img.shields.io/github/forks/dquangpt/CVE-2026-142506-CyberPanel-cancelRemoteBackup-Traversal.svg)


## CVE-2026-142505
 CyberPanel before 3.0.9 contains a missing authorization vulnerability in the SaveBackupSchedule and AddWPsiteforRemoteBackup handlers that allows authenticated panel users to access other tenants' objects by supplying raw primary keys. Attackers can bind another tenant's WordPress site to a schedule using an attacker-controlled S3 or SFTP destination to exfiltrate site files and database contents.

- [https://github.com/dquangpt/CVE-2026-142505-CyberPanel-Remote-Backup-Authorization](https://github.com/dquangpt/CVE-2026-142505-CyberPanel-Remote-Backup-Authorization) :  ![starts](https://img.shields.io/github/stars/dquangpt/CVE-2026-142505-CyberPanel-Remote-Backup-Authorization.svg) ![forks](https://img.shields.io/github/forks/dquangpt/CVE-2026-142505-CyberPanel-Remote-Backup-Authorization.svg)


## CVE-2026-141600
 CyberPanel 2.4.2 before 3.0.12 contains an OS command injection vulnerability in the AI Scanner worker file API in aiScanner/api.py that allows holders of a scan file-access token or scanner API key to execute shell commands. Attackers can supply a path containing double quotes and command substitution to the list, content, or file handlers, bypassing secure_path_check and running commands as the website's Linux user.

- [https://github.com/dquangpt/CVE-2026-141600-CyberPanel-AI-Scanner-Command-Injection](https://github.com/dquangpt/CVE-2026-141600-CyberPanel-AI-Scanner-Command-Injection) :  ![starts](https://img.shields.io/github/stars/dquangpt/CVE-2026-141600-CyberPanel-AI-Scanner-Command-Injection.svg) ![forks](https://img.shields.io/github/forks/dquangpt/CVE-2026-141600-CyberPanel-AI-Scanner-Command-Injection.svg)


## CVE-2026-141468
 Bootstrap is the most popular HTML, CSS, and JavaScript framework for developing responsive, mobile-first projects on the web. From version 6.0.0-alpha.1 until 6.0.0-alpha.2, the Bootstrap 6 Toggler plugin accepts an attacker-controlled attribute name in data-bs-attribute and value in data-bs-value, which an application may preserve while sanitizing untrusted rich HTML with DOMPurify's default configuration. In js/src/toggler.ts, Toggler._execute() rejects only id and otherwise passes the name and value to setAttribute(), allowing a value such as an inline event handler to become executable after the victim clicks a [data-bs-toggle="toggler"] control. On a page without a Content Security Policy that blocks inline handlers, this can execute JavaScript in the application's origin and permit access to origin data, authenticated same-origin actions, and page modification. Bootstrap 5 is unaffected because it does not contain the Toggler plugin. This issue is fixed in version 6.0.0-alpha.2.

- [https://github.com/googlesky/CVE-2026-141468](https://github.com/googlesky/CVE-2026-141468) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-141468.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-141468.svg)


## CVE-2026-141416
 Bootstrap is the most popular HTML, CSS, and JavaScript framework for developing responsive, mobile-first projects on the web. From version 6.0.0-alpha.1 until 6.0.0-alpha.2, the Bootstrap Datepicker data API accepts attacker-controlled data-bs-vcp-options or data-bs-config attributes that an application may preserve while sanitizing untrusted rich HTML with DOMPurify's default configuration. The Datepicker decodes the JSON configuration and passes vcpOptions.layouts from js/src/datepicker.ts to Vanilla Calendar Pro, which renders the layout with innerHTML under its identity default sanitizer. In a page that loads the Bootstrap 6 Datepicker and lacks a Content Security Policy that blocks inline handlers, focusing the attacker-supplied input can execute JavaScript in the application's origin, allowing access to origin data and authenticated same-origin actions. Bootstrap 5 is unaffected because it does not contain the Datepicker plugin. This issue is fixed in version 6.0.0-alpha.2.

- [https://github.com/googlesky/CVE-2026-141416](https://github.com/googlesky/CVE-2026-141416) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-141416.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-141416.svg)


## CVE-2026-140252
 node-tar is a tar archive manipulation library for Node.js. From 7.5.22 until 8.0.0, during synchronous stream extraction, UnpackSync performs entry work without calling PEND, but inherited nonfatal error handling calls UNPEND after an entry fails. The pending counter becomes negative, so the exactly-zero completion condition is never reached and the stream does not emit end, finish, or close. The default asynchronous API and file-based synchronous API are not affected. This issue is fixed in version 8.0.0.

- [https://github.com/googlesky/CVE-2026-140252](https://github.com/googlesky/CVE-2026-140252) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140252.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140252.svg)


## CVE-2026-140250
 node-tar is a tar archive manipulation library for Node.js. From 7.5.5 until 8.0.0, tar.x incorrectly validates symbolic link targets when an archive contains chained symbolic links. An attacker who can supply a crafted archive can cause extraction to create a symbolic link that resolves outside the extraction directory. If the application subsequently follows the link, it may disclose or modify files outside that directory with the application's privileges. This issue is fixed in version 8.0.0.

- [https://github.com/googlesky/CVE-2026-140250](https://github.com/googlesky/CVE-2026-140250) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140250.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140250.svg)


## CVE-2026-140249
 node-tar is a tar archive manipulation library for Node.js. From 7.5.5 until 8.0.0, symlink target escapes the extraction directory through an in-archive symlink chain. An attacker who supplies a tarball can make tar.x() with default options leave symlinks inside the extraction directory that point to any path on the system. tar itself does not write through them, but any later read or write of the extracted files by the application follows them: the demonstration overwrites a file outside the extraction directory and resolves a link to /etc/hostname. This gives arbitrary file read and write as the extracting user. This issue is fixed in version 8.0.0.

- [https://github.com/googlesky/CVE-2026-140249](https://github.com/googlesky/CVE-2026-140249) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140249.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140249.svg)


## CVE-2026-140242
 node-tar is a tar archive manipulation library for Node.js. From 7.0.0 until 7.5.24, tar: non-finite PAX size (Infinity) bypasses validation, causing extraction entry loss and an uncaught exception when re-packing. The affected security path includes tar, size, 17 size=Infinity\n. This issue is fixed in version 7.5.24.

- [https://github.com/googlesky/CVE-2026-140242](https://github.com/googlesky/CVE-2026-140242) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140242.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140242.svg)


## CVE-2026-140241
 node-tar is a tar archive manipulation library for Node.js. From 7.5.22 until 8.0.0, node-tar fails to handle an exception when automatically detecting Zstandard (zstd) compression on Node.js runtimes without native zstd support. An attacker who can supply a specially crafted input file to the asynchronous file listing or extraction API can cause an uncaught exception that terminates the process, resulting in denial of service. This issue is fixed in version 8.0.0.

- [https://github.com/googlesky/CVE-2026-140241](https://github.com/googlesky/CVE-2026-140241) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140241.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140241.svg)


## CVE-2026-140238
 node-tar is a tar archive manipulation library for Node.js. Prior to 8.0.0, newline splitting of PAX extended header records permits attacker-controlled entry attributes to be forged. Direct node-tar extraction without strip can overwrite a path within the extraction target. The npm execution chain additionally requires Windows strip:1 normalization, an overwrite of package.json, and later execution of the injected postinstall script; POSIX npm processing with strip:1 is not affected by that chain. This issue is fixed in version 8.0.0.

- [https://github.com/googlesky/CVE-2026-140238](https://github.com/googlesky/CVE-2026-140238) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140238.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140238.svg)


## CVE-2026-140102
 http-proxy-middleware is node.js http-proxy middleware. From 0.8.0 until 2.0.12, 3.0.11, and 4.2.2, an Upgrade request whose path does not match pathFilter can leave the raw socket without an error listener when ws: true is enabled. A remote unauthenticated client can send such an Upgrade request and reset the TCP connection, causing an unhandled ECONNRESET error that terminates the gateway process even when middleware and server error callbacks are configured. This issue is fixed in versions 2.0.12, 3.0.11, and 4.2.2.

- [https://github.com/googlesky/CVE-2026-140102](https://github.com/googlesky/CVE-2026-140102) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140102.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140102.svg)


## CVE-2026-140095
 python-semver is a Python package for working with Semantic Versioning. Prior to 3.1.3, semver.Version.parse accepted an arbitrarily long alphabetic BUILD_IDENTIFIER and bump_build passed it through _increment_string to Version._LAST_NUMBER in src/semver/version.py. The expression contained ambiguous repeated non-digit quantifiers around a required digit run, causing super-quadratic backtracking when no digit was present and allowing an attacker-controlled valid version string to monopolize the Python process and deny service. This issue is fixed in version 3.1.3.

- [https://github.com/googlesky/CVE-2026-140095](https://github.com/googlesky/CVE-2026-140095) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140095.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140095.svg)


## CVE-2026-140010
 HTML Minifier Next is a configurable HTML minifier and the enhanced successor to HTML Minifier. Prior to html-minifier-next 9.1.2, and from html-minifier 3.1.1 until 5.0.1, minify() in src/htmlminifier.js uses ambiguous regular expressions that can repeatedly rescan ignored or custom-fragment content. The ignoreCustomFragments whitespace-splitting variant dates to html-minifier 3.1.1, while html-minifier 5.0.0 carries both that variant and the RE_LAST_HTML_TAG variant used for htmlmin:ignore content. With collapseWhitespace enabled, a long htmlmin:ignore block without a matching tag reaches RE_LAST_HTML_TAG when the ignore-block placeholder and intervening text are followed by a real element; independently, a long whitespace run in a default custom fragment reaches the whitespace-splitting expression. Either form can cause quadratic regular-expression backtracking and occupy a CPU core for seconds or minutes. This issue is fixed in html-minifier-next 9.1.2 and html-minifier 5.0.1.

- [https://github.com/googlesky/CVE-2026-140010](https://github.com/googlesky/CVE-2026-140010) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140010.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140010.svg)


## CVE-2026-140009
 ws is an open source WebSocket client and server for Node.js. Prior to 5.2.8, 6.2.7, 7.5.14, and 8.23.0, a malicious WebSocket peer can send Ping frames while stopping reads, causing ws to generate and buffer automatic Pong responses without a pending-response bound. The queued Pong frames can exhaust process memory and terminate the application; disabling autoPong where available or combining rate limiting with heartbeats mitigates the issue. This issue is fixed in versions 5.2.8, 6.2.7, 7.5.14, and 8.23.0.

- [https://github.com/googlesky/CVE-2026-140009](https://github.com/googlesky/CVE-2026-140009) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140009.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140009.svg)


## CVE-2026-140008
 minimatch is a minimal matching utility for converting glob expressions into JavaScript RegExp objects. From 11.0.0 until 11.0.7, mergeRows() in src/index.ts repeatedly copies and joins an entire pattern row while iterating each wildcard position, causing quadratic compilation time for long wildcard-only path patterns even when only one row exists. An attacker who can supply uncached patterns to new Minimatch or another compiling entry point can block the JavaScript event loop and cause a denial of service, with brace-generated rows further multiplying the work. This issue is fixed in version 11.0.7.

- [https://github.com/googlesky/CVE-2026-140008](https://github.com/googlesky/CVE-2026-140008) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140008.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140008.svg)


## CVE-2026-140005
 websocket-driver is a WebSocket protocol handler with pluggable input and output. Prior to 0.8.0, pong payloads are used directly as property names in an ordinary JavaScript callback object, allowing inherited Object properties to be selected even when no matching ping callback was registered. An unauthenticated remote peer can send a pong whose payload names a property such as __proto__ or hasOwnProperty, causing the driver to call a non-callback value or an unbound built-in method and crash the process on Node.js v22 and below. This issue is fixed in version 0.8.0.

- [https://github.com/googlesky/CVE-2026-140005](https://github.com/googlesky/CVE-2026-140005) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140005.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140005.svg)


## CVE-2026-140004
 websocket-driver is a WebSocket protocol handler with pluggable input and output. Prior to 0.8.0, a bug in the draft75 and draft76 message parser mishandles a short crafted byte sequence. An unauthenticated remote client can send this sequence over a legacy WebSocket connection, causing a received message to be emitted twice or causing the server process to crash. This issue is fixed in version 0.8.0.

- [https://github.com/googlesky/CVE-2026-140004](https://github.com/googlesky/CVE-2026-140004) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140004.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140004.svg)


## CVE-2026-140003
 websocket-driver is a WebSocket protocol handler with pluggable input and output. Prior to 0.8.0, the draft76 handshake parser derives integers from Sec-WebSocket-Key1 and Sec-WebSocket-Key2 by extracting digits and dividing by the number of spaces, then writes the results as unsigned 32-bit values. An unauthenticated remote client can supply a key whose derived value exceeds 32 bits, causing a Buffer range exception that crashes the process on Node.js v22 and below. This issue is fixed in version 0.8.0.

- [https://github.com/googlesky/CVE-2026-140003](https://github.com/googlesky/CVE-2026-140003) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140003.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140003.svg)


## CVE-2026-140002
 websocket-driver is a WebSocket protocol handler with pluggable input and output. Prior to 0.8.1, receiving a WebSocket close frame moves the driver into a state where the parser no longer consumes input, but a half-open TCP client can continue sending bytes that the driver buffers in memory. An unauthenticated remote client can send one close frame, keep its side of the connection open, and stream data indefinitely until the server exhausts memory and crashes. This issue is fixed in version 0.8.1.

- [https://github.com/googlesky/CVE-2026-140002](https://github.com/googlesky/CVE-2026-140002) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140002.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140002.svg)


## CVE-2026-140001
 websocket-driver is a WebSocket protocol handler with pluggable input and output. Prior to 0.8.1, the fragmented-message buffer stores every received frame payload, including zero-length Buffer objects, until a final fragment arrives. An unauthenticated remote client can keep one message unfinished while sending an indefinite stream of zero-length continuation frames, causing the fragment array to grow until the Node.js process exhausts heap memory and crashes. This issue is fixed in version 0.8.1.

- [https://github.com/googlesky/CVE-2026-140001](https://github.com/googlesky/CVE-2026-140001) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-140001.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-140001.svg)


## CVE-2026-137200
 Socket.IO enables bidirectional and low-latency communication for every platform. Prior to Engine.IO 6.6.12, a remote unauthenticated client can send an upgrade request to a non-Engine.IO path and disconnect before the destruction timeout fires. The socket can emit an ECONNRESET error before Engine.IO installs its error listener, producing an uncaught exception that crashes the Node.js process. This issue is fixed in Engine.IO version 6.6.12.

- [https://github.com/googlesky/CVE-2026-137200](https://github.com/googlesky/CVE-2026-137200) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-137200.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-137200.svg)


## CVE-2026-137199
 cross-spawn is a cross-platform solution for Node.js spawn and spawnSync. Prior to 6.0.7 and 7.1.0, Windows applications that pass untrusted arguments to commands routed through cmd.exe can be vulnerable because cross-spawn did not account for the second cmd.exe parse performed when a batch file outside node_modules/.bin forwards its arguments. A crafted argument could break out of its quotes and execute arbitrary commands through npm.cmd, globally installed package shims, or user batch files. Trailing dots or spaces could bypass batch-file detection. A percent-delimited variable in an argument could be expanded when an environment variable with the same name followed by a caret existed, and an exclamation-delimited variable could be expanded when delayed expansion was enabled in the registry. Other platforms and the intentionally unescaped options.shell mode are not affected. This issue is fixed in versions 6.0.7 and 7.1.0.

- [https://github.com/googlesky/CVE-2026-137199](https://github.com/googlesky/CVE-2026-137199) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-137199.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-137199.svg)


## CVE-2026-137191
 Vite+ is a unified toolchain and entry point for web development. From 0.2.9 until 1.5.1, the global vp setup path downloads the pinned pnpm package manager through download_package_manager and executes it without comparing the bytes to a trusted digest. A cloned repository's .npmrc can select an attacker-controlled registry, allowing substituted pnpm bytes to run before dependency installation or build-script approval during a new installation, upgrade, or ephemeral CI setup when the manager is not already cached. The resulting code executes as the developer or build account and can read credentials and files available to that account, modify writable resources, or disrupt installs and builds. Verification of the Vite+ release archive does not cover this separate managed package-manager download. This issue is fixed in version 1.5.1.

- [https://github.com/googlesky/CVE-2026-137191](https://github.com/googlesky/CVE-2026-137191) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-137191.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-137191.svg)


## CVE-2026-137189
 Jupyter MCP Server is a Model Context Protocol server for Jupyter. Prior to 2.1.3, ManagementRouteSecurityMiddleware in jupyter_mcp_server/server.py checks request.url.hostname rather than the actual TCP peer before permitting access to /api/connect, /api/stop, and /api/healthz. Starlette derives that hostname from the client-supplied Host header, so a remote caller can supply a localhost Host value to pass the check. The server binds to all network interfaces by default. In --insecure-mcp-noauth mode, the caller can replace the active Jupyter backend configuration; in --mcp-token mode the state-changing routes still require a valid bearer token, while the health route remains reachable. This issue is fixed in 2.1.3.

- [https://github.com/googlesky/CVE-2026-137189](https://github.com/googlesky/CVE-2026-137189) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-137189.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-137189.svg)


## CVE-2026-137182
 Tinyauth is an authentication and authorization server. From 5.0.5 until 5.2.0, the /api/auth/nginx endpoint trusts a client-supplied X-Original-URL header when selecting application access controls in Nginx or Nginx Proxy Manager configurations that do not overwrite or remove that header. An unauthenticated attacker can reference another application's public path to bypass authentication, and a restricted authenticated user can reference an authorized application to bypass application-specific restrictions. This issue is fixed in version 5.2.0.

- [https://github.com/googlesky/CVE-2026-137182](https://github.com/googlesky/CVE-2026-137182) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-137182.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-137182.svg)


## CVE-2026-137181
 OpenFGA is an authorization and permission engine built for developers. From 1.10.3 until 1.23.0, Check and BatchCheck requests, and ListObjects and StreamedListObjects requests when --listObjects-pipeline-enabled=false, can return incorrect authorization results when the model uses relations that directly or indirectly include and, or, or but not and a server-side deadline expires before evaluation finishes. When the authorization model contains such a relation and --check-query-cache-enabled is set, cancellation of an unfinished Check by the client, a deadline, or another settled branch can also cache an incorrect result that later requests reuse. This issue is fixed in version 1.23.0.

- [https://github.com/googlesky/CVE-2026-137181](https://github.com/googlesky/CVE-2026-137181) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-137181.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-137181.svg)


## CVE-2026-136351
 Joomla Extension - joomshaper.com - Unauthenticated disclosure of guest order details in payment success task in Easy Store extension 1.0.0-3.1.1 - The payment success task returned the access token of any guest order for a request-supplied order ID, allowing unauthenticated users to read the guest customer's name, address, email address, phone number and order contents.

- [https://github.com/rxsklife/CVE-2026-136351](https://github.com/rxsklife/CVE-2026-136351) :  ![starts](https://img.shields.io/github/stars/rxsklife/CVE-2026-136351.svg) ![forks](https://img.shields.io/github/forks/rxsklife/CVE-2026-136351.svg)


## CVE-2026-135392
 Pion DTLS is a Go implementation of Datagram Transport Layer Security. From 2.1.4 until 3.1.13, the handshake cache copied and retained submitted messages without deduplicating entries, limiting the entry count, limiting total payload bytes, or stopping new insertions after handshake completion. A remote peer able to deliver suitable DTLS traffic can grow the cache through incoming handshake messages and repeated caching of outgoing retransmissions for the lifetime of the connection. The fragment reassembly buffer's separate size limit does not prevent this issue because completed messages are retained in the append-only handshake cache. Unbounded cache growth can exhaust application memory and cause a denial of service. The issue is fixed in version 3.1.13.

- [https://github.com/googlesky/CVE-2026-135392](https://github.com/googlesky/CVE-2026-135392) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-135392.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-135392.svg)


## CVE-2026-135388
 Pion DTLS is a Go implementation of Datagram Transport Layer Security. From 2.0.0 until 3.1.13, the implementation selected signature verification based on the certificate public key while deriving the digest from the peer-controlled signature scheme without validating that the scheme, key type, and hash requirements were consistent. The affected verification functions are verifyKeySignature for ServerKeyExchange and verifyCertificateVerify for CertificateVerify. An unauthenticated network attacker who can redirect a DTLS handshake and obtain the genuine peer certificate can submit crafted handshake signatures that are accepted without possession of the certificate private key. This can let the attacker impersonate the peer and compromise the confidentiality and integrity of protected traffic; checking a WebRTC SDP certificate fingerprint does not prevent the attack because the genuine certificate is presented. The issue is fixed in version 3.1.13.

- [https://github.com/googlesky/CVE-2026-135388](https://github.com/googlesky/CVE-2026-135388) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-135388.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-135388.svg)


## CVE-2026-134019
 PyTables is a Python package to manage extremely large amounts of data. In 3.11.1 and earlier, tables/attributeset.py treats a NumPy bytes scalar ending in a period as a pickled Python object and calls pickle.loads() when the attribute is accessed through AttributeSet.__getattr__ or AttributeSet.__getitem__. Opening an attacker-controlled HDF5 file and reading an affected metadata attribute can execute attacker-controlled code in the consumer’s process. No fixed version is available as of this review.

- [https://github.com/googlesky/CVE-2026-134019](https://github.com/googlesky/CVE-2026-134019) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-134019.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-134019.svg)


## CVE-2026-133641
Users are recommended to upgrade to version 6.13.0 or 7.5.0, which fixes the issue.

- [https://github.com/arunmanni-ai/CVE-2026-133641](https://github.com/arunmanni-ai/CVE-2026-133641) :  ![starts](https://img.shields.io/github/stars/arunmanni-ai/CVE-2026-133641.svg) ![forks](https://img.shields.io/github/forks/arunmanni-ai/CVE-2026-133641.svg)


## CVE-2026-132825
 Ruby before 3.3.14, 3.4.13, and 4.0.10 has a heap-based buffer overflow during case conversion. One byte can be written outside a buffer for, for example, ISO-8859-1 or Windows-1252.

- [https://github.com/achrafzaryouh/CVE-2026-132825](https://github.com/achrafzaryouh/CVE-2026-132825) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-132825.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-132825.svg)


## CVE-2026-132165
 Missing Authentication for Critical Function vulnerability in Drupal Drupal core allows Exploiting Incorrectly Configured Access Control Security Levels. This issue affects Drupal core versions: from 0.0.0 to 10.6.22, from 11.0.0 to 11.3.22, from 11.4.0 to 11.4.13.

- [https://github.com/achrafzaryouh/CVE-2026-132165](https://github.com/achrafzaryouh/CVE-2026-132165) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-132165.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-132165.svg)


## CVE-2026-126714
This issue affects PHP versions before 8.2.36, 8.3.* before 8.3.37, 8.4.* before 8.4.28 and 8.5.* before 8.5.13.

- [https://github.com/achrafzaryouh/CVE-2026-126714](https://github.com/achrafzaryouh/CVE-2026-126714) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-126714.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-126714.svg)


## CVE-2026-125615
 Movable Type contains an OS command injection vulnerability. Arbitrary OS commands may be executed by sending a specially crafted request to mt-wizard.cgi.

- [https://github.com/foxcornlab/movabletype-scanner](https://github.com/foxcornlab/movabletype-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/movabletype-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/movabletype-scanner.svg)


## CVE-2026-125396
 Ghostscript before 10.08.0 contains a -dSAFER bypass vulnerability in the .putgstringcopy procedure in gs_fonts.ps, which calls the privileged .forceput operator without checking operand types. Attackers can supply crafted PostScript or PDF documents that trigger a type error, recover .forceput via a custom error handler, and cause a use-after-free across save/restore to execute arbitrary code.

- [https://github.com/achrafzaryouh/CVE-2026-125396](https://github.com/achrafzaryouh/CVE-2026-125396) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-125396.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-125396.svg)


## CVE-2026-125350
 Use after free in XML in Google Chrome prior to 157.0.8103.50 allowed a remote attacker to execute arbitrary code inside the sandbox via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/achrafzaryouh/CVE-2026-125350](https://github.com/achrafzaryouh/CVE-2026-125350) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-125350.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-125350.svg)
- [https://github.com/carlosmenezes0209-rgb/CVE-2026-125350-poc](https://github.com/carlosmenezes0209-rgb/CVE-2026-125350-poc) :  ![starts](https://img.shields.io/github/stars/carlosmenezes0209-rgb/CVE-2026-125350-poc.svg) ![forks](https://img.shields.io/github/forks/carlosmenezes0209-rgb/CVE-2026-125350-poc.svg)


## CVE-2026-124997
 The WP Remote Users Sync plugin for WordPress is vulnerable to Privilege Escalation via Account Takeover in versions up to, and including, 2.3.0. The `handle_notification()` function in the Password sync action resolves the target user exclusively by login string via `get_user_by('login', $data['username'])` and performs no cross-site identity attestation — such as email, numeric ID, or UUID mapping — and no role parity check before passing the peer-supplied password to `wp_set_password()`, meaning a signed low-privilege password-reset event is blindly applied to any higher-privileged local account that shares the same login name. This makes it possible for authenticated attackers with Subscriber-level access on the source site to overwrite the password hash of an Administrator account on the target peer site that shares the attacker's `user_login`, then authenticate as that Administrator to gain full administrative control of the target site. Exploitation requires both sites to be intentionally configured as trusted peers with the Password sync direction enabled, public Subscriber registration open on the source site, and an Administrator account on the target site sharing the exact `user_login` of the attacker's Subscriber account on the source site. Successful exploitation gives the attacker control of a distinct, already-privileged Administrator account; it does not promote the attacker's original account.

- [https://github.com/im0xfay/CVE-2026-124997](https://github.com/im0xfay/CVE-2026-124997) :  ![starts](https://img.shields.io/github/stars/im0xfay/CVE-2026-124997.svg) ![forks](https://img.shields.io/github/forks/im0xfay/CVE-2026-124997.svg)


## CVE-2026-124827
Django would like to thank Mohammed Fathy for reporting this issue.

- [https://github.com/joshuavanderpoll/CVE-2026-124827](https://github.com/joshuavanderpoll/CVE-2026-124827) :  ![starts](https://img.shields.io/github/stars/joshuavanderpoll/CVE-2026-124827.svg) ![forks](https://img.shields.io/github/forks/joshuavanderpoll/CVE-2026-124827.svg)
- [https://github.com/linoMlv/CVE-2026-124827-PoC-and-Lab](https://github.com/linoMlv/CVE-2026-124827-PoC-and-Lab) :  ![starts](https://img.shields.io/github/stars/linoMlv/CVE-2026-124827-PoC-and-Lab.svg) ![forks](https://img.shields.io/github/forks/linoMlv/CVE-2026-124827-PoC-and-Lab.svg)
- [https://github.com/achrafzaryouh/CVE-2026-124827](https://github.com/achrafzaryouh/CVE-2026-124827) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-124827.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-124827.svg)


## CVE-2026-123488
 Craft CMS 4.0.0 before 4.18.9 and 5.0.0 before 5.11.2 contains an unauthenticated SQL injection vulnerability in the element search endpoint because the attribute parameter is concatenated into the query unsanitized and emulated PDO prepares allow stacked statements. Remote attackers can read and write the database, setting the admin flag or overwriting password hashes in the users table to gain administrator access.

- [https://github.com/achrafzaryouh/CVE-2026-123488](https://github.com/achrafzaryouh/CVE-2026-123488) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-123488.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-123488.svg)


## CVE-2026-123158
 sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be a password hash). For some configurations of accounts, any password between 256 and 1024 characters succeeds. An example of a platform using musl libc without PAM is Alpine Linux.

- [https://github.com/achrafzaryouh/CVE-2026-123158](https://github.com/achrafzaryouh/CVE-2026-123158) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-123158.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-123158.svg)


## CVE-2026-123007
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/achrafzaryouh/CVE-2026-123007](https://github.com/achrafzaryouh/CVE-2026-123007) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-123007.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-123007.svg)


## CVE-2026-121971
To solve the issue, after resolving a relative URL against the base URI of the default scope, ScopingHttpClient now compares the scheme and authority of the result with those of the base URI, parsed the way the request is sent.

- [https://github.com/googlesky/CVE-2026-121971](https://github.com/googlesky/CVE-2026-121971) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-121971.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-121971.svg)


## CVE-2026-121529
 A origin validation error vulnerability in Fortinet FortiClientMac 7.4.0 through 7.4.7, FortiClientWindows 7.4.0 through 7.4.7, FortiClientWindows 7.2.0 through 7.2.14, FortiClientWindowsPAM 7.4.7, FortiClientWindowsPAM 7.2.14 may allow an unauthorized remote attacker to execute unauthorized code or commands. Successful exploitation requires interaction with the victim.

- [https://github.com/achrafzaryouh/CVE-2026-121529](https://github.com/achrafzaryouh/CVE-2026-121529) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-121529.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-121529.svg)


## CVE-2026-118515
A serializer built without DataUriNormalizer ahead of the object normalizer is not protected by the fix; the serializer configured by FrameworkBundle is.

- [https://github.com/googlesky/CVE-2026-118515](https://github.com/googlesky/CVE-2026-118515) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-118515.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-118515.svg)


## CVE-2026-118513
Applications that pass a per-attribute user key (such as SSL_CLIENT_S_DN_Email) and deployments whose CA generates or validates the subject are not affected by this vulnerability.

- [https://github.com/googlesky/CVE-2026-118513](https://github.com/googlesky/CVE-2026-118513) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-118513.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-118513.svg)


## CVE-2026-116779
 FreeSWITCH is a Software Defined Telecom Stack enabling the digital transformation from proprietary telecom switches to a software implementation that runs on any commodity hardware. Prior to 1.11.3, sofia_presence_handle_sip_i_message() split the To user of an inbound SIP MESSAGE on a plus sign and treated the left side as a chat protocol selector. Selecting the api chat proto reached switch_api_execute(), allowing a peer whose MESSAGE was accepted to run FreeSWITCH API commands, including operating-system command sinks, with the daemon's privileges. Inbound chat is enabled on the stock internal and external profiles, and any authenticated profile account is sufficient; stock directory users without password material can also remove that barrier in affected configurations. The flaw permits configuration and credential disclosure, arbitrary call control, and command execution, and exploitation has been observed in the wild. This issue is fixed in version 1.11.3.

- [https://github.com/achrafzaryouh/CVE-2026-116779](https://github.com/achrafzaryouh/CVE-2026-116779) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-116779.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-116779.svg)


## CVE-2026-114938
 Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product of Oracle Java SE (component: Compiler).  Supported versions that are affected are Oracle Java SE: 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3, 25.0.5.0.3, 27.0.1.0.3; Oracle GraalVM for JDK: 17.0.21.0.3 and  21.0.13.0.3; Oracle GraalVM Enterprise Edition: 21.3.20.0.3. Difficult to exploit vulnerability allows unauthenticated attacker with network access via multiple protocols to compromise Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition.  Successful attacks of this vulnerability can result in takeover of Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition. Note: This vulnerability can only be exploited by supplying data to APIs in the specified Component without using Untrusted Java Web Start applications or Untrusted Java applets, such as through a web service. CVSS 3.1 Base Score 8.1 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/achrafzaryouh/CVE-2026-114938](https://github.com/achrafzaryouh/CVE-2026-114938) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-114938.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-114938.svg)


## CVE-2026-114595
 In EPICS Base release 7.0.10 and prior, an integer overflow in network request processing can cause memory to be allocated with an incorrect size. Subsequent handling of attacker supplied data may result in memory corruption, denial of service, or potential remote code execution.

- [https://github.com/achrafzaryouh/CVE-2026-114595](https://github.com/achrafzaryouh/CVE-2026-114595) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-114595.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-114595.svg)


## CVE-2026-114495
 codebase-memory-mcp provides local code intelligence for developers and AI agents through a persistent graph and MCP tools. Prior to 0.9.0, automatic import of a repository's .codebase-memory/ artifact allocated a decompression buffer using the attacker-controlled 64-bit original_size value from artifact.json but truncated that value to int when passing the destination capacity to the Zstandard decompressor. A value with bit 31 set became negative and was sign-extended to a large size_t, allowing the decompressor to write frame content beyond the actual allocation. Indexing a malicious repository containing the crafted artifact could corrupt heap memory with attacker-controlled bytes, causing a reliable crash and potentially code execution. This issue is fixed in version 0.9.0.

- [https://github.com/googlesky/CVE-2026-114495](https://github.com/googlesky/CVE-2026-114495) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-114495.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-114495.svg)


## CVE-2026-114494
 codebase-memory-mcp provides local code intelligence for developers and AI agents through a persistent graph and MCP tools. Prior to 0.9.0, the Cypher parser accepted an unbounded number of projection items in RETURN and WITH clauses while projection executors indexed fixed 32-element stack arrays using the parsed count. A query_graph query with more than 32 projection items could therefore write beyond those arrays, and a related result-column path could read uninitialized stack slots even when no node matched. Any caller of query_graph, including an agent whose query is influenced by untrusted content, could cause a reliable server crash and potentially compromise process confidentiality and integrity. This issue is fixed in version 0.9.0.

- [https://github.com/googlesky/CVE-2026-114494](https://github.com/googlesky/CVE-2026-114494) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-114494.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-114494.svg)


## CVE-2026-111497
Users need to update any Brotli libraries or binaries between 1.0.3 through 1.2.0 to the latest available version: 1.0.10 or 1.1.1 or 1.2.1.

- [https://github.com/achrafzaryouh/CVE-2026-111497](https://github.com/achrafzaryouh/CVE-2026-111497) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-111497.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-111497.svg)


## CVE-2026-110644
 nodejs-whisper through 0.3.1 contains an OS command injection vulnerability in convertToWavType() that allows attackers to execute commands by supplying crafted audio file paths. Attackers can provide file names containing $() command substitution or closing quotes, which are interpolated into an ffmpeg command run via shelljs exec(), executing OS commands with Node.js process privileges.

- [https://github.com/googlesky/CVE-2026-110644](https://github.com/googlesky/CVE-2026-110644) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-110644.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-110644.svg)


## CVE-2026-106173
 A improper limitation of a pathname to a restricted directory ('path traversal') vulnerability in Fortinet FortiSIEM 7.5.0, FortiSIEM 7.4 all versions, FortiSIEM 7.3 all versions, FortiSIEM 7.2 all versions, FortiSIEM 7.1 all versions, FortiSIEM 7.0 all versions may allow attacker to execute unauthorized code or commands via specially crafted packets.

- [https://github.com/achrafzaryouh/CVE-2026-106173](https://github.com/achrafzaryouh/CVE-2026-106173) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-106173.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-106173.svg)


## CVE-2026-102895
 GPUStack is an open-source GPU cluster manager for AI model serving and GPU instance provisioning. Prior to 2.2.0, get_current_user in gpustack/api/auth.py treated a loopback request source as the built-in administrator when force_auth_localhost was false, which was the default. A remote request could appear to originate from 127.0.0.1 because client_ip_getter accepted a same-host reverse proxy peer or a client-supplied X-GPUStack-Real-IP loopback value. The bypass allowed unauthenticated administrative access, including user and model changes, persistent administrator API-key creation, disclosure of worker and cloud-provider secrets, and code execution through POST /v2/inference-backends/from-yaml. Exploitation was observed in the wild against a 2.1.1 deployment. This issue is fixed in version 2.2.0.

- [https://github.com/i2319900-netizen/dz10python](https://github.com/i2319900-netizen/dz10python) :  ![starts](https://img.shields.io/github/stars/i2319900-netizen/dz10python.svg) ![forks](https://img.shields.io/github/forks/i2319900-netizen/dz10python.svg)


## CVE-2026-101767
 Vulnerability in the Oracle Application Object Library product of Oracle E-Business Suite (component: Core).  Supported versions that are affected are 12.2.3-12.2.15. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTP to compromise Oracle Application Object Library.  Successful attacks of this vulnerability can result in takeover of Oracle Application Object Library. CVSS 3.1 Base Score 9.8 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/achrafzaryouh/CVE-2026-101767](https://github.com/achrafzaryouh/CVE-2026-101767) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-101767.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-101767.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/Rachamchen/CVE-2026-99491-iQOO12-10.5-port](https://github.com/Rachamchen/CVE-2026-99491-iQOO12-10.5-port) :  ![starts](https://img.shields.io/github/stars/Rachamchen/CVE-2026-99491-iQOO12-10.5-port.svg) ![forks](https://img.shields.io/github/forks/Rachamchen/CVE-2026-99491-iQOO12-10.5-port.svg)
- [https://github.com/miaocuijiaoo/CVE-2026-99491-Root](https://github.com/miaocuijiaoo/CVE-2026-99491-Root) :  ![starts](https://img.shields.io/github/stars/miaocuijiaoo/CVE-2026-99491-Root.svg) ![forks](https://img.shields.io/github/forks/miaocuijiaoo/CVE-2026-99491-Root.svg)


## CVE-2026-99362
an error returned from SEQUENCE.

- [https://github.com/achrafzaryouh/CVE-2026-99362](https://github.com/achrafzaryouh/CVE-2026-99362) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-99362.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-99362.svg)
- [https://github.com/CaptainAI-Labs/CVE-2026-99362](https://github.com/CaptainAI-Labs/CVE-2026-99362) :  ![starts](https://img.shields.io/github/stars/CaptainAI-Labs/CVE-2026-99362.svg) ![forks](https://img.shields.io/github/forks/CaptainAI-Labs/CVE-2026-99362.svg)


## CVE-2026-98432
will be addressed in a separate patch.

- [https://github.com/achrafzaryouh/CVE-2026-98432](https://github.com/achrafzaryouh/CVE-2026-98432) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-98432.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-98432.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/Krittzer/rmg-payloads-e1s-dzf2](https://github.com/Krittzer/rmg-payloads-e1s-dzf2) :  ![starts](https://img.shields.io/github/stars/Krittzer/rmg-payloads-e1s-dzf2.svg) ![forks](https://img.shields.io/github/forks/Krittzer/rmg-payloads-e1s-dzf2.svg)


## CVE-2026-98232
require the five bytes needed to access the CDL field.

- [https://github.com/tc4dy/CVE-2026-98232-PoC-Exploit](https://github.com/tc4dy/CVE-2026-98232-PoC-Exploit) :  ![starts](https://img.shields.io/github/stars/tc4dy/CVE-2026-98232-PoC-Exploit.svg) ![forks](https://img.shields.io/github/forks/tc4dy/CVE-2026-98232-PoC-Exploit.svg)
- [https://github.com/achrafzaryouh/CVE-2026-98232](https://github.com/achrafzaryouh/CVE-2026-98232) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-98232.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-98232.svg)


## CVE-2026-97798
 Improper neutralization of argument delimiters in a command ('argument injection') in Windows Error Reporting allows an authorized attacker to elevate privileges locally.

- [https://github.com/achrafzaryouh/CVE-2026-97798](https://github.com/achrafzaryouh/CVE-2026-97798) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-97798.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-97798.svg)


## CVE-2026-94598
 NukeViet CMS is a multi Content Management System. From 4.5.08 until 4.5.12 and 4.6.02, an attacker can place NukeViet's internal {@[, ]@}, [@{, and }@] sanitizer markers in an iframe srcdoc value by encoding square brackets as HTML entities. Recursive NukeViet\Core\Request::filterTags() processing decodes the characters, accepts the forged marker, and later converts it to real markup without normal tag or attribute filtering. Because an unsandboxed srcdoc iframe shares the parent origin and iframe is enabled by default through NV_ALLOWED_HTML_TAGS, stored Contact messages, comments with the editor enabled, or submitted articles can execute JavaScript with the viewer's session. This issue is fixed in versions 4.5.12 and 4.6.02.

- [https://github.com/googlesky/CVE-2026-94598](https://github.com/googlesky/CVE-2026-94598) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-94598.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-94598.svg)


## CVE-2026-94562
 NukeViet CMS is a multi Content Management System. Prior to 4.6.01, a super-administrator satisfying the NV_IS_SPADMIN gate can use modules/users/admin/fields.php to store an arbitrary existing PHP function in the func_callback setting for a custom profile field because the callback name is checked only with function_exists() and no allowlist restricts which function may be selected. modules/users/fields.check.php later invokes that function through call_user_func() when the field is validated through registration, profile editing, or administrator editing. Selecting a command-execution function crosses the super-administrator to operating-system boundary and executes commands as the web-server account, while ordinary users can trigger the stored callback after it is configured. Because the remediation validates callbacks only when they are written, upgrading does not remove a malicious callback already stored in the database, which must be cleaned manually. This issue is fixed in version 4.6.01.

- [https://github.com/googlesky/CVE-2026-94562](https://github.com/googlesky/CVE-2026-94562) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-94562.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-94562.svg)


## CVE-2026-94561
 NukeViet CMS is a multi Content Management System. In 4.6.00, an unauthenticated attacker can place the configured domain in X-Forwarded-Host while choosing a different destination in the ordinary Host header. The earlier fix validates only the forwarded value in includes/mainfile.php, while set_ini_file() in includes/ini.php constructs an outbound cURL request from the separately retained NV_SERVER_NAME before the ordinary host is rejected. Redirect following can carry the blind request to an attacker-selected private host, port, and path and invoke internal HTTP endpoints. This issue is fixed in version 4.6.01.

- [https://github.com/googlesky/CVE-2026-94561](https://github.com/googlesky/CVE-2026-94561) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-94561.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-94561.svg)


## CVE-2026-93687
 braces through 3.0.3 contains a stack overflow vulnerability in the recursive AST walkers that lack depth guards. Attackers can supply deeply nested brace patterns under the character limit to exhaust the call stack and terminate the Node.js process with an uncaught RangeError.

- [https://github.com/datanimbus/micromatch-lite](https://github.com/datanimbus/micromatch-lite) :  ![starts](https://img.shields.io/github/stars/datanimbus/micromatch-lite.svg) ![forks](https://img.shields.io/github/forks/datanimbus/micromatch-lite.svg)


## CVE-2026-93485
 Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') vulnerability in Automattic WordPress wordpress allows DOM-Based XSS.This issue affects WordPress: from n/a through 7.1.

- [https://github.com/achrafzaryouh/CVE-2026-93485](https://github.com/achrafzaryouh/CVE-2026-93485) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-93485.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-93485.svg)


## CVE-2026-86950
 An out-of-bounds write issue was addressed with improved bounds checking. This issue is fixed in iOS 18.7.11 and iPadOS 18.7.11, iOS 26.7.1 and iPadOS 26.7.1, macOS Sequoia 15.8.1, macOS Tahoe 26.7.1. Processing a maliciously crafted file may lead to arbitrary code execution. Apple is aware of a report that this issue may have been exploited in an extremely sophisticated attack against specific targeted individuals on versions of iOS before iOS 27.

- [https://github.com/achrafzaryouh/CVE-2026-86950](https://github.com/achrafzaryouh/CVE-2026-86950) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-86950.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-86950.svg)


## CVE-2026-85400
 Backend administrators without system maintainer privileges were able to schedule any of the configuration:read, configuration:set, and configuration:show commands. This allowed them to modify arbitrary system configuration, which is normally limited to system maintainers. As a consequence, this allowed them, for example, to gain system maintainer privileges or cause a denial of service. Exploiting this vulnerability requires an administrator-level backend user account. This issue affects TYPO3 CMS versions 14.2.0-14.3.6.

- [https://github.com/googlesky/CVE-2026-85400](https://github.com/googlesky/CVE-2026-85400) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-85400.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-85400.svg)


## CVE-2026-85393
 node-forge through 1.4.0 fails to validate element count in nested DigestAlgorithm sequences during RSA PKCS#1 v1.5 signature verification. Attackers can embed garbage bytes inside the DigestAlgorithm sequence to forge valid signatures for arbitrary messages using low-exponent RSA keys. This is an incomplete fix for CVE-2026-33894.

- [https://github.com/googlesky/CVE-2026-85393](https://github.com/googlesky/CVE-2026-85393) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-85393.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-85393.svg)


## CVE-2026-83844
 Out-of-bounds read in Windows Paint allows an unauthorized attacker to execute code locally.

- [https://github.com/achrafzaryouh/CVE-2026-83844](https://github.com/achrafzaryouh/CVE-2026-83844) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-83844.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-83844.svg)


## CVE-2026-81000
other allocation paths.

- [https://github.com/achrafzaryouh/CVE-2026-81000](https://github.com/achrafzaryouh/CVE-2026-81000) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-81000.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-81000.svg)


## CVE-2026-80844
errors to the existing AH6 input and output error paths.

- [https://github.com/achrafzaryouh/CVE-2026-80844](https://github.com/achrafzaryouh/CVE-2026-80844) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-80844.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-80844.svg)


## CVE-2026-78676
 GitPython before 3.1.59 fails to safely re-serialize multi-line git-config values during write operations, corrupting dormant quoted values into injected directives like core.hooksPath. Attackers can craft config files with embedded newlines that become live git directives after any unrelated GitPython config write, enabling arbitrary code execution via hook invocation.

- [https://github.com/googlesky/CVE-2026-78676](https://github.com/googlesky/CVE-2026-78676) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-78676.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-78676.svg)


## CVE-2026-76461
This vulnerability is due to insufficient validation in the email parsing logic. An attacker could exploit this vulnerability by sending a crafted email message that contains malicious SQL statements through an affected device. A successful exploit could allow the attacker to execute arbitrary SQL statements, leading to command execution with root privileges on the underlying operating system.

- [https://github.com/achrafzaryouh/CVE-2026-76461](https://github.com/achrafzaryouh/CVE-2026-76461) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-76461.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-76461.svg)


## CVE-2026-75650
 Adobe Commerce is affected by an Improper Neutralization of Special Elements Used in a Template Engine vulnerability that could result in arbitrary code execution in the context of the current user. An attacker could exploit this vulnerability to execute arbitrary code. Exploitation of this issue does not require user interaction. Scope is changed.

- [https://github.com/mcsventures/magento2-payflow-guard](https://github.com/mcsventures/magento2-payflow-guard) :  ![starts](https://img.shields.io/github/stars/mcsventures/magento2-payflow-guard.svg) ![forks](https://img.shields.io/github/forks/mcsventures/magento2-payflow-guard.svg)


## CVE-2026-74469
to return its existing transport at the limit.

- [https://github.com/achrafzaryouh/CVE-2026-74469](https://github.com/achrafzaryouh/CVE-2026-74469) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-74469.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-74469.svg)


## CVE-2026-73570
 A remote code execution vulnerability exists in Zimbra Collaboration (ZCS) before 10.1.20 when the optional zimbra-snmp package is installed and SNMP notifications are enabled. Due to improper sanitization of untrusted input during SNMP notification processing, an unauthenticated attacker can send specially crafted SMTP requests that may result in execution of arbitrary operating system commands as the Zimbra user.

- [https://github.com/achrafzaryouh/CVE-2026-73570](https://github.com/achrafzaryouh/CVE-2026-73570) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-73570.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-73570.svg)


## CVE-2026-73296
 Microsoft UFO open-source framework for intelligent automation across devices and platforms. Prior to 3.0.8, create_mobile_data_collection_server and create_mobile_action_server in ufo/client/mcp/http_servers/mobile_mcp_server.py exposed Streamable HTTP MCP services on TCP ports 8020 and 8021 without authentication, allowing an unauthenticated remote attacker to invoke capture_screenshot, get_ui_tree, tap, swipe, type_text, launch_app, press_key, and click_control against an ADB-connected Android device, disclose screen and device data, and modify device state. This issue is fixed in version 3.0.8.

- [https://github.com/achrafzaryouh/CVE-2026-73296](https://github.com/achrafzaryouh/CVE-2026-73296) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-73296.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-73296.svg)


## CVE-2026-72920
 SeaweedFS is a distributed storage system. Prior to 4.24, the filer registers the SeaweedIdentityAccessManagement gRPC service without mandatory authentication when jwt.filer_signing.key is unset, allowing any client that can reach the filer gRPC port to invoke CreateUser, CreateAccessKey, PutPolicy, and related IAM RPCs to mint credentials and gain S3 administrative control. This issue is fixed in versions 4.24.

- [https://github.com/googlesky/CVE-2026-72920](https://github.com/googlesky/CVE-2026-72920) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-72920.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-72920.svg)


## CVE-2026-72898
 Metabase allows a remote, unauthenticated attacker to inject arbitrary SQL via the '/reset_password' database endpoint and gain administrator access to the connected Metabase instance.

- [https://github.com/achrafzaryouh/CVE-2026-72898](https://github.com/achrafzaryouh/CVE-2026-72898) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-72898.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-72898.svg)


## CVE-2026-72018
check before the memcpy to reject such requests with -EINVAL.

- [https://github.com/achrafzaryouh/CVE-2026-72018](https://github.com/achrafzaryouh/CVE-2026-72018) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-72018.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-72018.svg)


## CVE-2026-69210
 Http4s is a Scala interface for HTTP services. Prior to 0.23.35 and 1.0.0-M47, WebSocket FrameTranscoder.bodyLength rejects extended payload lengths above Integer.MAX_VALUE but permits negative 64-bit lengths. A remote client that completes a WebSocket handshake through an Ember server can send such a frame, causing the decoder to return an empty frame without advancing its input. The decode loop then runs indefinitely, pins a worker at full CPU, and grows an ArrayBuffer without bound, resulting in denial of service. This issue is fixed in versions 0.23.35 and 1.0.0-M47.

- [https://github.com/googlesky/CVE-2026-69210](https://github.com/googlesky/CVE-2026-69210) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-69210.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-69210.svg)


## CVE-2026-68121
relocates the head.

- [https://github.com/achrafzaryouh/CVE-2026-68121](https://github.com/achrafzaryouh/CVE-2026-68121) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-68121.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-68121.svg)


## CVE-2026-67429
 Flyto2 Core is an execution kernel for automation and AI-agent workflows. Prior to 2.26.6, image.download and related file-writing modules use caller-controlled output_dir instead of validate_path_with_env_config and its FLYTO_SANDBOX_DIR confinement, allowing attacker-controlled response bytes to be written to arbitrary filesystem paths the process can access. This issue is fixed in version 2.26.6.

- [https://github.com/googlesky/CVE-2026-67429](https://github.com/googlesky/CVE-2026-67429) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-67429.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-67429.svg)


## CVE-2026-66066
 Action Pack is a framework for handling and responding to web requests. In versions prior to 7.2.3.2, 8.0.5.1 and 8.1.3.1, Active Storage does not disable libvips operations marked unsafe for untrusted content, allowing a crafted upload to invoke such an operation. Consuming applications are affected when configured to use libvips and accept image uploads from untrusted users. An unauthenticated attacker may exploit this behavior to read arbitrary files accessible to the Rails process, including environment variables and application secrets. Exposure of credentials such as secret_key_base or external-service tokens may enable remote code execution or lateral movement. This issue has been fixed in versions 7.2.3.2, 8.0.5.1 and 8.1.3.1.

- [https://github.com/achrafzaryouh/CVE-2026-66066](https://github.com/achrafzaryouh/CVE-2026-66066) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-66066.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-66066.svg)


## CVE-2026-64638
Discovered and responsibly disclosed by [the team at pwn.ai](https://pwn.ai/).

- [https://github.com/achrafzaryouh/CVE-2026-64638](https://github.com/achrafzaryouh/CVE-2026-64638) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-64638.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-64638.svg)


## CVE-2026-64600
sequence counter changes across the ILOCK cycle.

- [https://github.com/achrafzaryouh/CVE-2026-64600](https://github.com/achrafzaryouh/CVE-2026-64600) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-64600.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-64600.svg)


## CVE-2026-64531
ownership and truncates on close failure.

- [https://github.com/achrafzaryouh/CVE-2026-64531](https://github.com/achrafzaryouh/CVE-2026-64531) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-64531.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-64531.svg)


## CVE-2026-63292
Users are recommended to upgrade to version 2.4.69, which fixes this issue.

- [https://github.com/achrafzaryouh/CVE-2026-63292](https://github.com/achrafzaryouh/CVE-2026-63292) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-63292.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-63292.svg)


## CVE-2026-63072
modules are affected by this CVE.

- [https://github.com/achrafzaryouh/CVE-2026-63072](https://github.com/achrafzaryouh/CVE-2026-63072) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-63072.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-63072.svg)


## CVE-2026-63030
 WordPress 6.9.x before 6.9.5 and 7.0.x before 7.0.2 is affected by a REST API batch endpoint route confusion issue which, combined with the author__not_in WP_Query SQL Injection (CVE-2026-60137), could allow an attacker to perform SQL Injection and achieve Remote Code Execution.

- [https://github.com/achrafzaryouh/CVE-2026-63030](https://github.com/achrafzaryouh/CVE-2026-63030) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-63030.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-63030.svg)


## CVE-2026-61832
 NukeViet CMS is a multi Content Management System. Prior to 4.6.00, a network attacker who can alter outbound traffic to the extension store can exploit the HTTP client's disabled sslverify setting to substitute a serialized response. Extension-store handlers pass the response to unserialize() without an allowed_classes restriction, allowing an in-tree GuzzleHttp\Cookie\FileCookieJar gadget to write attacker-controlled content to a chosen path. When a GODADMIN opens or uses the store list, detail, install, or update functions, the substituted response can write a PHP file under the web root and execute code as the web-server user. This issue is fixed in version 4.6.00.

- [https://github.com/googlesky/CVE-2026-61832](https://github.com/googlesky/CVE-2026-61832) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-61832.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-61832.svg)


## CVE-2026-61534
 Yayson is a library for serializing and reading JSON API data in JavaScript. Prior to 4.3.0, Store and LegacyStore use attacker-controlled JSON:API type, id, and relationship names as keys in plain-object lookup tables in src/yayson/store.ts and src/yayson/legacy-store.ts. A document whose type is __proto__ causes model-cache writes to modify Object.prototype, with the attacker controlling the polluted property name through id and its value through attributes. The malicious type can also be supplied by an included resource, and LegacyStore is reachable when a configured types mapping resolves to __proto__. Unsafe relationship names including __proto__, constructor, and prototype provide additional document-derived member paths. The resulting process-wide prototype pollution can cause denial of service and logic corruption; authorization bypass or code execution depends on suitable gadgets in the consuming application. This issue is fixed in version 4.3.0.

- [https://github.com/googlesky/CVE-2026-61534](https://github.com/googlesky/CVE-2026-61534) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-61534.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-61534.svg)


## CVE-2026-60206
 Vulnerability in the Oracle WebLogic Server product of Oracle Fusion Middleware (component: Core).  Supported versions that are affected are 12.2.1.4.0, 14.1.1.0.0, 14.1.2.0.0 and  15.1.1.0.0. Easily exploitable vulnerability allows low privileged attacker with network access via SAML to compromise Oracle WebLogic Server.  While the vulnerability is in Oracle WebLogic Server, attacks may significantly impact additional products (scope change).  Successful attacks of this vulnerability can result in takeover of Oracle WebLogic Server. CVSS 3.1 Base Score 9.9 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H).

- [https://github.com/achrafzaryouh/CVE-2026-60206](https://github.com/achrafzaryouh/CVE-2026-60206) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-60206.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-60206.svg)


## CVE-2026-60004
 Gitea before 1.27.1 allows remote code execution via the diffpatch API through Git hook installation.

- [https://github.com/achrafzaryouh/CVE-2026-60004](https://github.com/achrafzaryouh/CVE-2026-60004) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-60004.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-60004.svg)


## CVE-2026-59417
 This issue is a residual isolation gap related to CVE-2026-59308, which addressed only isolation by system prompt.

- [https://github.com/daehyuh/CVE-2026-59417](https://github.com/daehyuh/CVE-2026-59417) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-59417.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-59417.svg)


## CVE-2026-59398
memory without limit, eventually leading to a denial of service.

- [https://github.com/daehyuh/CVE-2026-59398](https://github.com/daehyuh/CVE-2026-59398) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-59398.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-59398.svg)


## CVE-2026-59392
another user's active session.

- [https://github.com/daehyuh/CVE-2026-59392](https://github.com/daehyuh/CVE-2026-59392) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-59392.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-59392.svg)


## CVE-2026-59378
 This CVE is related to CVE-2026-22731 and CVE-2026-22733, which addressed similar issues.

- [https://github.com/AabyssZG/SpringBoot-Scan](https://github.com/AabyssZG/SpringBoot-Scan) :  ![starts](https://img.shields.io/github/stars/AabyssZG/SpringBoot-Scan.svg) ![forks](https://img.shields.io/github/forks/AabyssZG/SpringBoot-Scan.svg)


## CVE-2026-59336
recognize several non-globally-reachable address ranges, allowing a specially crafted media URL to reach internal network destinations that should be blocked.

- [https://github.com/daehyuh/CVE-2026-59336](https://github.com/daehyuh/CVE-2026-59336) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-59336.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-59336.svg)


## CVE-2026-59331
 An unauthenticated attacker who can open a connection to the RSocket endpoint can exhaust available memory on the server, resulting in a denial of service.

- [https://github.com/daehyuh/CVE-2026-59331](https://github.com/daehyuh/CVE-2026-59331) :  ![starts](https://img.shields.io/github/stars/daehyuh/CVE-2026-59331.svg) ![forks](https://img.shields.io/github/forks/daehyuh/CVE-2026-59331.svg)


## CVE-2026-59273
 This can allow an attacker who controls such bound input to achieve remote code execution in the application's process.

- [https://github.com/abraxas/cve-2026-59273-spring-security-elmatcher](https://github.com/abraxas/cve-2026-59273-spring-security-elmatcher) :  ![starts](https://img.shields.io/github/stars/abraxas/cve-2026-59273-spring-security-elmatcher.svg) ![forks](https://img.shields.io/github/forks/abraxas/cve-2026-59273-spring-security-elmatcher.svg)
- [https://github.com/afernandesvigo/PoC-CVE-2026-59273](https://github.com/afernandesvigo/PoC-CVE-2026-59273) :  ![starts](https://img.shields.io/github/stars/afernandesvigo/PoC-CVE-2026-59273.svg) ![forks](https://img.shields.io/github/forks/afernandesvigo/PoC-CVE-2026-59273.svg)


## CVE-2026-58250
 NATS Server is a high-performance server for NATS.io, the cloud and edge native messaging system. Prior to 2.12.8 and 2.11.17, an unauthenticated peer with network access to a leafnode listener with compression enabled could crash the server during the pre-authentication leafnode handshake by sending repeated leafnode INFO protocol messages before authentication and account setup completed. This issue is fixed in versions 2.12.8 and 2.11.17.

- [https://github.com/googlesky/CVE-2026-58250](https://github.com/googlesky/CVE-2026-58250) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-58250.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-58250.svg)


## CVE-2026-58138
 Orkes Conductor 3.21.21 before 3.30.2 contains an unauthenticated remote code execution vulnerability that allows remote attackers to execute arbitrary OS commands by submitting inline workflow definitions containing malicious JavaScript or Python expressions to the workflow API endpoint prior to authentication. Attackers can exploit unsandboxed GraalVM evaluators configured with HostAccess.ALL or allowAllAccess(true) through INLINE, LAMBDA, DO_WHILE, and SWITCH task types to invoke arbitrary system commands via Java reflection or direct subprocess calls.

- [https://github.com/achrafzaryouh/CVE-2026-58138](https://github.com/achrafzaryouh/CVE-2026-58138) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-58138.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-58138.svg)


## CVE-2026-55450
 Langflow is a tool for building and deploying AI-powered agents and workflows. Prior to 1.9.1, unauthenticated users can upload any amount of data to the server without any limitations. No need for any prior knowledge, only network access to Langflow. This can lead to space exhaustion on the server. In addition, in the response, the absolute path of the uploaded file is reported to the attacker, which is an information leak that can assist in chaining other primitives. This vulnerability is fixed in 1.9.1.

- [https://github.com/achrafzaryouh/CVE-2026-55450](https://github.com/achrafzaryouh/CVE-2026-55450) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-55450.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-55450.svg)


## CVE-2026-55200
 libssh2 1.11.1, fixed in commit 97acf3d, contains an out-of-bounds write vulnerability in ssh2_transport_read() that fails to enforce upper bounds on packet_length field. Remote attackers can send crafted SSH packets with excessively large packet_length values to corrupt heap memory and achieve remote code execution.

- [https://github.com/achrafzaryouh/CVE-2026-55200](https://github.com/achrafzaryouh/CVE-2026-55200) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-55200.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-55200.svg)


## CVE-2026-54121
 Improper authorization in Active Directory Certificate Services (AD CS) allows an authorized attacker to elevate privileges over a network.

- [https://github.com/achrafzaryouh/CVE-2026-54121](https://github.com/achrafzaryouh/CVE-2026-54121) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-54121.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-54121.svg)


## CVE-2026-53921
 odhcpd is the DHCPv6, DHCPv4, and router-advertisement server used by OpenWrt. Prior to version 25.12, odhcpd's DHCPv6 IA response handler writes past the end of a fixed 512-byte stack buffer (pdbuf) when a single DHCPv6 REQUEST carries enough IA options to nearly exhaust the reply space. Two independent overflow sites exist in the same call chain, both reachable from the network via a single unauthenticated UDP packet. odhcpd runs as root on OpenWrt; embedded targets often lack stack canaries and ASLR, making code execution realistic. This issue has been patched in version 25.12.

- [https://github.com/achrafzaryouh/CVE-2026-53921](https://github.com/achrafzaryouh/CVE-2026-53921) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-53921.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-53921.svg)


## CVE-2026-53552
 Goploy is an open-source automation deployment system. In versions 1.17.5 and prior, Project.AddFile, Project.EditFile, Project.RemoveFile, and Project.Edit in cmd/server/api/project/handler.go accept a project or project-file row id from the JSON body and act on it without checking that the project belongs to the caller's namespace. The corresponding model.ProjectFile.GetData and model.Project.GetData queries filter only by row id. A user holding the manager role (or any role that includes the FileSync / EditProject permission) in their own namespace can read, write, or delete files in any project across the install, and can rewrite any project's git remote URL by submitting the foreign id in the body. The git-URL primitive escalates to RCE on the next deploy because Edit runs git remote set-url on the project's working tree. At time of publication, there are no known publicly available patches.

- [https://github.com/googlesky/CVE-2026-53552](https://github.com/googlesky/CVE-2026-53552) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-53552.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-53552.svg)


## CVE-2026-53359
use-after-free.

- [https://github.com/achrafzaryouh/CVE-2026-53359](https://github.com/achrafzaryouh/CVE-2026-53359) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-53359.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-53359.svg)


## CVE-2026-50751
 A logic flow weakness in Remote Access and Mobile Access certificate validation in deprecated IKEv1 key exchange allows an unauthenticated remote attacker to bypass user authentication and establish a remote access VPN connection without a valid user password.

- [https://github.com/achrafzaryouh/CVE-2026-50751](https://github.com/achrafzaryouh/CVE-2026-50751) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-50751.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-50751.svg)


## CVE-2026-50656
 Microsoft is aware of an elevation of privilege in the Microsoft Malware Protection Engine in Microsoft Defender publicly referred to as &quot;RoguePlanet &quot;.

- [https://github.com/achrafzaryouh/CVE-2026-50656](https://github.com/achrafzaryouh/CVE-2026-50656) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-50656.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-50656.svg)


## CVE-2026-48908
 A vulnerability in SP Page Builder for Joomla allows unauthenticated users to upload arbitrary files, ultimately resulting in the upload and execution of PHP code.

- [https://github.com/achrafzaryouh/CVE-2026-48908](https://github.com/achrafzaryouh/CVE-2026-48908) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-48908.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-48908.svg)


## CVE-2026-48907
 A vulnerability in the JCE editor extension for Joomla allows the creation of new editor profiles for unauthenticated users, ultimately resulting in PHP code upload and execution.

- [https://github.com/achrafzaryouh/CVE-2026-48907](https://github.com/achrafzaryouh/CVE-2026-48907) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-48907.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-48907.svg)


## CVE-2026-47729
 Squid is a caching proxy for the Web. Prior to 7.6, due to an improper validation of syntactic correctness of input in the FTP gateway (src/clients/FtpGateway.cc), Squid is vulnerable to an out-of-bounds read: when a listing entry date in the TypeA or TypeB directory-listing formats is not followed by a filename, parsing was not restricted to the input buffer, so a trusted client accessing a misbehaving FTP server through Squid's gateway feature could read memory from random unrelated transactions. This issue is fixed in version 7.6.

- [https://github.com/achrafzaryouh/CVE-2026-47729](https://github.com/achrafzaryouh/CVE-2026-47729) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-47729.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-47729.svg)


## CVE-2026-46817
 Vulnerability in the Oracle Payments product of Oracle E-Business Suite (component: File Transmission).  Supported versions that are affected are 12.2.3-12.2.15. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTP to compromise Oracle Payments.  Successful attacks of this vulnerability can result in takeover of Oracle Payments. CVSS 3.1 Base Score 9.8 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/achrafzaryouh/CVE-2026-46817](https://github.com/achrafzaryouh/CVE-2026-46817) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-46817.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-46817.svg)


## CVE-2026-46495
 OpenDJ is an LDAPv3 compliant directory service. Prior to 5.1.1, the JMX RMI connector in opendj-server-legacy/src/main/java/org/opends/server/protocols/jmx/RmiConnector.java processes attacker-controlled credential objects before authentication without a restrictive jmx.remote.rmi.server.credentials.filter.pattern, and RmiAuthenticator.authenticate in opendj-server-legacy/src/main/java/org/opends/server/protocols/jmx/RmiAuthenticator.java accepts an unconstrained Object array rather than a two-element String[]. When the JMX Connection Handler is enabled and its TCP listener is reachable, an unauthenticated remote attacker can submit a crafted serialized Java object and achieve code execution in the OpenDJ server process. The handler is disabled by default, and successful exploitation depends on the runtime classpath and Java version; remote code execution was demonstrated against OpenDJ 4.4.15 on JDK 11 with Jackson 2.12.6.1. This issue is fixed in 5.1.1.

- [https://github.com/CXu0630/CVE-2026-46495_OpenDJ_RCE_Proof-of-Concept](https://github.com/CXu0630/CVE-2026-46495_OpenDJ_RCE_Proof-of-Concept) :  ![starts](https://img.shields.io/github/stars/CXu0630/CVE-2026-46495_OpenDJ_RCE_Proof-of-Concept.svg) ![forks](https://img.shields.io/github/forks/CXu0630/CVE-2026-46495_OpenDJ_RCE_Proof-of-Concept.svg)


## CVE-2026-46364
 phpMyFAQ before 4.1.2 contains an unauthenticated SQL injection vulnerability in BuiltinCaptcha::garbageCollector() and BuiltinCaptcha::saveCaptcha() methods that interpolate unsanitized User-Agent headers into DELETE and INSERT queries. Unauthenticated attackers can exploit the public GET /api/captcha endpoint by crafting malicious User-Agent headers to perform time-based blind SQL injection, extracting sensitive data including user credentials, admin tokens, and SMTP credentials from the database.

- [https://github.com/googlesky/CVE-2026-46364](https://github.com/googlesky/CVE-2026-46364) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-46364.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-46364.svg)


## CVE-2026-46333
set), and require a proper CAP_SYS_PTRACE capability to override.

- [https://github.com/achrafzaryouh/CVE-2026-46333](https://github.com/achrafzaryouh/CVE-2026-46333) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-46333.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-46333.svg)


## CVE-2026-46331
offset_valid() against INT_MIN, where negation is undefined.

- [https://github.com/achrafzaryouh/CVE-2026-46331](https://github.com/achrafzaryouh/CVE-2026-46331) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-46331.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-46331.svg)


## CVE-2026-46300
bytes into @to's linear data rather than transferring frag descriptors.

- [https://github.com/achrafzaryouh/CVE-2026-46300](https://github.com/achrafzaryouh/CVE-2026-46300) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-46300.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-46300.svg)


## CVE-2026-46243
spnego_cred to request the key.

- [https://github.com/achrafzaryouh/CVE-2026-46243](https://github.com/achrafzaryouh/CVE-2026-46243) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-46243.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-46243.svg)


## CVE-2026-46242
READ_ONCE(epi-dying) fast-path bailout stays.

- [https://github.com/achrafzaryouh/CVE-2026-46242](https://github.com/achrafzaryouh/CVE-2026-46242) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-46242.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-46242.svg)


## CVE-2026-45829
 A pre-authentication, code injection vulnerability in version 1.0.0 or later of the ChromaDB Python project allows an unauthenticated attacker to run arbitrary code on the server by sending a malicious model repository and trust_remote_code set to true in the /api/v2/tenants/{tenant}/databases/{db}/collections endpoint.

- [https://github.com/achrafzaryouh/CVE-2026-45829](https://github.com/achrafzaryouh/CVE-2026-45829) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-45829.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-45829.svg)


## CVE-2026-45585
No, if you are using TPM+PIN the vulnerability is not exploitable.

- [https://github.com/achrafzaryouh/CVE-2026-45585](https://github.com/achrafzaryouh/CVE-2026-45585) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-45585.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-45585.svg)


## CVE-2026-45447
issue, as the affected code is outside the OpenSSL FIPS module boundary.

- [https://github.com/achrafzaryouh/CVE-2026-45447](https://github.com/achrafzaryouh/CVE-2026-45447) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-45447.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-45447.svg)


## CVE-2026-45083
 The Goobi viewer is a web application that allows digitised material to be displayed in a web browser. From 4.8.0 to before 26.04.1, the Goobi viewer REST endpoint POST /api/v1/index/stream accepted an arbitrary Solr streaming expression from unauthenticated network clients and forwarded it to the backend Solr server without restriction. An attacker could read the complete Solr index and, in default Solr deployments, also modify or delete indexed records. This vulnerability is fixed in 26.04.1.

- [https://github.com/googlesky/CVE-2026-45083](https://github.com/googlesky/CVE-2026-45083) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-45083.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-45083.svg)


## CVE-2026-44578
 Next.js is a React framework for building full-stack web applications. From 13.4.13 to before 15.5.16 and 16.2.5, self-hosted applications using the built-in Node.js server can be vulnerable to server-side request forgery through crafted WebSocket upgrade requests. An attacker can cause the server to proxy requests to arbitrary internal or external destinations, which may expose internal services or cloud metadata endpoints. Vercel-hosted deployments are not affected. This vulnerability is fixed in 15.5.16 and 16.2.5.

- [https://github.com/achrafzaryouh/CVE-2026-44578](https://github.com/achrafzaryouh/CVE-2026-44578) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-44578.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-44578.svg)


## CVE-2026-44277
 A improper access control vulnerability in Fortinet FortiAuthenticator 8.0.2, FortiAuthenticator 8.0.0, FortiAuthenticator 6.6.0 through 6.6.8, FortiAuthenticator 6.5.0 through 6.5.6, FortiAuthenticator 6.4.0 through 6.4.10 may allow attacker to execute unauthorized code or commands via crafted requests.

- [https://github.com/achrafzaryouh/CVE-2026-44277](https://github.com/achrafzaryouh/CVE-2026-44277) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-44277.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-44277.svg)


## CVE-2026-43786
 This issue was addressed with additional entitlement checks. This issue is fixed in macOS Golden Gate 27, macOS Sequoia 15.8, macOS Tahoe 26.7. An app may be able to gain root privileges.

- [https://github.com/achrafzaryouh/CVE-2026-43786](https://github.com/achrafzaryouh/CVE-2026-43786) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-43786.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-43786.svg)


## CVE-2026-43503
so segments drawing frags from frag_list members carry the marker.

- [https://github.com/achrafzaryouh/CVE-2026-43503](https://github.com/achrafzaryouh/CVE-2026-43503) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-43503.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-43503.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/achrafzaryouh/CVE-2026-43499](https://github.com/achrafzaryouh/CVE-2026-43499) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-43499.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-43499.svg)
- [https://github.com/zfgysyuef/CVE-2026-43499-ALN](https://github.com/zfgysyuef/CVE-2026-43499-ALN) :  ![starts](https://img.shields.io/github/stars/zfgysyuef/CVE-2026-43499-ALN.svg) ![forks](https://img.shields.io/github/forks/zfgysyuef/CVE-2026-43499-ALN.svg)


## CVE-2026-43494
rds_message_zcopy_from_user().

- [https://github.com/achrafzaryouh/CVE-2026-43494](https://github.com/achrafzaryouh/CVE-2026-43494) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-43494.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-43494.svg)


## CVE-2026-43284
destination-frag path or fall back to skb_cow_data().

- [https://github.com/achrafzaryouh/CVE-2026-43284](https://github.com/achrafzaryouh/CVE-2026-43284) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-43284.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-43284.svg)


## CVE-2026-42945
 NGINX Plus and NGINX Open Source have a vulnerability in the ngx_http_rewrite_module module. This vulnerability exists when the rewrite directive is followed by a rewrite, if, or set directive and an unnamed Perl-Compatible Regular Expression (PCRE) capture (for example, $1, $2) with a replacement string that includes a question mark (?). An unauthenticated attacker along with conditions beyond its control can exploit this vulnerability by sending crafted HTTP requests. This may cause a heap buffer overflow in the NGINX worker process leading to a restart. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR.  Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/achrafzaryouh/CVE-2026-42945](https://github.com/achrafzaryouh/CVE-2026-42945) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-42945.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-42945.svg)
- [https://github.com/Captain-AI-Hub/CVE-2026-42945](https://github.com/Captain-AI-Hub/CVE-2026-42945) :  ![starts](https://img.shields.io/github/stars/Captain-AI-Hub/CVE-2026-42945.svg) ![forks](https://img.shields.io/github/forks/Captain-AI-Hub/CVE-2026-42945.svg)


## CVE-2026-42569
 phpVMS is a PHP application to run and simulate an airline. Prior to version 7.0.6, a critical vulnerability in phpVMS allowed unauthenticated access to a legacy import feature. This issue has been patched in version 7.0.6.

- [https://github.com/achrafzaryouh/CVE-2026-42569](https://github.com/achrafzaryouh/CVE-2026-42569) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-42569.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-42569.svg)


## CVE-2026-42533
 Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/Captain-AI-Hub/CVE-2026-42533](https://github.com/Captain-AI-Hub/CVE-2026-42533) :  ![starts](https://img.shields.io/github/stars/Captain-AI-Hub/CVE-2026-42533.svg) ![forks](https://img.shields.io/github/forks/Captain-AI-Hub/CVE-2026-42533.svg)


## CVE-2026-42530
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/achrafzaryouh/CVE-2026-42530](https://github.com/achrafzaryouh/CVE-2026-42530) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-42530.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-42530.svg)


## CVE-2026-42208
 LiteLLM is a proxy server (AI Gateway) to call LLM APIs in OpenAI (or native) format. From version 1.81.16 to before version 1.83.7, a database query used during proxy API key checks mixed the caller-supplied key value into the query text instead of passing it as a separate parameter. An unauthenticated attacker could send a specially crafted Authorization header to any LLM API route (for example POST /chat/completions) and reach this query through the proxy's error-handling path. An attacker could read data from the proxy's database and may be able to modify it, leading to unauthorised access to the proxy and the credentials it manages. This issue has been patched in version 1.83.7.

- [https://github.com/achrafzaryouh/CVE-2026-42208](https://github.com/achrafzaryouh/CVE-2026-42208) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-42208.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-42208.svg)


## CVE-2026-41940
 cPanel and WHM versions after 11.40 contain an authentication bypass vulnerability in the login flow that allows unauthenticated remote attackers to gain unauthorized access to the control panel.

- [https://github.com/achrafzaryouh/CVE-2026-41940](https://github.com/achrafzaryouh/CVE-2026-41940) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-41940.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-41940.svg)


## CVE-2026-41651
3. Late flag read at execution time (lines 2273–2277): The scheduler's idle callback reads cached_transaction_flags at dispatch time, not at authorization time. If flags were overwritten between authorization and execution, the backend sees the attacker's flags.

- [https://github.com/achrafzaryouh/CVE-2026-41651](https://github.com/achrafzaryouh/CVE-2026-41651) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-41651.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-41651.svg)


## CVE-2026-41462
 ProjeQtor versions 7.0 through 12.4.3 contain an unauthenticated SQL injection vulnerability in the login functionality where the login variable is directly concatenated into a SQL query without parameterization or sanitization. Attackers can inject arbitrary SQL expressions through the username field at the authentication endpoint to create privileged accounts, read sensitive data, and execute operating system commands if the database user has elevated permissions.

- [https://github.com/achrafzaryouh/CVE-2026-41462](https://github.com/achrafzaryouh/CVE-2026-41462) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-41462.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-41462.svg)


## CVE-2026-41091
 Improper link resolution before file access ('link following') in Microsoft Defender allows an authorized attacker to elevate privileges locally.

- [https://github.com/achrafzaryouh/CVE-2026-41091](https://github.com/achrafzaryouh/CVE-2026-41091) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-41091.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-41091.svg)


## CVE-2026-41089
 Stack-based buffer overflow in Windows Netlogon allows an unauthorized attacker to execute code over a network.

- [https://github.com/achrafzaryouh/CVE-2026-41089](https://github.com/achrafzaryouh/CVE-2026-41089) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-41089.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-41089.svg)


## CVE-2026-40487
 Postiz is an AI social media scheduling tool. Prior to version 2.21.6, a file upload validation bypass allows any authenticated user to upload arbitrary HTML, SVG, or other executable file types to the server by spoofing the `Content-Type` header. The uploaded files are then served by nginx with a Content-Type derived from their original extension (`text/html`, `image/svg+xml`), enabling Stored Cross-Site Scripting (XSS) in the context of the application's origin. This can lead to session riding, account takeover, and full compromise of other users' accounts. Version 2.21.6 contains a fix.

- [https://github.com/achrafzaryouh/CVE-2026-42208](https://github.com/achrafzaryouh/CVE-2026-42208) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-42208.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-42208.svg)


## CVE-2026-40369
 Untrusted pointer dereference in Windows Kernel allows an authorized attacker to elevate privileges locally.

- [https://github.com/achrafzaryouh/CVE-2026-40369](https://github.com/achrafzaryouh/CVE-2026-40369) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-40369.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-40369.svg)


## CVE-2026-40175
 Axios is a promise based HTTP client for the browser and Node.js. Versions prior to 1.15.0 and 0.3.1 are vulnerable to a specific gadget-style attack chain in which prototype pollution in a third-party dependency may be leveraged to inject unsanitized header values into outbound requests. This vulnerability is fixed in 1.15.0 and 0.3.1.

- [https://github.com/achrafzaryouh/CVE-2026-40175](https://github.com/achrafzaryouh/CVE-2026-40175) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-40175.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-40175.svg)


## CVE-2026-39987
 marimo is a reactive Python notebook. Prior to 0.23.0, Marimo has a Pre-Auth RCE vulnerability. The terminal WebSocket endpoint /terminal/ws lacks authentication validation, allowing an unauthenticated attacker to obtain a full PTY shell and execute arbitrary system commands. Unlike other WebSocket endpoints (e.g., /ws) that correctly call validate_auth() for authentication, the /terminal/ws endpoint only checks the running mode and platform support before accepting connections, completely skipping authentication verification. This vulnerability is fixed in 0.23.0.

- [https://github.com/achrafzaryouh/CVE-2026-39987](https://github.com/achrafzaryouh/CVE-2026-39987) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-39987.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-39987.svg)


## CVE-2026-39813
 A path traversal: '../filedir' vulnerability in Fortinet FortiSandbox 5.0.0 through 5.0.5, FortiSandbox 4.4.0 through 4.4.8 may allow attacker to escalation of privilege via specially crafted HTTP requests.

- [https://github.com/achrafzaryouh/CVE-2026-39813](https://github.com/achrafzaryouh/CVE-2026-39813) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-39813.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-39813.svg)


## CVE-2026-39808
 A improper neutralization of special elements used in an os command ('os command injection') vulnerability in Fortinet FortiSandbox 4.4.0 through 4.4.8 may allow attacker to execute unauthorized code or commands via insert attack vector here

- [https://github.com/achrafzaryouh/CVE-2026-39808](https://github.com/achrafzaryouh/CVE-2026-39808) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-39808.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-39808.svg)


## CVE-2026-35616
 A improper access control vulnerability in Fortinet FortiClientEMS 7.4.5 through 7.4.6 may allow an unauthenticated attacker to execute unauthorized code or commands via crafted requests.

- [https://github.com/achrafzaryouh/CVE-2026-35616](https://github.com/achrafzaryouh/CVE-2026-35616) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-35616.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-35616.svg)


## CVE-2026-35273
 Vulnerability in the PeopleSoft Enterprise PeopleTools product of Oracle PeopleSoft (component: Updates Environment Management). Supported versions that are affected are 8.61 and 8.62. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTP to compromise PeopleSoft Enterprise PeopleTools. Successful attacks of this vulnerability can result in takeover of PeopleSoft Enterprise PeopleTools. CVSS 3.1 Base Score 9.8 (Confidentiality, Integrity and Availability impacts). CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/achrafzaryouh/CVE-2026-35273](https://github.com/achrafzaryouh/CVE-2026-35273) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-35273.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-35273.svg)


## CVE-2026-34724
 Zammad is a web based open source helpdesk/customer support system. Prior to 7.0.1, a server-side template injection vulnerability  which leads to RCE via AI Agent exists. Impact is limited to environments where an attacker can control or influence type_enrichment_data (typically high-privilege administrative configuration). This vulnerability is fixed in 7.0.1.

- [https://github.com/achrafzaryouh/CVE-2026-34724](https://github.com/achrafzaryouh/CVE-2026-34724) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-34724.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-34724.svg)


## CVE-2026-34197
Users are recommended to upgrade to version 5.19.4 or 6.2.3, which fixes the issue

- [https://github.com/achrafzaryouh/CVE-2026-34197](https://github.com/achrafzaryouh/CVE-2026-34197) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-34197.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-34197.svg)


## CVE-2026-34156
 NocoBase is an AI-powered no-code/low-code platform for building business applications and enterprise solutions. Prior to version 2.0.28, NocoBase's Workflow Script Node executes user-supplied JavaScript inside a Node.js vm sandbox with a custom require allowlist (controlled by WORKFLOW_SCRIPT_MODULES env var). However, the console object passed into the sandbox context exposes host-realm WritableWorkerStdio stream objects via console._stdout and console._stderr. An authenticated attacker can traverse the prototype chain to escape the sandbox and achieve Remote Code Execution as root. This issue has been patched in version 2.0.28.

- [https://github.com/achrafzaryouh/CVE-2026-34156](https://github.com/achrafzaryouh/CVE-2026-34156) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-34156.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-34156.svg)


## CVE-2026-33825
 Insufficient granularity of access control in Microsoft Defender allows an authorized attacker to elevate privileges locally.

- [https://github.com/achrafzaryouh/CVE-2026-33825](https://github.com/achrafzaryouh/CVE-2026-33825) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-33825.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-33825.svg)


## CVE-2026-33017
 Langflow is a tool for building and deploying AI-powered agents and workflows. In versions prior to 1.9.0, the POST /api/v1/build_public_tmp/{flow_id}/flow endpoint allows building public flows without requiring authentication. When the optional data parameter is supplied, the endpoint uses attacker-controlled flow data (containing arbitrary Python code in node definitions) instead of the stored flow data from the database. This code is passed to exec() with zero sandboxing, resulting in unauthenticated remote code execution. This is distinct from CVE-2025-3248, which fixed /api/v1/validate/code by adding authentication. The build_public_tmp endpoint is designed to be unauthenticated (for public flows) but incorrectly accepts attacker-supplied flow data containing arbitrary executable code. This issue has been fixed in version 1.9.0.

- [https://github.com/achrafzaryouh/CVE-2026-33017](https://github.com/achrafzaryouh/CVE-2026-33017) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-33017.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-33017.svg)


## CVE-2026-32475
This issue affects Elementor Pro: from n/a through 4.2.1.

- [https://github.com/achrafzaryouh/CVE-2026-32475](https://github.com/achrafzaryouh/CVE-2026-32475) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-32475.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-32475.svg)


## CVE-2026-31635
Reject authenticator lengths that exceed the remaining packet payload.

- [https://github.com/achrafzaryouh/CVE-2026-31635](https://github.com/achrafzaryouh/CVE-2026-31635) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-31635.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-31635.svg)


## CVE-2026-31431
AD directly.

- [https://github.com/achrafzaryouh/CVE-2026-31431](https://github.com/achrafzaryouh/CVE-2026-31431) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-31431.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-31431.svg)
- [https://github.com/erlangparasu/mitigate_cve_2026_31431-sh](https://github.com/erlangparasu/mitigate_cve_2026_31431-sh) :  ![starts](https://img.shields.io/github/stars/erlangparasu/mitigate_cve_2026_31431-sh.svg) ![forks](https://img.shields.io/github/forks/erlangparasu/mitigate_cve_2026_31431-sh.svg)


## CVE-2026-31402
correct response on the original request.

- [https://github.com/achrafzaryouh/CVE-2026-31402](https://github.com/achrafzaryouh/CVE-2026-31402) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-31402.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-31402.svg)


## CVE-2026-28289
 FreeScout is a free help desk and shared inbox built with PHP's Laravel framework. A patch bypass vulnerability for CVE-2026-27636 in FreeScout 1.8.206 and earlier allows any authenticated user with file upload permissions to achieve Remote Code Execution (RCE) on the server by uploading a malicious .htaccess file using a zero-width space character prefix to bypass the security check. The vulnerability exists in the sanitizeUploadedFileName() function in app/Http/Helper.php. The function contains a Time-of-Check to Time-of-Use (TOCTOU) flaw where the dot-prefix check occurs before sanitization removes invisible characters. This vulnerability is fixed in 1.8.207.

- [https://github.com/achrafzaryouh/CVE-2026-28289](https://github.com/achrafzaryouh/CVE-2026-28289) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-28289.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-28289.svg)


## CVE-2026-27876
- 12.4.0 (inclusive) to 12.4.2 (exclusive): 12.4.2 has the fix. 13.0.0 and above also have the fix: no v13 release is affected.

- [https://github.com/achrafzaryouh/CVE-2026-27876](https://github.com/achrafzaryouh/CVE-2026-27876) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-27876.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-27876.svg)


## CVE-2026-25769
 Wazuh is a free and open source platform used for threat prevention, detection, and response. Versions 4.0.0 through 4.14.2 have a Remote Code Execution (RCE) vulnerability due to Deserialization of Untrusted Data). All Wazuh deployments using cluster mode (master/worker architecture) and any organization with a compromised worker node (e.g., through initial access, insider threat, or supply chain attack) are impacted. An attacker who gains access to a worker node (through any means) can achieve full RCE on the master node with root privileges. Version 4.14.3 fixes the issue.

- [https://github.com/achrafzaryouh/CVE-2026-25769](https://github.com/achrafzaryouh/CVE-2026-25769) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-25769.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-25769.svg)


## CVE-2026-25089
 A improper neutralization of special elements used in an os command ('os command injection') vulnerability in Fortinet FortiSandbox 5.0.0 through 5.0.5, FortiSandbox 4.4.0 through 4.4.8, FortiSandbox 4.2 all versions, FortiSandbox Cloud 5.0.4 through 5.0.5, FortiSandbox PaaS 5.0.4 through 5.0.5 may allow an unauthenticated attacker to execute unauthorized commands via specifically crafted HTTP requests

- [https://github.com/achrafzaryouh/CVE-2026-25089](https://github.com/achrafzaryouh/CVE-2026-25089) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-25089.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-25089.svg)


## CVE-2026-25049
 n8n is an open source workflow automation platform. Prior to versions 1.123.17 and 2.5.2, an authenticated user with permission to create or modify workflows could abuse crafted expressions in workflow parameters to trigger unintended system command execution on the host running n8n. This issue has been patched in versions 1.123.17 and 2.5.2.

- [https://github.com/achrafzaryouh/CVE-2026-25049](https://github.com/achrafzaryouh/CVE-2026-25049) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-25049.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-25049.svg)


## CVE-2026-24858
 An Authentication Bypass Using an Alternate Path or Channel vulnerability [CWE-288] vulnerability in Fortinet FortiAnalyzer 7.6.0 through 7.6.5, FortiAnalyzer 7.4.0 through 7.4.9, FortiAnalyzer 7.2.0 through 7.2.11, FortiAnalyzer 7.0.0 through 7.0.15, FortiManager 7.6.0 through 7.6.5, FortiManager 7.4.0 through 7.4.9, FortiManager 7.2.0 through 7.2.11, FortiManager 7.0.0 through 7.0.15, FortiNAC-F 7.6.3 through 7.6.5, FortiOS 7.6.0 through 7.6.5, FortiOS 7.4.0 through 7.4.10, FortiOS 7.2.0 through 7.2.12, FortiOS 7.0.0 through 7.0.18, FortiProxy 7.6.0 through 7.6.4, FortiProxy 7.4.0 through 7.4.12, FortiProxy 7.2.0 through 7.2.15, FortiProxy 7.0.0 through 7.0.22, FortiWeb 8.0.0 through 8.0.3, FortiWeb 7.6.0 through 7.6.6, FortiWeb 7.4.0 through 7.4.11 may allow an attacker with a FortiCloud account and a registered device to log into other devices registered to other accounts, if FortiCloud SSO authentication is enabled on those devices.

- [https://github.com/PARTSI14/maritime-fortigate-it-ot-detections](https://github.com/PARTSI14/maritime-fortigate-it-ot-detections) :  ![starts](https://img.shields.io/github/stars/PARTSI14/maritime-fortigate-it-ot-detections.svg) ![forks](https://img.shields.io/github/forks/PARTSI14/maritime-fortigate-it-ot-detections.svg)


## CVE-2026-24061
 telnetd in GNU Inetutils through 2.7 allows remote authentication bypass via a "-f root" value for the USER environment variable.

- [https://github.com/achrafzaryouh/CVE-2026-24061](https://github.com/achrafzaryouh/CVE-2026-24061) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-24061.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-24061.svg)


## CVE-2026-23111
skip active elements, process inactive ones.

- [https://github.com/achrafzaryouh/CVE-2026-23111](https://github.com/achrafzaryouh/CVE-2026-23111) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-23111.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-23111.svg)


## CVE-2026-22812
 OpenCode is an open source AI coding agent. Prior to 1.0.216, OpenCode automatically starts an unauthenticated HTTP server that allows any local process (or any website via permissive CORS) to execute arbitrary shell commands with the user's privileges. This vulnerability is fixed in 1.0.216.

- [https://github.com/achrafzaryouh/CVE-2026-22812](https://github.com/achrafzaryouh/CVE-2026-22812) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-22812.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-22812.svg)


## CVE-2026-22557
 A malicious actor with access to the network could exploit a Path Traversal vulnerability found in the UniFi Network Application to access files on the underlying system that could be manipulated to access an underlying account.

- [https://github.com/achrafzaryouh/CVE-2026-22557](https://github.com/achrafzaryouh/CVE-2026-22557) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-22557.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-22557.svg)


## CVE-2026-22241
 The Open eClass platform (formerly known as GUnet eClass) is a complete course management system. Prior to version 4.2, an arbitrary file upload vulnerability in the theme import functionality enables an attacker with administrative privileges to upload arbitrary files on the server's file system. The main cause of the issue is that no validation or sanitization of the file's present inside the zip archive. This leads to remote code execution on the web server. Version 4.2 patches the issue.

- [https://github.com/achrafzaryouh/CVE-2026-22241](https://github.com/achrafzaryouh/CVE-2026-22241) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-22241.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-22241.svg)


## CVE-2026-21962
 Vulnerability in the Oracle HTTP Server, Oracle Weblogic Server Proxy Plug-in product of Oracle Fusion Middleware (component: Weblogic Server Proxy Plug-in for Apache HTTP Server, Weblogic Server Proxy Plug-in for IIS).  Supported versions that are affected are 12.2.1.4.0, 14.1.1.0.0 and  14.1.2.0.0. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTP to compromise Oracle HTTP Server, Oracle Weblogic Server Proxy Plug-in.  While the vulnerability is in Oracle HTTP Server, Oracle Weblogic Server Proxy Plug-in, attacks may significantly impact additional products (scope change).  Successful attacks of this vulnerability can result in  unauthorized creation, deletion or modification access to critical data or all Oracle HTTP Server, Oracle Weblogic Server Proxy Plug-in accessible data as well as  unauthorized access to critical data or complete access to all Oracle HTTP Server, Oracle Weblogic Server Proxy Plug-in accessible data. Note: Affected version for Weblogic Server Proxy Plug-in for IIS is 12.2.1.4.0 only. CVSS 3.1 Base Score 10.0 (Confidentiality and Integrity impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N).

- [https://github.com/achrafzaryouh/CVE-2026-21962](https://github.com/achrafzaryouh/CVE-2026-21962) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-21962.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-21962.svg)


## CVE-2026-21858
 n8n is an open source workflow automation platform. Versions starting with 1.65.0 and below 1.121.0 enable an attacker to access files on the underlying server through execution of certain form-based workflows. A vulnerable workflow could grant access to an unauthenticated remote attacker, resulting in exposure of sensitive information stored on the system and may enable further compromise depending on deployment configuration and workflow usage. This issue is fixed in version 1.121.0.

- [https://github.com/achrafzaryouh/CVE-2026-21858](https://github.com/achrafzaryouh/CVE-2026-21858) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-21858.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-21858.svg)


## CVE-2026-21643
 An improper neutralization of special elements used in an sql command ('sql injection') vulnerability in Fortinet FortiClientEMS 7.4.4 may allow an unauthenticated attacker to execute unauthorized code or commands via specifically crafted HTTP requests.

- [https://github.com/achrafzaryouh/CVE-2026-21643](https://github.com/achrafzaryouh/CVE-2026-21643) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-21643.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-21643.svg)


## CVE-2026-21607
See the release notes (https://confluence.atlassian.com/jirasoftware/jira-software-data-center-release-notes.html). You can download the latest version of Jira Software Data Center from the Jira Data Center Download Archives (https://www.atlassian.com/software/jira/download-archives).

- [https://github.com/dinosn/CVE-2026-21606](https://github.com/dinosn/CVE-2026-21606) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-21606.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-21606.svg)


## CVE-2026-21606
See the release notes (https://confluence.atlassian.com/jirasoftware/jira-software-data-center-release-notes.html). You can download the latest version of Jira Software Data Center from the Jira Data Center Download Archives (https://www.atlassian.com/software/jira/download-archives).

- [https://github.com/dinosn/CVE-2026-21606](https://github.com/dinosn/CVE-2026-21606) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-21606.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-21606.svg)


## CVE-2026-21589
 This is a vulnerability in Bitbucket Data Center, Confluence Data Center, Jira Service Management Data Center, Jira Software Data Center, Bamboo Data Center. Crowd Data Center, Crucible and Fisheye. This Arbitrary File Access vulnerability allows an unauthenticated attacker to access specific files within the web application root directory in affected versions. Exploitation requires prior knowledge of the target file's exact name and path; this vulnerability does not allow attackers to enumerate or list directory contents. In some configurations, there may be some sensitive files that make this highly severe. This vulnerability allows an unauthenticated remote attacker to access specific files within the web application root directory in affected versions. The vulnerability must be addressed for affected versions of: -- Bitbucket Data Center, introduced in version = 4.6.0, fix versions: 9.4.26, 10.2.8, 10.5.1 -- Confluence Data Center, introduced in version = 5.10.0, fix versions 9.2.26, 10.2.19 -- Crowd Data Center, introduced in version = 2.11.0, fix versions 6.3.7, 7.0.3, 7.1.7, 7.2.4 -- Jira Software Data Center, introduced in version = 7.1.0, fix versions 9.12.40, 10.3.26, 11.3.12 -- Jira Service Management Data Center, introduced in version = 3.1.0, fix versions 5.12.40, 10.3.26, 11.3.12 -- Bamboo Data Center = 7.0.1, fix versions 10.2.24, 12.1.12 -- Crucible, fix versions 4.9.15 -- Fisheye, fix version 4.9.15 -- Exploitation requires prior knowledge of the target file's exact name and path. The vulnerability does not include the capability to enumerate or list directory contents.

- [https://github.com/achrafzaryouh/CVE-2026-21589](https://github.com/achrafzaryouh/CVE-2026-21589) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-21589.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-21589.svg)


## CVE-2026-20841
 Improper neutralization of special elements used in a command ('command injection') in Windows Notepad App allows an unauthorized attacker to execute code locally.

- [https://github.com/achrafzaryouh/CVE-2026-20841](https://github.com/achrafzaryouh/CVE-2026-20841) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-20841.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-20841.svg)


## CVE-2026-20253
 In Splunk Enterprise 10.2 versions below 10.2.4 and 10 versions below 10.0.7, an unauthenticated user could create or truncate arbitrary files through a PostgreSQL sidecar service endpoint. The vulnerability exists because the PostgreSQL sidecar service endpoint lacks authentication controls, allowing any network-reachable user to invoke file operations without credentials. Splunk Enterprise versions 9.4 and earlier are not affected. If you cannot immediately upgrade to a fixed version, you can mitigate this vulnerability by disabling the PostgreSQL sidecar service.

- [https://github.com/achrafzaryouh/CVE-2026-20253](https://github.com/achrafzaryouh/CVE-2026-20253) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-20253.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-20253.svg)


## CVE-2026-20245
Cisco recommends that customers upgrade to the fixed software that is documented in the  that was published on May 14, 2026, and verify the configuration of the edge devices.

- [https://github.com/achrafzaryouh/CVE-2026-20245](https://github.com/achrafzaryouh/CVE-2026-20245) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-20245.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-20245.svg)


## CVE-2026-20131
Note: If the FMC management interface does not have public internet access, the attack surface that is associated with this vulnerability is reduced.

- [https://github.com/achrafzaryouh/CVE-2026-20131](https://github.com/achrafzaryouh/CVE-2026-20131) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-20131.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-20131.svg)


## CVE-2026-20127
This vulnerability exists because the peering authentication mechanism in an affected system is not working properly. An attacker could exploit this vulnerability by sending crafted requests to an affected system. A successful exploit could allow the attacker to log in to an affected Cisco Catalyst SD-WAN Controller as an internal, high-privileged, non-root&nbsp;user account. Using this account, the attacker could access NETCONF, which would then allow the attacker to manipulate network configuration for the SD-WAN fabric.&nbsp;

- [https://github.com/achrafzaryouh/CVE-2026-20127](https://github.com/achrafzaryouh/CVE-2026-20127) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-20127.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-20127.svg)


## CVE-2026-20079
This vulnerability is due to an improper system process that is created at boot time. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to execute a variety of scripts and commands that allow&nbsp;root access to the device.&nbsp;

- [https://github.com/achrafzaryouh/CVE-2026-20079](https://github.com/achrafzaryouh/CVE-2026-20079) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-20079.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-20079.svg)


## CVE-2026-15409
 A Server-side request forgery (SSRF) vulnerability has been identified in the SMA1000 Appliance Work Place interface. A remote unauthenticated attacker could potentially cause the appliance to make requests to unintended location.

- [https://github.com/achrafzaryouh/CVE-2026-15409](https://github.com/achrafzaryouh/CVE-2026-15409) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-15409.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-15409.svg)


## CVE-2026-13999
 Insufficient validation of untrusted input in Extensions in Google Chrome prior to 150.0.7871.47 allowed an attacker who convinced a user to install a malicious extension to perform UI spoofing via a crafted Chrome Extension. (Chromium security severity: Medium)

- [https://github.com/googlesky/CVE-2026-139995](https://github.com/googlesky/CVE-2026-139995) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-139995.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-139995.svg)


## CVE-2026-12845
 ** REJECT ** DO NOT USE THIS CANDIDATE NUMBER. Reason: This candidate was issued in error. Notes: All references and descriptions in this candidate have been removed to prevent accidental usage.

- [https://github.com/admin-ping/CVE-2026-128457](https://github.com/admin-ping/CVE-2026-128457) :  ![starts](https://img.shields.io/github/stars/admin-ping/CVE-2026-128457.svg) ![forks](https://img.shields.io/github/forks/admin-ping/CVE-2026-128457.svg)
- [https://github.com/admin-ping/CVE-2026-128456](https://github.com/admin-ping/CVE-2026-128456) :  ![starts](https://img.shields.io/github/stars/admin-ping/CVE-2026-128456.svg) ![forks](https://img.shields.io/github/forks/admin-ping/CVE-2026-128456.svg)


## CVE-2026-12485
      memcpy(&reply_buf[36], g_network_config-ip_addr, v3);

- [https://github.com/achrafzaryouh/CVE-2026-12485](https://github.com/achrafzaryouh/CVE-2026-12485) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-12485.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-12485.svg)


## CVE-2026-11645
 Out of bounds read and write in V8 in Google Chrome prior to 149.0.7827.103 allowed a remote attacker to execute arbitrary code inside a sandbox via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/achrafzaryouh/CVE-2026-11645](https://github.com/achrafzaryouh/CVE-2026-11645) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-11645.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-11645.svg)


## CVE-2026-11499
 A vulnerability was determined in Tenda HG7, HG9 and HG10 300001138_en_xpon. This affects the function formDOMAINBLK of the file /boaform/formDOMAINBLK. Executing a manipulation of the argument blkDomain can lead to stack-based buffer overflow. The attack may be performed from remote.

- [https://github.com/achrafzaryouh/CVE-2026-11499](https://github.com/achrafzaryouh/CVE-2026-11499) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-11499.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-11499.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/achrafzaryouh/CVE-2026-109618](https://github.com/achrafzaryouh/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-109618.svg)


## CVE-2026-10701
 Incorrect boundary conditions in the Graphics: Text component. This vulnerability was fixed in Firefox 151.0.3.

- [https://github.com/achrafzaryouh/CVE-2026-10701](https://github.com/achrafzaryouh/CVE-2026-10701) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-10701.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-10701.svg)


## CVE-2026-10520
 An OS Command Injection vulnerability in Ivanti Sentry before the R10.5.2, R10.6.2 and R10.7.1 versions allows a remote unauthenticated user to achieve root-level remote code execution

- [https://github.com/achrafzaryouh/CVE-2026-10520](https://github.com/achrafzaryouh/CVE-2026-10520) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-10520.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-10520.svg)


## CVE-2026-9082
This issue affects Drupal core: from 8.9.0 before 10.4.10, from 10.5.0 before 10.5.10, from 10.6.0 before 10.6.9, from 11.0.0 before 11.1.10, from 11.2.0 before 11.2.12, from 11.3.0 before 11.3.10.

- [https://github.com/achrafzaryouh/CVE-2026-9082](https://github.com/achrafzaryouh/CVE-2026-9082) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-9082.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-9082.svg)


## CVE-2026-8932
the private key.

- [https://github.com/achrafzaryouh/CVE-2026-8932](https://github.com/achrafzaryouh/CVE-2026-8932) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-8932.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-8932.svg)


## CVE-2026-8461
This issue affects FFmpeg before version 8.1.2.

- [https://github.com/achrafzaryouh/CVE-2026-8461](https://github.com/achrafzaryouh/CVE-2026-8461) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-8461.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-8461.svg)


## CVE-2026-8451
 Insufficient input validation in NetScaler ADC and NetScaler Gateway leading to memory overread if NetScaler ADC or NetScaler Gateway is configured as a SAML IDP

- [https://github.com/achrafzaryouh/CVE-2026-8451](https://github.com/achrafzaryouh/CVE-2026-8451) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-8451.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-8451.svg)


## CVE-2026-7574
 Anthropic Claude Desktop Cowork VM image handling (confirmed across v1.1348.0 through v1.2278.0, including v1.1348.0, v1.1617.0, and v1.2278.0) validates only file presence and a version marker string before booting rootfs.img, but does not verify image content integrity at time-of-use. A local attacker with unprivileged code execution as the victim macOS user can modify the VM root filesystem image and have it trusted on subsequent Cowork VM boots, enabling persistent arbitrary code execution in the VM and access to host-mounted directories. The estimated CWE mapping is CWE-353 (Missing Support for Integrity Check).

- [https://github.com/achrafzaryouh/CVE-2026-7574](https://github.com/achrafzaryouh/CVE-2026-7574) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-7574.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-7574.svg)


## CVE-2026-6471
 Missing authorization in PostgreSQL logical decoding allows a non-superuser holding REPLICATION privilege to dlopen any file visible to the operating system account running the server, via the choice of logical decoding plugin.  This in turn runs arbitrary code as that account.  Versions before PostgreSQL 18.6, 17.11, 16.15, 15.19, and 14.24 are affected.

- [https://github.com/achrafzaryouh/CVE-2026-6471](https://github.com/achrafzaryouh/CVE-2026-6471) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-6471.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-6471.svg)


## CVE-2026-5432
The affected Experion PKS products are C300 PCNT05, CN100, C300H, C300PM, EIM, UOC, EHPMX, UEA, and UVA.  The Experion PKS versions affected are from 520.2 through 520.2 TCU7 and from 530 through 530 TCU1.

- [https://github.com/George0Papasotiriou/CVE-2026-5432-GraphQL-Batching-Alias-Confusion-SQL-Injection](https://github.com/George0Papasotiriou/CVE-2026-5432-GraphQL-Batching-Alias-Confusion-SQL-Injection) :  ![starts](https://img.shields.io/github/stars/George0Papasotiriou/CVE-2026-5432-GraphQL-Batching-Alias-Confusion-SQL-Injection.svg) ![forks](https://img.shields.io/github/forks/George0Papasotiriou/CVE-2026-5432-GraphQL-Batching-Alias-Confusion-SQL-Injection.svg)


## CVE-2026-5173
 GitLab has remediated an issue in GitLab CE/EE affecting all versions from 16.9.6 before 18.8.9, 18.9 before 18.9.5, and 18.10 before 18.10.3 that could have allowed an authenticated user to invoke unintended server-side methods through websocket connections due to improper access control.

- [https://github.com/achrafzaryouh/CVE-2026-5173](https://github.com/achrafzaryouh/CVE-2026-5173) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-5173.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-5173.svg)


## CVE-2026-5027
 The 'POST /api/v2/files' endpoint does not sanitize the 'filename' parameter from the multipart form data, allowing an attacker to write files to arbitrary locations on the filesystem using path traversal sequences ('../').

- [https://github.com/achrafzaryouh/CVE-2026-5027](https://github.com/achrafzaryouh/CVE-2026-5027) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-5027.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-5027.svg)


## CVE-2026-4480
substitution character without escaping shell meta characters. A remote attacker could exploit this vulnerability by sending a specially crafted print job description that contains unescaped shell characters. This could lead to remote code execution on the affected system.

- [https://github.com/achrafzaryouh/CVE-2026-4480](https://github.com/achrafzaryouh/CVE-2026-4480) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-4480.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-4480.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/2932796375github/CVE-2026-43499_OPPO-MT6835](https://github.com/2932796375github/CVE-2026-43499_OPPO-MT6835) :  ![starts](https://img.shields.io/github/stars/2932796375github/CVE-2026-43499_OPPO-MT6835.svg) ![forks](https://img.shields.io/github/forks/2932796375github/CVE-2026-43499_OPPO-MT6835.svg)
- [https://github.com/173808933/cve-2026-43499-419-poc](https://github.com/173808933/cve-2026-43499-419-poc) :  ![starts](https://img.shields.io/github/stars/173808933/cve-2026-43499-419-poc.svg) ![forks](https://img.shields.io/github/forks/173808933/cve-2026-43499-419-poc.svg)


## CVE-2026-3888
 Local privilege escalation in snapd on Linux allows local attackers to get root privilege by re-creating snap's private /tmp directory when systemd-tmpfiles is configured to automatically clean up this directory. This issue affects Ubuntu 16.04 LTS, 18.04 LTS, 20.04 LTS, 22.04 LTS, and 24.04 LTS.

- [https://github.com/bangaalderson/CVE-2026-3888-fixed](https://github.com/bangaalderson/CVE-2026-3888-fixed) :  ![starts](https://img.shields.io/github/stars/bangaalderson/CVE-2026-3888-fixed.svg) ![forks](https://img.shields.io/github/forks/bangaalderson/CVE-2026-3888-fixed.svg)


## CVE-2026-3143
 The Total Upkeep – WordPress Backup Plugin plus Restore & Migrate by BoldGrid plugin for WordPress is vulnerable to unauthorized modification of data due to a missing capability check on the 'wp_ajax_cli_cancel' function in all versions up to, and including, 1.17.1. This makes it possible for unauthenticated attackers to cancel a pending rollback, potentially preventing a WordPress installation from automatically reverting a failed update.

- [https://github.com/JnamerZ/CopyFail-CVE-2026-31431](https://github.com/JnamerZ/CopyFail-CVE-2026-31431) :  ![starts](https://img.shields.io/github/stars/JnamerZ/CopyFail-CVE-2026-31431.svg) ![forks](https://img.shields.io/github/forks/JnamerZ/CopyFail-CVE-2026-31431.svg)


## CVE-2026-3055
 Insufficient input validation in NetScaler ADC and NetScaler Gateway when configured as a SAML IDP leading to memory overread

- [https://github.com/achrafzaryouh/CVE-2026-3055](https://github.com/achrafzaryouh/CVE-2026-3055) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-3055.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-3055.svg)


## CVE-2026-2699
 Customer Managed ShareFile Storage Zones Controller (SZC) allows an unauthenticated attacker to access restricted configuration pages. This leads to changing system configuration and potential remote code execution.

- [https://github.com/achrafzaryouh/CVE-2026-2699](https://github.com/achrafzaryouh/CVE-2026-2699) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-2699.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-2699.svg)


## CVE-2026-1357
 The Migration, Backup, Staging – WPvivid Backup & Migration plugin for WordPress is vulnerable to Unauthenticated Arbitrary File Upload in versions up to and including 0.9.123. This is due to improper error handling in the RSA decryption process combined with a lack of path sanitization when writing uploaded files. When the plugin fails to decrypt a session key using openssl_private_decrypt(), it does not terminate execution and instead passes the boolean false value to the phpseclib library's AES cipher initialization. The library treats this false value as a string of null bytes, allowing an attacker to encrypt a malicious payload using a predictable null-byte key. Additionally, the plugin accepts filenames from the decrypted payload without sanitization, enabling directory traversal to escape the protected backup directory. This makes it possible for unauthenticated attackers to upload arbitrary PHP files to publicly accessible directories and achieve Remote Code Execution via the wpvivid_action=send_to_site parameter.

- [https://github.com/achrafzaryouh/CVE-2026-1357](https://github.com/achrafzaryouh/CVE-2026-1357) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-1357.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-1357.svg)


## CVE-2026-0770
The specific flaw exists within the handling of the exec_globals parameter provided to the validate endpoint. The issue results from the inclusion of a resource from an untrusted control sphere. An attacker can leverage this vulnerability to execute code in the context of root. Was ZDI-CAN-27325.

- [https://github.com/achrafzaryouh/CVE-2026-0770](https://github.com/achrafzaryouh/CVE-2026-0770) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-0770.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-0770.svg)


## CVE-2026-0300
Prisma Access, Cloud NGFW and Panorama appliances are not impacted by this vulnerability.

- [https://github.com/achrafzaryouh/CVE-2026-0300](https://github.com/achrafzaryouh/CVE-2026-0300) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-0300.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-0300.svg)


## CVE-2026-0257
Panorama and Cloud NGFW are not impacted by these issues.

- [https://github.com/achrafzaryouh/CVE-2026-0257](https://github.com/achrafzaryouh/CVE-2026-0257) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-0257.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-0257.svg)


## CVE-2026-0073
 In adbd_tls_verify_cert of auth.cpp, there is a possible bypass of wireless ADB mutual authentication due to a logic error in the code. This could lead to remote (proximal/adjacent) code execution as the shell user with no additional execution privileges needed. User interaction is not needed for exploitation.

- [https://github.com/achrafzaryouh/CVE-2026-0073](https://github.com/achrafzaryouh/CVE-2026-0073) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-0073.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-0073.svg)


## CVE-2025-69413
 In Gitea before 1.25.2, /api/v1/user has different responses for failed authentication depending on whether a username exists.

- [https://github.com/fuad00/CVE-2025-69413-PoC](https://github.com/fuad00/CVE-2025-69413-PoC) :  ![starts](https://img.shields.io/github/stars/fuad00/CVE-2025-69413-PoC.svg) ![forks](https://img.shields.io/github/forks/fuad00/CVE-2025-69413-PoC.svg)


## CVE-2025-68645
 A Local File Inclusion (LFI) vulnerability exists in the Webmail Classic UI of Zimbra Collaboration (ZCS) 10.0 and 10.1 because of improper handling of user-supplied request parameters in the RestFilter servlet. An unauthenticated remote attacker can craft requests to the /h/rest endpoint to influence internal request dispatching, allowing inclusion of arbitrary files from the WebRoot directory.

- [https://github.com/achrafzaryouh/CVE-2025-68645](https://github.com/achrafzaryouh/CVE-2025-68645) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2025-68645.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2025-68645.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-64446
 A relative path traversal vulnerability in Fortinet FortiWeb 8.0.0 through 8.0.1, FortiWeb 7.6.0 through 7.6.4, FortiWeb 7.4.0 through 7.4.9, FortiWeb 7.2.0 through 7.2.11, FortiWeb 7.0.0 through 7.0.11 may allow an attacker to execute administrative commands on the system via crafted HTTP or HTTPS requests.

- [https://github.com/achrafzaryouh/CVE-2025-64446](https://github.com/achrafzaryouh/CVE-2025-64446) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2025-64446.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2025-64446.svg)


## CVE-2025-53837
 XWiki Rendering is a generic rendering system that converts textual input in a given syntax (wiki syntax, HTML, etc) into another syntax (XHTML, etc). Prior to versions 14.10.2 and 15.0 RC1, any user who can edit their own user profile or any other document can execute arbitrary script macros including Groovy and Python macros that allow remote code execution including unrestricted read and write access to all wiki contents. The reason is that rendering output is included as content of HTML macros without further escaping and it is thus possible to close the HTML macro and inject script macros that are executed with programming rights. This has been patched in XWiki 14.10.2 and 15.0 RC1 by making sure that rendering output cannot close the surrounding HTML macro. A possible workaround is available. It is, in principle, possible to add escaping to all places where rendering output is used in wiki documents, but at the moment there is no list of them.

- [https://github.com/googlesky/CVE-2025-53837](https://github.com/googlesky/CVE-2025-53837) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2025-53837.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2025-53837.svg)


## CVE-2025-49844
 Redis is an open source, in-memory database that persists on disk. Versions 8.2.1 and below allow an authenticated user to use a specially crafted Lua script to manipulate the garbage collector, trigger a use-after-free and potentially lead to remote code execution. The problem exists in all versions of Redis with Lua scripting. This issue is fixed in version 8.2.2. To workaround this issue without patching the redis-server executable is to prevent users from executing Lua scripts. This can be done using ACL to restrict EVAL and EVALSHA commands.

- [https://github.com/achrafzaryouh/CVE-2025-49844](https://github.com/achrafzaryouh/CVE-2025-49844) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2025-49844.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2025-49844.svg)


## CVE-2025-37899
be in the smb2_sess_setup function which makes use of sess-user.

- [https://github.com/ccss17/o3_finds_cve-2025-37899](https://github.com/ccss17/o3_finds_cve-2025-37899) :  ![starts](https://img.shields.io/github/stars/ccss17/o3_finds_cve-2025-37899.svg) ![forks](https://img.shields.io/github/forks/ccss17/o3_finds_cve-2025-37899.svg)


## CVE-2025-32463
 Sudo before 1.9.17p1 allows local users to obtain root access because /etc/nsswitch.conf from a user-controlled directory is used with the --chroot option.

- [https://github.com/achrafzaryouh/CVE-2025-32463](https://github.com/achrafzaryouh/CVE-2025-32463) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2025-32463.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2025-32463.svg)


## CVE-2025-32433
 Erlang/OTP is a set of libraries for the Erlang programming language. Prior to versions OTP-27.3.3, OTP-26.2.5.11, and OTP-25.3.2.20, a SSH server may allow an attacker to perform unauthenticated remote code execution (RCE). By exploiting a flaw in SSH protocol message handling, a malicious actor could gain unauthorized access to affected systems and execute arbitrary commands without valid credentials. This issue is patched in versions OTP-27.3.3, OTP-26.2.5.11, and OTP-25.3.2.20. A temporary workaround involves disabling the SSH server or to prevent access via firewall rules.

- [https://github.com/achrafzaryouh/CVE-2025-32433](https://github.com/achrafzaryouh/CVE-2025-32433) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2025-32433.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2025-32433.svg)


## CVE-2025-31161
 CrushFTP 10 before 10.8.4 and 11 before 11.3.1 allows authentication bypass and takeover of the crushadmin account (unless a DMZ proxy instance is used), as exploited in the wild in March and April 2025, aka "Unauthenticated HTTP(S) port access." A race condition exists in the AWS4-HMAC (compatible with S3) authorization method of the HTTP component of the FTP server. The server first verifies the existence of the user by performing a call to login_user_pass() with no password requirement. This will authenticate the session through the HMAC verification process and up until the server checks for user verification once more. The vulnerability can be further stabilized, eliminating the need for successfully triggering a race condition, by sending a mangled AWS4-HMAC header. By providing only the username and a following slash (/), the server will successfully find a username, which triggers the successful anypass authentication process, but the server will fail to find the expected SignedHeaders entry, resulting in an index-out-of-bounds error that stops the code from reaching the session cleanup. Together, these issues make it trivial to authenticate as any known or guessable user (e.g., crushadmin), and can lead to a full compromise of the system by obtaining an administrative account.

- [https://github.com/achrafzaryouh/CVE-2025-31161](https://github.com/achrafzaryouh/CVE-2025-31161) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2025-31161.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2025-31161.svg)


## CVE-2025-14847
 Mismatched length fields in Zlib compressed protocol headers may allow a read of uninitialized heap memory by an unauthenticated client. This issue affects all MongoDB Server v7.0 prior to 7.0.28 versions, MongoDB Server v8.0 versions prior to 8.0.17, MongoDB Server v8.2 versions prior to 8.2.3, MongoDB Server v6.0 versions prior to 6.0.27, MongoDB Server v5.0 versions prior to 5.0.32, MongoDB Server v4.4 versions prior to 4.4.30, MongoDB Server v4.2 versions greater than or equal to 4.2.0, MongoDB Server v4.0 versions greater than or equal to 4.0.0, and MongoDB Server v3.6 versions greater than or equal to 3.6.0.

- [https://github.com/achrafzaryouh/CVE-2025-14847](https://github.com/achrafzaryouh/CVE-2025-14847) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2025-14847.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2025-14847.svg)


## CVE-2025-13486
 The Advanced Custom Fields: Extended plugin for WordPress is vulnerable to Remote Code Execution in versions 0.9.0.5 through 0.9.1.1 via the prepare_form() function. This is due to the function accepting user input and then passing that through call_user_func_array(). This makes it possible for unauthenticated attackers to execute arbitrary code on the server, which can be leveraged to inject backdoors or create new administrative user accounts.

- [https://github.com/Jonathan1010/CVE-2025-13486](https://github.com/Jonathan1010/CVE-2025-13486) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-13486.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-13486.svg)


## CVE-2025-13342
 The Frontend Admin by DynamiApps plugin for WordPress is vulnerable to unauthorized modification of arbitrary WordPress options in all versions up to, and including, 3.28.20. This is due to insufficient capability checks and input validation in the ActionOptions::run() save handler. This makes it possible for unauthenticated attackers to modify critical WordPress options such as users_can_register, default_role, and admin_email via submitting crafted form data to public frontend forms.

- [https://github.com/Jonathan1010/CVE-2025-13342](https://github.com/Jonathan1010/CVE-2025-13342) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-13342.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-13342.svg)


## CVE-2025-13315
 Twonky Server 8.5.2 on Linux and Windows is vulnerable to an access control flaw. An unauthenticated attacker can bypass web service API authentication controls to leak a log file and read the administrator's username and encrypted password.

- [https://github.com/achrafzaryouh/CVE-2025-13315](https://github.com/achrafzaryouh/CVE-2025-13315) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2025-13315.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2025-13315.svg)


## CVE-2025-11953
 The Metro Development Server, which is opened by the React Native Community CLI, binds to external interfaces by default. The server exposes an endpoint that is vulnerable to OS command injection. This allows unauthenticated network attackers to send a POST request to the server and run arbitrary executables. On Windows, the attackers can also execute arbitrary shell commands with fully controlled arguments.

- [https://github.com/Jonathan1010/CVE-2025-11953](https://github.com/Jonathan1010/CVE-2025-11953) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-11953.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-11953.svg)


## CVE-2025-11201
The specific flaw exists within the handling of model file paths. The issue results from the lack of proper validation of a user-supplied path prior to using it in file operations. An attacker can leverage this vulnerability to execute code in the context of the service account. Was ZDI-CAN-26921.

- [https://github.com/Jonathan1010/CVE-2025-11201](https://github.com/Jonathan1010/CVE-2025-11201) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-11201.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-11201.svg)


## CVE-2025-10353
 File upload leading to remote code execution (RCE) in the “melis-cms-slider” module of Melis Technology's Melis Platform. This vulnerability allows an attacker to upload a malicious file via a POST request to '/melis/MelisCmsSlider/MelisCmsSliderDetails/saveDetailsForm' using the 'mcsdetail_img' parameter.

- [https://github.com/Jonathan1010/CVE-2025-10353](https://github.com/Jonathan1010/CVE-2025-10353) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-10353.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-10353.svg)


## CVE-2025-10035
 A deserialization vulnerability in the License Servlet of Fortra's GoAnywhere MFT allows an actor with a validly forged license response signature to deserialize an arbitrary actor-controlled object, possibly leading to command injection.

- [https://github.com/Jonathan1010/CVE-2025-10035](https://github.com/Jonathan1010/CVE-2025-10035) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-10035.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-10035.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-bun.svg)


## CVE-2025-5777
 Insufficient input validation leading to memory overread when the NetScaler is configured as a Gateway (VPN virtual server, ICA Proxy, CVPN, RDP Proxy) OR AAA virtual server

- [https://github.com/achrafzaryouh/CVE-2025-5777](https://github.com/achrafzaryouh/CVE-2025-5777) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2025-5777.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2025-5777.svg)


## CVE-2025-2992
 A vulnerability classified as critical was found in Tenda FH1202 1.2.0.14(408). Affected by this vulnerability is an unknown functionality of the file /goform/AdvSetWrlsafeset of the component Web Management Interface. The manipulation leads to improper access controls. The attack can be launched remotely. The exploit has been disclosed to the public and may be used.

- [https://github.com/gabrielchv/trabalho-seguranca-cve-2025-29927](https://github.com/gabrielchv/trabalho-seguranca-cve-2025-29927) :  ![starts](https://img.shields.io/github/stars/gabrielchv/trabalho-seguranca-cve-2025-29927.svg) ![forks](https://img.shields.io/github/forks/gabrielchv/trabalho-seguranca-cve-2025-29927.svg)


## CVE-2025-1338
 A vulnerability was found in NUUO Camera up to 20250203. It has been declared as critical. This vulnerability affects the function print_file of the file /handle_config.php. The manipulation of the argument log leads to command injection. The attack can be initiated remotely. The exploit has been disclosed to the public and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/Jonathan1010/CVE-2025-1338](https://github.com/Jonathan1010/CVE-2025-1338) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-1338.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-1338.svg)


## CVE-2025-1302
This is caused by an incomplete fix for [CVE-2024-21534](https://security.snyk.io/vuln/SNYK-JS-JSONPATHPLUS-7945884).

- [https://github.com/Jonathan1010/CVE-2025-1302](https://github.com/Jonathan1010/CVE-2025-1302) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-1302.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-1302.svg)


## CVE-2025-1023
 A vulnerability exists in ChurchCRM 5.13.0 and prior that allows an attacker to execute arbitrary SQL queries by exploiting a time-based blind SQL Injection vulnerability in the EditEventTypes functionality. The newCountName parameter is directly concatenated into an SQL query without proper sanitization, allowing an attacker to manipulate database queries and execute arbitrary commands, potentially leading to data exfiltration, modification, or deletion.

- [https://github.com/Jonathan1010/CVE-2025-1023](https://github.com/Jonathan1010/CVE-2025-1023) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-1023.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-1023.svg)


## CVE-2025-0868
This issue affects DocsGPT: from 0.8.1 through 0.12.0.

- [https://github.com/Jonathan1010/CVE-2025-0868](https://github.com/Jonathan1010/CVE-2025-0868) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-0868.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-0868.svg)


## CVE-2025-0520
 An unrestricted file upload vulnerability in ShowDoc caused by improper validation of file extension allows execution of arbitrary PHP, leading to remote code execution.This issue affects ShowDoc: before 2.8.7.

- [https://github.com/Jonathan1010/CVE-2025-0520](https://github.com/Jonathan1010/CVE-2025-0520) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-0520.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-0520.svg)


## CVE-2024-31317
 In multiple functions of ZygoteProcess.java, there is a possible way to achieve code execution as any app via WRITE_SECURE_SETTINGS due to unsafe deserialization. This could lead to local escalation of privilege with User execution privileges needed. User interaction is not needed for exploitation.

- [https://github.com/chengfeng30121/CVE-2024-31317-PoC](https://github.com/chengfeng30121/CVE-2024-31317-PoC) :  ![starts](https://img.shields.io/github/stars/chengfeng30121/CVE-2024-31317-PoC.svg) ![forks](https://img.shields.io/github/forks/chengfeng30121/CVE-2024-31317-PoC.svg)


## CVE-2024-23897
 Jenkins 2.441 and earlier, LTS 2.426.2 and earlier does not disable a feature of its CLI command parser that replaces an '@' character followed by a file path in an argument with the file's contents, allowing unauthenticated attackers to read arbitrary files on the Jenkins controller file system.

- [https://github.com/CKevens/CVE-2024-23897](https://github.com/CKevens/CVE-2024-23897) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2024-23897.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2024-23897.svg)


## CVE-2024-6387
 A security regression (CVE-2006-5051) was discovered in OpenSSH's server (sshd). There is a race condition which can lead sshd to handle some signals in an unsafe manner. An unauthenticated, remote attacker may be able to trigger it by failing to authenticate within a set time period.

- [https://github.com/CKevens/CVE-2024-6387](https://github.com/CKevens/CVE-2024-6387) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2024-6387.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2024-6387.svg)


## CVE-2024-4577
 In PHP versions 8.1.* before 8.1.29, 8.2.* before 8.2.20, 8.3.* before 8.3.8, when using Apache and PHP-CGI on Windows, if the system is set up to use certain code pages, Windows may use "Best-Fit" behavior to replace characters in command line given to Win32 API functions. PHP CGI module may misinterpret those characters as PHP options, which may allow a malicious user to pass options to PHP binary being run, and thus reveal the source code of scripts, run arbitrary PHP code on the server, etc.

- [https://github.com/TrangTuanAnh/php2shell](https://github.com/TrangTuanAnh/php2shell) :  ![starts](https://img.shields.io/github/stars/TrangTuanAnh/php2shell.svg) ![forks](https://img.shields.io/github/forks/TrangTuanAnh/php2shell.svg)


## CVE-2024-3094
Through a series of complex obfuscations, the liblzma build process extracts a prebuilt object file from a disguised test file existing in the source code, which is then used to modify specific functions in the liblzma code. This results in a modified liblzma library that can be used by any software linked against this library, intercepting and modifying the data interaction with this library.

- [https://github.com/achrafzaryouh/CVE-2024-3094](https://github.com/achrafzaryouh/CVE-2024-3094) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2024-3094.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2024-3094.svg)


## CVE-2023-38831
 RARLAB WinRAR before 6.23 allows attackers to execute arbitrary code when a user attempts to view a benign file within a ZIP archive. The issue occurs because a ZIP archive may include a benign file (such as an ordinary .JPG file) and also a folder that has the same name as the benign file, and the contents of the folder (which may include executable content) are processed during an attempt to access only the benign file. This was exploited in the wild in April through October 2023.

- [https://github.com/DangGPhuc/CVE-Amadey-Detection-Labs](https://github.com/DangGPhuc/CVE-Amadey-Detection-Labs) :  ![starts](https://img.shields.io/github/stars/DangGPhuc/CVE-Amadey-Detection-Labs.svg) ![forks](https://img.shields.io/github/forks/DangGPhuc/CVE-Amadey-Detection-Labs.svg)


## CVE-2023-36845
  *  23.2 versions prior to 23.2R1-S1, 23.2R2.

- [https://github.com/CKevens/ansible-cve-2023-36845](https://github.com/CKevens/ansible-cve-2023-36845) :  ![starts](https://img.shields.io/github/stars/CKevens/ansible-cve-2023-36845.svg) ![forks](https://img.shields.io/github/forks/CKevens/ansible-cve-2023-36845.svg)


## CVE-2023-33829
 A stored cross-site scripting (XSS) vulnerability in Cloudogu GmbH SCM Manager v1.2 to v1.60 allows attackers to execute arbitrary web scripts or HTML via a crafted payload injected into the Description text field.

- [https://github.com/CKevens/CVE-2023-33829-POC](https://github.com/CKevens/CVE-2023-33829-POC) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-33829-POC.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-33829-POC.svg)


## CVE-2023-33246
To prevent these attacks, users are recommended to upgrade to version 5.1.1 or above for using RocketMQ 5.x or 4.9.6 or above for using RocketMQ 4.x .

- [https://github.com/CKevens/CVE-2023-33246](https://github.com/CKevens/CVE-2023-33246) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-33246.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-33246.svg)


## CVE-2023-29923
 PowerJob V4.3.1 is vulnerable to Insecure Permissions. via the list job interface.

- [https://github.com/CKevens/CVE-2023-29923-Scan](https://github.com/CKevens/CVE-2023-29923-Scan) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-29923-Scan.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-29923-Scan.svg)


## CVE-2023-29922
 PowerJob V4.3.1 is vulnerable to Incorrect Access Control via the create user/save interface.

- [https://github.com/CKevens/CVE-2023-29923-Scan](https://github.com/CKevens/CVE-2023-29923-Scan) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-29923-Scan.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-29923-Scan.svg)


## CVE-2023-23638
This issue affects Apache Dubbo 2.7.x version 2.7.21 and prior versions; Apache Dubbo 3.0.x version 3.0.13 and prior versions; Apache Dubbo 3.1.x version 3.1.5 and prior versions. 

- [https://github.com/CKevens/CVE-2023-23638-Tools](https://github.com/CKevens/CVE-2023-23638-Tools) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-23638-Tools.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-23638-Tools.svg)


## CVE-2023-23397
 Microsoft Outlook Elevation of Privilege Vulnerability

- [https://github.com/CKevens/CVE-2023-23397-POC](https://github.com/CKevens/CVE-2023-23397-POC) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-23397-POC.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-23397-POC.svg)


## CVE-2023-22809
 In Sudo before 1.9.12p2, the sudoedit (aka -e) feature mishandles extra arguments passed in the user-provided environment variables (SUDO_EDITOR, VISUAL, and EDITOR), allowing a local attacker to append arbitrary entries to the list of files to process. This can lead to privilege escalation. Affected versions are 1.8.0 through 1.9.12.p1. The problem exists because a user-specified editor may contain a "--" argument that defeats a protection mechanism, e.g., an EDITOR='vim -- /path/to/extra/file' value.

- [https://github.com/CKevens/CVE-2023-22809-sudo-POC](https://github.com/CKevens/CVE-2023-22809-sudo-POC) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-22809-sudo-POC.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-22809-sudo-POC.svg)


## CVE-2023-21768
 Windows Ancillary Function Driver for WinSock Elevation of Privilege Vulnerability

- [https://github.com/CKevens/CVE-2023-21768-POC](https://github.com/CKevens/CVE-2023-21768-POC) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-21768-POC.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-21768-POC.svg)


## CVE-2023-21716
 Microsoft Word Remote Code Execution Vulnerability

- [https://github.com/CKevens/CVE-2023-21716-POC](https://github.com/CKevens/CVE-2023-21716-POC) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-21716-POC.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-21716-POC.svg)


## CVE-2023-1454
 A vulnerability classified as critical has been found in jeecg-boot 3.5.0. This affects an unknown part of the file jmreport/qurestSql. The manipulation of the argument apiSelectId leads to sql injection. It is possible to initiate the attack remotely. The exploit has been disclosed to the public and may be used. The associated identifier of this vulnerability is VDB-223299.

- [https://github.com/CKevens/CVE-2023-1454-EXP](https://github.com/CKevens/CVE-2023-1454-EXP) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-1454-EXP.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-1454-EXP.svg)


## CVE-2023-0386
 A flaw was found in the Linux kernel, where unauthorized access to the execution of the setuid file with capabilities was found in the Linux kernel’s OverlayFS subsystem in how a user copies a capable file from a nosuid mount into another mount. This uid mapping bug allows a local user to escalate their privileges on the system.

- [https://github.com/CKevens/CVE-2023-0386](https://github.com/CKevens/CVE-2023-0386) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2023-0386.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2023-0386.svg)


## CVE-2022-42475
 A heap-based buffer overflow vulnerability [CWE-122] in FortiOS SSL-VPN 7.2.0 through 7.2.2, 7.0.0 through 7.0.8, 6.4.0 through 6.4.10, 6.2.0 through 6.2.11, 6.0.15 and earlier  and FortiProxy SSL-VPN 7.2.0 through 7.2.1, 7.0.7 and earlier may allow a remote unauthenticated attacker to execute arbitrary code or commands via specifically crafted requests.

- [https://github.com/CKevens/CVE-2022-42475-RCE-POC](https://github.com/CKevens/CVE-2022-42475-RCE-POC) :  ![starts](https://img.shields.io/github/stars/CKevens/CVE-2022-42475-RCE-POC.svg) ![forks](https://img.shields.io/github/forks/CKevens/CVE-2022-42475-RCE-POC.svg)


## CVE-2022-22965
 A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding. The specific exploit requires the application to run on Tomcat as a WAR deployment. If the application is deployed as a Spring Boot executable jar, i.e. the default, it is not vulnerable to the exploit. However, the nature of the vulnerability is more general, and there may be other ways to exploit it.

- [https://github.com/achrafzaryouh/CVE-2022-22965](https://github.com/achrafzaryouh/CVE-2022-22965) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2022-22965.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2022-22965.svg)


## CVE-2022-21907
 HTTP Protocol Stack Remote Code Execution Vulnerability

- [https://github.com/k0wk0w/CVE-2022-21907](https://github.com/k0wk0w/CVE-2022-21907) :  ![starts](https://img.shields.io/github/stars/k0wk0w/CVE-2022-21907.svg) ![forks](https://img.shields.io/github/forks/k0wk0w/CVE-2022-21907.svg)


## CVE-2021-22555
 A heap out-of-bounds write affecting Linux since v2.6.19-rc1 was discovered in net/netfilter/x_tables.c. This allows an attacker to gain privileges or cause a DoS (via heap memory corruption) through user name space

- [https://github.com/river-kris/CVE-2021-22555](https://github.com/river-kris/CVE-2021-22555) :  ![starts](https://img.shields.io/github/stars/river-kris/CVE-2021-22555.svg) ![forks](https://img.shields.io/github/forks/river-kris/CVE-2021-22555.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/sixpacksecurity/CVE-2021-41773](https://github.com/sixpacksecurity/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/sixpacksecurity/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/sixpacksecurity/CVE-2021-41773.svg)
- [https://github.com/YunesMa/CVE-2021-41773](https://github.com/YunesMa/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/YunesMa/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/YunesMa/CVE-2021-41773.svg)


## CVE-2021-3163
 A vulnerability in the HTML editor of Slab Quill 4.8.0 allows an attacker to execute arbitrary JavaScript by storing an XSS payload (a crafted onloadstart attribute of an IMG element) in a text field. Note: Researchers have claimed that this issue is not within the product itself, but is intended behavior in a web browser

- [https://github.com/Fredrickighile/fred-blog-security-audit](https://github.com/Fredrickighile/fred-blog-security-audit) :  ![starts](https://img.shields.io/github/stars/Fredrickighile/fred-blog-security-audit.svg) ![forks](https://img.shields.io/github/forks/Fredrickighile/fred-blog-security-audit.svg)


## CVE-2020-17103
 Windows Cloud Files Mini Filter Driver Elevation of Privilege Vulnerability

- [https://github.com/achrafzaryouh/CVE-2020-17103](https://github.com/achrafzaryouh/CVE-2020-17103) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2020-17103.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2020-17103.svg)


## CVE-2020-5902
 In BIG-IP versions 15.0.0-15.1.0.3, 14.1.0-14.1.2.5, 13.1.0-13.1.3.3, 12.1.0-12.1.5.1, and 11.6.1-11.6.5.1, the Traffic Management User Interface (TMUI), also referred to as the Configuration utility, has a Remote Code Execution (RCE) vulnerability in undisclosed pages.

- [https://github.com/achrafzaryouh/CVE-2020-5902](https://github.com/achrafzaryouh/CVE-2020-5902) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2020-5902.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2020-5902.svg)


## CVE-2019-3396
 The Widget Connector macro in Atlassian Confluence Server before version 6.6.12 (the fixed version for 6.6.x), from version 6.7.0 before 6.12.3 (the fixed version for 6.12.x), from version 6.13.0 before 6.13.3 (the fixed version for 6.13.x), and from version 6.14.0 before 6.14.2 (the fixed version for 6.14.x), allows remote attackers to achieve path traversal and remote code execution on a Confluence Server or Data Center instance via server-side template injection.

- [https://github.com/null1506/CVE-2019-3396-Debug](https://github.com/null1506/CVE-2019-3396-Debug) :  ![starts](https://img.shields.io/github/stars/null1506/CVE-2019-3396-Debug.svg) ![forks](https://img.shields.io/github/forks/null1506/CVE-2019-3396-Debug.svg)


## CVE-2017-15944
 Palo Alto Networks PAN-OS before 6.1.19, 7.0.x before 7.0.19, 7.1.x before 7.1.14, and 8.0.x before 8.0.6 allows remote attackers to execute arbitrary code via vectors involving the management interface.

- [https://github.com/CKevens/PaloAlto_EXP](https://github.com/CKevens/PaloAlto_EXP) :  ![starts](https://img.shields.io/github/stars/CKevens/PaloAlto_EXP.svg) ![forks](https://img.shields.io/github/forks/CKevens/PaloAlto_EXP.svg)


## CVE-2017-0144
 The SMBv1 server in Microsoft Windows Vista SP2; Windows Server 2008 SP2 and R2 SP1; Windows 7 SP1; Windows 8.1; Windows Server 2012 Gold and R2; Windows RT 8.1; and Windows 10 Gold, 1511, and 1607; and Windows Server 2016 allows remote attackers to execute arbitrary code via crafted packets, aka "Windows SMB Remote Code Execution Vulnerability." This vulnerability is different from those described in CVE-2017-0143, CVE-2017-0145, CVE-2017-0146, and CVE-2017-0148.

- [https://github.com/achrafzaryouh/CVE-2017-0144](https://github.com/achrafzaryouh/CVE-2017-0144) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2017-0144.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2017-0144.svg)


## CVE-2014-6271
 GNU Bash through 4.3 processes trailing strings after function definitions in the values of environment variables, which allows remote attackers to execute arbitrary code via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution, aka "ShellShock."  NOTE: the original fix for this issue was incorrect; CVE-2014-7169 has been assigned to cover the vulnerability that is still present after the incorrect fix.

- [https://github.com/achrafzaryouh/CVE-2014-6271](https://github.com/achrafzaryouh/CVE-2014-6271) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2014-6271.svg)


## CVE-2014-0160
 The (1) TLS and (2) DTLS implementations in OpenSSL 1.0.1 before 1.0.1g do not properly handle Heartbeat Extension packets, which allows remote attackers to obtain sensitive information from process memory via crafted packets that trigger a buffer over-read, as demonstrated by reading private keys, related to d1_both.c and t1_lib.c, aka the Heartbleed bug.

- [https://github.com/achrafzaryouh/CVE-2014-0160](https://github.com/achrafzaryouh/CVE-2014-0160) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2014-0160.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2014-0160.svg)


## CVE-2011-2523
 vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor which opens a shell on port 6200/tcp.

- [https://github.com/jamesudu/-DSA-Cybersecurity-Lab](https://github.com/jamesudu/-DSA-Cybersecurity-Lab) :  ![starts](https://img.shields.io/github/stars/jamesudu/-DSA-Cybersecurity-Lab.svg) ![forks](https://img.shields.io/github/forks/jamesudu/-DSA-Cybersecurity-Lab.svg)

