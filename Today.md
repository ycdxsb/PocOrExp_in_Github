# Update 2026-12-31
## CVE-2026-161950
 Twenty before 2.36.0 contains an improper authentication vulnerability in AuthService.checkAccessForSignIn() that grants workspace access to unverified emails matching approved access domains. Unauthenticated attackers knowing a workspace ID can call signUpInWorkspace with an unowned address at the approved domain to join and modify CRM data.

- [https://github.com/googlesky/CVE-2026-161950](https://github.com/googlesky/CVE-2026-161950) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-161950.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-161950.svg)


## CVE-2026-161582
 A security flaw has been discovered in Mercury B360G 1.0.5 Build 20241220. The affected element is an unknown function of the file /bin/dms of the component dms Service. The manipulation of the argument mac results in buffer overflow. The attack can be executed remotely. The exploit has been released to the public and may be used for attacks. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/xiaobai718-ab/CVE-2026-161582](https://github.com/xiaobai718-ab/CVE-2026-161582) :  ![starts](https://img.shields.io/github/stars/xiaobai718-ab/CVE-2026-161582.svg) ![forks](https://img.shields.io/github/forks/xiaobai718-ab/CVE-2026-161582.svg)


## CVE-2026-161355
 Tunarr before 2026.12.1 contains an insufficiently protected credentials vulnerability that allows unauthenticated attackers to change a media source uri without supplying a new accessToken. Attackers can send PUT requests to /api/media-sources/:id to rebind Plex, Jellyfin or Emby sources to their server, capturing the stored access token.

- [https://github.com/googlesky/CVE-2026-161355](https://github.com/googlesky/CVE-2026-161355) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-161355.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-161355.svg)


## CVE-2026-161175
 python-arango-async is the official asynchronous Python driver for ArangoDB. From 0.0.1 until 1.2.4, StandardCollection._build_filter_conditions in arangoasync/collection.py inserts caller-controlled keys from the filters dictionary into AQL query text, allowing an application that accepts untrusted filter field names to alter the query used by find, update_match, replace_match, or delete_match. Depending on the invoked method and the database permissions of the application, the altered query can expose, modify, replace, or delete documents beyond the intended match. This issue is fixed in version 1.2.4.

- [https://github.com/superslop/CVE-2026-161175](https://github.com/superslop/CVE-2026-161175) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-161175.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-161175.svg)


## CVE-2026-160887
 Pangolin 1.0.0-beta.9 before 1.26.0 contains an authentication bypass vulnerability in verifyResourceSession() that caches validated sessions by token alone, skipping resource binding checks on cache hits. Attackers holding a password, PIN, or email-whitelist session for any resource can reuse it within 5 seconds to access another organization's protected resource.

- [https://github.com/googlesky/CVE-2026-160887](https://github.com/googlesky/CVE-2026-160887) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-160887.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-160887.svg)


## CVE-2026-160850
 phpxmlrpc before 4.11.8 contains a PHP code injection vulnerability in Wrapper::buildWrapMethodSource() that allows malicious XML-RPC servers to inject code via unescaped method signature types. Attackers can return system.methodSignature type strings containing the */ sequence to close generated doc comments, executing PHP in the client when return_source wrapper code is loaded.

- [https://github.com/im0xfay/CVE-2026-160850](https://github.com/im0xfay/CVE-2026-160850) :  ![starts](https://img.shields.io/github/stars/im0xfay/CVE-2026-160850.svg) ![forks](https://img.shields.io/github/forks/im0xfay/CVE-2026-160850.svg)


## CVE-2026-160846
 CellProfiler through 4.2.9 contains an unsafe deserialization vulnerability in FilterObjects.load_classifier() that passes non-.txt classifier files to joblib.load() without verifying their format. Attackers can supply a crafted pipeline or classifier model file that, when validated or run in Classifiers mode, executes arbitrary Python code as the loading user.

- [https://github.com/jennofrie/CVE-2026-160846](https://github.com/jennofrie/CVE-2026-160846) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160846.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160846.svg)


## CVE-2026-160845
 kafe2 through 2.11.0 contains an unsafe deserialization vulnerability in kafe2/config/__init__.py that loads kafe2.yaml and kafe2.yml from the working directory using an unsafe yaml.Loader subclass. Attackers can place a crafted kafe2.yml with python/object/apply tags in a shared project or extracted archive to execute Python code when users import kafe2 or run kafe2go.

- [https://github.com/jennofrie/CVE-2026-160845](https://github.com/jennofrie/CVE-2026-160845) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160845.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160845.svg)


## CVE-2026-160839
 madong-admin through 5.1.6 contains a missing authorization vulnerability in ConfigController::getByGroup() that allows unauthenticated attackers to read stored sys_config entries by supplying arbitrary group codes. Attackers can send GET requests to the adminapi system config group endpoint to retrieve third-party login app secrets, payment settings, and object storage credentials.

- [https://github.com/jennofrie/CVE-2026-160839](https://github.com/jennofrie/CVE-2026-160839) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160839.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160839.svg)


## CVE-2026-160838
 madong-admin-saas through 5.2.1 contains a missing authorization vulnerability in MenuController::delete() that allows authenticated admin users to delete menus without the system:menu:delete permission. Attackers can send DELETE requests to /adminapi/system/menu/{id}, bypassing PermissionMiddleware checks, to remove any menu, its child menus, and associated role_menu grants.

- [https://github.com/jennofrie/CVE-2026-160838](https://github.com/jennofrie/CVE-2026-160838) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160838.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160838.svg)


## CVE-2026-160620
 PaperCut MF/NG determines a user's access rights from a normalized form of their username rather than from the authenticated account. This allows an attacker to register a user, whose name normalizes to that of an administrator.

- [https://github.com/foxcornlab/papercut-scanner](https://github.com/foxcornlab/papercut-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/papercut-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/papercut-scanner.svg)


## CVE-2026-160619
This allows an unauthenticated attacker with network access and the ability to write a crafted file into a sensitive location to execute arbitrary code with the privileges of the application server.

- [https://github.com/foxcornlab/papercut-scanner](https://github.com/foxcornlab/papercut-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/papercut-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/papercut-scanner.svg)


## CVE-2026-160591
 Vim is an open source, command line text editor. Prior to 9.2.1608, a key code (t_xx or a key name) can be set from a modeline or in the sandbox, even with 'modelinestrict', so a crafted file can turn the responses the terminal sends by itself into key presses and execute commands when the file is opened.

- [https://github.com/Quaerendir/cve-2026-160591-vim-audit](https://github.com/Quaerendir/cve-2026-160591-vim-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-160591-vim-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-160591-vim-audit.svg)


## CVE-2026-160561
 iot-master 0.7.0 contains a missing authentication vulnerability in the fileUpload handler in apis/file.go that allows unauthenticated attackers to upload files via POST /api/upload. Attackers can store files of any type and size, served back through /api/download, to host malicious HTML with script on the application origin or exhaust disk space.

- [https://github.com/jennofrie/CVE-2026-160561](https://github.com/jennofrie/CVE-2026-160561) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160561.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160561.svg)


## CVE-2026-160560
 iot-master 0.7.0 contains a missing authorization vulnerability in the userPassword handler that allows authenticated low-privilege users to reset any account's password via POST /api/password/:id. Attackers can supply an administrator's id with a new password to replace the stored credential, then log in as admin to take over the platform.

- [https://github.com/jennofrie/CVE-2026-160560](https://github.com/jennofrie/CVE-2026-160560) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160560.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160560.svg)


## CVE-2026-160559
 OSHMI through 6.32 contains an sql injection vulnerability in htdocs/tagfind.php that allows unauthenticated attackers to inject SQL through the q parameter. Attackers can use tabs as whitespace to bypass space replacement and read arbitrary data from the dumpdb.sl3 SQLite database via a boolean-based blind oracle.

- [https://github.com/jennofrie/CVE-2026-160559](https://github.com/jennofrie/CVE-2026-160559) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160559.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160559.svg)


## CVE-2026-160558
 OSHMI through 6.32 contains a validate-before-canonicalize flaw in htdocs/proxy.php that allows unauthenticated attackers to read local files by double-encoding the URL parameter. Attackers can send a double-encoded file: URL that bypasses the scheme check and is passed to curl, returning contents of files readable by the web server.

- [https://github.com/jennofrie/CVE-2026-160558](https://github.com/jennofrie/CVE-2026-160558) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160558.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160558.svg)


## CVE-2026-160557
 PyScada through 0.8.3 contains a missing authorization vulnerability in the form_write_property2 view that allows authenticated low-privilege users to modify restricted VariableProperty values. Attackers can submit a variable_property id or name and value to bypass group permission checks and overwrite values used in VariableLimit alarm evaluation.

- [https://github.com/jennofrie/CVE-2026-160557](https://github.com/jennofrie/CVE-2026-160557) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160557.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160557.svg)


## CVE-2026-160556
 omxremote through 0.2.0 contains a path traversal vulnerability in httpRemoveFile() that allows unauthenticated attackers to delete files outside the media directory by injecting ../ sequences. Attackers can send a POST request to /remove with a crafted file parameter passed to os.RemoveAll() to recursively delete files and directories writable by the process.

- [https://github.com/jennofrie/CVE-2026-160556](https://github.com/jennofrie/CVE-2026-160556) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160556.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160556.svg)


## CVE-2026-160555
 brook-web through 1.1 contains an OS command injection vulnerability in the AddPort resource that allows unauthenticated attackers to execute commands via /api/addport. Attackers can inject shell metacharacters into the username or password parameter, which start_service() concatenates into os.system() calls, executing commands as the brook-web process.

- [https://github.com/jennofrie/CVE-2026-160555](https://github.com/jennofrie/CVE-2026-160555) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160555.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160555.svg)


## CVE-2026-160554
 ZanborPanel through 2.5 contains an sql injection vulnerability in api/callback_zarinpal.php that allows unauthenticated attackers to inject SQL via the code GET parameter. Attackers can request the callback with crafted code, price and from_id parameters to read database contents, including user records and payment gateway settings.

- [https://github.com/jennofrie/CVE-2026-160554](https://github.com/jennofrie/CVE-2026-160554) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160554.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160554.svg)


## CVE-2026-160553
 Gossa through 1.1.2 contains an improper path equivalence resolution vulnerability in enforcePath() that allows unauthenticated attackers to bypass hidden-file restrictions by omitting the leading slash in /rpc paths. Attackers can use the mv call to rename hidden files like .env or .ssh/id_rsa to visible names for download, or delete them via rm.

- [https://github.com/jennofrie/CVE-2026-160553](https://github.com/jennofrie/CVE-2026-160553) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160553.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160553.svg)


## CVE-2026-160552
 canSnippet through 2.0.0 contains an sql injection vulnerability in tags.php that allows unauthenticated attackers to manipulate queries via the tag GET parameter. Attackers can inject SQL into the unsanitized LIKE clause executed with SQLite3::query() to read database contents, including user accounts and private snippets.

- [https://github.com/jennofrie/CVE-2026-160552](https://github.com/jennofrie/CVE-2026-160552) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160552.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160552.svg)


## CVE-2026-160551
 SadFile through 2.0 contains an execution after redirect vulnerability in islogin() in function/function.php that allows unauthenticated attackers to bypass authentication because execution continues after redirecting. Attackers can send requests to function/api.php and function/postshare.php to read storage access and secret keys via getPolicyInfo, change the administrator password, rename files, delete storage policies, and create shares.

- [https://github.com/jennofrie/CVE-2026-160551](https://github.com/jennofrie/CVE-2026-160551) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160551.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160551.svg)


## CVE-2026-160446
 L-Shop 1.0.0-beta2 contains an insufficient verification of data authenticity vulnerability that allows unauthenticated attackers to forge payment callbacks via /payment/result/{payer}. Attackers can compute a valid Robokassa SignatureValue using the default empty validation_password to mark pending purchases as paid without payment.

- [https://github.com/jennofrie/CVE-2026-160446](https://github.com/jennofrie/CVE-2026-160446) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160446.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160446.svg)


## CVE-2026-160445
 Mouthful 1.1.1 through 1.2.0 contains an authentication bypass vulnerability in Router.Login() that ignores the disablePasswordLogin setting on OAuth-only instances. Unauthenticated attackers can send an empty or sample password to POST /v1/admin/login to obtain an administrator session and read, publish, edit, or delete comments.

- [https://github.com/jennofrie/CVE-2026-160445](https://github.com/jennofrie/CVE-2026-160445) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160445.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160445.svg)


## CVE-2026-160237
 PwnDrop through 1.0.1 contains a missing authorization vulnerability in Server.ServeHTTP() that routes requests with a Translate: f header or WebDAV User-Agent to the WebDAV handler without the secret cookie check. Unauthenticated attackers who know a hosted file's download URL can send a WebDAV PUT request that opens the payload with O_TRUNC, truncating it to zero bytes for later downloads.

- [https://github.com/jennofrie/CVE-2026-160237](https://github.com/jennofrie/CVE-2026-160237) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160237.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160237.svg)


## CVE-2026-160219
 ScadaBR through 1.2.0 contains a server-side request forgery vulnerability that allows any authenticated user to make the server issue HTTP GET requests by supplying a url to testHttpRetrieverValueParams() or testHttpRetrieverTimeParams() in DataSourceEditDwr. Non-admin users without data source permissions can target loopback, internal network, or cloud metadata addresses and read response content through the regex capture group returned by testHttpRetrieverValueParams().

- [https://github.com/jennofrie/CVE-2026-160219](https://github.com/jennofrie/CVE-2026-160219) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-160219.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-160219.svg)


## CVE-2026-159421
 Convex Auth 0.0.25 before 0.0.98 contains an improper restriction of excessive authentication attempts in verifyCodeAndSignInImpl() and verifyCodeOnly() that allows unauthenticated attackers to bypass sign-in rate limits. Attackers can submit sign-in requests carrying only a code param to brute-force short OTP, email verification, or password reset codes and sign in as the matched user.

- [https://github.com/jennofrie/CVE-2026-159421](https://github.com/jennofrie/CVE-2026-159421) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-159421.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-159421.svg)


## CVE-2026-159420
 Convex Auth before 0.0.100 contains an improper restriction of excessive authentication attempts in verifyCodeAndSignInImpl() that keys failed-attempt limits on the client-supplied email param. Unauthenticated attackers can submit trimmed or case-varied email variants, each with separate counters, to brute-force emailed verify or reset codes and sign in as the user.

- [https://github.com/jennofrie/CVE-2026-159420](https://github.com/jennofrie/CVE-2026-159420) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-159420.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-159420.svg)


## CVE-2026-159417
 Convex Auth before 0.0.99 contains an improper authentication vulnerability in createVerificationCodeImpl() that lets unauthenticated attackers take over accounts by supplying an email parameter to phone providers. Attackers can submit a victim's email alongside their own phone number to sign in as the victim, or mark arbitrary phone numbers as verified on their own account.

- [https://github.com/jennofrie/CVE-2026-159417](https://github.com/jennofrie/CVE-2026-159417) :  ![starts](https://img.shields.io/github/stars/jennofrie/CVE-2026-159417.svg) ![forks](https://img.shields.io/github/forks/jennofrie/CVE-2026-159417.svg)


## CVE-2026-158040
To remediate this issue, users should upgrade to version 0.39.0 or later. In 0.39.0 and later, classes bundled in a model package are loaded only when DJL_LOAD_BUNDLED_CLASSES or -Dai.djl.load_bundled_classes is set, which should be enabled only for models from trusted sources.

- [https://github.com/xnamishx/djl-serving-customoplibrary-rce](https://github.com/xnamishx/djl-serving-customoplibrary-rce) :  ![starts](https://img.shields.io/github/stars/xnamishx/djl-serving-customoplibrary-rce.svg) ![forks](https://img.shields.io/github/forks/xnamishx/djl-serving-customoplibrary-rce.svg)


## CVE-2026-157642
Heavily based on patch by Ryosuke Iwahashi.

- [https://github.com/Quaerendir/cve-2026-157642-bunkerbuster-audit](https://github.com/Quaerendir/cve-2026-157642-bunkerbuster-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-157642-bunkerbuster-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-157642-bunkerbuster-audit.svg)


## CVE-2026-154827
 Monoscope before 0.6.32 contains an SQL injection vulnerability in the unauthenticated GET /chart_data_shot endpoint that allows remote attackers to run arbitrary SQL via the query_sql parameter. Attackers can supply crafted SQL that executes unparameterized without project_id scoping to read logs, spans, metrics, and other data of every tenant.

- [https://github.com/CrashizVok/CVE-2026-154827](https://github.com/CrashizVok/CVE-2026-154827) :  ![starts](https://img.shields.io/github/stars/CrashizVok/CVE-2026-154827.svg) ![forks](https://img.shields.io/github/forks/CrashizVok/CVE-2026-154827.svg)


## CVE-2026-149118
Users are recommended to upgrade to version 5.19.13 or 6.4.1, which fixes the issue.

- [https://github.com/Catherines77/ActiveMQ-EXPtools](https://github.com/Catherines77/ActiveMQ-EXPtools) :  ![starts](https://img.shields.io/github/stars/Catherines77/ActiveMQ-EXPtools.svg) ![forks](https://img.shields.io/github/forks/Catherines77/ActiveMQ-EXPtools.svg)


## CVE-2026-145930
Tsalolikhin independently reported it before and are credited below.

- [https://github.com/FatBrother1/CVE-2026-145930-f171](https://github.com/FatBrother1/CVE-2026-145930-f171) :  ![starts](https://img.shields.io/github/stars/FatBrother1/CVE-2026-145930-f171.svg) ![forks](https://img.shields.io/github/forks/FatBrother1/CVE-2026-145930-f171.svg)


## CVE-2026-143222
unix_peek_fpl(), let's simply remove the broken short-circuit.

- [https://github.com/AwesomeHyper/CVE-2026-143222](https://github.com/AwesomeHyper/CVE-2026-143222) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-143222.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-143222.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/mingyu0401/CVE-2026-143204-PCLM50](https://github.com/mingyu0401/CVE-2026-143204-PCLM50) :  ![starts](https://img.shields.io/github/stars/mingyu0401/CVE-2026-143204-PCLM50.svg) ![forks](https://img.shields.io/github/forks/mingyu0401/CVE-2026-143204-PCLM50.svg)
- [https://github.com/Patrick-9936/uar419](https://github.com/Patrick-9936/uar419) :  ![starts](https://img.shields.io/github/stars/Patrick-9936/uar419.svg) ![forks](https://img.shields.io/github/forks/Patrick-9936/uar419.svg)
- [https://github.com/Patrick-9936/pclm-cph](https://github.com/Patrick-9936/pclm-cph) :  ![starts](https://img.shields.io/github/stars/Patrick-9936/pclm-cph.svg) ![forks](https://img.shields.io/github/forks/Patrick-9936/pclm-cph.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/lubansec/CVE-2026-142748_CVE-2026-105519_GUI](https://github.com/lubansec/CVE-2026-142748_CVE-2026-105519_GUI) :  ![starts](https://img.shields.io/github/stars/lubansec/CVE-2026-142748_CVE-2026-105519_GUI.svg) ![forks](https://img.shields.io/github/forks/lubansec/CVE-2026-142748_CVE-2026-105519_GUI.svg)
- [https://github.com/iceberg-deep/nemesiis-callback-poc](https://github.com/iceberg-deep/nemesiis-callback-poc) :  ![starts](https://img.shields.io/github/stars/iceberg-deep/nemesiis-callback-poc.svg) ![forks](https://img.shields.io/github/forks/iceberg-deep/nemesiis-callback-poc.svg)
- [https://github.com/gncnpk/nemesiis-honeypot](https://github.com/gncnpk/nemesiis-honeypot) :  ![starts](https://img.shields.io/github/stars/gncnpk/nemesiis-honeypot.svg) ![forks](https://img.shields.io/github/forks/gncnpk/nemesiis-honeypot.svg)
- [https://github.com/Tunc34/nemesiis-check](https://github.com/Tunc34/nemesiis-check) :  ![starts](https://img.shields.io/github/stars/Tunc34/nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/Tunc34/nemesiis-check.svg)


## CVE-2026-142383
 An improper limitation of a pathname to a restricted directory ('path traversal') vulnerability in Fortinet FortiWeb 8.0.2 through 8.0.5, FortiWeb 7.6.5 through 7.6.9, FortiWeb 7.4.10 through 7.4.13, FortiWeb 7.2.12 may allow a remote unauthenticated attacker to bypass the authentication and execute any requests as an administrator.

- [https://github.com/Christbowel/fortiweb2admin](https://github.com/Christbowel/fortiweb2admin) :  ![starts](https://img.shields.io/github/stars/Christbowel/fortiweb2admin.svg) ![forks](https://img.shields.io/github/forks/Christbowel/fortiweb2admin.svg)


## CVE-2026-141600
 CyberPanel 2.4.2 before 3.0.12 contains an OS command injection vulnerability in the AI Scanner worker file API in aiScanner/api.py that allows holders of a scan file-access token or scanner API key to execute shell commands. Attackers can supply a path containing double quotes and command substitution to the list, content, or file handlers, bypassing secure_path_check and running commands as the website's Linux user.

- [https://github.com/shalithamadhuwantha/CVE-2026-141600](https://github.com/shalithamadhuwantha/CVE-2026-141600) :  ![starts](https://img.shields.io/github/stars/shalithamadhuwantha/CVE-2026-141600.svg) ![forks](https://img.shields.io/github/forks/shalithamadhuwantha/CVE-2026-141600.svg)


## CVE-2026-139968
 Movable Type contains a code injection vulnerability, which may allow a remote unauthenticated attacker to execute arbitrary Perl code.

- [https://github.com/Christbowel/movabletype2shell](https://github.com/Christbowel/movabletype2shell) :  ![starts](https://img.shields.io/github/stars/Christbowel/movabletype2shell.svg) ![forks](https://img.shields.io/github/forks/Christbowel/movabletype2shell.svg)


## CVE-2026-127507
 Vulnerability in the XML Database component of Oracle Database Server.  Supported versions that are affected are 19.3-19.32,   21.3-21.24 and   23.4.0-23.26.3. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTPS to compromise XML Database.  Successful attacks of this vulnerability can result in takeover of XML Database. CVSS 3.1 Base Score 9.8 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening](https://github.com/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening) :  ![starts](https://img.shields.io/github/stars/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening.svg) ![forks](https://img.shields.io/github/forks/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening.svg)


## CVE-2026-127506
 Vulnerability in the Oracle Text component of Oracle Database Server.  Supported versions that are affected are 19.3-19.33,   21.3-21.24 and   23.4.0-23.26.4. Easily exploitable vulnerability allows low privileged attacker having Create Session privilege with network access via Oracle Net to compromise Oracle Text.  While the vulnerability is in Oracle Text, attacks may significantly impact additional products (scope change).  Successful attacks of this vulnerability can result in takeover of Oracle Text. CVSS 3.1 Base Score 9.9 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H).

- [https://github.com/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening](https://github.com/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening) :  ![starts](https://img.shields.io/github/stars/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening.svg) ![forks](https://img.shields.io/github/forks/arrowv14342492abdoul-ship-it/syzygy-oracle-hardening.svg)


## CVE-2026-127227
 A flaw was found in Keycloak. When completing an identity provider broker login flow, Keycloak records that the flow was finished in the authentication session without tracking which user completed it. A remote attacker with a valid brokered account can manipulate the active user in the session to bypass authentication, allowing them to log in as any local user—including realm administrators—without requiring the victim's password or multi-factor authentication (MFA).

- [https://github.com/majinet/CVE-2026-127227](https://github.com/majinet/CVE-2026-127227) :  ![starts](https://img.shields.io/github/stars/majinet/CVE-2026-127227.svg) ![forks](https://img.shields.io/github/forks/majinet/CVE-2026-127227.svg)


## CVE-2026-125615
 Movable Type and PowerCMS contain an OS command injection vulnerability. If a remote unauthenticated attacker sends a specially crafted request to mt-wizard.cgi, an arbitrary OS command may be executed.

- [https://github.com/Christbowel/movabletype2shell](https://github.com/Christbowel/movabletype2shell) :  ![starts](https://img.shields.io/github/stars/Christbowel/movabletype2shell.svg) ![forks](https://img.shields.io/github/forks/Christbowel/movabletype2shell.svg)


## CVE-2026-120029
The write path copies attacker-controlled data past the end of the user-supplied buffer, which the attacker can place at the edge of its memory domain. This corrupts kernel or other-domain memory and can lead to privilege escalation out of the userspace sandbox. The read path copies memory beyond the buffer into the caller's buffer, disclosing kernel memory. The fix rejects buffer_size values above RING_BUFFER_MAX_SIZE in the verifier.

- [https://github.com/superslop/CVE-2026-120029](https://github.com/superslop/CVE-2026-120029) :  ![starts](https://img.shields.io/github/stars/superslop/CVE-2026-120029.svg) ![forks](https://img.shields.io/github/forks/superslop/CVE-2026-120029.svg)


## CVE-2026-114015
 A certificate validation issue was addressed with improved certificate validation. This issue is fixed in HomePod Software Version 27.3.1, HomeView Software Version 27.3.1, Safari 27.3.1, iOS 18.7.13 and iPadOS 18.7.13, iOS 27.3.1 and iPadOS 27.3.1, iPadOS 17.7.12, iPadOS 26.7.5, macOS Golden Gate 27.3.1, macOS Sequoia 15.8.5, macOS Sonoma 14.8.10, macOS Tahoe 26.7.5, tvOS 27.3.1, visionOS 27.3.1, watchOS 26.6.2, watchOS 27.3.1. An attacker in a privileged network position may be able to intercept network traffic.

- [https://github.com/xiki45/loon-cve114015-mitm](https://github.com/xiki45/loon-cve114015-mitm) :  ![starts](https://img.shields.io/github/stars/xiki45/loon-cve114015-mitm.svg) ![forks](https://img.shields.io/github/forks/xiki45/loon-cve114015-mitm.svg)


## CVE-2026-113929
 A logic issue was addressed with improved checks. This issue is fixed in macOS Golden Gate 27.3, macOS Sequoia 15.8.4, macOS Tahoe 26.7.4. An app may be able to gain root privileges.

- [https://github.com/dragonkeep/CVE-2026-113929](https://github.com/dragonkeep/CVE-2026-113929) :  ![starts](https://img.shields.io/github/stars/dragonkeep/CVE-2026-113929.svg) ![forks](https://img.shields.io/github/forks/dragonkeep/CVE-2026-113929.svg)


## CVE-2026-111182
Unfixed in upstream orjson as of 3.13.0. We are not aware of evidence of exploitation in the wild.

- [https://github.com/Kirill89/orjson-cve-2026-111182-lab](https://github.com/Kirill89/orjson-cve-2026-111182-lab) :  ![starts](https://img.shields.io/github/stars/Kirill89/orjson-cve-2026-111182-lab.svg) ![forks](https://img.shields.io/github/forks/Kirill89/orjson-cve-2026-111182-lab.svg)


## CVE-2026-109618
 PHP uses longjmp() for out-of-memory (OOM) errors to exit the current context and abort handling of the request. Some contexts may not properly account for this scenario and leave request memory in an uninitialized state before performing an allocation. The subsequent request cleanup procedure may read or branch on this memory. Multiple OOM strategies can consistently trigger this condition and lead to remote code execution (RCE).

- [https://github.com/akamor2800/php-5.4-cve-2026-php2shell-patch](https://github.com/akamor2800/php-5.4-cve-2026-php2shell-patch) :  ![starts](https://img.shields.io/github/stars/akamor2800/php-5.4-cve-2026-php2shell-patch.svg) ![forks](https://img.shields.io/github/forks/akamor2800/php-5.4-cve-2026-php2shell-patch.svg)


## CVE-2026-99490
   the latter remains a pre-existing issue).

- [https://github.com/AnisJiang/Shark-Neo](https://github.com/AnisJiang/Shark-Neo) :  ![starts](https://img.shields.io/github/stars/AnisJiang/Shark-Neo.svg) ![forks](https://img.shields.io/github/forks/AnisJiang/Shark-Neo.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/OswaldBrown/Root-OnePlusAce5Racing-Edition-Using-CVE-2026-98260](https://github.com/OswaldBrown/Root-OnePlusAce5Racing-Edition-Using-CVE-2026-98260) :  ![starts](https://img.shields.io/github/stars/OswaldBrown/Root-OnePlusAce5Racing-Edition-Using-CVE-2026-98260.svg) ![forks](https://img.shields.io/github/forks/OswaldBrown/Root-OnePlusAce5Racing-Edition-Using-CVE-2026-98260.svg)


## CVE-2026-97935
path has to drop the reference that the clock block now takes first.

- [https://github.com/FatBrother1/CVE-2026-97935-f171](https://github.com/FatBrother1/CVE-2026-97935-f171) :  ![starts](https://img.shields.io/github/stars/FatBrother1/CVE-2026-97935-f171.svg) ![forks](https://img.shields.io/github/forks/FatBrother1/CVE-2026-97935-f171.svg)
- [https://github.com/lingchunxu/vivo-anti-root-doc](https://github.com/lingchunxu/vivo-anti-root-doc) :  ![starts](https://img.shields.io/github/stars/lingchunxu/vivo-anti-root-doc.svg) ![forks](https://img.shields.io/github/forks/lingchunxu/vivo-anti-root-doc.svg)


## CVE-2026-94182
 A weak authentication vulnerability exists in PaperCut NG/MF’s XML-RPC system. Under some circumstances an attacker can obtain a valid token which may then be used to abuse restricted functionality.

- [https://github.com/foxcornlab/papercut-scanner](https://github.com/foxcornlab/papercut-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/papercut-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/papercut-scanner.svg)


## CVE-2026-91115
 Silverstripe Framework is a PHP framework which powers the Silverstripe CMS. From 6.0.0 until 6.2.13, the writer option of i18nTextCollectorTask is passed to the dependency injector without validating that it names an allowed writer implementation. A crafted dev task URL can therefore instantiate arbitrary objects with attacker-controlled constructor arguments and execute code on the server. An administrator can be induced to run the task by following a link because the nested task did not require confirmation, and a site in dev mode exposes the path without authentication. CMS 5 is not affected. This issue is fixed in version 6.2.13.

- [https://github.com/clare8151214/cve-2026-91115-lab](https://github.com/clare8151214/cve-2026-91115-lab) :  ![starts](https://img.shields.io/github/stars/clare8151214/cve-2026-91115-lab.svg) ![forks](https://img.shields.io/github/forks/clare8151214/cve-2026-91115-lab.svg)


## CVE-2026-89026
 The Issabel Framework, the web framework supporting Issabel PBX software, before commit b97dbaf contains a hard-coded HS256 JWT signing key in the pbxapi index.php file that is identical across every installation, allowing unauthenticated remote attackers to forge valid bearer tokens. Attackers can use the forged token to call the manager originate endpoint with the System application parameter, causing Asterisk to execute arbitrary OS commands as the Asterisk user. Exploitation evidence was first observed by the Shadowserver Foundation on 2026-09-09.

- [https://github.com/engr-shahriar/Issabel-CVE-2026-89026-Inspect-and-Protect](https://github.com/engr-shahriar/Issabel-CVE-2026-89026-Inspect-and-Protect) :  ![starts](https://img.shields.io/github/stars/engr-shahriar/Issabel-CVE-2026-89026-Inspect-and-Protect.svg) ![forks](https://img.shields.io/github/forks/engr-shahriar/Issabel-CVE-2026-89026-Inspect-and-Protect.svg)


## CVE-2026-82505
 MediaCMS 7.7.0 through 9.10.3 contains an incorrect authorization vulnerability in the course_cleanup action of the bulk media actions endpoint (/api/v1/media/user/bulk_actions) that allows an authenticated user with the contributor role in an RBAC category to delete or detach content owned by other users. MediaBulkUserActions.post() dispatches course_cleanup before applying the ownership filter that scopes other bulk actions to the caller's own media, and _handle_course_cleanup() checks only category-level contributor access before operating on every media item in the category. When RBAC is enabled, a contributor can send a single request that hard-deletes all comments on other users' media in the category, removes the media permission records their owners granted, and detaches every media item from the category, revoking access for the category's members.

- [https://github.com/zombieli21/CVE-2026-82505-MediaCMS](https://github.com/zombieli21/CVE-2026-82505-MediaCMS) :  ![starts](https://img.shields.io/github/stars/zombieli21/CVE-2026-82505-MediaCMS.svg) ![forks](https://img.shields.io/github/forks/zombieli21/CVE-2026-82505-MediaCMS.svg)


## CVE-2026-80326
 Improper Preservation of Permissions vulnerability in PingIDM allows a lower privileged user to bypass field-level access controls through managed object copying. This could allow a user to obtain elevated privileges or gain unauthorized control over the application.

- [https://github.com/mayur-esh/PingIDM](https://github.com/mayur-esh/PingIDM) :  ![starts](https://img.shields.io/github/stars/mayur-esh/PingIDM.svg) ![forks](https://img.shields.io/github/forks/mayur-esh/PingIDM.svg)


## CVE-2026-80325
 Incorrect Permission Assignment for Critical Resource vulnerability in PingIDM allows an authenticated user to use policy object validation to execute arbitrary scripts on the IDM server. This could allow a user to gain unauthorized control over the application. New installations of versions 8.1.2, 8.0.3, and 7.5.4 are unaffected by default, but upgrading to one of these versions requires a configuration update.

- [https://github.com/mayur-esh/PingIDM](https://github.com/mayur-esh/PingIDM) :  ![starts](https://img.shields.io/github/stars/mayur-esh/PingIDM.svg) ![forks](https://img.shields.io/github/forks/mayur-esh/PingIDM.svg)


## CVE-2026-64638
Discovered and responsibly disclosed by [the team at pwn.ai](https://pwn.ai/).

- [https://github.com/MR-LeonardoGomes/XSS2Shell-CVE-2026-64638](https://github.com/MR-LeonardoGomes/XSS2Shell-CVE-2026-64638) :  ![starts](https://img.shields.io/github/stars/MR-LeonardoGomes/XSS2Shell-CVE-2026-64638.svg) ![forks](https://img.shields.io/github/forks/MR-LeonardoGomes/XSS2Shell-CVE-2026-64638.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/nanguaxian-mooncake/GhostLock](https://github.com/nanguaxian-mooncake/GhostLock) :  ![starts](https://img.shields.io/github/stars/nanguaxian-mooncake/GhostLock.svg) ![forks](https://img.shields.io/github/forks/nanguaxian-mooncake/GhostLock.svg)


## CVE-2026-25302
 Cryptographic Issue when processing non-ELF partitions, authentication and signature checks are bypassed, allowing unsigned or corrupted images to be mounted and processed.

- [https://github.com/InformatiquePro/Unlock_Samsung](https://github.com/InformatiquePro/Unlock_Samsung) :  ![starts](https://img.shields.io/github/stars/InformatiquePro/Unlock_Samsung.svg) ![forks](https://img.shields.io/github/forks/InformatiquePro/Unlock_Samsung.svg)
- [https://github.com/console-ramoops/m55s-unlock-research](https://github.com/console-ramoops/m55s-unlock-research) :  ![starts](https://img.shields.io/github/stars/console-ramoops/m55s-unlock-research.svg) ![forks](https://img.shields.io/github/forks/console-ramoops/m55s-unlock-research.svg)


## CVE-2026-21858
 n8n is an open source workflow automation platform. Versions starting with 1.65.0 and below 1.121.0 enable an attacker to access files on the underlying server through execution of certain form-based workflows. A vulnerable workflow could grant access to an unauthenticated remote attacker, resulting in exposure of sensitive information stored on the system and may enable further compromise depending on deployment configuration and workflow usage. This issue is fixed in version 1.121.0.

- [https://github.com/b4nnt/Research-CVE-2026-21858](https://github.com/b4nnt/Research-CVE-2026-21858) :  ![starts](https://img.shields.io/github/stars/b4nnt/Research-CVE-2026-21858.svg) ![forks](https://img.shields.io/github/forks/b4nnt/Research-CVE-2026-21858.svg)


## CVE-2026-18768
 A local low privileged attacker can access arbitrary physical memory or define its mapping via TcRouter.sys because of exposed IOCTL function calls resulting in a full compromise of the affected devices.

- [https://github.com/sethshultz/tcrouter-cve-2026-18768-analysis](https://github.com/sethshultz/tcrouter-cve-2026-18768-analysis) :  ![starts](https://img.shields.io/github/stars/sethshultz/tcrouter-cve-2026-18768-analysis.svg) ![forks](https://img.shields.io/github/forks/sethshultz/tcrouter-cve-2026-18768-analysis.svg)


## CVE-2026-16212
 A vulnerability was identified in awesto django-shop up to 1.2.4. Affected is an unknown function of the file shop/models/inventory.py of the component Purchase Stock Handler. The manipulation leads to race condition. The attack is possible to be carried out remotely. The attack is considered to have high complexity. The exploitability is told to be difficult. The exploit is publicly available and might be used. The project was informed of the problem early through an issue report but has not responded yet.

- [https://github.com/yerodin/CVE-2026-162129](https://github.com/yerodin/CVE-2026-162129) :  ![starts](https://img.shields.io/github/stars/yerodin/CVE-2026-162129.svg) ![forks](https://img.shields.io/github/forks/yerodin/CVE-2026-162129.svg)


## CVE-2026-16158
 Impact: @fastify/reply-from versions from 8.3.1 up to but not including 12.6.4 build the internal URL cache key by concatenating the destination and source path without a delimiter. Different destination and source pairs can therefore produce the same key while resolving to different upstream URLs. When getUpstream selects an upstream from request data, a URL cached for one upstream can be reused for a request intended for another upstream, causing cross-upstream data access and modification. The default configuration is affected. Setting disableCache to true prevents the behavior. Patches: upgrade to @fastify/reply-from 12.6.4. Workarounds: pass disableCache: true when registering the plugin.

- [https://github.com/xiaobai718-ab/CVE-2026-161581](https://github.com/xiaobai718-ab/CVE-2026-161581) :  ![starts](https://img.shields.io/github/stars/xiaobai718-ab/CVE-2026-161581.svg) ![forks](https://img.shields.io/github/forks/xiaobai718-ab/CVE-2026-161581.svg)


## CVE-2026-15401
 The VikBooking Hotel Booking Engine & PMS plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'vbfX' parameter in all versions up to, and including, 1.8.13 due to insufficient input sanitization and output escaping. This makes it possible for unauthenticated attackers to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page. The vbfX custom-field value is stored via the public-facing saveorder task, which has no capability or authentication check enforced by default, enabling fully unauthenticated submission of malicious payloads.

- [https://github.com/roman-sv-sec/CVE-2026-154017](https://github.com/roman-sv-sec/CVE-2026-154017) :  ![starts](https://img.shields.io/github/stars/roman-sv-sec/CVE-2026-154017.svg) ![forks](https://img.shields.io/github/forks/roman-sv-sec/CVE-2026-154017.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/donturimon/GhostLock-CVE-2026-43499-Mate-40-Pro-NOH-NX9](https://github.com/donturimon/GhostLock-CVE-2026-43499-Mate-40-Pro-NOH-NX9) :  ![starts](https://img.shields.io/github/stars/donturimon/GhostLock-CVE-2026-43499-Mate-40-Pro-NOH-NX9.svg) ![forks](https://img.shields.io/github/forks/donturimon/GhostLock-CVE-2026-43499-Mate-40-Pro-NOH-NX9.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/0xMadhusankha/nemesiis-poc-CVE-2026-142748](https://github.com/0xMadhusankha/nemesiis-poc-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/0xMadhusankha/nemesiis-poc-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/0xMadhusankha/nemesiis-poc-CVE-2026-142748.svg)
- [https://github.com/SAIM28826/NemesIIS-CVE-2026-142748](https://github.com/SAIM28826/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/SAIM28826/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/SAIM28826/NemesIIS-CVE-2026-142748.svg)
- [https://github.com/raikoit/CVE-2026-142748-nemesiis-check](https://github.com/raikoit/CVE-2026-142748-nemesiis-check) :  ![starts](https://img.shields.io/github/stars/raikoit/CVE-2026-142748-nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/raikoit/CVE-2026-142748-nemesiis-check.svg)


## CVE-2025-48757
 An insufficient database Row-Level Security policy in Lovable through 2025-04-15 allows remote unauthenticated attackers to read or write to arbitrary database tables of generated sites. NOTE: this is disputed by the Supplier because each individual customer of the Lovable platform accepts a responsibility over protecting the data of their application.

- [https://github.com/tnvippro092/vibeship-check](https://github.com/tnvippro092/vibeship-check) :  ![starts](https://img.shields.io/github/stars/tnvippro092/vibeship-check.svg) ![forks](https://img.shields.io/github/forks/tnvippro092/vibeship-check.svg)


## CVE-2025-20281
This vulnerability is due to insufficient validation of user-supplied input. An attacker could exploit this vulnerability by submitting a crafted API request. A successful exploit could allow the attacker to obtain root privileges on an affected device.

- [https://github.com/mister-utka/CVE-2025-20281-PoC-Reverse-Shell](https://github.com/mister-utka/CVE-2025-20281-PoC-Reverse-Shell) :  ![starts](https://img.shields.io/github/stars/mister-utka/CVE-2025-20281-PoC-Reverse-Shell.svg) ![forks](https://img.shields.io/github/forks/mister-utka/CVE-2025-20281-PoC-Reverse-Shell.svg)


## CVE-2024-3400
Cloud NGFW, Panorama appliances, and Prisma Access are not impacted by this vulnerability.

- [https://github.com/FixMyFox/cve-2024-3400-quiz](https://github.com/FixMyFox/cve-2024-3400-quiz) :  ![starts](https://img.shields.io/github/stars/FixMyFox/cve-2024-3400-quiz.svg) ![forks](https://img.shields.io/github/forks/FixMyFox/cve-2024-3400-quiz.svg)


## CVE-2022-38694
 In BootRom, there is a possible unchecked write address. This could lead to local escalation of privilege with no additional execution privileges needed.

- [https://github.com/avirbeta/rmx3938-unlock](https://github.com/avirbeta/rmx3938-unlock) :  ![starts](https://img.shields.io/github/stars/avirbeta/rmx3938-unlock.svg) ![forks](https://img.shields.io/github/forks/avirbeta/rmx3938-unlock.svg)


## CVE-2021-22204
 Improper neutralization of user data in the DjVu file format in ExifTool versions 7.44 and up allows arbitrary code execution when parsing the malicious image

- [https://github.com/Exript/CVE-2021-22204-Exiftool-Privesc](https://github.com/Exript/CVE-2021-22204-Exiftool-Privesc) :  ![starts](https://img.shields.io/github/stars/Exript/CVE-2021-22204-Exiftool-Privesc.svg) ![forks](https://img.shields.io/github/forks/Exript/CVE-2021-22204-Exiftool-Privesc.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/TheLastVvV/CVE-2021-41773](https://github.com/TheLastVvV/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/TheLastVvV/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/TheLastVvV/CVE-2021-41773.svg)


## CVE-2021-1675
 Windows Print Spooler Remote Code Execution Vulnerability

- [https://github.com/rolodex1987/windows-spooler-mitigation](https://github.com/rolodex1987/windows-spooler-mitigation) :  ![starts](https://img.shields.io/github/stars/rolodex1987/windows-spooler-mitigation.svg) ![forks](https://img.shields.io/github/forks/rolodex1987/windows-spooler-mitigation.svg)


## CVE-2019-8601
 Multiple memory corruption issues were addressed with improved memory handling. This issue is fixed in iOS 12.3, macOS Mojave 10.14.5, tvOS 12.3, watchOS 5.2.1, Safari 12.1.1, iTunes for Windows 12.9.5, iCloud for Windows 7.12. Processing maliciously crafted web content may lead to arbitrary code execution.

- [https://github.com/ziad626/My_Exploit_CVE-2019-8601](https://github.com/ziad626/My_Exploit_CVE-2019-8601) :  ![starts](https://img.shields.io/github/stars/ziad626/My_Exploit_CVE-2019-8601.svg) ![forks](https://img.shields.io/github/forks/ziad626/My_Exploit_CVE-2019-8601.svg)


## CVE-2019-2215
 A use-after-free in binder.c allows an elevation of privilege from an application to the Linux Kernel. No user interaction is required to exploit this vulnerability, however exploitation does require either the installation of a malicious local application or a separate vulnerability in a network facing application.Product: AndroidAndroid ID: A-141720095

- [https://github.com/KanameRana0222/xperia-xzs-cve-2019-2215-temproot](https://github.com/KanameRana0222/xperia-xzs-cve-2019-2215-temproot) :  ![starts](https://img.shields.io/github/stars/KanameRana0222/xperia-xzs-cve-2019-2215-temproot.svg) ![forks](https://img.shields.io/github/forks/KanameRana0222/xperia-xzs-cve-2019-2215-temproot.svg)
- [https://github.com/KanameRana0222/xperia-xzs-oneclick-temproot-apk](https://github.com/KanameRana0222/xperia-xzs-oneclick-temproot-apk) :  ![starts](https://img.shields.io/github/stars/KanameRana0222/xperia-xzs-oneclick-temproot-apk.svg) ![forks](https://img.shields.io/github/forks/KanameRana0222/xperia-xzs-oneclick-temproot-apk.svg)


## CVE-2019-2026
 In updateAssistMenuItems of Editor.java, there is a possible escape from the Setup Wizard due to a missing permission check. This could lead to local escalation of privilege and FRP bypass with no additional execution privileges needed. User interaction is not needed for exploitation.Product: AndroidVersions: Android-8.0Android ID: A-120866126

- [https://github.com/vinniboy021-blip/PEagle](https://github.com/vinniboy021-blip/PEagle) :  ![starts](https://img.shields.io/github/stars/vinniboy021-blip/PEagle.svg) ![forks](https://img.shields.io/github/forks/vinniboy021-blip/PEagle.svg)


## CVE-2017-9841
 Util/PHP/eval-stdin.php in PHPUnit before 4.8.28 and 5.x before 5.6.3 allows remote attackers to execute arbitrary PHP code via HTTP POST data beginning with a "?php " substring, as demonstrated by an attack on a site with an exposed /vendor folder, i.e., external access to the /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php URI.

- [https://github.com/MR-LeonardoGomes/CVE-2017-9841](https://github.com/MR-LeonardoGomes/CVE-2017-9841) :  ![starts](https://img.shields.io/github/stars/MR-LeonardoGomes/CVE-2017-9841.svg) ![forks](https://img.shields.io/github/forks/MR-LeonardoGomes/CVE-2017-9841.svg)


## CVE-2013-0156
 active_support/core_ext/hash/conversions.rb in Ruby on Rails before 2.3.15, 3.0.x before 3.0.19, 3.1.x before 3.1.10, and 3.2.x before 3.2.11 does not properly restrict casts of string values, which allows remote attackers to conduct object-injection attacks and execute arbitrary code, or cause a denial of service (memory and CPU consumption) involving nested XML entity references, by leveraging Action Pack support for (1) YAML type conversion or (2) Symbol type conversion.

- [https://github.com/peteronyeka/wireshark-traffic-analysis](https://github.com/peteronyeka/wireshark-traffic-analysis) :  ![starts](https://img.shields.io/github/stars/peteronyeka/wireshark-traffic-analysis.svg) ![forks](https://img.shields.io/github/forks/peteronyeka/wireshark-traffic-analysis.svg)

