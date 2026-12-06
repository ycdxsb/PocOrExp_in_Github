# Update 2026-12-06
## CVE-2026-144409
 Vue I18n is the internationalization plugin for Vue.js. From 7.0.0 until 11.4.14 and from 12.0.0-alpha.1 until 12.0.0-alpha.5, locale-indexed merge and setter APIs use attacker-controlled locale names without requiring own properties or rejecting names inherited from Object.prototype. In modern releases, mergeLocaleMessage() can write into Object.prototype through the special double-underscore proto accessor. The related setters can replace the prototype of shared message or format containers through the double-underscore proto accessor, allowing cross-instance or cross-request resource injection. Applications that pass untrusted locale values or locale-keyed resource objects can experience prototype pollution, built-in modification, denial of service, bypassed checks, or stronger gadget-dependent effects. This issue is fixed in versions 11.4.14 and 12.0.0-alpha.5.

- [https://github.com/googlesky/CVE-2026-144409](https://github.com/googlesky/CVE-2026-144409) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-144409.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-144409.svg)


## CVE-2026-142652
 Agenta is an open-source LLMOps platform. Prior to 0.122.5, the full-text content filter accepted by POST /api/spans/query passes a user-supplied search term through api/oss/src/dbs/postgres/tracing/utils.py in _handle_fts_field without parameter binding or escaping, allowing an authenticated user who can view spans in one project to alter a query against the tracing database. The attacker can use blind boolean or timing conditions to read traces and spans from every project and tenant, while the separate database containing users, API keys, and secrets is not reachable through this query. This issue is fixed in version 0.122.5.

- [https://github.com/googlesky/CVE-2026-142652](https://github.com/googlesky/CVE-2026-142652) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-142652.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-142652.svg)


## CVE-2026-142651
 WhoDB is an open source database management tool. From 0.47.0 until 0.134.0, legacy Bearer and Token cookie credentials decode attacker-controlled data into Credentials.IsProfile, allowing an unauthenticated requester to forge profile trust and pass allowAllFiles through the shared GORM connection parser to the MySQL driver. An attacker operating a MySQL server reachable from the WhoDB host can use LOAD DATA LOCAL INFILE handling to receive a chosen file readable by the WhoDB process without an account, session, CSRF token, or user interaction. Exposed files may contain configuration, database credentials, API keys, or other host secrets. This issue is fixed in version 0.134.0.

- [https://github.com/googlesky/CVE-2026-142651](https://github.com/googlesky/CVE-2026-142651) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-142651.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-142651.svg)


## CVE-2026-142610
 Laravel is a web application framework. Prior to 12.74.0 and 13.44.1, The multiple_of validation rule, and the gt, gte, lt and lte rules when they compare against another numeric field, expand numeric input using arbitrary-precision arithmetic without bounding its exponent. A request containing a very small or very large exponent value, such as one in scientific notation, can cause excessive memory and CPU use and may exhaust PHP's memory limit. Applications are affected when these rules are applied to an unbounded numeric field, with no preceding bounding rule such as min, max or between combined with bail. Comparisons against literal numbers, and the min, max, between and size rules, are not affected. This issue is fixed in versions 12.74.0 and 13.44.1.

- [https://github.com/googlesky/CVE-2026-142610](https://github.com/googlesky/CVE-2026-142610) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-142610.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-142610.svg)


## CVE-2026-142596
 Mongoose is a MongoDB object modeling tool designed to work in an asynchronous environment. From 8.5.0 until 8.24.10 and 9.12.2, Mongoose's sanitizeProjection can be bypassed by +path selections, object or array aggregation expressions, nested and parent projections, positional projections, $meta, discriminator-specific exclusions, an own __proto__ key, and projection-cast error paths. Applications that pass attacker-controlled data to select(), find(filter, projection), or the projection option while relying on sanitizeProjection can return fields marked select: false, including password hashes, reset tokens, API keys, and nested secrets. Nested exclusion objects, $elemMatch combined with an exclusion or a cast error, and discriminator filters can also cause ordinary queries that do not enable sanitizeProjection to omit the select: false exclusions that Mongoose normally adds. This issue is fixed in versions 8.24.10 and 9.12.2.

- [https://github.com/googlesky/CVE-2026-142596](https://github.com/googlesky/CVE-2026-142596) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-142596.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-142596.svg)


## CVE-2026-139281
other offset variables in this path.

- [https://github.com/Quaerendir/cve-2026-139281-99362-netfs-audit](https://github.com/Quaerendir/cve-2026-139281-99362-netfs-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-139281-99362-netfs-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-139281-99362-netfs-audit.svg)
- [https://github.com/coboliqcom/cve-2026-139281-ipv6-conntrack-safe-rust](https://github.com/coboliqcom/cve-2026-139281-ipv6-conntrack-safe-rust) :  ![starts](https://img.shields.io/github/stars/coboliqcom/cve-2026-139281-ipv6-conntrack-safe-rust.svg) ![forks](https://img.shields.io/github/forks/coboliqcom/cve-2026-139281-ipv6-conntrack-safe-rust.svg)
- [https://github.com/inputloop/frag6-healer](https://github.com/inputloop/frag6-healer) :  ![starts](https://img.shields.io/github/stars/inputloop/frag6-healer.svg) ![forks](https://img.shields.io/github/forks/inputloop/frag6-healer.svg)
- [https://github.com/techdevfun/fraggate](https://github.com/techdevfun/fraggate) :  ![starts](https://img.shields.io/github/stars/techdevfun/fraggate.svg) ![forks](https://img.shields.io/github/forks/techdevfun/fraggate.svg)


## CVE-2026-137330
 vBulletin before 6.2.2 Patch Level 1, 6.2.3 Patch Level 1 and 6.2.4 Patch Level 1 contains a PHP object injection vulnerability in BBCode attachment settings parsed via the contententry_editor render endpoint. Unauthenticated attackers can send an [ATTACH=CONFIG] tag with a serialized object chain passed to unserialize() to call arbitrary PHP functions and execute operating system commands.

- [https://github.com/evenomn/CVE-2026-137330](https://github.com/evenomn/CVE-2026-137330) :  ![starts](https://img.shields.io/github/stars/evenomn/CVE-2026-137330.svg) ![forks](https://img.shields.io/github/forks/evenomn/CVE-2026-137330.svg)


## CVE-2026-136988
 The Extra Product Options & Add-Ons for WooCommerce plugin for WordPress is vulnerable to Arbitrary File Upload in all versions up to, and including, 7.6.2 via the `upload_file()` function called through the `wc_bookings_calculate_costs` AJAX action. This is due to the plugin's extension and MIME allow-list check existing exclusively inside the `woocommerce_add_to_cart_validation()` callback, which is never triggered when EPO's `adjust_booking_cost()` method calls `tm_add_cart_item_data()` directly — a path that reaches `wp_handle_upload()` with `test_type=false` and `ALLOW_UNFILTERED_UPLOADS` defined as `true`, fully bypassing WordPress core's filetype checks. This makes it possible for unauthenticated attackers to upload files of any extension, including `.php`, to the `wp-content/uploads/extra_product_options/` directory, potentially enabling remote code execution on the server. Exploitation requires WooCommerce Bookings or Easy Booking to be active and at least one bookable product to be configured with an EPO file-upload element.

- [https://github.com/im0xfay/CVE-2026-136988](https://github.com/im0xfay/CVE-2026-136988) :  ![starts](https://img.shields.io/github/stars/im0xfay/CVE-2026-136988.svg) ![forks](https://img.shields.io/github/forks/im0xfay/CVE-2026-136988.svg)


## CVE-2026-133469
 XO (Xen Orchestra) is a solution to visualize, manage, backup and delegate your XCP-ng (or XenServer) infrastructure. Prior to 6.9.2 and 6.10.1, REST cookie parsing turns authenticationToken=j:%7B%7D into {}. REST authentication passes that object to the XO token provider without requiring a string. The token collection treats {} as an unfiltered lookup and returns its first token; the provider authenticates as that token's owner if it is unexpired. The authenticated /rest/v0/users/me/authentication_tokens route then returns reusable login token IDs. This vulnerability is actively exploited in the wild. This vulnerability is fixed in 6.9.2 and 6.10.1.

- [https://github.com/alpha-bet-404/CVE-2026-133469-Exploit](https://github.com/alpha-bet-404/CVE-2026-133469-Exploit) :  ![starts](https://img.shields.io/github/stars/alpha-bet-404/CVE-2026-133469-Exploit.svg) ![forks](https://img.shields.io/github/forks/alpha-bet-404/CVE-2026-133469-Exploit.svg)


## CVE-2026-132092
Django would like to thank Cristian Panaro for reporting this issue.

- [https://github.com/foxcornlab/django-scanner](https://github.com/foxcornlab/django-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/django-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/django-scanner.svg)


## CVE-2026-131914
 Deserialization of untrusted data in double-submit cookie vs. form field validation in Idunno.AntiCsrf versions through 0.9.1 Beta on ASP.NET allows remote unauthenticated attackers to execute code via object injection

- [https://github.com/Hakchandara/CVE-2026-131914-POC](https://github.com/Hakchandara/CVE-2026-131914-POC) :  ![starts](https://img.shields.io/github/stars/Hakchandara/CVE-2026-131914-POC.svg) ![forks](https://img.shields.io/github/forks/Hakchandara/CVE-2026-131914-POC.svg)


## CVE-2026-129496
This issue affects PHP versions before 8.2.36, 8.3.* before 8.3.37, 8.4.* before 8.4.28 and 8.5.* before 8.5.13.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-129289
This issue affects PHP versions before 8.2.36, 8.3.* before 8.3.37, 8.4.* before 8.4.28 and 8.5.* before 8.5.13.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-128064
This issue affects PHP versions before 8.2.36, 8.3.* before 8.3.37, 8.4.* before 8.4.28 and 8.5.* before 8.5.13.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-127148
 The CmpChannelMgr and CmpChannelMgrEmbedded components of the CODESYS Control runtime system performs improper length checking when handling online service packets, resulting in an out-of-bounds write. By sending a specially crafted packet, an unauthenticated remote attacker can exploit this flaw to execute arbitrary code on the affected product.

- [https://github.com/Christbowel/CVE-2026-127148-POC](https://github.com/Christbowel/CVE-2026-127148-POC) :  ![starts](https://img.shields.io/github/stars/Christbowel/CVE-2026-127148-POC.svg) ![forks](https://img.shields.io/github/forks/Christbowel/CVE-2026-127148-POC.svg)
- [https://github.com/achrafzaryouh/CVE-2026-127148](https://github.com/achrafzaryouh/CVE-2026-127148) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-127148.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-127148.svg)


## CVE-2026-126714
This issue affects PHP versions before 8.2.36, 8.3.* before 8.3.37, 8.4.* before 8.4.28 and 8.5.* before 8.5.13.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-126542
 WWBN AVideo 6.5 before 29.8.0 contains an authentication bypass vulnerability that allows unauthenticated attackers to log in as any user via Hybridauth social login display names. Attackers can set their X, Facebook, Yahoo or LinkedIn display name to a victim's username and withhold email, causing login.json.php or oauth2.php to log them in as that account, including administrators, without a password.

- [https://github.com/im0xfay/CVE-2026-126542](https://github.com/im0xfay/CVE-2026-126542) :  ![starts](https://img.shields.io/github/stars/im0xfay/CVE-2026-126542.svg) ![forks](https://img.shields.io/github/forks/im0xfay/CVE-2026-126542.svg)


## CVE-2026-125742
 7-Zip before 26.06 contains a heap out-of-bounds write vulnerability in the LZX decoder that lets attackers corrupt memory when a continuation CAB volume declares a smaller window. Attackers can entice victims to extract crafted multi-volume CAB archives, where a stale _pos value bypasses bounds checks, enabling arbitrary code execution.

- [https://github.com/ThomasAtlantis/CVE-2026-125742](https://github.com/ThomasAtlantis/CVE-2026-125742) :  ![starts](https://img.shields.io/github/stars/ThomasAtlantis/CVE-2026-125742.svg) ![forks](https://img.shields.io/github/forks/ThomasAtlantis/CVE-2026-125742.svg)


## CVE-2026-124827
Django would like to thank Mohammed Fathy for reporting this issue.

- [https://github.com/foxcornlab/django-scanner](https://github.com/foxcornlab/django-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/django-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/django-scanner.svg)


## CVE-2026-123007
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/ikow/nginx2root-poc](https://github.com/ikow/nginx2root-poc) :  ![starts](https://img.shields.io/github/stars/ikow/nginx2root-poc.svg) ![forks](https://img.shields.io/github/forks/ikow/nginx2root-poc.svg)


## CVE-2026-119741
 rsync before 3.5.2 contains a denial of service vulnerability in the delta-transfer sender's hash_search() in match.c that allows malicious receivers to trigger unbounded strong-checksum work at consecutive offsets. Unauthenticated attackers pulling from a public daemon module can supply weak checksums colliding with consecutive rolling windows plus non-matching strong checksums, exhausting sender CPU across concurrent connections.

- [https://github.com/0417jinze-glitch/CVE-2026-119741-](https://github.com/0417jinze-glitch/CVE-2026-119741-) :  ![starts](https://img.shields.io/github/stars/0417jinze-glitch/CVE-2026-119741-.svg) ![forks](https://img.shields.io/github/forks/0417jinze-glitch/CVE-2026-119741-.svg)


## CVE-2026-116331
 Type confusion in PostgreSQL min/max aggregate optimization allows an object creator to execute arbitrary code as the operating system user running the database, via a user-defined aggregate whose SORTOP option causes the planner to treat the aggregate's input and result as the same type when they differ.  Versions before PostgreSQL 18.7, 17.12, 16.16, 15.20, and 14.25 are affected.

- [https://github.com/Hakchandara/CVE-2026-116331-PostgreSQL](https://github.com/Hakchandara/CVE-2026-116331-PostgreSQL) :  ![starts](https://img.shields.io/github/stars/Hakchandara/CVE-2026-116331-PostgreSQL.svg) ![forks](https://img.shields.io/github/forks/Hakchandara/CVE-2026-116331-PostgreSQL.svg)


## CVE-2026-115560
This issue affects PHP versions before 8.2.36, 8.3.* before 8.3.37, 8.4.* before 8.4.28 and 8.5.* before 8.5.13.

- [https://github.com/ys0816/php56-security-backports-rpm](https://github.com/ys0816/php56-security-backports-rpm) :  ![starts](https://img.shields.io/github/stars/ys0816/php56-security-backports-rpm.svg) ![forks](https://img.shields.io/github/forks/ys0816/php56-security-backports-rpm.svg)


## CVE-2026-112816
 Improper certificate validation in the HTTPS listener in Canonical LXD 4.0.14, 5.0.10, 5.21.8, 6.9 before 4.0.15, 5.0.11, 5.21.9, 6.10.1 allows an unauthenticated attacker to authenticate as any trusted client and gain full access to the cluster and managed virtual machines via a crafted certificate chain.

- [https://github.com/joomo-enterprises/lxd-cve-2026-112816](https://github.com/joomo-enterprises/lxd-cve-2026-112816) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/lxd-cve-2026-112816.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/lxd-cve-2026-112816.svg)


## CVE-2026-109619
 PHP has various global state that temporarily points into request memory. In some scenarios, global state may not be correctly reset, or may be repopulated after being reset. The global state may then refer to request memory even after it has been freed. Subsequent requests may read or branch on this stale state before it is fully initialized. Multiple strategies can trigger this condition and produce remote code execution (RCE).

- [https://github.com/kishwordulal2005/CVE-2026-109618-and-CVE-2026-109619-Exploit](https://github.com/kishwordulal2005/CVE-2026-109618-and-CVE-2026-109619-Exploit) :  ![starts](https://img.shields.io/github/stars/kishwordulal2005/CVE-2026-109618-and-CVE-2026-109619-Exploit.svg) ![forks](https://img.shields.io/github/forks/kishwordulal2005/CVE-2026-109618-and-CVE-2026-109619-Exploit.svg)


## CVE-2026-106023
This issue affects Apache HTTP Server: from 2.4.30 through 2.4.69.

- [https://github.com/Hakchandara/CVE-2026-106023-apache-http-server](https://github.com/Hakchandara/CVE-2026-106023-apache-http-server) :  ![starts](https://img.shields.io/github/stars/Hakchandara/CVE-2026-106023-apache-http-server.svg) ![forks](https://img.shields.io/github/forks/Hakchandara/CVE-2026-106023-apache-http-server.svg)


## CVE-2026-102182
  *  from 22.4 before 22.4R3-S9;

- [https://github.com/joomo-enterprises/juniper-cve-2026-102182](https://github.com/joomo-enterprises/juniper-cve-2026-102182) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/juniper-cve-2026-102182.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/juniper-cve-2026-102182.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/Yukaneko520/RootMyZ9Turbo](https://github.com/Yukaneko520/RootMyZ9Turbo) :  ![starts](https://img.shields.io/github/stars/Yukaneko520/RootMyZ9Turbo.svg) ![forks](https://img.shields.io/github/forks/Yukaneko520/RootMyZ9Turbo.svg)
- [https://github.com/mingzun09/K90-CVE-2026-99491](https://github.com/mingzun09/K90-CVE-2026-99491) :  ![starts](https://img.shields.io/github/stars/mingzun09/K90-CVE-2026-99491.svg) ![forks](https://img.shields.io/github/forks/mingzun09/K90-CVE-2026-99491.svg)
- [https://github.com/Shiho-Patch/xiaowan12-cve-2026-99491-kernel-elevate](https://github.com/Shiho-Patch/xiaowan12-cve-2026-99491-kernel-elevate) :  ![starts](https://img.shields.io/github/stars/Shiho-Patch/xiaowan12-cve-2026-99491-kernel-elevate.svg) ![forks](https://img.shields.io/github/forks/Shiho-Patch/xiaowan12-cve-2026-99491-kernel-elevate.svg)


## CVE-2026-99362
an error returned from SEQUENCE.

- [https://github.com/Quaerendir/cve-2026-139281-99362-netfs-audit](https://github.com/Quaerendir/cve-2026-139281-99362-netfs-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-139281-99362-netfs-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-139281-99362-netfs-audit.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/aoxzh/cve-2026-98260-vivo-temproot](https://github.com/aoxzh/cve-2026-98260-vivo-temproot) :  ![starts](https://img.shields.io/github/stars/aoxzh/cve-2026-98260-vivo-temproot.svg) ![forks](https://img.shields.io/github/forks/aoxzh/cve-2026-98260-vivo-temproot.svg)
- [https://github.com/liangliangwenxian8-tech/cve-2026-98260-annibale](https://github.com/liangliangwenxian8-tech/cve-2026-98260-annibale) :  ![starts](https://img.shields.io/github/stars/liangliangwenxian8-tech/cve-2026-98260-annibale.svg) ![forks](https://img.shields.io/github/forks/liangliangwenxian8-tech/cve-2026-98260-annibale.svg)
- [https://github.com/lovelisy/CVE-2026-98260-GhostKeyNext](https://github.com/lovelisy/CVE-2026-98260-GhostKeyNext) :  ![starts](https://img.shields.io/github/stars/lovelisy/CVE-2026-98260-GhostKeyNext.svg) ![forks](https://img.shields.io/github/forks/lovelisy/CVE-2026-98260-GhostKeyNext.svg)
- [https://github.com/brinand/v2339fa-unlock-and-root](https://github.com/brinand/v2339fa-unlock-and-root) :  ![starts](https://img.shields.io/github/stars/brinand/v2339fa-unlock-and-root.svg) ![forks](https://img.shields.io/github/forks/brinand/v2339fa-unlock-and-root.svg)


## CVE-2026-98232
require the five bytes needed to access the CDL field.

- [https://github.com/Quaerendir/cve-2026-98232-usb2shell-audit](https://github.com/Quaerendir/cve-2026-98232-usb2shell-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-98232-usb2shell-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-98232-usb2shell-audit.svg)


## CVE-2026-97629
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/joomo-enterprises/nginx-cve-2026-97629](https://github.com/joomo-enterprises/nginx-cve-2026-97629) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/nginx-cve-2026-97629.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/nginx-cve-2026-97629.svg)


## CVE-2026-94127
Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

- [https://github.com/joomo-enterprises/f5-bigip-cve-2026-94127](https://github.com/joomo-enterprises/f5-bigip-cve-2026-94127) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/f5-bigip-cve-2026-94127.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/f5-bigip-cve-2026-94127.svg)


## CVE-2026-90436
As Axis 1 has been EOL we recommend you migrate to a different SOAP engine, such as Apache Axis 2/Java. Alternatively you could use a build of Axis with the patch from https://github.com/apache/axis-axis1-java/commit/41f3b4e8d04e310ca81f86b92630ab2c11d608bd applied. The Apache Axis project does not expect to create an Axis 1.x release fixing this problem.

- [https://github.com/mprunet/axis1.4-cve-2026-90436-backport](https://github.com/mprunet/axis1.4-cve-2026-90436-backport) :  ![starts](https://img.shields.io/github/stars/mprunet/axis1.4-cve-2026-90436-backport.svg) ![forks](https://img.shields.io/github/forks/mprunet/axis1.4-cve-2026-90436-backport.svg)


## CVE-2026-83603
 Netdata is an open source observability tool. Prior to 2.10.4, the setuid-root ndsudo helper command fail2ban-client-status-socket in src/collectors/utils/ndsudo.c accepts a caller-controlled --socket_path from the low-privileged netdata service account. The account can direct root fail2ban-client to a malicious UNIX socket, and fail2ban/client/csocket.py CSocket.receive() passes the returned data to pickle.loads(), allowing attacker-controlled code to execute as root on systems with fail2ban-client installed. This issue is fixed in version 2.10.4 and nightly build 2.10.0-782-nightly.

- [https://github.com/ice-wzl/Netdata-CVE-2026-83603](https://github.com/ice-wzl/Netdata-CVE-2026-83603) :  ![starts](https://img.shields.io/github/stars/ice-wzl/Netdata-CVE-2026-83603.svg) ![forks](https://img.shields.io/github/forks/ice-wzl/Netdata-CVE-2026-83603.svg)


## CVE-2026-78659
 When "Trailer" headers are sent by a client, the HTTP server internally uses the header values to populate the Request.Trailer map passed to the server handler. Because Request.Trailer is a map, each entry incurs memory overhead. For HTTP/2 servers, a malicious client can exploit this by sending a "Trailer" header that declares a large number of fields, causing the server to allocate a disproportionate amount of memory while bypassing Server.MaxHeaderValueCount and Server.MaxHeaderBytes limits. This exploit is not applicable for HTTP/1 servers, which do not support multiplexing a large number of requests over one TCP connection, and whose Server.MaxHeaderBytes are calculated differently.

- [https://github.com/openshift-sustaining/arc-test-component-f](https://github.com/openshift-sustaining/arc-test-component-f) :  ![starts](https://img.shields.io/github/stars/openshift-sustaining/arc-test-component-f.svg) ![forks](https://img.shields.io/github/forks/openshift-sustaining/arc-test-component-f.svg)


## CVE-2026-64564
branch can never reuse a freed transport.

- [https://github.com/ikow/nginx2root-poc](https://github.com/ikow/nginx2root-poc) :  ![starts](https://img.shields.io/github/stars/ikow/nginx2root-poc.svg) ![forks](https://img.shields.io/github/forks/ikow/nginx2root-poc.svg)


## CVE-2026-57227
 Suricata is a network Intrusion Detection System, Intrusion Prevention System and Network Security Monitoring engine. From 7.0.0 until 7.0.17 and 8.0.6, the MQTT parser in rust/src/mqtt/mqtt.rs permits repeated PUBREC or PUBREL messages to be appended to one transaction without a limit. Crafted MQTT traffic can grow transaction state indefinitely, consuming CPU and memory and causing slowdown or denial of service. This issue is fixed in versions 8.0.6 and 7.0.17.

- [https://github.com/joomo-enterprises/suricata-cve-2026-57227](https://github.com/joomo-enterprises/suricata-cve-2026-57227) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/suricata-cve-2026-57227.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/suricata-cve-2026-57227.svg)


## CVE-2026-49049
 The Helix3 plugin for Joomla exposes an ajax handler task, that allows unauthenticated attackers to delete arbitrary files, write arbitrary JSON files and update template parameters.

- [https://github.com/moritakaaz/CVE-2026-49049](https://github.com/moritakaaz/CVE-2026-49049) :  ![starts](https://img.shields.io/github/stars/moritakaaz/CVE-2026-49049.svg) ![forks](https://img.shields.io/github/forks/moritakaaz/CVE-2026-49049.svg)


## CVE-2026-48907
 A vulnerability in the JCE editor extension for Joomla allows the creation of new editor profiles for unauthenticated users, ultimately resulting in PHP code upload and execution.

- [https://github.com/mackosec47/CVE-2026-48907](https://github.com/mackosec47/CVE-2026-48907) :  ![starts](https://img.shields.io/github/stars/mackosec47/CVE-2026-48907.svg) ![forks](https://img.shields.io/github/forks/mackosec47/CVE-2026-48907.svg)


## CVE-2026-43284
destination-frag path or fall back to skb_cow_data().

- [https://github.com/Star-ZER0/DirtyFrag](https://github.com/Star-ZER0/DirtyFrag) :  ![starts](https://img.shields.io/github/stars/Star-ZER0/DirtyFrag.svg) ![forks](https://img.shields.io/github/forks/Star-ZER0/DirtyFrag.svg)


## CVE-2026-30971
 ZoneMinder is a free, open source closed-circuit television software application. Prior to 1.39.2, 1.38.2, and 1.36.40, ZoneMinder interpolates an unvalidated monitor Device field into shell commands in PHP and Perl control paths when an authenticated user with monitor-create or monitor-edit permission saves a Local monitor whose Device Path contains shell metacharacters and the monitor control or startup path runs. In this attack mechanism, the stored Device value reaches Perl qx() and backtick execution before zmdc.pl argument detainting, while separate PHP command paths use bypassable escapeshellcmd defenses. The attacker can execute arbitrary commands as the web server user. This vulnerability is fixed in 1.39.2, 1.38.2, and 1.36.40.

- [https://github.com/3ch02/CVE-2026-30971-zoneminder-poc](https://github.com/3ch02/CVE-2026-30971-zoneminder-poc) :  ![starts](https://img.shields.io/github/stars/3ch02/CVE-2026-30971-zoneminder-poc.svg) ![forks](https://img.shields.io/github/forks/3ch02/CVE-2026-30971-zoneminder-poc.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/1amrahul/php2shell-cve-2026-109618-cve-2026-109619](https://github.com/1amrahul/php2shell-cve-2026-109618-cve-2026-109619) :  ![starts](https://img.shields.io/github/stars/1amrahul/php2shell-cve-2026-109618-cve-2026-109619.svg) ![forks](https://img.shields.io/github/forks/1amrahul/php2shell-cve-2026-109618-cve-2026-109619.svg)
- [https://github.com/anldori/CVE-2026-109618](https://github.com/anldori/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/anldori/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/anldori/CVE-2026-109618.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/LiliNothere/CVE-2026-109618](https://github.com/LiliNothere/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/LiliNothere/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/LiliNothere/CVE-2026-109618.svg)


## CVE-2026-0322
Cloud NGFW and Prisma® Access are not impacted by this vulnerability.

- [https://github.com/joomo-enterprises/pan-os-cve-2026-0322](https://github.com/joomo-enterprises/pan-os-cve-2026-0322) :  ![starts](https://img.shields.io/github/stars/joomo-enterprises/pan-os-cve-2026-0322.svg) ![forks](https://img.shields.io/github/forks/joomo-enterprises/pan-os-cve-2026-0322.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)


## CVE-2025-25257
 An improper neutralization of special elements used in an SQL command ('SQL Injection') vulnerability [CWE-89] vulnerability in Fortinet FortiWeb 7.6.0 through 7.6.3, FortiWeb 7.4.0 through 7.4.7, FortiWeb 7.2.0 through 7.2.10, FortiWeb 7.0.0 through 7.0.10 allows an unauthenticated attacker to execute unauthorized SQL code or commands via crafted HTTP or HTTPs requests.

- [https://github.com/Jonathan1010/CVE-2025-25257](https://github.com/Jonathan1010/CVE-2025-25257) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-25257.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-25257.svg)


## CVE-2025-25034
 A PHP object injection vulnerability exists in SugarCRM versions prior to 6.5.24, 6.7.13, 7.5.2.5, 7.6.2.2, and 7.7.1.0 due to improper validation of PHP serialized input in the SugarRestSerialize.php script. The vulnerable code fails to sanitize the rest_data parameter before passing it to the unserialize() function. This allows an unauthenticated attacker to submit crafted serialized data containing malicious object declarations, resulting in arbitrary code execution within the application context. Although SugarCRM released a prior fix in advisory sugarcrm-sa-2016-001, the patch was incomplete and failed to address some vectors. Exploitation evidence was observed by the Shadowserver Foundation on 2024-09-13 UTC.

- [https://github.com/Jonathan1010/CVE-2025-25034](https://github.com/Jonathan1010/CVE-2025-25034) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-25034.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-25034.svg)


## CVE-2025-24893
 XWiki Platform is a generic wiki platform offering runtime services for applications built on top of it. Any guest can perform arbitrary remote code execution through a request to `SolrSearch`. This impacts the confidentiality, integrity and availability of the whole XWiki installation. To reproduce on an instance, without being logged in, go to `host/xwiki/bin/get/Main/SolrSearch?media=rss&text=%7D%7D%7D%7B%7Basync%20async%3Dfalse%7D%7D%7B%7Bgroovy%7D%7Dprintln%28"Hello%20from"%20%2B%20"%20search%20text%3A"%20%2B%20%2823%20%2B%2019%29%29%7B%7B%2Fgroovy%7D%7D%7B%7B%2Fasync%7D%7D%20`. If there is an output, and the title of the RSS feed contains `Hello from search text:42`, then the instance is vulnerable. This vulnerability has been patched in XWiki 15.10.11, 16.4.1 and 16.5.0RC1. Users are advised to upgrade. Users unable to upgrade may edit `Main.SolrSearchMacros` in `SolrSearchMacros.xml` on line 955 to match the `rawResponse` macro in `macros.vm#L2824` with a content type of `application/xml`, instead of simply outputting the content of the feed.

- [https://github.com/Jonathan1010/CVE-2025-24893](https://github.com/Jonathan1010/CVE-2025-24893) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-24893.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-24893.svg)


## CVE-2025-23061
 Mongoose before 8.9.5 can improperly use a nested $where filter with a populate() match, leading to search injection. NOTE: this issue exists because of an incomplete fix for CVE-2024-53900.

- [https://github.com/Jonathan1010/CVE-2025-23061](https://github.com/Jonathan1010/CVE-2025-23061) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-23061.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-23061.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)


## CVE-2025-2505
 The Age Gate plugin for WordPress is vulnerable to Local PHP File Inclusion in all versions up to, and including, 3.5.3 via the 'lang' parameter. This makes it possible for unauthenticated attackers to include and execute arbitrary PHP files on the server, allowing the execution of code in those files. This can be used to bypass access controls, obtain sensitive data, or achieve code execution in cases where images and other “safe” file types can be uploaded and included.

- [https://github.com/Jonathan1010/CVE-2025-2505](https://github.com/Jonathan1010/CVE-2025-2505) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2025-2505.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2025-2505.svg)


## CVE-2024-30088
 Windows Kernel Elevation of Privilege Vulnerability

- [https://github.com/nyanfox87/CVE-2024-30088-IORING](https://github.com/nyanfox87/CVE-2024-30088-IORING) :  ![starts](https://img.shields.io/github/stars/nyanfox87/CVE-2024-30088-IORING.svg) ![forks](https://img.shields.io/github/forks/nyanfox87/CVE-2024-30088-IORING.svg)


## CVE-2024-21626
 runc is a CLI tool for spawning and running containers on Linux according to the OCI specification. In runc 1.1.11 and earlier, due to an internal file descriptor leak, an attacker could cause a newly-spawned container process (from runc exec) to have a working directory in the host filesystem namespace, allowing for a container escape by giving access to the host filesystem ("attack 2"). The same attack could be used by a malicious image to allow a container process to gain access to the host filesystem through runc run ("attack 1"). Variants of attacks 1 and 2 could be also be used to overwrite semi-arbitrary host binaries, allowing for complete container escapes ("attack 3a" and "attack 3b"). runc 1.1.12 includes patches for this issue.

- [https://github.com/nbasara003/leakyvessels_reproduction_mitigation](https://github.com/nbasara003/leakyvessels_reproduction_mitigation) :  ![starts](https://img.shields.io/github/stars/nbasara003/leakyvessels_reproduction_mitigation.svg) ![forks](https://img.shields.io/github/forks/nbasara003/leakyvessels_reproduction_mitigation.svg)


## CVE-2024-4956
 Path Traversal in Sonatype Nexus Repository 3 allows an unauthenticated attacker to read system files. Fixed in version 3.68.1.

- [https://github.com/Orewek/Charykov_Danila_HW10](https://github.com/Orewek/Charykov_Danila_HW10) :  ![starts](https://img.shields.io/github/stars/Orewek/Charykov_Danila_HW10.svg) ![forks](https://img.shields.io/github/forks/Orewek/Charykov_Danila_HW10.svg)


## CVE-2024-3701
 The system application (com.transsion.kolun.aiservice) component does not perform an authentication check, which allows attackers to perform malicious exploitations and affect system services.

- [https://github.com/SarpantKeltiek/CVE-2024-37010](https://github.com/SarpantKeltiek/CVE-2024-37010) :  ![starts](https://img.shields.io/github/stars/SarpantKeltiek/CVE-2024-37010.svg) ![forks](https://img.shields.io/github/forks/SarpantKeltiek/CVE-2024-37010.svg)


## CVE-2023-34362
 In Progress MOVEit Transfer before 2021.0.6 (13.0.6), 2021.1.4 (13.1.4), 2022.0.4 (14.0.4), 2022.1.5 (14.1.5), and 2023.0.1 (15.0.1), a SQL injection vulnerability has been found in the MOVEit Transfer web application that could allow an unauthenticated attacker to gain access to MOVEit Transfer's database. Depending on the database engine being used (MySQL, Microsoft SQL Server, or Azure SQL), an attacker may be able to infer information about the structure and contents of the database, and execute SQL statements that alter or delete database elements. NOTE: this is exploited in the wild in May and June 2023; exploitation of unpatched systems can occur via HTTP or HTTPS. All versions (e.g., 2020.0 and 2019x) before the five explicitly mentioned versions are affected, including older unsupported versions.

- [https://github.com/tahmidhasnat22/isft-fortinet-moveit-case-study](https://github.com/tahmidhasnat22/isft-fortinet-moveit-case-study) :  ![starts](https://img.shields.io/github/stars/tahmidhasnat22/isft-fortinet-moveit-case-study.svg) ![forks](https://img.shields.io/github/forks/tahmidhasnat22/isft-fortinet-moveit-case-study.svg)


## CVE-2022-22965
 A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding. The specific exploit requires the application to run on Tomcat as a WAR deployment. If the application is deployed as a Spring Boot executable jar, i.e. the default, it is not vulnerable to the exploit. However, the nature of the vulnerability is more general, and there may be other ways to exploit it.

- [https://github.com/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965](https://github.com/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965) :  ![starts](https://img.shields.io/github/stars/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965.svg) ![forks](https://img.shields.io/github/forks/guigui237/Expoitation-de-la-vuln-rabilit-CVE-2022-22965.svg)


## CVE-2022-22947
 In spring cloud gateway versions prior to 3.1.1+ and 3.0.7+ , applications are vulnerable to a code injection attack when the Gateway Actuator endpoint is enabled, exposed and unsecured. A remote attacker could make a maliciously crafted request that could allow arbitrary remote execution on the remote host.

- [https://github.com/windshock/spring-actuator-attack-lab](https://github.com/windshock/spring-actuator-attack-lab) :  ![starts](https://img.shields.io/github/stars/windshock/spring-actuator-attack-lab.svg) ![forks](https://img.shields.io/github/forks/windshock/spring-actuator-attack-lab.svg)


## CVE-2022-2296
 Use after free in Chrome OS Shell in Google Chrome on Chrome OS prior to 103.0.5060.114 allowed a remote attacker who convinced a user to engage in specific user interactions to potentially exploit heap corruption via direct UI interactions.

- [https://github.com/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-](https://github.com/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-) :  ![starts](https://img.shields.io/github/stars/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-.svg) ![forks](https://img.shields.io/github/forks/felisha-elmer/Sandbox-Challenge-Spring4Shell-CVE-2022-22965-.svg)


## CVE-2021-42574
 An issue was discovered in the Bidirectional Algorithm in the Unicode Specification through 14.0. It permits the visual reordering of characters via control sequences, which can be used to craft source code that renders different logic than the logical ordering of tokens ingested by compilers and interpreters. Adversaries can leverage this to encode source code for compilers accepting Unicode such that targeted vulnerabilities are introduced invisibly to human reviewers. NOTE: the Unicode Consortium offers the following alternative approach to presenting this concern. An issue is noted in the nature of international text that can affect applications that implement support for The Unicode Standard and the Unicode Bidirectional Algorithm (all versions). Due to text display behavior when text includes left-to-right and right-to-left characters, the visual order of tokens may be different from their logical order. Additionally, control characters needed to fully support the requirements of bidirectional text can further obfuscate the logical order of tokens. Unless mitigated, an adversary could craft source code such that the ordering of tokens perceived by human reviewers does not match what will be processed by a compiler/interpreter/etc. The Unicode Consortium has documented this class of vulnerability in its document, Unicode Technical Report #36, Unicode Security Considerations. The Unicode Consortium also provides guidance on mitigations for this class of issues in Unicode Technical Standard #39, Unicode Security Mechanisms, and in Unicode Standard Annex #31, Unicode Identifier and Pattern Syntax. Also, the BIDI specification allows applications to tailor the implementation in ways that can mitigate misleading visual reordering in program text; see HL4 in Unicode Standard Annex #9, Unicode Bidirectional Algorithm.

- [https://github.com/Unskilled0ne/reveal](https://github.com/Unskilled0ne/reveal) :  ![starts](https://img.shields.io/github/stars/Unskilled0ne/reveal.svg) ![forks](https://img.shields.io/github/forks/Unskilled0ne/reveal.svg)


## CVE-2021-42013
 It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue only affects Apache 2.4.49 and Apache 2.4.50 and not earlier versions.

- [https://github.com/oubellaismail/CVE-2021-41773-Lab](https://github.com/oubellaismail/CVE-2021-41773-Lab) :  ![starts](https://img.shields.io/github/stars/oubellaismail/CVE-2021-41773-Lab.svg) ![forks](https://img.shields.io/github/forks/oubellaismail/CVE-2021-41773-Lab.svg)


## CVE-2021-22555
 A heap out-of-bounds write affecting Linux since v2.6.19-rc1 was discovered in net/netfilter/x_tables.c. This allows an attacker to gain privileges or cause a DoS (via heap memory corruption) through user name space

- [https://github.com/coboliqcom/linux-kernel-9m-loc-codetruth-audit](https://github.com/coboliqcom/linux-kernel-9m-loc-codetruth-audit) :  ![starts](https://img.shields.io/github/stars/coboliqcom/linux-kernel-9m-loc-codetruth-audit.svg) ![forks](https://img.shields.io/github/forks/coboliqcom/linux-kernel-9m-loc-codetruth-audit.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/tr3m0x/CVE-2021-41773](https://github.com/tr3m0x/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/tr3m0x/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/tr3m0x/CVE-2021-41773.svg)
- [https://github.com/xMohamed0/CVE-2021-41773](https://github.com/xMohamed0/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/xMohamed0/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/xMohamed0/CVE-2021-41773.svg)
- [https://github.com/sixpacksecurity/CVE-2021-41773](https://github.com/sixpacksecurity/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/sixpacksecurity/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/sixpacksecurity/CVE-2021-41773.svg)
- [https://github.com/YunesMa/CVE-2021-41773](https://github.com/YunesMa/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/YunesMa/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/YunesMa/CVE-2021-41773.svg)


## CVE-2021-3156
 Sudo before 1.9.5p2 contains an off-by-one error that can result in a heap-based buffer overflow, which allows privilege escalation to root via "sudoedit -s" and a command-line argument that ends with a single backslash character.

- [https://github.com/Tkien207/CVE-2021-3156](https://github.com/Tkien207/CVE-2021-3156) :  ![starts](https://img.shields.io/github/stars/Tkien207/CVE-2021-3156.svg) ![forks](https://img.shields.io/github/forks/Tkien207/CVE-2021-3156.svg)


## CVE-2019-12181
 A privilege escalation vulnerability exists in SolarWinds Serv-U before 15.1.7 for Linux.

- [https://github.com/marinovharisan/CVE-2019-12181](https://github.com/marinovharisan/CVE-2019-12181) :  ![starts](https://img.shields.io/github/stars/marinovharisan/CVE-2019-12181.svg) ![forks](https://img.shields.io/github/forks/marinovharisan/CVE-2019-12181.svg)


## CVE-2017-17733
 Maccms 8.x allows remote command execution via the wd parameter in an index.php?m=vod-search request.

- [https://github.com/Jonathan1010/CVE-2017-17733](https://github.com/Jonathan1010/CVE-2017-17733) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2017-17733.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2017-17733.svg)


## CVE-2017-16562
 The UserPro plugin before 4.9.17.1 for WordPress, when used on a site with the "admin" username, allows remote attackers to bypass authentication and obtain administrative access via a "true" value for the up_auto_log parameter in the QUERY_STRING to the default URI.

- [https://github.com/Jonathan1010/CVE-2017-16562](https://github.com/Jonathan1010/CVE-2017-16562) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2017-16562.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2017-16562.svg)


## CVE-2017-15944
 Palo Alto Networks PAN-OS before 6.1.19, 7.0.x before 7.0.19, 7.1.x before 7.1.14, and 8.0.x before 8.0.6 allows remote attackers to execute arbitrary code via vectors involving the management interface.

- [https://github.com/Jonathan1010/CVE-2017-15944](https://github.com/Jonathan1010/CVE-2017-15944) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2017-15944.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2017-15944.svg)


## CVE-2017-12635
 Due to differences in the Erlang-based JSON parser and JavaScript-based JSON parser, it is possible in Apache CouchDB before 1.7.0 and 2.x before 2.1.1 to submit _users documents with duplicate keys for 'roles' used for access control within the database, including the special case '_admin' role, that denotes administrative users. In combination with CVE-2017-12636 (Remote Code Execution), this can be used to give non-admin users access to arbitrary shell commands on the server as the database system user. The JSON parser differences result in behaviour that if two 'roles' keys are available in the JSON, the second one will be used for authorising the document write, but the first 'roles' key is used for subsequent authorization for the newly created user. By design, users can not assign themselves roles. The vulnerability allows non-admin users to give themselves admin privileges.

- [https://github.com/Jonathan1010/CVE-2017-12635](https://github.com/Jonathan1010/CVE-2017-12635) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2017-12635.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2017-12635.svg)


## CVE-2017-12629
 Remote code execution occurs in Apache Solr before 7.1 with Apache Lucene before 7.1 by exploiting XXE in conjunction with use of a Config API add-listener command to reach the RunExecutableListener class. Elasticsearch, although it uses Lucene, is NOT vulnerable to this. Note that the XML external entity expansion vulnerability occurs in the XML Query Parser which is available, by default, for any query request with parameters deftype=xmlparser and can be exploited to upload malicious data to the /upload request handler or as Blind XXE using ftp wrapper in order to read arbitrary local files from the Solr server. Note also that the second vulnerability relates to remote code execution using the RunExecutableListener available on all affected versions of Solr.

- [https://github.com/Jonathan1010/CVE-2017-12629](https://github.com/Jonathan1010/CVE-2017-12629) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2017-12629.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2017-12629.svg)


## CVE-2017-12542
 A authentication bypass and execution of code vulnerability in HPE Integrated Lights-out 4 (iLO 4) version prior to 2.53 was found.

- [https://github.com/Jonathan1010/CVE-2017-12542](https://github.com/Jonathan1010/CVE-2017-12542) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2017-12542.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2017-12542.svg)


## CVE-2017-12149
 In Jboss Application Server as shipped with Red Hat Enterprise Application Platform 5.2, it was found that the doFilter method in the ReadOnlyAccessFilter of the HTTP Invoker does not restrict classes for which it performs deserialization and thus allowing an attacker to execute arbitrary code via crafted serialized data.

- [https://github.com/Jonathan1010/CVE-2017-12149](https://github.com/Jonathan1010/CVE-2017-12149) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2017-12149.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2017-12149.svg)


## CVE-2017-11467
 OrientDB through 2.2.22 does not enforce privilege requirements during "where" or "fetchplan" or "order by" use, which allows remote attackers to execute arbitrary OS commands via a crafted request.

- [https://github.com/Jonathan1010/CVE-2017-11467](https://github.com/Jonathan1010/CVE-2017-11467) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2017-11467.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2017-11467.svg)


## CVE-2016-15043
 The WP Mobile Detector plugin for WordPress is vulnerable to arbitrary file uploads due to missing file type validation in resize.php file in versions up to, and including, 3.5. This makes it possible for unauthenticated attackers to upload arbitrary files on the affected sites server which may make remote code execution possible.

- [https://github.com/Jonathan1010/CVE-2016-15043](https://github.com/Jonathan1010/CVE-2016-15043) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2016-15043.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2016-15043.svg)


## CVE-2016-15042
 The Frontend File Manager (versions  4.0), N-Media Post Front-end Form (versions  1.1) plugins for WordPress are vulnerable to arbitrary file uploads due to missing file type validation via the `nm_filemanager_upload_file` and `nm_postfront_upload_file` AJAX actions. This makes it possible for unauthenticated attackers to upload arbitrary files on the affected sites server which may make remote code execution possible.

- [https://github.com/Jonathan1010/CVE-2016-15042](https://github.com/Jonathan1010/CVE-2016-15042) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2016-15042.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2016-15042.svg)


## CVE-2016-10033
 The mailSend function in the isMail transport in PHPMailer before 5.2.18 might allow remote attackers to pass extra parameters to the mail command and consequently execute arbitrary code via a \" (backslash double quote) in a crafted Sender property.

- [https://github.com/Jonathan1010/CVE-2016-10033](https://github.com/Jonathan1010/CVE-2016-10033) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2016-10033.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2016-10033.svg)


## CVE-2016-8869
 The register method in the UsersModelRegistration class in controllers/user.php in the Users component in Joomla! before 3.6.4 allows remote attackers to gain privileges by leveraging incorrect use of unfiltered data when registering on a site.

- [https://github.com/Jonathan1010/CVE-2016-8869](https://github.com/Jonathan1010/CVE-2016-8869) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2016-8869.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2016-8869.svg)


## CVE-2016-5734
 phpMyAdmin 4.0.x before 4.0.10.16, 4.4.x before 4.4.15.7, and 4.6.x before 4.6.3 does not properly choose delimiters to prevent use of the preg_replace e (aka eval) modifier, which might allow remote attackers to execute arbitrary PHP code via a crafted string, as demonstrated by the table search-and-replace implementation.

- [https://github.com/Jonathan1010/CVE-2016-5734](https://github.com/Jonathan1010/CVE-2016-5734) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2016-5734.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2016-5734.svg)


## CVE-2016-5674
 __debugging_center_utils___.php in NUUO NVRmini 2 1.7.5 through 3.0.0, NUUO NVRsolo 1.7.5 through 3.0.0, and NETGEAR ReadyNAS Surveillance 1.1.1 through 1.4.1 allows remote attackers to execute arbitrary PHP code via the log parameter.

- [https://github.com/Jonathan1010/CVE-2016-5674](https://github.com/Jonathan1010/CVE-2016-5674) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2016-5674.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2016-5674.svg)


## CVE-2016-5649
 A vulnerability is in the 'BSW_cxttongr.htm' page of the Netgear DGN2200, version DGN2200-V1.0.0.50_7.0.50, and DGND3700, version DGND3700-V1.0.0.17_1.0.17, which can allow a remote attacker to access this page without any authentication. When processed, it exposes the admin password in clear text before it gets redirected to absw_vfysucc.cgia. An attacker can use this password to gain administrator access to the targeted router's web interface.

- [https://github.com/Jonathan1010/CVE-2016-5649](https://github.com/Jonathan1010/CVE-2016-5649) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2016-5649.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2016-5649.svg)


## CVE-2016-3088
 The Fileserver web application in Apache ActiveMQ 5.x before 5.14.0 allows remote attackers to upload and execute arbitrary files via an HTTP PUT followed by an HTTP MOVE request.

- [https://github.com/Jonathan1010/CVE-2016-3088](https://github.com/Jonathan1010/CVE-2016-3088) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2016-3088.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2016-3088.svg)


## CVE-2016-1555
 (1) boardData102.php, (2) boardData103.php, (3) boardDataJP.php, (4) boardDataNA.php, and (5) boardDataWW.php in Netgear WN604 before 3.3.3 and WN802Tv2, WNAP210v2, WNAP320, WNDAP350, WNDAP360, and WNDAP660 before 3.5.5.0 allow remote attackers to execute arbitrary commands.

- [https://github.com/Jonathan1010/CVE-2016-1555](https://github.com/Jonathan1010/CVE-2016-1555) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2016-1555.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2016-1555.svg)


## CVE-2015-10141
 An unauthenticated OS command injection vulnerability exists within Xdebug versions 2.5.5 and earlier, a PHP debugging extension developed by Derick Rethans. When remote debugging is enabled, Xdebug listens on port 9000 and accepts debugger protocol commands without authentication. An attacker can send a crafted eval command over this interface to execute arbitrary PHP code, which may invoke system-level functions such as system() or passthru(). This results in full compromise of the host under the privileges of the web server user.

- [https://github.com/Jonathan1010/CVE-2015-10141](https://github.com/Jonathan1010/CVE-2015-10141) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2015-10141.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2015-10141.svg)


## CVE-2015-9499
 The Showbiz Pro plugin through 1.7.1 for WordPress has PHP code execution by uploading a .php file within a ZIP archive.

- [https://github.com/Jonathan1010/CVE-2015-9499](https://github.com/Jonathan1010/CVE-2015-9499) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2015-9499.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2015-9499.svg)


## CVE-2015-8351
 PHP remote file inclusion vulnerability in the Gwolle Guestbook plugin before 1.5.4 for WordPress, when allow_url_include is enabled, allows remote authenticated users to execute arbitrary PHP code via a URL in the abspath parameter to frontend/captcha/ajaxresponse.php.  NOTE: this can also be leveraged to include and execute arbitrary local files via directory traversal sequences regardless of whether allow_url_include is enabled.

- [https://github.com/Jonathan1010/CVE-2015-8351](https://github.com/Jonathan1010/CVE-2015-8351) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2015-8351.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2015-8351.svg)


## CVE-2015-7501
 Red Hat JBoss A-MQ 6.x; BPM Suite (BPMS) 6.x; BRMS 6.x and 5.x; Data Grid (JDG) 6.x; Data Virtualization (JDV) 6.x and 5.x; Enterprise Application Platform 6.x, 5.x, and 4.3.x; Fuse 6.x; Fuse Service Works (FSW) 6.x; Operations Network (JBoss ON) 3.x; Portal 6.x; SOA Platform (SOA-P) 5.x; Web Server (JWS) 3.x; Red Hat OpenShift/xPAAS 3.x; and Red Hat Subscription Asset Manager 1.3 allow remote attackers to execute arbitrary commands via a crafted serialized Java object, related to the Apache Commons Collections (ACC) library.

- [https://github.com/Jonathan1010/CVE-2015-7501](https://github.com/Jonathan1010/CVE-2015-7501) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2015-7501.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2015-7501.svg)


## CVE-2015-7450
 Serialized-object interfaces in certain IBM analytics, business solutions, cognitive, IT infrastructure, and mobile and social products allow remote attackers to execute arbitrary commands via a crafted serialized Java object, related to the InvokerTransformer class in the Apache Commons Collections library.

- [https://github.com/Jonathan1010/CVE-2015-7450](https://github.com/Jonathan1010/CVE-2015-7450) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2015-7450.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2015-7450.svg)


## CVE-2015-4455
 Unrestricted file upload vulnerability in includes/upload.php in the Aviary Image Editor Add-on For Gravity Forms plugin 3.0 beta for WordPress allows remote attackers to execute arbitrary code by uploading a file with an executable extension, then accessing it via a direct request to the file in wp-content/uploads/gform_aviary.

- [https://github.com/Jonathan1010/CVE-2015-4455](https://github.com/Jonathan1010/CVE-2015-4455) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2015-4455.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2015-4455.svg)


## CVE-2015-1635
 HTTP.sys in Microsoft Windows 7 SP1, Windows Server 2008 R2 SP1, Windows 8, Windows 8.1, and Windows Server 2012 Gold and R2 allows remote attackers to execute arbitrary code via crafted HTTP requests, aka "HTTP.sys Remote Code Execution Vulnerability."

- [https://github.com/Jonathan1010/CVE-2015-1635](https://github.com/Jonathan1010/CVE-2015-1635) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2015-1635.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2015-1635.svg)


## CVE-2014-8739
 Unrestricted file upload vulnerability in server/php/UploadHandler.php in the jQuery File Upload Plugin 6.4.4 for jQuery, as used in the Creative Solutions Creative Contact Form (formerly Sexy Contact Form) before 1.0.0 for WordPress and before 2.0.1 for Joomla!, allows remote attackers to execute arbitrary code by uploading a PHP file with an PHP extension, then accessing it via a direct request to the file in files/, as exploited in the wild in October 2014.

- [https://github.com/Jonathan1010/CVE-2014-8739](https://github.com/Jonathan1010/CVE-2014-8739) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-8739.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-8739.svg)


## CVE-2014-6271
 GNU Bash through 4.3 processes trailing strings after function definitions in the values of environment variables, which allows remote attackers to execute arbitrary code via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution, aka "ShellShock."  NOTE: the original fix for this issue was incorrect; CVE-2014-7169 has been assigned to cover the vulnerability that is still present after the incorrect fix.

- [https://github.com/Jonathan1010/CVE-2014-6271](https://github.com/Jonathan1010/CVE-2014-6271) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-6271.svg)


## CVE-2014-3704
 The expandArguments function in the database abstraction API in Drupal core 7.x before 7.32 does not properly construct prepared statements, which allows remote attackers to conduct SQL injection attacks via an array containing crafted keys.

- [https://github.com/Mohamed-Koko/vulnhub-DC1-pentest-lab3](https://github.com/Mohamed-Koko/vulnhub-DC1-pentest-lab3) :  ![starts](https://img.shields.io/github/stars/Mohamed-Koko/vulnhub-DC1-pentest-lab3.svg) ![forks](https://img.shields.io/github/forks/Mohamed-Koko/vulnhub-DC1-pentest-lab3.svg)


## CVE-2014-3206
 Seagate BlackArmor NAS allows remote attackers to execute arbitrary code via the session parameter to localhost/backupmgt/localJob.php or the auth_name parameter to localhost/backupmgmt/pre_connect_check.php.

- [https://github.com/Jonathan1010/CVE-2014-3206](https://github.com/Jonathan1010/CVE-2014-3206) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-3206.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-3206.svg)


## CVE-2014-2323
 SQL injection vulnerability in mod_mysql_vhost.c in lighttpd before 1.4.35 allows remote attackers to execute arbitrary SQL commands via the host name, related to request_check_hostname.

- [https://github.com/Jonathan1010/CVE-2014-2323](https://github.com/Jonathan1010/CVE-2014-2323) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-2323.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-2323.svg)


## CVE-2014-2321
 web_shell_cmd.gch on ZTE F460 and F660 cable modems allows remote attackers to obtain administrative access via sendcmd requests, as demonstrated by using "set TelnetCfg" commands to enable a TELNET service with specified credentials.

- [https://github.com/Jonathan1010/CVE-2014-2321](https://github.com/Jonathan1010/CVE-2014-2321) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-2321.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-2321.svg)


## CVE-2014-1203
 The get_login_ip_config_file function in Eyou Mail System before 3.6 allows remote attackers to execute arbitrary commands via shell metacharacters in the domain parameter to admin/domain/ip_login_set/d_ip_login_get.php.

- [https://github.com/Jonathan1010/CVE-2014-1203](https://github.com/Jonathan1010/CVE-2014-1203) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-1203.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-1203.svg)


## CVE-2013-7285
 Xstream API versions up to 1.4.6 and version 1.4.10, if the security framework has not been initialized, may allow a remote attacker to run arbitrary shell commands by manipulating the processed input stream when unmarshaling XML or any supported format. e.g. JSON.

- [https://github.com/Jonathan1010/CVE-2013-7285](https://github.com/Jonathan1010/CVE-2013-7285) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2013-7285.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2013-7285.svg)


## CVE-2013-2251
 Apache Struts 2.0.0 through 2.3.15 allows remote attackers to execute arbitrary OGNL expressions via a parameter with a crafted (1) action:, (2) redirect:, or (3) redirectAction: prefix.

- [https://github.com/Jonathan1010/CVE-2013-2251](https://github.com/Jonathan1010/CVE-2013-2251) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2013-2251.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2013-2251.svg)


## CVE-2013-1965
 Apache Struts Showcase App 2.0.0 through 2.3.13, as used in Struts 2 before 2.3.14.3, allows remote attackers to execute arbitrary OGNL code via a crafted parameter name that is not properly handled when invoking a redirect.

- [https://github.com/Jonathan1010/CVE-2013-1965](https://github.com/Jonathan1010/CVE-2013-1965) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2013-1965.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2013-1965.svg)


## CVE-2012-3152
 Unspecified vulnerability in the Oracle Reports Developer component in Oracle Fusion Middleware 11.1.1.4, 11.1.1.6, and 11.1.2.0 allows remote attackers to affect confidentiality and integrity via unknown vectors related to Report Server Component.  NOTE: the previous information is from the October 2012 CPU. Oracle has not commented on claims from the original researcher that the URLPARAMETER functionality allows remote attackers to read and upload arbitrary files to reports/rwservlet, and that this issue occurs in earlier versions.  NOTE: this can be leveraged with CVE-2012-3153 to execute arbitrary code by uploading a .jsp file.

- [https://github.com/Jonathan1010/CVE-2012-3152](https://github.com/Jonathan1010/CVE-2012-3152) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2012-3152.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2012-3152.svg)


## CVE-2011-2523
 vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor which opens a shell on port 6200/tcp.

- [https://github.com/valentina-hayajneh/CVE-2011-2523-vsftpd-2.3.4-Backdoor](https://github.com/valentina-hayajneh/CVE-2011-2523-vsftpd-2.3.4-Backdoor) :  ![starts](https://img.shields.io/github/stars/valentina-hayajneh/CVE-2011-2523-vsftpd-2.3.4-Backdoor.svg) ![forks](https://img.shields.io/github/forks/valentina-hayajneh/CVE-2011-2523-vsftpd-2.3.4-Backdoor.svg)


## CVE-2011-0518
 Directory traversal vulnerability in core/lib/router.php in LotusCMS Fraise 3.0, when magic_quotes_gpc is disabled, allows remote attackers to include and execute arbitrary local files via the system parameter to index.php.

- [https://github.com/Jonathan1010/CVE-2011-0518](https://github.com/Jonathan1010/CVE-2011-0518) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2011-0518.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2011-0518.svg)


## CVE-2010-5286
 Directory traversal vulnerability in Jstore (com_jstore) component for Joomla! allows remote attackers to read arbitrary files and possibly have unspecified other impact via a .. (dot dot) in the controller parameter to index.php.

- [https://github.com/Jonathan1010/CVE-2010-5286](https://github.com/Jonathan1010/CVE-2010-5286) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2010-5286.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2010-5286.svg)

