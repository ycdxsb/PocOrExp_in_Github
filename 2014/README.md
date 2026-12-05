## CVE-2014-10069
 Hitron CVE-30360 devices use a 578A958E3DD933FC DES key that is shared across different customers' installations, which makes it easier for attackers to obtain sensitive information by decrypting a backup configuration file, as demonstrated by a password hash in the um_auth_account_password field.

- [https://github.com/aimoda/hitron-cfg-decrypter](https://github.com/aimoda/hitron-cfg-decrypter) : ![starts](https://img.shields.io/github/stars/aimoda/hitron-cfg-decrypter.svg) ![forks](https://img.shields.io/github/forks/aimoda/hitron-cfg-decrypter.svg)

## CVE-2014-9583
 common.c in infosvr in ASUS WRT firmware 3.0.0.4.376_1071, 3.0.0.376.2524-g0013f52, and other versions, as used in RT-AC66U, RT-N66U, and other routers, does not properly check the MAC address for a request, which allows remote attackers to bypass authentication and execute arbitrary commands via a NET_CMD_ID_MANU_CMD packet to UDP port 9999.  NOTE: this issue was incorrectly mapped to CVE-2014-10000, but that ID is invalid due to its use as an example of the 2014 CVE ID syntax change.

- [https://github.com/krevetkqqq/CVE-2014-9583](https://github.com/krevetkqqq/CVE-2014-9583) : ![starts](https://img.shields.io/github/stars/krevetkqqq/CVE-2014-9583.svg) ![forks](https://img.shields.io/github/forks/krevetkqqq/CVE-2014-9583.svg)

## CVE-2014-9495
 Heap-based buffer overflow in the png_combine_row function in libpng before 1.5.21 and 1.6.x before 1.6.16, when running on 64-bit systems, might allow context-dependent attackers to execute arbitrary code via a "very wide interlaced" PNG image.

- [https://github.com/Enessar/LibPNG_OSS-Fuzz](https://github.com/Enessar/LibPNG_OSS-Fuzz) : ![starts](https://img.shields.io/github/stars/Enessar/LibPNG_OSS-Fuzz.svg) ![forks](https://img.shields.io/github/forks/Enessar/LibPNG_OSS-Fuzz.svg)

## CVE-2014-9390
 Git before 1.8.5.6, 1.9.x before 1.9.5, 2.0.x before 2.0.5, 2.1.x before 2.1.4, and 2.2.x before 2.2.1 on Windows and OS X; Mercurial before 3.2.3 on Windows and OS X; Apple Xcode before 6.2 beta 3; mine all versions before 08-12-2014; libgit2 all versions up to 0.21.2; Egit all versions before 08-12-2014; and JGit all versions before 08-12-2014 allow remote Git servers to execute arbitrary commands via a tree containing a crafted .git/config file with (1) an ignorable Unicode codepoint, (2) a git~1/config representation, or (3) mixed case that is improperly handled on a case-insensitive filesystem.

- [https://github.com/hakatashi/CVE-2014-9390](https://github.com/hakatashi/CVE-2014-9390) : ![starts](https://img.shields.io/github/stars/hakatashi/CVE-2014-9390.svg) ![forks](https://img.shields.io/github/forks/hakatashi/CVE-2014-9390.svg)

## CVE-2014-9322
 arch/x86/kernel/entry_64.S in the Linux kernel before 3.17.5 does not properly handle faults associated with the Stack Segment (SS) segment register, which allows local users to gain privileges by triggering an IRET instruction that leads to access to a GS Base address from the wrong space.

- [https://github.com/RKX1209/CVE-2014-9322](https://github.com/RKX1209/CVE-2014-9322) : ![starts](https://img.shields.io/github/stars/RKX1209/CVE-2014-9322.svg) ![forks](https://img.shields.io/github/forks/RKX1209/CVE-2014-9322.svg)

## CVE-2014-9301
 Server-side request forgery (SSRF) vulnerability in the proxy servlet in Alfresco Community Edition before 5.0.a allows remote attackers to trigger outbound requests to intranet servers, conduct port scans, and read arbitrary files via a crafted URI in the endpoint parameter.

- [https://github.com/ottimo/burp-alfresco-referer-proxy-cve-2014-9301](https://github.com/ottimo/burp-alfresco-referer-proxy-cve-2014-9301) : ![starts](https://img.shields.io/github/stars/ottimo/burp-alfresco-referer-proxy-cve-2014-9301.svg) ![forks](https://img.shields.io/github/forks/ottimo/burp-alfresco-referer-proxy-cve-2014-9301.svg)

## CVE-2014-9295
 Multiple stack-based buffer overflows in ntpd in NTP before 4.2.8 allow remote attackers to execute arbitrary code via a crafted packet, related to (1) the crypto_recv function when the Autokey Authentication feature is used, (2) the ctl_putdata function, and (3) the configure function.

- [https://github.com/MacMiniVault/NTPUpdateSnowLeopard](https://github.com/MacMiniVault/NTPUpdateSnowLeopard) : ![starts](https://img.shields.io/github/stars/MacMiniVault/NTPUpdateSnowLeopard.svg) ![forks](https://img.shields.io/github/forks/MacMiniVault/NTPUpdateSnowLeopard.svg)

## CVE-2014-9222
 AllegroSoft RomPager 4.34 and earlier, as used in Huawei Home Gateway products and other vendors and products, allows remote attackers to gain privileges via a crafted cookie that triggers memory corruption, aka the "Misfortune Cookie" vulnerability.

- [https://github.com/donfanning/MIPS-CVE-2014-9222](https://github.com/donfanning/MIPS-CVE-2014-9222) : ![starts](https://img.shields.io/github/stars/donfanning/MIPS-CVE-2014-9222.svg) ![forks](https://img.shields.io/github/forks/donfanning/MIPS-CVE-2014-9222.svg)

- [https://github.com/mercul1ninna/MIPS-CVE-2014-9222](https://github.com/mercul1ninna/MIPS-CVE-2014-9222) : ![starts](https://img.shields.io/github/stars/mercul1ninna/MIPS-CVE-2014-9222.svg) ![forks](https://img.shields.io/github/forks/mercul1ninna/MIPS-CVE-2014-9222.svg)

- [https://github.com/luel-4013/misfortune-cookie](https://github.com/luel-4013/misfortune-cookie) : ![starts](https://img.shields.io/github/stars/luel-4013/misfortune-cookie.svg) ![forks](https://img.shields.io/github/forks/luel-4013/misfortune-cookie.svg)

## CVE-2014-9219
 Cross-site scripting (XSS) vulnerability in the redirection feature in url.php in phpMyAdmin 4.2.x before 4.2.13.1 allows remote attackers to inject arbitrary web script or HTML via the url parameter.

- [https://github.com/MohmadHafiz/CVE-2014-9219](https://github.com/MohmadHafiz/CVE-2014-9219) : ![starts](https://img.shields.io/github/stars/MohmadHafiz/CVE-2014-9219.svg) ![forks](https://img.shields.io/github/forks/MohmadHafiz/CVE-2014-9219.svg)

## CVE-2014-9173
 SQL injection vulnerability in view.php in the Google Doc Embedder plugin before 2.5.15 for WordPress allows remote attackers to execute arbitrary SQL commands via the gpid parameter.

- [https://github.com/ratiros01/CVE-2014-9173](https://github.com/ratiros01/CVE-2014-9173) : ![starts](https://img.shields.io/github/stars/ratiros01/CVE-2014-9173.svg) ![forks](https://img.shields.io/github/forks/ratiros01/CVE-2014-9173.svg)

## CVE-2014-9137
 Huawei USG9500 with software V200R001C01SPC800 and earlier versions, V300R001C00; USG2100 with software V300R001C00SPC900 and earlier versions; USG2200 with software V300R001C00SPC900; USG5100 with software V300R001C00SPC900 could allow an unauthenticated, remote attacker to conduct a CSRF attack against the user of the web interface.

- [https://github.com/jamaal001/CVE-2014-91371-Wordpress-](https://github.com/jamaal001/CVE-2014-91371-Wordpress-) : ![starts](https://img.shields.io/github/stars/jamaal001/CVE-2014-91371-Wordpress-.svg) ![forks](https://img.shields.io/github/forks/jamaal001/CVE-2014-91371-Wordpress-.svg)

## CVE-2014-9034
 wp-includes/class-phpass.php in WordPress before 3.7.5, 3.8.x before 3.8.5, 3.9.x before 3.9.3, and 4.x before 4.0.1 allows remote attackers to cause a denial of service (CPU consumption) via a long password that is improperly handled during hashing, a similar issue to CVE-2014-9016.

- [https://github.com/c0r3dump3d/wp_drupal_timing_attack](https://github.com/c0r3dump3d/wp_drupal_timing_attack) : ![starts](https://img.shields.io/github/stars/c0r3dump3d/wp_drupal_timing_attack.svg) ![forks](https://img.shields.io/github/forks/c0r3dump3d/wp_drupal_timing_attack.svg)

## CVE-2014-9016
 The password hashing API in Drupal 7.x before 7.34 and the Secure Password Hashes (aka phpass) module 6.x-2.x before 6.x-2.1 for Drupal allows remote attackers to cause a denial of service (CPU and memory consumption) via a crafted request.

- [https://github.com/c0r3dump3d/wp_drupal_timing_attack](https://github.com/c0r3dump3d/wp_drupal_timing_attack) : ![starts](https://img.shields.io/github/stars/c0r3dump3d/wp_drupal_timing_attack.svg) ![forks](https://img.shields.io/github/forks/c0r3dump3d/wp_drupal_timing_attack.svg)

- [https://github.com/Primus27/WordPress-Long-Password-Denial-of-Service](https://github.com/Primus27/WordPress-Long-Password-Denial-of-Service) : ![starts](https://img.shields.io/github/stars/Primus27/WordPress-Long-Password-Denial-of-Service.svg) ![forks](https://img.shields.io/github/forks/Primus27/WordPress-Long-Password-Denial-of-Service.svg)

## CVE-2014-8757
 LG On-Screen Phone (OSP) before 4.3.010 allows remote attackers to bypass authorization via a crafted request.

- [https://github.com/irsl/lgosp-poc](https://github.com/irsl/lgosp-poc) : ![starts](https://img.shields.io/github/stars/irsl/lgosp-poc.svg) ![forks](https://img.shields.io/github/forks/irsl/lgosp-poc.svg)

## CVE-2014-8739
 Unrestricted file upload vulnerability in server/php/UploadHandler.php in the jQuery File Upload Plugin 6.4.4 for jQuery, as used in the Creative Solutions Creative Contact Form (formerly Sexy Contact Form) before 1.0.0 for WordPress and before 2.0.1 for Joomla!, allows remote attackers to execute arbitrary code by uploading a PHP file with an PHP extension, then accessing it via a direct request to the file in files/, as exploited in the wild in October 2014.

- [https://github.com/Jonathan1010/CVE-2014-8739](https://github.com/Jonathan1010/CVE-2014-8739) : ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-8739.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-8739.svg)

## CVE-2014-8731
 PHPMemcachedAdmin 1.2.2 and earlier allows remote attackers to execute arbitrary PHP code via vectors related "serialized data and the last part of the concatenated filename," which creates a file in webroot.

- [https://github.com/sbani/CVE-2014-8731-PoC](https://github.com/sbani/CVE-2014-8731-PoC) : ![starts](https://img.shields.io/github/stars/sbani/CVE-2014-8731-PoC.svg) ![forks](https://img.shields.io/github/forks/sbani/CVE-2014-8731-PoC.svg)

## CVE-2014-8729
 ** RESERVED ** This candidate has been reserved by an organization or individual that will use it when announcing a new security problem.  When the candidate has been publicized, the details for this candidate will be provided.

- [https://github.com/inso-/TORQUE-Resource-Manager-2.5.x-2.5.13-stack-based-buffer-overflow-exploit-CVE-2014-8729-CVE-2014-878](https://github.com/inso-/TORQUE-Resource-Manager-2.5.x-2.5.13-stack-based-buffer-overflow-exploit-CVE-2014-8729-CVE-2014-878) : ![starts](https://img.shields.io/github/stars/inso-/TORQUE-Resource-Manager-2.5.x-2.5.13-stack-based-buffer-overflow-exploit-CVE-2014-8729-CVE-2014-878.svg) ![forks](https://img.shields.io/github/forks/inso-/TORQUE-Resource-Manager-2.5.x-2.5.13-stack-based-buffer-overflow-exploit-CVE-2014-8729-CVE-2014-878.svg)

## CVE-2014-8682
 Multiple SQL injection vulnerabilities in Gogs (aka Go Git Service) 0.3.1-9 through 0.5.x before 0.5.6.1105 Beta allow remote attackers to execute arbitrary SQL commands via the q parameter to (1) api/v1/repos/search, which is not properly handled in models/repo.go, or (2) api/v1/users/search, which is not properly handled in models/user.go.

- [https://github.com/nihal1306/gogs](https://github.com/nihal1306/gogs) : ![starts](https://img.shields.io/github/stars/nihal1306/gogs.svg) ![forks](https://img.shields.io/github/forks/nihal1306/gogs.svg)

## CVE-2014-8610
 AndroidManifest.xml in Android before 5.0.0 does not require the SEND_SMS permission for the SmsReceiver receiver, which allows attackers to send stored SMS messages, and consequently transmit arbitrary new draft SMS messages or trigger additional per-message charges from a network operator for old messages, via a crafted application that broadcasts an intent with the com.android.mms.transaction.MESSAGE_SENT action, aka Bug 17671795.

- [https://github.com/eddieoz/dual-ec-drbg](https://github.com/eddieoz/dual-ec-drbg) : ![starts](https://img.shields.io/github/stars/eddieoz/dual-ec-drbg.svg) ![forks](https://img.shields.io/github/forks/eddieoz/dual-ec-drbg.svg)

## CVE-2014-8609
 The addAccount method in src/com/android/settings/accounts/AddAccountSettings.java in the Settings application in Android before 5.0.0 does not properly create a PendingIntent, which allows attackers to use the SYSTEM uid for broadcasting an intent with arbitrary component, action, or category information via a third-party authenticator in a crafted application, aka Bug 17356824.

- [https://github.com/MazX0p/CVE-2014-8609-POC](https://github.com/MazX0p/CVE-2014-8609-POC) : ![starts](https://img.shields.io/github/stars/MazX0p/CVE-2014-8609-POC.svg) ![forks](https://img.shields.io/github/forks/MazX0p/CVE-2014-8609-POC.svg)

- [https://github.com/locisvv/Vulnerable-CVE-2014-8609](https://github.com/locisvv/Vulnerable-CVE-2014-8609) : ![starts](https://img.shields.io/github/stars/locisvv/Vulnerable-CVE-2014-8609.svg) ![forks](https://img.shields.io/github/forks/locisvv/Vulnerable-CVE-2014-8609.svg)

- [https://github.com/ratiros01/CVE-2014-8609-exploit](https://github.com/ratiros01/CVE-2014-8609-exploit) : ![starts](https://img.shields.io/github/stars/ratiros01/CVE-2014-8609-exploit.svg) ![forks](https://img.shields.io/github/forks/ratiros01/CVE-2014-8609-exploit.svg)

## CVE-2014-8361
 The miniigd SOAP service in Realtek SDK allows remote attackers to execute arbitrary code via a crafted NewInternalClient request, as exploited in the wild through 2023.

- [https://github.com/krevetkqqq/CVE-2014-8361](https://github.com/krevetkqqq/CVE-2014-8361) : ![starts](https://img.shields.io/github/stars/krevetkqqq/CVE-2014-8361.svg) ![forks](https://img.shields.io/github/forks/krevetkqqq/CVE-2014-8361.svg)

## CVE-2014-8275
 OpenSSL before 0.9.8zd, 1.0.0 before 1.0.0p, and 1.0.1 before 1.0.1k does not enforce certain constraints on certificate data, which allows remote attackers to defeat a fingerprint-based certificate-blacklist protection mechanism by including crafted data within a certificate's unsigned portion, related to crypto/asn1/a_verify.c, crypto/dsa/dsa_asn1.c, crypto/ecdsa/ecs_vrf.c, and crypto/x509/x_all.c.

- [https://github.com/uthrasri/CVE-2014-8275_openssl_g2.5](https://github.com/uthrasri/CVE-2014-8275_openssl_g2.5) : ![starts](https://img.shields.io/github/stars/uthrasri/CVE-2014-8275_openssl_g2.5.svg) ![forks](https://img.shields.io/github/forks/uthrasri/CVE-2014-8275_openssl_g2.5.svg)

- [https://github.com/uthrasri/Openssl_G2.5_CVE-2014-8275](https://github.com/uthrasri/Openssl_G2.5_CVE-2014-8275) : ![starts](https://img.shields.io/github/stars/uthrasri/Openssl_G2.5_CVE-2014-8275.svg) ![forks](https://img.shields.io/github/forks/uthrasri/Openssl_G2.5_CVE-2014-8275.svg)

## CVE-2014-8244
 Linksys SMART WiFi firmware on EA2700 and EA3500 devices; before 2.1.41 build 162351 on E4200v2 and EA4500 devices; before 1.1.41 build 162599 on EA6200 devices; before 1.1.40 build 160989 on EA6300, EA6400, EA6500, and EA6700 devices; and before 1.1.42 build 161129 on EA6900 devices allows remote attackers to obtain sensitive information or modify data via a JNAP action in a JNAP/ HTTP request.

- [https://github.com/JollyJumbuckk/LinksysLeaks](https://github.com/JollyJumbuckk/LinksysLeaks) : ![starts](https://img.shields.io/github/stars/JollyJumbuckk/LinksysLeaks.svg) ![forks](https://img.shields.io/github/forks/JollyJumbuckk/LinksysLeaks.svg)

## CVE-2014-8142
 Use-after-free vulnerability in the process_nested_data function in ext/standard/var_unserializer.re in PHP before 5.4.36, 5.5.x before 5.5.20, and 5.6.x before 5.6.4 allows remote attackers to execute arbitrary code via a crafted unserialize call that leverages improper handling of duplicate keys within the serialized properties of an object, a different vulnerability than CVE-2004-1019.

- [https://github.com/3xp10it/php_cve-2014-8142_cve-2015-0231](https://github.com/3xp10it/php_cve-2014-8142_cve-2015-0231) : ![starts](https://img.shields.io/github/stars/3xp10it/php_cve-2014-8142_cve-2015-0231.svg) ![forks](https://img.shields.io/github/forks/3xp10it/php_cve-2014-8142_cve-2015-0231.svg)

## CVE-2014-8110
 Multiple cross-site scripting (XSS) vulnerabilities in the web based administration console in Apache ActiveMQ 5.x before 5.10.1 allow remote attackers to inject arbitrary web script or HTML via unspecified vectors.

- [https://github.com/tafamace/CVE-2014-8110](https://github.com/tafamace/CVE-2014-8110) : ![starts](https://img.shields.io/github/stars/tafamace/CVE-2014-8110.svg) ![forks](https://img.shields.io/github/forks/tafamace/CVE-2014-8110.svg)

## CVE-2014-7921
 mediaserver in Android 4.0.3 through 5.x before 5.1 allows attackers to gain privileges.  NOTE: This is a different vulnerability than CVE-2014-7920.

- [https://github.com/laginimaineb/cve-2014-7920-7921](https://github.com/laginimaineb/cve-2014-7920-7921) : ![starts](https://img.shields.io/github/stars/laginimaineb/cve-2014-7920-7921.svg) ![forks](https://img.shields.io/github/forks/laginimaineb/cve-2014-7920-7921.svg)

## CVE-2014-7920
 mediaserver in Android 2.2 through 5.x before 5.1 allows attackers to gain privileges.  NOTE: This is a different vulnerability than CVE-2014-7921.

- [https://github.com/laginimaineb/cve-2014-7920-7921](https://github.com/laginimaineb/cve-2014-7920-7921) : ![starts](https://img.shields.io/github/stars/laginimaineb/cve-2014-7920-7921.svg) ![forks](https://img.shields.io/github/forks/laginimaineb/cve-2014-7920-7921.svg)

- [https://github.com/Vinc3nt4H/cve-2014-7920-7921_update](https://github.com/Vinc3nt4H/cve-2014-7920-7921_update) : ![starts](https://img.shields.io/github/stars/Vinc3nt4H/cve-2014-7920-7921_update.svg) ![forks](https://img.shields.io/github/forks/Vinc3nt4H/cve-2014-7920-7921_update.svg)

## CVE-2014-7912
 The get_option function in dhcp.c in dhcpcd before 6.2.0, as used in dhcpcd 5.x in Android before 5.1 and other products, does not validate the relationship between length fields and the amount of data, which allows remote DHCP servers to execute arbitrary code or cause a denial of service (memory corruption) via a large length value of an option in a DHCPACK message.

- [https://github.com/vaginessa/cve-2014-7912](https://github.com/vaginessa/cve-2014-7912) : ![starts](https://img.shields.io/github/stars/vaginessa/cve-2014-7912.svg) ![forks](https://img.shields.io/github/forks/vaginessa/cve-2014-7912.svg)

## CVE-2014-7911
 luni/src/main/java/java/io/ObjectInputStream.java in the java.io.ObjectInputStream implementation in Android before 5.0.0 does not verify that deserialization will result in an object that met the requirements for serialization, which allows attackers to execute arbitrary code via a crafted finalize method for a serialized object in an ArrayMap Parcel within an intent sent to system_service, as demonstrated by the finalize method of android.os.BinderProxy, aka Bug 15874291.

- [https://github.com/retme7/CVE-2014-7911_poc](https://github.com/retme7/CVE-2014-7911_poc) : ![starts](https://img.shields.io/github/stars/retme7/CVE-2014-7911_poc.svg) ![forks](https://img.shields.io/github/forks/retme7/CVE-2014-7911_poc.svg)

- [https://github.com/retme7/CVE-2014-4322_poc](https://github.com/retme7/CVE-2014-4322_poc) : ![starts](https://img.shields.io/github/stars/retme7/CVE-2014-4322_poc.svg) ![forks](https://img.shields.io/github/forks/retme7/CVE-2014-4322_poc.svg)

- [https://github.com/GeneBlue/cve-2014-7911-exp](https://github.com/GeneBlue/cve-2014-7911-exp) : ![starts](https://img.shields.io/github/stars/GeneBlue/cve-2014-7911-exp.svg) ![forks](https://img.shields.io/github/forks/GeneBlue/cve-2014-7911-exp.svg)

- [https://github.com/heeeeen/CVE-2014-7911poc](https://github.com/heeeeen/CVE-2014-7911poc) : ![starts](https://img.shields.io/github/stars/heeeeen/CVE-2014-7911poc.svg) ![forks](https://img.shields.io/github/forks/heeeeen/CVE-2014-7911poc.svg)

- [https://github.com/ele7enxxh/CVE-2014-7911](https://github.com/ele7enxxh/CVE-2014-7911) : ![starts](https://img.shields.io/github/stars/ele7enxxh/CVE-2014-7911.svg) ![forks](https://img.shields.io/github/forks/ele7enxxh/CVE-2014-7911.svg)

- [https://github.com/koozxcv/CVE-2014-7911-CVE-2014-4322_get_root_privilege](https://github.com/koozxcv/CVE-2014-7911-CVE-2014-4322_get_root_privilege) : ![starts](https://img.shields.io/github/stars/koozxcv/CVE-2014-7911-CVE-2014-4322_get_root_privilege.svg) ![forks](https://img.shields.io/github/forks/koozxcv/CVE-2014-7911-CVE-2014-4322_get_root_privilege.svg)

- [https://github.com/koozxcv/CVE-2014-7911](https://github.com/koozxcv/CVE-2014-7911) : ![starts](https://img.shields.io/github/stars/koozxcv/CVE-2014-7911.svg) ![forks](https://img.shields.io/github/forks/koozxcv/CVE-2014-7911.svg)

- [https://github.com/vaginessa/cve-2014-7912](https://github.com/vaginessa/cve-2014-7912) : ![starts](https://img.shields.io/github/stars/vaginessa/cve-2014-7912.svg) ![forks](https://img.shields.io/github/forks/vaginessa/cve-2014-7912.svg)

## CVE-2014-7816
 Directory traversal vulnerability in JBoss Undertow 1.0.x before 1.0.17, 1.1.x before 1.1.0.CR5, and 1.2.x before 1.2.0.Beta3, when running on Windows, allows remote attackers to read arbitrary files via a .. (dot dot) in a resource URI.

- [https://github.com/shoucheng3/undertow-io__undertow_CVE-2014-7816_1-0-16-Final](https://github.com/shoucheng3/undertow-io__undertow_CVE-2014-7816_1-0-16-Final) : ![starts](https://img.shields.io/github/stars/shoucheng3/undertow-io__undertow_CVE-2014-7816_1-0-16-Final.svg) ![forks](https://img.shields.io/github/forks/shoucheng3/undertow-io__undertow_CVE-2014-7816_1-0-16-Final.svg)

## CVE-2014-7236
 Eval injection vulnerability in lib/TWiki/Plugins.pm in TWiki before 6.0.1 allows remote attackers to execute arbitrary Perl code via the debugenableplugins parameter to do/view/Main/WebHome.

- [https://github.com/m0nad/CVE-2014-7236_Exploit](https://github.com/m0nad/CVE-2014-7236_Exploit) : ![starts](https://img.shields.io/github/stars/m0nad/CVE-2014-7236_Exploit.svg) ![forks](https://img.shields.io/github/forks/m0nad/CVE-2014-7236_Exploit.svg)

## CVE-2014-7205
 Eval injection vulnerability in the internals.batch function in lib/batch.js in the bassmaster plugin before 1.5.2 for the hapi server framework for Node.js allows remote attackers to execute arbitrary Javascript code via unspecified vectors.

- [https://github.com/maximilianmarx/bassmaster-rce](https://github.com/maximilianmarx/bassmaster-rce) : ![starts](https://img.shields.io/github/stars/maximilianmarx/bassmaster-rce.svg) ![forks](https://img.shields.io/github/forks/maximilianmarx/bassmaster-rce.svg)

- [https://github.com/AndrewTrube/CVE-2014-7205](https://github.com/AndrewTrube/CVE-2014-7205) : ![starts](https://img.shields.io/github/stars/AndrewTrube/CVE-2014-7205.svg) ![forks](https://img.shields.io/github/forks/AndrewTrube/CVE-2014-7205.svg)

## CVE-2014-7169
 GNU Bash through 4.3 bash43-025 processes trailing strings after certain malformed function definitions in the values of environment variables, which allows remote attackers to write to files or possibly have unknown other impact via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution.  NOTE: this vulnerability exists because of an incomplete fix for CVE-2014-6271.

- [https://github.com/chef-boneyard/bash-shellshock](https://github.com/chef-boneyard/bash-shellshock) : ![starts](https://img.shields.io/github/stars/chef-boneyard/bash-shellshock.svg) ![forks](https://img.shields.io/github/forks/chef-boneyard/bash-shellshock.svg)

- [https://github.com/Gobinath-B/SHELL-SCHOCK](https://github.com/Gobinath-B/SHELL-SCHOCK) : ![starts](https://img.shields.io/github/stars/Gobinath-B/SHELL-SCHOCK.svg) ![forks](https://img.shields.io/github/forks/Gobinath-B/SHELL-SCHOCK.svg)

- [https://github.com/Kushiro45/shellshock-poc-cve-2014-7169](https://github.com/Kushiro45/shellshock-poc-cve-2014-7169) : ![starts](https://img.shields.io/github/stars/Kushiro45/shellshock-poc-cve-2014-7169.svg) ![forks](https://img.shields.io/github/forks/Kushiro45/shellshock-poc-cve-2014-7169.svg)

- [https://github.com/gina-alaska/bash-cve-2014-7169-cookbook](https://github.com/gina-alaska/bash-cve-2014-7169-cookbook) : ![starts](https://img.shields.io/github/stars/gina-alaska/bash-cve-2014-7169-cookbook.svg) ![forks](https://img.shields.io/github/forks/gina-alaska/bash-cve-2014-7169-cookbook.svg)

- [https://github.com/renanvicente/puppet-shellshock](https://github.com/renanvicente/puppet-shellshock) : ![starts](https://img.shields.io/github/stars/renanvicente/puppet-shellshock.svg) ![forks](https://img.shields.io/github/forks/renanvicente/puppet-shellshock.svg)

- [https://github.com/ajansha/shellshock](https://github.com/ajansha/shellshock) : ![starts](https://img.shields.io/github/stars/ajansha/shellshock.svg) ![forks](https://img.shields.io/github/forks/ajansha/shellshock.svg)

## CVE-2014-6721
 The Pharmaguideline (aka com.pharmaguideline) application 1.2.0 for Android does not verify X.509 certificates from SSL servers, which allows man-in-the-middle attackers to spoof servers and obtain sensitive information via a crafted certificate.

- [https://github.com/sagisar1/CVE-2014-6721-exploit-Shellshock](https://github.com/sagisar1/CVE-2014-6721-exploit-Shellshock) : ![starts](https://img.shields.io/github/stars/sagisar1/CVE-2014-6721-exploit-Shellshock.svg) ![forks](https://img.shields.io/github/forks/sagisar1/CVE-2014-6721-exploit-Shellshock.svg)

## CVE-2014-6598
 Unspecified vulnerability in the Oracle Communications Diameter Signaling Router component in Oracle Communications Applications 3.x, 4.x, and 5.0 allows remote attackers to affect confidentiality, integrity, and availability via vectors related to Signaling - DPI.

- [https://github.com/KPN-CISO/DRA_writeup](https://github.com/KPN-CISO/DRA_writeup) : ![starts](https://img.shields.io/github/stars/KPN-CISO/DRA_writeup.svg) ![forks](https://img.shields.io/github/forks/KPN-CISO/DRA_writeup.svg)

## CVE-2014-6577
 Unspecified vulnerability in the XML Developer's Kit for C component in Oracle Database Server 11.2.0.3, 11.2.0.4, 12.1.0.1, and 12.1.0.2 allows remote authenticated users to affect confidentiality via unknown vectors.  NOTE: the previous information is from the January 2015 CPU. Oracle has not commented on the original researcher's claim that this is an XML external entity (XXE) vulnerability in the XML parser, which allows attackers to conduct internal port scanning, perform SSRF attacks, or cause a denial of service via a crafted (1) http: or (2) ftp: URI.

- [https://github.com/SecurityArtWork/oracle-xxe-sqli](https://github.com/SecurityArtWork/oracle-xxe-sqli) : ![starts](https://img.shields.io/github/stars/SecurityArtWork/oracle-xxe-sqli.svg) ![forks](https://img.shields.io/github/forks/SecurityArtWork/oracle-xxe-sqli.svg)

## CVE-2014-6332
 OleAut32.dll in OLE in Microsoft Windows Server 2003 SP2, Windows Vista SP2, Windows Server 2008 SP2 and R2 SP1, Windows 7 SP1, Windows 8, Windows 8.1, Windows Server 2012 Gold and R2, and Windows RT Gold and 8.1 allows remote attackers to execute arbitrary code via a crafted web site, as demonstrated by an array-redimensioning attempt that triggers improper handling of a size value in the SafeArrayDimen function, aka "Windows OLE Automation Array Remote Code Execution Vulnerability."

- [https://github.com/MarkoArmitage/metasploit-framework](https://github.com/MarkoArmitage/metasploit-framework) : ![starts](https://img.shields.io/github/stars/MarkoArmitage/metasploit-framework.svg) ![forks](https://img.shields.io/github/forks/MarkoArmitage/metasploit-framework.svg)

- [https://github.com/mourr/CVE-2014-6332](https://github.com/mourr/CVE-2014-6332) : ![starts](https://img.shields.io/github/stars/mourr/CVE-2014-6332.svg) ![forks](https://img.shields.io/github/forks/mourr/CVE-2014-6332.svg)

- [https://github.com/tjjh89017/cve-2014-6332](https://github.com/tjjh89017/cve-2014-6332) : ![starts](https://img.shields.io/github/stars/tjjh89017/cve-2014-6332.svg) ![forks](https://img.shields.io/github/forks/tjjh89017/cve-2014-6332.svg)

## CVE-2014-6287
 The findMacroMarker function in parserLib.pas in Rejetto HTTP File Server (aks HFS or HttpFileServer) 2.3x before 2.3c allows remote attackers to execute arbitrary programs via a %00 sequence in a search action.

- [https://github.com/VICXOR/HFSZap](https://github.com/VICXOR/HFSZap) : ![starts](https://img.shields.io/github/stars/VICXOR/HFSZap.svg) ![forks](https://img.shields.io/github/forks/VICXOR/HFSZap.svg)

- [https://github.com/randallbanner/Rejetto-HTTP-File-Server-HFS-2.3.x---Remote-Command-Execution](https://github.com/randallbanner/Rejetto-HTTP-File-Server-HFS-2.3.x---Remote-Command-Execution) : ![starts](https://img.shields.io/github/stars/randallbanner/Rejetto-HTTP-File-Server-HFS-2.3.x---Remote-Command-Execution.svg) ![forks](https://img.shields.io/github/forks/randallbanner/Rejetto-HTTP-File-Server-HFS-2.3.x---Remote-Command-Execution.svg)

- [https://github.com/mrintern/thm_steelmountain_CVE-2014-6287](https://github.com/mrintern/thm_steelmountain_CVE-2014-6287) : ![starts](https://img.shields.io/github/stars/mrintern/thm_steelmountain_CVE-2014-6287.svg) ![forks](https://img.shields.io/github/forks/mrintern/thm_steelmountain_CVE-2014-6287.svg)

- [https://github.com/Nicoslo/Windows-exploitation-Rejetto-HTTP-File-Server-HFS-2.3.x-CVE-2014-6287](https://github.com/Nicoslo/Windows-exploitation-Rejetto-HTTP-File-Server-HFS-2.3.x-CVE-2014-6287) : ![starts](https://img.shields.io/github/stars/Nicoslo/Windows-exploitation-Rejetto-HTTP-File-Server-HFS-2.3.x-CVE-2014-6287.svg) ![forks](https://img.shields.io/github/forks/Nicoslo/Windows-exploitation-Rejetto-HTTP-File-Server-HFS-2.3.x-CVE-2014-6287.svg)

- [https://github.com/roughiz/cve-2014-6287.py](https://github.com/roughiz/cve-2014-6287.py) : ![starts](https://img.shields.io/github/stars/roughiz/cve-2014-6287.py.svg) ![forks](https://img.shields.io/github/forks/roughiz/cve-2014-6287.py.svg)

- [https://github.com/10cks/CVE-2014-6287](https://github.com/10cks/CVE-2014-6287) : ![starts](https://img.shields.io/github/stars/10cks/CVE-2014-6287.svg) ![forks](https://img.shields.io/github/forks/10cks/CVE-2014-6287.svg)

- [https://github.com/zhsh9/CVE-2014-6287](https://github.com/zhsh9/CVE-2014-6287) : ![starts](https://img.shields.io/github/stars/zhsh9/CVE-2014-6287.svg) ![forks](https://img.shields.io/github/forks/zhsh9/CVE-2014-6287.svg)

- [https://github.com/jagg3rsec/CVE-2014-6287](https://github.com/jagg3rsec/CVE-2014-6287) : ![starts](https://img.shields.io/github/stars/jagg3rsec/CVE-2014-6287.svg) ![forks](https://img.shields.io/github/forks/jagg3rsec/CVE-2014-6287.svg)

- [https://github.com/nika0x38/CVE-2014-6287](https://github.com/nika0x38/CVE-2014-6287) : ![starts](https://img.shields.io/github/stars/nika0x38/CVE-2014-6287.svg) ![forks](https://img.shields.io/github/forks/nika0x38/CVE-2014-6287.svg)

- [https://github.com/Z3R0space/CVE-2014-6287](https://github.com/Z3R0space/CVE-2014-6287) : ![starts](https://img.shields.io/github/stars/Z3R0space/CVE-2014-6287.svg) ![forks](https://img.shields.io/github/forks/Z3R0space/CVE-2014-6287.svg)

- [https://github.com/francescobrina/hfs-cve-2014-6287-exploit](https://github.com/francescobrina/hfs-cve-2014-6287-exploit) : ![starts](https://img.shields.io/github/stars/francescobrina/hfs-cve-2014-6287-exploit.svg) ![forks](https://img.shields.io/github/forks/francescobrina/hfs-cve-2014-6287-exploit.svg)

- [https://github.com/wizardy0ga/THM-Steel_Mountain-CVE-2014-6287](https://github.com/wizardy0ga/THM-Steel_Mountain-CVE-2014-6287) : ![starts](https://img.shields.io/github/stars/wizardy0ga/THM-Steel_Mountain-CVE-2014-6287.svg) ![forks](https://img.shields.io/github/forks/wizardy0ga/THM-Steel_Mountain-CVE-2014-6287.svg)

- [https://github.com/JoaZ94/rejjeto_hfs-rce-exploit-cve-2014-6287](https://github.com/JoaZ94/rejjeto_hfs-rce-exploit-cve-2014-6287) : ![starts](https://img.shields.io/github/stars/JoaZ94/rejjeto_hfs-rce-exploit-cve-2014-6287.svg) ![forks](https://img.shields.io/github/forks/JoaZ94/rejjeto_hfs-rce-exploit-cve-2014-6287.svg)

- [https://github.com/rahisec/rejetto-http-file-server-2.3.x-RCE-exploit-CVE-2014-6287](https://github.com/rahisec/rejetto-http-file-server-2.3.x-RCE-exploit-CVE-2014-6287) : ![starts](https://img.shields.io/github/stars/rahisec/rejetto-http-file-server-2.3.x-RCE-exploit-CVE-2014-6287.svg) ![forks](https://img.shields.io/github/forks/rahisec/rejetto-http-file-server-2.3.x-RCE-exploit-CVE-2014-6287.svg)

- [https://github.com/xyzzklk/HFS_Strike](https://github.com/xyzzklk/HFS_Strike) : ![starts](https://img.shields.io/github/stars/xyzzklk/HFS_Strike.svg) ![forks](https://img.shields.io/github/forks/xyzzklk/HFS_Strike.svg)

- [https://github.com/abanop22333/Steel-Mountain-TryHackMe-Walkthrough-Windows-Privilege-Escalation-HFS-RCE](https://github.com/abanop22333/Steel-Mountain-TryHackMe-Walkthrough-Windows-Privilege-Escalation-HFS-RCE) : ![starts](https://img.shields.io/github/stars/abanop22333/Steel-Mountain-TryHackMe-Walkthrough-Windows-Privilege-Escalation-HFS-RCE.svg) ![forks](https://img.shields.io/github/forks/abanop22333/Steel-Mountain-TryHackMe-Walkthrough-Windows-Privilege-Escalation-HFS-RCE.svg)

- [https://github.com/R3fr4kt/Optimum](https://github.com/R3fr4kt/Optimum) : ![starts](https://img.shields.io/github/stars/R3fr4kt/Optimum.svg) ![forks](https://img.shields.io/github/forks/R3fr4kt/Optimum.svg)

## CVE-2014-6271
 GNU Bash through 4.3 processes trailing strings after function definitions in the values of environment variables, which allows remote attackers to execute arbitrary code via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution, aka "ShellShock."  NOTE: the original fix for this issue was incorrect; CVE-2014-7169 has been assigned to cover the vulnerability that is still present after the incorrect fix.

- [https://github.com/opsxcq/exploit-CVE-2014-6271](https://github.com/opsxcq/exploit-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/opsxcq/exploit-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/opsxcq/exploit-CVE-2014-6271.svg)

- [https://github.com/capture0x/XSHOCK](https://github.com/capture0x/XSHOCK) : ![starts](https://img.shields.io/github/stars/capture0x/XSHOCK.svg) ![forks](https://img.shields.io/github/forks/capture0x/XSHOCK.svg)

- [https://github.com/scottjpack/shellshock_scanner](https://github.com/scottjpack/shellshock_scanner) : ![starts](https://img.shields.io/github/stars/scottjpack/shellshock_scanner.svg) ![forks](https://img.shields.io/github/forks/scottjpack/shellshock_scanner.svg)

- [https://github.com/hmlio/vaas-cve-2014-6271](https://github.com/hmlio/vaas-cve-2014-6271) : ![starts](https://img.shields.io/github/stars/hmlio/vaas-cve-2014-6271.svg) ![forks](https://img.shields.io/github/forks/hmlio/vaas-cve-2014-6271.svg)

- [https://github.com/b4keSn4ke/CVE-2014-6271](https://github.com/b4keSn4ke/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/b4keSn4ke/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/b4keSn4ke/CVE-2014-6271.svg)

- [https://github.com/cj1324/CGIShell](https://github.com/cj1324/CGIShell) : ![starts](https://img.shields.io/github/stars/cj1324/CGIShell.svg) ![forks](https://img.shields.io/github/forks/cj1324/CGIShell.svg)

- [https://github.com/francisck/shellshock-cgi](https://github.com/francisck/shellshock-cgi) : ![starts](https://img.shields.io/github/stars/francisck/shellshock-cgi.svg) ![forks](https://img.shields.io/github/forks/francisck/shellshock-cgi.svg)

- [https://github.com/indiandragon/Shellshock-Vulnerability-Scan](https://github.com/indiandragon/Shellshock-Vulnerability-Scan) : ![starts](https://img.shields.io/github/stars/indiandragon/Shellshock-Vulnerability-Scan.svg) ![forks](https://img.shields.io/github/forks/indiandragon/Shellshock-Vulnerability-Scan.svg)

- [https://github.com/P0cL4bs/ShellShock-CGI-Scan](https://github.com/P0cL4bs/ShellShock-CGI-Scan) : ![starts](https://img.shields.io/github/stars/P0cL4bs/ShellShock-CGI-Scan.svg) ![forks](https://img.shields.io/github/forks/P0cL4bs/ShellShock-CGI-Scan.svg)

- [https://github.com/npm/ansible-bashpocalypse](https://github.com/npm/ansible-bashpocalypse) : ![starts](https://img.shields.io/github/stars/npm/ansible-bashpocalypse.svg) ![forks](https://img.shields.io/github/forks/npm/ansible-bashpocalypse.svg)

- [https://github.com/J0hnTh3Kn1ght/CVE-2014-6271](https://github.com/J0hnTh3Kn1ght/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/J0hnTh3Kn1ght/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/J0hnTh3Kn1ght/CVE-2014-6271.svg)

- [https://github.com/zalalov/CVE-2014-6271](https://github.com/zalalov/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/zalalov/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/zalalov/CVE-2014-6271.svg)

- [https://github.com/akr3ch/CVE-2014-6271](https://github.com/akr3ch/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/akr3ch/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/akr3ch/CVE-2014-6271.svg)

- [https://github.com/ksang/shellshock](https://github.com/ksang/shellshock) : ![starts](https://img.shields.io/github/stars/ksang/shellshock.svg) ![forks](https://img.shields.io/github/forks/ksang/shellshock.svg)

- [https://github.com/securusglobal/BadBash](https://github.com/securusglobal/BadBash) : ![starts](https://img.shields.io/github/stars/securusglobal/BadBash.svg) ![forks](https://img.shields.io/github/forks/securusglobal/BadBash.svg)

- [https://github.com/K3ysTr0K3R/CVE-2014-6271-EXPLOIT](https://github.com/K3ysTr0K3R/CVE-2014-6271-EXPLOIT) : ![starts](https://img.shields.io/github/stars/K3ysTr0K3R/CVE-2014-6271-EXPLOIT.svg) ![forks](https://img.shields.io/github/forks/K3ysTr0K3R/CVE-2014-6271-EXPLOIT.svg)

- [https://github.com/0x00-0x00/CVE-2014-6271](https://github.com/0x00-0x00/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/0x00-0x00/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/0x00-0x00/CVE-2014-6271.svg)

- [https://github.com/akiraaisha/shellshocker-python](https://github.com/akiraaisha/shellshocker-python) : ![starts](https://img.shields.io/github/stars/akiraaisha/shellshocker-python.svg) ![forks](https://img.shields.io/github/forks/akiraaisha/shellshocker-python.svg)

- [https://github.com/RainMak3r/Rainstorm](https://github.com/RainMak3r/Rainstorm) : ![starts](https://img.shields.io/github/stars/RainMak3r/Rainstorm.svg) ![forks](https://img.shields.io/github/forks/RainMak3r/Rainstorm.svg)

- [https://github.com/sch3m4/RIS](https://github.com/sch3m4/RIS) : ![starts](https://img.shields.io/github/stars/sch3m4/RIS.svg) ![forks](https://img.shields.io/github/forks/sch3m4/RIS.svg)

- [https://github.com/r4z0r5/SwissArmyShellshocker](https://github.com/r4z0r5/SwissArmyShellshocker) : ![starts](https://img.shields.io/github/stars/r4z0r5/SwissArmyShellshocker.svg) ![forks](https://img.shields.io/github/forks/r4z0r5/SwissArmyShellshocker.svg)

- [https://github.com/ramnes/pyshellshock](https://github.com/ramnes/pyshellshock) : ![starts](https://img.shields.io/github/stars/ramnes/pyshellshock.svg) ![forks](https://img.shields.io/github/forks/ramnes/pyshellshock.svg)

- [https://github.com/Anklebiter87/Cgi-bin_bash_Reverse](https://github.com/Anklebiter87/Cgi-bin_bash_Reverse) : ![starts](https://img.shields.io/github/stars/Anklebiter87/Cgi-bin_bash_Reverse.svg) ![forks](https://img.shields.io/github/forks/Anklebiter87/Cgi-bin_bash_Reverse.svg)

- [https://github.com/proclnas/ShellShock-CGI-Scan](https://github.com/proclnas/ShellShock-CGI-Scan) : ![starts](https://img.shields.io/github/stars/proclnas/ShellShock-CGI-Scan.svg) ![forks](https://img.shields.io/github/forks/proclnas/ShellShock-CGI-Scan.svg)

- [https://github.com/0xN7y/CVE-2014-6271](https://github.com/0xN7y/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/0xN7y/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/0xN7y/CVE-2014-6271.svg)

- [https://github.com/sunnyjiang/shellshocker-android](https://github.com/sunnyjiang/shellshocker-android) : ![starts](https://img.shields.io/github/stars/sunnyjiang/shellshocker-android.svg) ![forks](https://img.shields.io/github/forks/sunnyjiang/shellshocker-android.svg)

- [https://github.com/im2sinister/CVE-2014-6271](https://github.com/im2sinister/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/im2sinister/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/im2sinister/CVE-2014-6271.svg)

- [https://github.com/Any3ite/CVE-2014-6271](https://github.com/Any3ite/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/Any3ite/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/Any3ite/CVE-2014-6271.svg)

- [https://github.com/RadYio/CVE-2014-6271](https://github.com/RadYio/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/RadYio/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/RadYio/CVE-2014-6271.svg)

- [https://github.com/mochizuki875/CVE-2014-6271-Apache-Debian](https://github.com/mochizuki875/CVE-2014-6271-Apache-Debian) : ![starts](https://img.shields.io/github/stars/mochizuki875/CVE-2014-6271-Apache-Debian.svg) ![forks](https://img.shields.io/github/forks/mochizuki875/CVE-2014-6271-Apache-Debian.svg)

- [https://github.com/APSL/salt-shellshock](https://github.com/APSL/salt-shellshock) : ![starts](https://img.shields.io/github/stars/APSL/salt-shellshock.svg) ![forks](https://img.shields.io/github/forks/APSL/salt-shellshock.svg)

- [https://github.com/ryeyao/CVE-2014-6271_Test](https://github.com/ryeyao/CVE-2014-6271_Test) : ![starts](https://img.shields.io/github/stars/ryeyao/CVE-2014-6271_Test.svg) ![forks](https://img.shields.io/github/forks/ryeyao/CVE-2014-6271_Test.svg)

- [https://github.com/gabemarshall/shocknaww](https://github.com/gabemarshall/shocknaww) : ![starts](https://img.shields.io/github/stars/gabemarshall/shocknaww.svg) ![forks](https://img.shields.io/github/forks/gabemarshall/shocknaww.svg)

- [https://github.com/Gurguii/cgi-bin-shellshock](https://github.com/Gurguii/cgi-bin-shellshock) : ![starts](https://img.shields.io/github/stars/Gurguii/cgi-bin-shellshock.svg) ![forks](https://img.shields.io/github/forks/Gurguii/cgi-bin-shellshock.svg)

- [https://github.com/TheRealCiscoo/shellshock-manual-exploitation](https://github.com/TheRealCiscoo/shellshock-manual-exploitation) : ![starts](https://img.shields.io/github/stars/TheRealCiscoo/shellshock-manual-exploitation.svg) ![forks](https://img.shields.io/github/forks/TheRealCiscoo/shellshock-manual-exploitation.svg)

- [https://github.com/TheRealCiscoo/shellshock-poc](https://github.com/TheRealCiscoo/shellshock-poc) : ![starts](https://img.shields.io/github/stars/TheRealCiscoo/shellshock-poc.svg) ![forks](https://img.shields.io/github/forks/TheRealCiscoo/shellshock-poc.svg)

- [https://github.com/themson/shellshock](https://github.com/themson/shellshock) : ![starts](https://img.shields.io/github/stars/themson/shellshock.svg) ![forks](https://img.shields.io/github/forks/themson/shellshock.svg)

- [https://github.com/FREEGUY-6/dmz-security-monitoring-hardening](https://github.com/FREEGUY-6/dmz-security-monitoring-hardening) : ![starts](https://img.shields.io/github/stars/FREEGUY-6/dmz-security-monitoring-hardening.svg) ![forks](https://img.shields.io/github/forks/FREEGUY-6/dmz-security-monitoring-hardening.svg)

- [https://github.com/V3nG4mxV1p3r/Mobile-Drop-Device-SOC-Detection](https://github.com/V3nG4mxV1p3r/Mobile-Drop-Device-SOC-Detection) : ![starts](https://img.shields.io/github/stars/V3nG4mxV1p3r/Mobile-Drop-Device-SOC-Detection.svg) ![forks](https://img.shields.io/github/forks/V3nG4mxV1p3r/Mobile-Drop-Device-SOC-Detection.svg)

- [https://github.com/somhm-solutions/Shell-Shock](https://github.com/somhm-solutions/Shell-Shock) : ![starts](https://img.shields.io/github/stars/somhm-solutions/Shell-Shock.svg) ![forks](https://img.shields.io/github/forks/somhm-solutions/Shell-Shock.svg)

- [https://github.com/MuirlandOracle/CVE-2014-6271-IPFire](https://github.com/MuirlandOracle/CVE-2014-6271-IPFire) : ![starts](https://img.shields.io/github/stars/MuirlandOracle/CVE-2014-6271-IPFire.svg) ![forks](https://img.shields.io/github/forks/MuirlandOracle/CVE-2014-6271-IPFire.svg)

- [https://github.com/352926/shellshock_crawler](https://github.com/352926/shellshock_crawler) : ![starts](https://img.shields.io/github/stars/352926/shellshock_crawler.svg) ![forks](https://img.shields.io/github/forks/352926/shellshock_crawler.svg)

- [https://github.com/wenyu1999/bash-shellshock](https://github.com/wenyu1999/bash-shellshock) : ![starts](https://img.shields.io/github/stars/wenyu1999/bash-shellshock.svg) ![forks](https://img.shields.io/github/forks/wenyu1999/bash-shellshock.svg)

- [https://github.com/cved-sources/cve-2014-6271](https://github.com/cved-sources/cve-2014-6271) : ![starts](https://img.shields.io/github/stars/cved-sources/cve-2014-6271.svg) ![forks](https://img.shields.io/github/forks/cved-sources/cve-2014-6271.svg)

- [https://github.com/achrafzaryouh/CVE-2014-6271](https://github.com/achrafzaryouh/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2014-6271.svg)

- [https://github.com/villadora/CVE-2014-6271](https://github.com/villadora/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/villadora/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/villadora/CVE-2014-6271.svg)

- [https://github.com/AlissonFaoli/Shellshock](https://github.com/AlissonFaoli/Shellshock) : ![starts](https://img.shields.io/github/stars/AlissonFaoli/Shellshock.svg) ![forks](https://img.shields.io/github/forks/AlissonFaoli/Shellshock.svg)

- [https://github.com/knightc0de/Shellshock_vuln_Exploit](https://github.com/knightc0de/Shellshock_vuln_Exploit) : ![starts](https://img.shields.io/github/stars/knightc0de/Shellshock_vuln_Exploit.svg) ![forks](https://img.shields.io/github/forks/knightc0de/Shellshock_vuln_Exploit.svg)

- [https://github.com/Industri4l-H3ll-Xpl0it3rs/CVE-2014-6271-Shellshock](https://github.com/Industri4l-H3ll-Xpl0it3rs/CVE-2014-6271-Shellshock) : ![starts](https://img.shields.io/github/stars/Industri4l-H3ll-Xpl0it3rs/CVE-2014-6271-Shellshock.svg) ![forks](https://img.shields.io/github/forks/Industri4l-H3ll-Xpl0it3rs/CVE-2014-6271-Shellshock.svg)

- [https://github.com/moften/CVE-2014-6271](https://github.com/moften/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/moften/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/moften/CVE-2014-6271.svg)

- [https://github.com/mritunjay-k/CVE-2014-6271](https://github.com/mritunjay-k/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/mritunjay-k/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/mritunjay-k/CVE-2014-6271.svg)

- [https://github.com/rsherstnev/CVE-2014-6271](https://github.com/rsherstnev/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/rsherstnev/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/rsherstnev/CVE-2014-6271.svg)

- [https://github.com/Dilith006/CVE-2014-6271](https://github.com/Dilith006/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/Dilith006/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/Dilith006/CVE-2014-6271.svg)

- [https://github.com/Jonathan1010/CVE-2014-6271](https://github.com/Jonathan1010/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-6271.svg)

- [https://github.com/kaleth4/-CVE-2014-6271](https://github.com/kaleth4/-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/kaleth4/-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/kaleth4/-CVE-2014-6271.svg)

- [https://github.com/Brandaoo/CVE-2014-6271](https://github.com/Brandaoo/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/Brandaoo/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/Brandaoo/CVE-2014-6271.svg)

- [https://github.com/Sindadziy/cve-2014-6271](https://github.com/Sindadziy/cve-2014-6271) : ![starts](https://img.shields.io/github/stars/Sindadziy/cve-2014-6271.svg) ![forks](https://img.shields.io/github/forks/Sindadziy/cve-2014-6271.svg)

- [https://github.com/kowshik-sundararajan/CVE-2014-6271](https://github.com/kowshik-sundararajan/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/kowshik-sundararajan/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/kowshik-sundararajan/CVE-2014-6271.svg)

- [https://github.com/Aruthw/CVE-2014-6271](https://github.com/Aruthw/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/Aruthw/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/Aruthw/CVE-2014-6271.svg)

- [https://github.com/mattclegg/CVE-2014-6271](https://github.com/mattclegg/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/mattclegg/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/mattclegg/CVE-2014-6271.svg)

- [https://github.com/kaleth4/CVE-2014-6271](https://github.com/kaleth4/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/kaleth4/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/kaleth4/CVE-2014-6271.svg)

- [https://github.com/woltage/CVE-2014-6271](https://github.com/woltage/CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/woltage/CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/woltage/CVE-2014-6271.svg)

- [https://github.com/dlitz/bash-cve-2014-6271-fixes](https://github.com/dlitz/bash-cve-2014-6271-fixes) : ![starts](https://img.shields.io/github/stars/dlitz/bash-cve-2014-6271-fixes.svg) ![forks](https://img.shields.io/github/forks/dlitz/bash-cve-2014-6271-fixes.svg)

- [https://github.com/Pilou-Pilou/docker_CVE-2014-6271.](https://github.com/Pilou-Pilou/docker_CVE-2014-6271.) : ![starts](https://img.shields.io/github/stars/Pilou-Pilou/docker_CVE-2014-6271..svg) ![forks](https://img.shields.io/github/forks/Pilou-Pilou/docker_CVE-2014-6271..svg)

- [https://github.com/DrHaitham/CVE-2014-6271-Shellshock-](https://github.com/DrHaitham/CVE-2014-6271-Shellshock-) : ![starts](https://img.shields.io/github/stars/DrHaitham/CVE-2014-6271-Shellshock-.svg) ![forks](https://img.shields.io/github/forks/DrHaitham/CVE-2014-6271-Shellshock-.svg)

- [https://github.com/shawntns/exploit-CVE-2014-6271](https://github.com/shawntns/exploit-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/shawntns/exploit-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/shawntns/exploit-CVE-2014-6271.svg)

- [https://github.com/hanmin0512/CVE-2014-6271_pwnable](https://github.com/hanmin0512/CVE-2014-6271_pwnable) : ![starts](https://img.shields.io/github/stars/hanmin0512/CVE-2014-6271_pwnable.svg) ![forks](https://img.shields.io/github/forks/hanmin0512/CVE-2014-6271_pwnable.svg)

- [https://github.com/rashmikadileeshara/CVE-2014-6271-Shellshock-](https://github.com/rashmikadileeshara/CVE-2014-6271-Shellshock-) : ![starts](https://img.shields.io/github/stars/rashmikadileeshara/CVE-2014-6271-Shellshock-.svg) ![forks](https://img.shields.io/github/forks/rashmikadileeshara/CVE-2014-6271-Shellshock-.svg)

- [https://github.com/YunchoHang/CVE-2014-6271-SHELLSHOCK](https://github.com/YunchoHang/CVE-2014-6271-SHELLSHOCK) : ![starts](https://img.shields.io/github/stars/YunchoHang/CVE-2014-6271-SHELLSHOCK.svg) ![forks](https://img.shields.io/github/forks/YunchoHang/CVE-2014-6271-SHELLSHOCK.svg)

- [https://github.com/caverm/Shellshock_CVE-2014-6271](https://github.com/caverm/Shellshock_CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/caverm/Shellshock_CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/caverm/Shellshock_CVE-2014-6271.svg)

- [https://github.com/rrreeeyyy/cve-2014-6271-spec](https://github.com/rrreeeyyy/cve-2014-6271-spec) : ![starts](https://img.shields.io/github/stars/rrreeeyyy/cve-2014-6271-spec.svg) ![forks](https://img.shields.io/github/forks/rrreeeyyy/cve-2014-6271-spec.svg)

- [https://github.com/cyberharsh/Shellbash-CVE-2014-6271](https://github.com/cyberharsh/Shellbash-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/cyberharsh/Shellbash-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/cyberharsh/Shellbash-CVE-2014-6271.svg)

- [https://github.com/andres101c/Shellshock-CVE-2014-6271](https://github.com/andres101c/Shellshock-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/andres101c/Shellshock-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/andres101c/Shellshock-CVE-2014-6271.svg)

- [https://github.com/w4fz5uck5/ShockZaum-CVE-2014-6271](https://github.com/w4fz5uck5/ShockZaum-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/w4fz5uck5/ShockZaum-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/w4fz5uck5/ShockZaum-CVE-2014-6271.svg)

- [https://github.com/kelleykong/cve-2014-6271-mengjia-kong](https://github.com/kelleykong/cve-2014-6271-mengjia-kong) : ![starts](https://img.shields.io/github/stars/kelleykong/cve-2014-6271-mengjia-kong.svg) ![forks](https://img.shields.io/github/forks/kelleykong/cve-2014-6271-mengjia-kong.svg)

- [https://github.com/jblaine/cookbook-bash-CVE-2014-6271](https://github.com/jblaine/cookbook-bash-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/jblaine/cookbook-bash-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/jblaine/cookbook-bash-CVE-2014-6271.svg)

- [https://github.com/alexgar207/Shellshock-Attack-CVE--2014-6271-](https://github.com/alexgar207/Shellshock-Attack-CVE--2014-6271-) : ![starts](https://img.shields.io/github/stars/alexgar207/Shellshock-Attack-CVE--2014-6271-.svg) ![forks](https://img.shields.io/github/forks/alexgar207/Shellshock-Attack-CVE--2014-6271-.svg)

- [https://github.com/ilismal/Nessus_CVE-2014-6271_check](https://github.com/ilismal/Nessus_CVE-2014-6271_check) : ![starts](https://img.shields.io/github/stars/ilismal/Nessus_CVE-2014-6271_check.svg) ![forks](https://img.shields.io/github/forks/ilismal/Nessus_CVE-2014-6271_check.svg)

- [https://github.com/ryancnelson/patched-bash-4.3](https://github.com/ryancnelson/patched-bash-4.3) : ![starts](https://img.shields.io/github/stars/ryancnelson/patched-bash-4.3.svg) ![forks](https://img.shields.io/github/forks/ryancnelson/patched-bash-4.3.svg)

- [https://github.com/huanlu/cve-2014-6271-huan-lu](https://github.com/huanlu/cve-2014-6271-huan-lu) : ![starts](https://img.shields.io/github/stars/huanlu/cve-2014-6271-huan-lu.svg) ![forks](https://img.shields.io/github/forks/huanlu/cve-2014-6271-huan-lu.svg)

- [https://github.com/CyberCTF/vulhub-bash-cve-2014-6271](https://github.com/CyberCTF/vulhub-bash-cve-2014-6271) : ![starts](https://img.shields.io/github/stars/CyberCTF/vulhub-bash-cve-2014-6271.svg) ![forks](https://img.shields.io/github/forks/CyberCTF/vulhub-bash-cve-2014-6271.svg)

- [https://github.com/Sindayifu/CVE-2019-14287-CVE-2014-6271](https://github.com/Sindayifu/CVE-2019-14287-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/Sindayifu/CVE-2019-14287-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/Sindayifu/CVE-2019-14287-CVE-2014-6271.svg)

- [https://github.com/anujbhan/shellshock-victim-host](https://github.com/anujbhan/shellshock-victim-host) : ![starts](https://img.shields.io/github/stars/anujbhan/shellshock-victim-host.svg) ![forks](https://img.shields.io/github/forks/anujbhan/shellshock-victim-host.svg)

- [https://github.com/renanvicente/puppet-shellshock](https://github.com/renanvicente/puppet-shellshock) : ![starts](https://img.shields.io/github/stars/renanvicente/puppet-shellshock.svg) ![forks](https://img.shields.io/github/forks/renanvicente/puppet-shellshock.svg)

- [https://github.com/teedeedubya/bash-fix-exploit](https://github.com/teedeedubya/bash-fix-exploit) : ![starts](https://img.shields.io/github/stars/teedeedubya/bash-fix-exploit.svg) ![forks](https://img.shields.io/github/forks/teedeedubya/bash-fix-exploit.svg)

- [https://github.com/FilipStudeny/-CVE-2014-6271-Shellshock-Remote-Command-Injection-](https://github.com/FilipStudeny/-CVE-2014-6271-Shellshock-Remote-Command-Injection-) : ![starts](https://img.shields.io/github/stars/FilipStudeny/-CVE-2014-6271-Shellshock-Remote-Command-Injection-.svg) ![forks](https://img.shields.io/github/forks/FilipStudeny/-CVE-2014-6271-Shellshock-Remote-Command-Injection-.svg)

- [https://github.com/justzx2011/bash-up](https://github.com/justzx2011/bash-up) : ![starts](https://img.shields.io/github/stars/justzx2011/bash-up.svg) ![forks](https://img.shields.io/github/forks/justzx2011/bash-up.svg)

- [https://github.com/RAJMadhusankha/Shellshock-CVE-2014-6271-Exploitation-and-Analysis](https://github.com/RAJMadhusankha/Shellshock-CVE-2014-6271-Exploitation-and-Analysis) : ![starts](https://img.shields.io/github/stars/RAJMadhusankha/Shellshock-CVE-2014-6271-Exploitation-and-Analysis.svg) ![forks](https://img.shields.io/github/forks/RAJMadhusankha/Shellshock-CVE-2014-6271-Exploitation-and-Analysis.svg)

- [https://github.com/u20024804/bash-4.2-fixed-CVE-2014-6271](https://github.com/u20024804/bash-4.2-fixed-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/u20024804/bash-4.2-fixed-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/u20024804/bash-4.2-fixed-CVE-2014-6271.svg)

- [https://github.com/u20024804/bash-4.3-fixed-CVE-2014-6271](https://github.com/u20024804/bash-4.3-fixed-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/u20024804/bash-4.3-fixed-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/u20024804/bash-4.3-fixed-CVE-2014-6271.svg)

- [https://github.com/ariarijp/vagrant-shellshock](https://github.com/ariarijp/vagrant-shellshock) : ![starts](https://img.shields.io/github/stars/ariarijp/vagrant-shellshock.svg) ![forks](https://img.shields.io/github/forks/ariarijp/vagrant-shellshock.svg)

- [https://github.com/u20024804/bash-3.2-fixed-CVE-2014-6271](https://github.com/u20024804/bash-3.2-fixed-CVE-2014-6271) : ![starts](https://img.shields.io/github/stars/u20024804/bash-3.2-fixed-CVE-2014-6271.svg) ![forks](https://img.shields.io/github/forks/u20024804/bash-3.2-fixed-CVE-2014-6271.svg)

- [https://github.com/internero/debian-lenny-bash_3.2.52-cve-2014-6271](https://github.com/internero/debian-lenny-bash_3.2.52-cve-2014-6271) : ![starts](https://img.shields.io/github/stars/internero/debian-lenny-bash_3.2.52-cve-2014-6271.svg) ![forks](https://img.shields.io/github/forks/internero/debian-lenny-bash_3.2.52-cve-2014-6271.svg)

- [https://github.com/heikipikker/shellshock-shell](https://github.com/heikipikker/shellshock-shell) : ![starts](https://img.shields.io/github/stars/heikipikker/shellshock-shell.svg) ![forks](https://img.shields.io/github/forks/heikipikker/shellshock-shell.svg)

- [https://github.com/mgiftson0/linux-env-vars-shellshock-lab](https://github.com/mgiftson0/linux-env-vars-shellshock-lab) : ![starts](https://img.shields.io/github/stars/mgiftson0/linux-env-vars-shellshock-lab.svg) ![forks](https://img.shields.io/github/forks/mgiftson0/linux-env-vars-shellshock-lab.svg)

- [https://github.com/FacundoMfernandez/pentesting-obioba](https://github.com/FacundoMfernandez/pentesting-obioba) : ![starts](https://img.shields.io/github/stars/FacundoMfernandez/pentesting-obioba.svg) ![forks](https://img.shields.io/github/forks/FacundoMfernandez/pentesting-obioba.svg)

- [https://github.com/ItzSteve04/shellshock-linux-host-hardening-lab](https://github.com/ItzSteve04/shellshock-linux-host-hardening-lab) : ![starts](https://img.shields.io/github/stars/ItzSteve04/shellshock-linux-host-hardening-lab.svg) ![forks](https://img.shields.io/github/forks/ItzSteve04/shellshock-linux-host-hardening-lab.svg)

- [https://github.com/ajansha/shellshock](https://github.com/ajansha/shellshock) : ![starts](https://img.shields.io/github/stars/ajansha/shellshock.svg) ![forks](https://img.shields.io/github/forks/ajansha/shellshock.svg)

- [https://github.com/mtaha-sec/bash-apocalypse](https://github.com/mtaha-sec/bash-apocalypse) : ![starts](https://img.shields.io/github/stars/mtaha-sec/bash-apocalypse.svg) ![forks](https://img.shields.io/github/forks/mtaha-sec/bash-apocalypse.svg)

- [https://github.com/R3fr4kt/Shocker-TJNULL-OSCP-](https://github.com/R3fr4kt/Shocker-TJNULL-OSCP-) : ![starts](https://img.shields.io/github/stars/R3fr4kt/Shocker-TJNULL-OSCP-.svg) ![forks](https://img.shields.io/github/forks/R3fr4kt/Shocker-TJNULL-OSCP-.svg)

## CVE-2014-5460
 Unrestricted file upload vulnerability in the Tribulant Slideshow Gallery plugin before 1.4.7 for WordPress allows remote authenticated users to execute arbitrary code by uploading a PHP file, then accessing it via a direct request to the file in wp-content/uploads/slideshow-gallery/.

- [https://github.com/F-0x57/CVE-2014-5460](https://github.com/F-0x57/CVE-2014-5460) : ![starts](https://img.shields.io/github/stars/F-0x57/CVE-2014-5460.svg) ![forks](https://img.shields.io/github/forks/F-0x57/CVE-2014-5460.svg)

## CVE-2014-5329
 GIGAPOD file servers (Appliance model and Software model) provide two web interfaces, 80/tcp and 443/tcp for user operation, and 8001/tcp for administrative operation.
8001/tcp is served by a version of Apache HTTP server containing a flaw in handling HTTP requests (CVE-2011-3192), which may lead to a denial-of-service (DoS) condition.

- [https://github.com/warmilk/http-Dos-Attack-Detection](https://github.com/warmilk/http-Dos-Attack-Detection) : ![starts](https://img.shields.io/github/stars/warmilk/http-Dos-Attack-Detection.svg) ![forks](https://img.shields.io/github/forks/warmilk/http-Dos-Attack-Detection.svg)

## CVE-2014-5301
 Directory traversal vulnerability in ServiceDesk Plus MSP v5 to v9.0 v9030; AssetExplorer v4 to v6.1; SupportCenter v5 to v7.9; IT360 v8 to v10.4.

- [https://github.com/AndyCyberSec/OSCP](https://github.com/AndyCyberSec/OSCP) : ![starts](https://img.shields.io/github/stars/AndyCyberSec/OSCP.svg) ![forks](https://img.shields.io/github/forks/AndyCyberSec/OSCP.svg)

## CVE-2014-5284
 host-deny.sh in OSSEC before 2.8.1 writes to temporary files with predictable filenames without verifying ownership, which allows local users to modify access restrictions in hosts.deny and gain root privileges by creating the temporary files before automatic IP blocking is performed.

- [https://github.com/mbadanoiu/CVE-2014-5284](https://github.com/mbadanoiu/CVE-2014-5284) : ![starts](https://img.shields.io/github/stars/mbadanoiu/CVE-2014-5284.svg) ![forks](https://img.shields.io/github/forks/mbadanoiu/CVE-2014-5284.svg)

## CVE-2014-5139
 The ssl_set_client_disabled function in t1_lib.c in OpenSSL 1.0.1 before 1.0.1i allows remote SSL servers to cause a denial of service (NULL pointer dereference and client application crash) via a ServerHello message that includes an SRP ciphersuite without the required negotiation of that ciphersuite with the client.

- [https://github.com/uthrasri/CVE-2014-5139](https://github.com/uthrasri/CVE-2014-5139) : ![starts](https://img.shields.io/github/stars/uthrasri/CVE-2014-5139.svg) ![forks](https://img.shields.io/github/forks/uthrasri/CVE-2014-5139.svg)

- [https://github.com/uthrasri/G2.5_openssl_CVE-2014-5139](https://github.com/uthrasri/G2.5_openssl_CVE-2014-5139) : ![starts](https://img.shields.io/github/stars/uthrasri/G2.5_openssl_CVE-2014-5139.svg) ![forks](https://img.shields.io/github/forks/uthrasri/G2.5_openssl_CVE-2014-5139.svg)

## CVE-2014-4943
 The PPPoL2TP feature in net/l2tp/l2tp_ppp.c in the Linux kernel through 3.15.6 allows local users to gain privileges by leveraging data-structure differences between an l2tp socket and an inet socket.

- [https://github.com/redes-2015/l2tp-socket-bug](https://github.com/redes-2015/l2tp-socket-bug) : ![starts](https://img.shields.io/github/stars/redes-2015/l2tp-socket-bug.svg) ![forks](https://img.shields.io/github/forks/redes-2015/l2tp-socket-bug.svg)

## CVE-2014-4936
 The upgrade functionality in Malwarebytes Anti-Malware (MBAM) consumer before 2.0.3 and Malwarebytes Anti-Exploit (MBAE) consumer 1.04.1.1012 and earlier allow man-in-the-middle attackers to execute arbitrary code by spoofing the update server and uploading an executable.

- [https://github.com/0x3a/CVE-2014-4936](https://github.com/0x3a/CVE-2014-4936) : ![starts](https://img.shields.io/github/stars/0x3a/CVE-2014-4936.svg) ![forks](https://img.shields.io/github/forks/0x3a/CVE-2014-4936.svg)

## CVE-2014-4725
 The MailPoet Newsletters (wysija-newsletters) plugin before 2.6.7 for WordPress allows remote attackers to bypass authentication and execute arbitrary PHP code by uploading a crafted theme using wp-admin/admin-post.php and accessing the theme in wp-content/uploads/wysija/themes/mailp/.

- [https://github.com/AnotherSec/CVE-2014-4725](https://github.com/AnotherSec/CVE-2014-4725) : ![starts](https://img.shields.io/github/stars/AnotherSec/CVE-2014-4725.svg) ![forks](https://img.shields.io/github/forks/AnotherSec/CVE-2014-4725.svg)

## CVE-2014-4699
 The Linux kernel before 3.15.4 on Intel processors does not properly restrict use of a non-canonical value for the saved RIP address in the case of a system call that does not use IRET, which allows local users to leverage a race condition and gain privileges, or cause a denial of service (double fault), via a crafted application that makes ptrace and fork system calls.

- [https://github.com/vnik5287/cve-2014-4699-ptrace](https://github.com/vnik5287/cve-2014-4699-ptrace) : ![starts](https://img.shields.io/github/stars/vnik5287/cve-2014-4699-ptrace.svg) ![forks](https://img.shields.io/github/forks/vnik5287/cve-2014-4699-ptrace.svg)

## CVE-2014-4688
 pfSense before 2.1.4 allows remote authenticated users to execute arbitrary commands via (1) the hostname value to diag_dns.php in a Create Alias action, (2) the smartmonemail value to diag_smart.php, or (3) the database value to status_rrd_graph_img.php.

- [https://github.com/andyfeili/CVE-2014-4688](https://github.com/andyfeili/CVE-2014-4688) : ![starts](https://img.shields.io/github/stars/andyfeili/CVE-2014-4688.svg) ![forks](https://img.shields.io/github/forks/andyfeili/CVE-2014-4688.svg)

- [https://github.com/jaydenblair/CVE-2014-4688-pfsense](https://github.com/jaydenblair/CVE-2014-4688-pfsense) : ![starts](https://img.shields.io/github/stars/jaydenblair/CVE-2014-4688-pfsense.svg) ![forks](https://img.shields.io/github/forks/jaydenblair/CVE-2014-4688-pfsense.svg)

- [https://github.com/note0577/CVE-2014-4688-NodeJs-Exploit](https://github.com/note0577/CVE-2014-4688-NodeJs-Exploit) : ![starts](https://img.shields.io/github/stars/note0577/CVE-2014-4688-NodeJs-Exploit.svg) ![forks](https://img.shields.io/github/forks/note0577/CVE-2014-4688-NodeJs-Exploit.svg)

## CVE-2014-4671
 Adobe Flash Player before 13.0.0.231 and 14.x before 14.0.0.145 on Windows and OS X and before 11.2.202.394 on Linux, Adobe AIR before 14.0.0.137 on Android, Adobe AIR SDK before 14.0.0.137, and Adobe AIR SDK & Compiler before 14.0.0.137 do not properly restrict the SWF file format, which allows remote attackers to conduct cross-site request forgery (CSRF) attacks against JSONP endpoints, and obtain sensitive information, via a crafted OBJECT element with SWF content satisfying the character-set requirements of a callback API.

- [https://github.com/cph/rabl-old](https://github.com/cph/rabl-old) : ![starts](https://img.shields.io/github/stars/cph/rabl-old.svg) ![forks](https://img.shields.io/github/forks/cph/rabl-old.svg)

## CVE-2014-4511
 Gitlist before 0.5.0 allows remote attackers to execute arbitrary commands via shell metacharacters in the file name in the URI of a request for a (1) blame, (2) file, or (3) stats page, as demonstrated by requests to blame/master/, master/, and stats/master/.

- [https://github.com/michaelsss1/gitlist-RCE](https://github.com/michaelsss1/gitlist-RCE) : ![starts](https://img.shields.io/github/stars/michaelsss1/gitlist-RCE.svg) ![forks](https://img.shields.io/github/forks/michaelsss1/gitlist-RCE.svg)

## CVE-2014-4481
 Integer overflow in CoreGraphics in Apple iOS before 8.1.3, Apple OS X before 10.10.2, and Apple TV before 7.0.3 allows remote attackers to execute arbitrary code or cause a denial of service (application crash) via a crafted PDF document.

- [https://github.com/feliam/CVE-2014-4481](https://github.com/feliam/CVE-2014-4481) : ![starts](https://img.shields.io/github/stars/feliam/CVE-2014-4481.svg) ![forks](https://img.shields.io/github/forks/feliam/CVE-2014-4481.svg)

## CVE-2014-4378
 CoreGraphics in Apple iOS before 8 and Apple TV before 7 allows remote attackers to obtain sensitive information or cause a denial of service (out-of-bounds read and application crash) via a crafted PDF document.

- [https://github.com/feliam/CVE-2014-4378](https://github.com/feliam/CVE-2014-4378) : ![starts](https://img.shields.io/github/stars/feliam/CVE-2014-4378.svg) ![forks](https://img.shields.io/github/forks/feliam/CVE-2014-4378.svg)

## CVE-2014-4377
 Integer overflow in CoreGraphics in Apple iOS before 8 and Apple TV before 7 allows remote attackers to execute arbitrary code or cause a denial of service (application crash) via a crafted PDF document.

- [https://github.com/feliam/CVE-2014-4377](https://github.com/feliam/CVE-2014-4377) : ![starts](https://img.shields.io/github/stars/feliam/CVE-2014-4377.svg) ![forks](https://img.shields.io/github/forks/feliam/CVE-2014-4377.svg)

- [https://github.com/davidmurray/CVE-2014-4377](https://github.com/davidmurray/CVE-2014-4377) : ![starts](https://img.shields.io/github/stars/davidmurray/CVE-2014-4377.svg) ![forks](https://img.shields.io/github/forks/davidmurray/CVE-2014-4377.svg)

## CVE-2014-4323
 The mdp_lut_hw_update function in drivers/video/msm/mdp.c in the MDP display driver for the Linux kernel 3.x, as used in Qualcomm Innovation Center (QuIC) Android contributions for MSM devices and other products, does not validate certain start and length values within an ioctl call, which allows attackers to gain privileges via a crafted application.

- [https://github.com/marcograss/cve-2014-4323](https://github.com/marcograss/cve-2014-4323) : ![starts](https://img.shields.io/github/stars/marcograss/cve-2014-4323.svg) ![forks](https://img.shields.io/github/forks/marcograss/cve-2014-4323.svg)

## CVE-2014-4322
 drivers/misc/qseecom.c in the QSEECOM driver for the Linux kernel 3.x, as used in Qualcomm Innovation Center (QuIC) Android contributions for MSM devices and other products, does not validate certain offset, length, and base values within an ioctl call, which allows attackers to gain privileges or cause a denial of service (memory corruption) via a crafted application.

- [https://github.com/retme7/CVE-2014-4322_poc](https://github.com/retme7/CVE-2014-4322_poc) : ![starts](https://img.shields.io/github/stars/retme7/CVE-2014-4322_poc.svg) ![forks](https://img.shields.io/github/forks/retme7/CVE-2014-4322_poc.svg)

- [https://github.com/laginimaineb/cve-2014-4322](https://github.com/laginimaineb/cve-2014-4322) : ![starts](https://img.shields.io/github/stars/laginimaineb/cve-2014-4322.svg) ![forks](https://img.shields.io/github/forks/laginimaineb/cve-2014-4322.svg)

- [https://github.com/koozxcv/CVE-2014-7911-CVE-2014-4322_get_root_privilege](https://github.com/koozxcv/CVE-2014-7911-CVE-2014-4322_get_root_privilege) : ![starts](https://img.shields.io/github/stars/koozxcv/CVE-2014-7911-CVE-2014-4322_get_root_privilege.svg) ![forks](https://img.shields.io/github/forks/koozxcv/CVE-2014-7911-CVE-2014-4322_get_root_privilege.svg)

- [https://github.com/askk/CVE-2014-4322_adaptation](https://github.com/askk/CVE-2014-4322_adaptation) : ![starts](https://img.shields.io/github/stars/askk/CVE-2014-4322_adaptation.svg) ![forks](https://img.shields.io/github/forks/askk/CVE-2014-4322_adaptation.svg)

- [https://github.com/koozxcv/CVE-2014-4322](https://github.com/koozxcv/CVE-2014-4322) : ![starts](https://img.shields.io/github/stars/koozxcv/CVE-2014-4322.svg) ![forks](https://img.shields.io/github/forks/koozxcv/CVE-2014-4322.svg)

## CVE-2014-4321
 ** RESERVED ** This candidate has been reserved by an organization or individual that will use it when announcing a new security problem.  When the candidate has been publicized, the details for this candidate will be provided.

- [https://github.com/android-rooting-tools/libmsm_vfe_read_exploit](https://github.com/android-rooting-tools/libmsm_vfe_read_exploit) : ![starts](https://img.shields.io/github/stars/android-rooting-tools/libmsm_vfe_read_exploit.svg) ![forks](https://img.shields.io/github/forks/android-rooting-tools/libmsm_vfe_read_exploit.svg)

## CVE-2014-4210
 Unspecified vulnerability in the Oracle WebLogic Server component in Oracle Fusion Middleware 10.0.2.0 and 10.3.6.0 allows remote attackers to affect confidentiality via vectors related to WLS - Web Services.

- [https://github.com/daybreak-kits/weblogicScanner](https://github.com/daybreak-kits/weblogicScanner) : ![starts](https://img.shields.io/github/stars/daybreak-kits/weblogicScanner.svg) ![forks](https://img.shields.io/github/forks/daybreak-kits/weblogicScanner.svg)

- [https://github.com/NoneNotNull/SSRFX](https://github.com/NoneNotNull/SSRFX) : ![starts](https://img.shields.io/github/stars/NoneNotNull/SSRFX.svg) ![forks](https://img.shields.io/github/forks/NoneNotNull/SSRFX.svg)

- [https://github.com/NHPT/WebLogic-SSRF_CVE-2014-4210](https://github.com/NHPT/WebLogic-SSRF_CVE-2014-4210) : ![starts](https://img.shields.io/github/stars/NHPT/WebLogic-SSRF_CVE-2014-4210.svg) ![forks](https://img.shields.io/github/forks/NHPT/WebLogic-SSRF_CVE-2014-4210.svg)

- [https://github.com/unmanarc/CVE-2014-4210-SSRF-PORTSCANNER-POC](https://github.com/unmanarc/CVE-2014-4210-SSRF-PORTSCANNER-POC) : ![starts](https://img.shields.io/github/stars/unmanarc/CVE-2014-4210-SSRF-PORTSCANNER-POC.svg) ![forks](https://img.shields.io/github/forks/unmanarc/CVE-2014-4210-SSRF-PORTSCANNER-POC.svg)

- [https://github.com/ZorvithonLeo/Exploit-CVE-2014-4210-](https://github.com/ZorvithonLeo/Exploit-CVE-2014-4210-) : ![starts](https://img.shields.io/github/stars/ZorvithonLeo/Exploit-CVE-2014-4210-.svg) ![forks](https://img.shields.io/github/forks/ZorvithonLeo/Exploit-CVE-2014-4210-.svg)

## CVE-2014-4140
 Microsoft Internet Explorer 8 through 11 allows remote attackers to bypass the ASLR protection mechanism via a crafted web site, aka "Internet Explorer ASLR Bypass Vulnerability."

- [https://github.com/day6reak/CVE-2014-4140](https://github.com/day6reak/CVE-2014-4140) : ![starts](https://img.shields.io/github/stars/day6reak/CVE-2014-4140.svg) ![forks](https://img.shields.io/github/forks/day6reak/CVE-2014-4140.svg)

## CVE-2014-4114
 Microsoft Windows Vista SP2, Windows Server 2008 SP2 and R2 SP1, Windows 7 SP1, Windows 8, Windows 8.1, Windows Server 2012 Gold and R2, and Windows RT Gold and 8.1 allow remote attackers to execute arbitrary code via a crafted OLE object in an Office document, as exploited in the wild with a "Sandworm" attack in June through October 2014, aka "Windows OLE Remote Code Execution Vulnerability."

- [https://github.com/gousseine-systems/vuln-rabilit-windows7](https://github.com/gousseine-systems/vuln-rabilit-windows7) : ![starts](https://img.shields.io/github/stars/gousseine-systems/vuln-rabilit-windows7.svg) ![forks](https://img.shields.io/github/forks/gousseine-systems/vuln-rabilit-windows7.svg)

## CVE-2014-4113
 win32k.sys in the kernel-mode drivers in Microsoft Windows Server 2003 SP2, Windows Vista SP2, Windows Server 2008 SP2 and R2 SP1, Windows 7 SP1, Windows 8, Windows 8.1, Windows Server 2012 Gold and R2, and Windows RT Gold and 8.1 allows local users to gain privileges via a crafted application, as exploited in the wild in October 2014, aka "Win32k.sys Elevation of Privilege Vulnerability."

- [https://github.com/sam-b/CVE-2014-4113](https://github.com/sam-b/CVE-2014-4113) : ![starts](https://img.shields.io/github/stars/sam-b/CVE-2014-4113.svg) ![forks](https://img.shields.io/github/forks/sam-b/CVE-2014-4113.svg)

- [https://github.com/nsxz/Exploit-CVE-2014-4113](https://github.com/nsxz/Exploit-CVE-2014-4113) : ![starts](https://img.shields.io/github/stars/nsxz/Exploit-CVE-2014-4113.svg) ![forks](https://img.shields.io/github/forks/nsxz/Exploit-CVE-2014-4113.svg)

- [https://github.com/johnjohnsp1/CVE-2014-4113](https://github.com/johnjohnsp1/CVE-2014-4113) : ![starts](https://img.shields.io/github/stars/johnjohnsp1/CVE-2014-4113.svg) ![forks](https://img.shields.io/github/forks/johnjohnsp1/CVE-2014-4113.svg)

- [https://github.com/wikiZ/cve-2014-4113](https://github.com/wikiZ/cve-2014-4113) : ![starts](https://img.shields.io/github/stars/wikiZ/cve-2014-4113.svg) ![forks](https://img.shields.io/github/forks/wikiZ/cve-2014-4113.svg)

## CVE-2014-4109
 Microsoft Internet Explorer 6 through 11 allows remote attackers to execute arbitrary code or cause a denial of service (memory corruption) via a crafted web site, aka "Internet Explorer Memory Corruption Vulnerability," a different vulnerability than CVE-2014-2799, CVE-2014-4059, CVE-2014-4065, CVE-2014-4079, CVE-2014-4081, CVE-2014-4083, CVE-2014-4085, CVE-2014-4088, CVE-2014-4090, CVE-2014-4094, CVE-2014-4097, CVE-2014-4100, CVE-2014-4103, CVE-2014-4104, CVE-2014-4105, CVE-2014-4106, CVE-2014-4107, CVE-2014-4108, CVE-2014-4110, and CVE-2014-4111.

- [https://github.com/day6reak/CVE-2014-4109](https://github.com/day6reak/CVE-2014-4109) : ![starts](https://img.shields.io/github/stars/day6reak/CVE-2014-4109.svg) ![forks](https://img.shields.io/github/forks/day6reak/CVE-2014-4109.svg)

## CVE-2014-4076
 Microsoft Windows Server 2003 SP2 allows local users to gain privileges via a crafted IOCTL call to (1) tcpip.sys or (2) tcpip6.sys, aka "TCP/IP Elevation of Privilege Vulnerability."

- [https://github.com/fungoshacks/CVE-2014-4076](https://github.com/fungoshacks/CVE-2014-4076) : ![starts](https://img.shields.io/github/stars/fungoshacks/CVE-2014-4076.svg) ![forks](https://img.shields.io/github/forks/fungoshacks/CVE-2014-4076.svg)

## CVE-2014-4014
 The capabilities implementation in the Linux kernel before 3.14.8 does not properly consider that namespaces are inapplicable to inodes, which allows local users to bypass intended chmod restrictions by first creating a user namespace, as demonstrated by setting the setgid bit on a file with group ownership of root.

- [https://github.com/vnik5287/cve-2014-4014-privesc](https://github.com/vnik5287/cve-2014-4014-privesc) : ![starts](https://img.shields.io/github/stars/vnik5287/cve-2014-4014-privesc.svg) ![forks](https://img.shields.io/github/forks/vnik5287/cve-2014-4014-privesc.svg)

## CVE-2014-3704
 The expandArguments function in the database abstraction API in Drupal core 7.x before 7.32 does not properly construct prepared statements, which allows remote attackers to conduct SQL injection attacks via an array containing crafted keys.

- [https://github.com/Neldeborg/Drupalgeddon-Python3](https://github.com/Neldeborg/Drupalgeddon-Python3) : ![starts](https://img.shields.io/github/stars/Neldeborg/Drupalgeddon-Python3.svg) ![forks](https://img.shields.io/github/forks/Neldeborg/Drupalgeddon-Python3.svg)

- [https://github.com/happynote3966/CVE-2014-3704](https://github.com/happynote3966/CVE-2014-3704) : ![starts](https://img.shields.io/github/stars/happynote3966/CVE-2014-3704.svg) ![forks](https://img.shields.io/github/forks/happynote3966/CVE-2014-3704.svg)

- [https://github.com/joaomorenorf/CVE-2014-3704](https://github.com/joaomorenorf/CVE-2014-3704) : ![starts](https://img.shields.io/github/stars/joaomorenorf/CVE-2014-3704.svg) ![forks](https://img.shields.io/github/forks/joaomorenorf/CVE-2014-3704.svg)

- [https://github.com/CyberCTF/vulhub-drupal-cve-2014-3704](https://github.com/CyberCTF/vulhub-drupal-cve-2014-3704) : ![starts](https://img.shields.io/github/stars/CyberCTF/vulhub-drupal-cve-2014-3704.svg) ![forks](https://img.shields.io/github/forks/CyberCTF/vulhub-drupal-cve-2014-3704.svg)

- [https://github.com/AleDiBen/Drupalgeddon](https://github.com/AleDiBen/Drupalgeddon) : ![starts](https://img.shields.io/github/stars/AleDiBen/Drupalgeddon.svg) ![forks](https://img.shields.io/github/forks/AleDiBen/Drupalgeddon.svg)

- [https://github.com/adfortunato/metasploitable3-pentest-writeup](https://github.com/adfortunato/metasploitable3-pentest-writeup) : ![starts](https://img.shields.io/github/stars/adfortunato/metasploitable3-pentest-writeup.svg) ![forks](https://img.shields.io/github/forks/adfortunato/metasploitable3-pentest-writeup.svg)

- [https://github.com/fbm31/Audit-BlackBox-Web-to-Root](https://github.com/fbm31/Audit-BlackBox-Web-to-Root) : ![starts](https://img.shields.io/github/stars/fbm31/Audit-BlackBox-Web-to-Root.svg) ![forks](https://img.shields.io/github/forks/fbm31/Audit-BlackBox-Web-to-Root.svg)

- [https://github.com/Mohamed-Koko/vulnhub-DC1-pentest-lab3](https://github.com/Mohamed-Koko/vulnhub-DC1-pentest-lab3) : ![starts](https://img.shields.io/github/stars/Mohamed-Koko/vulnhub-DC1-pentest-lab3.svg) ![forks](https://img.shields.io/github/forks/Mohamed-Koko/vulnhub-DC1-pentest-lab3.svg)

## CVE-2014-3656
 JBoss KeyCloak: XSS in login-status-iframe.html

- [https://github.com/shoucheng3/keycloak__keycloak_CVE-2014-3656_1-0-5-Final](https://github.com/shoucheng3/keycloak__keycloak_CVE-2014-3656_1-0-5-Final) : ![starts](https://img.shields.io/github/stars/shoucheng3/keycloak__keycloak_CVE-2014-3656_1-0-5-Final.svg) ![forks](https://img.shields.io/github/forks/shoucheng3/keycloak__keycloak_CVE-2014-3656_1-0-5-Final.svg)

## CVE-2014-3625
 Directory traversal vulnerability in Pivotal Spring Framework 3.0.4 through 3.2.x before 3.2.12, 4.0.x before 4.0.8, and 4.1.x before 4.1.2 allows remote attackers to read arbitrary files via unspecified vectors, related to static resource handling.

- [https://github.com/ilmila/springcss-cve-2014-3625](https://github.com/ilmila/springcss-cve-2014-3625) : ![starts](https://img.shields.io/github/stars/ilmila/springcss-cve-2014-3625.svg) ![forks](https://img.shields.io/github/forks/ilmila/springcss-cve-2014-3625.svg)

- [https://github.com/gforresu/SpringPathTraversal](https://github.com/gforresu/SpringPathTraversal) : ![starts](https://img.shields.io/github/stars/gforresu/SpringPathTraversal.svg) ![forks](https://img.shields.io/github/forks/gforresu/SpringPathTraversal.svg)

## CVE-2014-3576
 The processControlCommand function in broker/TransportConnection.java in Apache ActiveMQ before 5.11.0 allows remote attackers to cause a denial of service (shutdown) via a shutdown command.

- [https://github.com/shoucheng3/apache__activemq_CVE-2014-3576_5-10-1](https://github.com/shoucheng3/apache__activemq_CVE-2014-3576_5-10-1) : ![starts](https://img.shields.io/github/stars/shoucheng3/apache__activemq_CVE-2014-3576_5-10-1.svg) ![forks](https://img.shields.io/github/forks/shoucheng3/apache__activemq_CVE-2014-3576_5-10-1.svg)

## CVE-2014-3570
 The BN_sqr implementation in OpenSSL before 0.9.8zd, 1.0.0 before 1.0.0p, and 1.0.1 before 1.0.1k does not properly calculate the square of a BIGNUM value, which might make it easier for remote attackers to defeat cryptographic protection mechanisms via unspecified vectors, related to crypto/bn/asm/mips.pl, crypto/bn/asm/x86_64-gcc.c, and crypto/bn/bn_asm.c.

- [https://github.com/uthrasri/CVE-2014-3570](https://github.com/uthrasri/CVE-2014-3570) : ![starts](https://img.shields.io/github/stars/uthrasri/CVE-2014-3570.svg) ![forks](https://img.shields.io/github/forks/uthrasri/CVE-2014-3570.svg)

- [https://github.com/uthrasri/openssl_G2.5_CVE-2014-3570](https://github.com/uthrasri/openssl_G2.5_CVE-2014-3570) : ![starts](https://img.shields.io/github/stars/uthrasri/openssl_G2.5_CVE-2014-3570.svg) ![forks](https://img.shields.io/github/forks/uthrasri/openssl_G2.5_CVE-2014-3570.svg)

- [https://github.com/uthrasri/Openssl_G2.5_CVE-2014-3570_01](https://github.com/uthrasri/Openssl_G2.5_CVE-2014-3570_01) : ![starts](https://img.shields.io/github/stars/uthrasri/Openssl_G2.5_CVE-2014-3570_01.svg) ![forks](https://img.shields.io/github/forks/uthrasri/Openssl_G2.5_CVE-2014-3570_01.svg)

- [https://github.com/uthrasri/CVE-2014-3570_G2.5_openssl_no_patch](https://github.com/uthrasri/CVE-2014-3570_G2.5_openssl_no_patch) : ![starts](https://img.shields.io/github/stars/uthrasri/CVE-2014-3570_G2.5_openssl_no_patch.svg) ![forks](https://img.shields.io/github/forks/uthrasri/CVE-2014-3570_G2.5_openssl_no_patch.svg)

## CVE-2014-3566
 The SSL protocol 3.0, as used in OpenSSL through 1.0.1i and other products, uses nondeterministic CBC padding, which makes it easier for man-in-the-middle attackers to obtain cleartext data via a padding-oracle attack, aka the "POODLE" issue.

- [https://github.com/mpgn/poodle-PoC](https://github.com/mpgn/poodle-PoC) : ![starts](https://img.shields.io/github/stars/mpgn/poodle-PoC.svg) ![forks](https://img.shields.io/github/forks/mpgn/poodle-PoC.svg)

- [https://github.com/anthophilee/A2SV--SSL-VUL-Scan](https://github.com/anthophilee/A2SV--SSL-VUL-Scan) : ![starts](https://img.shields.io/github/stars/anthophilee/A2SV--SSL-VUL-Scan.svg) ![forks](https://img.shields.io/github/forks/anthophilee/A2SV--SSL-VUL-Scan.svg)

- [https://github.com/mikesplain/CVE-2014-3566-poodle-cookbook](https://github.com/mikesplain/CVE-2014-3566-poodle-cookbook) : ![starts](https://img.shields.io/github/stars/mikesplain/CVE-2014-3566-poodle-cookbook.svg) ![forks](https://img.shields.io/github/forks/mikesplain/CVE-2014-3566-poodle-cookbook.svg)

- [https://github.com/GoRuGoo/poodle-attack-sandbox](https://github.com/GoRuGoo/poodle-attack-sandbox) : ![starts](https://img.shields.io/github/stars/GoRuGoo/poodle-attack-sandbox.svg) ![forks](https://img.shields.io/github/forks/GoRuGoo/poodle-attack-sandbox.svg)

- [https://github.com/josecl200/VC-PoodlePOC](https://github.com/josecl200/VC-PoodlePOC) : ![starts](https://img.shields.io/github/stars/josecl200/VC-PoodlePOC.svg) ![forks](https://img.shields.io/github/forks/josecl200/VC-PoodlePOC.svg)

- [https://github.com/uthrasri/openssl_g2.5_CVE-2014-3566](https://github.com/uthrasri/openssl_g2.5_CVE-2014-3566) : ![starts](https://img.shields.io/github/stars/uthrasri/openssl_g2.5_CVE-2014-3566.svg) ![forks](https://img.shields.io/github/forks/uthrasri/openssl_g2.5_CVE-2014-3566.svg)

- [https://github.com/cloudpassage/mangy-beast](https://github.com/cloudpassage/mangy-beast) : ![starts](https://img.shields.io/github/stars/cloudpassage/mangy-beast.svg) ![forks](https://img.shields.io/github/forks/cloudpassage/mangy-beast.svg)

- [https://github.com/jmonge12/Home-Network-Vulnerability-Assessment](https://github.com/jmonge12/Home-Network-Vulnerability-Assessment) : ![starts](https://img.shields.io/github/stars/jmonge12/Home-Network-Vulnerability-Assessment.svg) ![forks](https://img.shields.io/github/forks/jmonge12/Home-Network-Vulnerability-Assessment.svg)

## CVE-2014-3551
 Multiple cross-site scripting (XSS) vulnerabilities in the advanced-grading implementation in Moodle through 2.3.11, 2.4.x before 2.4.11, 2.5.x before 2.5.7, 2.6.x before 2.6.4, and 2.7.x before 2.7.1 allow remote authenticated users to inject arbitrary web script or HTML via a crafted (1) qualification or (2) rating field in a rubric.

- [https://github.com/JavaGarcia/CVE-2014-3551](https://github.com/JavaGarcia/CVE-2014-3551) : ![starts](https://img.shields.io/github/stars/JavaGarcia/CVE-2014-3551.svg) ![forks](https://img.shields.io/github/forks/JavaGarcia/CVE-2014-3551.svg)

## CVE-2014-3507
 Memory leak in d1_both.c in the DTLS implementation in OpenSSL 0.9.8 before 0.9.8zb, 1.0.0 before 1.0.0n, and 1.0.1 before 1.0.1i allows remote attackers to cause a denial of service (memory consumption) via zero-length DTLS fragments that trigger improper handling of the return value of a certain insert function.

- [https://github.com/Satheesh575555/openSSL_1.0.1g_CVE-2014-3507](https://github.com/Satheesh575555/openSSL_1.0.1g_CVE-2014-3507) : ![starts](https://img.shields.io/github/stars/Satheesh575555/openSSL_1.0.1g_CVE-2014-3507.svg) ![forks](https://img.shields.io/github/forks/Satheesh575555/openSSL_1.0.1g_CVE-2014-3507.svg)

## CVE-2014-3466
 Buffer overflow in the read_server_hello function in lib/gnutls_handshake.c in GnuTLS before 3.1.25, 3.2.x before 3.2.15, and 3.3.x before 3.3.4 allows remote servers to cause a denial of service (memory corruption) or possibly execute arbitrary code via a long session id in a ServerHello message.

- [https://github.com/azet/CVE-2014-3466_PoC](https://github.com/azet/CVE-2014-3466_PoC) : ![starts](https://img.shields.io/github/stars/azet/CVE-2014-3466_PoC.svg) ![forks](https://img.shields.io/github/forks/azet/CVE-2014-3466_PoC.svg)

## CVE-2014-3341
 The SNMP module in Cisco NX-OS 7.0(3)N1(1) and earlier on Nexus 5000 and 6000 devices provides different error messages for invalid requests depending on whether the VLAN ID exists, which allows remote attackers to enumerate VLANs via a series of requests, aka Bug ID CSCup85616.

- [https://github.com/ehabhussein/snmpvlan](https://github.com/ehabhussein/snmpvlan) : ![starts](https://img.shields.io/github/stars/ehabhussein/snmpvlan.svg) ![forks](https://img.shields.io/github/forks/ehabhussein/snmpvlan.svg)

## CVE-2014-3206
 Seagate BlackArmor NAS allows remote attackers to execute arbitrary code via the session parameter to localhost/backupmgt/localJob.php or the auth_name parameter to localhost/backupmgmt/pre_connect_check.php.

- [https://github.com/laccart/CVE-2014-3206](https://github.com/laccart/CVE-2014-3206) : ![starts](https://img.shields.io/github/stars/laccart/CVE-2014-3206.svg) ![forks](https://img.shields.io/github/forks/laccart/CVE-2014-3206.svg)

- [https://github.com/Jonathan1010/CVE-2014-3206](https://github.com/Jonathan1010/CVE-2014-3206) : ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-3206.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-3206.svg)

## CVE-2014-3153
 The futex_requeue function in kernel/futex.c in the Linux kernel through 3.14.5 does not ensure that calls have two different futex addresses, which allows local users to gain privileges via a crafted FUTEX_REQUEUE command that facilitates unsafe waiter modification.

- [https://github.com/timwr/CVE-2014-3153](https://github.com/timwr/CVE-2014-3153) : ![starts](https://img.shields.io/github/stars/timwr/CVE-2014-3153.svg) ![forks](https://img.shields.io/github/forks/timwr/CVE-2014-3153.svg)

- [https://github.com/geekben/towelroot](https://github.com/geekben/towelroot) : ![starts](https://img.shields.io/github/stars/geekben/towelroot.svg) ![forks](https://img.shields.io/github/forks/geekben/towelroot.svg)

- [https://github.com/dangtunguyen/TowelRoot](https://github.com/dangtunguyen/TowelRoot) : ![starts](https://img.shields.io/github/stars/dangtunguyen/TowelRoot.svg) ![forks](https://img.shields.io/github/forks/dangtunguyen/TowelRoot.svg)

- [https://github.com/android-rooting-tools/libfutex_exploit](https://github.com/android-rooting-tools/libfutex_exploit) : ![starts](https://img.shields.io/github/stars/android-rooting-tools/libfutex_exploit.svg) ![forks](https://img.shields.io/github/forks/android-rooting-tools/libfutex_exploit.svg)

- [https://github.com/lieanu/CVE-2014-3153](https://github.com/lieanu/CVE-2014-3153) : ![starts](https://img.shields.io/github/stars/lieanu/CVE-2014-3153.svg) ![forks](https://img.shields.io/github/forks/lieanu/CVE-2014-3153.svg)

- [https://github.com/elongl/CVE-2014-3153](https://github.com/elongl/CVE-2014-3153) : ![starts](https://img.shields.io/github/stars/elongl/CVE-2014-3153.svg) ![forks](https://img.shields.io/github/forks/elongl/CVE-2014-3153.svg)

- [https://github.com/zerodavinci/CVE-2014-3153-exploit](https://github.com/zerodavinci/CVE-2014-3153-exploit) : ![starts](https://img.shields.io/github/stars/zerodavinci/CVE-2014-3153-exploit.svg) ![forks](https://img.shields.io/github/forks/zerodavinci/CVE-2014-3153-exploit.svg)

- [https://github.com/sin4ts/CVE2014-3153](https://github.com/sin4ts/CVE2014-3153) : ![starts](https://img.shields.io/github/stars/sin4ts/CVE2014-3153.svg) ![forks](https://img.shields.io/github/forks/sin4ts/CVE2014-3153.svg)

- [https://github.com/lastowl/lg-webos2-root](https://github.com/lastowl/lg-webos2-root) : ![starts](https://img.shields.io/github/stars/lastowl/lg-webos2-root.svg) ![forks](https://img.shields.io/github/forks/lastowl/lg-webos2-root.svg)

- [https://github.com/c3c/CVE-2014-3153](https://github.com/c3c/CVE-2014-3153) : ![starts](https://img.shields.io/github/stars/c3c/CVE-2014-3153.svg) ![forks](https://img.shields.io/github/forks/c3c/CVE-2014-3153.svg)

- [https://github.com/c4mx/Linux-kernel-code-injection_CVE-2014-3153](https://github.com/c4mx/Linux-kernel-code-injection_CVE-2014-3153) : ![starts](https://img.shields.io/github/stars/c4mx/Linux-kernel-code-injection_CVE-2014-3153.svg) ![forks](https://img.shields.io/github/forks/c4mx/Linux-kernel-code-injection_CVE-2014-3153.svg)

## CVE-2014-3120
 The default configuration in Elasticsearch before 1.2 enables dynamic scripting, which allows remote attackers to execute arbitrary MVEL expressions and Java code via the source parameter to _search.  NOTE: this only violates the vendor's intended security policy if the user does not run Elasticsearch in its own independent virtual machine.

- [https://github.com/echohtp/ElasticSearch-CVE-2014-3120](https://github.com/echohtp/ElasticSearch-CVE-2014-3120) : ![starts](https://img.shields.io/github/stars/echohtp/ElasticSearch-CVE-2014-3120.svg) ![forks](https://img.shields.io/github/forks/echohtp/ElasticSearch-CVE-2014-3120.svg)

- [https://github.com/jeffgeiger/es_inject](https://github.com/jeffgeiger/es_inject) : ![starts](https://img.shields.io/github/stars/jeffgeiger/es_inject.svg) ![forks](https://img.shields.io/github/forks/jeffgeiger/es_inject.svg)

- [https://github.com/CyberCTF/vulhub-elasticsearch-cve-2014-3120](https://github.com/CyberCTF/vulhub-elasticsearch-cve-2014-3120) : ![starts](https://img.shields.io/github/stars/CyberCTF/vulhub-elasticsearch-cve-2014-3120.svg) ![forks](https://img.shields.io/github/forks/CyberCTF/vulhub-elasticsearch-cve-2014-3120.svg)

- [https://github.com/xpgdgit/CVE-2014-3120](https://github.com/xpgdgit/CVE-2014-3120) : ![starts](https://img.shields.io/github/stars/xpgdgit/CVE-2014-3120.svg) ![forks](https://img.shields.io/github/forks/xpgdgit/CVE-2014-3120.svg)

- [https://github.com/Dungsocool/CVE-2014-3120](https://github.com/Dungsocool/CVE-2014-3120) : ![starts](https://img.shields.io/github/stars/Dungsocool/CVE-2014-3120.svg) ![forks](https://img.shields.io/github/forks/Dungsocool/CVE-2014-3120.svg)

## CVE-2014-2815
 Microsoft OneNote 2007 SP3 allows remote attackers to execute arbitrary code via a crafted OneNote file that triggers creation of an executable file in a startup folder, aka "OneNote Remote Code Execution Vulnerability."

- [https://github.com/Edubr2020/CABTrap_OneNote2007](https://github.com/Edubr2020/CABTrap_OneNote2007) : ![starts](https://img.shields.io/github/stars/Edubr2020/CABTrap_OneNote2007.svg) ![forks](https://img.shields.io/github/forks/Edubr2020/CABTrap_OneNote2007.svg)

## CVE-2014-2734
 The openssl extension in Ruby 2.x does not properly maintain the state of process memory after a file is reopened, which allows remote attackers to spoof signatures within the context of a Ruby script that attempts signature verification after performing a certain sequence of filesystem operations.  NOTE: this issue has been disputed by the Ruby OpenSSL team and third parties, who state that the original demonstration PoC contains errors and redundant or unnecessarily-complex code that does not appear to be related to a demonstration of the issue. As of 20140502, CVE is not aware of any public comment by the original researcher

- [https://github.com/adrienthebo/cve-2014-2734](https://github.com/adrienthebo/cve-2014-2734) : ![starts](https://img.shields.io/github/stars/adrienthebo/cve-2014-2734.svg) ![forks](https://img.shields.io/github/forks/adrienthebo/cve-2014-2734.svg)

- [https://github.com/gdisneyleugers/CVE-2014-2734](https://github.com/gdisneyleugers/CVE-2014-2734) : ![starts](https://img.shields.io/github/stars/gdisneyleugers/CVE-2014-2734.svg) ![forks](https://img.shields.io/github/forks/gdisneyleugers/CVE-2014-2734.svg)

## CVE-2014-2630
 Unspecified vulnerability in HP Operations Agent 11.00, when Glance is used, allows local users to gain privileges via unknown vectors.

- [https://github.com/redtimmy/perf-exploiter](https://github.com/redtimmy/perf-exploiter) : ![starts](https://img.shields.io/github/stars/redtimmy/perf-exploiter.svg) ![forks](https://img.shields.io/github/forks/redtimmy/perf-exploiter.svg)

## CVE-2014-2383
 dompdf.php in dompdf before 0.6.1, when DOMPDF_ENABLE_PHP is enabled, allows context-dependent attackers to bypass chroot protections and read arbitrary files via a PHP protocol and wrappers in the input_file parameter, as demonstrated by a php://filter/read=convert.base64-encode/resource in the input_file parameter.

- [https://github.com/Relativ3Pa1n/CVE-2014-2383-LFI-to-RCE-Escalation](https://github.com/Relativ3Pa1n/CVE-2014-2383-LFI-to-RCE-Escalation) : ![starts](https://img.shields.io/github/stars/Relativ3Pa1n/CVE-2014-2383-LFI-to-RCE-Escalation.svg) ![forks](https://img.shields.io/github/forks/Relativ3Pa1n/CVE-2014-2383-LFI-to-RCE-Escalation.svg)

## CVE-2014-2324
 Multiple directory traversal vulnerabilities in (1) mod_evhost and (2) mod_simple_vhost in lighttpd before 1.4.35 allow remote attackers to read arbitrary files via a .. (dot dot) in the host name, related to request_check_hostname.

- [https://github.com/sp4c30x1/uc_httpd_exploit](https://github.com/sp4c30x1/uc_httpd_exploit) : ![starts](https://img.shields.io/github/stars/sp4c30x1/uc_httpd_exploit.svg) ![forks](https://img.shields.io/github/forks/sp4c30x1/uc_httpd_exploit.svg)

## CVE-2014-2323
 SQL injection vulnerability in mod_mysql_vhost.c in lighttpd before 1.4.35 allows remote attackers to execute arbitrary SQL commands via the host name, related to request_check_hostname.

- [https://github.com/cirocosta/lighty-sqlinj-demo](https://github.com/cirocosta/lighty-sqlinj-demo) : ![starts](https://img.shields.io/github/stars/cirocosta/lighty-sqlinj-demo.svg) ![forks](https://img.shields.io/github/forks/cirocosta/lighty-sqlinj-demo.svg)

- [https://github.com/Jonathan1010/CVE-2014-2323](https://github.com/Jonathan1010/CVE-2014-2323) : ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-2323.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-2323.svg)

## CVE-2014-2321
 web_shell_cmd.gch on ZTE F460 and F660 cable modems allows remote attackers to obtain administrative access via sendcmd requests, as demonstrated by using "set TelnetCfg" commands to enable a TELNET service with specified credentials.

- [https://github.com/injectionmethod/ZTE-Vuln-4-Skids](https://github.com/injectionmethod/ZTE-Vuln-4-Skids) : ![starts](https://img.shields.io/github/stars/injectionmethod/ZTE-Vuln-4-Skids.svg) ![forks](https://img.shields.io/github/forks/injectionmethod/ZTE-Vuln-4-Skids.svg)

- [https://github.com/Jonathan1010/CVE-2014-2321](https://github.com/Jonathan1010/CVE-2014-2321) : ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-2321.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-2321.svg)

- [https://github.com/injectionmethod/Windows-ZTE-Loader](https://github.com/injectionmethod/Windows-ZTE-Loader) : ![starts](https://img.shields.io/github/stars/injectionmethod/Windows-ZTE-Loader.svg) ![forks](https://img.shields.io/github/forks/injectionmethod/Windows-ZTE-Loader.svg)

## CVE-2014-2064
 The loadUserByUsername function in hudson/security/HudsonPrivateSecurityRealm.java in Jenkins before 1.551 and LTS before 1.532.2 allows remote attackers to determine whether a user exists via vectors related to failed login attempts.

- [https://github.com/Naramsim/Offensive](https://github.com/Naramsim/Offensive) : ![starts](https://img.shields.io/github/stars/Naramsim/Offensive.svg) ![forks](https://img.shields.io/github/forks/Naramsim/Offensive.svg)

## CVE-2014-2023
 Multiple SQL injection vulnerabilities in the Tapatalk plugin 4.9.0 and earlier and 5.x through 5.2.1 for vBulletin allow remote attackers to execute arbitrary SQL commands via a crafted xmlrpc API request to (1) unsubscribe_forum.php or (2) unsubscribe_topic.php in mobiquo/functions/.

- [https://github.com/tintinweb/pub](https://github.com/tintinweb/pub) : ![starts](https://img.shields.io/github/stars/tintinweb/pub.svg) ![forks](https://img.shields.io/github/forks/tintinweb/pub.svg)

## CVE-2014-2022
 SQL injection vulnerability in includes/api/4/breadcrumbs_create.php in vBulletin 4.2.2, 4.2.1, 4.2.0 PL2, and earlier allows remote authenticated users to execute arbitrary SQL commands via the conceptid argument in an xmlrpc API request.

- [https://github.com/tintinweb/pub](https://github.com/tintinweb/pub) : ![starts](https://img.shields.io/github/stars/tintinweb/pub.svg) ![forks](https://img.shields.io/github/forks/tintinweb/pub.svg)

## CVE-2014-2021
 Cross-site scripting (XSS) vulnerability in admincp/apilog.php in vBulletin 4.2.2 and earlier, and 5.0.x through 5.0.5 allows remote authenticated users to inject arbitrary web script or HTML via a crafted XMLRPC API request, as demonstrated using the client name.

- [https://github.com/tintinweb/pub](https://github.com/tintinweb/pub) : ![starts](https://img.shields.io/github/stars/tintinweb/pub.svg) ![forks](https://img.shields.io/github/forks/tintinweb/pub.svg)

## CVE-2014-1904
 Cross-site scripting (XSS) vulnerability in web/servlet/tags/form/FormTag.java in Spring MVC in Spring Framework 3.0.0 before 3.2.8 and 4.0.0 before 4.0.2 allows remote attackers to inject arbitrary web script or HTML via the requested URI in a default action.

- [https://github.com/Naramsim/Offensive](https://github.com/Naramsim/Offensive) : ![starts](https://img.shields.io/github/stars/Naramsim/Offensive.svg) ![forks](https://img.shields.io/github/forks/Naramsim/Offensive.svg)

## CVE-2014-1812
 The Group Policy implementation in Microsoft Windows Vista SP2, Windows Server 2008 SP2 and R2 SP1, Windows 7 SP1, Windows 8, Windows 8.1, and Windows Server 2012 Gold and R2 does not properly handle distribution of passwords, which allows remote authenticated users to obtain sensitive credential information and consequently gain privileges by leveraging access to the SYSVOL share, as exploited in the wild in May 2014, aka "Group Policy Preferences Password Elevation of Privilege Vulnerability."

- [https://github.com/mauricelambert/gpp-encrypt](https://github.com/mauricelambert/gpp-encrypt) : ![starts](https://img.shields.io/github/stars/mauricelambert/gpp-encrypt.svg) ![forks](https://img.shields.io/github/forks/mauricelambert/gpp-encrypt.svg)

## CVE-2014-1773
 Microsoft Internet Explorer 9 through 11 allows remote attackers to execute arbitrary code or cause a denial of service (memory corruption) via a crafted web site, aka "Internet Explorer Memory Corruption Vulnerability," a different vulnerability than CVE-2014-1783, CVE-2014-1784, CVE-2014-1786, CVE-2014-1795, CVE-2014-1805, CVE-2014-2758, CVE-2014-2759, CVE-2014-2765, CVE-2014-2766, and CVE-2014-2775.

- [https://github.com/day6reak/CVE-2014-1773](https://github.com/day6reak/CVE-2014-1773) : ![starts](https://img.shields.io/github/stars/day6reak/CVE-2014-1773.svg) ![forks](https://img.shields.io/github/forks/day6reak/CVE-2014-1773.svg)

## CVE-2014-1767
 Double free vulnerability in the Ancillary Function Driver (AFD) in afd.sys in the kernel-mode drivers in Microsoft Windows Server 2003 SP2, Windows Vista SP2, Windows Server 2008 SP2 and R2 SP1, Windows 7 SP1, Windows 8, Windows 8.1, Windows Server 2012 Gold and R2, and Windows RT Gold and 8.1 allows local users to gain privileges via a crafted application, aka "Ancillary Function Driver Elevation of Privilege Vulnerability."

- [https://github.com/ExploitCN/CVE-2014-1767-EXP-PAPER](https://github.com/ExploitCN/CVE-2014-1767-EXP-PAPER) : ![starts](https://img.shields.io/github/stars/ExploitCN/CVE-2014-1767-EXP-PAPER.svg) ![forks](https://img.shields.io/github/forks/ExploitCN/CVE-2014-1767-EXP-PAPER.svg)

## CVE-2014-1677
 Technicolor TC7200 with firmware STD6.01.12 could allow remote attackers to obtain sensitive information.

- [https://github.com/tihmstar/freePW_tc7200Eploit](https://github.com/tihmstar/freePW_tc7200Eploit) : ![starts](https://img.shields.io/github/stars/tihmstar/freePW_tc7200Eploit.svg) ![forks](https://img.shields.io/github/forks/tihmstar/freePW_tc7200Eploit.svg)

## CVE-2014-1447
 Race condition in the virNetServerClientStartKeepAlive function in libvirt before 1.2.1 allows remote attackers to cause a denial of service (libvirtd crash) by closing a connection before a keepalive response is sent.

- [https://github.com/tagatac/libvirt-CVE-2014-1447](https://github.com/tagatac/libvirt-CVE-2014-1447) : ![starts](https://img.shields.io/github/stars/tagatac/libvirt-CVE-2014-1447.svg) ![forks](https://img.shields.io/github/forks/tagatac/libvirt-CVE-2014-1447.svg)

## CVE-2014-1322
 The kernel in Apple OS X through 10.9.2 places a kernel pointer into an XNU object data structure accessible from user space, which makes it easier for local users to bypass the ASLR protection mechanism by reading an unspecified attribute of the object.

- [https://github.com/raymondpittman/IPC-Memory-Mac-OSX-Exploit](https://github.com/raymondpittman/IPC-Memory-Mac-OSX-Exploit) : ![starts](https://img.shields.io/github/stars/raymondpittman/IPC-Memory-Mac-OSX-Exploit.svg) ![forks](https://img.shields.io/github/forks/raymondpittman/IPC-Memory-Mac-OSX-Exploit.svg)

## CVE-2014-1303
 Heap-based buffer overflow in Apple Safari 7.0.2 allows remote attackers to execute arbitrary code and bypass a sandbox protection mechanism via unspecified vectors, as demonstrated by Liang Chen during a Pwn2Own competition at CanSecWest 2014.

- [https://github.com/RKX1209/CVE-2014-1303](https://github.com/RKX1209/CVE-2014-1303) : ![starts](https://img.shields.io/github/stars/RKX1209/CVE-2014-1303.svg) ![forks](https://img.shields.io/github/forks/RKX1209/CVE-2014-1303.svg)

## CVE-2014-1266
 The SSLVerifySignedServerKeyExchange function in libsecurity_ssl/lib/sslKeyExchange.c in the Secure Transport feature in the Data Security component in Apple iOS 6.x before 6.1.6 and 7.x before 7.0.6, Apple TV 6.x before 6.0.2, and Apple OS X 10.9.x before 10.9.2 does not check the signature in a TLS Server Key Exchange message, which allows man-in-the-middle attackers to spoof SSL servers by (1) using an arbitrary private key for the signing step or (2) omitting the signing step.

- [https://github.com/gabrielg/CVE-2014-1266-poc](https://github.com/gabrielg/CVE-2014-1266-poc) : ![starts](https://img.shields.io/github/stars/gabrielg/CVE-2014-1266-poc.svg) ![forks](https://img.shields.io/github/forks/gabrielg/CVE-2014-1266-poc.svg)

- [https://github.com/landonf/Testability-CVE-2014-1266](https://github.com/landonf/Testability-CVE-2014-1266) : ![starts](https://img.shields.io/github/stars/landonf/Testability-CVE-2014-1266.svg) ![forks](https://img.shields.io/github/forks/landonf/Testability-CVE-2014-1266.svg)

- [https://github.com/macressler/SSLPatch](https://github.com/macressler/SSLPatch) : ![starts](https://img.shields.io/github/stars/macressler/SSLPatch.svg) ![forks](https://img.shields.io/github/forks/macressler/SSLPatch.svg)

- [https://github.com/meetlight942/PentesterLab-Intercept-CVE-2014-1266](https://github.com/meetlight942/PentesterLab-Intercept-CVE-2014-1266) : ![starts](https://img.shields.io/github/stars/meetlight942/PentesterLab-Intercept-CVE-2014-1266.svg) ![forks](https://img.shields.io/github/forks/meetlight942/PentesterLab-Intercept-CVE-2014-1266.svg)

## CVE-2014-1203
 The get_login_ip_config_file function in Eyou Mail System before 3.6 allows remote attackers to execute arbitrary commands via shell metacharacters in the domain parameter to admin/domain/ip_login_set/d_ip_login_get.php.

- [https://github.com/Jonathan1010/CVE-2014-1203](https://github.com/Jonathan1010/CVE-2014-1203) : ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2014-1203.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2014-1203.svg)

## CVE-2014-0994
 Heap-based buffer overflow in the ReadDIB function in the Vcl.Graphics.TPicture.Bitmap implementation in the Visual Component Library (VCL) in Embarcadero Delphi XE6 20.0.15596.9843 and C++ Builder XE6 20.0.15596.9843 allows context-dependent attackers to execute arbitrary code via the BITMAPINFOHEADER.biClrUsed field in a BMP file.  NOTE: this vulnerability exists because of an incomplete fix for CVE-2014-0993.

- [https://github.com/helpsystems/Embarcadero-Workaround](https://github.com/helpsystems/Embarcadero-Workaround) : ![starts](https://img.shields.io/github/stars/helpsystems/Embarcadero-Workaround.svg) ![forks](https://img.shields.io/github/forks/helpsystems/Embarcadero-Workaround.svg)

## CVE-2014-0993
 Buffer overflow in the Vcl.Graphics.TPicture.Bitmap implementation in the Visual Component Library (VCL) in Embarcadero Delphi XE6 20.0.15596.9843 and C++ Builder XE6 20.0.15596.9843 allows remote attackers to execute arbitrary code via a crafted BMP file.

- [https://github.com/helpsystems/Embarcadero-Workaround](https://github.com/helpsystems/Embarcadero-Workaround) : ![starts](https://img.shields.io/github/stars/helpsystems/Embarcadero-Workaround.svg) ![forks](https://img.shields.io/github/forks/helpsystems/Embarcadero-Workaround.svg)

## CVE-2014-0816
 Unspecified vulnerability in Norman Security Suite 10.1 and earlier allows local users to gain privileges via unknown vectors.

- [https://github.com/tandasat/CVE-2014-0816](https://github.com/tandasat/CVE-2014-0816) : ![starts](https://img.shields.io/github/stars/tandasat/CVE-2014-0816.svg) ![forks](https://img.shields.io/github/forks/tandasat/CVE-2014-0816.svg)

## CVE-2014-0521
 Adobe Reader and Acrobat 10.x before 10.1.10 and 11.x before 11.0.07 on Windows and OS X do not properly implement JavaScript APIs, which allows remote attackers to obtain sensitive information via a crafted PDF document.

- [https://github.com/molnarg/cve-2014-0521](https://github.com/molnarg/cve-2014-0521) : ![starts](https://img.shields.io/github/stars/molnarg/cve-2014-0521.svg) ![forks](https://img.shields.io/github/forks/molnarg/cve-2014-0521.svg)

## CVE-2014-0472
 The django.core.urlresolvers.reverse function in Django before 1.4.11, 1.5.x before 1.5.6, 1.6.x before 1.6.3, and 1.7.x before 1.7 beta 2 allows remote attackers to import and execute arbitrary Python modules by leveraging a view that constructs URLs using user input and a "dotted Python path."

- [https://github.com/christasa/CVE-2014-0472](https://github.com/christasa/CVE-2014-0472) : ![starts](https://img.shields.io/github/stars/christasa/CVE-2014-0472.svg) ![forks](https://img.shields.io/github/forks/christasa/CVE-2014-0472.svg)

## CVE-2014-0346
 DO NOT USE THIS CANDIDATE NUMBER.  ConsultIDs: CVE-2014-0160.  Reason: This candidate is a reservation duplicate of CVE-2014-0160.  Notes: All CVE users should reference CVE-2014-0160 instead of this candidate.  All references and descriptions in this candidate have been removed to prevent accidental usage

- [https://github.com/Songul-Kizilay/CVE-2014-0346](https://github.com/Songul-Kizilay/CVE-2014-0346) : ![starts](https://img.shields.io/github/stars/Songul-Kizilay/CVE-2014-0346.svg) ![forks](https://img.shields.io/github/forks/Songul-Kizilay/CVE-2014-0346.svg)

## CVE-2014-0291
 DO NOT USE THIS CANDIDATE NUMBER. ConsultIDs: none. Reason: The CNA or individual who requested this candidate did not associate it with any vulnerability during 2014. Notes: none

- [https://github.com/niccoX/patch-openssl-CVE-2014-0291_CVE-2015-0204](https://github.com/niccoX/patch-openssl-CVE-2014-0291_CVE-2015-0204) : ![starts](https://img.shields.io/github/stars/niccoX/patch-openssl-CVE-2014-0291_CVE-2015-0204.svg) ![forks](https://img.shields.io/github/forks/niccoX/patch-openssl-CVE-2014-0291_CVE-2015-0204.svg)

## CVE-2014-0282
 Microsoft Internet Explorer 6 through 11 allows remote attackers to execute arbitrary code or cause a denial of service (memory corruption) via a crafted web site, aka "Internet Explorer Memory Corruption Vulnerability," a different vulnerability than CVE-2014-1775, CVE-2014-1779, CVE-2014-1799, CVE-2014-1803, and CVE-2014-2757.

- [https://github.com/Charmve/PyStegosploit](https://github.com/Charmve/PyStegosploit) : ![starts](https://img.shields.io/github/stars/Charmve/PyStegosploit.svg) ![forks](https://img.shields.io/github/forks/Charmve/PyStegosploit.svg)

## CVE-2014-0226
 Race condition in the mod_status module in the Apache HTTP Server before 2.4.10 allows remote attackers to cause a denial of service (heap-based buffer overflow), or possibly obtain sensitive credential information or execute arbitrary code, via a crafted request that triggers improper scoreboard handling within the status_handler function in modules/generators/mod_status.c and the lua_ap_scoreboard_worker function in modules/lua/lua_request.c.

- [https://github.com/shreesh1/CVE-2014-0226-poc](https://github.com/shreesh1/CVE-2014-0226-poc) : ![starts](https://img.shields.io/github/stars/shreesh1/CVE-2014-0226-poc.svg) ![forks](https://img.shields.io/github/forks/shreesh1/CVE-2014-0226-poc.svg)

## CVE-2014-0224
 OpenSSL before 0.9.8za, 1.0.0 before 1.0.0m, and 1.0.1 before 1.0.1h does not properly restrict processing of ChangeCipherSpec messages, which allows man-in-the-middle attackers to trigger use of a zero-length master key in certain OpenSSL-to-OpenSSL communications, and consequently hijack sessions or obtain sensitive information, via a crafted TLS handshake, aka the "CCS Injection" vulnerability.

- [https://github.com/Tripwire/OpenSSL-CCS-Inject-Test](https://github.com/Tripwire/OpenSSL-CCS-Inject-Test) : ![starts](https://img.shields.io/github/stars/Tripwire/OpenSSL-CCS-Inject-Test.svg) ![forks](https://img.shields.io/github/forks/Tripwire/OpenSSL-CCS-Inject-Test.svg)

- [https://github.com/ssllabs/openssl-ccs-cve-2014-0224](https://github.com/ssllabs/openssl-ccs-cve-2014-0224) : ![starts](https://img.shields.io/github/stars/ssllabs/openssl-ccs-cve-2014-0224.svg) ![forks](https://img.shields.io/github/forks/ssllabs/openssl-ccs-cve-2014-0224.svg)

- [https://github.com/secretnonempty/CVE-2014-0224](https://github.com/secretnonempty/CVE-2014-0224) : ![starts](https://img.shields.io/github/stars/secretnonempty/CVE-2014-0224.svg) ![forks](https://img.shields.io/github/forks/secretnonempty/CVE-2014-0224.svg)

- [https://github.com/anthophilee/A2SV--SSL-VUL-Scan](https://github.com/anthophilee/A2SV--SSL-VUL-Scan) : ![starts](https://img.shields.io/github/stars/anthophilee/A2SV--SSL-VUL-Scan.svg) ![forks](https://img.shields.io/github/forks/anthophilee/A2SV--SSL-VUL-Scan.svg)

- [https://github.com/droptables/ccs-eval](https://github.com/droptables/ccs-eval) : ![starts](https://img.shields.io/github/stars/droptables/ccs-eval.svg) ![forks](https://img.shields.io/github/forks/droptables/ccs-eval.svg)

- [https://github.com/iph0n3/CVE-2014-0224](https://github.com/iph0n3/CVE-2014-0224) : ![starts](https://img.shields.io/github/stars/iph0n3/CVE-2014-0224.svg) ![forks](https://img.shields.io/github/forks/iph0n3/CVE-2014-0224.svg)

## CVE-2014-0221
 The dtls1_get_message_fragment function in d1_both.c in OpenSSL before 0.9.8za, 1.0.0 before 1.0.0m, and 1.0.1 before 1.0.1h allows remote attackers to cause a denial of service (recursion and client crash) via a DTLS hello message in an invalid DTLS handshake.

- [https://github.com/tpdlshdmlrkfmcla/OpenSSL_DTLS_CVE_2014_0221](https://github.com/tpdlshdmlrkfmcla/OpenSSL_DTLS_CVE_2014_0221) : ![starts](https://img.shields.io/github/stars/tpdlshdmlrkfmcla/OpenSSL_DTLS_CVE_2014_0221.svg) ![forks](https://img.shields.io/github/forks/tpdlshdmlrkfmcla/OpenSSL_DTLS_CVE_2014_0221.svg)

## CVE-2014-0196
 The n_tty_write function in drivers/tty/n_tty.c in the Linux kernel through 3.14.3 does not properly manage tty driver access in the "LECHO & !OPOST" case, which allows local users to cause a denial of service (memory corruption and system crash) or gain privileges by triggering a race condition involving read and write operations with long strings.

- [https://github.com/tempbottle/CVE-2014-0196](https://github.com/tempbottle/CVE-2014-0196) : ![starts](https://img.shields.io/github/stars/tempbottle/CVE-2014-0196.svg) ![forks](https://img.shields.io/github/forks/tempbottle/CVE-2014-0196.svg)

- [https://github.com/SunRain/CVE-2014-0196](https://github.com/SunRain/CVE-2014-0196) : ![starts](https://img.shields.io/github/stars/SunRain/CVE-2014-0196.svg) ![forks](https://img.shields.io/github/forks/SunRain/CVE-2014-0196.svg)

## CVE-2014-0195
 The dtls1_reassemble_fragment function in d1_both.c in OpenSSL before 0.9.8za, 1.0.0 before 1.0.0m, and 1.0.1 before 1.0.1h does not properly validate fragment lengths in DTLS ClientHello messages, which allows remote attackers to execute arbitrary code or cause a denial of service (buffer overflow and application crash) via a long non-initial fragment.

- [https://github.com/ricedu/CVE-2014-0195](https://github.com/ricedu/CVE-2014-0195) : ![starts](https://img.shields.io/github/stars/ricedu/CVE-2014-0195.svg) ![forks](https://img.shields.io/github/forks/ricedu/CVE-2014-0195.svg)

- [https://github.com/PezwariNaan/CVE-2014-0195](https://github.com/PezwariNaan/CVE-2014-0195) : ![starts](https://img.shields.io/github/stars/PezwariNaan/CVE-2014-0195.svg) ![forks](https://img.shields.io/github/forks/PezwariNaan/CVE-2014-0195.svg)

## CVE-2014-0166
 The wp_validate_auth_cookie function in wp-includes/pluggable.php in WordPress before 3.7.2 and 3.8.x before 3.8.2 does not properly determine the validity of authentication cookies, which makes it easier for remote attackers to obtain access via a forged cookie.

- [https://github.com/Ettack/POC-CVE-2014-0166](https://github.com/Ettack/POC-CVE-2014-0166) : ![starts](https://img.shields.io/github/stars/Ettack/POC-CVE-2014-0166.svg) ![forks](https://img.shields.io/github/forks/Ettack/POC-CVE-2014-0166.svg)

## CVE-2014-0160
 The (1) TLS and (2) DTLS implementations in OpenSSL 1.0.1 before 1.0.1g do not properly handle Heartbeat Extension packets, which allows remote attackers to obtain sensitive information from process memory via crafted packets that trigger a buffer over-read, as demonstrated by reading private keys, related to d1_both.c and t1_lib.c, aka the Heartbleed bug.

- [https://github.com/FiloSottile/Heartbleed](https://github.com/FiloSottile/Heartbleed) : ![starts](https://img.shields.io/github/stars/FiloSottile/Heartbleed.svg) ![forks](https://img.shields.io/github/forks/FiloSottile/Heartbleed.svg)

- [https://github.com/musalbas/heartbleed-masstest](https://github.com/musalbas/heartbleed-masstest) : ![starts](https://img.shields.io/github/stars/musalbas/heartbleed-masstest.svg) ![forks](https://img.shields.io/github/forks/musalbas/heartbleed-masstest.svg)

- [https://github.com/titanous/heartbleeder](https://github.com/titanous/heartbleeder) : ![starts](https://img.shields.io/github/stars/titanous/heartbleeder.svg) ![forks](https://img.shields.io/github/forks/titanous/heartbleeder.svg)

- [https://github.com/Lekensteyn/pacemaker](https://github.com/Lekensteyn/pacemaker) : ![starts](https://img.shields.io/github/stars/Lekensteyn/pacemaker.svg) ![forks](https://img.shields.io/github/forks/Lekensteyn/pacemaker.svg)

- [https://github.com/sensepost/heartbleed-poc](https://github.com/sensepost/heartbleed-poc) : ![starts](https://img.shields.io/github/stars/sensepost/heartbleed-poc.svg) ![forks](https://img.shields.io/github/forks/sensepost/heartbleed-poc.svg)

- [https://github.com/einaros/heartbleed-tools](https://github.com/einaros/heartbleed-tools) : ![starts](https://img.shields.io/github/stars/einaros/heartbleed-tools.svg) ![forks](https://img.shields.io/github/forks/einaros/heartbleed-tools.svg)

- [https://github.com/mpgn/heartbleed-PoC](https://github.com/mpgn/heartbleed-PoC) : ![starts](https://img.shields.io/github/stars/mpgn/heartbleed-PoC.svg) ![forks](https://img.shields.io/github/forks/mpgn/heartbleed-PoC.svg)

- [https://github.com/isgroup/openmagic](https://github.com/isgroup/openmagic) : ![starts](https://img.shields.io/github/stars/isgroup/openmagic.svg) ![forks](https://img.shields.io/github/forks/isgroup/openmagic.svg)

- [https://github.com/jdauphant/patch-openssl-CVE-2014-0160](https://github.com/jdauphant/patch-openssl-CVE-2014-0160) : ![starts](https://img.shields.io/github/stars/jdauphant/patch-openssl-CVE-2014-0160.svg) ![forks](https://img.shields.io/github/forks/jdauphant/patch-openssl-CVE-2014-0160.svg)

- [https://github.com/DisK0nn3cT/MaltegoHeartbleed](https://github.com/DisK0nn3cT/MaltegoHeartbleed) : ![starts](https://img.shields.io/github/stars/DisK0nn3cT/MaltegoHeartbleed.svg) ![forks](https://img.shields.io/github/forks/DisK0nn3cT/MaltegoHeartbleed.svg)

- [https://github.com/OffensivePython/HeartLeak](https://github.com/OffensivePython/HeartLeak) : ![starts](https://img.shields.io/github/stars/OffensivePython/HeartLeak.svg) ![forks](https://img.shields.io/github/forks/OffensivePython/HeartLeak.svg)

- [https://github.com/hmlio/vaas-cve-2014-0160](https://github.com/hmlio/vaas-cve-2014-0160) : ![starts](https://img.shields.io/github/stars/hmlio/vaas-cve-2014-0160.svg) ![forks](https://img.shields.io/github/forks/hmlio/vaas-cve-2014-0160.svg)

- [https://github.com/hybridus/heartbleedscanner](https://github.com/hybridus/heartbleedscanner) : ![starts](https://img.shields.io/github/stars/hybridus/heartbleedscanner.svg) ![forks](https://img.shields.io/github/forks/hybridus/heartbleedscanner.svg)

- [https://github.com/0x90/CVE-2014-0160](https://github.com/0x90/CVE-2014-0160) : ![starts](https://img.shields.io/github/stars/0x90/CVE-2014-0160.svg) ![forks](https://img.shields.io/github/forks/0x90/CVE-2014-0160.svg)

- [https://github.com/DominikTo/bleed](https://github.com/DominikTo/bleed) : ![starts](https://img.shields.io/github/stars/DominikTo/bleed.svg) ![forks](https://img.shields.io/github/forks/DominikTo/bleed.svg)

- [https://github.com/0xinf0/bleeding_onions](https://github.com/0xinf0/bleeding_onions) : ![starts](https://img.shields.io/github/stars/0xinf0/bleeding_onions.svg) ![forks](https://img.shields.io/github/forks/0xinf0/bleeding_onions.svg)

- [https://github.com/hreese/heartbleed-dtls](https://github.com/hreese/heartbleed-dtls) : ![starts](https://img.shields.io/github/stars/hreese/heartbleed-dtls.svg) ![forks](https://img.shields.io/github/forks/hreese/heartbleed-dtls.svg)

- [https://github.com/undacmic/heartbleed-proof-of-concept](https://github.com/undacmic/heartbleed-proof-of-concept) : ![starts](https://img.shields.io/github/stars/undacmic/heartbleed-proof-of-concept.svg) ![forks](https://img.shields.io/github/forks/undacmic/heartbleed-proof-of-concept.svg)

- [https://github.com/anthophilee/A2SV--SSL-VUL-Scan](https://github.com/anthophilee/A2SV--SSL-VUL-Scan) : ![starts](https://img.shields.io/github/stars/anthophilee/A2SV--SSL-VUL-Scan.svg) ![forks](https://img.shields.io/github/forks/anthophilee/A2SV--SSL-VUL-Scan.svg)

- [https://github.com/yryz/heartbleed.js](https://github.com/yryz/heartbleed.js) : ![starts](https://img.shields.io/github/stars/yryz/heartbleed.js.svg) ![forks](https://img.shields.io/github/forks/yryz/heartbleed.js.svg)

- [https://github.com/mozilla-services/Heartbleed](https://github.com/mozilla-services/Heartbleed) : ![starts](https://img.shields.io/github/stars/mozilla-services/Heartbleed.svg) ![forks](https://img.shields.io/github/forks/mozilla-services/Heartbleed.svg)

- [https://github.com/ingochris/heartpatch.us](https://github.com/ingochris/heartpatch.us) : ![starts](https://img.shields.io/github/stars/ingochris/heartpatch.us.svg) ![forks](https://img.shields.io/github/forks/ingochris/heartpatch.us.svg)

- [https://github.com/cheese-hub/heartbleed](https://github.com/cheese-hub/heartbleed) : ![starts](https://img.shields.io/github/stars/cheese-hub/heartbleed.svg) ![forks](https://img.shields.io/github/forks/cheese-hub/heartbleed.svg)

- [https://github.com/zouguangxian/heartbleed](https://github.com/zouguangxian/heartbleed) : ![starts](https://img.shields.io/github/stars/zouguangxian/heartbleed.svg) ![forks](https://img.shields.io/github/forks/zouguangxian/heartbleed.svg)

- [https://github.com/cyphar/heartthreader](https://github.com/cyphar/heartthreader) : ![starts](https://img.shields.io/github/stars/cyphar/heartthreader.svg) ![forks](https://img.shields.io/github/forks/cyphar/heartthreader.svg)

- [https://github.com/pblittle/aws-suture](https://github.com/pblittle/aws-suture) : ![starts](https://img.shields.io/github/stars/pblittle/aws-suture.svg) ![forks](https://img.shields.io/github/forks/pblittle/aws-suture.svg)

- [https://github.com/GuillermoEscobero/heartbleed](https://github.com/GuillermoEscobero/heartbleed) : ![starts](https://img.shields.io/github/stars/GuillermoEscobero/heartbleed.svg) ![forks](https://img.shields.io/github/forks/GuillermoEscobero/heartbleed.svg)

- [https://github.com/amerine/coronary](https://github.com/amerine/coronary) : ![starts](https://img.shields.io/github/stars/amerine/coronary.svg) ![forks](https://img.shields.io/github/forks/amerine/coronary.svg)

- [https://github.com/GardeniaWhite/fuzzing](https://github.com/GardeniaWhite/fuzzing) : ![starts](https://img.shields.io/github/stars/GardeniaWhite/fuzzing.svg) ![forks](https://img.shields.io/github/forks/GardeniaWhite/fuzzing.svg)

- [https://github.com/0xTaoZ/Heartbleed-CSP-project](https://github.com/0xTaoZ/Heartbleed-CSP-project) : ![starts](https://img.shields.io/github/stars/0xTaoZ/Heartbleed-CSP-project.svg) ![forks](https://img.shields.io/github/forks/0xTaoZ/Heartbleed-CSP-project.svg)

- [https://github.com/waqasjamal-zz/HeartBleed-Vulnerability-Checker](https://github.com/waqasjamal-zz/HeartBleed-Vulnerability-Checker) : ![starts](https://img.shields.io/github/stars/waqasjamal-zz/HeartBleed-Vulnerability-Checker.svg) ![forks](https://img.shields.io/github/forks/waqasjamal-zz/HeartBleed-Vulnerability-Checker.svg)

- [https://github.com/indrajeetmp11/Heartbleed-PoC-Exploit-Script](https://github.com/indrajeetmp11/Heartbleed-PoC-Exploit-Script) : ![starts](https://img.shields.io/github/stars/indrajeetmp11/Heartbleed-PoC-Exploit-Script.svg) ![forks](https://img.shields.io/github/forks/indrajeetmp11/Heartbleed-PoC-Exploit-Script.svg)

- [https://github.com/PinkP4nther/Heartbleed_PoC](https://github.com/PinkP4nther/Heartbleed_PoC) : ![starts](https://img.shields.io/github/stars/PinkP4nther/Heartbleed_PoC.svg) ![forks](https://img.shields.io/github/forks/PinkP4nther/Heartbleed_PoC.svg)

- [https://github.com/Saymeis/HeartBleed](https://github.com/Saymeis/HeartBleed) : ![starts](https://img.shields.io/github/stars/Saymeis/HeartBleed.svg) ![forks](https://img.shields.io/github/forks/Saymeis/HeartBleed.svg)

- [https://github.com/vortextube/ssl_scanner](https://github.com/vortextube/ssl_scanner) : ![starts](https://img.shields.io/github/stars/vortextube/ssl_scanner.svg) ![forks](https://img.shields.io/github/forks/vortextube/ssl_scanner.svg)

- [https://github.com/sammyfung/openssl-heartbleed-fix](https://github.com/sammyfung/openssl-heartbleed-fix) : ![starts](https://img.shields.io/github/stars/sammyfung/openssl-heartbleed-fix.svg) ![forks](https://img.shields.io/github/forks/sammyfung/openssl-heartbleed-fix.svg)

- [https://github.com/Xyl2k/CVE-2014-0160-Chrome-Plugin](https://github.com/Xyl2k/CVE-2014-0160-Chrome-Plugin) : ![starts](https://img.shields.io/github/stars/Xyl2k/CVE-2014-0160-Chrome-Plugin.svg) ![forks](https://img.shields.io/github/forks/Xyl2k/CVE-2014-0160-Chrome-Plugin.svg)

- [https://github.com/proactiveRISK/heartbleed-extention](https://github.com/proactiveRISK/heartbleed-extention) : ![starts](https://img.shields.io/github/stars/proactiveRISK/heartbleed-extention.svg) ![forks](https://img.shields.io/github/forks/proactiveRISK/heartbleed-extention.svg)

- [https://github.com/xlucas/heartbleed](https://github.com/xlucas/heartbleed) : ![starts](https://img.shields.io/github/stars/xlucas/heartbleed.svg) ![forks](https://img.shields.io/github/forks/xlucas/heartbleed.svg)

- [https://github.com/belmind/heartbleed](https://github.com/belmind/heartbleed) : ![starts](https://img.shields.io/github/stars/belmind/heartbleed.svg) ![forks](https://img.shields.io/github/forks/belmind/heartbleed.svg)

- [https://github.com/xanas/heartbleed.py](https://github.com/xanas/heartbleed.py) : ![starts](https://img.shields.io/github/stars/xanas/heartbleed.py.svg) ![forks](https://img.shields.io/github/forks/xanas/heartbleed.py.svg)

- [https://github.com/GeeksXtreme/ssl-heartbleed.nse](https://github.com/GeeksXtreme/ssl-heartbleed.nse) : ![starts](https://img.shields.io/github/stars/GeeksXtreme/ssl-heartbleed.nse.svg) ![forks](https://img.shields.io/github/forks/GeeksXtreme/ssl-heartbleed.nse.svg)

- [https://github.com/caiqiqi/OpenSSL-HeartBleed-CVE-2014-0160-PoC](https://github.com/caiqiqi/OpenSSL-HeartBleed-CVE-2014-0160-PoC) : ![starts](https://img.shields.io/github/stars/caiqiqi/OpenSSL-HeartBleed-CVE-2014-0160-PoC.svg) ![forks](https://img.shields.io/github/forks/caiqiqi/OpenSSL-HeartBleed-CVE-2014-0160-PoC.svg)

- [https://github.com/cved-sources/cve-2014-0160](https://github.com/cved-sources/cve-2014-0160) : ![starts](https://img.shields.io/github/stars/cved-sources/cve-2014-0160.svg) ![forks](https://img.shields.io/github/forks/cved-sources/cve-2014-0160.svg)

- [https://github.com/achrafzaryouh/CVE-2014-0160](https://github.com/achrafzaryouh/CVE-2014-0160) : ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2014-0160.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2014-0160.svg)

- [https://github.com/a0726h77/heartbleed-test](https://github.com/a0726h77/heartbleed-test) : ![starts](https://img.shields.io/github/stars/a0726h77/heartbleed-test.svg) ![forks](https://img.shields.io/github/forks/a0726h77/heartbleed-test.svg)

- [https://github.com/cbk914/heartbleed-checker](https://github.com/cbk914/heartbleed-checker) : ![starts](https://img.shields.io/github/stars/cbk914/heartbleed-checker.svg) ![forks](https://img.shields.io/github/forks/cbk914/heartbleed-checker.svg)

- [https://github.com/22imer/CVE-2014-0160](https://github.com/22imer/CVE-2014-0160) : ![starts](https://img.shields.io/github/stars/22imer/CVE-2014-0160.svg) ![forks](https://img.shields.io/github/forks/22imer/CVE-2014-0160.svg)

- [https://github.com/fb1h2s/CVE-2014-0160](https://github.com/fb1h2s/CVE-2014-0160) : ![starts](https://img.shields.io/github/stars/fb1h2s/CVE-2014-0160.svg) ![forks](https://img.shields.io/github/forks/fb1h2s/CVE-2014-0160.svg)

- [https://github.com/ice-security88/CVE-2014-0160](https://github.com/ice-security88/CVE-2014-0160) : ![starts](https://img.shields.io/github/stars/ice-security88/CVE-2014-0160.svg) ![forks](https://img.shields.io/github/forks/ice-security88/CVE-2014-0160.svg)

- [https://github.com/googlesky/CVE-2014-0160](https://github.com/googlesky/CVE-2014-0160) : ![starts](https://img.shields.io/github/stars/googlesky/CVE-2014-0160.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2014-0160.svg)

- [https://github.com/tungduongNT/CVE-2014-0160.](https://github.com/tungduongNT/CVE-2014-0160.) : ![starts](https://img.shields.io/github/stars/tungduongNT/CVE-2014-0160..svg) ![forks](https://img.shields.io/github/forks/tungduongNT/CVE-2014-0160..svg)

- [https://github.com/Bri2327/vulnerables](https://github.com/Bri2327/vulnerables) : ![starts](https://img.shields.io/github/stars/Bri2327/vulnerables.svg) ![forks](https://img.shields.io/github/forks/Bri2327/vulnerables.svg)

- [https://github.com/h3x0v3rl0rd/CVE-2014-0160_Heartbleed](https://github.com/h3x0v3rl0rd/CVE-2014-0160_Heartbleed) : ![starts](https://img.shields.io/github/stars/h3x0v3rl0rd/CVE-2014-0160_Heartbleed.svg) ![forks](https://img.shields.io/github/forks/h3x0v3rl0rd/CVE-2014-0160_Heartbleed.svg)

- [https://github.com/timsonner/cve-2014-0160-heartbleed](https://github.com/timsonner/cve-2014-0160-heartbleed) : ![starts](https://img.shields.io/github/stars/timsonner/cve-2014-0160-heartbleed.svg) ![forks](https://img.shields.io/github/forks/timsonner/cve-2014-0160-heartbleed.svg)

- [https://github.com/obayesshelton/CVE-2014-0160-Scanner](https://github.com/obayesshelton/CVE-2014-0160-Scanner) : ![starts](https://img.shields.io/github/stars/obayesshelton/CVE-2014-0160-Scanner.svg) ![forks](https://img.shields.io/github/forks/obayesshelton/CVE-2014-0160-Scanner.svg)

- [https://github.com/siddolo/knockbleed](https://github.com/siddolo/knockbleed) : ![starts](https://img.shields.io/github/stars/siddolo/knockbleed.svg) ![forks](https://img.shields.io/github/forks/siddolo/knockbleed.svg)

- [https://github.com/MrE-Fog/CVE-2014-0160-Chrome-Plugin](https://github.com/MrE-Fog/CVE-2014-0160-Chrome-Plugin) : ![starts](https://img.shields.io/github/stars/MrE-Fog/CVE-2014-0160-Chrome-Plugin.svg) ![forks](https://img.shields.io/github/forks/MrE-Fog/CVE-2014-0160-Chrome-Plugin.svg)

- [https://github.com/CyberCTF/vulhub-openssl-cve-2014-0160](https://github.com/CyberCTF/vulhub-openssl-cve-2014-0160) : ![starts](https://img.shields.io/github/stars/CyberCTF/vulhub-openssl-cve-2014-0160.svg) ![forks](https://img.shields.io/github/forks/CyberCTF/vulhub-openssl-cve-2014-0160.svg)

- [https://github.com/marstornado/cve-2014-0160-Yunfeng-Jiang](https://github.com/marstornado/cve-2014-0160-Yunfeng-Jiang) : ![starts](https://img.shields.io/github/stars/marstornado/cve-2014-0160-Yunfeng-Jiang.svg) ![forks](https://img.shields.io/github/forks/marstornado/cve-2014-0160-Yunfeng-Jiang.svg)

- [https://github.com/yashfren/CVE-2014-0160-HeartBleed](https://github.com/yashfren/CVE-2014-0160-HeartBleed) : ![starts](https://img.shields.io/github/stars/yashfren/CVE-2014-0160-HeartBleed.svg) ![forks](https://img.shields.io/github/forks/yashfren/CVE-2014-0160-HeartBleed.svg)

- [https://github.com/iwaffles/heartbleed-test.crx](https://github.com/iwaffles/heartbleed-test.crx) : ![starts](https://img.shields.io/github/stars/iwaffles/heartbleed-test.crx.svg) ![forks](https://img.shields.io/github/forks/iwaffles/heartbleed-test.crx.svg)

- [https://github.com/froyo75/Heartbleed_Dockerfile_with_Nginx](https://github.com/froyo75/Heartbleed_Dockerfile_with_Nginx) : ![starts](https://img.shields.io/github/stars/froyo75/Heartbleed_Dockerfile_with_Nginx.svg) ![forks](https://img.shields.io/github/forks/froyo75/Heartbleed_Dockerfile_with_Nginx.svg)

- [https://github.com/indiw0rm/-Heartbleed-](https://github.com/indiw0rm/-Heartbleed-) : ![starts](https://img.shields.io/github/stars/indiw0rm/-Heartbleed-.svg) ![forks](https://img.shields.io/github/forks/indiw0rm/-Heartbleed-.svg)

- [https://github.com/IhsSpotlight/HeartBleed-CVE-2014-0160--SCRIPTS-python3](https://github.com/IhsSpotlight/HeartBleed-CVE-2014-0160--SCRIPTS-python3) : ![starts](https://img.shields.io/github/stars/IhsSpotlight/HeartBleed-CVE-2014-0160--SCRIPTS-python3.svg) ![forks](https://img.shields.io/github/forks/IhsSpotlight/HeartBleed-CVE-2014-0160--SCRIPTS-python3.svg)

- [https://github.com/artofscripting-zz/cmty-ssl-heartbleed-CVE-2014-0160-HTTP-HTTPS](https://github.com/artofscripting-zz/cmty-ssl-heartbleed-CVE-2014-0160-HTTP-HTTPS) : ![starts](https://img.shields.io/github/stars/artofscripting-zz/cmty-ssl-heartbleed-CVE-2014-0160-HTTP-HTTPS.svg) ![forks](https://img.shields.io/github/forks/artofscripting-zz/cmty-ssl-heartbleed-CVE-2014-0160-HTTP-HTTPS.svg)

- [https://github.com/L1LF1NG3R/heartbleed-vulnerability-exploitation](https://github.com/L1LF1NG3R/heartbleed-vulnerability-exploitation) : ![starts](https://img.shields.io/github/stars/L1LF1NG3R/heartbleed-vulnerability-exploitation.svg) ![forks](https://img.shields.io/github/forks/L1LF1NG3R/heartbleed-vulnerability-exploitation.svg)

- [https://github.com/takeshixx/ssl-heartbleed.nse](https://github.com/takeshixx/ssl-heartbleed.nse) : ![starts](https://img.shields.io/github/stars/takeshixx/ssl-heartbleed.nse.svg) ![forks](https://img.shields.io/github/forks/takeshixx/ssl-heartbleed.nse.svg)

- [https://github.com/WildfootW/CVE-2014-0160_OpenSSL_1.0.1f_Heartbleed](https://github.com/WildfootW/CVE-2014-0160_OpenSSL_1.0.1f_Heartbleed) : ![starts](https://img.shields.io/github/stars/WildfootW/CVE-2014-0160_OpenSSL_1.0.1f_Heartbleed.svg) ![forks](https://img.shields.io/github/forks/WildfootW/CVE-2014-0160_OpenSSL_1.0.1f_Heartbleed.svg)

- [https://github.com/SimoesCTT/CTT-HEARTBLEED-Temporal-Resonance-Memory-Leak-Exploit-Heartbleed-CVE-2014-0160](https://github.com/SimoesCTT/CTT-HEARTBLEED-Temporal-Resonance-Memory-Leak-Exploit-Heartbleed-CVE-2014-0160) : ![starts](https://img.shields.io/github/stars/SimoesCTT/CTT-HEARTBLEED-Temporal-Resonance-Memory-Leak-Exploit-Heartbleed-CVE-2014-0160.svg) ![forks](https://img.shields.io/github/forks/SimoesCTT/CTT-HEARTBLEED-Temporal-Resonance-Memory-Leak-Exploit-Heartbleed-CVE-2014-0160.svg)

- [https://github.com/rouze-d/heartbleed](https://github.com/rouze-d/heartbleed) : ![starts](https://img.shields.io/github/stars/rouze-d/heartbleed.svg) ![forks](https://img.shields.io/github/forks/rouze-d/heartbleed.svg)

- [https://github.com/roganartu/heartbleedchecker-chrome](https://github.com/roganartu/heartbleedchecker-chrome) : ![starts](https://img.shields.io/github/stars/roganartu/heartbleedchecker-chrome.svg) ![forks](https://img.shields.io/github/forks/roganartu/heartbleedchecker-chrome.svg)

- [https://github.com/iSCInc/heartbleed](https://github.com/iSCInc/heartbleed) : ![starts](https://img.shields.io/github/stars/iSCInc/heartbleed.svg) ![forks](https://img.shields.io/github/forks/iSCInc/heartbleed.svg)

- [https://github.com/victoriacfigueiredo/heartbleed-lab](https://github.com/victoriacfigueiredo/heartbleed-lab) : ![starts](https://img.shields.io/github/stars/victoriacfigueiredo/heartbleed-lab.svg) ![forks](https://img.shields.io/github/forks/victoriacfigueiredo/heartbleed-lab.svg)

- [https://github.com/idkqh7/heatbleeding](https://github.com/idkqh7/heatbleeding) : ![starts](https://img.shields.io/github/stars/idkqh7/heatbleeding.svg) ![forks](https://img.shields.io/github/forks/idkqh7/heatbleeding.svg)

- [https://github.com/Shayhha/HeartbleedAttack](https://github.com/Shayhha/HeartbleedAttack) : ![starts](https://img.shields.io/github/stars/Shayhha/HeartbleedAttack.svg) ![forks](https://img.shields.io/github/forks/Shayhha/HeartbleedAttack.svg)

- [https://github.com/tomdevman/heartbleed-bug](https://github.com/tomdevman/heartbleed-bug) : ![starts](https://img.shields.io/github/stars/tomdevman/heartbleed-bug.svg) ![forks](https://img.shields.io/github/forks/tomdevman/heartbleed-bug.svg)

- [https://github.com/ThanHuuTuan/Heartexploit](https://github.com/ThanHuuTuan/Heartexploit) : ![starts](https://img.shields.io/github/stars/ThanHuuTuan/Heartexploit.svg) ![forks](https://img.shields.io/github/forks/ThanHuuTuan/Heartexploit.svg)

- [https://github.com/Ayushsinha322/heartbleed-lab](https://github.com/Ayushsinha322/heartbleed-lab) : ![starts](https://img.shields.io/github/stars/Ayushsinha322/heartbleed-lab.svg) ![forks](https://img.shields.io/github/forks/Ayushsinha322/heartbleed-lab.svg)

- [https://github.com/Ryo-Soikutsu/Heartbleed](https://github.com/Ryo-Soikutsu/Heartbleed) : ![starts](https://img.shields.io/github/stars/Ryo-Soikutsu/Heartbleed.svg) ![forks](https://img.shields.io/github/forks/Ryo-Soikutsu/Heartbleed.svg)

- [https://github.com/gigirahamaa/heartbleed-project-](https://github.com/gigirahamaa/heartbleed-project-) : ![starts](https://img.shields.io/github/stars/gigirahamaa/heartbleed-project-.svg) ![forks](https://img.shields.io/github/forks/gigirahamaa/heartbleed-project-.svg)

- [https://github.com/federiconbaez/cortex9-heartbleed-heartbeat-bounds-model](https://github.com/federiconbaez/cortex9-heartbleed-heartbeat-bounds-model) : ![starts](https://img.shields.io/github/stars/federiconbaez/cortex9-heartbleed-heartbeat-bounds-model.svg) ![forks](https://img.shields.io/github/forks/federiconbaez/cortex9-heartbleed-heartbeat-bounds-model.svg)

- [https://github.com/ArtemCyberLab/Project-Field-Analysis-and-Memory-Leak-Demonstration](https://github.com/ArtemCyberLab/Project-Field-Analysis-and-Memory-Leak-Demonstration) : ![starts](https://img.shields.io/github/stars/ArtemCyberLab/Project-Field-Analysis-and-Memory-Leak-Demonstration.svg) ![forks](https://img.shields.io/github/forks/ArtemCyberLab/Project-Field-Analysis-and-Memory-Leak-Demonstration.svg)

- [https://github.com/pierceoneill/bleeding-heart](https://github.com/pierceoneill/bleeding-heart) : ![starts](https://img.shields.io/github/stars/pierceoneill/bleeding-heart.svg) ![forks](https://img.shields.io/github/forks/pierceoneill/bleeding-heart.svg)

## CVE-2014-0130
 Directory traversal vulnerability in actionpack/lib/abstract_controller/base.rb in the implicit-render implementation in Ruby on Rails before 3.2.18, 4.0.x before 4.0.5, and 4.1.x before 4.1.1, when certain route globbing configurations are enabled, allows remote attackers to read arbitrary files via a crafted request.

- [https://github.com/omarkurt/cve-2014-0130](https://github.com/omarkurt/cve-2014-0130) : ![starts](https://img.shields.io/github/stars/omarkurt/cve-2014-0130.svg) ![forks](https://img.shields.io/github/forks/omarkurt/cve-2014-0130.svg)

## CVE-2014-0114
 Apache Commons BeanUtils, as distributed in lib/commons-beanutils-1.8.0.jar in Apache Struts 1.x through 1.3.10 and in other products requiring commons-beanutils through 1.9.2, does not suppress the class property, which allows remote attackers to "manipulate" the ClassLoader and execute arbitrary code via the class parameter, as demonstrated by the passing of this parameter to the getClass method of the ActionForm object in Struts 1.

- [https://github.com/rgielen/struts1filter](https://github.com/rgielen/struts1filter) : ![starts](https://img.shields.io/github/stars/rgielen/struts1filter.svg) ![forks](https://img.shields.io/github/forks/rgielen/struts1filter.svg)

- [https://github.com/aenlr/strutt-cve-2014-0114](https://github.com/aenlr/strutt-cve-2014-0114) : ![starts](https://img.shields.io/github/stars/aenlr/strutt-cve-2014-0114.svg) ![forks](https://img.shields.io/github/forks/aenlr/strutt-cve-2014-0114.svg)

- [https://github.com/ricedu/struts1-patch](https://github.com/ricedu/struts1-patch) : ![starts](https://img.shields.io/github/stars/ricedu/struts1-patch.svg) ![forks](https://img.shields.io/github/forks/ricedu/struts1-patch.svg)

## CVE-2014-0094
 The ParametersInterceptor in Apache Struts before 2.3.16.2 allows remote attackers to "manipulate" the ClassLoader via the class parameter, which is passed to the getClass method.

- [https://github.com/y0d3n/CVE-2014-0094](https://github.com/y0d3n/CVE-2014-0094) : ![starts](https://img.shields.io/github/stars/y0d3n/CVE-2014-0094.svg) ![forks](https://img.shields.io/github/forks/y0d3n/CVE-2014-0094.svg)

- [https://github.com/HasegawaTadamitsu/CVE-2014-0094-test-program-for-struts1](https://github.com/HasegawaTadamitsu/CVE-2014-0094-test-program-for-struts1) : ![starts](https://img.shields.io/github/stars/HasegawaTadamitsu/CVE-2014-0094-test-program-for-struts1.svg) ![forks](https://img.shields.io/github/forks/HasegawaTadamitsu/CVE-2014-0094-test-program-for-struts1.svg)

## CVE-2014-0075
 Integer overflow in the parseChunkHeader function in java/org/apache/coyote/http11/filters/ChunkedInputFilter.java in Apache Tomcat before 6.0.40, 7.x before 7.0.53, and 8.x before 8.0.4 allows remote attackers to cause a denial of service (resource consumption) via a malformed chunk size in chunked transfer coding of a request during the streaming of data.

- [https://github.com/LiviuPtr/CVE-2014-0075_PoC](https://github.com/LiviuPtr/CVE-2014-0075_PoC) : ![starts](https://img.shields.io/github/stars/LiviuPtr/CVE-2014-0075_PoC.svg) ![forks](https://img.shields.io/github/forks/LiviuPtr/CVE-2014-0075_PoC.svg)

## CVE-2014-0050
 MultipartStream.java in Apache Commons FileUpload before 1.3.1, as used in Apache Tomcat, JBoss Web, and other products, allows remote attackers to cause a denial of service (infinite loop and CPU consumption) via a crafted Content-Type header that bypasses a loop's intended exit conditions.

- [https://github.com/jrrdev/cve-2014-0050](https://github.com/jrrdev/cve-2014-0050) : ![starts](https://img.shields.io/github/stars/jrrdev/cve-2014-0050.svg) ![forks](https://img.shields.io/github/forks/jrrdev/cve-2014-0050.svg)

## CVE-2014-0043
 In Apache Wicket 1.5.10 or 6.13.0, by issuing requests to special urls handled by Wicket, it is possible to check for the existence of particular classes in the classpath and thus check whether a third party library with a known security vulnerability is in use.

- [https://github.com/JJK96/JavaClasspathEnum](https://github.com/JJK96/JavaClasspathEnum) : ![starts](https://img.shields.io/github/stars/JJK96/JavaClasspathEnum.svg) ![forks](https://img.shields.io/github/forks/JJK96/JavaClasspathEnum.svg)

## CVE-2014-0038
 The compat_sys_recvmmsg function in net/compat.c in the Linux kernel before 3.13.2, when CONFIG_X86_X32 is enabled, allows local users to gain privileges via a recvmmsg system call with a crafted timeout pointer parameter.

- [https://github.com/saelo/cve-2014-0038](https://github.com/saelo/cve-2014-0038) : ![starts](https://img.shields.io/github/stars/saelo/cve-2014-0038.svg) ![forks](https://img.shields.io/github/forks/saelo/cve-2014-0038.svg)

- [https://github.com/kiruthikan99/IT19115276](https://github.com/kiruthikan99/IT19115276) : ![starts](https://img.shields.io/github/stars/kiruthikan99/IT19115276.svg) ![forks](https://img.shields.io/github/forks/kiruthikan99/IT19115276.svg)
