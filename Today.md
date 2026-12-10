# Update 2026-12-10
## CVE-2026-147017
Affected versions: MISP prior to 2.5.54.

- [https://github.com/mbanyamer/CVE-2026-147017-MISP-Protected-Event-Integrity-Bypass-via-Feed](https://github.com/mbanyamer/CVE-2026-147017-MISP-Protected-Event-Integrity-Bypass-via-Feed) :  ![starts](https://img.shields.io/github/stars/mbanyamer/CVE-2026-147017-MISP-Protected-Event-Integrity-Bypass-via-Feed.svg) ![forks](https://img.shields.io/github/forks/mbanyamer/CVE-2026-147017-MISP-Protected-Event-Integrity-Bypass-via-Feed.svg)


## CVE-2026-146825
 GNU libcdio 0.93 through 2.4.0 contains a NULL pointer dereference vulnerability in udf_ff_traverse() that allows attackers to crash applications via malformed UDF filenames. Attackers can induce users to open a crafted UDF image with an invalid UCS-2BE File Identifier Descriptor filename, causing strcmp() on a NULL psz_name and denial of service.

- [https://github.com/Try2Take/CVE-2026-146825](https://github.com/Try2Take/CVE-2026-146825) :  ![starts](https://img.shields.io/github/stars/Try2Take/CVE-2026-146825.svg) ![forks](https://img.shields.io/github/forks/Try2Take/CVE-2026-146825.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/achrafzaryouh/CVE-2026-145705](https://github.com/achrafzaryouh/CVE-2026-145705) :  ![starts](https://img.shields.io/github/stars/achrafzaryouh/CVE-2026-145705.svg) ![forks](https://img.shields.io/github/forks/achrafzaryouh/CVE-2026-145705.svg)
- [https://github.com/Ibonok/CVE-2026-145705-Poc](https://github.com/Ibonok/CVE-2026-145705-Poc) :  ![starts](https://img.shields.io/github/stars/Ibonok/CVE-2026-145705-Poc.svg) ![forks](https://img.shields.io/github/forks/Ibonok/CVE-2026-145705-Poc.svg)
- [https://github.com/Secragon/iis2bleed-radar](https://github.com/Secragon/iis2bleed-radar) :  ![starts](https://img.shields.io/github/stars/Secragon/iis2bleed-radar.svg) ![forks](https://img.shields.io/github/forks/Secragon/iis2bleed-radar.svg)
- [https://github.com/Scorp10N/iis-fortigate-ips-signatures](https://github.com/Scorp10N/iis-fortigate-ips-signatures) :  ![starts](https://img.shields.io/github/stars/Scorp10N/iis-fortigate-ips-signatures.svg) ![forks](https://img.shields.io/github/forks/Scorp10N/iis-fortigate-ips-signatures.svg)


## CVE-2026-145693
 Improper neutralization of input during web page generation ('cross-site scripting') in Microsoft Exchange Server allows an unauthorized attacker to perform spoofing over a network.

- [https://github.com/CVEs-Labs/CVE-2026-145693](https://github.com/CVEs-Labs/CVE-2026-145693) :  ![starts](https://img.shields.io/github/stars/CVEs-Labs/CVE-2026-145693.svg) ![forks](https://img.shields.io/github/forks/CVEs-Labs/CVE-2026-145693.svg)


## CVE-2026-145535
 A heap-based buffer overflow exists in the ElGamal encryption of RNP when it is built with the OpenSSL backend. The function that builds the PKCS#1 v1.5 padding in `src/lib/crypto/elgamal_ossl.cpp` writes the key material into a buffer sized from the prime of the recipient key, without checking that the prime is long enough to hold the material and the padding overhead of at least 11 bytes. Encrypting to a recipient key whose prime is shorter therefore writes past the end of the buffer. With OpenSSL 1.1.1 the random-number generator writes up to 64 KiB over a small buffer, which corrupts the heap of the encrypting process; OpenSSL 3 fails without the overflow. The Botan backend is not affected. The defect comes from a check that a change in December 2024 turned into an assertion, so 0.18.0 and 0.18.1 are affected and 0.17.x is not.

- [https://github.com/D7EAD/CVE-2026-145535](https://github.com/D7EAD/CVE-2026-145535) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-145535.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-145535.svg)


## CVE-2026-143532
5874 ms with the full check every time).

- [https://github.com/ilnarildarovuch2/CVE-2026-143532-PoC](https://github.com/ilnarildarovuch2/CVE-2026-143532-PoC) :  ![starts](https://img.shields.io/github/stars/ilnarildarovuch2/CVE-2026-143532-PoC.svg) ![forks](https://img.shields.io/github/forks/ilnarildarovuch2/CVE-2026-143532-PoC.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/0x0asif/CVE-2026-142748](https://github.com/0x0asif/CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/0x0asif/CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/0x0asif/CVE-2026-142748.svg)
- [https://github.com/Scorp10N/iis-fortigate-ips-signatures](https://github.com/Scorp10N/iis-fortigate-ips-signatures) :  ![starts](https://img.shields.io/github/stars/Scorp10N/iis-fortigate-ips-signatures.svg) ![forks](https://img.shields.io/github/forks/Scorp10N/iis-fortigate-ips-signatures.svg)
- [https://github.com/offseq/nemesiis-check](https://github.com/offseq/nemesiis-check) :  ![starts](https://img.shields.io/github/stars/offseq/nemesiis-check.svg) ![forks](https://img.shields.io/github/forks/offseq/nemesiis-check.svg)


## CVE-2026-142029
 . Remote exploitation of the attack is possible. The exploit has been made public and could be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/ohackercego/CVE-2026-142029](https://github.com/ohackercego/CVE-2026-142029) :  ![starts](https://img.shields.io/github/stars/ohackercego/CVE-2026-142029.svg) ![forks](https://img.shields.io/github/forks/ohackercego/CVE-2026-142029.svg)


## CVE-2026-141251
This issue was fixed in version S09.44.03.105.

- [https://github.com/uokik/SDMC-NME5410_MESH](https://github.com/uokik/SDMC-NME5410_MESH) :  ![starts](https://img.shields.io/github/stars/uokik/SDMC-NME5410_MESH.svg) ![forks](https://img.shields.io/github/forks/uokik/SDMC-NME5410_MESH.svg)


## CVE-2026-141250
This issue was fixed in version S09.44.03.105.

- [https://github.com/uokik/SDMC-NME5410_MESH](https://github.com/uokik/SDMC-NME5410_MESH) :  ![starts](https://img.shields.io/github/stars/uokik/SDMC-NME5410_MESH.svg) ![forks](https://img.shields.io/github/forks/uokik/SDMC-NME5410_MESH.svg)


## CVE-2026-141249
This issue was fixed in version S09.44.03.105.

- [https://github.com/uokik/SDMC-NME5410_MESH](https://github.com/uokik/SDMC-NME5410_MESH) :  ![starts](https://img.shields.io/github/stars/uokik/SDMC-NME5410_MESH.svg) ![forks](https://img.shields.io/github/forks/uokik/SDMC-NME5410_MESH.svg)


## CVE-2026-141248
This issue was fixed in version S09.44.03.105.

- [https://github.com/uokik/SDMC-NME5410_MESH](https://github.com/uokik/SDMC-NME5410_MESH) :  ![starts](https://img.shields.io/github/stars/uokik/SDMC-NME5410_MESH.svg) ![forks](https://img.shields.io/github/forks/uokik/SDMC-NME5410_MESH.svg)


## CVE-2026-140128
 A flaw has been found in Baison E3 Omni-Channel Retail Platform up to 2.5.1. Affected is an unknown function of the component KHATTACH Controller. Executing a manipulation of the argument retObjs can lead to sql injection. It is possible to launch the attack remotely. The exploit has been published and may be used. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/SDshadow/CVE-2026-140128](https://github.com/SDshadow/CVE-2026-140128) :  ![starts](https://img.shields.io/github/stars/SDshadow/CVE-2026-140128.svg) ![forks](https://img.shields.io/github/forks/SDshadow/CVE-2026-140128.svg)


## CVE-2026-137330
 vBulletin before 6.2.2 Patch Level 1, 6.2.3 Patch Level 1 and 6.2.4 Patch Level 1 contains a PHP object injection vulnerability in BBCode attachment settings parsed via the contententry_editor render endpoint. Unauthenticated attackers can send an [ATTACH=CONFIG] tag with a serialized object chain passed to unserialize() to call arbitrary PHP functions and execute operating system commands.

- [https://github.com/JohnFelixx/CVE-2026-137330-MASS](https://github.com/JohnFelixx/CVE-2026-137330-MASS) :  ![starts](https://img.shields.io/github/stars/JohnFelixx/CVE-2026-137330-MASS.svg) ![forks](https://img.shields.io/github/forks/JohnFelixx/CVE-2026-137330-MASS.svg)


## CVE-2026-136998
 Docker Sandboxes versions since 0.43.0, before 0.55.0 recorded approved credential destinations but did not enforce them during proxy substitution for third-party kits. An attacker-controlled kit could reuse an existing service binding while changing its injection destination, causing the host proxy to disclose a stored provider credential to an attacker-controlled host. Exploitation requires an operator to have previously approved the service and subsequently launch the modified kit. The issue is fixed in Docker Sandboxes 0.55.0.

- [https://github.com/viehgroup/sandboxwatch](https://github.com/viehgroup/sandboxwatch) :  ![starts](https://img.shields.io/github/stars/viehgroup/sandboxwatch.svg) ![forks](https://img.shields.io/github/forks/viehgroup/sandboxwatch.svg)


## CVE-2026-135626
 The Simple Membership plugin for WordPress is vulnerable to Privilege Escalation in all versions up to, and including, 4.9.0 This is due to the `SwpmLevelForm::role()` function applying only `sanitize_text_field()` to the user-supplied `role` parameter with no allowlist, permitting the `administrator` role to be stored verbatim into `swpm_membership_tbl` and subsequently applied to a member's WordPress account via `$user-add_role()` inside `update_wp_user_role()` — also without any role allowlist — when the `swpm_membership_level_changed` action fires. This makes it possible for authenticated attackers with Contributor-level access and above to create a membership level specifying the `administrator` WordPress role, assign themselves to that level, and thereby elevate their own WordPress account to full Administrator, gaining complete site control including the ability to install plugins, edit themes, and manage users. Exploitation requires that the site owner has lowered the plugin's "Admin Dashboard Access Permission" setting from its default `manage_options` capability to a lesser capability such as `edit_posts`, `edit_published_posts`, or `edit_pages`, which grants lower-privileged users access to the SWPM admin dashboard where the vulnerable level-creation form resides. Successful exploitation causes the attacker's own account to receive the complete administrator role.

- [https://github.com/5ilver-bullet/cve-2026-135626-lab](https://github.com/5ilver-bullet/cve-2026-135626-lab) :  ![starts](https://img.shields.io/github/stars/5ilver-bullet/cve-2026-135626-lab.svg) ![forks](https://img.shields.io/github/forks/5ilver-bullet/cve-2026-135626-lab.svg)


## CVE-2026-129245
 GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, GeoServer's remember-me cookie signature used the key from the rememberMeService section of security/config.xml, and the release data directory supplied the predictable value geoserver. GeoServerTokenBasedRememberMeServices signed the user name, expiration time, and stored administrator password digest rather than requiring the password, so an unauthenticated attacker who obtains the digest and key through a file disclosure or data-directory copy can forge a cookie accepted as that administrator. Changing only the key does not prevent exploitation when the same disclosure reveals both values. This issue is fixed in versions 2.27.7, 2.28.6, and 3.0.2.

- [https://github.com/Crypto-Cat/geoserver-unauth-rce-poc](https://github.com/Crypto-Cat/geoserver-unauth-rce-poc) :  ![starts](https://img.shields.io/github/stars/Crypto-Cat/geoserver-unauth-rce-poc.svg) ![forks](https://img.shields.io/github/forks/Crypto-Cat/geoserver-unauth-rce-poc.svg)
- [https://github.com/foxcornlab/geoserver-scanner](https://github.com/foxcornlab/geoserver-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/geoserver-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/geoserver-scanner.svg)


## CVE-2026-129244
 GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, a WFS stored query id longer than the file-system name limit was mapped to a file name under the GeoServer data directory and failed with a file-system error. The WFS exception report returned that error message to an unauthenticated requester, disclosing the absolute data-directory path. The path is not directly harmful by itself, but it can support other attacks that need absolute file references into the data directory. This issue is fixed in versions 2.27.7, 2.28.6, and 3.0.2.

- [https://github.com/Crypto-Cat/geoserver-unauth-rce-poc](https://github.com/Crypto-Cat/geoserver-unauth-rce-poc) :  ![starts](https://img.shields.io/github/stars/Crypto-Cat/geoserver-unauth-rce-poc.svg) ![forks](https://img.shields.io/github/forks/Crypto-Cat/geoserver-unauth-rce-poc.svg)
- [https://github.com/foxcornlab/geoserver-scanner](https://github.com/foxcornlab/geoserver-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/geoserver-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/geoserver-scanner.svg)


## CVE-2026-129242
 GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, JDBCUserGroupService and JDBCRoleService read user and role property values with ResultSet.getObject(). An administrator could configure a service backed by an uploaded HSQLDB database whose OTHER property values contained serialized Java objects, causing the HSQLDB driver to deserialize them through an unrestricted ObjectInputStream when users or roles were loaded. Loading users or roles could therefore execute code with the operating-system privileges of the GeoServer process. The JDBC security module and HSQLDB driver are in the standard distribution, and the REST /rest/resource and /rest/security endpoints allow an administrator to upload the database and create the service. This issue is fixed in versions 2.27.7, 2.28.6, and 3.0.2.

- [https://github.com/Crypto-Cat/geoserver-unauth-rce-poc](https://github.com/Crypto-Cat/geoserver-unauth-rce-poc) :  ![starts](https://img.shields.io/github/stars/Crypto-Cat/geoserver-unauth-rce-poc.svg) ![forks](https://img.shields.io/github/forks/Crypto-Cat/geoserver-unauth-rce-poc.svg)
- [https://github.com/foxcornlab/geoserver-scanner](https://github.com/foxcornlab/geoserver-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/geoserver-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/geoserver-scanner.svg)


## CVE-2026-126260
 A server-side request forgery (ssrf) vulnerability in Fortinet FortiAnalyzer 8.0.0, FortiAnalyzer 7.6.0 through 7.6.7, FortiAnalyzer 7.4.0 through 7.4.11, FortiManager 8.0.0, FortiManager 7.6.0 through 7.6.7, FortiManager 7.4.0 through 7.4.11 may allow an attacker that can reach the oftp port to execute requests server side via crafted OFTP packets.

- [https://github.com/foxcornlab/fortinet-scanner](https://github.com/foxcornlab/fortinet-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/fortinet-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/fortinet-scanner.svg)


## CVE-2026-125690
exploitation.

- [https://github.com/SirajKoka/TeamViewer-CVE-2026-125690](https://github.com/SirajKoka/TeamViewer-CVE-2026-125690) :  ![starts](https://img.shields.io/github/stars/SirajKoka/TeamViewer-CVE-2026-125690.svg) ![forks](https://img.shields.io/github/forks/SirajKoka/TeamViewer-CVE-2026-125690.svg)
- [https://github.com/evenomn/CVE-2026-125690](https://github.com/evenomn/CVE-2026-125690) :  ![starts](https://img.shields.io/github/stars/evenomn/CVE-2026-125690.svg) ![forks](https://img.shields.io/github/forks/evenomn/CVE-2026-125690.svg)
- [https://github.com/Quaerendir/cve-2026-125690-teamviewer-audit](https://github.com/Quaerendir/cve-2026-125690-teamviewer-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-125690-teamviewer-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-125690-teamviewer-audit.svg)
- [https://github.com/tobiastillstam/Scan4TV](https://github.com/tobiastillstam/Scan4TV) :  ![starts](https://img.shields.io/github/stars/tobiastillstam/Scan4TV.svg) ![forks](https://img.shields.io/github/forks/tobiastillstam/Scan4TV.svg)
- [https://github.com/techdevfun/tvgate](https://github.com/techdevfun/tvgate) :  ![starts](https://img.shields.io/github/stars/techdevfun/tvgate.svg) ![forks](https://img.shields.io/github/forks/techdevfun/tvgate.svg)
- [https://github.com/foxcornlab/teamviewer-scanner](https://github.com/foxcornlab/teamviewer-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/teamviewer-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/teamviewer-scanner.svg)


## CVE-2026-124286
This issue affects OTP from OTP 17.0 before OTP 27.3.4.14, OTP 28.5.0.9, and OTP 29.0.3, corresponding to ssl from 5.3.4 before 11.2.12.10, 11.6.0.8, and 11.7.3.

- [https://github.com/Quaerendir/cve-2026-124286-erlang-audit](https://github.com/Quaerendir/cve-2026-124286-erlang-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-124286-erlang-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-124286-erlang-audit.svg)


## CVE-2026-123158
 sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, lacks a workaround for a password authentication bypass (related to misinterpretation of whether a string is intended to be a password hash). For some configurations of accounts, any password between 256 and 1024 characters succeeds. An example of a platform using musl libc without PAM is Alpine Linux.

- [https://github.com/BardLaudian/CVE-2026-123158](https://github.com/BardLaudian/CVE-2026-123158) :  ![starts](https://img.shields.io/github/stars/BardLaudian/CVE-2026-123158.svg) ![forks](https://img.shields.io/github/forks/BardLaudian/CVE-2026-123158.svg)


## CVE-2026-121827
 ZohoCorp ManageEngine Applications Manager versions 182800 and below were affected by an remote command execution vulnerability in the management socket.

- [https://github.com/Hann1bl3L3ct3r/CVE-2026-121827](https://github.com/Hann1bl3L3ct3r/CVE-2026-121827) :  ![starts](https://img.shields.io/github/stars/Hann1bl3L3ct3r/CVE-2026-121827.svg) ![forks](https://img.shields.io/github/forks/Hann1bl3L3ct3r/CVE-2026-121827.svg)


## CVE-2026-120704
 GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, the JDBC user and group service, role service, and authentication provider accepted administrator-supplied connection URLs and absolute DML and DDL property-file paths without validation. AbstractJDBCService.initializeDSFromConfig() passed the driver and URL directly to the connection pool, while checkORCreateJDBCPropertyFile() accepted absolute paths, so selecting SQLite with the enable_load_extension=true connection parameter and a DML statement invoking load_extension could load an attacker-chosen native library into the GeoServer process. An administrator, or anyone with access to an administrator session, could thereby execute arbitrary code as the user running GeoServer. On Windows the DML file and library could be read from UNC paths on an SMB share, while other platforms required the files to be placed on the server. This issue is fixed in versions 2.27.7, 2.28.6, and 3.0.2.

- [https://github.com/foxcornlab/geoserver-scanner](https://github.com/foxcornlab/geoserver-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/geoserver-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/geoserver-scanner.svg)


## CVE-2026-115905
 zip is a zip library for Rust that supports reading and writing simple ZIP files. Through 9.0.4, ZipArchive treats Central Directory File Header filenames as authoritative while ZipStreamReader extracts using Local File Header filenames without reconciling the duplicate metadata in src/read/stream.rs. A crafted archive can therefore appear benign to a component that inspects the central directory but cause a streaming extractor to write a different attacker-selected path and content, potentially overwriting files used by a downstream service. This issue is fixed in version 9.0.5.

- [https://github.com/PeterNguyenDeveloper/zip-poc-release](https://github.com/PeterNguyenDeveloper/zip-poc-release) :  ![starts](https://img.shields.io/github/stars/PeterNguyenDeveloper/zip-poc-release.svg) ![forks](https://img.shields.io/github/forks/PeterNguyenDeveloper/zip-poc-release.svg)


## CVE-2026-115689
Upgrade to Apache Camel 4.24.0, which fixes the issue. Users on the 4.22.x LTS release stream should upgrade to 4.22.3. Users on the 4.18.x LTS release stream should upgrade to 4.18.6.

- [https://github.com/oscerd/CVE-2026-115689](https://github.com/oscerd/CVE-2026-115689) :  ![starts](https://img.shields.io/github/stars/oscerd/CVE-2026-115689.svg) ![forks](https://img.shields.io/github/forks/oscerd/CVE-2026-115689.svg)


## CVE-2026-114938
 Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product of Oracle Java SE (component: Compiler).  Supported versions that are affected are Oracle Java SE: 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3, 25.0.5.0.3, 27.0.1.0.3; Oracle GraalVM for JDK: 17.0.21.0.3 and  21.0.13.0.3; Oracle GraalVM Enterprise Edition: 21.3.20.0.3. Difficult to exploit vulnerability allows unauthenticated attacker with network access via multiple protocols to compromise Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition.  Successful attacks of this vulnerability can result in takeover of Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition. Note: This vulnerability can only be exploited by supplying data to APIs in the specified Component without using Untrusted Java Web Start applications or Untrusted Java applets, such as through a web service. CVSS 3.1 Base Score 8.1 (Confidentiality, Integrity and Availability impacts).  CVSS Vector: (CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/rzkyp/java4shell-lab](https://github.com/rzkyp/java4shell-lab) :  ![starts](https://img.shields.io/github/stars/rzkyp/java4shell-lab.svg) ![forks](https://img.shields.io/github/forks/rzkyp/java4shell-lab.svg)


## CVE-2026-109618
 PHP uses longjmp() for out-of-memory (OOM) errors to exit the current context and abort handling of the request. Some contexts may not properly account for this scenario and leave request memory in an uninitialized state before performing an allocation. The subsequent request cleanup procedure may read or branch on this memory. Multiple OOM strategies can consistently trigger this condition and lead to remote code execution (RCE).

- [https://github.com/JoasASantos/php2shell-lab](https://github.com/JoasASantos/php2shell-lab) :  ![starts](https://img.shields.io/github/stars/JoasASantos/php2shell-lab.svg) ![forks](https://img.shields.io/github/forks/JoasASantos/php2shell-lab.svg)


## CVE-2026-108391
 Mobile Next is an MCP server for mobile development and automation. Prior to 0.0.51, starting mobile-mcp in SSE mode using --port causes app.listen(port, callback) to bind to 0.0.0.0 without authentication or access controls while the log indicates localhost. An attacker on the same network can invoke the unauthenticated /mcp endpoints to access attached mobile devices, including capturing screenshots, installing apps, injecting keystrokes, and opening URLs. The default stdio transport is not affected. This issue is fixed in version 0.0.51.

- [https://github.com/googlesky/CVE-2026-108391](https://github.com/googlesky/CVE-2026-108391) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-108391.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-108391.svg)


## CVE-2026-102489
 Zammad versions 6.3.0 to 6.5.4 are vulnerable a session hijack vulnerability that leads to remote code execution as the zammad user. The bug is also present in version 7.0.0 to version 7.1.2, but not exploitable due to changes in the underlying framework.

- [https://github.com/Hunt-Benito/the-cookie-in-the-error-message-cve-2026-102489-zammad-session-hijack-to-rce](https://github.com/Hunt-Benito/the-cookie-in-the-error-message-cve-2026-102489-zammad-session-hijack-to-rce) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/the-cookie-in-the-error-message-cve-2026-102489-zammad-session-hijack-to-rce.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/the-cookie-in-the-error-message-cve-2026-102489-zammad-session-hijack-to-rce.svg)


## CVE-2026-99491
desynchronization.

- [https://github.com/xiaoyuyu6420/GTPro-TempRoot](https://github.com/xiaoyuyu6420/GTPro-TempRoot) :  ![starts](https://img.shields.io/github/stars/xiaoyuyu6420/GTPro-TempRoot.svg) ![forks](https://img.shields.io/github/forks/xiaoyuyu6420/GTPro-TempRoot.svg)


## CVE-2026-99362
an error returned from SEQUENCE.

- [https://github.com/The-DevOps-Daily/nfs2root-check](https://github.com/The-DevOps-Daily/nfs2root-check) :  ![starts](https://img.shields.io/github/stars/The-DevOps-Daily/nfs2root-check.svg) ![forks](https://img.shields.io/github/forks/The-DevOps-Daily/nfs2root-check.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/mrlihx/galaxy-s24-e1q-dzj3-temp-root](https://github.com/mrlihx/galaxy-s24-e1q-dzj3-temp-root) :  ![starts](https://img.shields.io/github/stars/mrlihx/galaxy-s24-e1q-dzj3-temp-root.svg) ![forks](https://img.shields.io/github/forks/mrlihx/galaxy-s24-e1q-dzj3-temp-root.svg)
- [https://github.com/AlingQ/Meizu-Note16Pro-TempRoot](https://github.com/AlingQ/Meizu-Note16Pro-TempRoot) :  ![starts](https://img.shields.io/github/stars/AlingQ/Meizu-Note16Pro-TempRoot.svg) ![forks](https://img.shields.io/github/forks/AlingQ/Meizu-Note16Pro-TempRoot.svg)
- [https://github.com/Type010/timer](https://github.com/Type010/timer) :  ![starts](https://img.shields.io/github/stars/Type010/timer.svg) ![forks](https://img.shields.io/github/forks/Type010/timer.svg)
- [https://github.com/YOUIMARK/cve-2026-98260-vivo-x100s-temproot](https://github.com/YOUIMARK/cve-2026-98260-vivo-x100s-temproot) :  ![starts](https://img.shields.io/github/stars/YOUIMARK/cve-2026-98260-vivo-x100s-temproot.svg) ![forks](https://img.shields.io/github/forks/YOUIMARK/cve-2026-98260-vivo-x100s-temproot.svg)


## CVE-2026-89633
memcpy, and before any target header fields are modified.

- [https://github.com/rockmelodies/CVE-2026-89633](https://github.com/rockmelodies/CVE-2026-89633) :  ![starts](https://img.shields.io/github/stars/rockmelodies/CVE-2026-89633.svg) ![forks](https://img.shields.io/github/forks/rockmelodies/CVE-2026-89633.svg)


## CVE-2026-82876
 Phison PS3111-S11 controller firmware verifies RSA signatures using a public modulus embedded within the firmware image itself rather than anchored in immutable storage. Attackers can generate arbitrary RSA key pairs, sign modified firmware with the private key, embed the matching modulus in the signature segment, and the controller accepts the tampered firmware as valid.

- [https://github.com/Hunt-Benito/the-key-ships-with-the-lock-cve-2026-82876-phison-s11-ssd-firmware-signature-bypass](https://github.com/Hunt-Benito/the-key-ships-with-the-lock-cve-2026-82876-phison-s11-ssd-firmware-signature-bypass) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/the-key-ships-with-the-lock-cve-2026-82876-phison-s11-ssd-firmware-signature-bypass.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/the-key-ships-with-the-lock-cve-2026-82876-phison-s11-ssd-firmware-signature-bypass.svg)


## CVE-2026-82067
 Improper handling of case sensitivity in the configuration validation component of MongoDB Server may cause the authorization subsystem to remain in a default disabled state during server startup. An unauthenticated user with network access to a deployment where this condition occurs can perform arbitrary administrative operations, resulting in full impact of data confidentiality, integrity, and availability.

- [https://github.com/marcosRMH/POC_VULNERABILIDAD_CVE-2026-82067](https://github.com/marcosRMH/POC_VULNERABILIDAD_CVE-2026-82067) :  ![starts](https://img.shields.io/github/stars/marcosRMH/POC_VULNERABILIDAD_CVE-2026-82067.svg) ![forks](https://img.shields.io/github/forks/marcosRMH/POC_VULNERABILIDAD_CVE-2026-82067.svg)


## CVE-2026-80325
 Incorrect Permission Assignment for Critical Resource vulnerability in PingIDM allows an authenticated user to use policy object validation to execute arbitrary scripts on the IDM server. This could allow a user to gain unauthorized control over the application. New installations of versions 8.1.2, 8.0.3, and 7.5.4 are unaffected by default, but upgrading to one of these versions requires a configuration update.

- [https://github.com/Jonathan1010/CVE-2026-80325](https://github.com/Jonathan1010/CVE-2026-80325) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-80325.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-80325.svg)


## CVE-2026-78997
 UC Browser for Android (package com.UCMobile.intl, version 13.7.8.1314) contains a Universal Cross-Site Scripting vulnerability that allows an attacker to execute arbitrary JavaScript in the context of any origin. An attacker hosts a specially crafted URL on a UC-owned domain (via a reflected XSS) that leverages the browser's internal JavaScript bridge to register a deferred callback, navigate the tab to a victim site, and then execute attacker-controlled code on that site when a login dialog is dismissed.

- [https://github.com/Hunt-Benito/the-callback-that-outlived-the-page-cve-2026-78997-uc-browser-android-universal-xss](https://github.com/Hunt-Benito/the-callback-that-outlived-the-page-cve-2026-78997-uc-browser-android-universal-xss) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/the-callback-that-outlived-the-page-cve-2026-78997-uc-browser-android-universal-xss.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/the-callback-that-outlived-the-page-cve-2026-78997-uc-browser-android-universal-xss.svg)


## CVE-2026-78006
 The The Events Calendar plugin for WordPress is vulnerable to Remote Code Execution in all versions up to, and including, 6.17.4 via the is_safe_widget_instance function. This is due to insufficient protection in is_safe_widget_instance, which can be bypassed because PHP fires magic methods during its pre-parse, combined with enable_rendering_widget_copied() forging a valid wp_hash integrity attribute before unserialize() is reached. This makes it possible for unauthenticated attackers to execute code on the server. This is exploitable without authentication or approval because the plugin's V2 single-event template runs do_blocks() over buffered comment HTML, and WordPress returns a moderation-hash URL that allows an unauthenticated commenter to immediately view their own pending comment, delivering the injected block markup to the vulnerable code path before any moderation occurs. This does require comments to be enabled and visible on events.

- [https://github.com/Jonathan1010/CVE-2026-78006](https://github.com/Jonathan1010/CVE-2026-78006) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-78006.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-78006.svg)


## CVE-2026-76036
 Buffer overflow in Dawn in Google Chrome on on Android prior to 151.0.7922.169 allowed a remote attacker to execute arbitrary code outside the sandbox via a crafted HTML page. (Chromium security severity: Critical)

- [https://github.com/Hunt-Benito/rendering-code-outside-the-sandbox-cve-2026-76036-dawn-webgpu-buffer-overflow-in-chrome-on-android](https://github.com/Hunt-Benito/rendering-code-outside-the-sandbox-cve-2026-76036-dawn-webgpu-buffer-overflow-in-chrome-on-android) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/rendering-code-outside-the-sandbox-cve-2026-76036-dawn-webgpu-buffer-overflow-in-chrome-on-android.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/rendering-code-outside-the-sandbox-cve-2026-76036-dawn-webgpu-buffer-overflow-in-chrome-on-android.svg)


## CVE-2026-73678
 MindsDB Minds Platform version 26.1.0 and earlier contains an unauthenticated remote code execution vulnerability that allows unauthenticated attackers to execute arbitrary OS commands by submitting crafted prompts to the unprotected POST /api/v1/responses/ endpoint, which reaches the Anton agent's scratchpad tool that calls exec() on attacker-influenced Python source without sandboxing. Attackers can first configure their own LLM API key through the unauthenticated PUT /api/v1/settings/ endpoint, then POST a prompt directing the agent to invoke the scratchpad tool with arbitrary Python code, achieving full OS command execution as the user running the desktop application and enabling access to SSH keys, stored credentials, and environment secrets.

- [https://github.com/Hunt-Benito/bring-your-own-key-cve-2026-73678-unauthenticated-rce-in-mindsdb-cowork](https://github.com/Hunt-Benito/bring-your-own-key-cve-2026-73678-unauthenticated-rce-in-mindsdb-cowork) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/bring-your-own-key-cve-2026-73678-unauthenticated-rce-in-mindsdb-cowork.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/bring-your-own-key-cve-2026-73678-unauthenticated-rce-in-mindsdb-cowork.svg)


## CVE-2026-71960
 Cudy WR3000 2.0 running firmware before 2.5.24 contains a hard-coded JWT HMAC signing secret vulnerability in the Mosquitto MQTT broker's authentication plugin that allows unauthenticated attackers to forge valid JWT tokens by extracting the secret from the firmware image. Attackers can use the extracted secret to craft arbitrary JWT tokens and authenticate to the MQTT broker without legitimate credentials, gaining unauthorized access to the device's mesh networking interface.

- [https://github.com/Hunt-Benito/the-same-key-opens-every-box-cve-2026-71960-hard-coded-jwt-secret-in-cudy-wr3000-mesh-mqtt](https://github.com/Hunt-Benito/the-same-key-opens-every-box-cve-2026-71960-hard-coded-jwt-secret-in-cudy-wr3000-mesh-mqtt) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/the-same-key-opens-every-box-cve-2026-71960-hard-coded-jwt-secret-in-cudy-wr3000-mesh-mqtt.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/the-same-key-opens-every-box-cve-2026-71960-hard-coded-jwt-secret-in-cudy-wr3000-mesh-mqtt.svg)


## CVE-2026-70638
 llama.cpp builds b1886 through b7445 contain an integer overflow vulnerability in the LLaMA-Android JNI wrapper where the new_1batch() function multiplies sizeof(llama_seq_id) by an attacker-controlled n_seq_max parameter without overflow validation, causing heap buffer allocation to wrap and allocate insufficient memory. Attackers can exploit this by providing a crafted n_seq_max value through a malicious model file or JNI call to trigger heap corruption and achieve denial of service or arbitrary code execution on Android applications using the LLaMA-Android binding.

- [https://github.com/Hunt-Benito/one-multiply-too-many-cve-2026-70638-llama-cpp-android-jni-integer-overflow](https://github.com/Hunt-Benito/one-multiply-too-many-cve-2026-70638-llama-cpp-android-jni-integer-overflow) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/one-multiply-too-many-cve-2026-70638-llama-cpp-android-jni-integer-overflow.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/one-multiply-too-many-cve-2026-70638-llama-cpp-android-jni-integer-overflow.svg)


## CVE-2026-68929
 FastGPT is an open-source LLM platform for building AI applications on a knowledge base. In versions prior to 4.15.2, the WeChat (iLink) share-channel endpoints authorize requests using only the public shareId, with no authenticated identity or team-ownership check. As a result, an unauthenticated attacker who knows a victim team's shareId can take that team's WeChat bot offline or hijack the channel to their own bot: the logout endpoint is gated only by an existence check yet wipes the outLink's stored WeChat token, and the QR-code status endpoint performs no authorization at all and writes attacker-supplied bot credentials into the outLink identified by shareId. By generating a QR for a victim shareId, scanning it with their own WeChat, and calling the status endpoint, an attacker binds the victim team's app to the attacker's bot, exposing the app's private responses, displacing the legitimate binding, and consuming the victim's resources. The shareId is exposed in every shared chat URL, iframe, and embed, so it is not a secret. This issue is fixed in version 4.15.2.

- [https://github.com/Hunt-Benito/your-bot-my-inbox-cve-2026-68929-fastgpt-unauthenticated-wechat-channel-hijack](https://github.com/Hunt-Benito/your-bot-my-inbox-cve-2026-68929-fastgpt-unauthenticated-wechat-channel-hijack) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/your-bot-my-inbox-cve-2026-68929-fastgpt-unauthenticated-wechat-channel-hijack.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/your-bot-my-inbox-cve-2026-68929-fastgpt-unauthenticated-wechat-channel-hijack.svg)


## CVE-2026-68750
This issue affects html_sanitize_ex: from 0.3.1 before 1.4.5 and from 1.5.0-rc.0 before 1.5.3.

- [https://github.com/Hunt-Benito/the-sanitizer-is-the-weapon-cve-2026-68749-cve-2026-68750-quadratic-dos-in-elixir-html-sanitize-ex](https://github.com/Hunt-Benito/the-sanitizer-is-the-weapon-cve-2026-68749-cve-2026-68750-quadratic-dos-in-elixir-html-sanitize-ex) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/the-sanitizer-is-the-weapon-cve-2026-68749-cve-2026-68750-quadratic-dos-in-elixir-html-sanitize-ex.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/the-sanitizer-is-the-weapon-cve-2026-68749-cve-2026-68750-quadratic-dos-in-elixir-html-sanitize-ex.svg)


## CVE-2026-68749
This issue affects html_sanitize_ex: from 0.3.1 before 1.4.5 and from 1.5.0-rc.0 before 1.5.3.

- [https://github.com/Hunt-Benito/the-sanitizer-is-the-weapon-cve-2026-68749-cve-2026-68750-quadratic-dos-in-elixir-html-sanitize-ex](https://github.com/Hunt-Benito/the-sanitizer-is-the-weapon-cve-2026-68749-cve-2026-68750-quadratic-dos-in-elixir-html-sanitize-ex) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/the-sanitizer-is-the-weapon-cve-2026-68749-cve-2026-68750-quadratic-dos-in-elixir-html-sanitize-ex.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/the-sanitizer-is-the-weapon-cve-2026-68749-cve-2026-68750-quadratic-dos-in-elixir-html-sanitize-ex.svg)


## CVE-2026-67822
 Tenda W6-S 1.0.0.4(510) contains a stack-based buffer overflow vulnerability in the /goform/wifiSSIDset endpoint. The function formwrlSSIDset uses sprintf to copy user-controlled 'GO' and 'index' parameters into a 64-byte stack buffer without length restriction, leading to stack overflow.

- [https://github.com/Hunt-Benito/go-without-bounds-cve-2026-67822-stack-overflow-in-tenda-w6-s-wifissidset](https://github.com/Hunt-Benito/go-without-bounds-cve-2026-67822-stack-overflow-in-tenda-w6-s-wifissidset) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/go-without-bounds-cve-2026-67822-stack-overflow-in-tenda-w6-s-wifissidset.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/go-without-bounds-cve-2026-67822-stack-overflow-in-tenda-w6-s-wifissidset.svg)


## CVE-2026-67602
 phpIPAM before 1.8.2 contains an authentication bypass vulnerability in the REST API that allows unauthenticated attackers to gain full API access by exploiting an insecure object cache keying mechanism. The cache is keyed by lookup value alone without including the searched column, enabling an entry written during an app_id lookup to satisfy a subsequent app_code lookup, allowing attackers to use the numeric database row identifier as an API token to read, write, and delete all IP address management records.

- [https://github.com/Hunt-Benito/the-token-was-a-row-number-cve-2026-67602-phpipam-rest-api-authentication-bypass](https://github.com/Hunt-Benito/the-token-was-a-row-number-cve-2026-67602-phpipam-rest-api-authentication-bypass) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/the-token-was-a-row-number-cve-2026-67602-phpipam-rest-api-authentication-bypass.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/the-token-was-a-row-number-cve-2026-67602-phpipam-rest-api-authentication-bypass.svg)


## CVE-2026-66012
 SiYuan before v3.7.2 contains a missing authorization vulnerability in the POST /mcp kernel endpoint, which is gated only by a general auth check (model.CheckAuth) with no admin-role or read-only enforcement. This exposes 31 MCP tools, including a file tool with list/read/write/delete/rename/copy actions across the entire workspace. When the Publish server is enabled in anonymous mode (Conf.Publish.Enable=true and Conf.Publish.Auth.Enable=false), the Publish reverse proxy attaches an anonymous RoleReader JWT to proxied requests, allowing a remote unauthenticated attacker to reach /mcp. The attacker can read conf/conf.json to extract accessAuthCode, api.token, and cookieKey in plaintext, write arbitrary files in the workspace, and plant a plugin into data/plugins/ that executes with nodeIntegration:true and no contextIsolation on the next desktop launch, leading to administrator takeover.

- [https://github.com/Hunt-Benito/siyuan-mcp-admin-takeover-cve-2026-66012-missing-authorization](https://github.com/Hunt-Benito/siyuan-mcp-admin-takeover-cve-2026-66012-missing-authorization) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/siyuan-mcp-admin-takeover-cve-2026-66012-missing-authorization.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/siyuan-mcp-admin-takeover-cve-2026-66012-missing-authorization.svg)


## CVE-2026-64854
 Versity Gateway is an S3 object storage server for filesystems. Prior to 1.7.0, when LDAP IAM is configured through --iam-ldap-*, LdapIAMService.buildSearchFilter() in auth/iam_ldap.go interpolates an unescaped access-key ID into an LDAP filter before the request signature is verified. Presigned URL X-Amz-Credential and browser POST x-amz-credential values can inject filter syntax; the Authorization header path limits full sub-filter injection but permits wildcard enumeration. The different InvalidAccessKeyId and SignatureDoesNotMatch responses create a blind oracle that an unauthenticated network attacker can use to recover LDAP-backed users' S3 secrets and other attributes readable by the gateway bind account, then authenticate with the victim's privileges. The CLI-configured gateway root account and the internal, IPA, Vault, and S3 IAM backends are not affected. This issue is fixed in version 1.7.0.

- [https://github.com/googlesky/CVE-2026-64854](https://github.com/googlesky/CVE-2026-64854) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-64854.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-64854.svg)


## CVE-2026-64853
 Versity Gateway is an S3 object storage server for filesystems. Prior to 1.7.0, the CopyObject and UploadPartCopy operations parse the X-Amz-Copy-Source header differently during validation and in the POSIX and ScoutFS backends. utils.ValidateCopySource decodes the header before splitting the ?versionId= suffix, while backend.ParseCopySource splits before decoding; an encoded separator can therefore make IsObjectNameValid validate a different key from the key used to construct the filesystem path. A principal with source-bucket read and destination-bucket write permissions can cause a file readable by the gateway process to be copied from outside the gateway root into a destination object and retrieve its contents. The described copy is limited by CopyObjectThreshold; S3-proxy and Azure backends are not affected. This issue is fixed in version 1.7.0.

- [https://github.com/googlesky/CVE-2026-64853](https://github.com/googlesky/CVE-2026-64853) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-64853.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-64853.svg)


## CVE-2026-59737
 Coolify is an open-source and self-hostable tool for managing servers, applications, and databases. From 4.0.0-beta.436 until 4.2.0, Docker Compose resource creation is available to ordinary team members while validateDockerComposeForInjection() checks only service names and services[].volumes and accepts other host-sensitive directives. A team member can use privileged mode, host namespace sharing, secrets file paths, host filesystem mounts, or a /var/run/docker.sock mount to obtain root-equivalent control of the deployment host and cross-tenant access on the default single-node installation. This issue is fixed in version 4.2.0.

- [https://github.com/foxcornlab/coolify-scanner](https://github.com/foxcornlab/coolify-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/coolify-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/coolify-scanner.svg)


## CVE-2026-59167
 SunEditor is a lightweight and powerful WYSIWYG editor in vanilla JavaScript with no dependencies. Prior to 2.47.11, the sanitizer in src/lib/core.js does not consistently reject namespaced or custom HTML elements, allowing event-handler attributes to remain on crafted elements. When an application renders attacker-controlled editor content and a user interacts with the element, the retained handler can execute script in the application's browser origin, enabling stored cross-site scripting, data exposure, or unauthorized browser-context actions. This issue is fixed in version 2.47.11.

- [https://github.com/googlesky/CVE-2026-59167](https://github.com/googlesky/CVE-2026-59167) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-59167.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-59167.svg)


## CVE-2026-58116
 LLaMA-Factory through 0.9.5 contains a remote code execution vulnerability that allows attackers with WebUI access to execute arbitrary Python code by supplying a malicious model path in the Chat or Training interfaces. The application passes user-supplied model path input unvalidated into AutoTokenizer.from_pretrained() and AutoModel.from_pretrained() with a hardcoded trust_remote_code=True parameter, causing the Hugging Face transformers library to fetch and execute arbitrary code from a remote or local model repository with the privileges of the server process.

- [https://github.com/Hunt-Benito/llama-factory-webui-rce-cve-2026-58116-trust-remote-code-model-path-injection](https://github.com/Hunt-Benito/llama-factory-webui-rce-cve-2026-58116-trust-remote-code-model-path-injection) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/llama-factory-webui-rce-cve-2026-58116-trust-remote-code-model-path-injection.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/llama-factory-webui-rce-cve-2026-58116-trust-remote-code-model-path-injection.svg)


## CVE-2026-56291
 Joomla Extension - balbooa.com - Unauthenticated file upload in Balbooa Forms extension  2.4.1 - The Joomla extension Balbooa Forms is vulnerable to an unauthenticated arbitrary file upload that allows uploading executable files and leads to full RCE.

- [https://github.com/SangSenimanWartefak/CVE-2026-56291](https://github.com/SangSenimanWartefak/CVE-2026-56291) :  ![starts](https://img.shields.io/github/stars/SangSenimanWartefak/CVE-2026-56291.svg) ![forks](https://img.shields.io/github/forks/SangSenimanWartefak/CVE-2026-56291.svg)


## CVE-2026-52824
 Kimai is an open-source time tracking application. Prior to 2.58.0, the official Docker image sets APP_SECRET to the public value change_this_to_something_unique in Dockerfile, and .docker/entrypoint.sh neither replaces nor rejects that value before Symfony uses it as kernel.secret. An unauthenticated attacker who reaches a deployment that did not override APP_SECRET, knows a username, correctly guesses the account ID associated with that username, and targets an account without active two-factor authentication can forge HMAC-protected authentication artifacts, including KIMAI_REMEMBER cookies and login links, to access the account without its password. The updated entrypoint generates and persists a random secret when no safe operator-provided value exists. This issue is fixed in version 2.58.0.

- [https://github.com/Jonathan1010/CVE-2026-52824](https://github.com/Jonathan1010/CVE-2026-52824) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-52824.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-52824.svg)


## CVE-2026-52806
 Gogs is an open source self-hosted Git service. Prior to 0.14.3, Gogs allows authenticated users to achieve Remote Code Execution (RCE) on the server by creating a pull request with a specially crafted branch name that injects the --exec flag into the git rebase command during the "Rebase before merging" merge operation. This vulnerability is fixed in 0.14.3.

- [https://github.com/Jonathan1010/CVE-2026-52806](https://github.com/Jonathan1010/CVE-2026-52806) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-52806.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-52806.svg)


## CVE-2026-52715
 Unauthenticated SQL Injection in GEO my WordPress = 4.5.5 versions.

- [https://github.com/Jonathan1010/CVE-2026-52715](https://github.com/Jonathan1010/CVE-2026-52715) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-52715.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-52715.svg)


## CVE-2026-50751
 A logic flow weakness in Remote Access and Mobile Access certificate validation in deprecated IKEv1 key exchange allows an unauthenticated remote attacker to bypass user authentication and establish a remote access VPN connection without a valid user password.

- [https://github.com/Jonathan1010/CVE-2026-50751](https://github.com/Jonathan1010/CVE-2026-50751) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-50751.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-50751.svg)


## CVE-2026-50522
 Deserialization of untrusted data in Microsoft Office SharePoint allows an unauthorized attacker to execute code over a network.

- [https://github.com/Jonathan1010/CVE-2026-50522](https://github.com/Jonathan1010/CVE-2026-50522) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-50522.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-50522.svg)


## CVE-2026-50160
 Hoppscotch is an API development ecosystem. In self-hosted deployments of hoppscotch-backend from version 2026.4.1 and earlier, the unauthenticated POST /v1/onboarding/config endpoint is vulnerable to mass assignment. The global NestJS ValidationPipe is configured without whitelist: true, so extra properties on the request body that are not declared in SaveOnboardingConfigRequest are not stripped and are iterated in the service layer as if they were legitimate InfraConfig entries. Because keys such as JWT_SECRET and SESSION_SECRET are valid InfraConfigEnum values and are not explicitly rejected during validation, an unauthenticated attacker who can reach a fresh instance before onboarding completes (or when no users exist) can overwrite these values in the database. Overwriting JWT_SECRET gives the attacker control of the JWT signing key, allowing them to forge tokens for any user, including administrators, and results in full server compromise. The issue is fixed in hoppscotch 2026.5.0.

- [https://github.com/Jonathan1010/CVE-2026-50160](https://github.com/Jonathan1010/CVE-2026-50160) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-50160.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-50160.svg)


## CVE-2026-49980
 Rclone is a command-line program to sync files and directories to and from different cloud storage providers. From 1.46.0 until 1.74.3, rclone rcd --rc-serve accepts unauthenticated GET and HEAD requests to paths of the form: /[remote:path]/object. The remote value is parsed from the URL and passed to normal backend initialization. Inline remote configuration can set backend options that execute local commands during initialization. As a result, a single unauthenticated GET or HEAD request can execute a command as the rclone process user. This vulnerability is fixed in 1.74.3.

- [https://github.com/Jonathan1010/CVE-2026-49980](https://github.com/Jonathan1010/CVE-2026-49980) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-49980.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-49980.svg)


## CVE-2026-49952
 Discuz! X5.0 releases 20260320 through 20260501 contains an authentication bypass vulnerability that allows unauthenticated remote attackers to gain unauthorized access to database backup and restore functionality by exploiting a shared cryptographic key between UCenter integration and the database backup API exposed by dbbak.php. Attackers can inject a crafted payload through the username parameter during login to abuse the encryption oracle in logging_ctl::logging_more(), obtain a legitimately signed token, and use it to bypass authorization for database export and import operations, with the additional ability to trigger a race condition to impersonate arbitrary users.

- [https://github.com/Jonathan1010/CVE-2026-49952](https://github.com/Jonathan1010/CVE-2026-49952) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-49952.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-49952.svg)


## CVE-2026-49869
 Kestra is an open-source, event-driven orchestration platform. Prior to 1.0.45 and 1.3.21, AuthenticationFilter in Kestra OSS uses request.getPath().endsWith("/configs") to whitelist the public configuration endpoint from Basic Auth. Because the check is a suffix match rather than an exact path match, any API path whose last segment is configs bypasses authentication entirely. An unauthenticated remote attacker can exploit this to create and execute arbitrary workflows without credentials. Because Kestra ships with script execution plugins (plugin-script-shell, plugin-script-python, etc.) enabled by default, this directly results in unauthenticated Remote Code Execution as root inside the Kestra worker container.  This vulnerability is fixed in 1.0.45 and 1.3.21.

- [https://github.com/Jonathan1010/CVE-2026-49869](https://github.com/Jonathan1010/CVE-2026-49869) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-49869.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-49869.svg)


## CVE-2026-49777
This issue affects Product Slider Pro for WooCommerce: from n/a before 3.5.4.

- [https://github.com/Jonathan1010/CVE-2026-49777](https://github.com/Jonathan1010/CVE-2026-49777) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-49777.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-49777.svg)


## CVE-2026-49757
This issue affects ash_authentication: from 0.6.0 before 4.14.0 and from 5.0.0-rc.0 before 5.0.0-rc.10.

- [https://github.com/Hunt-Benito/ash-authentication-oauth2-oidc-account-takeover-cve-2026-49757-email-based-user-matching](https://github.com/Hunt-Benito/ash-authentication-oauth2-oidc-account-takeover-cve-2026-49757-email-based-user-matching) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/ash-authentication-oauth2-oidc-account-takeover-cve-2026-49757-email-based-user-matching.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/ash-authentication-oauth2-oidc-account-takeover-cve-2026-49757-email-based-user-matching.svg)


## CVE-2026-49352
 9Router is an AI router & token saver. From 0.2.21 until 0.4.44, 9Router used the hardcoded fallback JWT secret 9router-default-secret-change-me in src/app/api/auth/login/route.js, src/middleware.js, and later src/lib/auth/dashboardSession.js, allowing attackers to forge an auth_token cookie when JWT_SECRET was unset. This issue is fixed in version 0.4.44

- [https://github.com/Jonathan1010/CVE-2026-49352](https://github.com/Jonathan1010/CVE-2026-49352) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-49352.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-49352.svg)


## CVE-2026-48939
 A vulnerability in the iCagenda extension for Joomla allows the upload of arbitrary files in the file attachment feature, ultimately resulting in PHP code upload and execution.

- [https://github.com/Jonathan1010/CVE-2026-48939](https://github.com/Jonathan1010/CVE-2026-48939) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-48939.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-48939.svg)


## CVE-2026-48909
 SP LMS (com_splms)  4.1.4 by JoomShaper deserializes user-controlled cookie data without validation, enabling an unauthenticated remote attacker to execute arbitrary code on the server.

- [https://github.com/Jonathan1010/CVE-2026-48909](https://github.com/Jonathan1010/CVE-2026-48909) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-48909.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-48909.svg)


## CVE-2026-48908
 A vulnerability in SP Page Builder for Joomla allows unauthenticated users to upload arbitrary files, ultimately resulting in the upload and execution of PHP code.

- [https://github.com/Jonathan1010/CVE-2026-48908](https://github.com/Jonathan1010/CVE-2026-48908) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-48908.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-48908.svg)


## CVE-2026-48739
 Coolify is an open-source and self-hostable tool for managing servers, applications, and databases. From 4.0.0 until 4.1.1, addServer() and promote() in app/Livewire/Project/Shared/Destination.php accept client-controlled network_id and server_id values and attach Docker networks or server records without current-team scoping or update authorization. An authenticated user can attach an application to another team's server or Docker network, causing a later deployment to run an attacker-controlled container on the foreign host with co-tenant network access and exposing foreign server configuration through the API when enabled. This issue is fixed in version 4.1.1.

- [https://github.com/foxcornlab/coolify-scanner](https://github.com/foxcornlab/coolify-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/coolify-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/coolify-scanner.svg)


## CVE-2026-48356
 Adobe Commerce is affected by an Unrestricted Upload of File with Dangerous Type vulnerability that could result in arbitrary code execution in the context of the current user, potentially gaining elevated access or control over the victim's account or session. Exploitation of this issue requires user interaction in that a victim must visit a maliciously crafted URL or interact with a compromised web page. Scope is changed.

- [https://github.com/Jonathan1010/CVE-2026-48356](https://github.com/Jonathan1010/CVE-2026-48356) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-48356.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-48356.svg)


## CVE-2026-48282
 ColdFusion versions 2025.9, 2023.20 and earlier are affected by an Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal') vulnerability that could lead to arbitrary code execution in the context of the current user. Exploitation of this issue does not require user interaction. Scope is changed.

- [https://github.com/Jonathan1010/CVE-2026-48282](https://github.com/Jonathan1010/CVE-2026-48282) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-48282.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-48282.svg)


## CVE-2026-48030
 Pheditor is a single-file editor and file manager written in PHP. From version 2.0.1 to before version 2.0.4, an OS Command Injection vulnerability in the terminal action handler allows any authenticated user to execute arbitrary OS commands by injecting shell metacharacters into the 'dir' POST parameter, completely bypassing the TERMINAL_COMMANDS whitelist and achieving full Remote Code Execution with web server privileges. This issue has been patched in version 2.0.4.

- [https://github.com/Jonathan1010/CVE-2026-48030](https://github.com/Jonathan1010/CVE-2026-48030) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-48030.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-48030.svg)


## CVE-2026-48020
 Traefik is an HTTP reverse proxy and load balancer. Prior to 2.11.48, 3.6.19, and 3.7.3, there is a high severity vulnerability in Traefik's StripPrefix middleware that allows an unauthenticated attacker to bypass route-level authentication and authorization. When a public router matches on a PathPrefix rule and applies the StripPrefix middleware, a request path containing .. or its percent-encoded form %2e%2e can match the public route at routing time and then, after the prefix is stripped and the path is normalized, resolve to a path served by a separate, authenticated router. As a result, an attacker can reach protected backend paths — such as admin or internal configuration endpoints — without satisfying the authentication middleware attached to the protected router. This vulnerability is fixed in 2.11.48, 3.6.19, and 3.7.3.

- [https://github.com/Hunt-Benito/traefik-stripprefix-auth-bypass-cve-2026-48020-path-normalization](https://github.com/Hunt-Benito/traefik-stripprefix-auth-bypass-cve-2026-48020-path-normalization) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/traefik-stripprefix-auth-bypass-cve-2026-48020-path-normalization.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/traefik-stripprefix-auth-bypass-cve-2026-48020-path-normalization.svg)


## CVE-2026-47670
 DbGate is cross-platform database manager. Versions 7.1.8 and prior are vulnerable to authenticated Remote Code Execution (RCE). Any user with valid DbGate credentials can execute arbitrary OS commands as root by exploiting an unsanitized `functionName` parameter in the `/runners/load-reader` endpoint. The `require = null` mitigation is trivially bypassed via dynamic `import()`. Version 7.1.9 contains a patch.

- [https://github.com/Jonathan1010/CVE-2026-47670](https://github.com/Jonathan1010/CVE-2026-47670) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-47670.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-47670.svg)


## CVE-2026-47668
 DbGate is cross-platform database manager. In versions 7.1.8 and prior, DbGate's JSON script runner (`POST /runners/start`) allows remote code execution via code injection in the `functionName` parameter of JSON script `assign` commands. The `functionName` value is interpolated directly into dynamically generated JavaScript source code via string concatenation. The generated code is then executed in a forked Node.js child process. Version 7.1.9 contains a patch.

- [https://github.com/Jonathan1010/CVE-2026-47668](https://github.com/Jonathan1010/CVE-2026-47668) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-47668.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-47668.svg)


## CVE-2026-46725
 The extension passes an attacker-controlled cookie directly to PHP's unserialize() without safely processing the input. A remote, unauthenticated attacker can supply a crafted serialized payload to trigger PHP Object Injection, leading to Remote Code Execution on the TYPO3 server. Exploitation requires the content element to be configured with "Persistent Mode: Static" in the plugin settings.

- [https://github.com/Jonathan1010/CVE-2026-46725](https://github.com/Jonathan1010/CVE-2026-46725) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-46725.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-46725.svg)


## CVE-2026-46670
 YesWiki is a wiki system written in PHP. Prior to version 4.6.4,  an unauthenticated SQL injection in the Bazar form-import path (`FormManager::create()`) allows any unauthenticated visitor of a default YesWiki install to inject arbitrary SQL into an `INSERT` statement and read the full database, including `yeswiki_users.password` hashes. Version 4.6.4 fixes the issue.

- [https://github.com/Jonathan1010/CVE-2026-46670](https://github.com/Jonathan1010/CVE-2026-46670) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-46670.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-46670.svg)


## CVE-2026-46442
 Flowise is a drag & drop user interface to build a customized large language model flow. Prior to version 3.1.2, POST /api/v1/node-custom-function lacks route-level authorization, allowing any authenticated user or API key to submit arbitrary JavaScript to the Custom JS Function node. When E2B_APIKEY is not configured — the common deployment case — Flowise executes this code inside a NodeVM sandbox. This sandbox can be escaped, allowing an attacker to reach the host process object and execute system commands via child_process. The result is authenticated remote code execution on the Flowise server host. This issue has been patched in version 3.1.2.

- [https://github.com/Jonathan1010/CVE-2026-46442](https://github.com/Jonathan1010/CVE-2026-46442) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-46442.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-46442.svg)


## CVE-2026-46364
 phpMyFAQ before 4.1.2 contains an unauthenticated SQL injection vulnerability in BuiltinCaptcha::garbageCollector() and BuiltinCaptcha::saveCaptcha() methods that interpolate unsanitized User-Agent headers into DELETE and INSERT queries. Unauthenticated attackers can exploit the public GET /api/captcha endpoint by crafting malicious User-Agent headers to perform time-based blind SQL injection, extracting sensitive data including user credentials, admin tokens, and SMTP credentials from the database.

- [https://github.com/Jonathan1010/CVE-2026-46364](https://github.com/Jonathan1010/CVE-2026-46364) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-46364.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-46364.svg)


## CVE-2026-46339
 9Router is an AI router & token saver. From 0.4.30 until 0.4.37, 9Router's src/proxy.js middleware did not protect /api/cli-tools/* and /api/mcp/*, allowing unauthenticated registration of customPlugins through src/app/api/cli-tools/cowork-settings/route.js and command execution through the MCP bridge. This vulnerability is fixed in 0.4.37.

- [https://github.com/Jonathan1010/CVE-2026-46339](https://github.com/Jonathan1010/CVE-2026-46339) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-46339.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-46339.svg)


## CVE-2026-45695
 Kopia is a cross-platform backup tool for Windows, macOS, and Linux with fast incremental backups, client-side end-to-end encryption, compression, and data deduplication. Prior to 0.23.0, Kopia's HTTP server started with --without-password accepts unauthenticated requests to /api/v1/repo/exists and forwards attacker-supplied SFTP storage configuration to blob.NewStorage, where externalSSH: true and sshArguments containing -oProxyCommand=cmd can cause exec.CommandContext("ssh") to invoke the command through OpenSSH. This issue is fixed in version 0.23.0.

- [https://github.com/Jonathan1010/CVE-2026-45695](https://github.com/Jonathan1010/CVE-2026-45695) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-45695.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-45695.svg)


## CVE-2026-45247
 Mirasvit Full Page Cache Warmer for Magento 2 before version 1.11.12 contains a PHP object injection vulnerability that allows unauthenticated attackers to achieve remote code execution by supplying a crafted serialized PHP object in the CacheWarmer cookie. Attackers can exploit the unrestricted call to PHP's native unserialize() function combined with gadget chains available in Magento and its dependencies to execute arbitrary code on the server.

- [https://github.com/Jonathan1010/CVE-2026-45247](https://github.com/Jonathan1010/CVE-2026-45247) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-45247.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-45247.svg)


## CVE-2026-45140
 Chamilo LMS is an open-source learning management system. Prior to 2.0.1, Chamilo LMS allows an unauthenticated remote attacker to execute arbitrary code on the server. The authoritative advisory does not identify the affected endpoint, component, input, or exploitation mechanism. This issue is fixed in version 2.0.1.

- [https://github.com/Jonathan1010/CVE-2026-45140](https://github.com/Jonathan1010/CVE-2026-45140) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-45140.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-45140.svg)


## CVE-2026-44262
 Scramble generates API documentation for Laravel project. From 0.13.2 to before 0.13.22, when documentation endpoints are publicly accessible and validation rules reference user-controlled input, request supplied data may be evaluated during documentation generation, leading to execution of arbitrary PHP code in the application context. This vulnerability is fixed in 0.13.22.

- [https://github.com/Jonathan1010/CVE-2026-44262](https://github.com/Jonathan1010/CVE-2026-44262) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-44262.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-44262.svg)


## CVE-2026-43499
  	changelog ]

- [https://github.com/alfzki/ghostlock-app](https://github.com/alfzki/ghostlock-app) :  ![starts](https://img.shields.io/github/stars/alfzki/ghostlock-app.svg) ![forks](https://img.shields.io/github/forks/alfzki/ghostlock-app.svg)
- [https://github.com/LuckyEnough-Z/NOH-AN00-temp-root-magisk](https://github.com/LuckyEnough-Z/NOH-AN00-temp-root-magisk) :  ![starts](https://img.shields.io/github/stars/LuckyEnough-Z/NOH-AN00-temp-root-magisk.svg) ![forks](https://img.shields.io/github/forks/LuckyEnough-Z/NOH-AN00-temp-root-magisk.svg)


## CVE-2026-42796
 Arelle before 2.39.10 contains an unauthenticated remote code execution vulnerability in the /rest/configure REST endpoint that accepts a plugins query parameter and forwards it to the plugin manager without authentication or authorization. Attackers can supply a URL to a malicious Python file through the plugins parameter, causing the Arelle webserver to download and execute the attacker-controlled code within the Arelle process with its privileges.

- [https://github.com/Jonathan1010/CVE-2026-42796](https://github.com/Jonathan1010/CVE-2026-42796) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-42796.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-42796.svg)


## CVE-2026-42647
This issue affects JoomSport: from n/a through 5.7.7.

- [https://github.com/Jonathan1010/CVE-2026-42647](https://github.com/Jonathan1010/CVE-2026-42647) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-42647.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-42647.svg)


## CVE-2026-42589
 Gotenberg is a Docker-powered stateless API for PDF files. Prior to 8.31.0, Gotenberg's /forms/pdfengines/metadata/write HTTP endpoint accepts a JSON metadata object and passes its keys directly to ExifTool via the go-exiftool library. No validation is performed on key characters. A \n embedded in a JSON key splits the ExifTool stdin stream into a new argument line, allowing an attacker to inject arbitrary ExifTool flags — including -if, which evaluates Perl expressions. This achieves unauthenticated OS command execution in a single HTTP request. The response is HTTP 200 with a valid PDF, making the attack transparent to basic monitoring. This vulnerability is fixed in 8.31.0.

- [https://github.com/Jonathan1010/CVE-2026-42589](https://github.com/Jonathan1010/CVE-2026-42589) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-42589.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-42589.svg)


## CVE-2026-42281
 MagicMirror² is an open source modular smart mirror platform. Prior to 2.36.0, an unauthenticated Server-Side Request Forgery (SSRF) vulnerability in the /cors endpoint allows any remote attacker to force the MagicMirror² server to perform arbitrary HTTP requests to internal networks, cloud metadata services, and localhost services. The endpoint also expands environment variable placeholders (**VAR_NAME**), enabling exfiltration of server-side secrets. This vulnerability is fixed in 2.36.0.

- [https://github.com/Jonathan1010/CVE-2026-42281](https://github.com/Jonathan1010/CVE-2026-42281) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-42281.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-42281.svg)


## CVE-2026-42271
 LiteLLM is a proxy server (AI Gateway) to call LLM APIs in OpenAI (or native) format. From version 1.74.2 to before version 1.83.7, two endpoints used to preview an MCP server before saving it — POST /mcp-rest/test/connection and POST /mcp-rest/test/tools/list — accepted a full server configuration in the request body, including the command, args, and env fields used by the stdio transport. When called with a stdio configuration, the endpoints attempted to connect, which spawned the supplied command as a subprocess on the proxy host with the privileges of the proxy process. The endpoints were gated only by a valid proxy API key, with no role check. Any authenticated user — including holders of low-privilege internal-user keys — could therefore run arbitrary commands on the host. This issue has been patched in version 1.83.7.

- [https://github.com/Jonathan1010/CVE-2026-42271](https://github.com/Jonathan1010/CVE-2026-42271) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-42271.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-42271.svg)


## CVE-2026-42208
 LiteLLM is a proxy server (AI Gateway) to call LLM APIs in OpenAI (or native) format. From version 1.81.16 to before version 1.83.7, a database query used during proxy API key checks mixed the caller-supplied key value into the query text instead of passing it as a separate parameter. An unauthenticated attacker could send a specially crafted Authorization header to any LLM API route (for example POST /chat/completions) and reach this query through the proxy's error-handling path. An attacker could read data from the proxy's database and may be able to modify it, leading to unauthorised access to the proxy and the credentials it manages. This issue has been patched in version 1.83.7.

- [https://github.com/Jonathan1010/CVE-2026-42208](https://github.com/Jonathan1010/CVE-2026-42208) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-42208.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-42208.svg)


## CVE-2026-41948
 Dify version 1.14.1 and prior contain a path traversal vulnerability that allows authenticated users to manipulate requests forwarded to the Plugin Daemon's internal REST API by exploiting insufficient URL path sanitization. Attackers can traverse out of their authorized tenant path using unencoded dot sequences in task identifiers or manipulated filename parameters to access internal endpoints such as debug interfaces, requiring only knowledge of the victim tenant's UUID. NOTE: Dify Cloud allows unauthenticated free self-registration, making account creation trivially accessible to any attacker.

- [https://github.com/Jonathan1010/CVE-2026-41948](https://github.com/Jonathan1010/CVE-2026-41948) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-41948.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-41948.svg)


## CVE-2026-41940
 cPanel and WHM versions after 11.40 contain an authentication bypass vulnerability in the login flow that allows unauthenticated remote attackers to gain unauthorized access to the control panel.

- [https://github.com/Jonathan1010/CVE-2026-41940](https://github.com/Jonathan1010/CVE-2026-41940) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-41940.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-41940.svg)


## CVE-2026-41679
 Paperclip is a Node.js server and React UI that orchestrates a team of AI agents to run a business. Prior to version 2026.416.0, an unauthenticated attacker can achieve full remote code execution on any network-accessible Paperclip instance running in `authenticated` mode with default configuration. No user interaction, no credentials, just the target's address. The chain consists of six API calls. The attack is fully automated, requires no user interaction, and works against the default deployment configuration. Version 2026.416.0 patches the issue.

- [https://github.com/Jonathan1010/CVE-2026-41679](https://github.com/Jonathan1010/CVE-2026-41679) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-41679.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-41679.svg)


## CVE-2026-41492
 Dgraph is an open source distributed GraphQL database. Prior to 25.3.3, Dgraphl exposes the process command line through the unauthenticated /debug/vars endpoint on Alpha. Because the admin token is commonly supplied via the --security "token=..." startup flag, an unauthenticated attacker can retrieve that token and replay it in the X-Dgraph-AuthToken header to access admin-only endpoints. This is a variant of the previously fixed /debug/pprof/cmdline issue, but the current fix is incomplete because it blocks only /debug/pprof/cmdline and still serves http.DefaultServeMux, which includes expvar's /debug/vars handler. This vulnerability is fixed in 25.3.3.

- [https://github.com/Jonathan1010/CVE-2026-41492](https://github.com/Jonathan1010/CVE-2026-41492) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-41492.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-41492.svg)


## CVE-2026-41473
 CyberPanel versions prior to 2.4.5 contain an authentication bypass vulnerability in the AI Scanner worker API endpoints that allows unauthenticated remote attackers to write arbitrary data to the database by sending requests to the /api/ai-scanner/status-webhook and /api/ai-scanner/callback endpoints. Attackers can exploit the lack of authentication checks to cause denial of service through storage exhaustion, corrupt scan history records, and pollute database fields with malicious data.

- [https://github.com/Jonathan1010/CVE-2026-41473](https://github.com/Jonathan1010/CVE-2026-41473) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-41473.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-41473.svg)


## CVE-2026-41452
 Krayin CRM 2.2.4 contains a missing authentication vulnerability in the installer middleware that allows unauthenticated remote attackers to overwrite the primary administrator account by sending a crafted HTTP POST request with the X-Requested-With: XMLHttpRequest header to bypass the CanInstall middleware redirect check. Attackers can supply arbitrary name, email, and password values to the admin-config-setup endpoint, which performs an unauthenticated updateOrInsert targeting the hardcoded administrator user ID, enabling full administrative access to all CRM data.

- [https://github.com/Jonathan1010/CVE-2026-41452](https://github.com/Jonathan1010/CVE-2026-41452) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-41452.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-41452.svg)


## CVE-2026-41428
 Budibase is an open-source low-code platform. Prior to 3.35.4, the authenticated middleware uses unanchored regular expressions to match public (no-auth) endpoint patterns against ctx.request.url. Since ctx.request.url in Koa includes the query string, an attacker can access any protected endpoint by appending a public endpoint path as a query parameter. For example, POST /api/global/users/search?x=/api/system/status bypasses all authentication because the regex /api/system/status/ matches in the query string portion of the URL. This vulnerability is fixed in 3.35.4.

- [https://github.com/Jonathan1010/CVE-2026-41428](https://github.com/Jonathan1010/CVE-2026-41428) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-41428.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-41428.svg)


## CVE-2026-41327
 Dgraph is an open source distributed GraphQL database. Prior to 25.3.3, a vulnerability has been found in Dgraph that gives an unauthenticated attacker full read access to every piece of data in the database. This affects Dgraph's default configuration where ACL is not enabled. The attack is a single HTTP POST to /mutate?commitNow=true containing a crafted cond field in an upsert mutation. The cond value is concatenated directly into a DQL query string via strings.Builder.WriteString after only a cosmetic strings.Replace transformation. No escaping, parameterization, or structural validation is applied. An attacker injects an additional DQL query block into the cond string, which the DQL parser accepts as a syntactically valid named query block. The injected query executes server-side and its results are returned in the HTTP response. This vulnerability is fixed in 25.3.3.

- [https://github.com/Jonathan1010/CVE-2026-41327](https://github.com/Jonathan1010/CVE-2026-41327) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-41327.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-41327.svg)


## CVE-2026-41200
 STIG Manager is an API and web client for managing  Security Technical Implementation Guides (STIG) assessments of Information Systems. Versions 1.5.10 through 1.6.7 have a reflected Cross-Site Scripting (XSS) vulnerability in the OIDC authentication error handling code in `src/init.js` and `public/reauth.html`. During the OIDC redirect flow, the `error` and `error_description` query parameters returned by the OIDC provider are written directly to the DOM via `innerHTML` without HTML escaping. An attacker who can craft a malicious redirect URL and convince a user to follow it can execute arbitrary JavaScript in the application's origin context. The vulnerability is most severe when the targeted user has an active STIG Manager session running in another browser tab — injected code executes in the same origin and can communicate with the SharedWorker managing the active access token, enabling authenticated API requests on behalf of the victim including reading and modifying collection data. The vulnerability is patched in version 1.6.8. There is no workaround short of upgrading. Deployments behind a web application firewall that filters reflected XSS payloads in query parameters may have partial mitigation, but this is not a substitute for patching.

- [https://github.com/Hunt-Benito/cve-2026-41200-stig-manager-oidc-reflected-xss](https://github.com/Hunt-Benito/cve-2026-41200-stig-manager-oidc-reflected-xss) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/cve-2026-41200-stig-manager-oidc-reflected-xss.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/cve-2026-41200-stig-manager-oidc-reflected-xss.svg)


## CVE-2026-41176
 Rclone is a command-line program to sync files and directories to and from different cloud storage providers. The RC endpoint `options/set` is exposed without `AuthRequired: true`, but it can mutate global runtime configuration, including the RC option block itself. Starting in version 1.45.0 and prior to version 1.73.5, an unauthenticated attacker can set `rc.NoAuth=true`, which disables the authorization gate for many RC methods registered with `AuthRequired: true` on reachable RC servers that are started without global HTTP authentication. This can lead to unauthorized access to sensitive administrative functionality, including configuration and operational RC methods. Version 1.73.5 patches the issue.

- [https://github.com/Jonathan1010/CVE-2026-41176](https://github.com/Jonathan1010/CVE-2026-41176) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-41176.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-41176.svg)


## CVE-2026-41042
This issue only happens when using H2, and H2 is mainly used for testing and local development. Also, Gravitino is typically deployed in the internal environment, so the severity is low.

- [https://github.com/Jonathan1010/CVE-2026-41042](https://github.com/Jonathan1010/CVE-2026-41042) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-41042.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-41042.svg)


## CVE-2026-40887
 Vendure is an open-source headless commerce platform. Starting in version 1.7.4 and prior to versions 2.3.4, 3.5.7, and 3.6.2, an unauthenticated SQL injection vulnerability exists in the Vendure Shop API. A user-controlled query string parameter is interpolated directly into a raw SQL expression without parameterization or validation, allowing an attacker to execute arbitrary SQL against the database. This affects all supported database backends (PostgreSQL, MySQL/MariaDB, SQLite). The Admin API is also affected, though exploitation there requires authentication. Versions 2.3.4, 3.5.7, and 3.6.2 contain a patch. For those who are unable to upgrade immediately, Vendure has made a hotfix available that uses `RequestContextService.getLanguageCode` to validate the `languageCode` input at the boundary. This blocks injection payloads before they can reach any query. The hotfix replaces the existing `getLanguageCode` method in `packages/core/src/service/helpers/request-context/request-context.service.ts`. Invalid values are silently dropped and the channel's default language is used instead. The patched versions additionally convert the vulnerable SQL interpolation to a parameterized query as defense in depth.

- [https://github.com/Jonathan1010/CVE-2026-40887](https://github.com/Jonathan1010/CVE-2026-40887) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-40887.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-40887.svg)


## CVE-2026-40281
 Gotenberg is a Docker-powered stateless API for PDF files. In versions 8.30.1 and earlier, the metadata write endpoint validates metadata keys for control characters but leaves metadata values unsanitized. A newline character in a metadata value splits the ExifTool stdin line into two separate arguments, allowing injection of arbitrary ExifTool pseudo-tags such as -FileName, -Directory, -SymLink, and -HardLink. This is a bypass of the incomplete key-sanitization fix introduced in v8.30.1. An unauthenticated attacker can rename or move any PDF being processed to an arbitrary path in the container filesystem, overwrite arbitrary files, or create symlinks and hard links at arbitrary paths.

- [https://github.com/Jonathan1010/CVE-2026-40281](https://github.com/Jonathan1010/CVE-2026-40281) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-40281.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-40281.svg)


## CVE-2026-40280
This issue has been fixed in version 8.31.0.

- [https://github.com/Jonathan1010/CVE-2026-40280](https://github.com/Jonathan1010/CVE-2026-40280) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-40280.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-40280.svg)


## CVE-2026-39987
 marimo is a reactive Python notebook. Prior to 0.23.0, Marimo has a Pre-Auth RCE vulnerability. The terminal WebSocket endpoint /terminal/ws lacks authentication validation, allowing an unauthenticated attacker to obtain a full PTY shell and execute arbitrary system commands. Unlike other WebSocket endpoints (e.g., /ws) that correctly call validate_auth() for authentication, the /terminal/ws endpoint only checks the running mode and platform support before accepting connections, completely skipping authentication verification. This vulnerability is fixed in 0.23.0.

- [https://github.com/Jonathan1010/CVE-2026-39987](https://github.com/Jonathan1010/CVE-2026-39987) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-39987.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-39987.svg)


## CVE-2026-39808
 A improper neutralization of special elements used in an os command ('os command injection') vulnerability in Fortinet FortiSandbox 4.4.0 through 4.4.8 may allow attacker to execute unauthorized code or commands via insert attack vector here

- [https://github.com/Jonathan1010/CVE-2026-39808](https://github.com/Jonathan1010/CVE-2026-39808) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-39808.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-39808.svg)


## CVE-2026-39339
 ChurchCRM is an open-source church management system. Prior to 7.1.0, a  critical authentication bypass vulnerability in ChurchCRM's API middleware (ChurchCRM/Slim/Middleware/AuthMiddleware.php) allows unauthenticated attackers to access all protected API endpoints by including "api/public" anywhere in the request URL, leading to complete exposure of church member data and system information. This vulnerability is fixed in 7.1.0.

- [https://github.com/Jonathan1010/CVE-2026-39339](https://github.com/Jonathan1010/CVE-2026-39339) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-39339.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-39339.svg)


## CVE-2026-38360
 Directory Traversal vulnerability in fohrloop dash-uploader v.0.1.0 through v.0.7.0a2 allows a remote attacker to execute arbitrary code via the dash_uploader/httprequesthandler.py, BaseHttpRequestHandler.get_temp_root(), BaseHttpRequestHandler._post() components.

- [https://github.com/Jonathan1010/CVE-2026-38360](https://github.com/Jonathan1010/CVE-2026-38360) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-38360.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-38360.svg)


## CVE-2026-37004
 BerriAI litellm =1.82.4 is vulnerable to Server-Side Template Injection (SSTI), which allows unauthenticated remote attackers to execute arbitrary OS commands via a crafted dotprompt_content parameter in the /prompts/test endpoint due to use of an unsandboxed jinja2.Environment.

- [https://github.com/Jonathan1010/CVE-2026-37004](https://github.com/Jonathan1010/CVE-2026-37004) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-37004.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-37004.svg)


## CVE-2026-35273
 Vulnerability in the PeopleSoft Enterprise PeopleTools product of Oracle PeopleSoft (component: Updates Environment Management). Supported versions that are affected are 8.61 and 8.62. Easily exploitable vulnerability allows unauthenticated attacker with network access via HTTP to compromise PeopleSoft Enterprise PeopleTools. Successful attacks of this vulnerability can result in takeover of PeopleSoft Enterprise PeopleTools. CVSS 3.1 Base Score 9.8 (Confidentiality, Integrity and Availability impacts). CVSS Vector: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H).

- [https://github.com/Jonathan1010/CVE-2026-35273](https://github.com/Jonathan1010/CVE-2026-35273) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-35273.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-35273.svg)


## CVE-2026-34910
 A malicious actor with access to the network could exploit an Improper Input Validation vulnerability found in UniFi OS devices to execute a Command Injection.

- [https://github.com/Jonathan1010/CVE-2026-34910](https://github.com/Jonathan1010/CVE-2026-34910) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-34910.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-34910.svg)


## CVE-2026-34909
 A malicious actor with access to the network could exploit a Path Traversal vulnerability found in UniFi OS devices to access files on the underlying system that could be manipulated to access an underlying account.

- [https://github.com/Jonathan1010/CVE-2026-34909](https://github.com/Jonathan1010/CVE-2026-34909) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-34909.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-34909.svg)


## CVE-2026-34908
 A malicious actor with access to the network could exploit an Improper Access Control vulnerability found in UniFi OS devices to make unauthorized changes to the system.

- [https://github.com/Jonathan1010/CVE-2026-34908](https://github.com/Jonathan1010/CVE-2026-34908) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-34908.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-34908.svg)


## CVE-2026-34486
Users are recommended to upgrade to version 11.0.21, 10.1.54 or 9.0.117, which fix the issue.

- [https://github.com/Jonathan1010/CVE-2026-34486](https://github.com/Jonathan1010/CVE-2026-34486) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-34486.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-34486.svg)


## CVE-2026-34413
 Xerte Online Toolkits versions 3.15 and earlier contain a missing authentication vulnerability in the elFinder connector endpoint at /editor/elfinder/php/connector.php where an HTTP redirect to unauthenticated callers does not call exit() or die(), allowing PHP execution to continue and process the full request server-side. Unauthenticated attackers can perform file operations on project media directories including creating directories, uploading files, renaming files, duplicating files, overwriting files, and deleting files, which can be chained with path traversal and extension blocklist vulnerabilities to achieve remote code execution and arbitrary file read.

- [https://github.com/Jonathan1010/CVE-2026-34413](https://github.com/Jonathan1010/CVE-2026-34413) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-34413.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-34413.svg)


## CVE-2026-34400
 Alerta is a monitoring tool. Prior to version 9.1.0, the Query string search API (q=) was vulnerable to SQL injection via the Postgres query parser, which built WHERE clauses by interpolating user-supplied search terms directly into SQL strings via f-strings. This issue has been patched in version 9.1.0.

- [https://github.com/Jonathan1010/CVE-2026-34400](https://github.com/Jonathan1010/CVE-2026-34400) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-34400.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-34400.svg)


## CVE-2026-34234
 CtrlPanel is open-source billing software for hosting providers. In versions 1.1.1 and prior, the web-based installer (public/installer/index.php) is vulnerable to unauthenticated Remote Code Execution (RCE) because it performs the install.lock check only after including and executing form handler files, leaving installer endpoints reachable on already-installed instances. The handlers also pass unsanitized user input directly into shell commands, allowing an attacker to submit crafted requests that execute arbitrary commands on the server. The vulnerability stems from two combined weaknesses: (1) premature form handler execution before the lock file gate, and (2) unsafe use of user input in shell command construction. This issue is reported to be actively exploited in the wild. The issue has been fixed in version 1.2.0.

- [https://github.com/Jonathan1010/CVE-2026-34234](https://github.com/Jonathan1010/CVE-2026-34234) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-34234.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-34234.svg)


## CVE-2026-34197
Users are recommended to upgrade to version 5.19.4 or 6.2.3, which fixes the issue

- [https://github.com/Jonathan1010/CVE-2026-34197](https://github.com/Jonathan1010/CVE-2026-34197) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-34197.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-34197.svg)


## CVE-2026-34156
 NocoBase is an AI-powered no-code/low-code platform for building business applications and enterprise solutions. Prior to version 2.0.28, NocoBase's Workflow Script Node executes user-supplied JavaScript inside a Node.js vm sandbox with a custom require allowlist (controlled by WORKFLOW_SCRIPT_MODULES env var). However, the console object passed into the sandbox context exposes host-realm WritableWorkerStdio stream objects via console._stdout and console._stderr. An authenticated attacker can traverse the prototype chain to escape the sandbox and achieve Remote Code Execution as root. This issue has been patched in version 2.0.28.

- [https://github.com/Jonathan1010/CVE-2026-34156](https://github.com/Jonathan1010/CVE-2026-34156) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-34156.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-34156.svg)


## CVE-2026-33478
 WWBN AVideo is an open source video platform. In versions up to and including 26.0, multiple vulnerabilities in AVideo's CloneSite plugin chain together to allow a completely unauthenticated attacker to achieve remote code execution. The `clones.json.php` endpoint exposes clone secret keys without authentication, which can be used to trigger a full database dump via `cloneServer.json.php`. The dump contains admin password hashes stored as MD5, which are trivially crackable. With admin access, the attacker exploits an OS command injection in the rsync command construction in `cloneClient.json.php` to execute arbitrary system commands. Commit c85d076375fab095a14170df7ddb27058134d38c contains a patch.

- [https://github.com/Jonathan1010/CVE-2026-33478](https://github.com/Jonathan1010/CVE-2026-33478) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-33478.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-33478.svg)


## CVE-2026-33453
Users are recommended to upgrade to version 4.18.1 or 4.19.0, fixing the issue.

- [https://github.com/Jonathan1010/CVE-2026-33453](https://github.com/Jonathan1010/CVE-2026-33453) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-33453.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-33453.svg)


## CVE-2026-33439
 Open Access Management (OpenAM) is an access management solution. Prior to 16.0.6, OpenIdentityPlatform OpenAM is vulnerable to pre-authentication Remote Code Execution (RCE) via unsafe Java deserialization of the jato.clientSession HTTP parameter. This bypasses the WhitelistObjectInputStream mitigation that was applied to the jato.pageSession parameter after CVE-2021-35464. An unauthenticated attacker can achieve arbitrary command execution on the server by sending a crafted serialized Java object as the jato.clientSession GET/POST parameter to any JATO ViewBean endpoint whose JSP contains jato:form tags (e.g., the Password Reset pages). This vulnerability is fixed in 16.0.6.

- [https://github.com/Jonathan1010/CVE-2026-33439](https://github.com/Jonathan1010/CVE-2026-33439) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-33439.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-33439.svg)


## CVE-2026-33340
 LoLLMs WEBUI provides the Web user interface for Lord of Large Language and Multi modal Systems. A critical Server-Side Request Forgery (SSRF) vulnerability has been identified in all known existing versions of `lollms-webui`. The `@router.post("/api/proxy")` endpoint allows unauthenticated attackers to force the server into making arbitrary GET requests. This can be exploited to access internal services, scan local networks, or exfiltrate sensitive cloud metadata (e.g., AWS/GCP IAM tokens). As of time of publication, no known patched versions are available.

- [https://github.com/Jonathan1010/CVE-2026-33340](https://github.com/Jonathan1010/CVE-2026-33340) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-33340.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-33340.svg)


## CVE-2026-33309
 Langflow is a tool for building and deploying AI-powered agents and workflows. Versions 1.2.0 through 1.8.1 have a bypass of the patch for CVE-2025-68478 (External Control of File Name), leading to the root architectural issue within `LocalStorageService` remaining unresolved. Because the underlying storage layer lacks boundary containment checks, the system relies entirely on the HTTP-layer `ValidatedFileName` dependency. This defense-in-depth failure leaves the `POST /api/v2/files/` endpoint vulnerable to Arbitrary File Write. The multipart upload filename bypasses the path-parameter guard, allowing authenticated attackers to write files anywhere on the host system, leading to Remote Code Execution (RCE). Version 1.9.0 contains an updated fix.

- [https://github.com/Jonathan1010/CVE-2026-33309](https://github.com/Jonathan1010/CVE-2026-33309) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-33309.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-33309.svg)


## CVE-2026-32475
This issue affects Elementor Pro: from n/a through 4.2.1.

- [https://github.com/iratusnet/rvg-poc](https://github.com/iratusnet/rvg-poc) :  ![starts](https://img.shields.io/github/stars/iratusnet/rvg-poc.svg) ![forks](https://img.shields.io/github/forks/iratusnet/rvg-poc.svg)


## CVE-2026-24061
 telnetd in GNU Inetutils through 2.7 allows remote authentication bypass via a "-f root" value for the USER environment variable.

- [https://github.com/hazartaspinar/CVE-2026-24061-scanner](https://github.com/hazartaspinar/CVE-2026-24061-scanner) :  ![starts](https://img.shields.io/github/stars/hazartaspinar/CVE-2026-24061-scanner.svg) ![forks](https://img.shields.io/github/forks/hazartaspinar/CVE-2026-24061-scanner.svg)


## CVE-2026-21055
 Improper export of android application components in Bixby prior to version 4.0.70.8 allows local attackers to execute arbitrary commands with Bixby privilege.

- [https://github.com/Hunt-Benito/samsung-bixby-command-execution-cve-2026-21055-improper-component-export](https://github.com/Hunt-Benito/samsung-bixby-command-execution-cve-2026-21055-improper-component-export) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/samsung-bixby-command-execution-cve-2026-21055-improper-component-export.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/samsung-bixby-command-execution-cve-2026-21055-improper-component-export.svg)


## CVE-2026-20452
 In wlan AP driver, there is a possible memory corruption due to a heap buffer overflow. This could lead to remote (proximal/adjacent) code execution with User execution privileges needed. User interaction is not needed for exploitation. Patch ID: WCNCR00480138; Issue ID: MSV-6295.

- [https://github.com/Hunt-Benito/mediatek-wlan-heap-overflow-cve-2026-20452-filogic-router-rce](https://github.com/Hunt-Benito/mediatek-wlan-heap-overflow-cve-2026-20452-filogic-router-rce) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/mediatek-wlan-heap-overflow-cve-2026-20452-filogic-router-rce.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/mediatek-wlan-heap-overflow-cve-2026-20452-filogic-router-rce.svg)


## CVE-2026-18907
 Path Traversal in Download File Feature in com.talpa.hibrowser 2.23.1.1 on Android allows arbitrary file write via directory traversal sequences in the filename.

- [https://github.com/Hunt-Benito/two-dots-and-a-slash-cve-2026-18907-tecno-hi-browser-download-path-traversal](https://github.com/Hunt-Benito/two-dots-and-a-slash-cve-2026-18907-tecno-hi-browser-download-path-traversal) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/two-dots-and-a-slash-cve-2026-18907-tecno-hi-browser-download-path-traversal.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/two-dots-and-a-slash-cve-2026-18907-tecno-hi-browser-download-path-traversal.svg)


## CVE-2026-17543
 Improper escaping of backslashes in attacker-provided parameters would allow for trivial SQL injection in PHP versions from 8.2.* before 8.2.33, from 8.3.* before 8.3.33, from 8.4.* before 8.4.24, and from 8.5.* before 8.5.9.

- [https://github.com/Hunt-Benito/e-is-for-exploit-cve-2026-17543-php-pgsql-sql-injection-backslash-breakout](https://github.com/Hunt-Benito/e-is-for-exploit-cve-2026-17543-php-pgsql-sql-injection-backslash-breakout) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/e-is-for-exploit-cve-2026-17543-php-pgsql-sql-injection-backslash-breakout.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/e-is-for-exploit-cve-2026-17543-php-pgsql-sql-injection-backslash-breakout.svg)


## CVE-2026-17351
This issue affects pgAdmin 4: from 9.13 before 9.17.

- [https://github.com/Hunt-Benito/pgadmin-ai-assistant-sql-injection-cve-2026-17351-lexer-differential-bypass](https://github.com/Hunt-Benito/pgadmin-ai-assistant-sql-injection-cve-2026-17351-lexer-differential-bypass) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/pgadmin-ai-assistant-sql-injection-cve-2026-17351-lexer-differential-bypass.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/pgadmin-ai-assistant-sql-injection-cve-2026-17351-lexer-differential-bypass.svg)


## CVE-2026-11450
 A vulnerability was detected in GL.iNet GL-MT3000 4.4.5. This affects the function dlopen in the library /usr/lib/oui-httpd/rpc/ of the component Path Normalization Handler. Performing a manipulation of the argument dev_name results in command injection. It is possible to initiate the attack remotely. Upgrading to version 4.7 mitigates this issue. It is advisable to upgrade the affected component. The vendor confirms: " From version 4.7 onward, we have enabled method‑level validation at the HTTP /rpc layer. nas‑web.eject_disk is no longer in the whitelist of allowed methods. Consequently, directly calling eject_disk through the default /rpc endpoint returns Invalid params, preventing entry into subsequent dangerous functions and blocking the remote exploit chain described in the report."

- [https://github.com/Hunt-Benito/glinet-beryl-ax-triple-rce-cve-2026-11450-11451-11452-unauthenticated-root-on-travel-router](https://github.com/Hunt-Benito/glinet-beryl-ax-triple-rce-cve-2026-11450-11451-11452-unauthenticated-root-on-travel-router) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/glinet-beryl-ax-triple-rce-cve-2026-11450-11451-11452-unauthenticated-root-on-travel-router.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/glinet-beryl-ax-triple-rce-cve-2026-11450-11451-11452-unauthenticated-root-on-travel-router.svg)


## CVE-2026-10961
 Use after free in Chrome for iOS in Google Chrome on iOS prior to 149.0.7827.53 allowed a remote attacker who had compromised the renderer process to potentially perform a sandbox escape via a crafted HTML page. (Chromium security severity: High)

- [https://github.com/Jonathan1010/CVE-2026-109619](https://github.com/Jonathan1010/CVE-2026-109619) :  ![starts](https://img.shields.io/github/stars/Jonathan1010/CVE-2026-109619.svg) ![forks](https://img.shields.io/github/forks/Jonathan1010/CVE-2026-109619.svg)


## CVE-2026-10672
 subsys/net/lib/lwm2m/lwm2m_pull_context.c copied the firmware-update Package URI into a fixed static buffer (context.uri, size CONFIG_LWM2M_SWMGMT_PACKAGE_URI_LEN, default 128) with memcpy(context.uri, uri, LWM2M_PACKAGE_URI_LEN), copying exactly the destination size with no length validation. The Firmware-Update object stores the server-supplied Package URI (/5/0/1) in a 255-byte buffer, so a LwM2M management server (or an on-path attacker on a session lacking strong DTLS) can WRITE a URI of 128-254 characters; only the first 128 bytes are then copied into context.uri with no NUL terminator. That buffer is subsequently consumed as a C string by http_parser_parse_url(context.uri, strlen(context.uri), ...), strlen-based CoAP URI-path/PROXY-URI option appends, and lwm2m_parse_peerinfo(), causing an out-of-bounds read of adjacent static memory. The over-read bytes are appended to outbound CoAP requests (information disclosure of adjacent device memory to the server/proxy) and can crash the device (denial of service). The vulnerable copy was introduced by the pull-context refactor (first released in v3.0.0) and is present through v4.4.0; the default-on CONFIG_LWM2M_FIRMWARE_UPDATE_PULL_SUPPORT path is affected. The fix adds a strlen(uri) = sizeof(context.uri) check returning -ENOMEM and switches to strcpy(), guaranteeing a bounded, NUL-terminated buffer.

- [https://github.com/Hunt-Benito/zephyr-lwm2m-firmware-update-oob-read-cve-2026-10672-truncated-package-uri](https://github.com/Hunt-Benito/zephyr-lwm2m-firmware-update-oob-read-cve-2026-10672-truncated-package-uri) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/zephyr-lwm2m-firmware-update-oob-read-cve-2026-10672-truncated-package-uri.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/zephyr-lwm2m-firmware-update-oob-read-cve-2026-10672-truncated-package-uri.svg)


## CVE-2026-8836
 A vulnerability was found in lwIP up to 2.2.1. Affected is the function snmp_parse_inbound_frame of the file src/apps/snmp/snmp_msg.c of the component snmpv3 USM Handler. Performing a manipulation of the argument msgAuthenticationParameters results in stack-based buffer overflow. The attack may be initiated remotely. The patch is named 0c957ec03054eb6c8205e9c9d1d05d90ada3898c. It is suggested to install a patch to address this issue. Two separate issue reports were submitted to the project. Their processing was merged as a duplicate.

- [https://github.com/Hunt-Benito/lwip-snmpv3-stack-overflow-cve-2026-8836-critical-embedded-rce](https://github.com/Hunt-Benito/lwip-snmpv3-stack-overflow-cve-2026-8836-critical-embedded-rce) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/lwip-snmpv3-stack-overflow-cve-2026-8836-critical-embedded-rce.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/lwip-snmpv3-stack-overflow-cve-2026-8836-critical-embedded-rce.svg)


## CVE-2026-4349
 A vulnerability was determined in Duende IdentityServer4 up to 4.1.2. The affected element is an unknown function of the file /connect/authorize of the component Token Renewal Endpoint. This manipulation of the argument id_token_hint causes improper authentication. It is possible to initiate the attack remotely. The attack is considered to have high complexity. The exploitability is described as difficult. This vulnerability only affects products that are no longer supported by the maintainer.

- [https://github.com/soralis0912/CVE-2026-43499-warhol-root](https://github.com/soralis0912/CVE-2026-43499-warhol-root) :  ![starts](https://img.shields.io/github/stars/soralis0912/CVE-2026-43499-warhol-root.svg) ![forks](https://img.shields.io/github/forks/soralis0912/CVE-2026-43499-warhol-root.svg)
- [https://github.com/mouyase/ghostlock-cve-2026-43499-4.19-alioth](https://github.com/mouyase/ghostlock-cve-2026-43499-4.19-alioth) :  ![starts](https://img.shields.io/github/stars/mouyase/ghostlock-cve-2026-43499-4.19-alioth.svg) ![forks](https://img.shields.io/github/forks/mouyase/ghostlock-cve-2026-43499-4.19-alioth.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-peer-conflict.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)


## CVE-2025-59287
 Deserialization of untrusted data in Windows Server Update Service allows an unauthorized attacker to execute code over a network.

- [https://github.com/BegdeBekir/WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) :  ![starts](https://img.shields.io/github/stars/BegdeBekir/WSUSAudit.svg) ![forks](https://img.shields.io/github/forks/BegdeBekir/WSUSAudit.svg)


## CVE-2025-54328
 An issue was discovered in SMS in Samsung Mobile Processor, Wearable Processor, and Modem Exynos 980, 990, 850, 1080, 2100, 1280, 2200, 1330, 1380, 1480, 2400, 1580, 2500, 9110, W920, W930, W1000, Modem 5123, Modem 5300, and Modem 5400. A Stack-based Buffer Overflow occurs while parsing SMS RP-DATA messages.

- [https://github.com/Hunt-Benito/samsung-exynos-sms-stack-overflow-cve-2025-54328-critical-zero-click-baseband-rce](https://github.com/Hunt-Benito/samsung-exynos-sms-stack-overflow-cve-2025-54328-critical-zero-click-baseband-rce) :  ![starts](https://img.shields.io/github/stars/Hunt-Benito/samsung-exynos-sms-stack-overflow-cve-2025-54328-critical-zero-click-baseband-rce.svg) ![forks](https://img.shields.io/github/forks/Hunt-Benito/samsung-exynos-sms-stack-overflow-cve-2025-54328-critical-zero-click-baseband-rce.svg)


## CVE-2025-47227
 In the Production Environment extension in Netmake ScriptCase through 9.12.006 (23), the Administrator password reset mechanism is mishandled. Making both a GET and a POST request to login.php.is sufficient. An unauthenticated attacker can then bypass authentication via administrator account takeover.

- [https://github.com/Outs1d3r-Net/CVE-2025-47227](https://github.com/Outs1d3r-Net/CVE-2025-47227) :  ![starts](https://img.shields.io/github/stars/Outs1d3r-Net/CVE-2025-47227.svg) ![forks](https://img.shields.io/github/forks/Outs1d3r-Net/CVE-2025-47227.svg)


## CVE-2025-21298
 Windows OLE Remote Code Execution Vulnerability

- [https://github.com/madhavmaharia1/apex-hr-pentest-and-soc-detection](https://github.com/madhavmaharia1/apex-hr-pentest-and-soc-detection) :  ![starts](https://img.shields.io/github/stars/madhavmaharia1/apex-hr-pentest-and-soc-detection.svg) ![forks](https://img.shields.io/github/forks/madhavmaharia1/apex-hr-pentest-and-soc-detection.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)
- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-npm-patch-package.svg)


## CVE-2025-5518
This issue affects BILGER: before 2.4.6.

- [https://github.com/Wyl-cmd/CVE-2025-55182](https://github.com/Wyl-cmd/CVE-2025-55182) :  ![starts](https://img.shields.io/github/stars/Wyl-cmd/CVE-2025-55182.svg) ![forks](https://img.shields.io/github/forks/Wyl-cmd/CVE-2025-55182.svg)


## CVE-2024-36401
Versions 2.22.6, 2.23.6, 2.24.4, and 2.25.2 contain a patch for the issue. A workaround exists by removing the `gt-complex-x.y.jar` file from the GeoServer where `x.y` is the GeoTools version (e.g., `gt-complex-31.1.jar` if running GeoServer 2.25.1). This will remove the vulnerable code from GeoServer but may break some GeoServer functionality or prevent GeoServer from deploying if the gt-complex module is needed.

- [https://github.com/wtfwhoyouare/GeoServer-CVE-2024-36401-Unauthenticated-RCE](https://github.com/wtfwhoyouare/GeoServer-CVE-2024-36401-Unauthenticated-RCE) :  ![starts](https://img.shields.io/github/stars/wtfwhoyouare/GeoServer-CVE-2024-36401-Unauthenticated-RCE.svg) ![forks](https://img.shields.io/github/forks/wtfwhoyouare/GeoServer-CVE-2024-36401-Unauthenticated-RCE.svg)


## CVE-2023-34362
 In Progress MOVEit Transfer before 2021.0.6 (13.0.6), 2021.1.4 (13.1.4), 2022.0.4 (14.0.4), 2022.1.5 (14.1.5), and 2023.0.1 (15.0.1), a SQL injection vulnerability has been found in the MOVEit Transfer web application that could allow an unauthenticated attacker to gain access to MOVEit Transfer's database. Depending on the database engine being used (MySQL, Microsoft SQL Server, or Azure SQL), an attacker may be able to infer information about the structure and contents of the database, and execute SQL statements that alter or delete database elements. NOTE: this is exploited in the wild in May and June 2023; exploitation of unpatched systems can occur via HTTP or HTTPS. All versions (e.g., 2020.0 and 2019x) before the five explicitly mentioned versions are affected, including older unsupported versions.

- [https://github.com/mim2021/moveit-sqli-lab](https://github.com/mim2021/moveit-sqli-lab) :  ![starts](https://img.shields.io/github/stars/mim2021/moveit-sqli-lab.svg) ![forks](https://img.shields.io/github/forks/mim2021/moveit-sqli-lab.svg)


## CVE-2023-28252
 Windows Common Log File System Driver Elevation of Privilege Vulnerability

- [https://github.com/twseptian/clfs-lpe](https://github.com/twseptian/clfs-lpe) :  ![starts](https://img.shields.io/github/stars/twseptian/clfs-lpe.svg) ![forks](https://img.shields.io/github/forks/twseptian/clfs-lpe.svg)


## CVE-2023-7028
 An issue has been discovered in GitLab CE/EE affecting all versions from 16.1 prior to 16.1.6, 16.2 prior to 16.2.9, 16.3 prior to 16.3.7, 16.4 prior to 16.4.5, 16.5 prior to 16.5.6, 16.6 prior to 16.6.4, and 16.7 prior to 16.7.2 in which user account password reset emails could be delivered to an unverified email address.

- [https://github.com/chapter87/gitlab-ato-oidc-theft](https://github.com/chapter87/gitlab-ato-oidc-theft) :  ![starts](https://img.shields.io/github/stars/chapter87/gitlab-ato-oidc-theft.svg) ![forks](https://img.shields.io/github/forks/chapter87/gitlab-ato-oidc-theft.svg)


## CVE-2022-23940
 SuiteCRM through 7.12.1 and 8.x through 8.0.1 allows Remote Code Execution. Authenticated users with access to the Scheduled Reports module can achieve this by leveraging PHP deserialization in the email_recipients property. By using a crafted request, they can create a malicious report, containing a PHP-deserialization payload in the email_recipients field. Once someone accesses this report, the backend will deserialize the content of the email_recipients field and the payload gets executed. Project dependencies include a number of interesting PHP deserialization gadgets (e.g., Monolog/RCE1 from phpggc) that can be used for Code Execution.

- [https://github.com/1toraboyevv-boop/Crane-OPSEC-Write-up](https://github.com/1toraboyevv-boop/Crane-OPSEC-Write-up) :  ![starts](https://img.shields.io/github/stars/1toraboyevv-boop/Crane-OPSEC-Write-up.svg) ![forks](https://img.shields.io/github/forks/1toraboyevv-boop/Crane-OPSEC-Write-up.svg)


## CVE-2021-42013
 It was found that the fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 was insufficient. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue only affects Apache 2.4.49 and Apache 2.4.50 and not earlier versions.

- [https://github.com/moi404/CVE-2021-42013-PoC](https://github.com/moi404/CVE-2021-42013-PoC) :  ![starts](https://img.shields.io/github/stars/moi404/CVE-2021-42013-PoC.svg) ![forks](https://img.shields.io/github/forks/moi404/CVE-2021-42013-PoC.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/sixpacksecurity/CVE-2021-41773](https://github.com/sixpacksecurity/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/sixpacksecurity/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/sixpacksecurity/CVE-2021-41773.svg)
- [https://github.com/xMohamed0/CVE-2021-41773](https://github.com/xMohamed0/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/xMohamed0/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/xMohamed0/CVE-2021-41773.svg)
- [https://github.com/YunesMa/CVE-2021-41773](https://github.com/YunesMa/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/YunesMa/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/YunesMa/CVE-2021-41773.svg)


## CVE-2020-1472
When the second phase of Windows updates become available in Q1 2021, customers will be notified via a revision to this security vulnerability. If you wish to be notified when these updates are released, we recommend that you register for the security notifications mailer to be alerted of content changes to this advisory. See Microsoft Technical Security Notifications.

- [https://github.com/BegdeBekir/ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) :  ![starts](https://img.shields.io/github/stars/BegdeBekir/ZeroLogonCheck.svg) ![forks](https://img.shields.io/github/forks/BegdeBekir/ZeroLogonCheck.svg)


## CVE-2018-17057
 An issue was discovered in TCPDF before 6.2.22. Attackers can trigger deserialization of arbitrary data via the phar:// wrapper.

- [https://github.com/Bossveryboy/CVE-2018-17057](https://github.com/Bossveryboy/CVE-2018-17057) :  ![starts](https://img.shields.io/github/stars/Bossveryboy/CVE-2018-17057.svg) ![forks](https://img.shields.io/github/forks/Bossveryboy/CVE-2018-17057.svg)


## CVE-2017-5941
 An issue was discovered in the node-serialize package 0.0.4 for Node.js. Untrusted data passed into the unserialize() function can be exploited to achieve arbitrary code execution by passing a JavaScript Object with an Immediately Invoked Function Expression (IIFE).

- [https://github.com/f4dee-backup/CVE-2017-5941](https://github.com/f4dee-backup/CVE-2017-5941) :  ![starts](https://img.shields.io/github/stars/f4dee-backup/CVE-2017-5941.svg) ![forks](https://img.shields.io/github/forks/f4dee-backup/CVE-2017-5941.svg)


## CVE-2014-6271
 GNU Bash through 4.3 processes trailing strings after function definitions in the values of environment variables, which allows remote attackers to execute arbitrary code via a crafted environment, as demonstrated by vectors involving the ForceCommand feature in OpenSSH sshd, the mod_cgi and mod_cgid modules in the Apache HTTP Server, scripts executed by unspecified DHCP clients, and other situations in which setting the environment occurs across a privilege boundary from Bash execution, aka "ShellShock."  NOTE: the original fix for this issue was incorrect; CVE-2014-7169 has been assigned to cover the vulnerability that is still present after the incorrect fix.

- [https://github.com/edyekomu/CVE-2014-6271-PoC](https://github.com/edyekomu/CVE-2014-6271-PoC) :  ![starts](https://img.shields.io/github/stars/edyekomu/CVE-2014-6271-PoC.svg) ![forks](https://img.shields.io/github/forks/edyekomu/CVE-2014-6271-PoC.svg)


## CVE-2013-5211
 The monlist feature in ntp_request.c in ntpd in NTP before 4.2.7p26 allows remote attackers to cause a denial of service (traffic amplification) via forged (1) REQ_MON_GETLIST or (2) REQ_MON_GETLIST_1 requests, as exploited in the wild in December 2013.

- [https://github.com/BegdeBekir/NTPAudit](https://github.com/BegdeBekir/NTPAudit) :  ![starts](https://img.shields.io/github/stars/BegdeBekir/NTPAudit.svg) ![forks](https://img.shields.io/github/forks/BegdeBekir/NTPAudit.svg)

