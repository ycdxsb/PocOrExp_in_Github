# Update 2026-12-25
## CVE-2026-158941
 Janus WebRTC Server before 0.16.6 and 1.0.0 before 1.4.6 contains a heap-based buffer overflow in janus_audiobridge_participant_denoise() in the AudioBridge plugin when built with RNNoise. Remote participants joining a sub-48 kHz room with denoise enabled can send a 60 ms or 120 ms Opus packet to write up to 7680 bytes past scratch buffers, crashing Janus.

- [https://github.com/D7EAD/CVE-2026-158941](https://github.com/D7EAD/CVE-2026-158941) :  ![starts](https://img.shields.io/github/stars/D7EAD/CVE-2026-158941.svg) ![forks](https://img.shields.io/github/forks/D7EAD/CVE-2026-158941.svg)


## CVE-2026-158813
 Milvus 2.6.16 before 2.6.25 and 3.0.0 before 3.0.3 contains a missing authentication vulnerability in HandleAlterConfig() that allows unauthenticated attackers to write arbitrary etcd configuration keys via /management/config/alter. Attackers reaching management port 9091 can disable authorizationEnabled to read, modify or delete data, change superUsers, and redirect access logs to write files.

- [https://github.com/googlesky/CVE-2026-158813](https://github.com/googlesky/CVE-2026-158813) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-158813.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-158813.svg)


## CVE-2026-158336
 Twenty before 2.74.0 contains an improper authentication vulnerability in workspace invitation handling that allows unauthenticated attackers to claim pending invitations by registering the invitee's email when email verification is not required. Attackers can obtain the personalInviteToken from signUp, signIn or currentUser responses and redeem it via signUpInWorkspace or password sign-in to join the workspace with the invitation's role.

- [https://github.com/googlesky/CVE-2026-158336](https://github.com/googlesky/CVE-2026-158336) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-158336.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-158336.svg)


## CVE-2026-158251
 Proxmox VE libpve-network-api-perl before 1.6.16 contains an OS command injection vulnerability that allows SDN administrators to execute root commands by abusing inconsistent subnet identifier parsing. Attackers holding the PVESDNAdmin role can create a subnet with shell metacharacters interpolated into ifupdown2 route or SNAT lines, executing commands as root on every cluster node.

- [https://github.com/googlesky/CVE-2026-158251](https://github.com/googlesky/CVE-2026-158251) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-158251.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-158251.svg)


## CVE-2026-158243
 Kodbox before 1.71.04 contains an authentication bypass vulnerability in KodSSO::checkToken() that allows unauthenticated attackers to forge identities by spoofing the Host header. Attackers can point the Host, X-Forwarded-Host, or X-Forwarded-Server header at a controlled server returning forged administrator JSON to reach the bundled Adminer database manager.

- [https://github.com/googlesky/CVE-2026-158243](https://github.com/googlesky/CVE-2026-158243) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-158243.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-158243.svg)


## CVE-2026-157914
 Lucee before 5.4.4.22 and 6.0 before 6.0.1.1 contains a missing authentication vulnerability in the Admin.cfc invoke() method that lets unauthenticated attackers reach the cfadmin schedule action before password checks. Attackers can call Admin.cfc invoke with any password to create a scheduled task that writes attacker-controlled .cfm files under the web root, then request them to execute code.

- [https://github.com/dinosn/CVE-2026-157914](https://github.com/dinosn/CVE-2026-157914) :  ![starts](https://img.shields.io/github/stars/dinosn/CVE-2026-157914.svg) ![forks](https://img.shields.io/github/forks/dinosn/CVE-2026-157914.svg)


## CVE-2026-156569
 Webmin through 2.680 contains an authentication bypass vulnerability in miniserv's full PAM conversation login that allows unauthenticated attackers to forge successful logins via whitespace field injection. Attackers can insert spaces and extra fields into the Host header or username so a failed PAM login is parsed as success, gaining root sessions and executing OS commands.

- [https://github.com/YuzuSa1t/CVE-2026-156569-webmin](https://github.com/YuzuSa1t/CVE-2026-156569-webmin) :  ![starts](https://img.shields.io/github/stars/YuzuSa1t/CVE-2026-156569-webmin.svg) ![forks](https://img.shields.io/github/forks/YuzuSa1t/CVE-2026-156569-webmin.svg)


## CVE-2026-155832
 NocoBase @nocobase/plugin-block-template from 1.7.0 prior to 2.2.59 contains a privilege escalation vulnerability in the blockTemplates:link action, which any signed-in user may call because the plugin grants every blockTemplates action to the loggedIn role and passes the request values unfiltered to repository.create() on the blockTemplateLinks collection. Attackers with an account holding the default member role, which open sign-up grants by default, can send nested association values through uiSchemas to roles and users to create a role with permission on rolesUsers and assign their own account the built-in admin role.

- [https://github.com/googlesky/CVE-2026-155832](https://github.com/googlesky/CVE-2026-155832) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-155832.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-155832.svg)


## CVE-2026-155101
 A Unicode case-handling mismatch in the password reset feature of MongoDB Ops Manager lets an unauthenticated party, on installations where self-registration is enabled (the default), set the password of another local user account, including the Global Owner. This may result in full administrative access to the Ops Manager installation, unauthorized reading and changing of data in every organization and project, and loss of access for the affected user.

- [https://github.com/Dannners/CVE-2026-155101_POC](https://github.com/Dannners/CVE-2026-155101_POC) :  ![starts](https://img.shields.io/github/stars/Dannners/CVE-2026-155101_POC.svg) ![forks](https://img.shields.io/github/forks/Dannners/CVE-2026-155101_POC.svg)


## CVE-2026-151084
An attacker who supplies an image or JSON file can run arbitrary Perl code as the user who copies its tags or reads it with the Struct option.

- [https://github.com/al4n4n/achilles-heel](https://github.com/al4n4n/achilles-heel) :  ![starts](https://img.shields.io/github/stars/al4n4n/achilles-heel.svg) ![forks](https://img.shields.io/github/forks/al4n4n/achilles-heel.svg)


## CVE-2026-145705
 Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker to disclose information over a network.

- [https://github.com/hackpatato/CVE-2026-145705-iis2bleed](https://github.com/hackpatato/CVE-2026-145705-iis2bleed) :  ![starts](https://img.shields.io/github/stars/hackpatato/CVE-2026-145705-iis2bleed.svg) ![forks](https://img.shields.io/github/forks/hackpatato/CVE-2026-145705-iis2bleed.svg)


## CVE-2026-145459
 The issue was addressed by restricting folders where SQLite databases are processed during backup. This issue is fixed in iOS 27.3.1 and iPadOS 27.3.1. Processing a maliciously crafted SQLite database may lead to arbitrary code execution. Apple is aware of a report that this issue may have been exploited in an extremely sophisticated attack against specific targeted individuals on versions of iOS before iOS 27.3.

- [https://github.com/acheong08/CVE-2026-145459](https://github.com/acheong08/CVE-2026-145459) :  ![starts](https://img.shields.io/github/stars/acheong08/CVE-2026-145459.svg) ![forks](https://img.shields.io/github/forks/acheong08/CVE-2026-145459.svg)
- [https://github.com/tc4dy/CVE-2026-145459-MobileBackup-Toolkit](https://github.com/tc4dy/CVE-2026-145459-MobileBackup-Toolkit) :  ![starts](https://img.shields.io/github/stars/tc4dy/CVE-2026-145459-MobileBackup-Toolkit.svg) ![forks](https://img.shields.io/github/forks/tc4dy/CVE-2026-145459-MobileBackup-Toolkit.svg)
- [https://github.com/iCrazeiOS/MobileBackupFix](https://github.com/iCrazeiOS/MobileBackupFix) :  ![starts](https://img.shields.io/github/stars/iCrazeiOS/MobileBackupFix.svg) ![forks](https://img.shields.io/github/forks/iCrazeiOS/MobileBackupFix.svg)


## CVE-2026-143665
bdev_logical_block_size().

- [https://github.com/devansh0703/CVE-2026-143665-poc](https://github.com/devansh0703/CVE-2026-143665-poc) :  ![starts](https://img.shields.io/github/stars/devansh0703/CVE-2026-143665-poc.svg) ![forks](https://img.shields.io/github/forks/devansh0703/CVE-2026-143665-poc.svg)


## CVE-2026-143466
c26c192c3d48 ("udp: properly deal with xfrm encap and ADDRFORM").

- [https://github.com/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged](https://github.com/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged) :  ![starts](https://img.shields.io/github/stars/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged.svg) ![forks](https://img.shields.io/github/forks/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged.svg)


## CVE-2026-143210
[willemb: revised commit message]

- [https://github.com/FuckYourAndroid/CVE-2026-143210](https://github.com/FuckYourAndroid/CVE-2026-143210) :  ![starts](https://img.shields.io/github/stars/FuckYourAndroid/CVE-2026-143210.svg) ![forks](https://img.shields.io/github/forks/FuckYourAndroid/CVE-2026-143210.svg)


## CVE-2026-143204
	/* XXX 3 bytes hole, try to pack */

- [https://github.com/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged](https://github.com/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged) :  ![starts](https://img.shields.io/github/stars/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged.svg) ![forks](https://img.shields.io/github/forks/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-unprivileged.svg)
- [https://github.com/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-umh](https://github.com/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-umh) :  ![starts](https://img.shields.io/github/stars/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-umh.svg) ![forks](https://img.shields.io/github/forks/zxcvbnm23333/CVE-2026-143204-honor-6.6.139-umh.svg)
- [https://github.com/aeroheaven/uar-elevate](https://github.com/aeroheaven/uar-elevate) :  ![starts](https://img.shields.io/github/stars/aeroheaven/uar-elevate.svg) ![forks](https://img.shields.io/github/forks/aeroheaven/uar-elevate.svg)


## CVE-2026-142748
 Improper control of generation of code ('code injection') in .NET Framework allows an unauthorized attacker to execute code over a network.

- [https://github.com/owencherry/ASPNET-CVE-2026-142748-Hardening](https://github.com/owencherry/ASPNET-CVE-2026-142748-Hardening) :  ![starts](https://img.shields.io/github/stars/owencherry/ASPNET-CVE-2026-142748-Hardening.svg) ![forks](https://img.shields.io/github/forks/owencherry/ASPNET-CVE-2026-142748-Hardening.svg)
- [https://github.com/owencherry/CVE-2026-142748-Defender](https://github.com/owencherry/CVE-2026-142748-Defender) :  ![starts](https://img.shields.io/github/stars/owencherry/CVE-2026-142748-Defender.svg) ![forks](https://img.shields.io/github/forks/owencherry/CVE-2026-142748-Defender.svg)
- [https://github.com/owencherry/NemesIIS-Shield](https://github.com/owencherry/NemesIIS-Shield) :  ![starts](https://img.shields.io/github/stars/owencherry/NemesIIS-Shield.svg) ![forks](https://img.shields.io/github/forks/owencherry/NemesIIS-Shield.svg)
- [https://github.com/hazartaspinar/IIS-Exploit-Pack](https://github.com/hazartaspinar/IIS-Exploit-Pack) :  ![starts](https://img.shields.io/github/stars/hazartaspinar/IIS-Exploit-Pack.svg) ![forks](https://img.shields.io/github/forks/hazartaspinar/IIS-Exploit-Pack.svg)


## CVE-2026-138431
 A vulnerability was detected in kalcaddle kodbox up to 1.68.10. The impacted element is the function fileGet of the file app/controller/explorer/share.class.php of the component Explorer. The manipulation of the argument path results in server-side request forgery. The attack may be launched remotely. The exploit is now public and may be used.

- [https://github.com/QiLiLab/kodbox-unauthenticated-ssrf](https://github.com/QiLiLab/kodbox-unauthenticated-ssrf) :  ![starts](https://img.shields.io/github/stars/QiLiLab/kodbox-unauthenticated-ssrf.svg) ![forks](https://img.shields.io/github/forks/QiLiLab/kodbox-unauthenticated-ssrf.svg)


## CVE-2026-138429
 A weakness has been identified in sosedoff pgweb up to 0.17.0. Impacted is the function RunQuery of the file pkg/api/routes.go of the component API. Executing a manipulation of the argument Query can lead to missing authentication. The attack can be launched remotely. The exploit has been made available to the public and could be used for attacks. The vendor was contacted early about this disclosure but did not respond in any way.

- [https://github.com/QiLiLab/pgweb-unauthenticated-sql-rce](https://github.com/QiLiLab/pgweb-unauthenticated-sql-rce) :  ![starts](https://img.shields.io/github/stars/QiLiLab/pgweb-unauthenticated-sql-rce.svg) ![forks](https://img.shields.io/github/forks/QiLiLab/pgweb-unauthenticated-sql-rce.svg)


## CVE-2026-137824
This issue affects Yordam Kütüphane Otomasyonu: from 22.1 before 22.5.

- [https://github.com/st4inl3s5/CVE-2026-137824-Yordam-OPAC-SSRF](https://github.com/st4inl3s5/CVE-2026-137824-Yordam-OPAC-SSRF) :  ![starts](https://img.shields.io/github/stars/st4inl3s5/CVE-2026-137824-Yordam-OPAC-SSRF.svg) ![forks](https://img.shields.io/github/forks/st4inl3s5/CVE-2026-137824-Yordam-OPAC-SSRF.svg)


## CVE-2026-137819
This issue affects Yordam Kütüphane Otomasyonu: from 22.1 before 22.5.

- [https://github.com/st4inl3s5/CVE-2026-137819-Yordam-OPAC-REST-System-Record](https://github.com/st4inl3s5/CVE-2026-137819-Yordam-OPAC-REST-System-Record) :  ![starts](https://img.shields.io/github/stars/st4inl3s5/CVE-2026-137819-Yordam-OPAC-REST-System-Record.svg) ![forks](https://img.shields.io/github/forks/st4inl3s5/CVE-2026-137819-Yordam-OPAC-REST-System-Record.svg)


## CVE-2026-136858
 In JetBrains TeamCity before 2026.3, 2026.2.3, 2026.1.7 authentication bypass during agent registration allowed takeover of authorized build agents

- [https://github.com/Fl0sec/CVE-2026-136858](https://github.com/Fl0sec/CVE-2026-136858) :  ![starts](https://img.shields.io/github/stars/Fl0sec/CVE-2026-136858.svg) ![forks](https://img.shields.io/github/forks/Fl0sec/CVE-2026-136858.svg)


## CVE-2026-133614
This issue affects Yordam Medya Arşiv Yönetim Otomasyonu: before V.2.1.3.

- [https://github.com/st4inl3s5/CVE-2026-133614-Yordam-Medas-CWP-Bridge](https://github.com/st4inl3s5/CVE-2026-133614-Yordam-Medas-CWP-Bridge) :  ![starts](https://img.shields.io/github/stars/st4inl3s5/CVE-2026-133614-Yordam-Medas-CWP-Bridge.svg) ![forks](https://img.shields.io/github/forks/st4inl3s5/CVE-2026-133614-Yordam-Medas-CWP-Bridge.svg)


## CVE-2026-133008
This issue affects Yordam Medya Arşiv Yönetim Otomasyonu: before V.2.1.3.

- [https://github.com/st4inl3s5/CVE-2026-133008-Yordam-Medas-File-Upload-RCE](https://github.com/st4inl3s5/CVE-2026-133008-Yordam-Medas-File-Upload-RCE) :  ![starts](https://img.shields.io/github/stars/st4inl3s5/CVE-2026-133008-Yordam-Medas-File-Upload-RCE.svg) ![forks](https://img.shields.io/github/forks/st4inl3s5/CVE-2026-133008-Yordam-Medas-File-Upload-RCE.svg)


## CVE-2026-132852
This issue affects Yordam Medya Arşiv Yönetim Otomasyonu: before V.2.1.3.

- [https://github.com/st4inl3s5/CVE-2026-132852-Yordam-Medas-Path-Traversal](https://github.com/st4inl3s5/CVE-2026-132852-Yordam-Medas-Path-Traversal) :  ![starts](https://img.shields.io/github/stars/st4inl3s5/CVE-2026-132852-Yordam-Medas-Path-Traversal.svg) ![forks](https://img.shields.io/github/forks/st4inl3s5/CVE-2026-132852-Yordam-Medas-Path-Traversal.svg)


## CVE-2026-131524
This vulnerability is due to improper handling of an internal buffer. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to trigger a crash, resulting in a denial of service (DoS) condition, or to execute arbitrary code as root, possibly resulting in the complete compromise of the affected device.

- [https://github.com/H7m0ng/asav-9202-mirror](https://github.com/H7m0ng/asav-9202-mirror) :  ![starts](https://img.shields.io/github/stars/H7m0ng/asav-9202-mirror.svg) ![forks](https://img.shields.io/github/forks/H7m0ng/asav-9202-mirror.svg)


## CVE-2026-127227
 A flaw was found in Keycloak. When completing an identity provider broker login flow, Keycloak records that the flow was finished in the authentication session without tracking which user completed it. A remote attacker with a valid brokered account can manipulate the active user in the session to bypass authentication, allowing them to log in as any local user—including realm administrators—without requiring the victim's password or multi-factor authentication (MFA).

- [https://github.com/foxcornlab/keycloak-saml-scanner](https://github.com/foxcornlab/keycloak-saml-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/keycloak-saml-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/keycloak-saml-scanner.svg)


## CVE-2026-121669
 Insufficiently protected credentials in Microsoft PowerShell Core allows an unauthorized attacker to disclose information over a network.

- [https://github.com/Popy21/security-research](https://github.com/Popy21/security-research) :  ![starts](https://img.shields.io/github/stars/Popy21/security-research.svg) ![forks](https://img.shields.io/github/forks/Popy21/security-research.svg)


## CVE-2026-120704
 GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, the JDBC user and group service, role service, and authentication provider accepted administrator-supplied connection URLs and absolute DML and DDL property-file paths without validation. AbstractJDBCService.initializeDSFromConfig() passed the driver and URL directly to the connection pool, while checkORCreateJDBCPropertyFile() accepted absolute paths, so selecting SQLite with the enable_load_extension=true connection parameter and a DML statement invoking load_extension could load an attacker-chosen native library into the GeoServer process. An administrator, or anyone with access to an administrator session, could thereby execute arbitrary code as the user running GeoServer. On Windows the DML file and library could be read from UNC paths on an SMB share, while other platforms required the files to be placed on the server. This issue is fixed in versions 2.27.7, 2.28.6, and 3.0.2.

- [https://github.com/rimuruA1/CVE-2026-120704](https://github.com/rimuruA1/CVE-2026-120704) :  ![starts](https://img.shields.io/github/stars/rimuruA1/CVE-2026-120704.svg) ![forks](https://img.shields.io/github/forks/rimuruA1/CVE-2026-120704.svg)


## CVE-2026-114461
 A flaw was found in the WebAuthn Passwordless Authenticator component of Keycloak, which provides secure, password-free login capabilities. The issue occurs when the system fails to verify if a user identity is already set before accepting a new username during the authentication process. This allows an attacker to silently swap their identity for a victim's identity, leading to a complete account takeover without needing the victim's credentials.

- [https://github.com/foxcornlab/keycloak-saml-scanner](https://github.com/foxcornlab/keycloak-saml-scanner) :  ![starts](https://img.shields.io/github/stars/foxcornlab/keycloak-saml-scanner.svg) ![forks](https://img.shields.io/github/forks/foxcornlab/keycloak-saml-scanner.svg)


## CVE-2026-114015
 A certificate validation issue was addressed with improved certificate validation. This issue is fixed in HomePod Software Version 27.3.1, HomeView Software Version 27.3.1, Safari 27.3.1, iOS 18.7.13 and iPadOS 18.7.13, iOS 27.3.1 and iPadOS 27.3.1, iPadOS 17.7.12, iPadOS 26.7.5, macOS Golden Gate 27.3.1, macOS Sequoia 15.8.5, macOS Sonoma 14.8.10, macOS Tahoe 26.7.5, tvOS 27.3.1, visionOS 27.3.1, watchOS 26.6.2, watchOS 27.3.1. An attacker in a privileged network position may be able to intercept network traffic.

- [https://github.com/taisuii/cve-2026-114015-capture](https://github.com/taisuii/cve-2026-114015-capture) :  ![starts](https://img.shields.io/github/stars/taisuii/cve-2026-114015-capture.svg) ![forks](https://img.shields.io/github/forks/taisuii/cve-2026-114015-capture.svg)
- [https://github.com/sionnx/CVE-2026-114015-openwrt-mitmcap](https://github.com/sionnx/CVE-2026-114015-openwrt-mitmcap) :  ![starts](https://img.shields.io/github/stars/sionnx/CVE-2026-114015-openwrt-mitmcap.svg) ![forks](https://img.shields.io/github/forks/sionnx/CVE-2026-114015-openwrt-mitmcap.svg)
- [https://github.com/Reukix/mitmhub](https://github.com/Reukix/mitmhub) :  ![starts](https://img.shields.io/github/stars/Reukix/mitmhub.svg) ![forks](https://img.shields.io/github/forks/Reukix/mitmhub.svg)
- [https://github.com/Officeyutong/cve-2026-114015-fix](https://github.com/Officeyutong/cve-2026-114015-fix) :  ![starts](https://img.shields.io/github/stars/Officeyutong/cve-2026-114015-fix.svg) ![forks](https://img.shields.io/github/forks/Officeyutong/cve-2026-114015-fix.svg)
- [https://github.com/Mr-xn/mitmcap-CVE-2026-114015](https://github.com/Mr-xn/mitmcap-CVE-2026-114015) :  ![starts](https://img.shields.io/github/stars/Mr-xn/mitmcap-CVE-2026-114015.svg) ![forks](https://img.shields.io/github/forks/Mr-xn/mitmcap-CVE-2026-114015.svg)
- [https://github.com/Victor-Tau/cve-2026-114015-x-app-report](https://github.com/Victor-Tau/cve-2026-114015-x-app-report) :  ![starts](https://img.shields.io/github/stars/Victor-Tau/cve-2026-114015-x-app-report.svg) ![forks](https://img.shields.io/github/forks/Victor-Tau/cve-2026-114015-x-app-report.svg)
- [https://github.com/Justin-diaz-droid/CVE-2026-114015-MITM-Purebreds-fork](https://github.com/Justin-diaz-droid/CVE-2026-114015-MITM-Purebreds-fork) :  ![starts](https://img.shields.io/github/stars/Justin-diaz-droid/CVE-2026-114015-MITM-Purebreds-fork.svg) ![forks](https://img.shields.io/github/forks/Justin-diaz-droid/CVE-2026-114015-MITM-Purebreds-fork.svg)
- [https://github.com/0x24a/boringfail-checker](https://github.com/0x24a/boringfail-checker) :  ![starts](https://img.shields.io/github/stars/0x24a/boringfail-checker.svg) ![forks](https://img.shields.io/github/forks/0x24a/boringfail-checker.svg)


## CVE-2026-109619
 PHP has various global state that temporarily points into request memory. In some scenarios, global state may not be correctly reset, or may be repopulated after being reset. The global state may then refer to request memory even after it has been freed. Subsequent requests may read or branch on this stale state before it is fully initialized. Multiple strategies can trigger this condition and produce remote code execution (RCE).

- [https://github.com/Anwar0904/php2shell-guard](https://github.com/Anwar0904/php2shell-guard) :  ![starts](https://img.shields.io/github/stars/Anwar0904/php2shell-guard.svg) ![forks](https://img.shields.io/github/forks/Anwar0904/php2shell-guard.svg)


## CVE-2026-105519
 Improper resolution of path equivalence in Microsoft Internet Information Services allows an unauthorized attacker to execute code over a network.

- [https://github.com/owencherry/CVE-2026-142748-Defender](https://github.com/owencherry/CVE-2026-142748-Defender) :  ![starts](https://img.shields.io/github/stars/owencherry/CVE-2026-142748-Defender.svg) ![forks](https://img.shields.io/github/forks/owencherry/CVE-2026-142748-Defender.svg)
- [https://github.com/owencherry/ASPNET-CVE-2026-142748-Hardening](https://github.com/owencherry/ASPNET-CVE-2026-142748-Hardening) :  ![starts](https://img.shields.io/github/stars/owencherry/ASPNET-CVE-2026-142748-Hardening.svg) ![forks](https://img.shields.io/github/forks/owencherry/ASPNET-CVE-2026-142748-Hardening.svg)
- [https://github.com/owencherry/NemesIIS-Shield](https://github.com/owencherry/NemesIIS-Shield) :  ![starts](https://img.shields.io/github/stars/owencherry/NemesIIS-Shield.svg) ![forks](https://img.shields.io/github/forks/owencherry/NemesIIS-Shield.svg)


## CVE-2026-99490
   the latter remains a pre-existing issue).

- [https://github.com/aoxzh/cve-2026-98260-CVE-2026-99490-vivo-temproot](https://github.com/aoxzh/cve-2026-98260-CVE-2026-99490-vivo-temproot) :  ![starts](https://img.shields.io/github/stars/aoxzh/cve-2026-98260-CVE-2026-99490-vivo-temproot.svg) ![forks](https://img.shields.io/github/forks/aoxzh/cve-2026-98260-CVE-2026-99490-vivo-temproot.svg)


## CVE-2026-99284
the other frag-transfer helpers.

- [https://github.com/Foresight5247/CVE-2026-99284-alpine-poc](https://github.com/Foresight5247/CVE-2026-99284-alpine-poc) :  ![starts](https://img.shields.io/github/stars/Foresight5247/CVE-2026-99284-alpine-poc.svg) ![forks](https://img.shields.io/github/forks/Foresight5247/CVE-2026-99284-alpine-poc.svg)


## CVE-2026-99235
it does not go away when the user removes a trigger.

- [https://github.com/xiaohainb666/railgun-app](https://github.com/xiaohainb666/railgun-app) :  ![starts](https://img.shields.io/github/stars/xiaohainb666/railgun-app.svg) ![forks](https://img.shields.io/github/forks/xiaohainb666/railgun-app.svg)


## CVE-2026-99163
HIST_FIELD_FL_STACKTRACE and field-is_stack in check_synth_field().

- [https://github.com/fvhfn-ai/CVE-2026-97935](https://github.com/fvhfn-ai/CVE-2026-97935) :  ![starts](https://img.shields.io/github/stars/fvhfn-ai/CVE-2026-97935.svg) ![forks](https://img.shields.io/github/forks/fvhfn-ai/CVE-2026-97935.svg)


## CVE-2026-98260
[ tglx: Move the cleanup right after de_thread() ]

- [https://github.com/aoxzh/cve-2026-98260-CVE-2026-99490-vivo-temproot](https://github.com/aoxzh/cve-2026-98260-CVE-2026-99490-vivo-temproot) :  ![starts](https://img.shields.io/github/stars/aoxzh/cve-2026-98260-CVE-2026-99490-vivo-temproot.svg) ![forks](https://img.shields.io/github/forks/aoxzh/cve-2026-98260-CVE-2026-99490-vivo-temproot.svg)
- [https://github.com/sofa7320/CVE-2026-98260-for-nova6](https://github.com/sofa7320/CVE-2026-98260-for-nova6) :  ![starts](https://img.shields.io/github/stars/sofa7320/CVE-2026-98260-for-nova6.svg) ![forks](https://img.shields.io/github/forks/sofa7320/CVE-2026-98260-for-nova6.svg)
- [https://github.com/1745761934/yupei-temp-root-notes](https://github.com/1745761934/yupei-temp-root-notes) :  ![starts](https://img.shields.io/github/stars/1745761934/yupei-temp-root-notes.svg) ![forks](https://img.shields.io/github/forks/1745761934/yupei-temp-root-notes.svg)


## CVE-2026-97935
path has to drop the reference that the clock block now takes first.

- [https://github.com/AwesomeHyper/CVE-2026-97935](https://github.com/AwesomeHyper/CVE-2026-97935) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-97935.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-97935.svg)
- [https://github.com/fvhfn-ai/CVE-2026-97935](https://github.com/fvhfn-ai/CVE-2026-97935) :  ![starts](https://img.shields.io/github/stars/fvhfn-ai/CVE-2026-97935.svg) ![forks](https://img.shields.io/github/forks/fvhfn-ai/CVE-2026-97935.svg)


## CVE-2026-90329
driver_input_lock and waits for any report callback already in progress.

- [https://github.com/AwesomeHyper/CVE-2026-90329](https://github.com/AwesomeHyper/CVE-2026-90329) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-90329.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-90329.svg)


## CVE-2026-86218
 N-central is vulnerable to a pre-auth remote code execution This issue affects N-central: before 2026.3.1.14.

- [https://github.com/gray-deers/CVE-2026-86218](https://github.com/gray-deers/CVE-2026-86218) :  ![starts](https://img.shields.io/github/stars/gray-deers/CVE-2026-86218.svg) ![forks](https://img.shields.io/github/forks/gray-deers/CVE-2026-86218.svg)


## CVE-2026-86060
path involving usernames that begin with a prohibited character, allowing for the trusted RouterOS policy mask to be changed, leading to privilege escalation. Exploitation requires an unauthenticated SSH session to reach the RouterOS login helper.This issue was fixed in versions: 6.49.21 (Long-term), 7.23.4 (Long-term) and 7.24.2 (Stable)

- [https://github.com/VictorAzariah/MikroTik-RouterOS-CVE-2026-86060](https://github.com/VictorAzariah/MikroTik-RouterOS-CVE-2026-86060) :  ![starts](https://img.shields.io/github/stars/VictorAzariah/MikroTik-RouterOS-CVE-2026-86060.svg) ![forks](https://img.shields.io/github/forks/VictorAzariah/MikroTik-RouterOS-CVE-2026-86060.svg)


## CVE-2026-80770
hid_hw_close(), and point the two post-io_start error paths at it.

- [https://github.com/AwesomeHyper/CVE-2026-80770](https://github.com/AwesomeHyper/CVE-2026-80770) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-80770.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-80770.svg)


## CVE-2026-80521
Let's unlink scc_entry before freeing the vertex in unix_del_edge().

- [https://github.com/AwesomeHyper/CVE-2026-80521](https://github.com/AwesomeHyper/CVE-2026-80521) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-80521.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-80521.svg)


## CVE-2026-71965
 CyberPanel 2.4.3, fixed in commit eca0c3c, contains an authenticated remote code execution vulnerability in the remote backup feature that allows authenticated attackers to gain root-level SSH access by supplying a malicious remote server address. Attackers can exploit the unverified SSH public key retrieval process to write an attacker-controlled public key directly to /root/.ssh/authorized_keys, granting persistent root access to the host system.

- [https://github.com/duypt02/CVE-2026-71965-PoC](https://github.com/duypt02/CVE-2026-71965-PoC) :  ![starts](https://img.shields.io/github/stars/duypt02/CVE-2026-71965-PoC.svg) ![forks](https://img.shields.io/github/forks/duypt02/CVE-2026-71965-PoC.svg)


## CVE-2026-67467
 NVIDIA Dynamo for Linux contains a vulnerability where an unauthenticated network attacker could cause deserialization of untrusted data. A successful exploit of this vulnerability might lead to code execution, data tampering, denial of service, and information disclosure.

- [https://github.com/Dannners/CVE-2026-67467_POC](https://github.com/Dannners/CVE-2026-67467_POC) :  ![starts](https://img.shields.io/github/stars/Dannners/CVE-2026-67467_POC.svg) ![forks](https://img.shields.io/github/forks/Dannners/CVE-2026-67467_POC.svg)


## CVE-2026-67279
 RouterOS SSH enters the connection protocol after a client-requested rekey even though user authentication was never attempted, allowing an unauthenticated client to open a session channel and send an exec request. On affected builds the server dispatches the command, enabling unauthenticated creation, overwrite, and reconstruction of files in the RouterOS managed file namespace, including support files containing configuration and diagnostic data.This issue was fixed in versions: 6.49.21 (Long-term), 7.23.4 (Long-term) and 7.24.2 (Stable)

- [https://github.com/VictorAzariah/MikroTik-RouterOS-CVE-2026-86060](https://github.com/VictorAzariah/MikroTik-RouterOS-CVE-2026-86060) :  ![starts](https://img.shields.io/github/stars/VictorAzariah/MikroTik-RouterOS-CVE-2026-86060.svg) ![forks](https://img.shields.io/github/forks/VictorAzariah/MikroTik-RouterOS-CVE-2026-86060.svg)


## CVE-2026-64560
---truncated---

- [https://github.com/1745761934/yupei-temp-root-notes](https://github.com/1745761934/yupei-temp-root-notes) :  ![starts](https://img.shields.io/github/stars/1745761934/yupei-temp-root-notes.svg) ![forks](https://img.shields.io/github/forks/1745761934/yupei-temp-root-notes.svg)


## CVE-2026-64366
kfifo_in() to reject reports that are too large for the fifo.

- [https://github.com/AwesomeHyper/CVE-2026-64366](https://github.com/AwesomeHyper/CVE-2026-64366) :  ![starts](https://img.shields.io/github/stars/AwesomeHyper/CVE-2026-64366.svg) ![forks](https://img.shields.io/github/forks/AwesomeHyper/CVE-2026-64366.svg)


## CVE-2026-59890
 setuptools is a package that allows users to download, build, install, upgrade, and uninstall Python packages. Prior to 83.0.0, FileList applied MANIFEST.in exclude, global-exclude, recursive-exclude, and prune directives by matching compiled glob patterns against on-disk file names without Unicode normalization, so on macOS APFS or HFS+ an NFD file name could bypass an NFC exclusion rule and be packed into a source distribution. This issue is fixed in version 83.0.0.

- [https://github.com/Quaerendir/cve-2026-59890-setuptools-audit](https://github.com/Quaerendir/cve-2026-59890-setuptools-audit) :  ![starts](https://img.shields.io/github/stars/Quaerendir/cve-2026-59890-setuptools-audit.svg) ![forks](https://img.shields.io/github/forks/Quaerendir/cve-2026-59890-setuptools-audit.svg)


## CVE-2026-44403
 Wing FTP Server before 8.1.3 contains an authenticated remote code execution vulnerability in the session serialization mechanism that allows authenticated administrators to inject arbitrary Lua code through the domain admin mydirectory field. Attackers can exploit unsafe serialization of session values into Lua source code without proper escaping of closing delimiters, causing the injected code to be executed when the poisoned session is loaded via loadfile().

- [https://github.com/thiagosmith/CVE-2026-44403](https://github.com/thiagosmith/CVE-2026-44403) :  ![starts](https://img.shields.io/github/stars/thiagosmith/CVE-2026-44403.svg) ![forks](https://img.shields.io/github/forks/thiagosmith/CVE-2026-44403.svg)


## CVE-2026-33704
 Chamilo LMS is a learning management system. Prior to 1.11.38, any authenticated user (including students) can write arbitrary content to files on the server via the BigUpload endpoint. The key parameter controls the filename and the raw POST body becomes the file content. While .php extensions are filtered to .phps, the .pht extension passes through unmodified. On Apache configurations where .pht is handled as PHP, this leads to Remote Code Execution. This vulnerability is fixed in 1.11.38.

- [https://github.com/duypt02/CVE-2026-33704-PoC](https://github.com/duypt02/CVE-2026-33704-PoC) :  ![starts](https://img.shields.io/github/stars/duypt02/CVE-2026-33704-PoC.svg) ![forks](https://img.shields.io/github/forks/duypt02/CVE-2026-33704-PoC.svg)


## CVE-2026-28962
 This issue was addressed with improved access restrictions. This issue is fixed in Safari 26.5, iOS 18.7.9 and iPadOS 18.7.9, iOS 26.5 and iPadOS 26.5, macOS Tahoe 26.5, visionOS 26.5. Processing maliciously crafted web content may disclose sensitive user information.

- [https://github.com/Popy21/security-research](https://github.com/Popy21/security-research) :  ![starts](https://img.shields.io/github/stars/Popy21/security-research.svg) ![forks](https://img.shields.io/github/forks/Popy21/security-research.svg)


## CVE-2026-18389
 A flaw was found in the Red Hat Dependency Analytics VS Code extension. The extension processes tool executable paths from project-specific settings without proper validation. A remote attacker could exploit this by creating a malicious project with specially crafted settings. When a developer opens such a project and views a dependency manifest file, the extension can execute arbitrary code with the developer's full user privileges. This could lead to significant security breaches, including the theft of credentials, exfiltration of sensitive data, or compromise of the developer's system.

- [https://github.com/aastikgakhar/CVE-2026-18389](https://github.com/aastikgakhar/CVE-2026-18389) :  ![starts](https://img.shields.io/github/stars/aastikgakhar/CVE-2026-18389.svg) ![forks](https://img.shields.io/github/forks/aastikgakhar/CVE-2026-18389.svg)


## CVE-2026-14593
 NLTK version 3.10.0-rc1 contains a vulnerability in its segmentation metrics, specifically in the window-difference and pk metrics. The implementation involves sliding a window across the segmentation and counting boundary symbols over the window slice, which is linear in the window size and runs once per position. With the window size proportional to half the segmentation length, the total computational complexity becomes quadratic in the segmentation length. Additionally, the per-position slice count is recomputed from scratch each time rather than being maintained incrementally, leading to inefficiency. This vulnerability can result in a denial of service, as processing large segmentations (e.g., about a megabyte) can consume significant CPU resources, potentially pinning a worker. The issue arises when these metrics are computed on segmentation output derived from untrusted text, without requiring authentication or user interaction.

- [https://github.com/psauxwwf/CVE-2026-14593-DirtyWrap](https://github.com/psauxwwf/CVE-2026-14593-DirtyWrap) :  ![starts](https://img.shields.io/github/stars/psauxwwf/CVE-2026-14593-DirtyWrap.svg) ![forks](https://img.shields.io/github/forks/psauxwwf/CVE-2026-14593-DirtyWrap.svg)


## CVE-2026-14284
 A vulnerability in keras-team/keras versions prior to 3.12.3 and 3.15.0 allows for arbitrary code execution when deserializing attacker-controlled configurations using keras.Model.from_config() or keras.Sequential.from_config(). Specifically, a Lambda layer configuration that omits the 'module' key is routed to a legacy deserializer, which fails to enforce safe-mode protections. This results in the execution of marshalled Python bytecode during model graph construction. The issue arises because the safe_mode parameter defaults to None, which is treated as falsy, allowing the deserialization to proceed without safeguards. Other deserialization methods, such as keras.saving.load_model() and keras.models.model_from_json(), are not affected as they establish a SafeModeScope(True).

- [https://github.com/googlesky/CVE-2026-14284](https://github.com/googlesky/CVE-2026-14284) :  ![starts](https://img.shields.io/github/stars/googlesky/CVE-2026-14284.svg) ![forks](https://img.shields.io/github/forks/googlesky/CVE-2026-14284.svg)


## CVE-2026-12861
 In NLTK version 3.10.0-rc1, the `everygrams` utility in the `nltk.util` module is vulnerable to a denial of service due to improper validation of the default `max_len` parameter. By default, the `max_len` parameter expands to the full sequence length, causing the utility to generate all n-grams of every length up to the input length. Materializing the output results in memory allocation proportional to the cube of the input length. A small input of a few thousand tokens can exhaust system memory, leading to a denial of service. This vulnerability can be triggered without authentication, user interaction, or non-default configuration.

- [https://github.com/langz337/CVE-2026-128616](https://github.com/langz337/CVE-2026-128616) :  ![starts](https://img.shields.io/github/stars/langz337/CVE-2026-128616.svg) ![forks](https://img.shields.io/github/forks/langz337/CVE-2026-128616.svg)


## CVE-2026-12118
 IBM webMethods Integration (on prem) 10.15, 10.11 could allow an unauthenticated remote attacker to execute arbitrary code on the system due to the deserialization of untrusted data.

- [https://github.com/overflowed7/CVE-2026-12118-PoC](https://github.com/overflowed7/CVE-2026-12118-PoC) :  ![starts](https://img.shields.io/github/stars/overflowed7/CVE-2026-12118-PoC.svg) ![forks](https://img.shields.io/github/forks/overflowed7/CVE-2026-12118-PoC.svg)


## CVE-2026-1427
 Single Sign-On Portal System developed by WellChoose has a OS Command Injection vulnerability, allowing authenticated remote attackers to inject arbitrary OS commands and execute them on the server.

- [https://github.com/IAmLegionVaal/NemesIIS-CVE-2026-142748](https://github.com/IAmLegionVaal/NemesIIS-CVE-2026-142748) :  ![starts](https://img.shields.io/github/stars/IAmLegionVaal/NemesIIS-CVE-2026-142748.svg) ![forks](https://img.shields.io/github/forks/IAmLegionVaal/NemesIIS-CVE-2026-142748.svg)


## CVE-2026-1096
 The Best-wp-google-map plugin for WordPress is vulnerable to Stored Cross-Site Scripting via the 'latitude' and 'longitudinal' parameters of the 'google_map_view' shortcode in all versions up to, and including, 2.1 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with Contributor-level access and above, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.

- [https://github.com/anldori/CVE-2026-109618](https://github.com/anldori/CVE-2026-109618) :  ![starts](https://img.shields.io/github/stars/anldori/CVE-2026-109618.svg) ![forks](https://img.shields.io/github/forks/anldori/CVE-2026-109618.svg)


## CVE-2025-66478
 This CVE is a duplicate of CVE-2025-55182.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-single-nextjs-yarn-resolutions.svg)


## CVE-2025-48815
 Access of resource using incompatible type ('type confusion') in Windows SSDP Service allows an authorized attacker to elevate privileges locally.

- [https://github.com/SpiralBL0CK/CVE-2025-48815](https://github.com/SpiralBL0CK/CVE-2025-48815) :  ![starts](https://img.shields.io/github/stars/SpiralBL0CK/CVE-2025-48815.svg) ![forks](https://img.shields.io/github/forks/SpiralBL0CK/CVE-2025-48815.svg)


## CVE-2025-46279
 A permissions issue was addressed with additional restrictions. This issue is fixed in iOS 18.7.3 and iPadOS 18.7.3, iOS 26.2 and iPadOS 26.2, macOS Tahoe 26.2, tvOS 26.2, visionOS 26.2, watchOS 26.2. An app may be able to identify what other apps a user has installed.

- [https://github.com/SpiralBL0CK/CVE-2025-46279](https://github.com/SpiralBL0CK/CVE-2025-46279) :  ![starts](https://img.shields.io/github/stars/SpiralBL0CK/CVE-2025-46279.svg) ![forks](https://img.shields.io/github/forks/SpiralBL0CK/CVE-2025-46279.svg)


## CVE-2025-29927
 Next.js is a React framework for building full-stack web applications. Starting in version 1.11.4 and prior to versions 12.3.5, 13.5.9, 14.2.25, and 15.2.3, it is possible to bypass authorization checks within a Next.js application, if the authorization check occurs in middleware. If patching to a safe version is infeasible, it is recommend that you prevent external user requests which contain the x-middleware-subrequest header from reaching your Next.js application. This vulnerability is fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3.

- [https://github.com/aleongx/CVE-2025-29927_Scanner](https://github.com/aleongx/CVE-2025-29927_Scanner) :  ![starts](https://img.shields.io/github/stars/aleongx/CVE-2025-29927_Scanner.svg) ![forks](https://img.shields.io/github/forks/aleongx/CVE-2025-29927_Scanner.svg)


## CVE-2025-27209
* This vulnerability affects Node.js v24.x users.

- [https://github.com/SpiralBL0CK/CVE-2025-27209](https://github.com/SpiralBL0CK/CVE-2025-27209) :  ![starts](https://img.shields.io/github/stars/SpiralBL0CK/CVE-2025-27209.svg) ![forks](https://img.shields.io/github/forks/SpiralBL0CK/CVE-2025-27209.svg)


## CVE-2025-6647
The specific flaw exists within the parsing of U3D files. The issue results from the lack of proper validation of user-supplied data, which can result in a write past the end of an allocated object. An attacker can leverage this vulnerability to execute code in the context of the current process. Was ZDI-CAN-26644.

- [https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo](https://github.com/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo) :  ![starts](https://img.shields.io/github/stars/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg) ![forks](https://img.shields.io/github/forks/react2shell-repo-menagerie/CVE-2025-66478-realworld-calcom-yarn-monorepo.svg)


## CVE-2024-54772
 An issue was discovered in the Winbox service of MikroTik RouterOS long-term release v6.43.13 through v6.49.13 and stable v6.43 through v7.17.2. A patch is available in the stable release v6.49.18. A discrepancy in response size between connection attempts made with a valid username and those with an invalid username allows attackers to enumerate for valid accounts.

- [https://github.com/VictorAzariah/MikroTik-RouterOS-CVE-2024-54772](https://github.com/VictorAzariah/MikroTik-RouterOS-CVE-2024-54772) :  ![starts](https://img.shields.io/github/stars/VictorAzariah/MikroTik-RouterOS-CVE-2024-54772.svg) ![forks](https://img.shields.io/github/forks/VictorAzariah/MikroTik-RouterOS-CVE-2024-54772.svg)


## CVE-2023-31059
 Repetier Server through 1.4.10 allows ..%5c directory traversal for reading files that contain credentials, as demonstrated by connectionLost.php.

- [https://github.com/thiagosmith/CVE-2023-31059](https://github.com/thiagosmith/CVE-2023-31059) :  ![starts](https://img.shields.io/github/stars/thiagosmith/CVE-2023-31059.svg) ![forks](https://img.shields.io/github/forks/thiagosmith/CVE-2023-31059.svg)


## CVE-2022-1026
 Kyocera multifunction printers running vulnerable versions of Net View unintentionally expose sensitive user information, including usernames and passwords, through an insufficiently protected address book export function.

- [https://github.com/VictorAzariah/Kyocera-Net-View-Address-Book-Exposure](https://github.com/VictorAzariah/Kyocera-Net-View-Address-Book-Exposure) :  ![starts](https://img.shields.io/github/stars/VictorAzariah/Kyocera-Net-View-Address-Book-Exposure.svg) ![forks](https://img.shields.io/github/forks/VictorAzariah/Kyocera-Net-View-Address-Book-Exposure.svg)


## CVE-2022-0847
 A flaw was found in the way the "flags" member of the new pipe buffer structure was lacking proper initialization in copy_page_to_iter_pipe and push_pipe functions in the Linux kernel and could thus contain stale values. An unprivileged local user could use this flaw to write to pages in the page cache backed by read only files and as such escalate their privileges on the system.

- [https://github.com/pmihsan/Dirty-Pipe-CVE-2022-0847](https://github.com/pmihsan/Dirty-Pipe-CVE-2022-0847) :  ![starts](https://img.shields.io/github/stars/pmihsan/Dirty-Pipe-CVE-2022-0847.svg) ![forks](https://img.shields.io/github/forks/pmihsan/Dirty-Pipe-CVE-2022-0847.svg)
- [https://github.com/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-](https://github.com/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-) :  ![starts](https://img.shields.io/github/stars/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-.svg) ![forks](https://img.shields.io/github/forks/gaganhm3018-art/CVE-2022-0847-Dirty-Pipe-.svg)


## CVE-2021-29447
 Wordpress is an open source CMS. A user with the ability to upload files (like an Author) can exploit an XML parsing issue in the Media Library leading to XXE attacks. This requires WordPress installation to be using PHP 8. Access to internal files is possible in a successful XXE attack. This has been patched in WordPress version 5.7.1, along with the older affected versions via a minor release. We strongly recommend you keep auto-updates enabled.

- [https://github.com/hvmin1/CVE-2021-29447-lab](https://github.com/hvmin1/CVE-2021-29447-lab) :  ![starts](https://img.shields.io/github/stars/hvmin1/CVE-2021-29447-lab.svg) ![forks](https://img.shields.io/github/forks/hvmin1/CVE-2021-29447-lab.svg)


## CVE-2021-4177
 livehelperchat is vulnerable to Generation of Error Message Containing Sensitive Information

- [https://github.com/mightysai1997/cve-2021-41773](https://github.com/mightysai1997/cve-2021-41773) :  ![starts](https://img.shields.io/github/stars/mightysai1997/cve-2021-41773.svg) ![forks](https://img.shields.io/github/forks/mightysai1997/cve-2021-41773.svg)
- [https://github.com/r0otk3r/CVE-2021-41773](https://github.com/r0otk3r/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/r0otk3r/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/r0otk3r/CVE-2021-41773.svg)
- [https://github.com/Mahfujurjust/CVE-2021-41773](https://github.com/Mahfujurjust/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/Mahfujurjust/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/Mahfujurjust/CVE-2021-41773.svg)
- [https://github.com/zer0qs/CVE-2021-41773](https://github.com/zer0qs/CVE-2021-41773) :  ![starts](https://img.shields.io/github/stars/zer0qs/CVE-2021-41773.svg) ![forks](https://img.shields.io/github/forks/zer0qs/CVE-2021-41773.svg)


## CVE-2019-18935
 Progress Telerik UI for ASP.NET AJAX through 2019.3.1023 contains a .NET deserialization vulnerability in the RadAsyncUpload function. This is exploitable when the encryption keys are known due to the presence of CVE-2017-11317 or CVE-2017-11357, or other means. Exploitation can result in remote code execution. (As of 2020.1.114, a default setting prevents the exploit. In 2019.3.1023, but not earlier versions, a non-default setting can prevent exploitation.)

- [https://github.com/Jammysk8/CVE-2019-18935](https://github.com/Jammysk8/CVE-2019-18935) :  ![starts](https://img.shields.io/github/stars/Jammysk8/CVE-2019-18935.svg) ![forks](https://img.shields.io/github/forks/Jammysk8/CVE-2019-18935.svg)


## CVE-2019-9978
 The social-warfare plugin before 3.5.3 for WordPress has stored XSS via the wp-admin/admin-post.php?swp_debug=load_options swp_url parameter, as exploited in the wild in March 2019. This affects Social Warfare and Social Warfare Pro.

- [https://github.com/echosso/CVE-2019-9978](https://github.com/echosso/CVE-2019-9978) :  ![starts](https://img.shields.io/github/stars/echosso/CVE-2019-9978.svg) ![forks](https://img.shields.io/github/forks/echosso/CVE-2019-9978.svg)


## CVE-2018-14847
 MikroTik RouterOS through 6.42 allows unauthenticated remote attackers to read arbitrary files and remote authenticated attackers to write arbitrary files due to a directory traversal vulnerability in the WinBox interface.

- [https://github.com/VictorAzariah/MikroTik-RouterOS-CVE-2024-54772](https://github.com/VictorAzariah/MikroTik-RouterOS-CVE-2024-54772) :  ![starts](https://img.shields.io/github/stars/VictorAzariah/MikroTik-RouterOS-CVE-2024-54772.svg) ![forks](https://img.shields.io/github/forks/VictorAzariah/MikroTik-RouterOS-CVE-2024-54772.svg)


## CVE-2017-10951
 This vulnerability allows remote attackers to execute arbitrary code on vulnerable installations of Foxit Reader 8.3.0.14878. User interaction is required to exploit this vulnerability in that the target must visit a malicious page or open a malicious file. The specific flaw exists within app.launchURL method. The issue results from the lack of proper validation of a user-supplied string before using it to execute a system call. An attacker can leverage this vulnerability to execute code under the context of the current process. Was ZDI-CAN-4724.

- [https://github.com/SpiralBL0CK/CVE-2017-10951](https://github.com/SpiralBL0CK/CVE-2017-10951) :  ![starts](https://img.shields.io/github/stars/SpiralBL0CK/CVE-2017-10951.svg) ![forks](https://img.shields.io/github/forks/SpiralBL0CK/CVE-2017-10951.svg)


## CVE-2017-5638
 The Jakarta Multipart parser in Apache Struts 2 2.3.x before 2.3.32 and 2.5.x before 2.5.10.1 has incorrect exception handling and error-message generation during file-upload attempts, which allows remote attackers to execute arbitrary commands via a crafted Content-Type, Content-Disposition, or Content-Length HTTP header, as exploited in the wild in March 2017 with a Content-Type header containing a #cmd= string.

- [https://github.com/mrcanyildirim/CVE-2017-5638-struts2-lab](https://github.com/mrcanyildirim/CVE-2017-5638-struts2-lab) :  ![starts](https://img.shields.io/github/stars/mrcanyildirim/CVE-2017-5638-struts2-lab.svg) ![forks](https://img.shields.io/github/forks/mrcanyildirim/CVE-2017-5638-struts2-lab.svg)


## CVE-2015-4133
 Unrestricted file upload vulnerability in admin/scripts/FileUploader/php.php in the ReFlex Gallery plugin before 3.1.4 for WordPress allows remote attackers to execute arbitrary PHP code by uploading a file with a PHP extension, then accessing it via a direct request to the file in uploads/ directory.

- [https://github.com/Akshit0203/CVE-2015-4133-wordpress-Reflex-Gallery-plugin-RCE-PoC](https://github.com/Akshit0203/CVE-2015-4133-wordpress-Reflex-Gallery-plugin-RCE-PoC) :  ![starts](https://img.shields.io/github/stars/Akshit0203/CVE-2015-4133-wordpress-Reflex-Gallery-plugin-RCE-PoC.svg) ![forks](https://img.shields.io/github/forks/Akshit0203/CVE-2015-4133-wordpress-Reflex-Gallery-plugin-RCE-PoC.svg)


## CVE-2012-1823
 sapi/cgi/cgi_main.c in PHP before 5.3.12 and 5.4.x before 5.4.2, when configured as a CGI script (aka php-cgi), does not properly handle query strings that lack an = (equals sign) character, which allows remote attackers to execute arbitrary code by placing command-line options in the query string, related to lack of skipping a certain php_getopt for the 'd' case.

- [https://github.com/Benz0o0/cve-2012-1823-php-cgi-lab](https://github.com/Benz0o0/cve-2012-1823-php-cgi-lab) :  ![starts](https://img.shields.io/github/stars/Benz0o0/cve-2012-1823-php-cgi-lab.svg) ![forks](https://img.shields.io/github/forks/Benz0o0/cve-2012-1823-php-cgi-lab.svg)


## CVE-2008-4309
 Integer overflow in the netsnmp_create_subtree_cache function in agent/snmp_agent.c in net-snmp 5.4 before 5.4.2.1, 5.3 before 5.3.2.3, and 5.2 before 5.2.5.1 allows remote attackers to cause a denial of service (crash) via a crafted SNMP GETBULK request, which triggers a heap-based buffer overflow,  related to the number of responses or repeats.

- [https://github.com/VictorAzariah/SNMP-GETBULK-Reflection-DDoS](https://github.com/VictorAzariah/SNMP-GETBULK-Reflection-DDoS) :  ![starts](https://img.shields.io/github/stars/VictorAzariah/SNMP-GETBULK-Reflection-DDoS.svg) ![forks](https://img.shields.io/github/forks/VictorAzariah/SNMP-GETBULK-Reflection-DDoS.svg)

